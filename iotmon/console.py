"""Browser control page: run the IoT-23 evaluation from a web page instead of the command line.

    python -m iotmon console            -> http://127.0.0.1:8765

What it does: scans the dataset folder, lets you pick captures and a profile (original / tuned / both),
runs the evaluation in a background thread with a live progress log, and shows the results, a before/after
comparison and a link to each capture's dashboard.  It uses only the standard library, listens on this
computer only (127.0.0.1), makes no outside connections, and only ever reads the dataset folder you give it
and writes into its own output folder.
"""
import json
import re
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import iot23
from .settings import load_settings

PROFILES = ("original", "tuned")
PAGE = Path(__file__).resolve().parent / "assets" / "console.html"
SAMPLE_TOOL = Path(__file__).resolve().parent.parent / "tools" / "make_zeek_sample.py"
DASH_RE = re.compile(r"^/dash/(original|tuned)/([A-Za-z0-9_.-]+)\.html$")


class Job:
    """One evaluation run at a time, executed in a background thread."""

    def __init__(self):
        self.lock = threading.Lock()
        self.state, self.log, self.done, self.total, self.message = "idle", [], 0, 0, ""
        self.started = self.finished = None

    def snapshot(self) -> dict:
        with self.lock:
            return {"state": self.state, "log": self.log[-200:], "done": self.done, "total": self.total,
                    "message": self.message, "started": self.started, "finished": self.finished}

    def say(self, text: str):
        with self.lock:
            self.log.append(f"{time.strftime('%H:%M:%S')}  {text}")

    def running(self) -> bool:
        with self.lock:
            return self.state == "running"

    def start(self, root, out_base, profiles, only, max_flows):
        with self.lock:
            self.state, self.log, self.done, self.message = "running", [], 0, ""
            self.total, self.started, self.finished = 0, time.time(), None
        threading.Thread(target=self._run, args=(root, out_base, profiles, only, max_flows), daemon=True).start()

    def _run(self, root, out_base, profiles, only, max_flows):
        try:
            settings = load_settings(None)
            names = [n for n, _ in iot23.discover(root) if not only or n in only]
            with self.lock:
                self.total = len(names) * len(profiles)
            for profile in profiles:
                self.say(f"=== profile: {profile} ===")

                def progress(i, total, name, profile=profile):
                    if name:
                        self.say(f"[{profile}] analysing {name} ({i + 1}/{total})")
                    with self.lock:
                        if name:
                            self.done = profiles.index(profile) * len(names) + i

                iot23.evaluate_dataset(root, settings, Path(out_base) / profile, only=only, max_flows=max_flows,
                                       profile=profile, progress=progress)
                with self.lock:
                    self.done = (profiles.index(profile) + 1) * len(names)
            self.say("finished")
            with self.lock:
                self.state = "done"
        except Exception as exc:                                  # shown on the page, not hidden
            self.say(f"ERROR: {type(exc).__name__}: {exc}")
            with self.lock:
                self.state, self.message = "error", f"{type(exc).__name__}: {exc}"
        finally:
            with self.lock:
                self.finished = time.time()


def load_results(out_base) -> dict:
    found = {}
    for profile in PROFILES:
        f = Path(out_base) / profile / "iot23_results.json"
        if f.exists():
            try:
                found[profile] = json.loads(f.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                pass
    return found


def make_handler(default_root: str, out_base: Path, job: Job):
    class Handler(BaseHTTPRequestHandler):
        server_version = "iotmon-console"

        def log_message(self, *args):                             # keep the terminal quiet
            pass

        # ---- helpers
        def _send(self, code, body, ctype="application/json"):
            data = body if isinstance(body, bytes) else (json.dumps(body) if ctype == "application/json" else body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith("text") or ctype == "application/json" else ""))
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _local_only(self) -> bool:
            host = (self.headers.get("Host") or "").split(":")[0]
            return host in ("127.0.0.1", "localhost")           # blocks DNS-rebinding style access

        # ---- routes
        def do_GET(self):
            if not self._local_only():
                return self._send(403, {"error": "local access only"})
            url = urlparse(self.path)
            if url.path == "/":
                return self._send(200, PAGE.read_text(encoding="utf-8"), "text/html")
            if url.path == "/api/state":
                root = (parse_qs(url.query).get("root") or [default_root])[0]
                caps = []
                for name, path in iot23.discover(root):
                    caps.append({"name": name, "mb": round(path.stat().st_size / 1e6, 1)})
                return self._send(200, {"root": root, "exists": Path(root).exists(), "captures": caps,
                                        "job": job.snapshot(), "results": load_results(out_base)})
            m = DASH_RE.match(url.path)
            if m:
                f = Path(out_base) / m.group(1) / "dashboards" / f"{m.group(2)}.html"
                if f.exists():
                    return self._send(200, f.read_bytes(), "text/html")
            return self._send(404, {"error": "not found"})

        def do_POST(self):
            if not self._local_only() or self.headers.get("X-Console") != "1":
                return self._send(403, {"error": "forbidden"})   # a web page on another site cannot set this header
            try:
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return self._send(400, {"error": "bad request"})
            if self.path == "/api/run":
                if job.running():
                    return self._send(409, {"error": "a run is already in progress"})
                root = str(body.get("root") or default_root)
                available = {n for n, _ in iot23.discover(root)}
                only = set(body.get("captures") or []) & available
                if not available:
                    return self._send(400, {"error": f"no conn.log.labeled files found under {root}"})
                profile = body.get("profile", "tuned")
                profiles = list(PROFILES) if profile == "both" else [profile] if profile in PROFILES else None
                if not profiles:
                    return self._send(400, {"error": "unknown profile"})
                max_flows = body.get("max_flows")
                max_flows = int(max_flows) if isinstance(max_flows, (int, float)) and max_flows > 0 else None
                job.start(root, out_base, profiles, only or None, max_flows)
                return self._send(200, {"started": True})
            if self.path == "/api/sample":
                dest = Path(default_root).parent / "iot23_sample"
                if not SAMPLE_TOOL.exists():
                    return self._send(404, {"error": "tools/make_zeek_sample.py is missing"})
                proc = subprocess.run([sys.executable, str(SAMPLE_TOOL), str(dest)], capture_output=True, text=True, timeout=120)
                if proc.returncode:
                    return self._send(500, {"error": (proc.stderr or proc.stdout)[-300:]})
                return self._send(200, {"root": str(dest)})
            return self._send(404, {"error": "not found"})

    return Handler


def serve(root: str, out: str, port: int = 8765, open_browser: bool = True):
    out_base = Path(out)
    job = Job()
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(root, out_base, job))
    url = f"http://localhost:{port}/"
    print(f"IoT monitor console: {url}   (Ctrl+C to stop)\ndataset folder: {root}\nresults are written to: {out_base}")
    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        server.server_close()
