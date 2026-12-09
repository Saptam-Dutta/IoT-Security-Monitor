"""Browser console: the API, the security checks and a full run on the synthetic sample."""
import http.client
import json
import threading
import time
from http.server import ThreadingHTTPServer

import pytest

from iotmon import console
from iotmon.iot23 import evaluate_dataset
from iotmon.settings import load_settings


@pytest.fixture(scope="module")
def srv(tmp_path_factory):
    import importlib.util
    spec = importlib.util.spec_from_file_location("mk", console.SAMPLE_TOOL)
    mk = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mk)
    root = tmp_path_factory.mktemp("data") / "iot23"
    mk.make(root)
    out = tmp_path_factory.mktemp("out")
    job = console.Job()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), console.make_handler(str(root), out, job))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd.server_address[1], root, out, job
    httpd.shutdown()


def call(port, method, path, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers or {})
    r = c.getresponse()
    data = r.read()
    return r.status, (json.loads(data) if r.getheader("Content-Type", "").startswith("application/json") else data.decode())


def test_page_and_state(srv):
    port, root, *_ = srv
    status, html = call(port, "GET", "/")
    assert status == 200 and "IoT Monitor Console" in html and "http://" not in html.replace("http://www.w3.org", "")
    status, st = call(port, "GET", "/api/state")
    assert status == 200 and {c["name"] for c in st["captures"]} >= {"SAMPLE-Mirai-1"} and st["job"]["state"] == "idle"


def test_post_without_header_or_with_foreign_host_is_refused(srv):
    port, *_ = srv
    assert call(port, "POST", "/api/run", {"profile": "tuned"})[0] == 403
    assert call(port, "GET", "/api/state", headers={"Host": "evil.example"})[0] == 403


def test_bad_profile_and_unknown_dashboard(srv):
    port, *_ = srv
    h = {"X-Console": "1", "Content-Type": "application/json"}
    assert call(port, "POST", "/api/run", {"profile": "nope"}, h)[0] == 400
    assert call(port, "GET", "/dash/tuned/..%2f..%2fetc.html")[0] == 404


def test_full_run_both_profiles(srv):
    port, root, out, job = srv
    h = {"X-Console": "1", "Content-Type": "application/json"}
    assert call(port, "POST", "/api/run", {"profile": "both", "captures": ["SAMPLE-Mirai-1", "SAMPLE-Benign-1"]}, h)[0] == 200
    for _ in range(100):
        if not job.running():
            break
        time.sleep(0.2)
    status, st = call(port, "GET", "/api/state")
    assert st["job"]["state"] == "done", st["job"]
    assert set(st["results"]) == {"original", "tuned"}
    assert len(st["results"]["tuned"]["results"]) == 2             # only the two chosen captures
    assert call(port, "GET", "/dash/tuned/SAMPLE-Mirai-1.html")[0] == 200


def test_evaluate_dataset_writes_results_and_dashboards(srv, tmp_path):
    _, root, *_ = srv
    res = evaluate_dataset(root, load_settings(), tmp_path, only={"SAMPLE-Benign-1"}, profile="original")
    assert len(res) == 1 and (tmp_path / "iot23_results.json").exists()
    assert (tmp_path / "dashboards" / "SAMPLE-Benign-1.html").exists()
