/* IoT Security Monitor dashboard behaviour. No libraries. Inlined into data/dashboard.html by dashboard.py.
   Tables, filters and rows are rendered by Python; this file adds navigation, filtering, sorting,
   expandable rows, and draws the two charts from the JSON embedded in the page. */
(function () {
  "use strict";
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };

  /* ---------- navigation (hash based, works from file://) ---------- */
  var pages = $$(".page"), links = $$(".nav a");
  var titles = {};
  links.forEach(function (a) { titles[a.dataset.page] = a.dataset.title; });
  function show(name) {
    if (!titles[name]) name = "overview";
    pages.forEach(function (p) { p.classList.toggle("active", p.dataset.page === name); });
    links.forEach(function (a) { a.classList.toggle("active", a.dataset.page === name); });
    var t = $("#page-title"); if (t) t.firstChild.nodeValue = titles[name];
    document.body.classList.remove("nav-open");
    window.scrollTo(0, 0);
    if (name === "threats") drawCharts();
  }
  function route() { show((location.hash || "#overview").slice(1)); }
  window.addEventListener("hashchange", route);
  var mb = $(".menu-btn"); if (mb) mb.addEventListener("click", function () { document.body.classList.toggle("nav-open"); });
  var sc = $(".scrim"); if (sc) sc.addEventListener("click", function () { document.body.classList.remove("nav-open"); });
  var rf = $("#refresh"); if (rf) rf.addEventListener("click", function () { location.reload(); });

  /* ---------- tables: filter, sort, expand ---------- */
  $$(".tbl").forEach(function (box) {
    var table = $("table.rt", box); if (!table) return;      // empty table: nothing to wire up
    var bodies = $$("tbody", table);
    var search = $("input[data-search]", box), selects = $$("select[data-field]", box), counter = $(".count-label", box);
    var empty = $(".empty-filter", box);

    function apply() {
      var q = search ? search.value.trim().toLowerCase() : "", shown = 0;
      bodies.forEach(function (tb) {
        var ok = !q || (tb.dataset.search || "").indexOf(q) !== -1;
        selects.forEach(function (s) { if (ok && s.value && (tb.dataset[s.dataset.field] || "") !== s.value) ok = false; });
        if (ok && box._tmax !== undefined && tb.dataset.first && parseFloat(tb.dataset.first) > box._tmax) ok = false;
        tb.classList.toggle("hide", !ok); if (ok) shown++;
      });
      if (counter) counter.textContent = shown + " of " + bodies.length;
      if (empty) empty.style.display = shown ? "none" : "block";
    }
    if (search) search.addEventListener("input", apply);
    selects.forEach(function (s) { s.addEventListener("change", apply); });
    box._apply = apply; box._selects = selects;

    $$("th[data-sort]", table).forEach(function (th, _i, ths) {
      th.addEventListener("click", function () {
        var col = th.cellIndex, num = th.dataset.sort === "num";
        var dir = th.classList.contains("asc") ? "desc" : "asc";
        ths.forEach(function (o) { o.classList.remove("asc", "desc"); });
        th.classList.add(dir);
        var key = function (tb) {
          var td = tb.rows[0].cells[col], v = td.dataset.v !== undefined ? td.dataset.v : td.textContent.trim();
          return num ? parseFloat(v) || 0 : v.toLowerCase();
        };
        bodies.sort(function (a, b) {
          var x = key(a), y = key(b), r = x < y ? -1 : x > y ? 1 : 0;
          return dir === "asc" ? r : -r;
        });
        bodies.forEach(function (tb) { table.appendChild(tb); });
      });
    });

    table.addEventListener("click", function (e) {
      if (e.target.closest("a,button.linkbtn,.copy")) return;
      var row = e.target.closest("tr.main"); if (!row) return;
      var tb = row.parentNode; tb.classList.toggle("open");
      row.setAttribute("aria-expanded", tb.classList.contains("open"));
    });
    table.addEventListener("keydown", function (e) {
      if ((e.key === "Enter" || e.key === " ") && e.target.matches("tr.main")) { e.preventDefault(); e.target.click(); }
    });
    apply();
  });

  /* "view findings for this device" links inside expanded rows */
  document.addEventListener("click", function (e) {
    var b = e.target.closest("[data-goto-findings]"); if (!b) return;
    var box = $("#findings-tbl"), sel = box && $("select[data-field=device]", box);
    if (sel) { sel.value = b.dataset.gotoFindings; box._apply(); }
    location.hash = "#findings";
  });
  document.addEventListener("click", function (e) {
    var b = e.target.closest(".copy"); if (!b) return;
    var text = b.dataset.copy, done = function () { var o = b.textContent; b.textContent = "Copied"; setTimeout(function () { b.textContent = o; }, 1200); };
    try { navigator.clipboard.writeText(text).then(done, function () {}); } catch (err) {
      var t = document.createElement("textarea"); t.value = text; document.body.appendChild(t); t.select();
      try { document.execCommand("copy"); done(); } catch (e2) {} document.body.removeChild(t);
    }
  });


  /* ---------- click-through, replay and triage (all client side) ---------- */
  function goto(page) { location.hash = "#" + page; }
  document.addEventListener("click", function (e) {
    var t = e.target.closest("[data-goto-tactic]");
    if (t && t.classList.contains("hit")) {
      var box = $("#findings-tbl"), sel = box && $("select[data-field=tactic]", box);
      if (sel) { sel.value = t.dataset.gotoTactic; box._apply(); }
      goto("findings"); return;
    }
    var k = e.target.closest(".kpi[data-goto]");
    if (k) goto(k.dataset.goto);
  });
  document.addEventListener("keydown", function (e) {
    if ((e.key === "Enter" || e.key === " ") && e.target.matches && e.target.matches(".kpi[data-goto]")) { e.preventDefault(); goto(e.target.dataset.goto); }
  });

  var fbox = $("#findings-tbl"), range = $("#replay-range");
  if (fbox && range && fbox._apply) {
    var label = $("#replay-label"), play = $("#replay-play"), timer = null;
    var stamp = function (v) { var d = new Date(v * 1000); return d.toISOString().replace("T", " ").slice(0, 16) + " UTC"; };
    var setT = function (v) { fbox._tmax = v; label.textContent = stamp(v); fbox._apply(); };
    var stop = function () { if (timer) { clearInterval(timer); timer = null; play.textContent = "Play"; } };
    range.addEventListener("input", function () { stop(); setT(parseFloat(range.value)); });
    play.addEventListener("click", function () {
      if (timer) { stop(); return; }
      var lo = parseFloat(range.min), hi = parseFloat(range.max), step = Math.max(1, (hi - lo) / 80);
      if (parseFloat(range.value) >= hi) range.value = lo;
      play.textContent = "Pause";
      timer = setInterval(function () {
        var v = Math.min(hi, parseFloat(range.value) + step); range.value = v; setT(v);
        if (v >= hi) stop();
      }, 120);
    });
    $("#replay-reset").addEventListener("click", function () { stop(); range.value = range.max; fbox._tmax = undefined; label.textContent = ""; fbox._apply(); });
  }

  var ACK_KEY = "iotmon.reviewed", acked = {};
  try { acked = JSON.parse(localStorage.getItem(ACK_KEY) || "{}"); } catch (err) { acked = {}; }
  function paintAck() {
    $$("tbody.rec[data-id]").forEach(function (tb) {
      var on = !!acked[tb.dataset.id]; tb.classList.toggle("acked", on);
      var b = $(".ack", tb); if (b) { b.classList.toggle("done", on); b.textContent = on ? "Reviewed (undo)" : "Mark as reviewed"; }
    });
  }
  document.addEventListener("click", function (e) {
    var b = e.target.closest(".ack"); if (!b) return;
    acked[b.dataset.ack] = !acked[b.dataset.ack]; if (!acked[b.dataset.ack]) delete acked[b.dataset.ack];
    try { localStorage.setItem(ACK_KEY, JSON.stringify(acked)); } catch (err) {}
    paintAck();
  });
  paintAck();

  /* ---------- charts (actual per-window series from the Python detector) ---------- */
  var dataEl = $("#series-data"), DATA = null;
  try { DATA = dataEl ? JSON.parse(dataEl.textContent) : null; } catch (err) { DATA = null; }
  var fmtBytes = function (n) {
    var u = ["B", "KB", "MB", "GB"], i = 0; while (n >= 1000 && i < 3) { n /= 1000; i++; }
    return (i ? n.toFixed(1) : Math.round(n)) + " " + u[i];
  };
  var fmtInt = function (n) { return String(Math.round(n)); };
  function hhmm(ts) { var d = new Date(ts * 1000); return String(d.getUTCHours()).padStart(2, "0") + ":" + String(d.getUTCMinutes()).padStart(2, "0"); }
  function niceMax(v) {
    if (v <= 0) return 1;
    var p = Math.pow(10, Math.floor(Math.log10(v))), m = v / p;
    var nm = m <= 1 ? 1 : m <= 2 ? 2 : m <= 2.5 ? 2.5 : m <= 5 ? 5 : 10; return nm * p;
  }
  var SVGNS = ($(".nav svg") || document.createElementNS("", "svg")).namespaceURI;
  function svgEl(tag, attrs, text) {
    var e = document.createElementNS(SVGNS, tag);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    if (text !== undefined) e.textContent = text; return e;
  }
  function chart(host, o) {
    host.innerHTML = "";
    var W = Math.max(host.clientWidth, 280), H = 230, m = { l: 54, r: 12, t: 10, b: 28 };
    var iw = W - m.l - m.r, ih = H - m.t - m.b, n = o.values.length;
    var mx = Math.max.apply(null, o.values.concat([o.limit || 0, 1])) * 1.08;
    var top = o.integer ? Math.max(4, Math.ceil(mx / 4) * 4) : niceMax(mx);
    var svg = svgEl("svg", { viewBox: "0 0 " + W + " " + H, width: W, height: H, role: "img", "aria-label": o.label });
    var y = function (v) { return m.t + ih - ih * v / top; };
    for (var g = 0; g <= 4; g++) {
      var gv = top * g / 4, gy = y(gv);
      svg.appendChild(svgEl("line", { x1: m.l, x2: W - m.r, y1: gy, y2: gy, "class": g ? "grid" : "xline" }));
      svg.appendChild(svgEl("text", { x: m.l - 8, y: gy + 4, "text-anchor": "end", "class": "axis" }, o.fmt(gv)));
    }
    var bw = iw / n, step = Math.max(1, Math.ceil(n / Math.max(2, Math.floor(iw / 70))));
    for (var i = 0; i < n; i++) {
      var v = o.values[i], bh = ih * v / top, hot = o.hot(v);
      if (v > 0) svg.appendChild(svgEl("rect", { x: m.l + i * bw + .5, y: y(v), width: Math.max(bw - 1, 1), height: bh, rx: 1, fill: hot ? o.hotColor : o.color, opacity: hot ? 1 : .85 }));
      if (i % step === 0) {
        svg.appendChild(svgEl("line", { x1: m.l + i * bw, x2: m.l + i * bw, y1: m.t + ih, y2: m.t + ih + 4, "class": "xline" }));
        svg.appendChild(svgEl("text", { x: m.l + i * bw, y: H - 8, "text-anchor": "middle", "class": "axis" }, hhmm(DATA.t0 + i * DATA.window)));
      }
    }
    if (o.limit) {
      var ly = y(o.limit);
      svg.appendChild(svgEl("line", { x1: m.l, x2: W - m.r, y1: ly, y2: ly, stroke: "#e3b341", "stroke-width": 1.5, "stroke-dasharray": "6 4" }));
    }
    var cur = svgEl("rect", { y: m.t, height: ih, width: Math.max(bw, 2), fill: "#fff", opacity: 0, "pointer-events": "none" });
    svg.appendChild(cur);
    var tip = document.createElement("div"); tip.className = "tip";
    host.appendChild(svg); host.appendChild(tip);
    svg.addEventListener("mousemove", function (e) {
      var r = svg.getBoundingClientRect(), x = (e.clientX - r.left) * (W / r.width) - m.l, i = Math.floor(x / bw);
      if (i < 0 || i >= n) { cur.setAttribute("opacity", 0); tip.style.display = "none"; return; }
      var t = DATA.t0 + i * DATA.window;
      cur.setAttribute("x", m.l + i * bw); cur.setAttribute("opacity", .08);
      var status = o.limit ? (o.values[i] > o.limit ? '<span style="color:#f2545b">above alert limit</span>' : "<span>within limit</span>") : "";
      tip.innerHTML = "<b>" + hhmm(t) + " – " + hhmm(t + DATA.window) + " UTC</b><span>" + o.name + ": " + o.fmt(o.values[i]) + "</span>" +
        (o.limit ? "<br><span>Alert limit: " + o.fmt(o.limit) + "</span><br>" + status : "");
      tip.style.display = "block";
      var px = (e.clientX - host.getBoundingClientRect().left), left = px + 14;
      if (left + tip.offsetWidth > host.clientWidth) left = px - tip.offsetWidth - 14;
      tip.style.left = Math.max(0, left) + "px"; tip.style.top = "6px";
    });
    svg.addEventListener("mouseleave", function () { cur.setAttribute("opacity", 0); tip.style.display = "none"; });
  }
  function drawCharts() {
    var sel = $("#chart-device"); if (!DATA || !sel || !sel.value) return;
    var d = DATA.devices[sel.value]; if (!d) return;
    var h1 = $("#chart-novel"), h2 = $("#chart-bytes");
    chart(h1, { values: d.novel, name: "Connections outside baseline", label: "Connections outside baseline per 5 minutes",
      fmt: fmtInt, integer: true, color: "#4c8dff", hotColor: "#f0883e", hot: function (v) { return v > 0; }, limit: null });
    chart(h2, { values: d.bytes, name: "Bytes sent", label: "Bytes sent per 5 minutes", fmt: fmtBytes,
      color: "#4c8dff", hotColor: "#f2545b", hot: function (v) { return d.limit !== null && v > d.limit; }, limit: d.limit });
    var lim = $("#limit-legend"); if (lim) lim.style.display = d.limit ? "" : "none";
    var nl = $("#no-limit-note"); if (nl) nl.style.display = d.limit ? "none" : "";
    var tot = $("#chart-device-meta");
    if (tot) { var nz = d.novel.filter(function (v) { return v > 0; }).length; tot.textContent = nz + " of " + d.novel.length + " windows contain connections outside the baseline"; }
  }
  var cs = $("#chart-device"); if (cs) cs.addEventListener("change", function () { drawCharts(); var s = $$(".sigpanel"); s.forEach(function (p) { p.style.display = p.dataset.device === cs.value ? "" : "none"; }); });
  var rt; window.addEventListener("resize", function () { clearTimeout(rt); rt = setTimeout(function () { if ($(".page.active").dataset.page === "threats") drawCharts(); }, 120); });
  if (cs) { $$(".sigpanel").forEach(function (p) { p.style.display = p.dataset.device === cs.value ? "" : "none"; }); }

  route();
})();
