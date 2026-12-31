"""Web console — zeroday in the browser, loopback only.

Phase 10 of the Beat-ARTEX roadmap. ``zeroday console`` serves a dark,
Robo-like operations page from the stdlib HTTP server — no web
framework, no external CDN assets, everything inline:

* **Dashboard** — target, precision-gated counts (confirmed / leads /
  hardening), coverage, graph/traffic/OAST state, current job.
* **Live feed** — hunt/replay/retest steps as they happen (SSE at
  ``/api/feed/stream``, polling at ``/api/feed?after=N``).
* **Findings** — with full evidence bundles (payload / baseline /
  negative control, quote, SHA-256), secrets redacted.
* **Coverage / graph**, **traffic**, **retest lifecycle** views.
* **Actions** — start a hunt, retest, or replay from the page.

Safety contract:

* **Loopback bind enforced.** ``--host`` accepts only loopback
  (127.0.0.1 / ::1 / localhost); anything else is refused before a
  socket opens. The ``Host`` header is also checked per request
  (DNS-rebinding defense).
* **Token auth.** A random per-launch token is printed locally in the
  URL. It is required for every page/API read (evidence is sensitive
  even on loopback) via ``?token=`` (exchanged for an HttpOnly
  SameSite=Strict cookie), the cookie, or ``X-Zeroday-Token``.
  Non-read actions additionally require the token in the
  ``X-Zeroday-Token`` header (CSRF defense: a cross-site form cannot
  set it) **and** ``approval: true`` + an explicit scope target in
  the JSON body — the same gate as the MCP tools, whose handlers the
  console reuses, so scope never widens here either.
* One job at a time (409 while running); request bodies are capped;
  finding titles/endpoints are target-controlled text and are only
  ever rendered through the page's ``esc()`` escaper / JSON APIs,
  never interpolated into HTML server-side.
"""
from __future__ import annotations

import hmac
import ipaddress
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from .findings import redact_text, redact_url
from .mcp_server import McpContext, call_tool

LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")
DEFAULT_PORT = 8765
_MAX_BODY = 64 * 1024
_COOKIE = "zeroday_console"


def is_loopback_host(host: str) -> bool:
    host = (host or "").strip().strip("[]").lower()
    if host in LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


# --------------------------------------------------------------------- feed

class FeedBuffer:
    """Thread-safe ring of live-feed lines with sequence numbers."""

    def __init__(self, cap: int = 1000) -> None:
        self._cap = cap
        self._events: list[dict] = []
        self._seq = 0
        self._cond = threading.Condition()

    def append(self, text: str, kind: str = "step") -> dict:
        with self._cond:
            self._seq += 1
            event = {"seq": self._seq, "ts": time.time(), "kind": kind,
                     "text": redact_text(str(text))[:500]}
            self._events.append(event)
            del self._events[:-self._cap]
            self._cond.notify_all()
            return event

    def since(self, after: int = 0) -> list[dict]:
        with self._cond:
            return [e for e in self._events if e["seq"] > after]

    def latest(self) -> int:
        with self._cond:
            return self._seq

    def wait_since(self, after: int, timeout: float = 15.0) -> list[dict]:
        with self._cond:
            events = [e for e in self._events if e["seq"] > after]
            if not events:
                self._cond.wait(timeout)
                events = [e for e in self._events if e["seq"] > after]
            return events


# ---------------------------------------------------------------------- app

class ConsoleApp:
    """State + API logic, transport-independent (tests drive it over
    real HTTP on an ephemeral port)."""

    def __init__(self, ctx: McpContext | None = None,
                 token: str | None = None) -> None:
        self.ctx = ctx or McpContext(out_dir="./reports/console")
        self.token = token or secrets.token_urlsafe(32)
        self.feed = FeedBuffer()
        self.ctx.event_sink = lambda line: self.feed.append(line)
        self._job_lock = threading.Lock()
        self._job: dict | None = None
        self._job_seq = 0
        self.feed.append("console ready — read views are live; actions "
                         "need the token + approval + scope target",
                         kind="console")

    # -------------------------------------------------------------- auth
    def token_ok(self, presented: str | None) -> bool:
        return bool(presented) and hmac.compare_digest(
            str(presented), self.token)

    # -------------------------------------------------------------- jobs
    def job_status(self) -> dict:
        with self._job_lock:
            return dict(self._job) if self._job else {"status": "idle"}

    def start_job(self, kind: str, args: dict) -> tuple[int, dict]:
        """Start hunt/retest/replay via the MCP tool handlers (same
        approval + scope gate). Returns (http_status, payload)."""
        if kind not in ("hunt", "retest", "replay"):
            return 404, {"error": f"unknown action {kind!r}"}
        if args.get("approval") is not True:
            return 400, {"error": f"{kind} requires approval=true and an "
                                  "explicit scope target you are "
                                  "authorized to test; nothing was sent"}
        if not str(args.get("target") or "").strip():
            return 400, {"error": f"{kind} requires an explicit scope "
                                  "target; nothing was sent"}
        with self._job_lock:
            if self._job and self._job.get("status") == "running":
                return 409, {"error": "a job is already running",
                             "job": dict(self._job)}
            self._job_seq += 1
            job = {"id": self._job_seq, "kind": kind,
                   "target": redact_url(args.get("target") or ""),
                   "status": "running", "started_at": time.time(),
                   "finished_at": None, "result": None, "error": ""}
            self._job = job
        self.feed.append(f"▶ {kind} started against {job['target']} "
                         "(approval + scope declared)", kind="job")
        thread = threading.Thread(target=self._run_job,
                                  args=(job, kind, args), daemon=True)
        thread.start()
        return 202, {"job": dict(job)}

    def _run_job(self, job: dict, kind: str, args: dict) -> None:
        try:
            result = call_tool(self.ctx, kind, args)
            payload = result.get("structuredContent") or {}
            with self._job_lock:
                job["result"] = payload
                job["status"] = "error" if result.get("isError") else "done"
                job["error"] = payload.get("error", "") \
                    if result.get("isError") else ""
                job["finished_at"] = time.time()
            # A fresh hunt report becomes the console's findings source.
            report = ((payload.get("reports") or {}).get("json")
                      if isinstance(payload, dict) else None)
            if report:
                self.ctx.report = report
            self.feed.append(
                f"{'✗' if result.get('isError') else '✓'} {kind} "
                f"{job['status']}"
                + (f": {job['error']}" if job["error"] else ""),
                kind="job")
        except Exception as e:  # job thread must never die silently
            with self._job_lock:
                job["status"] = "error"
                job["error"] = f"{type(e).__name__}: {redact_text(str(e))}"
                job["finished_at"] = time.time()
            self.feed.append(f"✗ {kind} error: {job['error']}", kind="job")

    # ------------------------------------------------------------ read API
    def _tool_payload(self, name: str, args: dict) -> dict:
        result = call_tool(self.ctx, name, args)
        payload = result.get("structuredContent") or {}
        if result.get("isError"):
            return {"error": payload.get("error", "tool error")}
        return payload

    def dashboard(self) -> dict:
        findings = self._tool_payload("findings", {"limit": 1})
        if "error" in findings:
            findings = {"target": "", "report": None,
                        "counts": {"confirmed": 0, "leads": 0,
                                   "hardening": 0},
                        "total": 0, "note": findings["error"]}
        target = findings.get("target") or ""
        coverage = self._tool_payload(
            "coverage", {"target": target} if target else {})
        graph = self._tool_payload(
            "graph", {"target": target} if target else {})
        traffic = self._tool_payload("traffic", {"limit": 1})
        return {
            "target": target,
            "report": findings.get("report"),
            "counts": findings.get("counts"),
            "total_findings": findings.get("total", 0),
            "note": findings.get("note", ""),
            "coverage": {k: coverage.get(k) for k in
                         ("pct", "cells_tested", "cells_total",
                          "endpoints", "modules", "untested_cells")},
            "graph_nodes": graph.get("nodes"),
            "graph_exploration": graph.get("exploration"),
            "traffic": traffic.get("stats"),
            "oast": self._tool_payload("oast_status", {}),
            "retest": self.retest_status()["counts"],
            "job": self.job_status(),
            "feed_latest": self.feed.latest(),
        }

    def findings(self, query: dict) -> dict:
        args: dict = {"limit": _qint(query, "limit", 100, 1, 200)}
        for key in ("classification", "severity"):
            if query.get(key):
                args[key] = query[key]
        payload = self._tool_payload("findings", args)
        if "error" in payload:
            return {"target": "", "report": None,
                    "counts": {"confirmed": 0, "leads": 0, "hardening": 0},
                    "total": 0, "returned": 0, "findings": [],
                    "note": payload["error"]}
        return payload

    def finding_detail(self, selector: str) -> tuple[int, dict]:
        payload = self.findings({"limit": "200"})
        for row in payload.get("findings") or []:
            if selector in (row.get("stable_id"), str(row.get("id"))):
                return 200, {"finding": row,
                             "report": payload.get("report")}
        return 404, {"error": f"no finding {selector!r} in the current "
                              "report"}

    def retest_status(self) -> dict:
        from .retest import RetestState
        state = RetestState(self.ctx.retest_state)
        rows = sorted((state.data.get("findings") or {}).values(),
                      key=lambda r: r.get("last_seen") or 0, reverse=True)
        counts = {"confirmed": 0, "fixed": 0, "regressed": 0}
        for row in rows:
            if row.get("state") in counts:
                counts[row["state"]] += 1
        return {"state_path": str(state.path), "counts": counts,
                "findings": rows[:100]}


def _qint(query: dict, key: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(query.get(key, default))))
    except (TypeError, ValueError):
        return default


# --------------------------------------------------------------------- page

def render_page(token: str) -> str:
    """Single inline page: dark Robo-like, zero external assets.

    Finding data is fetched as JSON and rendered through esc() only.
    """
    return _PAGE.replace("__TOKEN__", token)


_PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="zeroday-token" content="__TOKEN__">
<title>zeroday console</title>
<style>
:root{color-scheme:dark;--bg:#070a14;--panel:#0e1424;--panel2:#121b31;
--line:#22304f;--text:#e8eefc;--muted:#93a4c3;--accent:#63e6be;
--accent2:#4dabf7;--bad:#ff6b6b;--warn:#ffd43b}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(1000px 500px at 20% -10%,#16264d,var(--bg));
color:var(--text);font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
header{padding:22px 28px 10px}h1{margin:0;font-size:30px;letter-spacing:2px;
background:linear-gradient(90deg,var(--accent),var(--accent2),#b197fc);
-webkit-background-clip:text;background-clip:text;color:transparent}
.sub{color:var(--muted)}nav{padding:8px 28px;display:flex;gap:14px;flex-wrap:wrap}
nav a{color:var(--accent2);text-decoration:none}main{padding:10px 28px 40px;
display:grid;gap:16px;max-width:1280px;margin:auto}
section{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px}
h2{margin:0 0 10px;font-size:16px;letter-spacing:1px;color:var(--accent)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.card{background:var(--panel2);border:1px solid var(--line);border-radius:12px;padding:12px}
.card b{display:block;color:var(--muted);font-size:12px;text-transform:uppercase}
.card span{font-size:26px;font-weight:800}.bad{color:var(--bad)}.warn{color:var(--warn)}
.ok{color:var(--accent)}table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:7px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted)}code{color:#dbe7ff;word-break:break-all}
.pill{display:inline-block;padding:1px 8px;border-radius:999px;background:#1d2a44}
.sev-critical,.sev-high{color:var(--bad)}.sev-medium{color:#ffa94d}
.sev-low{color:#74c0fc}.sev-info{color:#b2becd}
#feed{height:280px;overflow:auto;background:#05070f;border:1px solid var(--line);
border-radius:10px;padding:10px;white-space:pre-wrap}
input,select,button{background:#0a101f;color:var(--text);border:1px solid var(--line);
border-radius:9px;padding:8px}button{cursor:pointer;background:#173a2e;border-color:#1f5c46}
button:hover{background:#1d4a3a}label{color:var(--muted);margin-right:6px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:8px 0}
.bar{height:10px;background:#223054;border-radius:99px;overflow:hidden}
.bar span{display:block;height:100%;background:linear-gradient(90deg,var(--accent2),var(--accent))}
details pre{white-space:pre-wrap;word-break:break-word;background:#05070f;
border:1px solid var(--line);border-radius:10px;padding:10px;max-height:340px;overflow:auto}
.muted{color:var(--muted)}.small{font-size:12px}
</style></head><body>
<header><h1>zeroday</h1><div class="sub">autonomous pentest console ·
loopback only · confirmed means demonstrated impact · leads are unverified</div></header>
<nav><a href="#dashboard">dashboard</a><a href="#hunt">hunt</a><a href="#feedbox">live feed</a>
<a href="#findings">findings</a><a href="#coverage">coverage / graph</a>
<a href="#traffic">traffic</a><a href="#retest">retest</a></nav>
<main>
<section id="dashboard"><h2>DASHBOARD</h2><div id="dash" class="grid"></div>
<div id="dashnote" class="muted small"></div></section>
<section id="hunt"><h2>HUNT / RETEST / REPLAY</h2>
<div class="row"><label>target</label><input id="target" size="38" placeholder="http://127.0.0.1:5001">
<label>allow hosts</label><input id="allow" size="22" placeholder="api.example.com">
<label>focus</label><input id="focus" size="14" placeholder="injection"></div>
<div class="row"><label><input type="checkbox" id="approval"> I am authorized to test this target (approval)</label></div>
<div class="row"><button id="btn-hunt">▶ start hunt</button>
<button id="btn-retest">↻ retest confirmed</button>
<input id="replay-id" size="20" placeholder="ZD-… finding id">
<button id="btn-replay">replay finding</button>
<span id="job" class="muted"></span></div>
<div class="muted small">Actions need the console token + approval + explicit scope target. Scope never widens; one job at a time.</div></section>
<section id="feedbox"><h2>LIVE FEED</h2><div id="feed"></div></section>
<section id="findings"><h2>FINDINGS + EVIDENCE</h2>
<div class="row"><label>class</label><select id="f-class"><option value="">all</option>
<option>confirmed</option><option>lead</option><option>hardening</option></select>
<button id="btn-findings">refresh</button></div><div id="findings-body"></div></section>
<section id="coverage"><h2>COVERAGE / GRAPH</h2><div id="coverage-body"></div></section>
<section id="traffic"><h2>TRAFFIC</h2><div id="traffic-body"></div></section>
<section id="retest"><h2>RETEST LIFECYCLE</h2><div id="retest-body"></div></section>
</main>
<script>
const TOKEN=document.querySelector('meta[name="zeroday-token"]').content;
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function api(path,opts={}){const r=await fetch(path,{...opts,headers:{'X-Zeroday-Token':TOKEN,'Content-Type':'application/json',...(opts.headers||{})}});
 const data=await r.json().catch(()=>({}));if(!r.ok)throw new Error(data.error||('HTTP '+r.status));return data;}
function card(label,value,cls=''){return `<div class="card"><b>${esc(label)}</b><span class="${cls}">${esc(value)}</span></div>`}
async function loadDash(){try{const d=await api('/api/dashboard');const c=d.counts||{};
 document.getElementById('dash').innerHTML=
  card('target',d.target||'—')+card('confirmed vulns',c.confirmed??0,(c.confirmed?'bad':'ok'))+
  card('leads unverified',c.leads??0,'warn')+card('hardening',c.hardening??0)+
  card('coverage',(d.coverage?.pct??0)+'%')+card('endpoints',d.coverage?.endpoints??0)+
  card('traffic exchanges',d.traffic?.exchanges??0)+
  card('retest fixed / regressed',`${d.retest?.fixed??0} / ${d.retest?.regressed??0}`)+
  card('job',d.job?.status||'idle');
 document.getElementById('dashnote').textContent=(d.report?('report: '+d.report+' · '):'')+(d.note||'');
 if(d.target&&!document.getElementById('target').value)document.getElementById('target').value=d.target;
}catch(e){document.getElementById('dashnote').textContent=String(e)}}
async function loadFindings(){const cls=document.getElementById('f-class').value;
 const d=await api('/api/findings?limit=100'+(cls?('&classification='+encodeURIComponent(cls)):''));
 const rows=(d.findings||[]).map(f=>`<tr><td><span class="pill sev-${esc(f.severity)}">${esc(f.severity)}</span></td>
 <td>${esc(f.classification||f.confidence)}</td><td>${esc(f.title)}<div class="muted small">${esc(f.stable_id)}</div>
 <details><summary>evidence bundle</summary><pre>${esc(JSON.stringify(f.evidence_bundle||f.evidence,null,2))}</pre>
 <div class="small">quote: <code>${esc(f.evidence_quote||'')}</code> verified=${esc(f.quote_verified)}</div>
 <div class="small">poc: <code>${esc(f.poc||'')}</code></div></details></td>
 <td><code>${esc(f.endpoint)}</code></td></tr>`).join('');
 document.getElementById('findings-body').innerHTML=
  `<table><thead><tr><th>severity</th><th>class</th><th>finding</th><th>endpoint</th></tr></thead><tbody>${rows||'<tr><td colspan="4" class="muted">no findings yet — run a hunt</td></tr>'}</tbody></table>`;}
async function loadCoverage(){const d=await api('/api/graph');const c=d.coverage||{};
 const per=Object.entries(c.per_endpoint||{}).slice(0,20).map(([p,v])=>
  `<tr><td><code>${esc(p)}</code></td><td>${esc(v.tested_modules)}/${esc(v.modules)}</td>
   <td><div class="bar"><span style="width:${esc(v.pct)}%"></span></div></td><td>${esc(v.pct)}%</td></tr>`).join('');
 document.getElementById('coverage-body').innerHTML=
  `<div class="muted">asset graph: ${esc(JSON.stringify(d.nodes||{}))} · exploration: ${esc(JSON.stringify(d.exploration||{}))} · edges ${esc(d.edges??0)}</div>
   <div>coverage ${esc(c.pct??0)}% (${esc(c.cells_tested??0)}/${esc(c.cells_total??0)} cells, ${esc(c.untested_cells??0)} untested = UNKNOWN, never safe)</div>
   <table><tbody>${per}</tbody></table>`;}
async function loadTraffic(){const d=await api('/api/traffic?limit=50');
 const rows=(d.exchanges||[]).map(x=>`<tr><td>${esc(x.id)}</td><td>${esc(x.method)}</td>
 <td><code>${esc(x.url)}</code></td><td>${esc(x.status??'—')}</td><td>${esc(x.source)}</td><td>${esc(x.scope_tag)}</td></tr>`).join('');
 document.getElementById('traffic-body').innerHTML=
  `<div class="muted">${esc(d.stats?.exchanges??0)} exchange(s), secrets redacted at capture</div>
   <table><thead><tr><th>#</th><th>method</th><th>url</th><th>status</th><th>source</th><th>scope</th></tr></thead>
   <tbody>${rows||'<tr><td colspan="6" class="muted">no traffic yet — zeroday proxy / har import / browser</td></tr>'}</tbody></table>`;}
async function loadRetest(){const d=await api('/api/retest');
 const rows=(d.findings||[]).map(f=>`<tr><td><code>${esc(f.stable_id)}</code></td><td>${esc(f.title)}</td>
 <td>${esc(f.state)}</td><td>${esc(f.last_verdict||'')}</td><td>${esc(f.regressions||0)}</td></tr>`).join('');
 document.getElementById('retest-body').innerHTML=
  `<div class="muted">confirmed ${esc(d.counts?.confirmed??0)} · fixed ${esc(d.counts?.fixed??0)} · regressed ${esc(d.counts?.regressed??0)}</div>
   <table><thead><tr><th>id</th><th>finding</th><th>lifecycle</th><th>last verdict</th><th>regressions</th></tr></thead>
   <tbody>${rows||'<tr><td colspan="5" class="muted">no retest history yet</td></tr>'}</tbody></table>`;}
async function refreshAll(){for(const fn of [loadDash,loadFindings,loadCoverage,loadTraffic,loadRetest]){
 try{await fn()}catch(e){console.warn(e)}}}
function actionBody(extra={}){return {target:document.getElementById('target').value.trim(),
 approval:document.getElementById('approval').checked,...extra};}
async function startAction(kind,extra={}){const job=document.getElementById('job');
 try{const d=await api('/api/'+kind,{method:'POST',body:JSON.stringify(actionBody(extra))});
  job.textContent=kind+' job #'+d.job.id+' running…';pollJob();
 }catch(e){job.textContent=String(e.message||e)}}
async function pollJob(){try{const d=await api('/api/job');
 document.getElementById('job').textContent='job: '+d.status+(d.kind?(' ('+d.kind+')'):'')+(d.error?(' — '+d.error):'');
 if(d.status==='running'){setTimeout(pollJob,1500)}else{refreshAll()}
 }catch(e){}}
document.getElementById('btn-hunt').onclick=()=>{const allow=document.getElementById('allow').value.split(',').map(s=>s.trim()).filter(Boolean);
 const focus=document.getElementById('focus').value.trim();
 startAction('hunt',{...(allow.length?{allow_hosts:allow}:{}),...(focus?{focus}:{})});};
document.getElementById('btn-retest').onclick=()=>startAction('retest');
document.getElementById('btn-replay').onclick=()=>startAction('replay',
 {finding_id:document.getElementById('replay-id').value.trim()});
document.getElementById('btn-findings').onclick=loadFindings;
const feedEl=document.getElementById('feed');let lastSeq=0;
function addFeed(e){if(e.seq<=lastSeq)return;lastSeq=e.seq;
 const div=document.createElement('div');div.textContent=e.text;feedEl.appendChild(div);
 feedEl.scrollTop=feedEl.scrollHeight;}
try{const src=new EventSource('/api/feed/stream');
 src.onmessage=ev=>{try{addFeed(JSON.parse(ev.data))}catch(_){}};
 src.onerror=()=>{src.close();setInterval(async()=>{try{
   const d=await api('/api/feed?after='+lastSeq);(d.events||[]).forEach(addFeed);}catch(_){}},2000);};
}catch(_){}
refreshAll();setInterval(loadDash,10000);
</script></body></html>
"""


# -------------------------------------------------------------------- server

class ConsoleServer:
    """Threading HTTP server bound to loopback, token-gated."""

    def __init__(self, host: str = "127.0.0.1", port: int = DEFAULT_PORT,
                 app: ConsoleApp | None = None) -> None:
        if not is_loopback_host(host):
            raise ValueError(
                f"console bind refused: {host!r} is not loopback. The "
                "console is local-only (127.0.0.1 / ::1 / localhost) — "
                "it serves evidence and can start hunts.")
        self.app = app or ConsoleApp()
        self.host = host
        handler = _make_handler(self.app)
        bind_host = "127.0.0.1" if host == "localhost" else host
        self._httpd = ThreadingHTTPServer((bind_host, int(port)), handler)
        self._httpd.daemon_threads = True
        self.port = int(self._httpd.server_address[1])
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"http://{host}:{self.port}/?token={self.app.token}"

    def start(self) -> "ConsoleServer":
        self._thread = threading.Thread(target=self._httpd.serve_forever,
                                        kwargs={"poll_interval": 0.1},
                                        daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread:
            self._thread.join(timeout=5)

    def serve_forever(self) -> None:
        try:
            self._httpd.serve_forever(poll_interval=0.25)
        except KeyboardInterrupt:
            pass
        finally:
            self._httpd.server_close()


def _make_handler(app: ConsoleApp):
    class Handler(BaseHTTPRequestHandler):
        server_version = "zeroday-console"
        protocol_version = "HTTP/1.1"

        # ------------------------------------------------------ plumbing
        def log_message(self, *args):  # quiet; feed is the log
            pass

        def _send(self, status: int, body: bytes,
                  content_type: str = "application/json",
                  extra: dict | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                "connect-src 'self'; frame-ancestors 'none'; "
                "base-uri 'none'; form-action 'self'")
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, status: int, payload: dict,
                  extra: dict | None = None) -> None:
            self._send(status, json.dumps(payload, default=str).encode(),
                       extra=extra)

        def _host_ok(self) -> bool:
            host = (self.headers.get("Host") or "").strip()
            name = host.rsplit(":", 1)[0] if host.count(":") == 1 \
                else host
            return is_loopback_host(name)

        def _presented_token(self, query: dict) -> str | None:
            header = self.headers.get("X-Zeroday-Token")
            if header:
                return header.strip()
            auth = self.headers.get("Authorization") or ""
            if auth.lower().startswith("bearer "):
                return auth[7:].strip()
            for part in (self.headers.get("Cookie") or "").split(";"):
                if "=" in part:
                    key, value = part.strip().split("=", 1)
                    if key == _COOKIE:
                        return value
            values = query.get("token") or []
            return values[0] if values else None

        def _authed(self, query: dict) -> bool:
            return app.token_ok(self._presented_token(query))

        # ---------------------------------------------------------- GET
        def do_GET(self):  # noqa: N802 (stdlib handler name)
            parts = urlsplit(self.path)
            path = parts.path.rstrip("/") or "/"
            query = {k: v[0] for k, v in parse_qs(parts.query).items()}
            if path == "/healthz":
                return self._json(200, {"ok": True,
                                        "service": "zeroday-console"})
            if not self._host_ok():
                return self._json(403, {"error": "non-loopback Host "
                                                 "header refused"})
            # ?token= exchange: set cookie, redirect token out of URL.
            if query.get("token") and app.token_ok(query["token"]) \
                    and path == "/":
                return self._send(
                    302, b"", extra={
                        "Location": "/",
                        "Set-Cookie": f"{_COOKIE}={app.token}; HttpOnly; "
                                      "SameSite=Strict; Path=/"})
            if not self._authed({k: [v] for k, v in query.items()}):
                return self._json(
                    401, {"error": "console token required (use the URL "
                                   "printed by `zeroday console`)"})
            if path == "/":
                return self._send(200, render_page(app.token).encode(),
                                  "text/html; charset=utf-8")
            if path == "/api/dashboard":
                return self._json(200, app.dashboard())
            if path == "/api/findings":
                return self._json(200, app.findings(query))
            if path.startswith("/api/findings/"):
                status, payload = app.finding_detail(
                    path.rsplit("/", 1)[1])
                return self._json(status, payload)
            if path in ("/api/coverage", "/api/graph", "/api/traffic"):
                args: dict = {}
                if query.get("target"):
                    args["target"] = query["target"]
                if path == "/api/traffic":
                    args = {"limit": _qint(query, "limit", 50, 1, 500)}
                    for key in ("host", "source"):
                        if query.get(key):
                            args[key] = query[key]
                payload = app._tool_payload(path.rsplit("/", 1)[1], args)
                return self._json(400 if "error" in payload else 200,
                                  payload)
            if path == "/api/retest":
                return self._json(200, app.retest_status())
            if path == "/api/job":
                return self._json(200, app.job_status())
            if path == "/api/feed":
                after = _qint(query, "after", 0, 0, 10 ** 9)
                return self._json(200, {"events": app.feed.since(after),
                                        "latest": app.feed.latest()})
            if path == "/api/feed/stream":
                return self._sse(_qint(query, "after", 0, 0, 10 ** 9))
            return self._json(404, {"error": f"no such route {path}"})

        def _sse(self, after: int) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            try:
                while True:
                    events = app.feed.wait_since(after, timeout=15.0)
                    if not events:
                        self.wfile.write(b": heartbeat\n\n")
                        self.wfile.flush()
                        continue
                    for event in events:
                        after = event["seq"]
                        self.wfile.write(
                            f"id: {event['seq']}\n"
                            f"data: {json.dumps(event)}\n\n".encode())
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass  # client went away; feed keeps buffering

        # --------------------------------------------------------- POST
        def do_POST(self):  # noqa: N802
            parts = urlsplit(self.path)
            path = parts.path.rstrip("/") or "/"
            if not self._host_ok():
                return self._json(403, {"error": "non-loopback Host "
                                                 "header refused"})
            # Non-read actions: token in the custom header only
            # (cookie/query tokens do not authorize actions — CSRF).
            if not app.token_ok(
                    (self.headers.get("X-Zeroday-Token") or "").strip()):
                return self._json(401, {"error": "action requires the "
                                                 "X-Zeroday-Token header"})
            kind = path.removeprefix("/api/")
            if path not in ("/api/hunt", "/api/retest", "/api/replay"):
                return self._json(404, {"error": f"no such action {path}"})
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length <= 0 or length > _MAX_BODY:
                return self._json(400, {"error": "JSON body required "
                                                 f"(max {_MAX_BODY} bytes)"})
            try:
                args = json.loads(self.rfile.read(length))
            except ValueError:
                return self._json(400, {"error": "body must be JSON"})
            if not isinstance(args, dict):
                return self._json(400, {"error": "body must be a JSON "
                                                 "object"})
            status, payload = app.start_job(kind, args)
            return self._json(status, payload)

    return Handler


def main(argv: list[str] | None = None) -> int:
    import argparse
    import os
    ap = argparse.ArgumentParser(
        prog="zeroday console",
        description="Local web console (loopback only): dashboard, "
                    "live feed, findings+evidence, coverage/graph, "
                    "traffic, retest. Token auth; actions need "
                    "approval + scope target.")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT,
                    help=f"loopback port (default {DEFAULT_PORT}; "
                         "0 = ephemeral)")
    ap.add_argument("--host", default="127.0.0.1",
                    help="bind host — loopback only "
                         "(127.0.0.1/::1/localhost); anything else "
                         "is refused")
    ap.add_argument("--graph-db", metavar="PATH")
    ap.add_argument("--traffic-db", metavar="PATH")
    ap.add_argument("--report", metavar="PATH",
                    help="hunt report to show (default: newest nearby)")
    ap.add_argument("--out", "-o", default="./reports/console",
                    help="where console-started hunt reports go")
    args = ap.parse_args(argv)
    ctx = McpContext(graph_db=args.graph_db, traffic_db=args.traffic_db,
                     report=args.report, out_dir=args.out)
    app = ConsoleApp(ctx, token=os.environ.get("ZERODAY_CONSOLE_TOKEN")
                     or None)
    try:
        server = ConsoleServer(host=args.host, port=args.port, app=app)
    except (ValueError, OSError) as e:
        print(f"[!] console: {e}")
        return 2
    print("[*] zeroday console (loopback only) — open this URL:")
    print(f"    {server.url}")
    print("    token is required for reads and actions; actions also "
          "need approval + scope target. Ctrl+C stops.")
    server.serve_forever()
    print("\n[*] console stopped")
    return 0
