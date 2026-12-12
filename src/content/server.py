"""Publish the vault views: one page, one JSON API, no shell."""

from __future__ import annotations

import hmac
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import __version__, views

PAGE = """<!doctype html><html lang="pl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Content — skarbiec jako treść</title>
<style>
:root{--bg:#0b0f14;--panel:#121923;--line:#1f2a37;--tx:#e6edf3;--dim:#8b98a5;--ok:#3fb950;--warn:#d29922;--bad:#f85149;--acc:#58a6ff}
body{margin:0;background:var(--bg);color:var(--tx);font:13px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
header{padding:14px 18px;border-bottom:1px solid var(--line);display:flex;gap:12px;align-items:center;flex-wrap:wrap}
h1{font-size:16px;margin:0}
.badge{border:1px solid var(--line);border-radius:999px;padding:1px 9px;font-size:11px;color:var(--dim)}
.badge.ok{color:var(--ok);border-color:var(--ok)}.badge.bad{color:var(--bad);border-color:var(--bad)}
main{padding:14px 18px 40px;display:grid;grid-template-columns:260px 1fr;gap:16px;align-items:start}
nav{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:8px}
nav button{display:block;width:100%;text-align:left;background:none;border:0;color:var(--tx);padding:7px 9px;border-radius:7px;cursor:pointer;font-size:12px}
nav button:hover{background:#0f1620}nav button.on{background:#0f1620;color:var(--acc)}
nav .meta{color:var(--dim);font-size:11px;padding:4px 9px}
pre{margin:0;background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px;overflow:auto;max-height:75vh;font:12px/1.5 ui-monospace,monospace}
.head{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:10px}
</style></head><body>
<header><h1>Content — skarbiec jako treść</h1><span class="badge" id="cli">…</span><span class="badge" id="status">…</span>
<span class="meta">tylko odczyt · allowlista komend lockerless · bez dowolnego shella</span></header>
<main><nav id="nav"></nav><section><div class="head"><b id="title">wybierz widok</b><span class="badge" id="timing"></span>
<button onclick="load()" style="margin-left:auto;background:#161b22;color:var(--tx);border:1px solid var(--line);border-radius:7px;padding:5px 11px;cursor:pointer">Odśwież</button></div>
<pre id="out">…</pre></section></main>
<script>
const esc=s=>String(s??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
let CATALOG=null,CURRENT=null;
async function boot(){const r=await fetch('/api/commands',{cache:'no-store'});CATALOG=await r.json();
  document.getElementById('cli').textContent=CATALOG.cli.available?('CLI: '+CATALOG.cli.resolved):'CLI: brak';
  document.getElementById('cli').className='badge '+(CATALOG.cli.available?'ok':'bad');
  document.getElementById('nav').innerHTML=CATALOG.commands.map(c=>`<button data-name="${esc(c.name)}" title="${esc(c.argv.join(' '))}">${esc(c.title)}<div class="meta">lockerless ${esc(c.argv.join(' '))}</div></button>`).join('');
  document.querySelectorAll('#nav button').forEach(b=>b.onclick=()=>show(b.dataset.name));
  show(CATALOG.commands[0].name)}
async function show(name){CURRENT=name;
  document.querySelectorAll('#nav button').forEach(b=>b.classList.toggle('on',b.dataset.name===name));
  const r=await fetch('/api/run/'+encodeURIComponent(name),{cache:'no-store'});const j=await r.json();
  document.getElementById('title').textContent=j.title||name;
  document.getElementById('timing').textContent=(j.durationMs!=null?j.durationMs+' ms':'')+(j.ok?'':' · '+(j.code||'błąd'));
  document.getElementById('timing').className='badge '+(j.ok?'ok':'bad');
  const body=j.json!=null?JSON.stringify(j.json,null,2):(j.stdout||j.stderr||j.error||'');
  document.getElementById('out').textContent=body}
async function load(){if(CURRENT)await show(CURRENT)}
boot();setInterval(load,30000);
</script></body></html>"""

PORT = int(os.environ.get("CONTENT_PORT", "18882"))
BIND = os.environ.get("CONTENT_BIND", "127.0.0.1")
ALLOW_LAN = os.environ.get("CONTENT_ALLOW_LAN", "0") == "1"
#: LAN access without a token would publish the vault to the whole network, so the
#: token is the second key: CONTENT_ALLOW_LAN=1 alone still refuses a remote client.
TOKEN = os.environ.get("CONTENT_TOKEN", "")
TOKEN_HEADER = "X-Content-Token"
LAN_PREFIXES = ("192.168.", "10.", "172.", "100.")
STATE_DIR = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state")) / "content"
AUDIT_PATH = STATE_DIR / "audit.jsonl"
AUDIT_MAX_BYTES = int(os.environ.get("CONTENT_AUDIT_MAX_BYTES", str(4 * 1024 * 1024)))
_AUDIT_LOCK = threading.Lock()


def is_loopback(host: str) -> bool:
    return host.startswith("127.") or host in {"::1", "::ffff:127.0.0.1"}


def is_lan(host: str) -> bool:
    return host.startswith(LAN_PREFIXES)


def decide_access(client_ip: str, token_header: str | None, *, allow_lan: bool | None = None,
                  token: str | None = None) -> tuple[bool, str | None, str]:
    """Who may read the vault: loopback always, a LAN client only with the token.

    Returns ``(allowed, code, reason)`` so the caller can answer with a governed code
    instead of a bare 403.
    """
    allow_lan = ALLOW_LAN if allow_lan is None else allow_lan
    token = TOKEN if token is None else token
    if is_loopback(client_ip):
        return True, None, "loopback"
    if not is_lan(client_ip):
        return False, "CONTENT-ACCESS-001", "widoki skarbca tylko z hosta (CONTENT_ALLOW_LAN=1, aby otworzyć)"
    if not allow_lan:
        return False, "CONTENT-ACCESS-001", "widoki skarbca tylko z hosta (CONTENT_ALLOW_LAN=1, aby otworzyć)"
    if not token:
        return False, "CONTENT-ACCESS-002", ("CONTENT_ALLOW_LAN wymaga CONTENT_TOKEN — bez tokenu "
                                             "żądanie z LAN jest odrzucane")
    if not hmac.compare_digest(str(token_header or ""), str(token)):
        return False, "CONTENT-ACCESS-003", "brak lub zły nagłówek %s" % TOKEN_HEADER
    return True, None, "lan+token"


def _rotate_audit() -> None:
    try:
        if AUDIT_PATH.stat().st_size > AUDIT_MAX_BYTES:
            AUDIT_PATH.replace(AUDIT_PATH.with_suffix(".jsonl.1"))
    except OSError:
        return


def audit(event: dict) -> None:
    """Append one access record; a read of the vault must leave a trace."""
    record = {"at": time.strftime("%Y-%m-%dT%H:%M:%S"), **event}
    line = json.dumps(record, ensure_ascii=False)
    with _AUDIT_LOCK:
        try:
            AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)
            _rotate_audit()
            with AUDIT_PATH.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError:
            return


def audit_tail(limit: int = 50) -> list[dict]:
    try:
        lines = AUDIT_PATH.read_text(encoding="utf-8").splitlines()[-max(1, limit):]
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out

_CACHE: dict[str, tuple[float, dict]] = {}
CACHE_SECONDS = float(os.environ.get("CONTENT_CACHE_SECONDS", "20"))


def view(name: str, *, fresh: bool = False) -> dict:
    """Cached view: the vault CLI is cheap but not free, and the page polls."""
    import time

    cached = _CACHE.get(name)
    if cached and not fresh and time.time() - cached[0] < CACHE_SECONDS:
        return {**cached[1], "cached": True}
    result = views.run(name)
    result["cached"] = False
    if result.get("ok"):
        _CACHE[name] = (time.time(), result)
    return result


class Handler(BaseHTTPRequestHandler):
    server_version = "Content/" + __version__

    def log_message(self, fmt, *args):  # keep the journal quiet
        return

    def _send(self, status: int, content_type: str, body: str) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            return

    def _access(self) -> tuple[bool, str | None, str]:
        """Loopback always, LAN only with both CONTENT_ALLOW_LAN and the token."""
        return decide_access(self.client_address[0], self.headers.get(TOKEN_HEADER))

    def _denied(self, code: str | None, reason: str) -> None:
        audit({"kind": "denied", "view": self.path.split("?")[0], "client": self.client_address[0],
               "code": code or "CONTENT-ACCESS-001", "reason": reason})
        self._send(403, "application/json",
                   json.dumps({"ok": False, "code": code or "CONTENT-ACCESS-001", "error": reason}))

    def do_GET(self):  # noqa: N802 - http.server API
        if self.path.startswith("/healthz"):
            self._send(200, "text/plain", "ok\n")
            return
        allowed, code, reason = self._access()
        if not allowed:
            self._denied(code, reason)
            return
        if self.path.startswith("/api/commands"):
            body = views.catalog()
            body["access"] = {"allowLan": ALLOW_LAN, "tokenRequired": True,
                              "tokenConfigured": bool(TOKEN), "header": TOKEN_HEADER,
                              "auditPath": str(AUDIT_PATH)}
            self._send(200, "application/json", json.dumps(body, ensure_ascii=False))
            return
        if self.path.startswith("/api/audit"):
            limit = 50
            if "limit=" in self.path:
                try:
                    limit = max(1, min(int(self.path.split("limit=", 1)[1].split("&")[0]), 500))
                except ValueError:
                    limit = 50
            self._send(200, "application/json", json.dumps(
                {"schema": "wellmanifest.content/audit/v1", "path": str(AUDIT_PATH),
                 "items": audit_tail(limit)}, ensure_ascii=False))
            return
        if self.path.startswith("/api/run/"):
            name = self.path.split("/api/run/", 1)[1].split("?")[0].strip("/")
            fresh = "fresh=1" in self.path
            result = view(name, fresh=fresh)
            status = 200 if result.get("ok") else (404 if result.get("code") == "CONTENT-UNKNOWN-001" else 503)
            audit({"kind": "view", "view": name, "client": self.client_address[0],
                   "access": reason, "status": status, "ok": bool(result.get("ok")),
                   "cached": bool(result.get("cached")), "sensitive": name in views.SENSITIVE})
            self._send(status, "application/json", json.dumps(result, ensure_ascii=False))
            return
        if self.path in {"/favicon.ico"}:
            self._send(204, "image/x-icon", "")
            return
        if self.path in {"/", "/index.html"}:
            self._send(200, "text/html; charset=utf-8", PAGE)
            return
        self._send(404, "application/json", json.dumps({"error": "not_found", "path": self.path}))


def serve(host: str | None = None, port: int | None = None) -> None:
    bind, listen = host or BIND, port or PORT
    httpd = ThreadingHTTPServer((bind, listen), Handler)
    print("content on http://%s:%d/ (lan=%s)" % (bind, listen, "on" if ALLOW_LAN else "off"), flush=True)
    httpd.serve_forever()
