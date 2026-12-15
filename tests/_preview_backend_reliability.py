#!/usr/bin/env python3
"""Loopback HTTP smoke of real auth handlers using temporary synthetic data.

Does not call wb_proxy.main(), load any account, start a scheduler, or permit
outbound connections/subprocesses. Test-control endpoints only mutate this
process's TemporaryDirectory; no installed settings or logs are accessed.
"""
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import urllib.request
from http.server import ThreadingHTTPServer

ROOT = Path(__file__).resolve().parents[1]
_TEMP = tempfile.TemporaryDirectory(prefix="wb-reliability-preview-")
ACCOUNTS = Path(_TEMP.name) / "accounts"
ACCOUNTS.mkdir()
os.environ["ACCOUNTS_DIR"] = str(ACCOUNTS)
os.environ["WB_PROXY_USAGE_DIR"] = str(Path(_TEMP.name) / "usage")
os.environ["WB_PROXY_CATALOG_DIR"] = str(Path(_TEMP.name) / "catalog")
sys.path.insert(0, str(ROOT))
import wb_proxy as P

SETTINGS = ACCOUNTS / "settings.json"
VALID = json.dumps({"api_key_set": True, "api_key": "synthetic-preview-only"}).encode()
BROKEN = b'{ synthetic corrupted settings'
SETTINGS.write_bytes(VALID)
P.API_KEY = "synthetic-preview-only"
P.CURRENT_REALM = "intl"
P.POOL = None
P.log = lambda *a, **k: None
P.wb_modelsdev.refresh_async = lambda *a, **k: None
P.model_entry = lambda mid, meta, realm=None: {
    "id": mid, "object": "model", "credits": meta["credits"]}
# Only catalogue transport is stubbed: real /v1/models authentication and
# catalogue merging/price provenance remain in the handler's call chain.
P.fetch_remote_product_config = lambda realm: (
    ["synthetic-model"], {"synthetic-model": {"credits": "x0.00"}})
P.read_cached_remote_catalog = lambda realm: None
P.read_product_config_models = lambda realm=None: []
P.INTL_UI_ORDER = ["synthetic-model"]
P.wb_catalog.STATIC_INTL_MODELS = [{"id": "synthetic-model", "credits": "x1.00"}]


def forbidden(*args, **kwargs):
    raise RuntimeError("Outbound connections and processes are disabled in this smoke server")


urllib.request.urlopen = forbidden
subprocess.Popen = forbidden
CONTROL_LOCK = threading.Lock()

PAGE = b'''<!doctype html><meta charset="utf-8"><title>Offline backend reliability smoke</title>
<style>body{font:16px system-ui;max-width:900px;margin:40px auto;padding:0 20px}li{margin:12px 0}button{padding:10px 18px}.pass{color:#176037}.fail{color:#a32222}</style>
<h1>Offline backend reliability smoke</h1>
<p>Real HTTP handlers. Temporary synthetic settings only. No account loads, production tasks, or outbound requests.</p>
<button id="run">Run HTTP checks</button><h2 id="result">Not run</h2><ol id="checks"></ol>
<script>
document.getElementById('run').onclick=async()=>{
const list=document.getElementById('checks');list.textContent='';let passed=0,total=0;let token='';
const check=(name,ok)=>{total++;if(ok)passed++;const li=document.createElement('li');li.className=ok?'pass':'fail';li.textContent=(ok?'PASS: ':'FAIL: ')+name;list.append(li)};
const call=async(path,options={})=>{const r=await fetch(path,{...options,headers:{'Content-Type':'application/json',...(options.headers||{})}});return {status:r.status,body:await r.json()}};
const key={'Authorization':'Bearer synthetic-preview-only'};
try{
await call('/__test__/repair',{method:'POST',body:'{}'});
let r=await call('/panel/login',{method:'POST',body:JSON.stringify({password:'admin'})});token=r.body.token||'';check('Valid temporary settings permit panel login',r.status===200&&!!token);
r=await call('/v1/models',{headers:key});check('Authenticated model listing uses live zero-price metadata',r.status===200&&r.body.data.length===1&&r.body.data[0].credits==='x0.00');
await call('/__test__/corrupt',{method:'POST',headers:{'X-Panel-Token':token},body:'{}'});
r=await call('/panel/login',{method:'POST',body:JSON.stringify({password:'admin'})});check('Corrupt settings reject default password with HTTP 503',r.status===503);
r=await call('/v1/models',{headers:key});check('Corrupt settings reject API-key access with HTTP 503',r.status===503);
r=await call('/settings',{headers:{'X-Panel-Token':token}});check('Existing panel session cannot bypass corrupt settings',r.status===503);
r=await call('/settings/save',{method:'POST',headers:{'X-Panel-Token':token},body:'{"synthetic":true}'});check('Management writes are refused with HTTP 503',r.status===503);
r=await call('/__test__/state');check('Corrupt original is unchanged and backup exists',r.body.preserved&&r.body.backup);
await call('/__test__/repair',{method:'POST',body:'{}'});
r=await call('/v1/models',{headers:key});check('Model listing recovers after temporary settings are repaired',r.status===200);
}catch(e){check('No unexpected HTTP smoke error: '+e.message,false)}finally{
await call('/__test__/repair',{method:'POST',body:'{}'});document.getElementById('result').textContent=passed+'/'+total+' passed';document.body.dataset.result=passed===total?'pass':'fail';
}};
</script>'''


class Handler(P.Handler):
    def log_message(self, *args):
        pass

    def _local(self):
        host = self.headers.get("Host", "")
        port = self.server.server_port
        origin = self.headers.get("Origin")
        return (self.client_address[0] == "127.0.0.1"
                and host in ("localhost:%d" % port, "127.0.0.1:%d" % port)
                and (not origin or origin == "http://" + host)
                and self.headers.get("Sec-Fetch-Site") != "cross-site")

    def do_GET(self):
        if not self._local():
            return self._json(403, {"error": "loopback only"})
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(PAGE)))
            self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'")
            self.end_headers()
            self.wfile.write(PAGE)
            return
        if self.path == "/__test__/state":
            with CONTROL_LOCK:
                state = {"preserved": SETTINGS.read_bytes() == BROKEN,
                         "backup": bool(list(ACCOUNTS.glob("settings.json.corrupt-*")))}
            return self._json(200, state)
        if self.path not in ("/v1/models", "/settings"):
            return self._json(404, {"error": "not a smoke endpoint"})
        return super().do_GET()

    def do_POST(self):
        if not self._local():
            return self._json(403, {"error": "loopback only"})
        if self.path in ("/__test__/repair", "/__test__/corrupt"):
            if self.headers.get("Transfer-Encoding"):
                return self._json(400, {"error": "invalid framing"})
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 <= size <= 1024:
                return self._json(413, {"error": "small synthetic body only"})
            self.rfile.read(size)
            if self.path.endswith("corrupt") and not P.PANEL.valid(self._panel_token()):
                return self._json(403, {"error": "synthetic session required"})
            with CONTROL_LOCK:
                SETTINGS.write_bytes(BROKEN if self.path.endswith("corrupt") else VALID)
            return self._json(200, {"ok": True})
        if self.path not in ("/panel/login", "/settings/save"):
            return self._json(404, {"error": "not a smoke endpoint"})
        return super().do_POST()


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=18796)
    args = parser.parse_args()
    with Server(("127.0.0.1", args.port), Handler) as server:
        print("Offline reliability HTTP smoke: loopback only, temporary data, no production entrypoint", flush=True)
        original_connect = socket.socket.connect
        local_connect = lambda self, address: (
            original_connect(self, address)
            if isinstance(address, tuple) and address and address[0] in ("127.0.0.1", "localhost", "::1")
            else forbidden("connect", address))
        socket.socket.connect = local_connect
        try:
            server.serve_forever()
        finally:
            _TEMP.cleanup()


if __name__ == "__main__":
    main()
