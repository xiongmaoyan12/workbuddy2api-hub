# -*- coding: utf-8 -*-
"""Qoder 侧车：把 Qoder（国内版 qoder.com.cn / 国际版 qoder.sh）包装成
OpenAI 兼容的 /v1/chat/completions，供主网关当「鸡蛋池」使用。

设计原则：
  * 不碰主网关进程；本进程崩了只影响命中 qoder-* 的请求。
  * 凭证存在 accounts/qoder-auth.json（与主网关同目录，方便备份）。
  * 只做三件事：导入 PAT、列模型、转发聊天（含流式）。

启动：
  python qoder_sidecar.py --port 8791
接口：
  GET  /health              自检
  GET  /admin/status        登录状态 / 过期时间
  POST /admin/pat           {"pat":"pt-..."} 导入个人访问令牌
  GET  /v1/models           模型清单（OpenAI 形状）
  POST /v1/chat/completions 聊天（stream 支持）
"""
import argparse
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import wb_qoder          # noqa: E402
import wb_qoder_chat     # noqa: E402

ACCOUNTS_DIR = os.path.join(HERE, "accounts")
AUTH_PATH = os.path.join(ACCOUNTS_DIR, "qoder-auth.json")
MIRROR_PATH = os.path.join(os.path.expanduser("~"), "AppData", "Local", "QoderSidecar", "auth.json")
DEFAULT_REALM = os.environ.get("QODER_REALM", "cn")
REFRESH_MARGIN_SECONDS = 180

_LOCK = threading.RLock()


# --------------------------------------------------------------------------- 凭证
def _read_json(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        return None
    if not isinstance(data, dict) or not data.get("accessToken"):
        return None
    return data


def load_auth():
    """主路径优先，丢了就读镜像；从镜像恢复时顺手补回主路径。"""
    data = _read_json(AUTH_PATH)
    if data:
        return data
    data = _read_json(MIRROR_PATH)
    if data:
        try:
            save_auth(data)
        except Exception:
            pass
        return data
    return None


def _write_json(path, cred):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(cred, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass


def save_auth(cred):
    """写两份：accounts 里一份（跟其他账号放一起），用户目录里一份镜像（防被清）。"""
    _write_json(AUTH_PATH, cred)
    try:
        _write_json(MIRROR_PATH, cred)
    except Exception:
        pass


def auth_expired(cred):
    try:
        return float(cred.get("expiresAt") or 0) - REFRESH_MARGIN_SECONDS < time.time()
    except Exception:
        return False


def ensure_auth():
    """拿一份可用的凭证；快过期就先刷新。"""
    with _LOCK:
        cred = load_auth()
        if not cred:
            return None, "还没有导入 Qoder 凭证（POST /admin/pat）"
        if not auth_expired(cred):
            return cred, ""
        try:
            refreshed = wb_qoder.refresh_credential(
                cred.get("realm") or DEFAULT_REALM,
                cred.get("qoderAuth") or {},
                cred.get("refreshToken") or "",
                access_token=cred.get("accessToken") or "",
            )
        except Exception as exc:
            return cred, "刷新失败（先用旧 token 试）：%s" % exc
        if isinstance(refreshed, dict) and refreshed.get("accessToken"):
            for key in ("accessToken", "refreshToken", "expiresAt", "qoderAuth"):
                if refreshed.get(key) is not None:
                    cred[key] = refreshed[key]
            save_auth(cred)
            return cred, ""
        return cred, "刷新返回异常，沿用旧 token"


def identity_of(cred):
    auth = cred.get("qoderAuth") or {}
    return {
        "user_id": str(auth.get("userId") or cred.get("uid") or "qoder-user"),
        "access_token": str(cred.get("accessToken") or ""),
        "name": str(auth.get("name") or cred.get("nickname") or ""),
        "email": str(auth.get("email") or cred.get("email") or ""),
        "machineId": str(auth.get("machineId") or ""),
        "realm": str(cred.get("realm") or DEFAULT_REALM),
    }


# --------------------------------------------------------------------------- 模型
def model_rows(cred):
    realm = cred.get("realm") or DEFAULT_REALM
    ident = identity_of(cred)
    models = []
    try:
        models, _source = wb_qoder.available_models(
            realm, access_token=ident["access_token"],
            auth=cred.get("qoderAuth") or {}, data_dir=HERE)
    except Exception:
        models = []
    if not models:
        models = wb_qoder.static_models(realm)
    rows = []
    for m in models:
        mid = m.get("id") if isinstance(m, dict) else None
        if not mid:
            continue
        rows.append({
            "id": mid, "object": "model", "owned_by": "qoder",
            "name": (m.get("name") or mid),
            "reasoning": bool(m.get("reasoning")),
            "context_window": m.get("context_window") or 1000000,
        })
    return rows


# --------------------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "qoder-sidecar/0.1"

    # ---- 工具
    def _json(self, code, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _err(self, code, msg, etype="invalid_request_error"):
        self._json(code, {"error": {"message": msg, "type": etype, "code": code}})

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b"{}"
        try:
            return json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            return None

    def log_message(self, fmt, *args):
        sys.stderr.write("[%s] %s\n" % (time.strftime("%H:%M:%S"), fmt % args))

    # ---- GET
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/health":
            return self._json(200, {"ok": True, "port": self.server.server_address[1]})
        if path == "/admin/status":
            cred, note = ensure_auth()
            if not cred:
                return self._json(200, {"logged_in": False, "note": note})
            ident = identity_of(cred)
            return self._json(200, {
                "logged_in": True,
                "uid": ident["user_id"], "name": ident["name"], "email": ident["email"],
                "realm": ident["realm"],
                "expires_at": cred.get("expiresAt"),
                "expires_in_seconds": int(float(cred.get("expiresAt") or 0) - time.time()),
                "note": note,
            })
        if path in ("/v1/models", "/models"):
            cred, note = ensure_auth()
            if not cred:
                return self._err(401, "Qoder 未登录：%s" % note, "authentication_error")
            rows = model_rows(cred)
            return self._json(200, {"object": "list", "data": rows})
        return self._err(404, "not found")

    # ---- POST
    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path == "/admin/pat":
            payload = self._body()
            if payload is None:
                return self._err(400, "body 不是合法 JSON")
            pat = str(payload.get("pat") or "").strip()
            if not pat.startswith(wb_qoder.PAT_PREFIX):
                return self._err(400, "PAT 应以 %s 开头" % wb_qoder.PAT_PREFIX)
            realm = str(payload.get("realm") or DEFAULT_REALM)
            try:
                cred = wb_qoder.credential_from_pat(pat, realm, data_dir=HERE)
            except Exception as exc:
                return self._err(400, "PAT 兑换失败：%s" % exc)
            with _LOCK:
                save_auth(cred)
            return self._json(200, {
                "ok": True, "uid": cred.get("uid"), "email": cred.get("email"),
                "realm": cred.get("realm"), "expires_at": cred.get("expiresAt"),
            })
        if path in ("/v1/chat/completions", "/chat/completions"):
            return self._chat()
        return self._err(404, "not found")

    # ---- 聊天
    def _chat(self):
        req = self._body()
        if req is None:
            return self._err(400, "body 不是合法 JSON")
        cred, note = ensure_auth()
        if not cred:
            return self._err(401, "Qoder 未登录：%s" % note, "authentication_error")
        model = str(req.get("model") or "")
        realm = cred.get("realm") or DEFAULT_REALM
        ident = identity_of(cred)
        try:
            resolved = wb_qoder_chat.resolve_model_config(
                realm, model, access_token=ident["access_token"],
                auth=cred.get("qoderAuth") or {}, data_dir=HERE)
        except Exception as exc:
            return self._err(502, "解析模型失败：%s" % exc, "server_error")
        if not resolved:
            return self._err(404, "Qoder 没有这个模型：%s" % model, "invalid_request_error")
        try:
            built = wb_qoder_chat.build_chat_request(
                req, resolved, ident, session_id=req.get("session_id"), data_dir=HERE)
        except Exception as exc:
            return self._err(400, "构造请求失败：%s" % exc)
        want_stream = bool(req.get("stream"))
        try:
            http_req = urllib.request.Request(
                built["url"], data=built["body"], method="POST",
                headers=built["headers"])
            resp = urllib.request.urlopen(http_req, timeout=600)
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", "replace")[:300]
            except Exception:
                pass
            return self._err(exc.code if exc.code >= 400 else 502,
                             "Qoder 上游 HTTP %s %s" % (exc.code, detail), "server_error")
        except Exception as exc:
            return self._err(502, "连不上 Qoder：%s" % exc, "server_error")

        if not want_stream:
            return self._aggregate(resp, model)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        try:
            for chunk in wb_qoder_chat.iter_openai_chunks(resp, model):
                self.wfile.write(("data: " + json.dumps(chunk, ensure_ascii=False) + "\n\n")
                                 .encode("utf-8"))
                self.wfile.flush()
            self.wfile.write(b"data: [DONE]\n\n")
            self.wfile.flush()
        except Exception as exc:
            try:
                self.wfile.write(("data: " + json.dumps(
                    {"error": {"message": str(exc), "type": "server_error"}},
                    ensure_ascii=False) + "\n\n").encode("utf-8"))
            except Exception:
                pass
        finally:
            try:
                resp.close()
            except Exception:
                pass

    def _aggregate(self, resp, model):
        text, reasoning, finish = [], [], "stop"
        usage = None
        try:
            for chunk in wb_qoder_chat.iter_openai_chunks(resp, model):
                if isinstance(chunk, dict):
                    if chunk.get("usage"):
                        usage = chunk["usage"]
                    for ch in chunk.get("choices") or []:
                        delta = ch.get("delta") or {}
                        if delta.get("content"):
                            text.append(delta["content"])
                        if delta.get("reasoning_content"):
                            reasoning.append(delta["reasoning_content"])
                        if ch.get("finish_reason"):
                            finish = ch["finish_reason"]
        except Exception as exc:
            return self._err(502, "解析上游流失败：%s" % exc, "server_error")
        finally:
            try:
                resp.close()
            except Exception:
                pass
        message = {"role": "assistant", "content": "".join(text)}
        if reasoning:
            message["reasoning_content"] = "".join(reasoning)
        return self._json(200, {
            "id": "chatcmpl-qoder", "object": "chat.completion",
            "created": int(time.time()), "model": model,
            "choices": [{"index": 0, "message": message, "finish_reason": finish}],
            "usage": usage or {},
        })


def main():
    global DEFAULT_REALM
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8791)
    ap.add_argument("--realm", default=DEFAULT_REALM)
    args = ap.parse_args()
    DEFAULT_REALM = args.realm
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print("qoder sidecar on http://127.0.0.1:%d (realm=%s)" % (args.port, DEFAULT_REALM))
    srv.serve_forever()


if __name__ == "__main__":
    main()
