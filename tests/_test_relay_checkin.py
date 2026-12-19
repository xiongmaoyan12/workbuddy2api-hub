# -*- coding: utf-8 -*-
"""外部中转站自动签到子系统 + 调度器容错 + 流式零字节自愈回归测试。

纯本机回环 mock，零公网依赖、零真实凭据。
Run: python tests/_test_relay_checkin.py
"""
import base64
import email
import http.client
import io
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from _isolated_dirs import isolated_data_dirs  # noqa: E402

_TMP = isolated_data_dirs("wb-relay-checkin-")
ACCOUNTS = os.environ["ACCOUNTS_DIR"]

import wb_egg_pools  # noqa: E402
import wb_proxy as proxy  # noqa: E402
import wb_relay_checkin as rc  # noqa: E402
import wb_scheduler  # noqa: E402
import wb_settings  # noqa: E402


def make_jwt(exp_offset=86400):
    def seg(obj):
        return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")
    return seg({"alg": "HS256", "typ": "JWT"}) + "." + seg({"uid": 1, "exp": int(time.time()) + exp_offset}) + ".sig"


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class MockRelayState:
    def __init__(self):
        self.reset()

    def reset(self):
        self.valid_token = make_jwt(86400)
        self.stale_token = make_jwt(-60)
        self.refresh_token = "rt_demo_initial_123456"
        self.rotated_refresh = "rt_demo_rotated_999999"
        self.refreshed_calls = 0
        self.redeem_done = False
        self.user_ci_done = False
        self.custom_ci_done = False
        self.perks_done = False
        self.newapi_done = False
        self.session_done = False
        self.session_mode = False
        self.session_cookie = "sid=demo_http_only_cookie_777"
        self.session_quota = 1338.45
        self.balance = 100.0
        self.cf_mode = False
        self.next_reset_iso = "2099-01-01T12:00:00+08:00"
        self.calls = []


MOCK = MockRelayState()


class MockRelayHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj=None, raw=None, headers=None):
        body = raw if raw is not None else json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8" if raw is None else "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            return json.loads(raw.decode("utf-8")) if raw else {}
        except Exception:
            return {}

    def _auth_ok(self):
        return (self.headers.get("Authorization") or "") == ("Bearer " + MOCK.valid_token)

    def do_GET(self):
        path = self.path.split("?")[0]
        MOCK.calls.append(("GET", path))
        if MOCK.cf_mode:
            return self._send(403, raw=b"<html><title>Just a moment...</title></html>", headers={"cf-mitigated": "challenge"})
        if MOCK.session_mode:
            if path == "/":
                return self._send(200, raw=b"<!doctype html><title>DemoConsole \xe2\x80\x94 API</title>")
            if path == "/api/config":
                return self._send(200, {"ok": True, "levels": [{"level": 1}], "captcha": {"required": True}})
            if path == "/api/me":
                if (self.headers.get("Cookie") or "") != MOCK.session_cookie:
                    return self._send(200, {"ok": True, "user": None})
                return self._send(200, {
                    "ok": True,
                    "user": {
                        "username": "tester",
                        "level": 1,
                        "trustScore": 120,
                        "quota": MOCK.session_quota,
                        "quotaAvailable": MOCK.session_quota,
                        "status": "ACTIVE",
                    },
                    "checkin": {
                        "reward": 100,
                        "checkedInToday": MOCK.session_done,
                        "streak": 2 if MOCK.session_done else 1,
                        "trustReward": 0,
                    },
                    "benefits": {"effectiveConcurrency": 4},
                })
            return self._send(404, {"error": "not found"})
        if path == "/api/v1/settings/public":
            return self._send(200, {"code": 0, "data": {
                "site_name": "MockSub2API", "version": "0.2.30",
                "turnstile_enabled": False, "custom_menu_items": [],
            }})
        if path == "/api/v1/auth/me":
            if not self._auth_ok():
                return self._send(401, {"code": "UNAUTHORIZED", "message": "expired"})
            return self._send(200, {"code": 0, "data": {"balance": MOCK.balance, "email": "alice@example.com"}})
        if path == "/api/v1/redeem/checkin":
            if not self._auth_ok():
                return self._send(401, {"code": "UNAUTHORIZED"})
            return self._send(200, {"code": 0, "data": {"checked_in": MOCK.redeem_done, "reward": 20, "streak": 5}})
        if path == "/api/v1/user/checkin":
            if not self._auth_ok():
                return self._send(401, {"code": "UNAUTHORIZED"})
            return self._send(200, {"code": 0, "data": {"enabled": True, "claimed_today": MOCK.user_ci_done, "amount": 25, "total_count": 7, "total_amount": 175}})
        if path == "/api/checkin/status":
            if not self._auth_ok():
                return self._send(401, {"code": "UNAUTHORIZED"})
            return self._send(200, {"code": 0, "data": {
                "enabled": True, "can_checkin": not MOCK.custom_ci_done, "checked_in": MOCK.custom_ci_done,
                "amount": 50, "balance": MOCK.balance, "period_key": "2026-12-19-am",
                "next_reset_at": MOCK.next_reset_iso, "streak": 3, "month_count": 10, "month_total": 400,
            }})
        if path == "/perks/api/status":
            if not self._auth_ok():
                return self._send(401, {"error": "unauthorized"})
            return self._send(200, {
                "user": {"id": 1, "name": "JarvisDemo", "banned": False},
                "checkin": {"done": MOCK.perks_done, "amount": 340, "streak": 2, "tomorrow": 360, "cap": 1500, "month": ["20261218"]},
                "spend": 120.5,
                "rebate": {"times": 1, "max": 10, "usd": 50},
                "boxes": {"1": 2, "2": 1, "3": 0},
            })
        if path == "/api/user/self":
            if self.headers.get("New-Api-User") != "42" or (self.headers.get("Authorization") or "") != "Bearer na-tok-123":
                return self._send(401, {"success": False, "message": "unauthorized"})
            return self._send(200, {"success": True, "data": {"username": "demo_user", "quota": int(MOCK.balance * 500000)}})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        path = self.path.split("?")[0]
        body = self._read_json()
        MOCK.calls.append(("POST", path))
        if MOCK.cf_mode:
            return self._send(403, raw=b"<html><title>Just a moment...</title></html>", headers={"cf-mitigated": "challenge"})
        if MOCK.session_mode:
            if path == "/api/checkin":
                if (self.headers.get("Cookie") or "") != MOCK.session_cookie:
                    return self._send(401, {"error": {"code": "UNAUTHORIZED", "message": "login required"}})
                if MOCK.session_done:
                    return self._send(200, {"alreadyCheckedIn": True, "streak": 2, "quota": MOCK.session_quota})
                MOCK.session_done = True
                MOCK.session_quota += 100.0
                return self._send(200, {
                    "alreadyCheckedIn": False,
                    "reward": 100,
                    "trustReward": 10,
                    "levelBonusQuota": 0,
                    "quota": MOCK.session_quota,
                    "streak": 2,
                })
            return self._send(404, {"error": "not found"})
        if path == "/api/v1/auth/refresh":
            if body.get("refresh_token") == MOCK.refresh_token:
                MOCK.refreshed_calls += 1
                return self._send(200, {"code": 0, "data": {
                    "access_token": MOCK.valid_token,
                    "refresh_token": MOCK.rotated_refresh,
                }})
            return self._send(401, {"code": "UNAUTHORIZED"})
        if path == "/api/v1/redeem/checkin":
            if not self._auth_ok():
                return self._send(401, {"code": "UNAUTHORIZED"})
            if MOCK.redeem_done:
                return self._send(409, {"code": 409, "message": "今日已签到"})
            MOCK.redeem_done = True
            MOCK.balance += 20
            return self._send(200, {"code": 0, "data": {"reward_amount": 20, "new_balance": MOCK.balance}})
        if path == "/api/v1/user/checkin":
            if not self._auth_ok():
                return self._send(401, {"code": "UNAUTHORIZED"})
            if MOCK.user_ci_done:
                return self._send(409, {"reason": "CHECKIN_ALREADY_CLAIMED", "message": "already claimed"})
            MOCK.user_ci_done = True
            MOCK.balance += 25
            return self._send(200, {"code": 0, "data": {"amount": 25, "status": {"claimed_today": True, "total_count": 8, "total_amount": 200}}})
        if path == "/api/checkin":
            if not self._auth_ok():
                return self._send(401, {"code": "UNAUTHORIZED"})
            if MOCK.custom_ci_done:
                return self._send(409, {"code": 409, "message": "本轮已签到"})
            MOCK.custom_ci_done = True
            MOCK.balance += 50
            return self._send(200, {"code": 0, "data": {"amount": 50}})
        if path == "/perks/api/checkin":
            if not self._auth_ok():
                return self._send(401, {"error": "unauthorized"})
            if MOCK.perks_done:
                return self._send(409, {"error": "今天已签到"})
            MOCK.perks_done = True
            MOCK.balance += 340
            return self._send(200, {"amount": 340, "streak": 3, "capped": False})
        if path == "/api/user/check_in":
            if self.headers.get("New-Api-User") != "42":
                return self._send(401, {"success": False})
            if MOCK.newapi_done:
                return self._send(200, {"success": False, "message": "今日已签到"})
            MOCK.newapi_done = True
            MOCK.balance += 10
            return self._send(200, {"success": True, "message": "签到成功", "data": {"quota_awarded": 5000000}})
        if path == "/custom/sign":
            return self._send(200, {"ok": True, "msg": "SIGN_OK_CUSTOM"})
        return self._send(404, {"error": "not found"})


class RelayCheckinSubsystemTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = free_port()
        cls.srv = ThreadingHTTPServer(("127.0.0.1", cls.port), MockRelayHandler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        MOCK.reset()
        self.tmp = tempfile.TemporaryDirectory(prefix="wb-rc-")
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_01_all_sub2api_adapters_newapi_and_custom(self):
        # 1) sub2api_redeem
        rc.save_site(self.dir, {
            "id": "s-redeem", "name": "RedeemMock", "base_url": self.base,
            "adapter": "sub2api_redeem", "proxy_mode": "direct", "auth_token": MOCK.valid_token,
        })
        r1 = rc.run_site(self.dir, "s-redeem", do_checkin=True)
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["status"], "ok")
        self.assertEqual(r1["reward"], 20.0)
        self.assertEqual(r1["balance"], 120.0)
        # Re-run with force=False skips same-day
        r1_skip = rc.run_site(self.dir, "s-redeem", do_checkin=True, force=False)
        self.assertTrue(r1_skip["skipped"])

        # 2) sub2api_user_checkin
        rc.save_site(self.dir, {
            "id": "s-user", "name": "UserCheckinMock", "base_url": self.base,
            "adapter": "sub2api_user_checkin", "proxy_mode": "direct", "auth_token": MOCK.valid_token,
        })
        r2 = rc.run_site(self.dir, "s-user", do_checkin=True)
        self.assertTrue(r2["ok"])
        self.assertEqual(r2["reward"], 25.0)
        self.assertEqual(r2["balance"], 145.0)

        # 3) sub2api_custom_checkin with future next_reset_at (12:00 reset)
        rc.save_site(self.dir, {
            "id": "s-custom-ci", "name": "CycleMock", "base_url": self.base,
            "adapter": "sub2api_custom_checkin", "proxy_mode": "direct", "auth_token": MOCK.valid_token,
        })
        r3 = rc.run_site(self.dir, "s-custom-ci", do_checkin=True)
        self.assertTrue(r3["ok"])
        self.assertEqual(r3["reward"], 50.0)
        # Before next_reset_at -> NOT due
        doc = rc.load(self.dir)
        s3 = next(s for s in doc["sites"] if s["id"] == "s-custom-ci")
        self.assertFalse(rc.is_site_due(s3, now=time.time()))
        # After next_reset_at -> DUE again even on same calendar day!
        self.assertTrue(rc.is_site_due(s3, now=s3["state"]["next_reset_at"] + 60))

        # 4) sub2api_perks
        rc.save_site(self.dir, {
            "id": "s-perks", "name": "PerksMock", "base_url": self.base,
            "adapter": "sub2api_perks", "proxy_mode": "direct", "auth_token": MOCK.valid_token,
        })
        r4 = rc.run_site(self.dir, "s-perks", do_checkin=True)
        self.assertTrue(r4["ok"])
        self.assertEqual(r4["reward"], 340.0)
        self.assertEqual(r4["site"]["state"]["streak"], 3)
        self.assertEqual(r4["site"]["state"]["extra"]["boxes_total"], 3)

        # 5) newapi_checkin (falls back from 404 /api/user/checkin -> /api/user/check_in)
        rc.save_site(self.dir, {
            "id": "s-newapi", "name": "NewAPIMock", "base_url": self.base,
            "adapter": "newapi_checkin", "proxy_mode": "direct",
            "auth_token": "na-tok-123", "user_id": "42",
        })
        r5 = rc.run_site(self.dir, "s-newapi", do_checkin=True)
        self.assertTrue(r5["ok"])
        self.assertEqual(r5["reward"], 10.0)

        # 6) custom_http
        rc.save_site(self.dir, {
            "id": "s-http", "name": "CustomMock", "base_url": self.base,
            "adapter": "custom_http", "proxy_mode": "direct",
            "custom": {"checkin_url": "/custom/sign", "checkin_method": "POST", "success_keyword": "SIGN_OK_CUSTOM"},
        })
        r6 = rc.run_site(self.dir, "s-http", do_checkin=True)
        self.assertTrue(r6["ok"])

    def test_02_silent_refresh_token_rotation_and_redaction(self):
        rc.save_site(self.dir, {
            "id": "s-rot", "name": "自动续期Mock", "base_url": self.base,
            "adapter": "sub2api_redeem", "proxy_mode": "direct",
            "auth_token": MOCK.stale_token,
            "refresh_token": MOCK.refresh_token,
        })
        r = rc.run_site(self.dir, "s-rot", do_checkin=True)
        self.assertTrue(r["ok"])
        self.assertEqual(MOCK.refreshed_calls, 1)
        # Verify rotated refresh_token persisted on disk
        raw_doc = rc.load(self.dir)
        s = raw_doc["sites"][0]
        self.assertEqual(s["auth_token"], MOCK.valid_token)
        self.assertEqual(s["refresh_token"], MOCK.rotated_refresh)

        # Verify load_public redacts all secrets
        pub = rc.load_public(self.dir)
        dumped = json.dumps(pub, ensure_ascii=False)
        self.assertNotIn(MOCK.valid_token, dumped)
        self.assertNotIn(MOCK.rotated_refresh, dumped)
        self.assertTrue(pub["sites"][0]["has_refresh_token"])

        # Editing non-secret field preserves existing token & refresh_token
        rc.save_site(self.dir, {"id": "s-rot", "note": "updated note", "auth_token": "", "refresh_token": ""})
        s2 = rc.load(self.dir)["sites"][0]
        self.assertEqual(s2["auth_token"], MOCK.valid_token)
        self.assertEqual(s2["refresh_token"], MOCK.rotated_refresh)
        self.assertEqual(s2["note"], "updated note")

    def test_03_cf_challenge_stops_and_never_bypasses(self):
        MOCK.cf_mode = True
        rc.save_site(self.dir, {
            "id": "s-cf", "name": "CFMock", "base_url": self.base,
            "adapter": "sub2api_redeem", "proxy_mode": "direct", "auth_token": MOCK.valid_token,
        })
        r = rc.run_site(self.dir, "s-cf", do_checkin=True)
        self.assertFalse(r["ok"])
        self.assertEqual(r["status"], "blocked_captcha")
        # Same Beijing day should NOT be due again
        s = rc.load(self.dir)["sites"][0]
        self.assertFalse(rc.is_site_due(s))

    def test_04_batch_add_urls_and_paste_import_and_detect(self):
        # Batch add via plain URL + Markdown link (deduplicated against same origin)
        raw_lines = f"{self.base}/redeem\n[演示站B]({self.base}/custom/daily-checkin)\n"
        res = rc.batch_add_urls(self.dir, raw_lines, proxy_mode="direct")
        self.assertEqual(len(res["added"]), 1)
        self.assertEqual(res["added"][0]["name"], "MockSub2API")
        self.assertEqual(res["added"][0]["adapter"], "sub2api_redeem")
        # Re-adding same origin skips cleanly
        res2 = rc.batch_add_urls(self.dir, self.base + "/dashboard", proxy_mode="direct")
        self.assertEqual(len(res2["added"]), 0)
        self.assertEqual(len(res2["skipped"]), 1)

        # Paste import JSON updates existing site by origin
        raw_json = json.dumps({
            "url": self.base + "/redeem",
            "auth_token": MOCK.valid_token,
            "refresh_token": MOCK.refresh_token,
        })
        imp = rc.import_from_paste(self.dir, raw_json, proxy_mode="direct")
        self.assertTrue(imp["matched_existing"])
        self.assertTrue(imp["saved_site"]["has_token"])
        self.assertTrue(imp["saved_site"]["has_refresh_token"])

        # Live auto-detect against local mock Sub2API
        det = rc.detect_site(self.base + "/redeem", proxy_mode="direct")
        self.assertTrue(det["ok"])
        self.assertEqual(det["panel_type"], "sub2api")
        self.assertEqual(det["name"], "MockSub2API")
        self.assertEqual(det["adapter"], "sub2api_redeem")

    def test_05_scheduler_grace_window_and_empty_wb_pool_relay_run(self):
        class EmptyPool:
            def __init__(self, d):
                self.dir = d
                self.accounts = []

        rc.save_site(self.dir, {
            "id": "s-sched", "name": "排程Mock", "base_url": self.base,
            "adapter": "sub2api_redeem", "proxy_mode": "direct", "auth_token": MOCK.valid_token,
        })
        sched = wb_scheduler.Scheduler(EmptyPool(self.dir))
        # Hourly grace window: 09:05 still fires 09:00 once, second call in same hour returns None
        t_0905 = time.struct_time((2026, 12, 19, 9, 5, 0, 5, 353, -1))
        self.assertEqual(sched._due_hourly_slot(t_0905), 9)
        self.assertIsNone(sched._due_hourly_slot(t_0905))
        # Outside grace window (09:20) does not fire
        sched._hourly_done.clear()
        t_0920 = time.struct_time((2026, 12, 19, 9, 20, 0, 5, 353, -1))
        self.assertIsNone(sched._due_hourly_slot(t_0920))

        # Cycle with empty WorkBuddy pool still runs due relay check-in!
        sched._run_cycle("测试触发", force=True)
        self.assertTrue(MOCK.redeem_done)

    def test_06_session_api_cookie_detect_curl_import_and_checkin(self):
        MOCK.session_mode = True
        # 1) Auto-detect Session Cookie panel (/api/me + /api/config + <title>)
        det = rc.detect_site(self.base + "/console", proxy_mode="direct")
        self.assertTrue(det["ok"])
        self.assertEqual(det["panel_type"], "session_api")
        self.assertEqual(det["adapter"], "session_api_checkin")
        self.assertEqual(det["name"], "DemoConsole")
        self.assertTrue(det["turnstile_login"])
        self.assertEqual(det["auth_mode"], "cookie")

        # 2) Empty-token Console JSON snippet raises actionable HttpOnly Cookie guidance
        with self.assertRaises(ValueError) as ctx:
            rc.parse_paste_import(json.dumps({"url": self.base + "/console", "auth_token": "", "refresh_token": ""}))
        self.assertIn("cURL", str(ctx.exception))

        # 3) Chrome/Edge Copy as cURL (bash) with -b '...' and referer header
        curl_bash = (
            f"curl '{self.base}/api/me' \\\n"
            f"  -H 'referer: {self.base}/console' \\\n"
            f"  -b '{MOCK.session_cookie}'"
        )
        imp = rc.import_from_paste(self.dir, curl_bash, proxy_mode="direct")
        self.assertFalse(imp["matched_existing"])
        saved = imp["saved_site"]
        self.assertEqual(saved["adapter"], "session_api_checkin")
        self.assertEqual(saved["auth_mode"], "cookie")
        self.assertTrue(saved["has_cookie"])
        self.assertEqual(saved["page_url"], self.base + "/console")

        # 4) Windows Copy as cURL (cmd) parser unescapes ^" and extracts -b cookie
        curl_cmd = (
            f'curl ^"{self.base}/api/me^" ^\n'
            f'  -H ^"referer: {self.base}/console^" ^\n'
            f'  -b ^"{MOCK.session_cookie}^"'
        )
        parsed_cmd = rc.parse_paste_import(curl_cmd)
        self.assertEqual(parsed_cmd["url"], self.base + "/api/me")
        self.assertEqual(parsed_cmd["cookie"], MOCK.session_cookie)
        self.assertEqual(parsed_cmd["page_url"], self.base + "/console")

        # 5) Check status & execute check-in
        st = rc.run_site(self.dir, saved["id"], do_checkin=False)
        self.assertTrue(st["ok"])
        self.assertEqual(st["status"], "pending")
        self.assertEqual(st["balance"], 1338.45)
        self.assertEqual(st["site"]["state"]["currency"], "额度")
        self.assertEqual(st["site"]["state"]["extra"]["trust_score"], 120.0)

        ci = rc.run_site(self.dir, saved["id"], do_checkin=True)
        self.assertTrue(ci["ok"])
        self.assertEqual(ci["status"], "ok")
        self.assertEqual(ci["reward"], 100.0)
        self.assertEqual(ci["balance"], 1438.45)
        self.assertEqual(ci["site"]["state"]["streak"], 2)

        # 6) Expired cookie (user: null from /api/me) marks auth_expired
        rc.save_site(self.dir, {"id": saved["id"], "cookie": "sid=expired_cookie"})
        bad = rc.run_site(self.dir, saved["id"], do_checkin=False)
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["status"], "auth_expired")


class RelayProxyAuthAndStreamRetryTests(unittest.TestCase):
    def setUp(self):
        wb_settings.set_panel_password(ACCOUNTS, "secret-relay-pass")
        self.panel_tok = proxy.PANEL.create()

    def _dispatch(self, method, path, headers=None, body=b""):
        class FakeHandler(proxy.Handler):
            def __init__(self):
                self.path = path
                self.command = method
                self.request_version = "HTTP/1.1"
                self.close_connection = False
                raw_h = "".join(f"{k}: {v}\r\n" for k, v in (headers or {}).items())
                self.headers = email.message_from_string(raw_h)
                self.rfile = io.BytesIO(body)
                self.wfile = io.BytesIO()
                self.status = None
                self.resp_headers = {}
                self.client_address = ("127.0.0.1", 0)

            def send_response(self, code, message=None):
                self.status = code

            def send_header(self, k, v):
                self.resp_headers[k.lower()] = v

            def end_headers(self):
                pass

            def log_message(self, *a):
                pass

        h = FakeHandler()
        getattr(h, "do_" + method)()
        raw = h.wfile.getvalue().decode("utf-8", "replace")
        return h.status, h.resp_headers, json.loads(raw) if raw else None, h.rfile.read()

    def test_01_relay_routes_require_panel_auth_no_cors_and_drain_body(self):
        # Anonymous GET -> 401 & no CORS
        st, hdrs, _, _ = self._dispatch("GET", "/relay-checkins")
        self.assertEqual(st, 401)
        self.assertNotIn("access-control-allow-origin", hdrs)

        # Anonymous POST -> 401, no CORS, and body fully drained (no Keep-Alive poisoning!)
        payload = b'{"url":"https://relay.example.invalid"}'
        st, hdrs, _, rem = self._dispatch("POST", "/relay-checkins/save", headers={"Content-Length": str(len(payload))}, body=payload)
        self.assertEqual(st, 401)
        self.assertNotIn("access-control-allow-origin", hdrs)
        self.assertEqual(rem, b"")

        # Panel authenticated GET + save + to-provider
        auth_h = {"X-Panel-Token": self.panel_tok}
        st, hdrs, data, _ = self._dispatch("GET", "/relay-checkins", headers=auth_h)
        self.assertEqual(st, 200)
        self.assertNotIn("access-control-allow-origin", hdrs)
        self.assertIn("sites", data)
        self.assertIn("templates", data)

        save_body = json.dumps({"site": {
            "id": "demo-relay", "name": "Demo Relay",
            "base_url": "https://relay.example.invalid",
            "adapter": "sub2api_redeem", "proxy_mode": "direct",
        }}).encode("utf-8")
        st, _, data, _ = self._dispatch("POST", "/relay-checkins/save", headers={**auth_h, "Content-Length": str(len(save_body))}, body=save_body)
        self.assertEqual(st, 200)
        self.assertEqual(len(data["sites"]), 1)

        tp_body = json.dumps({"id": "demo-relay", "api_key": "sk-demo-12345678"}).encode("utf-8")
        st, _, tp_data, _ = self._dispatch("POST", "/relay-checkins/to-provider", headers={**auth_h, "Content-Length": str(len(tp_body))}, body=tp_body)
        self.assertEqual(st, 200)
        self.assertTrue(tp_data["ok"])
        self.assertGreater(tp_data["config_revision"], 0)
        pools = wb_egg_pools.load_public(ACCOUNTS).get("pools") or []
        self.assertTrue(any(p.get("name") == "Demo Relay" for p in pools))

    def test_02_responses_and_messages_zero_byte_stream_retry(self):
        """验证 /v1/responses 与 /v1/messages 首字节前 IncompleteRead(0 bytes read) 透明重连成功。"""
        class DropUpstream:
            def close(self):
                pass

        class GoodUpstream:
            def close(self):
                pass

        class FakeAcct:
            uid = "acct-retry-unit-1"

        class StreamStubHandler(proxy.Handler):
            def __init__(self, path):
                self.path = path
                self.headers = email.message_from_string("")
                self.wfile = io.BytesIO()
                self.sent_statuses = []
                self.key_entry = None
                self._wb_request_id = "gw_test_retry_01"
                self._journey_ctx = None

            def send_response(self, code, message=None):
                self.sent_statuses.append(code)

            def send_header(self, k, v):
                pass

            def end_headers(self):
                pass

            def _key_id(self):
                return ""

        # 1) _responses_stream_response retries once on 0-byte IncompleteRead
        h1 = StreamStubHandler("/v1/responses")
        calls1 = {"n": 0}

        def fake_resp_events(up, model, holder):
            calls1["n"] += 1
            if calls1["n"] == 1:
                raise http.client.IncompleteRead(b"", 4096)
            yield b"event: response.completed\ndata: {\"type\":\"response.completed\"}\n\n"

        with mock.patch.object(proxy, "stream_responses_events", fake_resp_events), \
             mock.patch.object(proxy, "clean_responses_frame", lambda f: f), \
             mock.patch.object(proxy, "record_upstream_usage", lambda *a, **kw: None):
            h1._responses_stream_response(
                DropUpstream(), "gpt-test", set(), {}, "fp1", FakeAcct(), time.time(),
                reopen=lambda: (GoodUpstream(), FakeAcct(), None),
            )
        self.assertEqual(calls1["n"], 2)
        self.assertEqual(len(h1.sent_statuses), 1)
        self.assertIn(b"response.completed", h1.wfile.getvalue())
        self.assertNotIn(b"upstream stream aborted", h1.wfile.getvalue())

        # 2) _messages_stream_response retries once on 0-byte IncompleteRead
        h2 = StreamStubHandler("/v1/messages")
        calls2 = {"n": 0}

        def fake_msg_events(up, model, holder):
            calls2["n"] += 1
            if calls2["n"] == 1:
                raise http.client.IncompleteRead(b"", 4096)
            yield b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"

        with mock.patch.object(proxy, "stream_messages_events", fake_msg_events), \
             mock.patch.object(proxy, "record_upstream_usage", lambda *a, **kw: None):
            h2._messages_stream_response(
                DropUpstream(), "claude-test", "fp2", FakeAcct(), time.time(),
                reopen=lambda: (GoodUpstream(), FakeAcct(), None),
            )
        self.assertEqual(calls2["n"], 2)
        self.assertEqual(len(h2.sent_statuses), 1)
        self.assertIn(b"message_stop", h2.wfile.getvalue())
        self.assertNotIn(b"api_error", h2.wfile.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
