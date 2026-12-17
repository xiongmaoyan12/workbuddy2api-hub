"""End-to-end HTTP handler contract tests for Hub control plane & management routes.

Covers:
  1. Panel auth enforcement on POST /egg/save and POST /egg/test
  2. HTTP/1.1 Keep-Alive body draining on POST /egg/discover,
     POST /admin/tasks/<id>/cancel, and unauthenticated POST /admin/*
  3. CORS isolation on /models/*, /egg/*, /admin/* vs /v1/models
  4. Real HTTP POST /admin/route/explain (account_views, catalog, skip reasons)
  5. POST /settings/save real before/after diff snapshots, config_revision,
     and enable_anthropic_messages / realm_fallback_enabled persistence
  6. POST /egg/smart-add control-plane revision tracking
  7. POST /accounts/set clearCooldown (clears cooldown/breaker, preserves ban)
  8. POST /accounts/add-api-key payload contract (key/nickname)

No external network: upstream probes and local port scans are stubbed.

    python tests/_test_hub_contracts.py
"""
import http.client
import json
import os
import sys
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from _isolated_dirs import isolated_data_dirs  # noqa: E402

_TMP = isolated_data_dirs("wb-hub-contracts-")

import wb_accounts  # noqa: E402
import wb_control_plane  # noqa: E402
import wb_egg_pools  # noqa: E402
import wb_proxy as proxy  # noqa: E402
import wb_settings  # noqa: E402


API_KEY = "sk-wb-contract-test-key"


def _make_account(uid, realm="intl", enabled=True, banned=False,
                  token_expired=False, cooldown=False, breaker=False):
    now = time.time()
    acc = wb_accounts.Account({
        "uid": uid,
        "nickname": "nick-" + uid,
        "realm": realm,
        "platform": "CLI",
        "accessToken": "tok-" + uid,
        "expiresAt": (now - 60) if token_expired else (now + 7200),
        "enabled": enabled,
        "accountBanned": banned,
    })
    if token_expired:
        acc.token_expired = True
    if cooldown:
        acc.cooldown_until = now + 300
        acc.last_error = "429 rate limited"
    if breaker:
        acc.breaker_until = now + 300
        acc.fails = 5
    return acc


class _SilentHandler(proxy.Handler):
    def log_message(self, format, *args):
        pass


class HubContractsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig_api_key = proxy.API_KEY
        cls._orig_pool = proxy.POOL
        cls._orig_realm = proxy.CURRENT_REALM
        proxy.API_KEY = API_KEY
        proxy.CURRENT_REALM = "intl"
        wb_settings.set_api_keys(proxy.ACCOUNTS_DIR, [{
            "id": "k_contract",
            "name": "ContractKey",
            "key": API_KEY,
            "realm": "",
            "enabled": True,
        }])
        cls.panel_token = proxy.PANEL.create()

        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _SilentHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        proxy.API_KEY = cls._orig_api_key
        proxy.POOL = cls._orig_pool
        proxy.CURRENT_REALM = cls._orig_realm

    def _request(self, method, path, body=None, headers=None, conn=None):
        own_conn = conn is None
        if own_conn:
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            hdrs = dict(headers or {})
            raw = b""
            if body is not None:
                raw = body if isinstance(body, (bytes, bytearray)) else json.dumps(body).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
            conn.request(method, path, body=raw if body is not None else None, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            try:
                parsed = json.loads(data.decode("utf-8")) if data else {}
            except Exception:
                parsed = {"_raw": data.decode("utf-8", errors="replace")}
            return resp.status, dict(resp.getheaders()), parsed
        finally:
            if own_conn:
                conn.close()

    def _panel_headers(self):
        return {"X-Panel-Token": self.panel_token}

    def test_egg_save_and_test_require_panel_auth(self):
        payload = {"pools": [{"id": "unauth_pool", "name": "Unauth", "base_url": "https://example.invalid/v1", "models": ["m1"]}]}
        # Anonymous -> 401
        st, _, _ = self._request("POST", "/egg/save", payload)
        self.assertEqual(st, 401)
        st, _, _ = self._request("POST", "/egg/test", {})
        self.assertEqual(st, 401)
        # API key alone -> 401
        st, _, _ = self._request("POST", "/egg/save", payload, headers={"Authorization": "Bearer " + API_KEY})
        self.assertEqual(st, 401)
        st, _, _ = self._request("POST", "/egg/test", {}, headers={"Authorization": "Bearer " + API_KEY})
        self.assertEqual(st, 401)
        # Ensure nothing was written by unauthenticated requests
        self.assertEqual(wb_egg_pools.load(proxy.ACCOUNTS_DIR).get("pools", []), [])

        # Valid panel session -> 200
        st, _, body = self._request("POST", "/egg/save", payload, headers=self._panel_headers())
        self.assertEqual(st, 200)
        self.assertIn("config_revision", body)
        self.assertEqual(len(body.get("pools") or []), 1)

        with mock.patch.object(wb_egg_pools, "fetch_models", return_value={"ok": True, "models": ["m1"], "latency_ms": 12}):
            st, _, tbody = self._request("POST", "/egg/test", {"id": "unauth_pool"}, headers=self._panel_headers())
        self.assertEqual(st, 200)
        self.assertEqual(tbody.get("tested"), 1)

    def test_keep_alive_body_draining(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            # 1) POST /egg/discover with {} followed by GET /health on same socket
            with mock.patch.object(wb_egg_pools, "discover_local", return_value={"services": []}):
                st1, _, b1 = self._request("POST", "/egg/discover", {}, headers=self._panel_headers(), conn=conn)
            self.assertEqual(st1, 200)
            self.assertEqual(b1.get("services"), [])

            st2, _, b2 = self._request("GET", "/health", conn=conn)
            self.assertEqual(st2, 200)
            self.assertTrue(b2.get("ok"))

            # 2) POST /admin/tasks/<id>/cancel with {} followed by GET /health on same socket
            st3, _, _ = self._request("POST", "/admin/tasks/nonexistent_task/cancel", {}, headers=self._panel_headers(), conn=conn)
            self.assertEqual(st3, 404)

            st4, _, b4 = self._request("GET", "/health", conn=conn)
            self.assertEqual(st4, 200)
            self.assertTrue(b4.get("ok"))

            # 3) Unauthenticated POST /admin/route/explain with body followed by GET /health on same socket
            st5, _, _ = self._request("POST", "/admin/route/explain", {"model": "claude-sonnet-4-5"}, conn=conn)
            self.assertEqual(st5, 401)

            st6, _, b6 = self._request("GET", "/health", conn=conn)
            self.assertEqual(st6, 200)
            self.assertTrue(b6.get("ok"))
        finally:
            conn.close()

    def test_management_routes_do_not_expose_cors(self):
        self.assertTrue(proxy.cors_origin_allowed("/v1/models"))
        self.assertTrue(proxy.cors_origin_allowed("/models"))
        self.assertFalse(proxy.cors_origin_allowed("/models/health"))
        self.assertFalse(proxy.cors_origin_allowed("/models/disabled"))
        self.assertFalse(proxy.cors_origin_allowed("/models/toggle"))
        self.assertFalse(proxy.cors_origin_allowed("/egg/save"))
        self.assertFalse(proxy.cors_origin_allowed("/admin/control-plane"))

        st, hdrs, _ = self._request("GET", "/models/health", headers=self._panel_headers())
        self.assertEqual(st, 200)
        lower_hdrs = {k.lower(): v for k, v in hdrs.items()}
        self.assertNotIn("access-control-allow-origin", lower_hdrs)

    def test_route_explain_uses_real_pool_and_catalog(self):
        pool = wb_accounts.AccountPool(proxy.ACCOUNTS_DIR)
        pool.accounts = [
            _make_account("u_ok_1", realm="intl", enabled=True),
            _make_account("u_ban_2", realm="intl", enabled=True, banned=True),
            _make_account("u_exp_3", realm="intl", enabled=True, token_expired=True),
            _make_account("u_cd_4", realm="intl", enabled=True, cooldown=True),
            _make_account("u_brk_5", realm="intl", enabled=True, breaker=True),
        ]
        old_pool = proxy.POOL
        proxy.POOL = pool
        try:
            # Pick a model guaranteed to exist in bundled intl catalog
            bundled = proxy.merge_catalog([], realm="intl")
            self.assertTrue(len(bundled) > 0)
            target_model = bundled[0][0] if isinstance(bundled[0], (tuple, list)) else bundled[0]["id"]

            st, _, body = self._request(
                "POST",
                "/admin/route/explain",
                {"model": target_model, "capabilities": ["tools"], "explicit_realm": "intl"},
                headers=self._panel_headers(),
            )
            self.assertEqual(st, 200)
            dec = body.get("decision") or {}
            self.assertEqual(dec.get("available_accounts"), 1)
            skipped = dec.get("skipped_reasons") or {}
            self.assertEqual(skipped.get("account_banned"), 1)
            self.assertEqual(skipped.get("token_expired"), 1)
            self.assertEqual(skipped.get("in_cooldown"), 1)
            self.assertEqual(skipped.get("circuit_breaker"), 1)
            cap_checks = dec.get("capability_checks") or []
            self.assertEqual(len(cap_checks), 1)
            self.assertIsNotNone(cap_checks[0].get("supported"))
        finally:
            proxy.POOL = old_pool

    def test_settings_save_records_real_diff_and_persists_flags(self):
        # Ensure known initial state
        wb_settings.set_enable_anthropic_messages(proxy.ACCOUNTS_DIR, False)
        wb_settings.set_realm_fallback_enabled(proxy.ACCOUNTS_DIR, False)

        st, _, saved = self._request(
            "POST",
            "/settings/save",
            {
                "enable_anthropic_messages": True,
                "realm_fallback_enabled": True,
            },
            headers=self._panel_headers(),
        )
        self.assertEqual(st, 200)
        self.assertTrue(saved.get("enable_anthropic_messages"))
        self.assertTrue(saved.get("realm_fallback_enabled"))
        rev = saved.get("config_revision")
        self.assertIsNotNone(rev)

        st_get, _, current = self._request("GET", "/settings", headers=self._panel_headers())
        self.assertEqual(st_get, 200)
        self.assertTrue(current.get("enable_anthropic_messages"))
        self.assertTrue(current.get("realm_fallback_enabled"))

        st_rev, _, rev_list = self._request("GET", "/admin/revisions?limit=5", headers=self._panel_headers())
        self.assertEqual(st_rev, 200)
        latest = (rev_list.get("revisions") or [None])[0]
        self.assertIsNotNone(latest)
        self.assertEqual(latest.get("revision"), rev)
        diff_text = " | ".join(latest.get("diff_summary") or [])
        self.assertIn("enable_anthropic_messages", diff_text)
        self.assertIn("realm_fallback_enabled", diff_text)

    def test_egg_smart_add_tracks_control_plane_revision(self):
        fake_detect = {
            "ok": True,
            "pool": {
                "id": "smart_demo",
                "name": "Smart Demo",
                "base_url": "https://api.example.invalid/v1",
                "protocol": "openai",
                "prefix": "sd/",
                "models": ["demo-chat"],
                "enabled": True,
                "keys": [{"id": "k_1", "api_key": "sk-fake-secret-9999", "enabled": True}],
            },
            "probe": {"ok": True},
        }
        before_rev = wb_control_plane.get_control_plane(proxy.ACCOUNTS_DIR).revisions.current_revision()
        with mock.patch.object(wb_egg_pools, "smart_detect", return_value=fake_detect):
            st, _, body = self._request(
                "POST",
                "/egg/smart-add",
                {"text": "https://api.example.invalid/v1 sk-fake-secret-9999", "auto_save": True},
                headers=self._panel_headers(),
            )
        self.assertEqual(st, 200)
        self.assertEqual(body.get("config_revision"), before_rev + 1)

    def test_accounts_set_clear_cooldown_preserves_ban(self):
        pool = wb_accounts.AccountPool(proxy.ACCOUNTS_DIR)
        acc = _make_account("u_heal_1", realm="intl", enabled=True, cooldown=True, breaker=True)
        banned_acc = _make_account("u_banned_2", realm="intl", enabled=True, banned=True, cooldown=True)
        pool.accounts = [acc, banned_acc]
        old_pool = proxy.POOL
        proxy.POOL = pool
        try:
            st, _, body = self._request(
                "POST",
                "/accounts/set",
                {"uid": "u_heal_1", "clearCooldown": True},
                headers=self._panel_headers(),
            )
            self.assertEqual(st, 200)
            a_pub = body.get("account") or {}
            self.assertFalse(a_pub.get("inCooldown"))
            self.assertIsNone(a_pub.get("breakerFor"))
            self.assertEqual(a_pub.get("fails"), 0)
            self.assertEqual(a_pub.get("lastError"), "")

            st2, _, body2 = self._request(
                "POST",
                "/accounts/set",
                {"uid": "u_banned_2", "clearCooldown": True},
                headers=self._panel_headers(),
            )
            self.assertEqual(st2, 200)
            b_pub = body2.get("account") or {}
            self.assertFalse(b_pub.get("inCooldown"))
            self.assertTrue(b_pub.get("accountBanned"))
        finally:
            proxy.POOL = old_pool

    def test_add_api_key_contract(self):
        pool = wb_accounts.AccountPool(proxy.ACCOUNTS_DIR)
        old_pool = proxy.POOL
        proxy.POOL = pool
        try:
            # Wrong field name `apiKey` must be rejected with 400
            st, _, body = self._request(
                "POST",
                "/accounts/add-api-key",
                {"apiKey": "ck_1234567890abcdef", "note": "wrong"},
                headers=self._panel_headers(),
            )
            self.assertEqual(st, 400)

            # Invalid prefix rejected
            st2, _, _ = self._request(
                "POST",
                "/accounts/add-api-key",
                {"key": "sk-not-codebuddy", "nickname": "Bad"},
                headers=self._panel_headers(),
            )
            self.assertEqual(st2, 400)

            # Valid key/nickname with mocked probe succeeds
            with mock.patch.object(wb_accounts.Account, "probe_api_key", return_value={"ok": True, "used": 1, "limit": 100}), \
                 mock.patch.object(wb_accounts.Account, "fetch_credits", return_value={"ok": True}):
                st3, _, body3 = self._request(
                    "POST",
                    "/accounts/add-api-key",
                    {"key": "ck_1234567890abcdef", "nickname": "MyStaticKey"},
                    headers=self._panel_headers(),
                )
            self.assertEqual(st3, 200)
            self.assertTrue(body3.get("ok"))
            self.assertEqual(body3.get("nickname"), "MyStaticKey")
        finally:
            proxy.POOL = old_pool

    def test_stream_tool_calls_call_id_normalization(self):
        active = {}
        # 1) 首帧缺 id -> 自动生成合法 call_...
        d1 = {"tool_calls": [{"index": 0, "function": {"name": "search", "arguments": "{\"q\":"}}]}
        proxy._normalize_stream_tool_calls(d1, active)
        cid0 = d1["tool_calls"][0]["id"]
        self.assertTrue(proxy._valid_tool_call_id(cid0))
        self.assertEqual(d1["tool_calls"][0]["type"], "function")

        # 2) 首帧 id 含非法字符（冒号/空格）-> 自动替换为合法 call_...
        d2 = {"tool_calls": [{"index": 1, "id": "call_fn:1 invalid", "function": {"name": "read", "arguments": ""}}]}
        proxy._normalize_stream_tool_calls(d2, active)
        cid1 = d2["tool_calls"][0]["id"]
        self.assertNotEqual(cid1, "call_fn:1 invalid")
        self.assertTrue(proxy._valid_tool_call_id(cid1))

        # 3) 续传帧带空 id 或 None -> 剥离字段，绝不发空串
        d3 = {"tool_calls": [{"index": 0, "id": "", "function": {"arguments": "\"hi\"}"}}]}
        proxy._normalize_stream_tool_calls(d3, active)
        self.assertNotIn("id", d3["tool_calls"][0])

        # 4) 续传帧带不同/畸形 id -> 统一修正为首帧 id 或剥离
        d4 = {"tool_calls": [{"index": 1, "id": "call_other_999", "function": {"arguments": "{}"}}]}
        proxy._normalize_stream_tool_calls(d4, active)
        self.assertEqual(d4["tool_calls"][0]["id"], cid1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
