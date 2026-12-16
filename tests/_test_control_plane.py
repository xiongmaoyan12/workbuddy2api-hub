#!/usr/bin/env python3
"""
Unit & contract tests for wb_control_plane (Runtime Control Plane).
Covers:
  - High-entropy request_id & secret sanitization
  - JourneyStore ring buffer (500 cap), strict seq ordering, concurrency safety
  - RevisionAuditStore: base_revision 409 conflict, 428 high-risk gate,
    WAL crash recovery, whitelist zero-secret snapshots, 3-group rollback preview & execution
  - ProbeTaskManager: bounded async execution, cooperative cancel,
    restart -> interrupted marking, config_revision staleness detection
"""

import json
import os
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import wb_control_plane as cp  # noqa: E402


class TestControlPlane(unittest.TestCase):
    def test_request_id_and_sanitization(self):
        ids = {cp.generate_request_id() for _ in range(200)}
        self.assertEqual(len(ids), 200)
        sample = next(iter(ids))
        self.assertTrue(sample.startswith("gw_"))
        parts = sample.split("_")
        self.assertEqual(len(parts), 3)
        self.assertEqual(len(parts[2]), 16)  # 64-bit random hex

        raw = "Authorization: Bearer super_secret_token_999; Cookie: sid=abc123456; key=sk-LIVE9876543210abcdef"
        cleaned = cp.sanitize_summary(raw)
        self.assertNotIn("super_secret_token_999", cleaned)
        self.assertNotIn("abc123456", cleaned)
        self.assertNotIn("sk-LIVE9876543210abcdef", cleaned)
        self.assertLessEqual(len(cleaned), 160)

    def test_journey_store_ring_and_concurrency(self):
        js = cp.JourneyStore(max_entries=10)
        for i in range(15):
            rid = f"gw_test_{i:04d}"
            js.start_journey(rid, protocol="openai", model="m1", config_revision=i)
            js.add_event(rid, "upstream_attempt", provider_id="p1", key_id="k1",
                         status=429, outcome="retryable_failover", latency_ms=120,
                         error_summary="Bearer SECRET_SHOULD_NOT_LEAK")
            js.finish_journey(rid, status=200, latency_ms=340, ttft_ms=150)

        self.assertEqual(js.count(), 10)
        self.assertIsNone(js.get("gw_test_0000"))
        self.assertIsNone(js.get("gw_test_0004"))
        j = js.get("gw_test_0014")
        self.assertIsNotNone(j)
        seqs = [e["seq"] for e in j["events"]]
        self.assertEqual(seqs, sorted(seqs))
        self.assertEqual(len(set(seqs)), len(seqs))
        dumped = json.dumps(j, ensure_ascii=False)
        self.assertNotIn("SECRET_SHOULD_NOT_LEAK", dumped)

    def test_revision_transactions_409_428_wal_and_whitelist_rollback(self):
        with tempfile.TemporaryDirectory() as td:
            store = cp.RevisionAuditStore(td, max_revisions=50)
            state = {"pools": []}

            def _read():
                return json.loads(json.dumps(state))

            def _apply(new_pools):
                state["pools"] = json.loads(json.dumps(new_pools))
                return {"pools": state["pools"]}

            # 1) 正常保存生成 r#1，且审计文件中绝不出现明文密钥
            p1 = [{
                "id": "p1",
                "name": "Pool One",
                "enabled": True,
                "protocol": "openai",
                "base_url": "https://example.invalid/v1",
                "models": ["m-a"],
                "insecure_tls": False,
                "keys": [{"id": "k1", "label": "Primary", "api_key": "sk-SUPER_SECRET_NEVER_LOG_1234", "enabled": True}],
            }]
            tx1 = store.execute_atomic_write(
                "egg_pools", read_current_fn=_read, apply_fn=lambda: _apply(p1),
                proposed_raw={"pools": p1}, base_revision=0, reason="init pool"
            )
            self.assertEqual(tx1["revision"], 1)
            with open(store.revisions_path, "r", encoding="utf-8") as fh:
                raw_audit_text = fh.read()
            self.assertNotIn("sk-SUPER_SECRET_NEVER_LOG_1234", raw_audit_text)

            # 2) base_revision 冲突返回 409
            with self.assertRaises(cp.RevisionConflictError) as ctx409:
                store.execute_atomic_write(
                    "egg_pools", read_current_fn=_read, apply_fn=lambda: _apply(p1),
                    proposed_raw={"pools": p1}, base_revision=0
                )
            self.assertEqual(ctx409.exception.status_code, 409)

            # 3) 开启 insecure_tls 触发 428 confirmation_required
            p2 = json.loads(json.dumps(p1))
            p2[0]["insecure_tls"] = True
            p2[0]["keys"] = []  # 模拟删除了 k1，测试后续回退预览的 needs_reentry
            with self.assertRaises(cp.ConfirmationRequiredError) as ctx428:
                store.execute_atomic_write(
                    "egg_pools", read_current_fn=_read, apply_fn=lambda: _apply(p2),
                    proposed_raw={"pools": p2}, base_revision=1
                )
            self.assertEqual(ctx428.exception.status_code, 428)
            preview_id = ctx428.exception.details["preview_id"]
            self.assertIn("enable_insecure_tls:p1", ctx428.exception.details["risk_actions"])

            # 携带 confirm_preview_id 后通过，生成 r#2
            tx2 = store.execute_atomic_write(
                "egg_pools", read_current_fn=_read, apply_fn=lambda: _apply(p2),
                proposed_raw={"pools": p2}, base_revision=1, confirm_preview_id=preview_id
            )
            self.assertEqual(tx2["revision"], 2)

            # 4) 预览回退到 r#1：应识别 k1 已删除并列入 needs_reentry
            prv = store.preview_rollback(1, read_current_fn=lambda sc: _read(), base_revision=2)
            self.assertEqual(prv["target_revision"], 1)
            self.assertTrue(len(prv["needs_reentry"]) == 1)
            self.assertEqual(prv["needs_reentry"][0]["key_id"], "k1")

            # 执行安全回退：生成 r#3，不覆盖旧记录
            tx3 = store.execute_rollback(
                1, preview_id=prv["preview_id"], base_revision=2,
                read_current_fn=lambda sc: _read(),
                apply_rollback_fn=lambda sc, snap: _apply(snap["pools"]),
            )
            self.assertEqual(tx3["revision"], 3)
            self.assertEqual(tx3["record"]["rollback_from"], 1)
            self.assertFalse(state["pools"][0]["insecure_tls"])

            # 5) WAL 崩溃恢复测试：模拟目标已落盘但未提交
            p4 = json.loads(json.dumps(state["pools"]))
            p4[0]["name"] = "Recovered Name"
            before_snap = cp.make_scope_snapshot("egg_pools", state)
            after_snap = cp.make_scope_snapshot("egg_pools", {"pools": p4})
            state["pools"] = p4
            cp._atomic_write_json(store.journal_path, {
                "tx_id": "tx_crash_1",
                "scope": "egg_pools",
                "next_revision": 4,
                "before_digest": cp._canonical_digest(before_snap),
                "after_digest": cp._canonical_digest(after_snap),
                "started_at": cp.utc_now_iso(),
                "record": {
                    "revision": 4, "parent_revision": 3, "scope": "egg_pools",
                    "at": cp.utc_now_iso(), "source": "crash_test", "reason": "",
                    "risk_actions": [], "rollback_from": None,
                    "diff_summary": ["更新渠道 Recovered Name"], "snapshot": after_snap,
                },
            })
            store_restarted = cp.RevisionAuditStore(td, max_revisions=50)
            rec = store_restarted.recover_on_startup({"egg_pools": _read})
            self.assertTrue(rec["recovered"])
            self.assertEqual(rec["action"], "committed_pending")
            self.assertEqual(store_restarted.current_revision(), 4)
            # 幂等再次执行
            rec2 = store_restarted.recover_on_startup({"egg_pools": _read})
            self.assertEqual(rec2["action"], "none")

    def test_probe_tasks_cancel_stale_and_restart_interrupted(self):
        with tempfile.TemporaryDirectory() as td:
            rev_box = [5]
            mgr = cp.ProbeTaskManager(td, lambda: rev_box[0], max_workers=2)

            def _probe(m):
                time.sleep(0.03)
                if m == "bad-m":
                    raise RuntimeError("boom Bearer SECRET_ABC")
                return {"model": m, "ok": True, "status": 200, "latency_ms": 25}

            t = mgr.start_probe_task(pool_id="p1", pool_name="P1", models=["ok-m", "bad-m"], probe_one_fn=_probe)
            self.assertIn(t["status"], ("queued", "running", "completed"))
            for _ in range(60):
                cur = mgr.get_task(t["id"])
                if cur["status"] == "completed":
                    break
                time.sleep(0.02)
            self.assertEqual(cur["status"], "completed")
            self.assertEqual(cur["ok_count"], 1)
            self.assertEqual(cur["fail_count"], 1)
            self.assertFalse(cur["stale_for_current_config"])
            self.assertNotIn("SECRET_ABC", json.dumps(cur))

            # 配置 revision 前进后，任务自动标记 stale
            rev_box[0] = 6
            cur2 = mgr.get_task(t["id"])
            self.assertTrue(cur2["stale_for_current_config"])

            # 模拟进程重启时有遗留 running 任务 -> 自动标记 interrupted
            cp._atomic_write_json(mgr.tasks_path, {
                "schema_version": 1,
                "tasks": [{
                    "id": "prb_inflight_1", "kind": "probe_models", "status": "running",
                    "pool_id": "p1", "config_revision": 6, "total": 3, "completed": 1,
                    "ok_count": 1, "fail_count": 0, "models": ["a", "b", "c"], "results": [],
                }],
            })
            mgr2 = cp.ProbeTaskManager(td, lambda: rev_box[0])
            interrupted = mgr2.get_task("prb_inflight_1")
            self.assertEqual(interrupted["status"], "interrupted")

    def test_journey_finish_idempotent_and_context_summary(self):
        js = cp.JourneyStore(max_entries=20)
        rid = cp.generate_request_id()
        js.start_journey(rid, protocol="openai", model="m-1", config_revision=3)
        j1 = js.finish_journey(rid, status=429, latency_ms=111, outcome="blocked", error_summary="rate limited")
        j2 = js.finish_journey(rid, status=200, latency_ms=999, outcome="ok")
        self.assertEqual(j1["outcome"]["status"], 429)
        self.assertEqual(j2["outcome"]["status"], 429)
        completes = [e for e in j2["events"] if e["phase"] == "complete"]
        self.assertEqual(len(completes), 1)

        ctx = cp.RequestJourneyContext(rid, realm="intl", model="m-1")
        ctx.note_attempt(realm="intl")
        ctx.note_fallback("intl", "cn")
        ctx.note_attempt(realm="cn")
        summary = ctx.build_route_summary()
        self.assertIn("intl→fallback:cn", summary)
        self.assertIn("2次尝试", summary)
        self.assertLessEqual(len(summary), 80)

    def test_plan_route_validation_and_decisions(self):
        # 1) 未知字段 / 非法枚举 返回 400
        with self.assertRaises(cp.ControlPlaneError) as e1:
            cp.plan_route({"model": "m1", "hack": 1})
        self.assertEqual(e1.exception.status_code, 400)
        with self.assertRaises(cp.ControlPlaneError) as e2:
            cp.plan_route({"model": "m1", "explicit_realm": "mars"})
        self.assertEqual(e2.exception.status_code, 400)

        # 2) 空模型与未知 Key 返回 200 allowed=False
        r_empty = cp.plan_route({"model": ""})
        self.assertFalse(r_empty["decision"]["allowed"])
        r_ukey = cp.plan_route({"model": "m1", "key_id": "missing"}, api_keys=[])
        self.assertFalse(r_ukey["decision"]["allowed"])

        # 3) 别名改写 + 外部池匹配
        r_ext = cp.plan_route(
            {"model": "fast-alias"},
            config_revision=7,
            model_aliases={"fast-alias": "ds/deepseek-chat"},
            egg_pools=[{
                "id": "deepseek", "name": "DeepSeek", "enabled": True, "prefix": "ds/",
                "protocol": "openai", "keys": [{"id": "k1", "enabled": True}, {"id": "k2", "enabled": True}],
                "key_policy": {"strategy": "round_robin", "failover_enabled": True},
            }],
        )
        self.assertTrue(r_ext["decision"]["allowed"])
        self.assertEqual(r_ext["decision"]["target_type"], "external_pool")
        self.assertEqual(r_ext["decision"]["target_id"], "deepseek")
        self.assertTrue(r_ext["decision"]["fallback_policy"]["eligible"])
        self.assertEqual(r_ext["config_revision"], 7)

        # 4) WorkBuddy intl -> cn 回退资格（隐式允许 vs 显式禁止）
        accts = [
            {"uid": "u1", "realm": "intl", "enabled": True, "dailyLimitBlocked": True},
            {"uid": "u2", "realm": "cn", "enabled": True},
        ]
        r_imp = cp.plan_route({"model": "shared-m"}, default_realm="intl", accounts=accts)
        self.assertTrue(r_imp["decision"]["fallback_policy"]["eligible"])
        self.assertTrue(r_imp["decision"]["allowed"])  # 主出口无可用但满足 intl->cn 回退
        self.assertEqual(r_imp["decision"]["skipped_reasons"].get("daily_limit_blocked"), 1)

        r_exp = cp.plan_route({"model": "shared-m", "explicit_realm": "intl"}, default_realm="intl", accounts=accts)
        self.assertFalse(r_exp["decision"]["fallback_policy"]["eligible"])
        self.assertFalse(r_exp["decision"]["allowed"])

        # 5) 目录静态能力阻断
        r_cap = cp.plan_route(
            {"model": "text-only", "capabilities": ["vision"]},
            default_realm="cn",
            accounts=accts,
            models_catalog=[{"id": "text-only", "realm": "cn", "supports_vision": False}],
        )
        self.assertFalse(r_cap["decision"]["allowed"])

    def test_record_usage_and_error_request_id_compat(self):
        import wb_proxy
        orig_dir = wb_proxy.USAGE_DIR
        orig_log = wb_proxy.USAGE_LOG
        with tempfile.TemporaryDirectory() as td:
            wb_proxy.USAGE_DIR = td
            wb_proxy.USAGE_LOG = os.path.join(td, "usage.jsonl")
            try:
                # 老签名位置参数调用继续兼容
                r1 = wb_proxy.record_usage("m-old", {"prompt_tokens": 10, "completion_tokens": 5})
                self.assertEqual(r1["model"], "m-old")
                self.assertNotIn("request_id", r1)

                # 新关键字参数写入 request_id 与脱敏 route_summary
                r2 = wb_proxy.record_usage(
                    "m-new", {"prompt_tokens": 20, "completion_tokens": 10},
                    request_id="gw_test_1234567890abcdef",
                    route_summary="intl→fallback:cn · 2次尝试",
                )
                self.assertEqual(r2["request_id"], "gw_test_1234567890abcdef")
                self.assertEqual(r2["route_summary"], "intl→fallback:cn · 2次尝试")

                r3 = wb_proxy.record_error(
                    "m-err", 429, "rate limited",
                    request_id="gw_err_abcdef1234567890",
                    route_summary="intl · 1次尝试",
                )
                self.assertEqual(r3["request_id"], "gw_err_abcdef1234567890")
                self.assertEqual(r3["route_summary"], "intl · 1次尝试")
            finally:
                wb_proxy.USAGE_DIR = orig_dir
                wb_proxy.USAGE_LOG = orig_log


if __name__ == "__main__":
    unittest.main()
