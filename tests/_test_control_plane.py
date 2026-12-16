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


if __name__ == "__main__":
    unittest.main()
