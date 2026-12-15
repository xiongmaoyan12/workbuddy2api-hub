"""Bounded, non-blocking and recoverable SQLite log-store worker.

Tests use temporary databases and synthetic rows only.

    python -B tests/_test_logstore_resilience.py
"""
import os
import queue
import sys
import tempfile
import threading
import unittest
from collections import deque
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from _isolated_dirs import isolated_data_dirs
_TMP = isolated_data_dirs("logstore-proxy-resilience-")
import wb_logstore
import wb_proxy as proxy
import wb_settings


class LogStoreResilienceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="logstore-resilience-")
        self.addCleanup(self.temp.cleanup)
        self.store = wb_logstore.LogStore(os.path.join(self.temp.name, "logs.sqlite3"))
        self.addCleanup(self.store.close)

    @staticmethod
    def row(number):
        return {"id": number, "ts": "2026-01-01 00:00:00", "time": "00:00:00",
                "level": "INFO", "tag": "test", "msg": "synthetic"}

    def test_queue_is_bounded_and_append_does_not_block_when_full(self):
        self.store._enabled = True
        for number in range(wb_logstore._QUEUE_MAX):
            self.store._queue.put_nowait(("append", number, None))
        self.store.append(self.row(99999))
        self.assertEqual(self.store._queue.qsize(), wb_logstore._QUEUE_MAX)
        self.assertLessEqual(self.store._queue.maxsize, 8192)

    def test_connect_failure_wakes_queued_waiters_and_allows_restart(self):
        entered = threading.Event()
        release = threading.Event()
        original_connect = self.store._connect

        def fail_connect():
            entered.set()
            self.assertTrue(release.wait(2.0))
            raise OSError("synthetic sqlite startup failure")

        self.store._connect = fail_connect
        self.store.configure(True)
        self.assertTrue(entered.wait(2.0))
        future = {"event": threading.Event(), "result": None, "error": None}
        with self.store._lock:
            self.store._queue.put_nowait(("query", {}, future))
        release.set()
        self.assertTrue(future["event"].wait(2.0))
        self.assertIsNone(future["error"])
        deadline = __import__("time").monotonic() + 2.0
        while (self.store.enabled or self.store._thread is not None) and \
                __import__("time").monotonic() < deadline:
            threading.Event().wait(0.001)
        self.assertFalse(self.store.enabled)
        self.assertIsNone(self.store._thread)

        self.store._connect = original_connect
        self.assertTrue(self.store.configure(True))
        result = self.store.stats()
        self.assertEqual(result["rows"], 0)
        self.assertTrue(self.store.enabled)

    def test_full_queue_stop_marker_does_not_deadlock_or_wait_for_query_timeout(self):
        # Exercise the full-queue path without a real disk worker.
        self.store._enabled = True
        future = {"event": threading.Event(), "result": None, "error": None}
        for number in range(wb_logstore._QUEUE_MAX):
            item_future = future if number == 0 else None
            self.store._queue.put_nowait(("query", {}, item_future))
        thread = mock.Mock()
        thread.join.return_value = None
        self.store._thread = thread
        self.store.close()
        self.assertTrue(future["event"].is_set())
        self.assertLessEqual(self.store._queue.qsize(), wb_logstore._QUEUE_MAX)
        items = []
        while True:
            item = self.store._queue.get_nowait()
            items.append(item)
            if item is None:
                break
        self.assertEqual(items[-1], None)

    def test_max_id_reads_through_worker_without_opening_a_second_connection(self):
        self.assertTrue(self.store.configure(True))
        self.assertEqual(self.store.stats()["rows"], 0)  # Wait for schema initialization.
        self.store.append(self.row(41))
        # This is queued behind the append and must not open a competing SQLite
        # connection while the worker owns the database.
        with mock.patch.object(wb_logstore.sqlite3, "connect",
                               side_effect=AssertionError("unexpected second connection")):
            self.assertEqual(self.store.max_id(), 41)

    def test_failed_max_id_read_is_not_reported_as_an_empty_database(self):
        self.store._enabled = True
        with mock.patch.object(self.store, "_submit", return_value=None):
            with self.assertRaises(RuntimeError):
                self.store.max_id()

    def test_restart_counter_restore_cannot_be_overtaken_by_log_writer(self):
        # Seed only synthetic rows in the isolated database. ID 1 is the row a
        # counter reset would overwrite; id 500 is the expected counter floor.
        self.assertTrue(self.store.configure(True))
        self.assertEqual(self.store.stats()["rows"], 0)
        self.store.append(self.row(1))
        self.store.append(self.row(500))
        self.assertEqual(self.store.max_id(), 500)
        self.store.close()

        # Use a separate instance to match process restart. Pause after the
        # worker starts but before max_id is allowed to run. A concurrent request
        # attempting to allocate a new ID must wait on _LOG_LOCK.
        original_store, original_counter, original_buffer = (
            proxy.LOG_STORE, proxy._LOG_COUNTER, proxy.LOG_BUFFER)
        proxy.LOG_STORE = wb_logstore.LogStore(self.store.path)
        proxy._LOG_COUNTER = 0
        proxy.LOG_BUFFER = deque(maxlen=2000)

        def restore_proxy_state():
            current = proxy.LOG_STORE
            if current is not None:
                current.close()
            proxy.LOG_STORE = original_store
            proxy._LOG_COUNTER = original_counter
            proxy.LOG_BUFFER = original_buffer

        self.addCleanup(restore_proxy_state)
        entered = threading.Event()
        release = threading.Event()
        read_max_id = proxy.LOG_STORE.max_id

        def paused_max_id():
            entered.set()
            if not release.wait(2.0):
                raise AssertionError("test did not release max_id")
            return read_max_id()

        proxy.LOG_STORE.max_id = paused_max_id
        with mock.patch.object(proxy, "ACCOUNTS_DIR", self.temp.name), \
                mock.patch.object(wb_settings, "log_db_enabled", return_value=True), \
                mock.patch.object(wb_settings, "log_db_max_rows", return_value=None), \
                mock.patch.object(wb_settings, "log_db_max_days", return_value=None), \
                mock.patch.object(wb_settings, "log_db_max_bytes", return_value=None):
            restoring = threading.Thread(target=proxy.apply_log_db_settings)
            restoring.start()
            self.assertTrue(entered.wait(2.0))
            result = {}
            writer_started = threading.Event()

            def write_log():
                writer_started.set()
                result["entry"] = proxy.add_log_entry(
                    "synthetic concurrent request")

            writer = threading.Thread(target=write_log)
            writer.start()
            self.assertTrue(writer_started.wait(2.0))
            # The restoration holds the same counter lock, so the request cannot
            # allocate id 1 while max_id is paused at the race boundary.
            writer.join(0.05)
            self.assertTrue(writer.is_alive())
            release.set()
            restoring.join(2.0)
            writer.join(2.0)
            self.assertFalse(restoring.is_alive())
            self.assertFalse(writer.is_alive())
            self.assertEqual(result["entry"]["id"], 501)
            self.assertEqual(proxy.LOG_STORE.max_id(), 501)
            rows = proxy.LOG_STORE.query(limit=0)["logs"]
            self.assertEqual([row["id"] for row in rows], [1, 500, 501])
        proxy.LOG_STORE.close()
        proxy.LOG_STORE = None
        proxy._LOG_COUNTER = 0

    def test_submit_on_disabled_store_returns_quickly(self):
        self.assertIsNone(self.store._submit("stats", wait=True, timeout=0.01))
        self.assertFalse(self.store.enabled)


if __name__ == "__main__":
    unittest.main(verbosity=2)
