"""The advertised catalogue follows the desktop product-config endpoint.

Issue #85: the gateway used to read the desktop client's *cached* copy of
GET /v3/config, so a machine without the desktop app could only offer the
narrow model endpoint or the bundled snapshot. It now calls the endpoint
itself and curates the result:

  - virtual aliases (default-model ... auto) are dropped: they are picker
    shorthands, not models;
  - "-sg" / "-x" builds are the paid variant of a name the list already has;
  - when a free ("x0.00") sibling exists, the free one is the advertised
    one (deepseek-v4.1-flash over -sg, hy4-preview-f over hy4-preview);
  - a name only the curated tables know - the free hy4-preview-f on the
    domestic exit, which the remote no longer lists - survives, and a name
    only the remote knows (grok-4.7) ships without a release.

No network: the payloads are synthesised and the fetch is stubbed.
"""
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
with patch.object(sys, "path", [str(HERE), *sys.path]):
    from _test_codearts_reasoning_effort import source_module


def payload(ids, meta=None):
    """A /v3/config response in the shape both exits answer with."""
    return {
        "code": 0,
        "data": {
            "agents": [{"name": "cli", "models": list(ids)}],
            "products": [{"models": [dict({"id": mid}, **(meta or {}).get(mid, {}))
                                      for mid in ids]}],
        },
    }


INTL_IDS = [
    "default-model", "fast-model", "balanced-model", "primary-model",
    "deep-model", "hy4-preview-f", "hy3", "deepseek-v4.1-flash",
    "deepseek-v4.1-flash-sg", "gpt-6-astra", "gpt-5.6-sol", "gpt-5.6-terra",
    "gpt-5.6-luna", "gpt-5.5", "gpt-5.4", "grok-4.7", "gemini-3.5-flash",
    "glm-5.3-flash", "glm-5.3", "glm-5.2", "kimi-k3", "kimi-k2.6",
    "kimi-k2.8-preview",
]
INTL_META = {
    "deepseek-v4.1-flash": {"credits": "x0.00"},
    "deepseek-v4.1-flash-sg": {"credits": "x0.03"},
    "hy4-preview-f": {"credits": "x0.00"},
    "hy4-preview": {"credits": "x0.29"},
    "grok-4.7": {"credits": "x1.90"},
    "hy3": {"credits": "x0.00"},
    "glm-5.3": {"credits": "x0.79"},
}

CN_IDS = [
    "auto", "hy4-preview", "hy3", "hy3-x", "deepseek-v4.1-flash",
    "glm-5.3", "glm-5.3-flash", "glm-5.2", "glm-5.1", "glm-5v-turbo",
    "minimax-m3", "kimi-k3-1", "kimi-k2.8-preview", "kimi-k2.7",
    "kimi-k2.6", "deepseek-v4-pro",
]
CN_META = {
    "hy4-preview": {"credits": "x0.29"},
    "hy3": {"credits": "x0.00"},
    "hy3-x": {"credits": "x0.05"},
    "deepseek-v4.1-flash": {"credits": "x0.11"},
}


class CatalogCreditProvenanceTests(unittest.TestCase):
    """The same x0.00 metadata is authoritative only when fetched live."""
    model = "glm-5.3"
    paid = "x2.75"
    free_control = "glm-5.2"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="wb-catalog-credits-")
        self.addCleanup(tmp.cleanup)
        self.cache_path = Path(tmp.name) / ".workbuddy" / "cache" / "acc-product-config-v3.json"
        home = patch.dict(os.environ, {"HOME": tmp.name, "USERPROFILE": tmp.name})
        home.start()
        self.addCleanup(home.stop)
        self.live = Mock(return_value=None)
        self.entry = {"id": self.model, "name": "from product config", "credits": "x0.00"}
        self.document = payload([self.model], {self.model: self.entry})
        self.archive_path = Path(tmp.name) / "catalog" / "product-config-cn.json"
        self.bundled = {"id": self.model, "name": "bundled", "credits": self.paid}
        static = [self.bundled, {"id": self.free_control, "credits": "x0.00"}]
        self.p = source_module("wb_proxy.py", """
            VIRTUAL_ALIAS_MODELS NON_CHAT_MODELS NON_CHAT_PREFIXES NON_CHAT_SUFFIXES NON_CHAT_IDS
            CN_UI_ORDER INTL_UI_ORDER VARIANT_SUFFIXES CATALOG_REFRESH_COOLDOWN
            _agent_model_lists parse_remote_catalog read_cached_remote_catalog product_config_path
            _read_product_config_dir read_product_config_models is_chat_model credits_is_free
            snapshot_credits curate_remote_catalog curated_live_sources merge_reasoning merge_catalog
            note_bundled_reasoning note_remote_catalog catalog_meta fetch_models refresh_catalog
            _FREE_MODELS_TTL _catalog_credits _local_free_models free_models_by_realm free_model_candidates catalog_cache_path
        """, os=os, json=json, time=time, wb_tiers=SimpleNamespace(ingest=lambda *args: None),
            CATALOG_CACHE_DIR=str(self.archive_path.parent),
            wb_accounts=SimpleNamespace(DAILY_CHAT_MODEL="deepseek-v4.1-flash"),
            wb_catalog=SimpleNamespace(STATIC_CN_MODELS=static, STATIC_INTL_MODELS=[], STATIC_MODELS=[]),
            fetch_remote_product_config=self.live, _lock=threading.Lock(), _catalog_lock=threading.Lock(),
            _models_cache={}, _free_models_cache={}, _catalog_refresh_at={}, _catalog_last_remote={},
            _catalog_meta={}, _catalog_fallback_log={}, log=lambda msg: None)

    def write_cache(self, document):
        self.cache_path.parent.mkdir(parents=True)
        self.cache_path.write_text(json.dumps(document), encoding="utf-8")

    def check_published(self, source, credits):
        entry = dict(self.p.fetch_models("cn"))[self.model]
        self.assertEqual(self.p.catalog_meta("cn")["source"], source)
        # A fallback to the bundled entry would also have the paid price. Make
        # sure the metadata was actually consumed from the source under test.
        self.assertEqual((entry["name"], entry["credits"]), (self.entry["name"], credits))
        self.live.assert_called_once_with("cn")

    def test_automatic_live_fetch_can_make_a_paid_model_free(self):
        self.live.return_value = self.p.parse_remote_catalog(self.document)
        self.check_published("remote", "x0.00")

    def test_modern_cache_cannot_make_a_paid_model_free(self):
        self.write_cache(self.document["data"])
        self.check_published("cache", self.paid)

    def test_legacy_cache_cannot_make_a_paid_model_free(self):
        # No agents[].models: only the legacy reader accepts this shape.
        self.write_cache({"models": [self.entry]})
        self.check_published("legacy", self.paid)

    def test_manual_refresh_publishes_the_live_zero_over_a_warm_paid_price(self):
        self.p._models_cache["cn"] = {"at": time.time(), "data": [(self.model, {"credits": self.paid})]}
        self.live.return_value = self.p.parse_remote_catalog(self.document)
        result = self.p.refresh_catalog("cn")
        self.assertTrue(result["ok"], result)
        self.check_published("remote", "x0.00")

    def write_stale_zero_prices(self):
        # The desktop file and the gateway's archived config are independent
        # inputs to automatic fallback. Neither can establish a paid promotion.
        self.write_cache(self.document["data"])
        self.archive_path.parent.mkdir(parents=True)
        self.archive_path.write_text(json.dumps(self.document), encoding="utf-8")

    def check_free_selection(self, expected):
        for consumer, select in (("credit guard", lambda: self.p.free_models_by_realm()["cn"]),
                                 ("fallback candidates", lambda: self.p.free_model_candidates("cn"))):
            with self.subTest(consumer=consumer):
                free = select()
                self.assertIn(self.free_control, free)
                self.assertEqual(self.model in free, expected, f"{consumer}: {free!r}")

    def test_stale_zero_cannot_make_a_bundled_paid_model_free(self):
        self.write_stale_zero_prices()
        # Cold start: neither consumer can rely on fetch_models having already
        # merged the stale desktop price with the bundled price.
        self.check_free_selection(False)
        self.live.assert_not_called()

    def test_live_paid_price_wins_over_stale_free_prices(self):
        self.write_stale_zero_prices()
        self.bundled["credits"] = "x0.00"  # A previous promotion has ended.
        remote = payload([self.model], {self.model: dict(self.entry, credits=self.paid)})
        self.live.return_value = self.p.parse_remote_catalog(remote)
        self.check_published("remote", self.paid)
        self.check_free_selection(False)

    def test_live_zero_can_make_a_bundled_paid_model_free_for_selection(self):
        self.live.return_value = self.p.parse_remote_catalog(self.document)
        self.check_published("remote", "x0.00")
        self.check_free_selection(True)

    def test_cache_only_price_still_works_on_cold_start(self):
        self.write_cache(payload(["fixture-cache-only"], {"fixture-cache-only": {"credits": "x0.00"}})["data"])
        self.assertIn("fixture-cache-only", self.p.free_models_by_realm()["cn"])
        self.assertIn("fixture-cache-only", self.p.free_model_candidates("cn"))
        self.live.assert_not_called()

    def test_unattributed_merge_defaults_to_the_paid_guard(self):
        entry = dict(self.p.merge_catalog([(self.model, self.entry)], realm="cn"))[self.model]
        self.assertEqual(entry["credits"], self.paid)


class RemoteCatalogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # The focused provenance tests above do not need the runtime import.
        global P, _TMP
        tmp = tempfile.TemporaryDirectory(prefix="wb-remote-")
        cls.addClassCleanup(tmp.cleanup)
        _TMP = tmp.name
        accounts = os.path.join(_TMP, "accounts")
        os.makedirs(accounts)
        env = patch.dict(os.environ, {"ACCOUNTS_DIR": accounts, "WB_PROXY_USAGE_DIR": _TMP,
                                      "WB_PROXY_CATALOG_DIR": _TMP, "HOME": _TMP, "USERPROFILE": _TMP})
        env.start()
        cls.addClassCleanup(env.stop)
        sys.path.insert(0, str(HERE.parent))
        cls.addClassCleanup(sys.path.remove, str(HERE.parent))
        import wb_proxy as P

    def setUp(self):
        P._models_cache["intl"] = {"at": 0.0, "data": None}
        P._models_cache["cn"] = {"at": 0.0, "data": None}
        P._free_models_cache.update({"at": 0.0, "data": None})
        self._orig = (P.fetch_remote_product_config,
                                P.read_product_config_models,
                                P.fetch_endpoint_models,
                                P.product_config_path)

    def tearDown(self):
        (P.fetch_remote_product_config, P.read_product_config_models,
         P.fetch_endpoint_models, P.product_config_path) = self._orig

    def test_credits_follow_the_endpoint_and_fall_back_for_a_pinned_model(self):
        """Pin a synthetic bundled model so this price test survives list changes."""
        mid = "fixture-curated"
        with patch.object(P.wb_catalog, "STATIC_INTL_MODELS", [{"id": mid, "credits": "x0.00"}]), \
                patch.object(P, "INTL_UI_ORDER", [mid]), \
                patch.object(P, "fetch_remote_product_config", side_effect=[
                    ([mid], {mid: {"credits": "x0.29"}}),
                    (["fixture-other"], {"fixture-other": {"credits": "x1.00"}}),
                ]):
            for expected in ("x0.29", "x0.00"):
                P._models_cache.pop("intl", None)
                entry = dict(P.fetch_models("intl"))[mid]
                self.assertEqual(entry["credits"], expected)
                self.assertEqual(P.model_entry(mid, entry)["credits"], expected)

    def test_parse_keeps_order_and_metadata(self):
        ids, meta = P.parse_remote_catalog(payload(INTL_IDS, INTL_META))
        self.assertEqual(ids, INTL_IDS)
        self.assertEqual(meta["grok-4.7"]["credits"], "x1.90")

    def test_parse_rejects_empty_and_odd_shapes(self):
        self.assertIsNone(P.parse_remote_catalog({"data": {"agents": []}}))
        self.assertIsNone(P.parse_remote_catalog(
            {"data": {"agents": [{"models": []}]}}))
        self.assertIsNone(P.parse_remote_catalog({}))
        self.assertIsNone(P.parse_remote_catalog(None))
        ids, _ = P.parse_remote_catalog(
            {"data": {"agents": {"cli": {"models": ["a", "b"]}}}})
        self.assertEqual(ids, ["a", "b"])

    def test_curate_applies_the_rules(self):
        curated = P.curate_remote_catalog("intl", INTL_IDS, INTL_META)
        self.assertEqual(curated, [m for m in INTL_IDS if m not in (
            "default-model", "fast-model", "balanced-model", "primary-model",
            "deep-model", "deepseek-v4.1-flash-sg")])
        self.assertIn("grok-4.7", curated)
        self.assertIn("hy4-preview-f", curated)

    def test_curate_prefers_the_free_sibling(self):
        ids = ["hy4-preview", "hy4-preview-f", "hy3", "hy3-x"]
        meta = {"hy4-preview": {"credits": "x0.29"},
             "hy4-preview-f": {"credits": "x0.00"},
             "hy3": {"credits": "x0.00"}, "hy3-x": {"credits": "x0.05"}}
        self.assertEqual(P.curate_remote_catalog("intl", ids, meta),
                    ["hy4-preview-f", "hy3"])

    def test_curate_keeps_a_paid_model_with_no_free_sibling(self):
        ids = ["grok-4.7", "glm-5.3"]
        meta = {"grok-4.7": {"credits": "x1.90"},
             "glm-5.3": {"credits": "x0.79"}}
        self.assertEqual(P.curate_remote_catalog("intl", ids, meta), ids)

    def test_fetch_models_uses_the_remote_and_orders_by_the_table(self):
        remote = ["fixture-extra", "fixture-second", "default-model", "fixture-first"]
        order = ["fixture-first", "fixture-pinned", "fixture-second"]
        bundled = [{"id": mid, "credits": "x0.25"} for mid in order]
        with patch.object(P.wb_catalog, "STATIC_INTL_MODELS", bundled), \
                patch.object(P, "INTL_UI_ORDER", order), \
                patch.object(P, "fetch_remote_product_config", return_value=(
                    remote, {mid: {"credits": "x1.00"} for mid in remote})) as fetch:
            self.assertEqual([m for m, _ in P.fetch_models("intl")],
                             ["fixture-first", "fixture-pinned", "fixture-second", "fixture-extra"])
            fetch.assert_called_once_with("intl")

    def test_cn_keeps_the_pinned_free_variant(self):
        # 实时 meta 为准：上游已下线 hy4-preview-f 且 hy4-preview 为收费 (0.29x) 时，如实对外宣告 hy4-preview
        P.fetch_remote_product_config = (
            lambda realm: (CN_IDS, CN_META) if realm == "cn" else None)
        ids = [m for m, _ in P.fetch_models("cn")]
        self.assertEqual(ids[0], "hy4-preview")
        self.assertIn("hy4-preview", ids)
        self.assertNotIn("hy4-preview-f", ids)
        self.assertNotIn("hy3-x", ids)         # -x variant
        self.assertNotIn("auto", ids)          # auto-router alias

    def test_remote_failure_falls_back_and_never_leaks_new_names(self):
        calls = []

        def boom(realm):
            calls.append(realm)
            return None

        P.fetch_remote_product_config = boom
        P.read_product_config_models = lambda realm=None: []
        P.fetch_endpoint_models = lambda: ["kimi-k3", "internal-only-model"]
        ids = [m for m, _ in P.fetch_models("intl")]
        self.assertEqual(calls, ["intl"])
        self.assertIn("kimi-k3", ids)
        self.assertIn("grok-4.7", ids)   # the bundled snapshot still fills names
        self.assertNotIn("internal-only-model", ids)  # endpoint keeps the table filter

    def test_live_reasoning_efforts_win_over_the_bundled_table(self):
        """The endpoint's reasoning block is the source of truth.

        deepseek-v4.1-flash used to be pinned to low/high/max in code, which
        silently overwrote whatever the live catalogue declared (the pin dates
        from before the gateway called /v3/config at all).
        """
        meta = dict(INTL_META)
        meta["deepseek-v4.1-flash"] = {
            "credits": "x0.00",
            "reasoning": {"supportedEfforts": ["low", "medium", "high"],
                          "defaultEffort": "medium"},
        }
        P.fetch_remote_product_config = (
            lambda realm: (INTL_IDS, meta) if realm == "intl" else None)
        entries = dict(P.fetch_models("intl"))
        item = P.model_entry("deepseek-v4.1-flash",
                             entries["deepseek-v4.1-flash"])
        self.assertEqual(item["reasoning_efforts"], ["low", "medium", "high"])
        self.assertEqual(item["reasoning_default_effort"], "medium")

    def test_bundled_efforts_fill_in_when_the_live_entry_has_none(self):
        """A silent live entry falls back to the snapshot, and says so once."""
        logged = []
        original_log = P.log
        P.log = lambda message, **kw: logged.append(message)
        try:
            P.fetch_remote_product_config = (
                lambda realm: (INTL_IDS, dict(INTL_META)) if realm == "intl" else None)
            P._catalog_fallback_log.pop("intl", None)
            entries = dict(P.fetch_models("intl"))
        finally:
            P.log = original_log
        item = P.model_entry("deepseek-v4.1-flash",
                             entries["deepseek-v4.1-flash"])
        self.assertEqual(item["reasoning_efforts"], ["low", "high", "max"])
        self.assertEqual(item["reasoning_default_effort"], "high")
        self.assertTrue(any("bundled table" in m for m in logged), logged)

    def test_bare_live_effort_keeps_the_model_selectable(self):
        """Issue #170: a bare live `effort` is the default, not a pin.

        The endpoint answers with {"effort": "high"} for deepseek-v4.1-flash
        while the bundled table knows the level is selectable. Taking the live
        block at face value dropped supportedEfforts, so /v1/models advertised
        the model as pinned to high - and every request was recorded at high
        even when the client sent max, the level it was really forwarded with.
        """
        meta = dict(INTL_META)
        meta["deepseek-v4.1-flash"] = {
            "credits": "x0.00",
            "reasoning": {"effort": "high", "summary": "auto"},
        }
        # This synthetic live-only model has no bundled supportedEfforts.
        fixed = "fixture-fixed-effort"
        meta[fixed] = {"credits": "x1.00", "reasoning": {"effort": "medium"}}
        logged = []
        original_log = P.log
        P.log = lambda message, **kw: logged.append(message)
        try:
            P.fetch_remote_product_config = (
                lambda realm: (INTL_IDS + [fixed], meta) if realm == "intl" else None)
            P._catalog_fallback_log.pop("intl", None)
            entries = dict(P.fetch_models("intl"))
        finally:
            P.log = original_log
        item = P.model_entry("deepseek-v4.1-flash",
                             entries["deepseek-v4.1-flash"])
        self.assertEqual(item["reasoning_efforts"], ["low", "high", "max"])
        self.assertEqual(item["reasoning_default_effort"], "high")
        self.assertNotIn("reasoning_fixed_effort", item)
        # The level the request really ran at follows the client again.
        self.assertIsNone(P.model_fixed_effort("deepseek-v4.1-flash"))
        self.assertEqual(
            P.upstream_effort_of({"reasoning_effort": "max"},
                                 "deepseek-v4.1-flash"),
            "max")
        # A model the live catalogue really does pin is untouched: no snapshot
        # supportedEfforts to restore, so its bare effort still pins it.
        pinned = P.model_entry(fixed, entries[fixed])
        self.assertEqual(pinned["reasoning_fixed_effort"], "medium")
        self.assertNotIn("reasoning_efforts", pinned)
        # And the shape is announced, not applied silently.
        self.assertTrue(any("bundled table" in m for m in logged), logged)

    def test_parse_reads_the_desktop_cache_shape(self):
        """The cache file is the same document without the "data" envelope."""
        ids, _ = P.parse_remote_catalog(
            {"agents": [{"name": "compact", "models": ["lite"]},
                        {"name": "cli", "models": ["a", "b"]}]})
        self.assertEqual(ids, ["a", "b"])   # cli wins over the other agent
        ids, _ = P.parse_remote_catalog(
            {"agents": [{"name": "planner", "models": ["a", "b", "c"]}]})
        self.assertEqual(ids, ["a", "b", "c"])

    def test_cached_desktop_file_drives_the_list_without_the_endpoint(self):
        P.fetch_remote_product_config = lambda realm: None
        P._free_models_cache.update({"at": 0.0, "data": None})
        payload = {"agents": [{"name": "cli",
                               "models": CN_IDS + ["new-model-9", "uncredited-model"]}],
                   "models": [{"id": "hy3", "credits": "x0.00"},
                              {"id": "new-model-9", "credits": "x1.50"}]}
        path = os.path.join(_TMP, "acc-product-config-v3.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        P.product_config_path = lambda realm: path
        P._models_cache["cn"] = {"at": 0.0, "data": None}
        ids = [m for m, _ in P.fetch_models("cn")]
        self.assertEqual(ids[0], "hy4-preview")
        self.assertNotIn("auto", ids)
        self.assertIn("new-model-9", ids)   # live-only name with credits ships, no release
        self.assertNotIn("uncredited-model", ids)  # unpriced model is hidden until credits configured


if __name__ == "__main__":
    unittest.main()
