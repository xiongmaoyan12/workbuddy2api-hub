"""Offline regression tests for the synthetic dashboard preview fixture.

Run: python -I tests/_test_preview_console.py
This imports only tests/_preview_console.py and exercises pure fixture functions;
it does not start a server, read dashboard.html, or contact any service.
"""
import ast
import importlib.util
import unittest
from pathlib import Path


FIXTURE_PATH = Path(__file__).with_name("_preview_console.py")
_spec = importlib.util.spec_from_file_location("preview_console_fixture", FIXTURE_PATH)
preview = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(preview)


class SyntheticCatalogTests(unittest.TestCase):
    def catalog(self, realm):
        return preview.payload("/v1/models", {"realm": [realm]}, "intl")["data"]

    def test_realm_counts_overlap_union_and_codearts_separation(self):
        intl = self.catalog("intl")
        cn = self.catalog("cn")
        codearts = self.catalog("codearts")
        intl_ids = {model["id"] for model in intl}
        cn_ids = {model["id"] for model in cn}
        codearts_ids = {model["id"] for model in codearts}

        self.assertEqual((len(intl), len(cn), len(codearts)), (5, 4, 2))
        self.assertEqual(intl_ids & cn_ids, {"preview-fast", "preview-reasoner"})
        self.assertEqual(intl_ids | cn_ids, {
            "preview-fast", "preview-reasoner", "preview-vision",
            "preview-pro-only", "preview-free", "preview-compact",
            "preview-fast-alias",
        })
        aliases = [model for model in intl if model.get("alias_target")]
        self.assertEqual(len(aliases), 1)
        alias = aliases[0]
        base = next(model for model in intl if model["id"] == alias["alias_target"])
        self.assertEqual(alias["id"], "preview-fast-alias")
        self.assertEqual(alias["alias_target"], base["id"])
        self.assertEqual(alias["credits"], base["credits"])
        self.assertEqual(alias["context_length"], base["context_length"])
        self.assertEqual(alias["max_output_tokens"], base["max_output_tokens"])
        self.assertEqual(alias["supports_tool_calls"], base["supports_tool_calls"])
        self.assertEqual(alias["supports_reasoning"], base["supports_reasoning"])
        self.assertEqual(alias["supports_vision"], base["supports_vision"])
        self.assertNotEqual(alias["id"], base["id"])
        self.assertFalse(any(model["id"] == alias["id"] for model in cn))
        self.assertTrue(all(model["realm"] == "intl" for model in intl))
        self.assertTrue(all(model["realm"] == "cn" for model in cn))
        self.assertEqual(codearts_ids, {"preview-codearts-benefit", "preview-codearts-partial"})
        self.assertTrue(all(model["realm"] == "codearts" for model in codearts))
        self.assertFalse(codearts_ids & (intl_ids | cn_ids))
        all_catalogue = preview.payload("/v1/models", {"realm": ["all"]}, "intl")["data"]
        self.assertEqual({model["id"] for model in all_catalogue},
                         intl_ids | cn_ids | codearts_ids)
        self.assertEqual(preview.payload("/codearts/overview", {}, "intl")["models"], codearts)
        self.assertEqual(preview.payload("/v1/models", {"realm": ["all"]}, "intl")["catalog"],
                         {"source": "synthetic-preview"})

    def test_codearts_catalogue_fields_preserve_missing_values(self):
        benefit, partial = self.catalog("codearts")

        self.assertEqual(benefit["id"], "preview-codearts-benefit")
        self.assertIs(benefit["benefit"], True)
        self.assertEqual(benefit["category"], "Synthetic coding")
        self.assertEqual(benefit["tags"], ["synthetic-codearts", "benefit-demo"])
        self.assertTrue(benefit["supports_tool_calls"])
        self.assertTrue(benefit["supports_reasoning"])
        self.assertTrue(benefit["supports_vision"])
        self.assertEqual(benefit["reasoning_efforts"], ["low", "high"])
        self.assertEqual(benefit["context_length"], 128000)
        self.assertEqual(benefit["max_output_tokens"], 16384)
        self.assertEqual(benefit["input_modalities"], ["text", "image"])
        self.assertNotIn("credits", benefit)  # A benefit marker never implies a free multiplier.

        self.assertEqual(partial["id"], "preview-codearts-partial")
        self.assertEqual(partial["model_category"], "Synthetic text")
        self.assertEqual(partial["tags"], ["synthetic-partial"])
        self.assertFalse(partial["supports_tool_calls"])
        for field in ("benefit", "category", "credits", "context_length",
                      "max_output_tokens", "supports_reasoning", "supports_vision"):
            self.assertNotIn(field, partial)

    def test_all_catalogue_records_are_fabricated_and_capabilities_vary(self):
        models = preview.payload("/v1/models", {"realm": ["all"]}, "intl")["data"]
        self.assertEqual(len(models), 9)  # Includes two separate CodeArts-only fixtures.
        alias = next(model for model in models if model.get("alias_target"))
        self.assertEqual(alias["alias_target"], "preview-fast")
        self.assertNotIn(alias["id"], {"preview-fast", "preview-reasoner", "preview-vision",
                                        "preview-pro-only", "preview-free", "preview-compact"})
        self.assertTrue(all(model["id"].startswith("preview-") for model in models))
        self.assertTrue(all(model["owned_by"] == "synthetic-preview" for model in models))
        self.assertTrue(all("no upstream request" in model["description"] for model in models))
        self.assertGreater(len({model["credits"] for model in models if "credits" in model}), 3)
        self.assertEqual(sum(bool(model.get("entitlement")) for model in models), 1)
        self.assertTrue(any(model["supports_vision"] for model in models))
        self.assertTrue(any(model["supports_tool_calls"] for model in models))
        self.assertTrue(any(model["supports_reasoning"] for model in models))
        self.assertTrue(any(model.get("reasoning_efforts") for model in models))

    def test_catalogue_has_no_backend_or_persisted_data_dependency(self):
        source = FIXTURE_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source)
        imports = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imports.append(node.module or "")
        self.assertFalse(any(name.startswith(("wb_", "requests", "httpx")) for name in imports))
        payload_source = __import__("inspect").getsource(preview.payload)
        self.assertNotIn("open(", payload_source)
        self.assertNotIn("read_text", payload_source)
        self.assertNotIn("read_bytes", payload_source)
        self.assertEqual(preview.ROWS, preview.make_rows())
        self.assertEqual(preview.NOW, 1796299200)
        self.assertEqual(preview.payload("/v1/models", {"realm": ["intl"]}, "cn")["data"],
                         self.catalog("intl"))

    def test_global_model_selection_is_configured_cross_realm_and_ram_friendly(self):
        initial = preview.payload("/agents/model-selection", {}, "intl")
        self.assertTrue(initial["configured"])
        self.assertEqual(initial["selected_models"], preview.SELECTION_INITIAL)
        self.assertIn("preview-vision", initial["selected_models"])  # intl-only
        self.assertIn("preview-compact", initial["selected_models"])  # cn-only
        self.assertEqual(initial["selected_models"],
                         preview.payload("/agents/model-selection", {}, "cn")["selected_models"])
        self.assertEqual(preview.normalise_model_selection(
            {"models": ["preview-fast", "preview-fast", "preview-compact"]}),
            ["preview-fast", "preview-compact"])
        self.assertEqual(preview.normalise_model_selection({"models": []}), [])
        codearts_ids = {model["id"] for model in self.catalog("codearts")}
        self.assertTrue(codearts_ids.isdisjoint(preview.MODEL_IDS))
        self.assertTrue(codearts_ids.isdisjoint(initial["selected_models"]))
        for codearts_id in codearts_ids:
            with self.subTest(codearts_id=codearts_id), self.assertRaises(ValueError):
                preview.normalise_model_selection({"models": [codearts_id]})
        with self.assertRaises(ValueError):
            preview.normalise_model_selection({"models": ["live-provider-model"]})
        with self.assertRaises(ValueError):
            preview.normalise_model_selection({"models": [None]})
        with self.assertRaises(ValueError):
            preview.normalise_model_selection({"models": [], "configured": False})

    def test_settings_preview_exercises_known_alias_mapping(self):
        settings = preview.payload("/settings", {}, "intl")
        self.assertTrue(settings["model_aliases_enabled"])
        self.assertEqual(settings["model_aliases"], {"preview-fast-alias": "preview-fast"})

    def test_fixed_health_success_failure_and_disabled_semantics(self):
        health = preview.payload("/models/health", {}, "intl")["models"]
        disabled = preview.payload("/models/disabled", {}, "intl")["disabled"]
        self.assertTrue(health["preview-fast"]["ok"])
        self.assertEqual(health["preview-fast"]["status"], 200)
        self.assertEqual(health["preview-fast"]["age_seconds"], 60)
        self.assertEqual(health["preview-fast"]["realm"], "intl")
        self.assertFalse(health["preview-reasoner"]["ok"])
        self.assertEqual(health["preview-reasoner"]["realm"], "intl")
        self.assertEqual(health["preview-reasoner"]["status"], 503)
        self.assertIn("no provider request", health["preview-reasoner"]["error"])
        self.assertIsNone(health.get("preview-vision"))  # no fabricated check result
        self.assertEqual(disabled, ["preview-compact"])
        self.assertIn("preview-compact", {model["id"] for model in self.catalog("cn")})


class SyntheticPerformanceTests(unittest.TestCase):
    @staticmethod
    def row(outcome, at):
        failed = outcome != "completed"
        return {"outcome": outcome, "at": at,
                "ttft_ms": None if failed else 100,
                "gen_ms": None if failed else 200,
                "elapsed_ms": 300, "tokens_per_sec": 5 if not failed else 0,
                "cache_hit_pct": 25 if not failed else 0}

    def test_success_rate_denominator_excludes_client_cancellations(self):
        rows = [self.row("completed", 10), self.row("failed", 9),
                self.row("upstream_aborted", 8), self.row("client_aborted", 7),
                self.row("client_aborted", 6)]
        perf = preview.performance(rows)
        self.assertEqual(perf["sampled"], 5)
        self.assertEqual(perf["success"], 1)
        self.assertEqual(perf["errors"], 2)
        self.assertEqual(perf["upstream_aborted"], 1)
        self.assertEqual(perf["client_aborted"], 2)
        self.assertEqual(perf["success_rate_pct"], 33.3)  # 1 / (1 success + 2 errors)
        self.assertEqual(perf["ttft_ms"]["samples"], 1)
        self.assertEqual(perf["wall_ms"]["samples"], 5)

    def test_empty_performance_and_empty_window_have_null_rates_and_metrics(self):
        empty = preview.performance([])
        self.assertEqual(empty["sampled"], 0)
        self.assertIsNone(empty["success_rate_pct"])
        for key in ("ttft_ms", "generation_ms", "wall_ms", "tokens_per_sec", "cache_hit_pct"):
            self.assertIsNone(empty[key])
        self.assertIsNone(preview.distribution([None, None]))

        result = preview.payload("/usage/perf", {
            "since": [str(preview.NOW)], "until": [str(preview.NOW)],
            "realm": ["intl"],
        }, "intl")
        self.assertEqual(result["sampled"], 0)
        self.assertEqual(result["success"], 0)
        self.assertEqual(result["errors"], 0)
        self.assertIsNone(result["success_rate_pct"])
        self.assertEqual(result["by_model"], {})
        self.assertEqual(result["by_model_realm"], {})
        self.assertEqual(result["by_model_acct"], {})
        self.assertIsNone(result["ttft_ms"])
        self.assertIsNone(result["wall_ms"])

    def test_fixed_all_time_perf_has_a_defined_nonzero_denominator(self):
        result = preview.payload("/usage/perf", {"range": ["all"], "realm": ["intl"]}, "intl")
        self.assertGreater(result["sampled"], 0)
        self.assertGreater(result["success"], 0)
        self.assertGreater(result["errors"], 0)
        self.assertGreater(result["client_aborted"], 0)
        expected = round(100 * result["success"] / (result["success"] + result["errors"]), 1)
        self.assertEqual(result["success_rate_pct"], expected)
        self.assertNotEqual(result["success_rate_pct"],
                            round(100 * result["success"] / result["sampled"], 1))


class PreviewSafetyTests(unittest.TestCase):
    def test_socket_csp_is_local_and_test_provider_routes_are_not_implemented(self):
        self.assertIn("connect-src 'self'", preview.CSP)
        self.assertIn("frame-ancestors 'none'", preview.CSP)
        self.assertIn("sandbox allow-scripts allow-same-origin allow-modals", preview.CSP)
        self.assertNotIn("allow-popups", preview.CSP)
        with self.assertRaises(KeyError):
            preview.payload("/models/test", {}, "intl")


if __name__ == "__main__":
    unittest.main(verbosity=2)
