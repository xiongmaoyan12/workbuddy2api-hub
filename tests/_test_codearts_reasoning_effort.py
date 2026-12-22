"""CodeArts must account for the effort on the wire, not the client's spelling.

Run directly with python -B. Only named production definitions are loaded: no
proxy startup, settings, accounts, network, heartbeat threads or usage files.
"""
import ast
import base64
import io
import json
import sys
import time
import unittest
import urllib.request
import uuid
from functools import lru_cache
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock, patch


@lru_cache(maxsize=None)
def _definitions(path):
    tree = ast.parse(path.read_bytes(), filename=str(path))
    defs = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            defs[node.name] = node
            if node.name == "Handler":
                defs.update(("Handler." + m.name, m) for m in node.body
                            if isinstance(m, ast.FunctionDef))
        elif isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            defs[node.targets[0].id] = node
    return defs


def source_module(filename, names, **bindings):
    """Execute an explicit list of definitions in a fresh, test-owned module."""
    path = Path(__file__).resolve().parents[1] / filename
    defs = _definitions(path)
    tree = ast.Module(body=[defs[name] for name in names.split()], type_ignores=[])
    module = ModuleType(path.stem)
    vars(module).update(bindings)
    exec(compile(tree, str(path), "exec"), vars(module))
    return module


class Reply(io.BytesIO):
    """The transport's synthetic reply; credit sampling never touches an account."""
    def __init__(self, response, model, account, pool):
        super().__init__(response.getvalue())
        self._wb_billed_model = model

    def take_credit_baseline(self):
        return None

    def seed_credit_baseline(self, baseline):
        pass

    def preflight(self):
        pass


class Heartbeat:
    def __init__(self, write):
        self.write = write

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass


class CodeArtsEffortTests(unittest.TestCase):
    def setUp(self):
        usage = {"prompt_tokens": 2, "completion_tokens": 1, "total_tokens": 3}
        frame = b'data: ' + json.dumps({"choices": [], "usage": usage}).encode() + b'\n\n'
        self.post = Mock(side_effect=lambda req, timeout: io.BytesIO(frame))
        account = SimpleNamespace(uid="offline", proxy="", is_benefit=lambda model: False,
                                  models=[{"id": m, "max_tokens": 64} for m in ("GLM-5.2", "GLM-5.3-Flash")],
                                  pool=SimpleNamespace(config={"stream_timeout_seconds": 1}))
        # Request construction is real; the isolated module has no network opener.
        http = SimpleNamespace(request=SimpleNamespace(Request=urllib.request.Request))
        ca = source_module("wb_codearts.py", """
            CodeArtsError CodeArtsBadRequest REASONING_EFFORTS _requested_effort
            _flatten_content _valid_chat_id _derive_chat_id build_chat_body _canonical_model
            _model_output_limit _clamp_output_tokens _client_chat
        """, io=io, json=json, urllib=http, SNAP_HOST="https://offline.invalid", EP_CHAT="/chat",
            CodeArtsStream=Reply, _ot_session_enabled=lambda: False,
            _chat_headers=lambda *args: {}, _signed_headers=lambda acct, method, url, hdr, raw: hdr,
            _opener=lambda proxy: SimpleNamespace(open=self.post),
            load_config=lambda path: {"enabled": True}, configured_config=lambda cfg: cfg["enabled"])

        # Bypass account selection, not the final serializer or Request construction.
        def open_chat(config, body, session_key, allowed_accounts):
            stream, model = ca._client_chat(account, body, session_key)
            return stream, account, model
        ca.open_chat = open_chat
        self.ca = ca
        handlers = """
            _open_codearts_chat _handle_codearts_chat _handle_codearts_responses
            _handle_codearts_messages _chat_nonstream_response _chat_stream_response
            _responses_nonstream_response _responses_stream_response _responses_compaction_response
            _messages_nonstream_response _messages_stream_response
        """.split()
        self.persist = Mock()

        def events(upstream, model, holder):
            holder["usage"] = usage
            yield b"data: offline\n\n"

        self.p = source_module("wb_proxy.py", """
            normalize_roles normalize_tools merge_adjacent_tool_calls repack_tool_result_blocks
            cleanup_orphan_tool_calls _responses_input_to_messages _has_compaction_trigger
            additional_tools_from_input responses_to_chat _anthropic_text _anthropic_tool_choice
            _anthropic_system_text anthropic_tools_to_chat anthropic_effort_from_messages
            messages_to_chat client_facing_model strip_data_prefix clean_chunk_obj clean_chunk chat_usage_chunk
            normalize_usage_cache_aliases _extract_usage _best_cached_tokens record_upstream_usage
            record_usage sum_usage COMPACTION_PROMPT COMPACTION_ITEM_TYPES _looks_like_compaction_prompt
            _new_id _encode_compaction_summary _responses_usage
        """ + " ".join("Handler." + name for name in handlers),
            time=time, json=json, uuid=uuid, base64=base64, wb_time=time, wb_codearts=ca, POOL=None,
            CURRENT_REALM="intl", wb_pricing=SimpleNamespace(current_policy_id=lambda _: "offline"),
            ACCOUNTS_DIR="unused", log=lambda *a, **kw: None, key_label=lambda key: key,
            prompt_fingerprint=lambda msgs: {}, preserve_request_contract_enabled=lambda: False,
            local_web_tools_enabled=lambda: False, wb_settings=SimpleNamespace(egress_backoff_enabled=lambda _: False),
            cors_origin_allowed=lambda path: False, SSEHeartbeat=Heartbeat,
            iter_sse_lines=lambda stream, before_read: iter(stream),
            LeakedToolCallStreamFilter=lambda: SimpleNamespace(flush=lambda: ()),
            aggregate_stream=lambda *args: {"choices": [{"message": {"content": "offline summary"}}],
                                             "usage": usage},
            chat_to_messages=lambda chat: {}, chat_to_response=lambda *a, **kw: {},
            reasoning_only_response=lambda result: False, internal_calls_from_chat=lambda *a, **kw: [],
            stream_messages_events=events, stream_responses_events=events, clean_responses_frame=lambda f: f,
            _persist_usage=self.persist)
        # build_chat_body locally imports the proxy's message/tool normalizers.
        modules = patch.dict(sys.modules, {"wb_proxy": self.p})
        modules.start()
        self.addCleanup(modules.stop)
        handler = type("OfflineHandler", (), {name: getattr(self.p, name) for name in handlers})
        self.h = handler()
        self.h._key_allowed_accounts = lambda: None
        self.h._key_id = lambda: ""
        self.h.path = "/"
        self.h.send_response = self.h.send_header = self.h.end_headers = Mock()
        self.h._json = Mock()
        self.h.wfile = io.BytesIO()

    def check_request(self, api, stream, model, options, expected, *, compaction=False):
        self.post.reset_mock()
        self.persist.reset_mock()
        self.h._json.reset_mock()
        self.h.wfile = io.BytesIO()
        req = {"model": model, "stream": stream, **options}
        if api == "responses":
            req.update(input=["hello", {"type": "compaction_trigger"}] if compaction else "hello",
                       max_output_tokens=32)
            chat = self.p.responses_to_chat(req)
        else:
            req.update(messages=[{"role": "user", "content": "hello"}], max_tokens=32)
            chat = self.p.messages_to_chat(req) if api == "messages" else req

        writer = ("_responses_compaction_response" if compaction else
                  "_%s_%s_response" % (api, "stream" if stream else "nonstream"))
        with patch.object(self.h, writer, wraps=getattr(self.h, writer)) as write:
            if api == "chat":
                self.h._handle_codearts_chat(chat, "session", "codearts")
            elif api == "responses":
                self.h._handle_codearts_responses(chat, "session", model, stream,
                                                  self.p._has_compaction_trigger(req),
                                                  set(), {}, None, {}, time.time())
            else:
                self.h._handle_codearts_messages(chat, "session", model, stream, {}, time.time())
            write.assert_called_once()

        self.post.assert_called_once()
        wire = json.loads(self.post.call_args.args[0].data)
        if compaction:
            # CodeArts streams upstream in both cases. The usage row describes
            # the downstream response, not that upstream transport.
            self.assertIs(wire["stream"], True)
            if stream:
                self.assertIn(b"event: response.completed", self.h.wfile.getvalue())
                self.h._json.assert_not_called()
            else:
                self.h._json.assert_called_once()
                self.assertEqual(self.h._json.call_args.args[1]["output"][0]["type"], "compaction")
        self.persist.assert_called_once()
        row = self.persist.call_args.args[0]
        if expected is None:
            self.assertNotIn("reasoning_effort", wire)
            self.assertNotIn("reasoning_effort", row)
        else:
            self.assertEqual(wire["reasoning_effort"], expected)
        self.assertEqual((row.get("reasoning_effort"), row["realm"], row["stream"], row["total_tokens"]),
                         (wire.get("reasoning_effort"), "codearts", stream, 3))

    def test_chat(self):
        self.check_modes("chat", [("GLM-5.2", {"reasoningEffort": " XHigh "}, "xhigh"),
                                  ("glm-5.3-flash", {"reasoning_effort": "none"}, "low"),
                                  ("glm-5.2", {"thinking": {"type": "enabled"}}, "high"),
                                  ("glm-5.3-flash", {"thinking": {"type": "disabled"}}, "low"),
                                  ("glm-5.2", {"enable_thinking": False}, "none")])

    def test_responses(self):
        self.check_modes("responses", [("glm-5.2", {"reasoning": {"effort": " MaX "}}, "max"),
                                       ("glm-5.3-flash", {"reasoning": {"effort": "none"}}, "low")])

    def test_responses_compaction_records_wire_effort_realm_and_downstream_mode(self):
        for stream in (False, True):
            for requested, expected in (("none", "low"), (" MaX ", "max")):
                with self.subTest(stream=stream, requested=requested):
                    self.check_request("responses", stream, "glm-5.3-flash",
                                       {"reasoning": {"effort": requested}}, expected,
                                       compaction=True)

    def test_messages(self):
        self.check_modes("messages", [("glm-5.2", {"output_config": {"effort": " HIGH "}}, "high"),
                                      ("glm-5.3-flash", {"thinking": {"type": "disabled"}}, "low"),
                                      ("glm-5.2", {"thinking": {"type": "enabled", "budget_tokens": 32000}}, "xhigh")])

    def check_modes(self, api, cases):
        for stream in (False, True):
            for model, options, expected in cases + [("glm-5.2", {}, None)]:
                with self.subTest(api=api, stream=stream, model=model, options=options):
                    self.check_request(api, stream, model, options, expected)

    def test_unsupported_effort_is_rejected_before_transport(self):
        with self.assertRaisesRegex(self.ca.CodeArtsBadRequest, "reasoning_effort"):
            self.h._open_codearts_chat({"model": "glm-5.3-flash", "reasoning_effort": "medium",
                                        "messages": [{"role": "user", "content": "hello"}]}, "session")
        self.post.assert_not_called()
        self.persist.assert_not_called()


if __name__ == "__main__":
    unittest.main()
