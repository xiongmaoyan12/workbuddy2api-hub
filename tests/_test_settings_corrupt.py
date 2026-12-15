"""Unreadable settings must fail closed and remain recoverable.

Only temporary synthetic data is used; no installed account/settings directory
or network endpoint is read.

    python -B tests/_test_settings_corrupt.py
"""
import email
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from _isolated_dirs import isolated_data_dirs
_TMP = isolated_data_dirs("wb-settings-corrupt-")

import wb_proxy as proxy
import wb_settings


class LoginRequest(proxy.Handler):
    def __init__(self, directory):
        self.path = "/panel/login"
        self.command = "POST"
        self.request_version = "HTTP/1.1"
        self.close_connection = True
        self.client_address = ("127.0.0.1", 43210)
        body = json.dumps({"password": "admin"}).encode("utf-8")
        self._json_extra_headers = None
        self._json_etag = None
        self.key_entry = None
        self.headers = email.message_from_string(
            "Content-Length: %d\r\n" % len(body))
        self.rfile = io.BytesIO(body)
        self.wfile = io.BytesIO()
        self.status = None
        self.directory = directory

    def send_response(self, code, message=None):
        self.status = code

    def send_header(self, key, value):
        pass

    def end_headers(self):
        pass

    def log_message(self, fmt, *args):
        pass

    def dispatch(self):
        with mock.patch.object(proxy, "ACCOUNTS_DIR", self.directory):
            self.do_POST()
        return self.status, json.loads(self.wfile.getvalue().decode("utf-8"))

    def _error(self, status, message, kind="server_error", **fields):
        return self._json(status, {"error": {"message": message, "type": kind}, **fields})

    def _read_payload(self, allow_list=False):
        self._body_consumed = True
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))

    def _payload_or_error(self, allow_list=False):
        return self._read_payload(allow_list=allow_list)

    def _handle_expect_continue(self):
        pass

    def _discard_body(self):
        pass


class APIRequest(proxy.Handler):
    def __init__(self, directory, path="/v1/models", headers=None):
        self.path = path
        self.command = "GET"
        self.request_version = "HTTP/1.1"
        self.close_connection = True
        raw_headers = "".join("%s: %s\r\n" % item for item in (headers or {}).items())
        self.headers = email.message_from_string(raw_headers)
        self.client_address = ("127.0.0.1", 43211)
        self.wfile = io.BytesIO()
        self.status = None
        self.directory = directory
        self._json_extra_headers = None
        self._json_etag = None
        self.key_entry = None

    def send_response(self, code, message=None):
        self.status = code

    def send_header(self, key, value):
        pass

    def end_headers(self):
        pass

    def log_message(self, fmt, *args):
        pass

    def dispatch(self):
        with mock.patch.object(proxy, "ACCOUNTS_DIR", self.directory), \
                mock.patch.object(proxy, "API_KEY", "synthetic-launcher-key"):
            self.do_GET()
        return self.status, json.loads(self.wfile.getvalue().decode("utf-8"))

    def _error(self, status, message, kind="server_error", **fields):
        return self._json(status, {"error": {"message": message, "type": kind}, **fields})


class CorruptSettingsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="corrupt-settings-")
        self.addCleanup(self.temp.cleanup)
        self.directory = self.temp.name
        self.path = wb_settings.settings_path(self.directory)

    def _write(self, raw):
        with open(self.path, "wb") as stream:
            stream.write(raw)

    def test_utf8_bom_is_supported_and_valid_saves_keep_backup(self):
        original = b'\xef\xbb\xbf{"custom": {"keep": true}}'
        self._write(original)
        self.assertEqual(wb_settings.load(self.directory),
                         {"custom": {"keep": True}})
        wb_settings.set_api_key(self.directory, "synthetic-key")
        with open(self.path + ".bak", "rb") as stream:
            self.assertEqual(stream.read(), original)
        with open(self.path, encoding="utf-8") as stream:
            self.assertEqual(json.load(stream)["custom"], {"keep": True})

    def test_malformed_json_is_backed_up_and_default_password_fails_closed(self):
        original = b'{ definitely not json\n'
        self._write(original)
        self.assertFalse(wb_settings.panel_password_is_default(self.directory))
        with self.assertRaises(wb_settings.SettingsCorrupt):
            wb_settings.verify_panel_password(self.directory, "admin")
        error = wb_settings.settings_load_error(self.directory)
        self.assertIsNotNone(error)
        self.assertTrue(error["backup"])
        with open(error["backup"], "rb") as stream:
            self.assertEqual(stream.read(), original)

    def test_corrupt_file_is_never_overwritten_by_setter(self):
        original = b'{"old": '
        self._write(original)
        with self.assertRaises(wb_settings.SettingsCorrupt):
            wb_settings.set_api_key(self.directory, "synthetic-key")
        with open(self.path, "rb") as stream:
            self.assertEqual(stream.read(), original)

    def test_non_object_json_root_is_corrupt(self):
        self._write(b'["not", "an", "object"]')
        with self.assertRaises(wb_settings.SettingsCorrupt):
            wb_settings.verify_panel_password(self.directory, "admin")

    def test_login_returns_503_instead_of_using_default_password(self):
        self._write(b'{ broken')
        status, body = LoginRequest(self.directory).dispatch()
        self.assertEqual(status, 503)
        self.assertIn("unreadable", body["error"]["message"])

    def test_api_request_returns_503_when_settings_are_unreadable(self):
        self._write(b'{ broken')
        status, body = APIRequest(self.directory).dispatch()
        self.assertEqual(status, 503)
        self.assertIn("unreadable", body["error"]["message"])

    def test_valid_panel_session_cannot_read_defaulted_corrupt_settings(self):
        self._write(b'{ broken')
        token = proxy.PANEL.create()
        request = APIRequest(self.directory, path="/settings",
                             headers={"X-Panel-Token": token})
        status, body = request.dispatch()
        self.assertEqual(status, 503)
        self.assertIn("unreadable", body["error"]["message"])

    def test_api_key_auth_does_not_fail_open_when_settings_are_corrupt(self):
        self._write(b'{ broken')
        with mock.patch.object(proxy, "ACCOUNTS_DIR", self.directory):
            with self.assertRaises(wb_settings.SettingsCorrupt):
                proxy.identify_key("synthetic-key")


if __name__ == "__main__":
    unittest.main(verbosity=2)
