"""Tests for app.py: settings and secrets, HTTP behaviour, and the database.

The database tests run only when a PostgreSQL server is reachable (see README);
they use their own temporary database.
"""
import asyncio
import base64
import http.client
import io
import json
import logging
import os
import sys
import threading
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    import psycopg
    import redis.exceptions
    import uvicorn
    import app
except ModuleNotFoundError:  # the packages are only installed in the Docker image
    psycopg = redis = uvicorn = app = None

SETTINGS_VARS = ("DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_SECRET_ARN",
                 "RECIPIENT_HMAC_KEY", "RECIPIENT_HMAC_KEY_PARAM", "APP_PASSWORD", "APP_PASSWORD_PARAM",
                 "CACHE_URL")
LOCAL_ENV = {"DB_HOST": "h", "DB_PORT": "5432", "DB_NAME": "n", "DB_USER": "u",
             "DB_PASSWORD": "db-secret", "RECIPIENT_HMAC_KEY": "hmac-secret",
             "APP_PASSWORD": "login-secret"}
EMAIL = (
    "From: Support <alerts@evil-sender.example>\n"
    "To: jane.doe@victim.example\n"
    "Subject: Very private subject\n"
    "\n"
    "Please log in at http://10.0.0.1/login\n"
)
PRIVATE_WORDS = ("evil-sender", "jane.doe", "private subject", "10.0.0.1")


def fake_settings():
    return app.Settings("h", "5432", "n", "u", "p", b"test-key", "i-test",
                        app_password="pw-test")


@unittest.skipIf(app is None, "web packages not installed")
class SettingsTest(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        for name in SETTINGS_VARS:
            os.environ.pop(name, None)
        instance = mock.patch.object(app, "read_instance_id", return_value="i-test")
        instance.start()
        self.addCleanup(instance.stop)

    def test_local_settings_come_from_environment_without_aws(self):
        os.environ.update(LOCAL_ENV)
        with mock.patch.object(app, "aws_client", side_effect=AssertionError("AWS called")):
            settings = app.load_settings()
        self.assertEqual((settings.db_host, settings.db_user, settings.db_password),
                         ("h", "u", "db-secret"))
        self.assertEqual(settings.hmac_key, b"hmac-secret")
        self.assertEqual(settings.app_password, "login-secret")
        self.assertEqual(settings.served_by, "i-test")

    def test_secrets_are_not_in_repr(self):
        os.environ.update(LOCAL_ENV)
        text = repr(app.load_settings())
        self.assertNotIn("db-secret", text)
        self.assertNotIn("hmac-secret", text)
        self.assertNotIn("login-secret", text)

    def test_each_required_variable_missing_stops_startup(self):
        for name in LOCAL_ENV:
            os.environ.update(LOCAL_ENV)
            del os.environ[name]
            with self.subTest(name), self.assertRaisesRegex(RuntimeError, name):
                app.load_settings()

    def test_aws_secrets(self):
        os.environ.update(LOCAL_ENV, DB_SECRET_ARN="arn:x", RECIPIENT_HMAC_KEY_PARAM="/p/key",
                          APP_PASSWORD_PARAM="/p/pw")
        client = mock.Mock()
        client.get_secret_value.return_value = {
            "SecretString": json.dumps({"username": "aws-user", "password": "aws-pass"})}
        values = {"/p/key": "ssm-key", "/p/pw": "ssm-pw"}
        client.get_parameter.side_effect = lambda Name, WithDecryption: {
            "Parameter": {"Value": values[Name]}}
        with mock.patch.object(app, "aws_client", return_value=client):
            settings = app.load_settings()
        self.assertEqual((settings.db_user, settings.db_password), ("aws-user", "aws-pass"))
        self.assertEqual(settings.hmac_key, b"ssm-key")
        self.assertEqual(settings.app_password, "ssm-pw")
        client.get_secret_value.assert_called_once_with(SecretId="arn:x")
        client.get_parameter.assert_any_call(Name="/p/key", WithDecryption=True)
        client.get_parameter.assert_any_call(Name="/p/pw", WithDecryption=True)

    def test_aws_failure_has_no_fallback_and_hides_the_cause(self):
        os.environ.update(LOCAL_ENV, DB_SECRET_ARN="arn:x", RECIPIENT_HMAC_KEY_PARAM="/p/key",
                          APP_PASSWORD_PARAM="/p/pw")
        client = mock.Mock()
        client.get_secret_value.side_effect = ValueError("leak-sentinel")
        client.get_parameter.side_effect = ValueError("leak-sentinel")
        with mock.patch.object(app, "aws_client", return_value=client):
            for load in (app.load_db_credentials, app.load_hmac_key, app.load_app_password):
                with self.assertRaises(RuntimeError) as caught:
                    load()
                self.assertNotIn("leak-sentinel", str(caught.exception))
                self.assertTrue(caught.exception.__suppress_context__)

    def test_empty_aws_values_are_rejected(self):
        os.environ.update(DB_SECRET_ARN="arn:x", RECIPIENT_HMAC_KEY_PARAM="/p/key",
                          APP_PASSWORD_PARAM="/p/pw")
        client = mock.Mock()
        client.get_secret_value.return_value = {
            "SecretString": json.dumps({"username": "a", "password": ""})}
        client.get_parameter.return_value = {"Parameter": {"Value": ""}}
        with mock.patch.object(app, "aws_client", return_value=client):
            for load in (app.load_db_credentials, app.load_hmac_key, app.load_app_password):
                with self.assertRaises(RuntimeError):
                    load()


def basic(user, password):
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


@unittest.skipIf(app is None, "web packages not installed")
class LoginCheckTest(unittest.TestCase):
    def test_the_right_login_is_accepted(self):
        self.assertTrue(app.check_login(basic("admin", "pw"), "pw"))
        self.assertTrue(app.check_login(basic("admin", "pw").replace("Basic", "basic"), "pw"))

    def test_anything_else_is_refused(self):
        cases = [
            (None, "pw"),
            (basic("admin", "nope"), "pw"),
            (basic("root", "pw"), "pw"),
            (basic("admin", ""), "pw"),
            (basic("admin", ""), ""),
            ("Basic !!!", "pw"),
            ("Bearer pw", "pw"),
            ("Basic " + base64.b64encode(b"no-colon").decode(), "pw"),
            ("Basic " + base64.b64encode(b"\xff\xfe:\xff").decode(), "pw"),
        ]
        for header, password in cases:
            with self.subTest(header=header, password=password):
                self.assertFalse(app.check_login(header, password))


@unittest.skipIf(app is None, "web packages not installed")
class LoginGuardScopeTest(unittest.TestCase):
    def drive(self, scope):
        inner, sent = mock.AsyncMock(), []

        async def send(message):
            sent.append(message)

        asyncio.run(app.LoginGuard(inner)(scope, mock.AsyncMock(), send))
        return inner, sent

    def test_websocket_is_closed_without_calling_the_app(self):
        inner, sent = self.drive({"type": "websocket", "path": "/ws"})
        inner.assert_not_called()
        self.assertEqual(sent, [{"type": "websocket.close", "code": 1008}])

    def test_lifespan_passes_through(self):
        inner, _ = self.drive({"type": "lifespan"})
        inner.assert_called_once()


@unittest.skipIf(app is None, "web packages not installed")
class InstanceIdTest(unittest.TestCase):
    def test_reads_id_with_a_session_token(self):
        opener = mock.Mock()
        opener.open.side_effect = [io.BytesIO(b"token-1"), io.BytesIO(b"i-0abc")]
        with mock.patch.object(app.urllib.request, "build_opener", return_value=opener):
            self.assertEqual(app.read_instance_id(), "i-0abc")
        token_request, id_request = (call.args[0] for call in opener.open.call_args_list)
        self.assertEqual(token_request.get_method(), "PUT")
        self.assertEqual(id_request.get_header("X-aws-ec2-metadata-token"), "token-1")

    def test_falls_back_to_hostname_off_ec2(self):
        opener = mock.Mock()
        opener.open.side_effect = OSError("unreachable")
        with mock.patch.object(app.urllib.request, "build_opener", return_value=opener), \
                mock.patch.object(app.socket, "gethostname", return_value="laptop"), \
                self.assertLogs("uvicorn.error", "WARNING"):
            self.assertEqual(app.read_instance_id(), "laptop")


class FakeCache:
    def __init__(self):
        self.data = {}
        self.ttls = {}
        self.get = mock.Mock(side_effect=self.data.get)

    def set(self, key, value, ex=None):
        self.data[key] = value
        self.ttls[key] = ex


class BrokenCache:
    def get(self, key):
        raise redis.exceptions.ConnectionError("rep:secret-domain.example")

    def set(self, key, value, ex=None):
        raise redis.exceptions.ConnectionError("rep:secret-domain.example")


@unittest.skipIf(app is None, "web packages not installed")
class CacheTest(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        for name in SETTINGS_VARS:
            os.environ.pop(name, None)
        self.row = app.detector.SenderReputationRow(
            "example.com", 3, 1, "2026-01-01T00:00:00+00:00", "2026-01-02T00:00:00+00:00")
        self.database = mock.Mock(return_value=self.row)
        patcher = mock.patch.object(app, "read_sender_reputation", self.database)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.settings = fake_settings()

    def test_no_cache_url_means_no_cache(self):
        self.assertIsNone(app.open_cache(""))

    def test_bad_cache_url_means_no_cache(self):
        with self.assertLogs("uvicorn.error", level="WARNING") as logs:
            self.assertIsNone(app.open_cache("valkey://x"))
        self.assertTrue(logs.output)
        self.assertNotIn("valkey://x", "\n".join(logs.output))

    def test_settings_read_cache_url(self):
        os.environ.update(LOCAL_ENV)
        with mock.patch.object(app, "read_instance_id", return_value="i-test"):
            self.assertEqual(app.load_settings().cache_url, "")
            os.environ["CACHE_URL"] = "redis://x:6379"
            self.assertEqual(app.load_settings().cache_url, "redis://x:6379")

    def test_miss_reads_database_and_fills_cache(self):
        cache = FakeCache()
        self.assertEqual(app.load_reputation(self.settings, cache, "example.com"), self.row)
        self.assertEqual(json.loads(cache.data["rep:example.com"])["times_seen"], 3)
        self.assertEqual(cache.ttls["rep:example.com"], 600)
        self.database.assert_called_once()

    def test_hit_skips_database(self):
        cache = FakeCache()
        app.load_reputation(self.settings, cache, "example.com")
        self.assertEqual(app.load_reputation(self.settings, cache, "example.com"), self.row)
        self.assertEqual(self.database.call_count, 1)

    def test_broken_cache_falls_back_to_database(self):
        with self.assertLogs("uvicorn.error", level="WARNING") as logs:
            row = app.load_reputation(self.settings, BrokenCache(), "secret-domain.example")
        self.assertEqual(row, self.row)
        self.assertTrue(logs.output)  # the get and the put each log a warning
        self.assertNotIn("secret-domain", "\n".join(logs.output))

    def test_garbage_value_is_a_miss(self):
        wrong_types = ('{"sender_domain":"example.com","times_seen":null,"times_flagged":0,'
                       '"first_seen":"2026-01-01T00:00:00+00:00",'
                       '"last_seen":"2026-01-01T00:00:00+00:00"}')
        for garbage in ("not json", '{"x": 1}', wrong_types):
            with self.subTest(garbage):
                cache = FakeCache()
                cache.data["rep:example.com"] = garbage
                self.assertEqual(app.load_reputation(self.settings, cache, "example.com"), self.row)

    def test_no_domain_touches_nothing(self):
        cache = FakeCache()
        self.assertIsNone(app.load_reputation(self.settings, cache, None))
        cache.get.assert_not_called()
        self.database.assert_not_called()

    def test_save_writes_through(self):
        def save(settings, result):
            return replace(result, sender_reputation=reputation)

        self.database.return_value = None
        for reputation in (replace(self.row, sender_domain="evil-sender.example", times_seen=5),
                           None):
            with self.subTest(reputation=reputation), \
                    mock.patch.object(app, "save_scan", side_effect=save):
                cache = FakeCache()
                app.scan_email(self.settings, EMAIL, cache)
                if reputation:
                    cached = json.loads(cache.data["rep:evil-sender.example"])
                    self.assertEqual(cached["times_seen"], 5)
                else:
                    self.assertEqual(cache.data, {})


class LogCapture(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []
        self.seen = []

    def emit(self, record):
        # The handler sits on two loggers, so one record can arrive twice.
        if any(record is earlier for earlier in self.seen):
            return
        self.seen.append(record)
        self.lines.append(self.format(record))


@unittest.skipIf(app is None, "web packages not installed")
class HttpTest(unittest.TestCase):
    """A real uvicorn server on a free port, with the database replaced by fakes."""

    @classmethod
    def setUpClass(cls):
        cls.startup = [mock.patch.object(app, "load_settings", return_value=fake_settings()),
                       mock.patch.object(app, "apply_schema")]
        for patcher in cls.startup:
            patcher.start()
        cls.server = uvicorn.Server(uvicorn.Config(app.app, port=0, log_config=None))
        cls.thread = threading.Thread(target=cls.server.run, daemon=True)
        cls.thread.start()
        while not cls.server.started:
            time.sleep(0.01)
        cls.port = cls.server.servers[0].sockets[0].getsockname()[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.should_exit = True
        cls.thread.join(timeout=5)
        for patcher in cls.startup:
            patcher.stop()

    def setUp(self):
        self.saved = []
        self.history_requests = []
        self.reputation = None
        self.patch("read_sender_reputation", self.fake_reputation)
        self.patch("save_scan", self.fake_save)
        self.patch("connect", mock.Mock(side_effect=AssertionError("real DB used")))
        self.logs = LogCapture()
        logging.getLogger().addHandler(self.logs)
        logger = logging.getLogger("uvicorn.error")
        logger.addHandler(self.logs)
        old_level = logger.level
        logger.setLevel(logging.INFO)
        self.addCleanup(logger.setLevel, old_level)
        self.addCleanup(logger.removeHandler, self.logs)
        self.addCleanup(logging.getLogger().removeHandler, self.logs)

    def patch(self, name, replacement):
        patcher = mock.patch.object(app, name, replacement)
        patcher.start()
        self.addCleanup(patcher.stop)

    def fake_reputation(self, settings, domain):
        self.history_requests.append(domain)
        return self.reputation

    def fake_save(self, settings, result):
        self.saved.append(result)
        return replace(result, scan=replace(result.scan, id=41))

    def request(self, method, path, body=None, headers=None, auth=("admin", "pw-test")):
        headers = dict(headers or {})
        if auth is not None:
            headers["Authorization"] = basic(*auth)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        self.addCleanup(conn.close)
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        self.response_headers = response.headers
        return response.status, response.read()

    def upload(self, data, chunked=False):
        head = (b'--B\r\nContent-Disposition: form-data; name="file"; filename="a.eml"\r\n'
                b"Content-Type: text/plain\r\n\r\n")
        body = head + data + b"\r\n--B--\r\n"
        if chunked:  # no Content-Length header
            body = iter([body[i:i + 65536] for i in range(0, len(body), 65536)])
        status, raw = self.request("POST", "/analyze", body,
                                   {"Content-Type": "multipart/form-data; boundary=B"})
        return status, json.loads(raw)

    def assert_nothing_private_logged(self):
        text = "\n".join(self.logs.lines).lower()
        for word in PRIVATE_WORDS:
            self.assertNotIn(word, text)

    def test_health_needs_no_login(self):
        self.assertEqual(self.request("GET", "/health", auth=None), (200, b'{"status":"ok"}'))

    def test_head_health_needs_no_login(self):
        self.assertEqual(self.request("HEAD", "/health", auth=None)[0], 200)

    def test_health_ignores_a_bad_authorization_header(self):
        status, _ = self.request("GET", "/health", headers={"Authorization": "Basic !!!"},
                                 auth=None)
        self.assertEqual(status, 200)
        self.assertFalse(any("login failed" in line for line in self.logs.lines))

    def test_every_other_path_needs_login(self):
        for method, path in (("GET", "/"), ("GET", "/nope"), ("GET", "/docs"),
                             ("POST", "/analyze")):
            with self.subTest(path=path):
                self.assertEqual(self.request(method, path, auth=None)[0], 401)
                self.assertEqual(self.response_headers["WWW-Authenticate"],
                                 'Basic realm="Phishing Detector", charset="UTF-8"')

    def test_wrong_login_is_refused_and_logged_without_details(self):
        sent = [("admin", "wrong-guess-sentinel"), ("root-sentinel", "pw-test")]
        for auth in sent:
            self.assertEqual(self.request("GET", "/", auth=auth)[0], 401)
        text = "\n".join(self.logs.lines)
        self.assertEqual(sum("login failed" in line for line in self.logs.lines), 2)
        for secret in ("wrong-guess-sentinel", "root-sentinel", "pw-test",
                       *(basic(*auth).split()[1] for auth in sent)):
            self.assertNotIn(secret, text)

    def test_no_login_is_not_logged(self):
        self.request("GET", "/", auth=None)
        self.assertFalse(any("login failed" in line for line in self.logs.lines))

    def test_unauthenticated_upload_is_refused_before_reading(self):
        status, _ = self.request("POST", "/analyze", b"a&" * 1000,
                                 {"Content-Type": "application/x-www-form-urlencoded"}, auth=None)
        self.assertEqual(status, 401)  # not 415
        head = (b'--B\r\nContent-Disposition: form-data; name="file"; filename="a.eml"\r\n'
                b"Content-Type: text/plain\r\n\r\n")
        body = head + b"a " * (app.MAX_BODY_BYTES // 2 + 1000) + b"\r\n--B--\r\n"
        status, _ = self.request("POST", "/analyze", body,
                                 {"Content-Type": "multipart/form-data; boundary=B"}, auth=None)
        self.assertEqual(status, 401)  # not 413
        self.assertEqual(self.saved, [])

    def test_every_response_says_no_store(self):
        for path, auth in (("/health", None), ("/", ("admin", "pw-test")), ("/", None),
                           ("/nope", ("admin", "pw-test"))):
            with self.subTest(path=path, auth=auth):
                self.request("GET", path, auth=auth)
                self.assertEqual(self.response_headers["Cache-Control"], "no-store")

    def test_health_and_page(self):
        self.assertEqual(self.request("GET", "/health"), (200, b'{"status":"ok"}'))
        status, _ = self.request("GET", "/")
        self.assertEqual(status, 200)

    def test_there_is_no_scan_list(self):
        self.assertEqual(self.request("GET", "/scans")[0], 404)

    def test_range_header_is_ignored(self):
        # FileResponse in this Starlette version parses crafted ranges very slowly.
        status, page = self.request("GET", "/", headers={"Range": "bytes=0-9"})
        self.assertEqual(status, 200)
        self.assertTrue(page.endswith(b"</html>\n"))

    def test_huge_multipart_header_is_rejected_quickly(self):
        body = (b'--B\r\nContent-Disposition: form-data; name="file"' + b";" * 2_000_000
                + b"\r\n\r\nx\r\n--B--\r\n")
        started = time.monotonic()
        status, _ = self.request("POST", "/analyze", body,
                                 {"Content-Type": "multipart/form-data; boundary=B"})
        self.assertEqual(status, 400)
        self.assertLess(time.monotonic() - started, 1)

    def test_only_the_documented_routes_exist(self):
        for path in ("/docs", "/redoc", "/openapi.json"):
            self.assertEqual(self.request("GET", path)[0], 404, path)

    def test_analyze_saves_and_returns_the_result(self):
        status, body = self.upload(EMAIL.encode())
        self.assertEqual(status, 200, body)
        self.assertEqual(list(body), ["scan", "indicators", "sender_reputation"])
        self.assertEqual(body["scan"]["id"], 41)
        self.assertEqual(body["scan"]["served_by"], "i-test")
        self.assertEqual(self.history_requests, ["evil-sender.example"])
        self.assertIn("scan saved id=41", "\n".join(self.logs.lines))
        self.assert_nothing_private_logged()

    def test_analyze_works_with_broken_cache(self):
        old_cache = app.app.state.cache
        app.app.state.cache = BrokenCache()
        self.addCleanup(setattr, app.app.state, "cache", old_cache)
        self.reputation = app.detector.SenderReputationRow(
            "evil-sender.example", 4, 3, "2026-01-01T00:00:00+00:00", "2026-02-01T00:00:00+00:00")
        status, body = self.upload(EMAIL.encode())
        self.assertEqual(status, 200, body)
        # The history came from the database fallback.
        self.assertEqual(self.history_requests, ["evil-sender.example"])
        self.assertEqual([i["type"] for i in body["indicators"]].count("history"), 1)
        self.assert_nothing_private_logged()

    def test_stored_history_is_scored(self):
        self.reputation = app.detector.SenderReputationRow(
            "evil-sender.example", 4, 3, "2026-01-01T00:00:00+00:00", "2026-02-01T00:00:00+00:00")
        _, body = self.upload(EMAIL.encode())
        history = [i for i in body["indicators"] if i["type"] == "history"]
        self.assertEqual(len(history), 1)
        self.assertGreater(history[0]["points"], 0)

    def test_bad_uploads_get_400_and_save_nothing(self):
        for name, data in (("empty", b""), ("blank", b" \r\n \n"), ("bom only", b"\xef\xbb\xbf"),
                           ("latin-1", b"caf\xe9"), ("utf-16", "hi".encode("utf-16")),
                           ("binary", b"PK\x00\x00")):
            with self.subTest(name):
                status, body = self.upload(data)
                self.assertEqual(status, 400, body)
                self.assertIsInstance(body["detail"], str)
        self.assertEqual(self.saved, [])

    def test_missing_file_field_gets_422(self):
        status, raw = self.request("POST", "/analyze")
        self.assertEqual(status, 422)
        self.assertIsInstance(json.loads(raw)["detail"], str)

    def test_invalid_request_is_not_echoed_or_logged(self):
        # A text field instead of a file. With utf-7 it decodes to a lone surrogate,
        # which cannot be written back out.
        for charset, value in (("utf-8", "secretword"), ("utf-7", "+2AA-secretword")):
            with self.subTest(charset):
                body = (f'--B\r\nContent-Disposition: form-data; name="file"\r\n\r\n'
                        f"{value}\r\n--B--\r\n").encode()
                content_type = f"multipart/form-data; boundary=B; charset={charset}"
                status, raw = self.request("POST", "/analyze", body, {"Content-Type": content_type})
                self.assertEqual(status, 422, raw)
                self.assertNotIn(b"secretword", raw)
        self.assertNotIn("secretword", "\n".join(self.logs.lines))

    def test_a_file_one_byte_over_the_limit_gets_413(self):
        status, body = self.upload(b"a" * (app.MAX_FILE_BYTES + 1))
        self.assertEqual(status, 413, body)
        self.assertEqual(self.saved, [])

    def test_urlencoded_body_is_refused_without_being_parsed(self):
        # The spellings Starlette would parse; the guard uses the same header parser.
        for content_type in ("application/x-www-form-urlencoded",
                             "application/x-www-form-urlencoded; charset=utf-8",
                             "Application/X-WWW-Form-Urlencoded"):
            with self.subTest(content_type):
                status, raw = self.request("POST", "/analyze", b"a&" * 1000,
                                           {"Content-Type": content_type})
                self.assertEqual(status, 415, raw)

    def test_oversized_upload_gets_413_with_or_without_content_length(self):
        data = b"a " * (app.MAX_BODY_BYTES // 2 + 1000)
        for chunked in (False, True):
            with self.subTest(chunked=chunked):
                status, body = self.upload(data, chunked=chunked)
                self.assertEqual(status, 413, body)
        self.assertEqual(self.saved, [])

    def test_a_file_of_exactly_the_limit_is_accepted(self):
        status, body = self.upload((b"a" * 1023 + b"\n") * (5 * 1024))
        self.assertEqual(status, 200, body)

    def test_duration_covers_the_history_lookup(self):
        def slow_reputation(settings, domain):
            time.sleep(0.2)

        self.patch("read_sender_reputation", slow_reputation)
        _, body = self.upload(EMAIL.encode())
        self.assertGreaterEqual(body["scan"]["duration_ms"], 200)

    def test_large_accepted_upload_stays_in_memory(self):
        rolled_to_disk = []
        read = app.read_email_text

        def spy(upload):
            rolled_to_disk.append(upload.file._rolled)
            return read(upload)

        self.patch("read_email_text", spy)
        status, _ = self.upload(b"just words\n" * 300_000)  # about 3 MB
        self.assertEqual(status, 200)
        self.assertEqual(rolled_to_disk, [False])

    def test_detector_crash_gets_500_without_logging_content(self):
        self.patch("run_detector", mock.Mock(side_effect=ValueError(EMAIL)))
        status, body = self.upload(EMAIL.encode())
        self.assertEqual(status, 500)
        self.assertNotIn("private", body["detail"].lower())
        self.assertIn("ValueError", "\n".join(self.logs.lines))
        self.assert_nothing_private_logged()

    def test_database_errors_are_json_and_do_not_log_the_message(self):
        for error, expected in ((psycopg.OperationalError(EMAIL), 503),
                                (psycopg.errors.CheckViolation(EMAIL), 500),
                                (psycopg.errors.ProgramLimitExceeded(EMAIL), 500)):
            with self.subTest(type(error).__name__):
                self.patch("save_scan", mock.Mock(side_effect=error))
                status, body = self.upload(EMAIL.encode())
                self.assertEqual(status, expected, body)
                self.assertIn("detail", body)
        self.assert_nothing_private_logged()

    def test_health_answers_while_scans_are_blocked(self):
        release = threading.Event()
        self.addCleanup(release.set)

        def slow_save(settings, result):
            release.wait(10)
            return self.fake_save(settings, result)

        self.patch("save_scan", slow_save)
        uploader = threading.Thread(target=self.upload, args=(EMAIL.encode(),))
        uploader.start()
        started = time.monotonic()
        self.assertEqual(self.request("GET", "/health")[0], 200)
        self.assertLess(time.monotonic() - started, 5)
        release.set()
        uploader.join()


def database_settings():
    """Settings for the compose database, or None when it cannot be reached."""
    if app is None or not os.getenv("DB_HOST"):
        return None
    settings = app.Settings(os.environ["DB_HOST"], os.environ["DB_PORT"], os.environ["DB_NAME"],
                            os.environ["DB_USER"], os.environ["DB_PASSWORD"], b"k", "i-test")
    try:
        app.connect(settings).close()
    except psycopg.OperationalError:
        return None
    return settings


@unittest.skipIf(database_settings() is None, "no database reachable")
class DatabaseTest(unittest.TestCase):
    def setUp(self):
        server = database_settings()
        name = f"phishing_test_{os.getpid()}"
        self.admin = psycopg.connect(host=server.db_host, port=server.db_port,
                                     dbname=server.db_name, user=server.db_user,
                                     password=server.db_password, autocommit=True)
        self.addCleanup(self.admin.close)
        self.admin.execute(f"DROP DATABASE IF EXISTS {name}")
        self.admin.execute(f"CREATE DATABASE {name}")
        self.addCleanup(self.admin.execute, f"DROP DATABASE {name}")
        self.settings = replace(server, db_name=name)

    def result(self, text=EMAIL, **scan_changes):
        result = app.run_detector(text, b"k", lambda domain: None)
        return replace(result, scan=replace(result.scan, **scan_changes))

    def count(self, table):
        with app.connect(self.settings) as conn:
            return conn.execute(f"SELECT count(*) AS n FROM {table}").fetchone()["n"]

    def test_schema_can_be_applied_by_two_instances_at_once(self):
        errors = []

        def apply():
            try:
                app.apply_schema(self.settings)
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=apply) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])

    def test_save_returns_real_ids_and_updates_reputation(self):
        app.apply_schema(self.settings)
        first = app.save_scan(self.settings, self.result(verdict="phishing"))
        second = app.save_scan(self.settings, self.result(verdict="clean"))
        self.assertEqual(second.scan.id, first.scan.id + 1)
        self.assertTrue(second.indicators)
        self.assertEqual({i.scan_id for i in second.indicators}, {second.scan.id})
        self.assertEqual(second.sender_reputation.times_seen, 2)
        self.assertEqual(second.sender_reputation.times_flagged, 1)
        stored = app.read_sender_reputation(self.settings, "evil-sender.example")
        self.assertEqual(stored, second.sender_reputation)

    def test_many_indicators_and_awkward_text_are_stored_as_given(self):
        app.apply_schema(self.settings)
        result = self.result()
        detail = "tab\there, newline\nhere, back\\slash \\N, \u05e9\u05dc\u05d5\u05dd"
        many = [replace(result.indicators[0], detail=detail)] * 5000
        saved = app.save_scan(self.settings, replace(result, indicators=many))
        self.assertEqual(len(saved.indicators), 5000)
        self.assertEqual({i.detail for i in saved.indicators}, {detail})

    def test_save_without_indicators_or_sender(self):
        app.apply_schema(self.settings)
        result = replace(self.result("just some words"), indicators=[])
        saved = app.save_scan(self.settings, result)
        self.assertEqual(saved.indicators, [])
        self.assertIsNone(saved.sender_reputation)
        self.assertEqual(self.count("scans"), 1)

    def test_out_of_order_commit_keeps_dates_in_order(self):
        app.apply_schema(self.settings)
        app.save_scan(self.settings, self.result(created_at="2026-05-02T00:00:00+00:00"))
        saved = app.save_scan(self.settings, self.result(created_at="2026-05-01T00:00:00+00:00"))
        self.assertTrue(saved.sender_reputation.first_seen.startswith("2026-05-01"))
        self.assertTrue(saved.sender_reputation.last_seen.startswith("2026-05-02"))

    def test_a_failed_save_leaves_nothing_behind(self):
        app.apply_schema(self.settings)
        result = self.result()
        bad = replace(result, indicators=[replace(result.indicators[0], severity="extreme")])
        with self.assertRaises(psycopg.Error):
            app.save_scan(self.settings, bad)
        self.assertEqual(
            [self.count(t) for t in ("scans", "scan_indicators", "sender_reputation")], [0, 0, 0])

    def test_a_far_future_claimed_date_is_saved(self):
        app.apply_schema(self.settings)
        app.save_scan(self.settings, self.result(claimed_sent_at="9999-12-31T23:00:00-12:00"))
        self.assertEqual(self.count("scans"), 1)


def reachable_cache():
    """A client for the compose cache, or None when it cannot be reached."""
    if app is None or not os.getenv("CACHE_URL"):
        return None
    cache = app.open_cache(os.environ["CACHE_URL"])
    try:
        cache.ping()
    except redis.exceptions.RedisError:
        return None
    return cache


@unittest.skipIf(reachable_cache() is None, "no cache reachable")
class CacheIntegrationTest(unittest.TestCase):
    def test_round_trip_with_ttl(self):
        cache = reachable_cache()
        self.addCleanup(cache.delete, app.cache_key("it-test.example"))
        row = app.detector.SenderReputationRow("it-test.example", 3, 1,
                                               "2026-01-01T00:00:00+00:00",
                                               "2026-01-02T00:00:00+00:00")
        app.cache_put_reputation(cache, row)
        self.assertEqual(app.cache_get_reputation(cache, "it-test.example"), row)
        ttl = cache.ttl(app.cache_key("it-test.example"))
        self.assertTrue(1 <= ttl <= app.CACHE_TTL_SECONDS, ttl)


if __name__ == "__main__":
    unittest.main()
