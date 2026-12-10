"""Offline OIDC-driver tests through the real RP fixture and a local issuer."""
from __future__ import annotations

import contextlib
import datetime
import http.client
import ipaddress
import io
import json
import ssl
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.test_oidc_rp_fixture import FakeIssuer
from scripts.oidc_rp_fixture import FixtureConfig, RPFixture
from scripts.issue74_readiness import run_login
from scripts import issue74_admin_rest, keycloakctl_cli

USERNAME = "READINESS-USERNAME-UNIQUE-384759"
PASSWORD = "READINESS-PASSWORD-UNIQUE-927461"


class PublicOriginMux:
  """Local HTTPS reverse-proxy fake for issuer and RP HTTP dependencies."""
  def __init__(self, issuer: FakeIssuer):
    self.issuer = issuer
    self.rp_port = None
    self.calls = []
    self.auth_cookie = None
    self.form_cookie = None
    self.callback_cookie = None
    self.login_username = USERNAME
    self.login_password = PASSWORD
    self.public_origin = ""
    outer = self

    class Handler(BaseHTTPRequestHandler):
      def log_message(self, format, *args):
        pass

      def do_GET(self):
        parsed = urlsplit(self.path)
        outer.calls.append(("GET", parsed.path))
        if parsed.path.startswith("/rp/"):
          self._forward("GET", self.path, outer.rp_port)
        elif parsed.path == "/keycloak/realms/readiness/.well-known/openid-configuration":
          issuer_url = outer.public_origin + "/keycloak/realms/readiness"
          body = json.dumps({
              "issuer": issuer_url,
              "authorization_endpoint": issuer_url + "/protocol/openid-connect/auth",
              "token_endpoint": issuer_url + "/protocol/openid-connect/token",
              "jwks_uri": issuer_url + "/protocol/openid-connect/certs",
          }).encode()
          self._send(200, body, [("Content-Type", "application/json")])
        elif parsed.path == "/keycloak/realms/readiness/protocol/openid-connect/auth":
          outer.auth_cookie = self.headers.get("Cookie", "")
          issuer_url = outer.public_origin + "/keycloak/realms/readiness"
          values = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True)
          if (values.get("client_id") != [outer.issuer.client_id]
              or values.get("response_type") != ["code"]
              or values.get("code_challenge_method") != ["S256"]):
            self.send_error(400)
            return
          code = "ISSUED-CODE-ONLY-FOR-TEST"
          outer.issuer.codes.add(code)
          outer.issuer.challenge_by_code[code] = values["code_challenge"][0]
          outer.issuer.nonce_by_code[code] = values["nonce"][0]
          outer.issuer.redirect_uri = values["redirect_uri"][0]
          body = (f'<form method="post" action="{issuer_url}/login-actions/authenticate">'
              '<input type="hidden" name="session_code" value="session-only">'
              '<input type="hidden" name="execution" value="execution-only">'
              f'<input type="hidden" name="state" value="{values["state"][0]}">'
              '<input type="text" name="username">'
              '<input type="password" name="password"></form>').encode()
          self._send(200, body, [("Content-Type", "text/html; charset=utf-8"),
              ("Set-Cookie", "KC_AUTH=opaque-session; HttpOnly; Path=/keycloak/realms/readiness")])
        elif parsed.path == "/keycloak/realms/readiness/protocol/openid-connect/certs":
          self._forward("GET", "/jwks", outer.issuer.httpd.server_port)
        else:
          self.send_error(404)

      def do_POST(self):
        parsed = urlsplit(self.path)
        outer.calls.append(("POST", parsed.path))
        if parsed.path.startswith("/rp/"):
          self._forward("POST", self.path, outer.rp_port)
        elif parsed.path == "/keycloak/realms/readiness/login-actions/authenticate":
          outer.form_cookie = self.headers.get("Cookie", "")
          body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
          values = parse_qs(body.decode("utf-8"), keep_blank_values=True, strict_parsing=True)
          if ("rp_browser=" in outer.form_cookie
              or "KC_AUTH=opaque-session" not in outer.form_cookie
              or values.get("username") != [outer.login_username]
              or values.get("password") != [outer.login_password]
              or values.get("state") is None):
            self.send_error(401)
            return
          query = urlencode({"code": next(iter(outer.issuer.codes)), "state": values["state"][0]})
          self.send_response(302)
          self.send_header("Location", outer.issuer.redirect_uri + "?" + query)
          self.send_header("Content-Length", "0")
          self.end_headers()
        elif parsed.path == "/keycloak/realms/readiness/protocol/openid-connect/token":
          self._forward("POST", "/token", outer.issuer.httpd.server_port)
        else:
          self.send_error(404)

      def _forward(self, method, path, port):
        outer.callback_cookie = self.headers.get("Cookie", "") if path.startswith("/rp/callback") else outer.callback_cookie
        body = self.rfile.read(int(self.headers.get("Content-Length", "0"))) if self.headers.get("Content-Length") else None
        headers = {key: value for key, value in self.headers.items()
                   if key.lower() not in ("host", "connection", "content-length")}
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
        try:
          connection.request(method, path, body=body, headers=headers)
          response = connection.getresponse()
          payload = response.read(1_048_577)
          if len(payload) > 1_048_576:
            self.send_error(502)
            return
          copied = [(key, value) for key, value in response.getheaders()
                    if key.lower() not in ("connection", "transfer-encoding", "content-length")]
          self._send(response.status, payload, copied)
        finally:
          connection.close()

      def _send(self, status, body, headers=()):
        self.send_response(status)
        for name, value in headers:
          self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
          self.wfile.write(body)

    self.temp = tempfile.TemporaryDirectory(prefix="issue74-readiness-tls-")
    key = issuer.key
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .sign(key, hashes.SHA256()))
    self.cert_path = Path(self.temp.name) / "server.pem"
    cert_path = self.cert_path
    key_path = Path(self.temp.name) / "server-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    self.httpd.daemon_threads = True
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert_path), str(key_path))
    self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)
    self.public_origin = f"https://127.0.0.1:{self.httpd.server_port}"
    self.public_origin = self.public_origin
    self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
    self.thread.start()
    outer.public_origin = self.public_origin

  def close(self):
    self.httpd.shutdown()
    self.httpd.server_close()
    self.thread.join(timeout=3)
    self.temp.cleanup()


class ReadinessDriverTest(unittest.TestCase):
  def setUp(self):
    self.issuer = FakeIssuer()
    self.issuer.client_id = "readiness-client"
    self.mux = PublicOriginMux(self.issuer)
    self.issuer.issuer = self.mux.public_origin + "/keycloak/realms/readiness"
    from urllib.request import HTTPSHandler, ProxyHandler, build_opener
    import scripts.oidc_rp_fixture as rp_module
    from scripts.oidc_rp_fixture import _NoRedirect
    self.original_issuer_opener = rp_module._ISSUER_OPENER
    rp_module._ISSUER_OPENER = build_opener(ProxyHandler({}), _NoRedirect(),
        HTTPSHandler(context=self._unverified_tls_context()))
    self.rp = RPFixture(FixtureConfig(self.issuer.issuer, self.issuer.client_id,
        redirect_path="/callback", public_origin=self.mux.public_origin, route_prefix="/rp"))
    self.server = self.rp.start()
    self.mux.rp_port = self.server.server_port
  def tearDown(self):
    self.rp.close()
    import scripts.oidc_rp_fixture as rp_module
    rp_module._ISSUER_OPENER = self.original_issuer_opener
    self.mux.close()
    self.issuer.close()

  def test_synthetic_browser_login_uses_real_rp_callback_and_pkce(self):
    output = io.StringIO()
    with patch("ssl._create_default_https_context", side_effect=self._unverified_tls_context), \
         contextlib.nullcontext(), \
         contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
      result = run_login(self.mux.public_origin, self.issuer.issuer,
          self.issuer.client_id, USERNAME, PASSWORD)
    self.assertEqual({"status": "authenticated"}, result)
    self.assertEqual("", output.getvalue())
    for marker in (USERNAME, PASSWORD, "ISSUED-CODE-ONLY-FOR-TEST", "KC_AUTH=opaque-session"):
      self.assertNotIn(marker, repr(result) + output.getvalue())
    self.assertEqual(1, self.rp.session_count)
    self.assertEqual(1, len(self.issuer.token_requests))
    self.assertEqual("authorization_code", self.issuer.token_requests[0]["grant_type"])
    self.assertTrue(self.issuer.token_requests[0]["code_verifier"])
    auth_cookie = self.mux.auth_cookie or ""
    form_cookie = self.mux.form_cookie or ""
    callback_cookie = self.mux.callback_cookie or ""
    self.assertNotIn("rp_browser=", auth_cookie)
    self.assertIn("KC_AUTH=opaque-session", form_cookie)
    self.assertNotIn("rp_browser=", form_cookie)
    self.assertIn("rp_browser=", callback_cookie)
    self.assertNotIn("KC_AUTH=", callback_cookie)
    expected = [
        ("GET", "/rp/login"),
        ("GET", "/keycloak/realms/readiness/.well-known/openid-configuration"),
        ("GET", "/keycloak/realms/readiness/protocol/openid-connect/auth"),
        ("POST", "/keycloak/realms/readiness/login-actions/authenticate"),
        ("GET", "/rp/callback"),
        ("GET", "/keycloak/realms/readiness/.well-known/openid-configuration"),
        ("POST", "/keycloak/realms/readiness/protocol/openid-connect/token"),
        ("GET", "/keycloak/realms/readiness/protocol/openid-connect/certs"),
    ]
    self.assertEqual(expected, self.mux.calls)

  def test_refuses_cross_origin_issuer_without_disclosing_configuration(self):
    other = "https://other.example.invalid/keycloak/realms/readiness"
    with self.assertRaises(Exception) as caught:
      run_login(self.mux.public_origin, other, self.issuer.client_id, USERNAME, PASSWORD)
    error_text = str(caught.exception) + repr(caught.exception)
    for marker in (other, self.mux.public_origin, USERNAME, PASSWORD):
      self.assertNotIn(marker, error_text)
    self.assertEqual(0, self.rp.session_count)
    self.assertEqual([], self.issuer.token_requests)

  def test_rejects_non_loopback_http_public_origin(self):
    with self.assertRaises(Exception) as caught:
      run_login("http://example.invalid", self.issuer.issuer, self.issuer.client_id, "u", "p")
    self.assertNotIn(self.issuer.issuer, str(caught.exception))

  def _test_https_connection_class(self):
    context = self._unverified_tls_context()
    class TestHTTPSConnection(http.client.HTTPSConnection):
      def __init__(self, host, port=None, *args, **kwargs):
        timeout = kwargs.get("timeout", 8)
        source_address = kwargs.get("source_address")
        if args:
          timeout = args[0]
        if len(args) > 1:
          source_address = args[1]
        super().__init__(host, port, timeout=timeout, source_address=source_address,
                         context=context)
    return TestHTTPSConnection

  @staticmethod
  def _unverified_tls_context():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


class AdminRestRPIntegrationTest(ReadinessDriverTest):
  def test_one_shot_admin_helper_uses_real_rp_callback_token_and_jwks_flow(self):
    import builtins
    import urllib.parse

    run_id = "a" * 32
    realm_name = "r-" + run_id
    issuer = self.issuer.issuer
    client_id = self.issuer.client_id
    config = json.dumps({"action": "readiness-login",
        "public_origin": self.mux.public_origin, "issuer": issuer,
        "client_id": client_id}, separators=(",", ":")).encode("utf-8")
    admin_calls = []
    credentials = {}
    real_open = builtins.open
    real_urlopen = __import__("urllib.request", fromlist=["urlopen"]).urlopen

    class Response:
      def __init__(self, status, value=None, headers=None):
        self.status = status
        self.headers = headers or {}
        self.raw = b"" if value is None else json.dumps(value).encode("utf-8")
      def __enter__(self): return self
      def __exit__(self, *_args): return False
      def read(self, _limit): return self.raw

    def fake_admin_urlopen(request, timeout):
      if not request.full_url.startswith("http://keycloak:8080/"):
        return real_urlopen(request, timeout=timeout)
      path = urllib.parse.urlsplit(request.full_url).path
      method = request.get_method()
      body = json.loads(request.data) if request.data and request.headers.get("Content-type") == "application/json" else None
      admin_calls.append((method, path))
      if path == "/realms/master/protocol/openid-connect/token":
        return Response(200, {"access_token": "admin-token-only-in-test"})
      if path == "/admin/realms/" + realm_name and method == "GET":
        return Response(200, {"realm": realm_name,
            "attributes": {"io.decent.lifecycle.run-id": run_id}})
      if path == "/admin/realms/" + realm_name + "/users" and method == "POST":
        if type(body) is not dict:
          self.fail("unexpected fake user creation body")
        credentials["username"] = body["username"]
        return Response(201, headers={"Location": "/admin/realms/" + realm_name + "/users/synthetic-user-id"})
      if path == "/admin/realms/" + realm_name + "/users/synthetic-user-id/reset-password" and method == "PUT":
        if type(body) is not dict:
          self.fail("unexpected fake password reset body")
        credentials["password"] = body["value"]
        self.mux.login_username = credentials["username"]
        self.mux.login_password = credentials["password"]
        return Response(204)
      self.fail("unexpected fake Admin REST endpoint")

    def secret_open(path, *args, **kwargs):
      if path == "/run/secrets/issue74-bootstrap-admin":
        return io.BytesIO(b"bootstrap-secret-only-in-test")
      return real_open(path, *args, **kwargs)

    output = io.StringIO()
    helper_argv = ["issue74_admin_rest.py", run_id]
    with (patch("urllib.request.urlopen", side_effect=fake_admin_urlopen),
          patch("builtins.open", side_effect=secret_open),
          patch("sys.stdin", io.TextIOWrapper(io.BytesIO(config), encoding="utf-8")),
          patch("sys.argv", helper_argv),
          patch.dict("sys.modules", {"issue74_readiness": sys.modules["scripts.issue74_readiness"]}),
          patch("ssl._create_default_https_context", side_effect=self._unverified_tls_context),
          contextlib.redirect_stdout(output), contextlib.redirect_stderr(output)):
      with self.assertRaises(SystemExit) as exit_code:
        exec(compile(issue74_admin_rest.ADMIN_REST_HELPER,
                     "<issue74-admin-rest-helper>", "exec"), {"__name__": "__main__"})
      self.assertEqual(0, exit_code.exception.code,
          f"admin_paths={[path for _method, path in admin_calls]!r}; rp_calls={self.mux.calls!r}; user_created={'username' in credentials}")

    self.assertEqual('{"status":"authenticated"}' + chr(10), output.getvalue())
    self.assertTrue(credentials["username"].startswith("issue74-"))
    self.assertGreaterEqual(len(credentials["password"]), 60)
    self.assertNotIn(credentials["username"], output.getvalue())
    self.assertNotIn(credentials["password"], output.getvalue())
    self.assertNotIn(credentials["password"], config.decode())
    self.assertNotIn(credentials["password"], helper_argv)
    self.assertEqual(1, self.rp.session_count)
    self.assertEqual(1, len(self.issuer.token_requests))
    self.assertEqual("authorization_code", self.issuer.token_requests[0]["grant_type"])
    self.assertTrue(self.issuer.token_requests[0]["code_verifier"])
    self.assertIn(("POST", "/admin/realms/" + realm_name + "/users"), admin_calls)
    self.assertIn(("PUT", "/admin/realms/" + realm_name + "/users/synthetic-user-id/reset-password"), admin_calls)
    self.assertEqual([
        ("GET", "/rp/login"),
        ("GET", "/keycloak/realms/readiness/.well-known/openid-configuration"),
        ("GET", "/keycloak/realms/readiness/protocol/openid-connect/auth"),
        ("POST", "/keycloak/realms/readiness/login-actions/authenticate"),
        ("GET", "/rp/callback"),
        ("GET", "/keycloak/realms/readiness/.well-known/openid-configuration"),
        ("POST", "/keycloak/realms/readiness/protocol/openid-connect/token"),
        ("GET", "/keycloak/realms/readiness/protocol/openid-connect/certs")], self.mux.calls)


class ReadinessDispatchTest(unittest.TestCase):
  def test_public_verify_command_persists_readiness_only_inconclusive_record(self):
    run_id = "a" * 32
    origin = "https://readiness.example"
    state = {"run_id": run_id, "profile": "readiness", "completed": []}
    config = {"version": 1, "profile": "readiness", "engine": "podman",
        "remote": {"public_origin": origin}}
    intent = {"schema_version": 5, "run_id": run_id}
    intent_raw = keycloakctl_cli.canonical_json(intent)
    deployment_record = {"run_id": run_id, "resources": []}

    class FakeAdapter:
      network_id = None
      def __init__(self):
        self.calls = []
      def read_ownership_record(self, actual_run):
        self.calls.append(("ownership", actual_run))
        return deployment_record
      def read_resource_by_locator(self, kind, locator):
        self.calls.append(("resource", kind, locator))
        self.network_id = "net-readiness"
        return {"id": self.network_id}
      def run_readiness_login(self, *, public_origin, issuer, client_id):
        self.calls.append(("login", public_origin, issuer, client_id))
        return {"status": "authenticated"}

    adapter = FakeAdapter()
    with tempfile.TemporaryDirectory(prefix="keycloakctl-readiness-dispatch-") as temporary:
      root = Path(temporary)
      run_dir = root / "target/keycloakctl/runs" / run_id
      run_dir.mkdir(mode=0o700, parents=True)
      (run_dir / "run-intent.json").write_bytes(intent_raw)
      (run_dir / "run-intent.json").chmod(0o600)
      schema_dir = root / "config/keycloakctl"
      schema_dir.mkdir(mode=0o700, parents=True)
      (schema_dir / "config.schema.json").symlink_to(
          keycloakctl_cli.ROOT / "config/keycloakctl/config.schema.json")
      config_path = root / "runtime.json"
      config_path.write_text("{}", encoding="utf-8")
      output = io.StringIO()
      errors = io.StringIO()
      with (patch.object(keycloakctl_cli, "ROOT", root),
            patch.object(keycloakctl_cli, "checked_run", return_value=(state, config)),
            patch.object(keycloakctl_cli, "publish_target_and_intent",
                return_value=(intent, None, "d" * 64)),
            patch.object(keycloakctl_cli, "issue74_target_adapter", return_value=adapter),
            patch("scripts.issue74_deployment_record.validate_record"),
            patch("scripts.issue74_deploy_plan.read_plan", return_value={"plan": "fixture"}),
            patch("scripts.issue74_target_lifecycle.deployed_from_journal",
                  return_value={"network_id": "net-readiness"}),
            patch.object(keycloakctl_cli, "verify_readiness_discovery") as discovery,
            contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors)):
        result = keycloakctl_cli.main(["verify", "readiness", "--run-id", run_id,
            "--config", str(config_path), "--allow-live"])
        calls_after_first = list(adapter.calls)
        repeat_output = io.StringIO()
        repeat_errors = io.StringIO()
        with contextlib.redirect_stdout(repeat_output), contextlib.redirect_stderr(repeat_errors):
          repeated = keycloakctl_cli.main(["verify", "readiness", "--run-id", run_id,
              "--config", str(config_path), "--allow-live"])

      self.assertEqual(2, result)
      self.assertEqual(2, repeated)
      self.assertIn("readiness record already exists", repeat_errors.getvalue())
      self.assertEqual(calls_after_first, adapter.calls)
      self.assertEqual("", repeat_output.getvalue())
      self.assertEqual("readiness record: inconclusive (public denial policies are not adopted)\n",
                       output.getvalue())
      self.assertEqual("error: readiness incomplete; sanitized record is inconclusive\n",
                       errors.getvalue())
      discovery.assert_called_once_with(origin)
      self.assertEqual([("ownership", run_id),
          ("resource", "network", "issue74-" + run_id),
          ("login", origin, origin + "/keycloak/realms/r-" + run_id, "c-" + run_id)],
          adapter.calls)
      evidence_path = run_dir / "readiness-record.json"
      evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
      self.assertEqual({
          "document_type": "keycloakctl-readiness-only", "schema_version": 1,
          "run_id": run_id, "intent_sha256": keycloakctl_cli.sha256(intent_raw).hexdigest(),
          "deployment_record_sha256": keycloakctl_cli.sha256(
              keycloakctl_cli.canonical_json(deployment_record)).hexdigest(),
          "qualification_eligible": False, "login_flow": "pass",
          "public_admin_denial": "inconclusive",
          "public_management_denial": "inconclusive", "overall": "inconclusive"}, evidence)
      self.assertEqual(0o600, evidence_path.stat().st_mode & 0o777)
      self.assertNotIn(USERNAME, evidence_path.read_text(encoding="utf-8"))
      self.assertNotIn(PASSWORD, evidence_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
  unittest.main()
