"""Offline OIDC-driver tests through the real RP fixture and a local issuer."""
from __future__ import annotations

import contextlib
import datetime
import html
import http.client
import jsonschema
import ipaddress
import io
import json
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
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
    self.require_client_data = False
    self.include_keycloak_callback_metadata = False
    self.public_origin = ""
    self.issuer_path = "/keycloak/realms/readiness"
    outer = self

    class Handler(BaseHTTPRequestHandler):
      def log_message(self, format, *args):
        pass

      def do_GET(self):
        parsed = urlsplit(self.path)
        outer.calls.append(("GET", parsed.path))
        if parsed.path.startswith("/rp/"):
          self._forward("GET", self.path, outer.rp_port)
        elif parsed.path == outer.issuer_path + "/.well-known/openid-configuration":
          issuer_url = outer.public_origin + outer.issuer_path
          body = json.dumps({
              "issuer": issuer_url,
              "authorization_endpoint": issuer_url + "/protocol/openid-connect/auth",
              "token_endpoint": issuer_url + "/protocol/openid-connect/token",
              "jwks_uri": issuer_url + "/protocol/openid-connect/certs",
          }).encode()
          self._send(200, body, [("Content-Type", "application/json")])
        elif parsed.path == outer.issuer_path + "/protocol/openid-connect/auth":
          outer.auth_cookie = self.headers.get("Cookie", "")
          issuer_url = outer.public_origin + outer.issuer_path
          values = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True)
          if (outer.require_client_data
              and values.get("client_data") != [json.dumps(
                  {"redirect_uris": [outer.public_origin + "/rp/callback"],
                   "client_id": outer.issuer.client_id},
                  separators=(",", ":"), sort_keys=True)]):
            self.send_error(400)
            return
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
          if outer.require_client_data:
            client_data = json.dumps(
                {"redirect_uris": [outer.public_origin + "/rp/callback"],
                 "client_id": outer.issuer.client_id},
                separators=(",", ":"), sort_keys=True)
            query = urlencode({"response_type": "code", "client_id": outer.issuer.client_id,
                "redirect_uri": outer.public_origin + "/rp/callback", "scope": "openid",
                "state": "state-only", "nonce": "nonce-only", "code_challenge": "challenge-only",
                "code_challenge_method": "S256", "client_data": client_data})
            action = issuer_url + "/login-actions/authenticate?" + urlencode({
                "session_code": "session-only", "execution": "execution-only",
                "client_id": outer.issuer.client_id, "tab_id": "tab-only",
                "client_data": "data-only"})
            body = ('<form method="post" action="' + action + '">'
                '<input type="hidden" name="session_code" value="session-only">'
                '<input type="hidden" name="execution" value="execution-only">'
                '<input type="hidden" name="client_id" value="' + outer.issuer.client_id + '">'
                '<input type="hidden" name="tab_id" value="tab-only">'
                '<input type="hidden" name="client_data" value="data-only">'
                f'<input type="hidden" name="state" value="{values["state"][0]}">'
                '<input type="text" name="username">'
                '<input type="password" name="password"></form>').encode()
          else:
            body = (f'<form method="post" action="{issuer_url}/login-actions/authenticate?session_code=session-only&execution=execution-only&client_id={outer.issuer.client_id}&tab_id=tab-only&client_data=data-only">'
                '<input type="hidden" name="session_code" value="session-only">'
                '<input type="hidden" name="execution" value="execution-only">'
                f'<input type="hidden" name="client_id" value="{outer.issuer.client_id}">'
                '<input type="hidden" name="tab_id" value="tab-only">'
                '<input type="hidden" name="client_data" value="data-only">'
                f'<input type="hidden" name="state" value="{values["state"][0]}">'
                '<input type="text" name="username">'
                '<input type="password" name="password"></form>').encode()
          self._send(200, body, [("Content-Type", "text/html; charset=utf-8"),
              ("Set-Cookie", "KC_AUTH=opaque-session; HttpOnly; Path=" + outer.issuer_path)])
        elif parsed.path.startswith(outer.issuer_path + "/login-actions/"):
          parts = urlsplit(self.path)
          action_values = parse_qs(parts.query, keep_blank_values=True)
          if (parts.path.endswith("/authenticate")
              and action_values.get("client_id") == [outer.issuer.client_id]
              and action_values.get("session_code") == ["session-only"]):
            self.send_error(400)
            return
          if not parts.path.endswith("/authenticate"):
            self.send_error(404)
            return
          issuer_url = outer.public_origin + outer.issuer_path
          body = (f'<form method="post" action="{issuer_url}/login-actions/authenticate?session_code=session-only&execution=execution-only&client_id={outer.issuer.client_id}&tab_id=tab-only&client_data={quote(json.dumps({"redirect_uris": [outer.public_origin + "/rp/callback"], "client_id": outer.issuer.client_id}, separators=(",", ":"), sort_keys=True), safe="")}">'
              '<input type="text" name="username">'
              '<input type="password" name="password"></form>').encode()
          self._send(200, body, [("Content-Type", "text/html; charset=utf-8"),
              ("Set-Cookie", "KC_AUTH=opaque-session; HttpOnly; Path=" + outer.issuer_path)])
        elif parsed.path == outer.issuer_path + "/protocol/openid-connect/certs":
          self._forward("GET", "/jwks", outer.issuer.httpd.server_port)
        else:
          self.send_error(404)

      def do_POST(self):
        parsed = urlsplit(self.path)
        outer.calls.append(("POST", parsed.path))
        if parsed.path.startswith("/rp/"):
          self._forward("POST", self.path, outer.rp_port)
        elif parsed.path.startswith(outer.issuer_path + "/login-actions/"):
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
          callback_values = {"code": next(iter(outer.issuer.codes)), "state": values["state"][0]}
          if outer.include_keycloak_callback_metadata:
            callback_values.update({"iss": outer.issuer.issuer,
                                    "session_state": "session-state-only-for-test"})
          query = urlencode(callback_values)
          self.send_response(302)
          self.send_header("Location", outer.issuer.redirect_uri + "?" + query)
          self.send_header("Content-Length", "0")
          self.end_headers()
        elif parsed.path == outer.issuer_path + "/protocol/openid-connect/token":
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
    self.issuer.require_client_data = False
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
    self.mux.require_client_data = False
    self.issuer.require_client_data = False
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

  def test_rp_login_response_failure_reports_only_bounded_facts(self):
    from scripts import issue74_readiness
    original_request = issue74_readiness._request
    sentinel = b"PRIVATE-RESPONSE-BODY"

    def rejected_login(url, **kwargs):
      status, headers, body = original_request(url, **kwargs)
      if url[2] == "/rp/login":
        return 401, headers, sentinel
      return status, headers, body

    with (patch.object(issue74_readiness, "_request", side_effect=rejected_login),
          patch("ssl._create_default_https_context", side_effect=self._unverified_tls_context),
          self.assertRaises(issue74_readiness.ReadinessFlowError) as caught):
      run_login(self.mux.public_origin, self.issuer.issuer,
          self.issuer.client_id, USERNAME, PASSWORD)

    error = caught.exception
    self.assertEqual("rp-login-status-check", error.step)
    self.assertEqual("http-status", error.category)
    self.assertEqual(401, error.status)
    self.assertEqual({"body_bytes": len(sentinel), "set_cookie_count": 1,
        "location_count": 1}, error.facts)
    self.assertNotIn(sentinel.decode(), str(error))
    self.assertNotIn(USERNAME, str(error))
    self.assertNotIn(PASSWORD, str(error))

  def test_rp_login_body_and_location_checks_report_response_counts(self):
    from scripts import issue74_readiness
    original_request = issue74_readiness._request

    def with_body(url, **kwargs):
      status, headers, body = original_request(url, **kwargs)
      if url[2] == "/rp/login":
        return status, headers, b"BODY-SENTINEL"
      return status, headers, body

    with (patch.object(issue74_readiness, "_request", side_effect=with_body),
          patch("ssl._create_default_https_context", side_effect=self._unverified_tls_context),
          self.assertRaises(issue74_readiness.ReadinessFlowError) as caught):
      run_login(self.mux.public_origin, self.issuer.issuer,
          self.issuer.client_id, USERNAME, PASSWORD)
    self.assertEqual("rp-login-body-check", caught.exception.step)
    self.assertEqual("unexpected-response", caught.exception.category)
    self.assertEqual({"body_bytes": len(b"BODY-SENTINEL"), "set_cookie_count": 1,
        "location_count": 1}, caught.exception.facts)
    self.assertNotIn("BODY-SENTINEL", str(caught.exception))

    def without_location(url, **kwargs):
      status, headers, body = original_request(url, **kwargs)
      if url[2] == "/rp/login":
        headers = [(name, value) for name, value in headers if name.lower() != "location"]
      return status, headers, body

    with (patch.object(issue74_readiness, "_request", side_effect=without_location),
          patch("ssl._create_default_https_context", side_effect=self._unverified_tls_context),
          self.assertRaises(issue74_readiness.ReadinessFlowError) as caught):
      run_login(self.mux.public_origin, self.issuer.issuer,
          self.issuer.client_id, USERNAME, PASSWORD)
    self.assertEqual("rp-login-location-count", caught.exception.step)
    self.assertEqual(0, caught.exception.facts["location_count"])

  def test_rp_login_cookie_policy_failure_reports_only_boolean_facts(self):
    from scripts import issue74_readiness
    original_request = issue74_readiness._request

    def wrong_cookie_path(url, **kwargs):
      status, headers, body = original_request(url, **kwargs)
      if url[2] == "/rp/login":
        headers = [(name, value.replace("Path=/rp", "Path=/wrong")
            if name.lower() == "set-cookie" else value) for name, value in headers]
      return status, headers, body

    with (patch.object(issue74_readiness, "_request", side_effect=wrong_cookie_path),
          patch("ssl._create_default_https_context", side_effect=self._unverified_tls_context),
          self.assertRaises(issue74_readiness.ReadinessFlowError) as caught):
      run_login(self.mux.public_origin, self.issuer.issuer,
          self.issuer.client_id, USERNAME, PASSWORD)
    self.assertEqual("rp-login-cookie-policy", caught.exception.step)
    self.assertEqual("cookie-policy-mismatch", caught.exception.category)
    self.assertEqual({"rp_cookie_present": True, "rp_cookie_path_match": False},
        caught.exception.facts)
    self.assertNotIn("opaque-session", str(caught.exception))

  def test_rp_login_redirect_validation_reports_host_and_path_matches(self):
    from scripts import issue74_readiness
    original_request = issue74_readiness._request

    def wrong_redirect(url, **kwargs):
      status, headers, body = original_request(url, **kwargs)
      if url[2] == "/rp/login":
        headers = [(name, "https://wrong.example/not-auth" if name.lower() == "location" else value)
            for name, value in headers]
      return status, headers, body

    with (patch.object(issue74_readiness, "_request", side_effect=wrong_redirect),
          patch("ssl._create_default_https_context", side_effect=self._unverified_tls_context),
          self.assertRaises(issue74_readiness.ReadinessFlowError) as caught):
      run_login(self.mux.public_origin, self.issuer.issuer,
          self.issuer.client_id, USERNAME, PASSWORD)
    self.assertEqual("authorization-request-validation", caught.exception.step)
    self.assertEqual({"redirect_origin_match": False, "redirect_path_match": False},
        caught.exception.facts)
    self.assertNotIn("wrong.example", str(caught.exception))

  def test_callback_validation_failure_carries_only_fixed_substep(self):
    from scripts import issue74_readiness
    original_request = issue74_readiness._request
    def malformed_callback(url, **kwargs):
      status, headers, body = original_request(url, **kwargs)
      if url[2].endswith("/login-actions/authenticate"):
        headers = [(name, value + "&iss=https%3A%2F%2Fwrong.example"
            if name.lower() == "location" else value) for name, value in headers]
      return status, headers, body
    with (patch.object(issue74_readiness, "_request", side_effect=malformed_callback),
          patch("ssl._create_default_https_context", side_effect=self._unverified_tls_context),
          self.assertRaises(issue74_readiness.ReadinessFlowError) as caught):
      run_login(self.mux.public_origin, self.issuer.issuer,
          self.issuer.client_id, USERNAME, PASSWORD)
    self.assertEqual("callback-validation", getattr(caught.exception, "step", None))
    self.assertEqual({"callback_state_match": True, "callback_issuer_match": False},
        caught.exception.facts)
    self.assertNotIn("wrong.example", str(caught.exception))
    self.assertNotIn(USERNAME, str(caught.exception))
    self.assertNotIn(PASSWORD, str(caught.exception))

  def test_rp_login_rejection_header_maps_only_exact_single_labels(self):
    from scripts import issue74_readiness
    header = "X-Issue74-RP-Diagnostic"
    cases = (
        (("route-not-found",), "rp-route-not-found"),
        (("issuer-metadata-rejected",), "issuer-metadata-rejected"),
        (("issuer-discovery-fetch-failed",), "issuer-discovery-fetch-failed"),
        (("issuer-discovery-invalid-json",), "issuer-discovery-invalid-json"),
        (("issuer-identity-mismatch",), "issuer-identity-mismatch"),
        (("issuer-required-field-invalid",), "issuer-required-field-invalid"),
        (("issuer-endpoint-origin-mismatch",), "issuer-endpoint-origin-mismatch"),
        (("issuer-endpoint-query-fragment-rejected",),
            "issuer-endpoint-query-fragment-rejected"),
        (("untrusted-value",), "http-status"),
        (("route-not-found", "issuer-endpoint-origin-mismatch"), "http-status"),
    )
    for labels, expected_category in cases:
      with self.subTest(labels=labels):
        headers = [(header, label) for label in labels]
        with (patch.object(issue74_readiness, "_request",
                return_value=(400, headers, b"request rejected")),
              self.assertRaises(issue74_readiness.ReadinessFlowError) as caught):
          run_login(self.mux.public_origin, self.issuer.issuer,
              self.issuer.client_id, USERNAME, PASSWORD)
        self.assertEqual("rp-login-status-check", caught.exception.step)
        self.assertEqual(expected_category, caught.exception.category)
        self.assertEqual(400, caught.exception.status)
        self.assertEqual({"body_bytes": 16, "location_count": 0,
            "set_cookie_count": 0}, caught.exception.facts)
        self.assertNotIn(labels[0], str(caught.exception))

  def test_run_realm_starts_rp_transaction_privately_but_uses_ingress_for_callback(self):
    from scripts import issue74_readiness
    issuer_path = "/realms/r-" + "a" * 32
    original_origin = self.mux.public_origin
    original_path = self.mux.issuer_path
    self.mux.issuer_path = issuer_path
    self.mux.include_keycloak_callback_metadata = True
    self.issuer.issuer = original_origin + issuer_path
    self.rp.config = FixtureConfig(self.issuer.issuer, self.issuer.client_id,
        public_origin=original_origin, route_prefix="/rp")
    request = issue74_readiness._request
    original_store = issue74_readiness._store_cookies
    private_calls = []
    requested_state = []
    def route_request(url, **kwargs):
      if url[2].endswith("/protocol/openid-connect/auth"):
        requested_state.append(parse_qs(url[3])["state"][0])
      if url[2] == "/rp/login":
        private_calls.append(url)
        status, headers, body = request(("http", f"127.0.0.1:{self.server.server_port}", url[2], ""))
        self.assertEqual(302, status)
        return status, headers, body
      status, headers, body = request(url, **kwargs)
      if url[2].endswith("/login-actions/authenticate"):
        location = next(value for key, value in headers if key.lower() == "location")
        callback_values = parse_qs(urlsplit(location).query)
        self.assertEqual({"code", "state", "iss", "session_state"}, set(callback_values))
        self.assertEqual([self.issuer.issuer], callback_values["iss"])
        self.assertEqual(requested_state, callback_values["state"])
        self.assertTrue(callback_values["code"][0])
        self.assertTrue(callback_values["session_state"][0])
        self.assertTrue(all(len(values) == 1 for values in callback_values.values()))
      return status, headers, body

    def route_store(jar, headers, expected_origin, **kwargs):
      if kwargs.get("cookie_host") == "rp":
        kwargs["cookie_host"] = "127.0.0.1"
      return original_store(jar, headers, expected_origin, **kwargs)

    try:
      self.mux.public_origin = original_origin
      with (patch.object(issue74_readiness, "_request", side_effect=route_request),
            patch.object(issue74_readiness, "_store_cookies", side_effect=route_store),
            patch("ssl._create_default_https_context", side_effect=self._unverified_tls_context)):
        result = run_login(original_origin, self.issuer.issuer,
            self.issuer.client_id, USERNAME, PASSWORD)
    finally:
      self.mux.public_origin = original_origin
      self.mux.issuer_path = original_path
    self.assertEqual({"status": "authenticated"}, result)
    self.assertEqual(1, len(private_calls))
    self.assertNotIn(("GET", "/rp/login"), self.mux.calls)
    self.assertIn(("GET", "/rp/callback"), self.mux.calls)
    self.assertEqual(1, self.rp.session_count)
    self.assertEqual(1, len(self.issuer.token_requests))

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
  def test_admin_helper_projects_bootstrap_token_failure_to_allowlisted_json(self):
    import builtins
    import urllib.error
    run_id = "c" * 32
    config = json.dumps({"action": "readiness-login",
        "public_origin": "https://readiness.example", "issuer":
        "https://readiness.example/realms/r-" + run_id,
        "client_id": "c-" + run_id}, separators=(",", ":")).encode()
    output = io.StringIO()
    real_open = builtins.open

    class ErrorResponse:
      code = 401
      def read(self, _limit): return b'{"detail":"PRIVATE_DETAIL"}'
      def close(self): pass

    def denied_urlopen(_request, timeout):
      raise urllib.error.HTTPError("http://keycloak.invalid/private", 401,
          "PRIVATE_DETAIL", {}, ErrorResponse())

    def secret_open(path, *args, **kwargs):
      if path == "/run/secrets/decent-keycloak-bootstrap-" + run_id:
        return io.BytesIO(b"bootstrap-secret-only-in-test")
      return real_open(path, *args, **kwargs)

    with (patch("urllib.request.urlopen", side_effect=denied_urlopen),
          patch("builtins.open", side_effect=secret_open),
          patch("time.sleep"),
          patch("sys.stdin", io.TextIOWrapper(io.BytesIO(config), encoding="utf-8")),
          patch("sys.argv", ["issue74_admin_rest.py", run_id]),
          contextlib.redirect_stdout(output), contextlib.redirect_stderr(output)):
      with self.assertRaises(SystemExit) as exit_code:
        exec(compile(issue74_admin_rest.ADMIN_REST_HELPER,
            "<issue74-admin-rest-helper>", "exec"), {"__name__": "__main__"})

    self.assertEqual(0, exit_code.exception.code)
    self.assertEqual({"readiness_login_failure": {"stage": "readiness-login",
        "step": "bootstrap-token", "category": "credential-unavailable",
        "status": 401}}, json.loads(output.getvalue()))
    self.assertNotIn("PRIVATE_DETAIL", output.getvalue())

  def test_admin_helper_forwards_fine_grained_flow_failure_facts(self):
    import builtins
    import types
    import urllib.parse
    from scripts import issue74_readiness

    run_id = "e" * 32
    realm_name = "r-" + run_id
    config = json.dumps({"action": "readiness-login",
        "public_origin": "https://readiness.example", "issuer":
        "https://readiness.example/realms/" + realm_name,
        "client_id": "c-" + run_id}, separators=(",", ":")).encode()
    calls = []
    output = io.StringIO()
    real_open = builtins.open

    class Response:
      def __init__(self, status, value=None, headers=None):
        self.status = status
        self.headers = headers or {}
        self.raw = b"" if value is None else json.dumps(value).encode()
      def __enter__(self): return self
      def __exit__(self, *_args): return False
      def read(self, _limit): return self.raw

    def secret_open(path, *args, **kwargs):
      if path == "/run/secrets/decent-keycloak-bootstrap-" + run_id:
        return io.BytesIO(b"offline-bootstrap-secret")
      return real_open(path, *args, **kwargs)

    def fake_urlopen(request, timeout):
      path = urllib.parse.urlsplit(request.full_url).path
      method = request.get_method()
      calls.append((method, path))
      if path == "/realms/master/protocol/openid-connect/token":
        return Response(200, {"access_token": "offline-token"})
      if path == "/admin/realms/" + realm_name:
        return Response(200, {"realm": realm_name,
            "attributes": {"io.decent.lifecycle.run-id": run_id}})
      if path == "/admin/realms/" + realm_name + "/users":
        return Response(201, headers={"Location": "/admin/realms/" + realm_name +
            "/users/offline-user-id"})
      if path.endswith("/users/offline-user-id/reset-password"):
        return Response(204)
      if path.endswith("/users/offline-user-id"):
        return Response(200, {"id": "offline-user-id", "requiredActions": []})
      self.fail("unexpected Admin REST request")

    diagnostic = {"body_bytes": 16, "set_cookie_count": 0, "location_count": 0}
    failure = issue74_readiness.ReadinessFlowError("private error text",
        step="rp-login-status-check", category="issuer-endpoint-origin-mismatch",
        status=400, facts=diagnostic)
    helper_module = types.ModuleType("issue74_readiness")
    helper_module.ReadinessFlowError = issue74_readiness.ReadinessFlowError
    helper_module.run_login = lambda *_args: (_ for _ in ()).throw(failure)
    with (patch.dict("sys.modules", {"issue74_readiness": helper_module}),
          patch("urllib.request.urlopen", side_effect=fake_urlopen),
          patch("builtins.open", side_effect=secret_open),
          patch("sys.stdin", io.TextIOWrapper(io.BytesIO(config), encoding="utf-8")),
          patch("sys.argv", ["issue74_admin_rest.py", run_id]),
          contextlib.redirect_stdout(output), contextlib.redirect_stderr(output)):
      with self.assertRaises(SystemExit) as exit_code:
        exec(compile(issue74_admin_rest.ADMIN_REST_HELPER,
            "<issue74-admin-rest-helper>", "exec"), {"__name__": "__main__"})

    self.assertEqual(0, exit_code.exception.code)
    self.assertEqual({"readiness_login_failure": {"stage": "readiness-login",
        "step": "rp-login-status-check", "category": "issuer-endpoint-origin-mismatch",
        "status": 400, "facts": diagnostic}}, json.loads(output.getvalue()))
    self.assertNotIn("private error text", output.getvalue())
    self.assertEqual([("POST", "/realms/master/protocol/openid-connect/token"),
        ("POST", "/realms/master/protocol/openid-connect/token"),
        ("GET", "/admin/realms/" + realm_name),
        ("POST", "/admin/realms/" + realm_name + "/users"),
        ("PUT", "/admin/realms/" + realm_name + "/users/offline-user-id/reset-password"),
        ("GET", "/admin/realms/" + realm_name + "/users/offline-user-id")], calls)

  def test_one_shot_admin_helper_uses_real_rp_callback_token_and_jwks_flow(self):
    self.mux.require_client_data = True
    self.issuer.require_client_data = True
    original_path = self.mux.issuer_path
    self.mux.issuer_path = "/realms/r-" + "a" * 32
    self.issuer.issuer = self.mux.public_origin + self.mux.issuer_path
    self.rp.config = FixtureConfig(self.issuer.issuer, self.issuer.client_id,
        public_origin=self.mux.public_origin, route_prefix="/rp")
    import builtins
    import urllib.parse
    output = io.StringIO()

    run_id = "a" * 32
    realm_name = "r-" + run_id
    issuer = self.issuer.issuer
    client_id = self.issuer.client_id
    config = json.dumps({"action": "readiness-login",
        "public_origin": self.mux.public_origin, "issuer": issuer,
        "client_id": client_id}, separators=(",", ":")).encode("utf-8")
    admin_calls = []
    credentials = {}
    user_actions_cleared = False
    created_user_id = "synthetic-user-id"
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

    def secret_open(path, *args, **kwargs):
      if path == "/run/secrets/decent-keycloak-bootstrap-" + run_id:
        return io.BytesIO(b"bootstrap-secret-only-in-test")
      return real_open(path, *args, **kwargs)

    def fake_admin_urlopen(request, timeout):
      nonlocal user_actions_cleared
      if request.full_url.startswith("https://127.0.0.1:"):
        return real_urlopen(request, timeout=timeout)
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
      if path == f"/admin/realms/{realm_name}/users/{created_user_id}" and method == "GET":
        return Response(200, {"id": created_user_id,
            "requiredActions": [] if user_actions_cleared else ["UPDATE_PASSWORD"]})
      if path == f"/admin/realms/{realm_name}/users/{created_user_id}" and method == "PUT":
        if type(body) is not dict or body.get("requiredActions") != []:
          self.fail("readiness user required-actions update is invalid")
        user_actions_cleared = True
        return Response(204)
      if path == "/admin/realms/" + realm_name + "/users" and method == "POST":
        if type(body) is not dict:
          self.fail("unexpected fake user creation body")
        self.assertEqual("Readiness", body.get("firstName"))
        self.assertEqual("Probe", body.get("lastName"))
        self.assertEqual(body.get("username") + "@readiness.invalid", body.get("email"))
        self.assertIs(body.get("emailVerified"), True)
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
      if path == "/run/secrets/decent-keycloak-bootstrap-" + run_id:
        return io.BytesIO(b"bootstrap-secret-only-in-test")
      return real_open(path, *args, **kwargs)

    output = io.StringIO()
    helper_argv = ["issue74_admin_rest.py", run_id]
    readiness_module = sys.modules["scripts.issue74_readiness"]
    original_request = readiness_module._request
    def route_request(url, **kwargs):
      if url[2] == "/rp/login":
        return original_request(("http", f"127.0.0.1:{self.server.server_port}", url[2], ""))
      return original_request(url, **kwargs)
    original_login = readiness_module.run_login
    def trace_login(*args, **kwargs):
      with patch.object(readiness_module, "_request", side_effect=route_request), \
           patch.object(BaseHTTPRequestHandler, "log_message", lambda *_args: None):
        return original_login(*args, **kwargs)
    original = sys.modules["scripts.issue74_readiness"]
    with patch.dict("sys.modules", {"issue74_readiness": original}), \
        patch("urllib.request.urlopen", side_effect=fake_admin_urlopen), \
        patch("builtins.open", side_effect=secret_open), \
        patch("sys.stdin", io.TextIOWrapper(io.BytesIO(config), encoding="utf-8")), \
        patch("sys.argv", helper_argv), \
        patch.object(readiness_module, "run_login", side_effect=trace_login), \
        patch("ssl._create_default_https_context", side_effect=self._unverified_tls_context), \
        contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
      with self.assertRaises(SystemExit) as exit_code:
        exec(compile(issue74_admin_rest.ADMIN_REST_HELPER, "<issue74-admin-rest-helper>", "exec"), {"__name__": "__main__"})
      self.assertEqual(0, exit_code.exception.code)

    self.assertEqual('{"status":"authenticated"}' + chr(10), output.getvalue())
    self.mux.issuer_path = original_path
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
        ("GET", "/realms/r-" + "a" * 32 + "/.well-known/openid-configuration"),
        ("GET", "/realms/r-" + "a" * 32 + "/protocol/openid-connect/auth"),
        ("POST", "/realms/r-" + "a" * 32 + "/login-actions/authenticate"),
        ("GET", "/rp/callback"),
        ("GET", "/realms/r-" + "a" * 32 + "/.well-known/openid-configuration"),
        ("POST", "/realms/r-" + "a" * 32 + "/protocol/openid-connect/token"),
        ("GET", "/realms/r-" + "a" * 32 + "/protocol/openid-connect/certs")], self.mux.calls)


class ReadinessDispatchTest(unittest.TestCase):
  def test_public_verify_command_rejects_schema_v5_before_adapter(self):
    self._assert_public_verify_command_persists_readiness_only_record(5)

  def test_public_verify_command_supports_schema_v6(self):
    self._assert_public_verify_command_persists_readiness_only_record(6)

  def test_public_verify_persists_sanitized_rp_login_failure_boundary(self):
    run_id = "b" * 32
    origin = "https://readiness.example:8443"
    state = {"run_id": run_id, "profile": "readiness", "completed": []}
    config = {"version": 4, "profile": "readiness", "engine": "podman",
        "remote": {"public_origin": origin, "rp_public_origin": origin,
            "target_dns_name": "readiness.example", "target_user": "readiness-user",
            "proxy_ip": "100.64.0.2", "assetlinks_origin": "https://readiness.example",
            "assetlinks_sha256": "0" * 64,
            "assetlinks_dependency": {"owner": "host-tailscale-serve",
                "mode": "persistent-read-only", "run_owned_caddy": "forbidden"}}}
    intent = {"schema_version": 8, "run_id": run_id,
        "target": {"dns_name": "readiness.example", "os_account": "readiness-user"},
        "remote_operations": ["preflight", "publish", "deploy", "configure", "verify-readiness"]}
    intent_raw = keycloakctl_cli.canonical_json(intent)

    class FakeAdapter:
      last_diagnostic = {"stage": "readiness-login", "step": "rp-login-status-check",
          "category": "issuer-endpoint-origin-mismatch", "status": 400,
          "facts": {"body_bytes": 16, "set_cookie_count": 0, "location_count": 0}}
      def read_ownership_record(self, _run): return {"run_id": run_id, "resources": []}
      def read_resource_by_locator(self, _kind, _locator): return {"id": "net-readiness"}
      def run_readiness_login(self, **_kwargs): raise RuntimeError("secret-bearing detail")

    with tempfile.TemporaryDirectory(prefix="keycloakctl-readiness-failure-") as temporary:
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
                return_value=(intent, "readiness-user@readiness.example", "d" * 64)),
            patch.object(keycloakctl_cli, "issue74_target_adapter", return_value=FakeAdapter()),
            patch("scripts.issue74_deployment_record.validate_record"),
            patch("scripts.issue74_deploy_plan.read_plan", return_value={"plan": "fixture"}),
            patch("scripts.issue74_target_lifecycle.deployed_from_journal",
                  return_value={"network_id": "net-readiness"}),
            patch.object(keycloakctl_cli, "verify_readiness_origins"),
            contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors)):
        result = keycloakctl_cli.main(["verify", "readiness", "--run-id", run_id,
            "--config", str(config_path), "--allow-live"])
      receipt_path = run_dir / "readiness-failure.json"
      self.assertEqual(2, result)
      self.assertTrue(receipt_path.is_file(), errors.getvalue())
      self.assertEqual(0o600, receipt_path.stat().st_mode & 0o777)
      receipt = json.loads(receipt_path.read_bytes())
      self.assertEqual({"document_type": "keycloakctl-readiness-failure",
          "schema_version": 2, "run_id": run_id,
          "intent_sha256": keycloakctl_cli.sha256(intent_raw).hexdigest(),
          "step": "rp-login", "category": "operation-failed",
          "diagnostic": {"stage": "readiness-login", "step": "rp-login-status-check",
              "category": "issuer-endpoint-origin-mismatch", "http_status": 400,
              "facts": {"body_bytes": 16, "set_cookie_count": 0, "location_count": 0}}}, receipt)
      self.assertNotIn("secret-bearing detail", receipt_path.read_text())
      self.assertIn("readiness remains inconclusive", errors.getvalue())

  def test_public_verify_command_supports_schema_v7_without_helper_digest(self):
    self._assert_public_verify_command_persists_readiness_only_record(7)

  def _assert_public_verify_command_persists_readiness_only_record(self, schema_version):
    run_id = "a" * 32
    origin = "https://readiness.example:8443"
    association_origin = "https://readiness.example"
    state = {"run_id": run_id, "profile": "readiness", "completed": []}
    config = {"version": 3, "profile": "readiness", "engine": "podman",
        "remote": {"public_origin": origin, "rp_public_origin": origin,
            "target_dns_name": "readiness.example", "target_user": "readiness-user",
            "assetlinks_origin": association_origin, "assetlinks_sha256": "0" * 64}}
    intent = {"schema_version": schema_version, "run_id": run_id,
        "target": {"dns_name": "readiness.example", "os_account": "readiness-user"},
        "remote_operations": ["preflight", "publish", "deploy", "configure", "verify-readiness"]}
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
      def fetch(self, url):
        self.calls.append(("probe", url))
        return 404, b"not found"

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
            patch.object(keycloakctl_cli, "verify_readiness_origins") as origins,
            contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors)):
        result = keycloakctl_cli.main(["verify", "readiness", "--run-id", run_id,
            "--config", str(config_path), "--allow-live"])
        calls_after_first = list(adapter.calls)
        repeat_output = io.StringIO()
        repeat_errors = io.StringIO()
        with contextlib.redirect_stdout(repeat_output), contextlib.redirect_stderr(repeat_errors):
          repeated = keycloakctl_cli.main(["verify", "readiness", "--run-id", run_id,
              "--config", str(config_path), "--allow-live"])

      self.assertEqual(0 if schema_version in (6, 7) else 2, result)
      self.assertEqual(2, repeated)
      self.assertEqual("", repeat_output.getvalue())
      if schema_version == 5:
        self.assertIn("verify-readiness requires a schema-v6 run-intent", errors.getvalue())
        self.assertIn("verify-readiness requires a schema-v6 run-intent", repeat_errors.getvalue())
        self.assertEqual("", output.getvalue())
        self.assertEqual([], adapter.calls)
        origins.assert_not_called()
        self.assertFalse((run_dir / "readiness-record.json").exists())
        return

      self.assertIn("readiness record already exists", repeat_errors.getvalue())
      self.assertEqual(calls_after_first, adapter.calls)
      self.assertEqual("readiness record: ready (not qualification eligible)\n",
                       output.getvalue())
      self.assertEqual("", errors.getvalue())
      origins.assert_called_once()
      self.assertEqual((config["remote"], 3), origins.call_args.args)
      self.assertEqual("verify readiness", origins.call_args.kwargs["phase"])
      self.assertEqual("r-" + run_id, origins.call_args.kwargs["realm"])
      self.assertTrue(origins.call_args.kwargs["args"].allow_live)
      self.assertEqual([("ownership", run_id),
          ("resource", "network", "issue74-" + run_id),
          ("login", origin, origin + "/realms/r-" + run_id, "c-" + run_id)],
          adapter.calls)
      evidence_path = run_dir / "readiness-record.json"
      evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
      self.assertEqual({
          "document_type": "keycloakctl-readiness-only", "schema_version": 1,
          "run_id": run_id, "intent_sha256": keycloakctl_cli.sha256(intent_raw).hexdigest(),
          "deployment_record_sha256": keycloakctl_cli.sha256(
              keycloakctl_cli.canonical_json(deployment_record)).hexdigest(),
          "qualification_eligible": False, "login_flow": "pass",
          "public_admin_denial": "pass",
          "public_management_denial": "pass", "overall": "pass"}, evidence)
      self.assertEqual(0o600, evidence_path.stat().st_mode & 0o777)
      self.assertNotIn(USERNAME, evidence_path.read_text(encoding="utf-8"))
      self.assertNotIn(PASSWORD, evidence_path.read_text(encoding="utf-8"))


class SplitOriginPreflightTest(unittest.TestCase):
  SERVICE_ORIGIN = "https://ben-x260.tailca8b51.ts.net:8443"
  ASSOCIATION_ORIGIN = "https://ben-x260.tailca8b51.ts.net"
  ASSETLINKS = b'[{"relation":["delegate_permission/common.handle_all_urls"],"target":{"namespace":"android_app","package_name":"org.decentwallet.wallet.client.qualification","sha256_cert_fingerprints":["47:C2:4A:98:50:ED:B6:2A:3C:35:D0:80:7B:85:E2:47:B8:73:D1:75:22:16:53:6B:97:90:82:81:AC:E0:EF:66"]}}]'

  def test_post_deploy_v3_readiness_checks_denied_ingress_paths(self):
    class Adapter:
      proxy_ip = "100.64.12.100"
      def __init__(self, status=404):
        self.status = status
        self.calls = []
      def fetch(self, url):
        self.calls.append(url)
        return self.status, b"not found"

    adapter = Adapter()
    keycloakctl_cli.verify_readiness_denials(
        self.SERVICE_ORIGIN, self.ASSOCIATION_ORIGIN, adapter,
        args=SimpleNamespace(allow_live=True), proxy_ip=adapter.proxy_ip)
    self.assertEqual([
        self.SERVICE_ORIGIN + "/admin/",
        self.SERVICE_ORIGIN + "/realms/master",
        self.SERVICE_ORIGIN + "/realms/master/.well-known/openid-configuration",
        self.SERVICE_ORIGIN + "/health",
        self.SERVICE_ORIGIN + "/metrics",
        self.ASSOCIATION_ORIGIN + "/admin/",
        self.ASSOCIATION_ORIGIN + "/.well-known/assetlinks.json/extra",
        self.ASSOCIATION_ORIGIN + "/health",
        self.ASSOCIATION_ORIGIN + "/metrics"], adapter.calls)
    adapter.status = 200
    with self.assertRaisesRegex(keycloakctl_cli.Rejected,
                                "readiness public route is not denied"):
      keycloakctl_cli.verify_readiness_denials(
          self.SERVICE_ORIGIN, self.ASSOCIATION_ORIGIN, adapter,
          args=SimpleNamespace(allow_live=True), proxy_ip=adapter.proxy_ip)

  def test_v3_config_schema_enforces_role_specific_https_ports(self):
    validator = jsonschema.Draft202012Validator(keycloakctl_cli.config_schema())
    config = {"version": 3, "profile": "readiness", "engine": "podman",
        "remote": {"proxy_topology": "same-host",
            "public_origin": self.SERVICE_ORIGIN,
            "rp_public_origin": self.SERVICE_ORIGIN,
            "assetlinks_origin": self.ASSOCIATION_ORIGIN,
            "assetlinks_sha256": "0" * 64}}
    self.assertEqual([], list(validator.iter_errors(config)))
    for field, value in (("public_origin", "https://ben-x260.tailca8b51.ts.net"),
                         ("public_origin", "https://ben-x260.tailca8b51.ts.net:9443"),
                         ("rp_public_origin", "https://ben-x260.tailca8b51.ts.net:443"),
                         ("assetlinks_origin", "https://ben-x260.tailca8b51.ts.net:443")):
      with self.subTest(field=field, value=value):
        candidate = json.loads(json.dumps(config))
        candidate["remote"][field] = value
        self.assertTrue(list(validator.iter_errors(candidate)))

  def test_v3_http_probes_pin_the_tailnet_proxy_and_ignore_environment_proxies(self):
    class FakeSocket:
      def __init__(self):
        self.request_bytes = bytearray()
        self.response = io.BytesIO(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]")

      def settimeout(self, _timeout):
        pass

      def sendall(self, data):
        self.request_bytes.extend(data)

      def makefile(self, _mode, _buffering=None):
        return self.response

      def close(self):
        pass

      def __enter__(self):
        return self

      def __exit__(self, *_args):
        self.close()

    class FakeTLSContext:
      verify_mode = ssl.CERT_REQUIRED
      check_hostname = True

      def __init__(self):
        self.server_names = []

      def wrap_socket(self, raw, server_hostname):
        self.server_names.append(server_hostname)
        return raw

    connections = []
    sockets = []
    context = FakeTLSContext()

    def connect(address, **_kwargs):
      connections.append(address)
      raw = FakeSocket()
      sockets.append(raw)
      return raw

    adapter = keycloakctl_cli.ReadinessDiscoveryAdapter(proxy_ip="100.64.0.10")
    with (patch.object(keycloakctl_cli.socket, "create_connection", side_effect=connect),
          patch.object(keycloakctl_cli.socket, "getaddrinfo",
                       side_effect=AssertionError("origin DNS resolution used")),
          patch.object(keycloakctl_cli.ssl, "create_default_context", return_value=context),
          patch.dict("os.environ", {"HTTPS_PROXY": "http://198.51.100.8:8080",
                                    "https_proxy": "http://198.51.100.8:8080",
                                    "NO_PROXY": ""})):
      adapter.check_tls(self.SERVICE_ORIGIN)
      status, body = adapter.fetch(self.ASSOCIATION_ORIGIN
                                   + "/.well-known/assetlinks.json")

    self.assertEqual([("100.64.0.10", 8443), ("100.64.0.10", 443)], connections)
    self.assertEqual(["ben-x260.tailca8b51.ts.net"] * 2, context.server_names)
    self.assertEqual((200, b"[]"), (status, body))
    self.assertIn(b"GET /.well-known/assetlinks.json HTTP/1.1", sockets[1].request_bytes)
    self.assertIn(b"Host: ben-x260.tailca8b51.ts.net", sockets[1].request_bytes)

  def test_direct_origin_probe_requires_invocation_authorization_before_adapter(self):
    from hashlib import sha256

    class Adapter:
      def __init__(self):
        self.calls = []

      def fetch(self, url):
        self.calls.append(url)
        return 200, SplitOriginPreflightTest.ASSETLINKS

    adapter = Adapter()
    remote = {"public_origin": self.SERVICE_ORIGIN,
        "rp_public_origin": self.SERVICE_ORIGIN,
        "assetlinks_origin": self.ASSOCIATION_ORIGIN,
        "assetlinks_sha256": sha256(self.ASSETLINKS).hexdigest(),
        "proxy_ip": "100.64.0.10"}
    with self.assertRaisesRegex(keycloakctl_cli.Rejected, "--allow-live"):
      keycloakctl_cli.verify_readiness_origins(remote, 3, adapter)
    self.assertEqual([], adapter.calls)

  def test_direct_discovery_and_assetlinks_probes_require_authorization(self):
    from hashlib import sha256

    class Adapter:
      def __init__(self):
        self.calls = []

      def fetch(self, url):
        self.calls.append(url)
        return 200, SplitOriginPreflightTest.ASSETLINKS

    adapter = Adapter()
    probes = (
        lambda: keycloakctl_cli.verify_readiness_discovery(
            self.SERVICE_ORIGIN, adapter, runtime_version=3,
            realm="r-" + "a" * 32),
        lambda: keycloakctl_cli.verify_readiness_assetlinks(
            self.ASSOCIATION_ORIGIN, sha256(self.ASSETLINKS).hexdigest(), adapter),
    )
    for probe in probes:
      with self.subTest(probe=probe):
        with self.assertRaisesRegex(keycloakctl_cli.Rejected, "--allow-live"):
          probe()
        self.assertEqual([], adapter.calls)

  def test_direct_v3_helpers_require_a_pinned_tailnet_proxy_before_probing(self):
    args = SimpleNamespace(allow_live=True)
    realm = "r-" + "a" * 32
    probes = (
        lambda: keycloakctl_cli.verify_readiness_discovery(
            self.SERVICE_ORIGIN, runtime_version=3, realm=realm, args=args),
        lambda: keycloakctl_cli.verify_readiness_assetlinks(
            self.ASSOCIATION_ORIGIN, "0" * 64, args=args),
        lambda: keycloakctl_cli.verify_readiness_service_tls(
            self.SERVICE_ORIGIN, args=args),
        lambda: keycloakctl_cli.verify_readiness_assetlinks(
            self.ASSOCIATION_ORIGIN, "0" * 64,
            keycloakctl_cli.ReadinessDiscoveryAdapter(), args=args,
            proxy_ip="100.64.0.10"),
    )
    for probe in probes:
      with self.subTest(probe=probe):
        with self.assertRaisesRegex(keycloakctl_cli.Rejected, "tailnet proxy IPv4"):
          probe()

  def test_v3_runtime_origin_validator_rejects_cross_host_binding_before_probe(self):
    class Adapter:
      def __init__(self):
        self.calls = []

      def fetch(self, url):
        self.calls.append(url)
        return 200, b"{}"

    adapter = Adapter()
    remote = {"public_origin": self.SERVICE_ORIGIN,
        "rp_public_origin": self.SERVICE_ORIGIN,
        "assetlinks_origin": "https://other.tailca8b51.ts.net",
        "assetlinks_sha256": "0" * 64,
        "proxy_ip": "100.64.0.10"}
    with self.assertRaisesRegex(keycloakctl_cli.Rejected, "origin/port binding mismatch"):
      keycloakctl_cli.verify_readiness_origins(
          remote, 3, adapter, args=SimpleNamespace(allow_live=True))
    self.assertEqual([], adapter.calls)

  def test_v3_origin_probes_reject_missing_or_non_tailnet_proxy_ip(self):
    class Adapter:
      def __init__(self):
        self.calls = []

      def check_tls(self, origin):
        self.calls.append(("tls", origin))

      def fetch(self, url):
        self.calls.append(("fetch", url))
        return 200, SplitOriginPreflightTest.ASSETLINKS

    for proxy_ip in (None, "203.0.113.25"):
      with self.subTest(proxy_ip=proxy_ip):
        adapter = Adapter()
        remote = {"public_origin": self.SERVICE_ORIGIN,
            "rp_public_origin": self.SERVICE_ORIGIN,
            "assetlinks_origin": self.ASSOCIATION_ORIGIN,
            "assetlinks_sha256": "0" * 64}
        if proxy_ip is not None:
          remote["proxy_ip"] = proxy_ip
        with self.assertRaisesRegex(keycloakctl_cli.Rejected, "tailnet proxy IPv4"):
          keycloakctl_cli.verify_readiness_origins(
              remote, 3, adapter, args=SimpleNamespace(allow_live=True),
              phase="preflight")
        self.assertEqual([], adapter.calls)

  def test_direct_preflight_requires_authorization_before_tools_or_probes(self):
    from hashlib import sha256

    class Adapter:
      def __init__(self):
        self.calls = []

      def fetch(self, url):
        self.calls.append(url)
        return 200, SplitOriginPreflightTest.ASSETLINKS

    adapter = Adapter()
    remote = {"target_host": "ben-x260", "target_dns_name": "ben-x260.tailca8b51.ts.net",
        "target_user": "ben", "target_ip": "100.64.0.10", "proxy_ip": "100.64.0.10",
        "proxy_topology": "same-host", "public_origin": self.SERVICE_ORIGIN,
        "rp_public_origin": self.SERVICE_ORIGIN, "assetlinks_origin": self.ASSOCIATION_ORIGIN,
        "assetlinks_sha256": sha256(self.ASSETLINKS).hexdigest()}
    config = {"version": 3, "profile": "readiness", "remote": remote}
    baseline = keycloakctl_cli.canonical_json({"target": {"tailscale_node_id": "node-1"}})

    def fake_run(arguments, **_kwargs):
      command = arguments[-1]
      if command == "tailscale status --json":
        output = keycloakctl_cli.canonical_json({"Self": {"ID": "node-1",
            "DNSName": "ben-x260.tailca8b51.ts.net.", "TailscaleIPs": ["100.64.0.10"]}})
      elif command == "ss -H -ltn":
        output = b""
      elif command == "podman info --format json":
        output = keycloakctl_cli.canonical_json({"host": {"security": {"rootless": True}}})
      else:
        output = b"tool version\\n"
      return subprocess.CompletedProcess(arguments, 0, stdout=output, stderr=b"")

    with (patch.object(keycloakctl_cli.shutil, "which", side_effect=lambda name: "/fake/" + name) as tool,
          patch.object(keycloakctl_cli, "run_bounded_subprocess", side_effect=fake_run) as run):
      with self.assertRaisesRegex(keycloakctl_cli.Rejected, "preflight requires --allow-live"):
        keycloakctl_cli.perform_preflight(config, baseline, origin_adapter=adapter)
    tool.assert_not_called()
    run.assert_not_called()
    self.assertEqual([], adapter.calls)

  def test_direct_readiness_verification_requires_authorization_before_intent_read(self):
    args = SimpleNamespace(allow_live=False)
    with patch.object(keycloakctl_cli, "publish_target_and_intent") as intent_read:
      failure = None
      try:
        keycloakctl_cli.perform_readiness_verification(
            args, {"profile": "readiness", "run_id": "run"}, {}, object())
      except Exception as error:
        failure = error
      intent_read.assert_not_called()
      self.assertIsInstance(failure, keycloakctl_cli.Rejected)
      self.assertIn("verify readiness requires --allow-live", str(failure))

  def test_v3_preflight_does_not_request_service_or_assetlinks_routes(self):
    from hashlib import sha256

    class Adapter:
      def __init__(self):
        self.calls = []

      def check_tls(self, origin):
        self.calls.append(("tls", origin))

      def fetch(self, url):
        self.calls.append(("fetch", url))
        if url == (SplitOriginPreflightTest.ASSOCIATION_ORIGIN
                   + "/.well-known/assetlinks.json"):
          return 200, SplitOriginPreflightTest.ASSETLINKS
        return 404, b""

    adapter = Adapter()
    remote = {"public_origin": self.SERVICE_ORIGIN,
        "rp_public_origin": self.SERVICE_ORIGIN,
        "assetlinks_origin": self.ASSOCIATION_ORIGIN,
        "assetlinks_sha256": sha256(self.ASSETLINKS).hexdigest(),
        "proxy_ip": "100.64.0.10"}

    keycloakctl_cli.verify_readiness_origins(
        remote, 3, adapter, args=SimpleNamespace(allow_live=True),
        phase="preflight")

    self.assertEqual([], adapter.calls)

  def test_v3_readiness_probes_only_the_configured_run_realm(self):
    from hashlib import sha256

    run_realm = "r-" + "a" * 32

    class Adapter:
      def __init__(self):
        self.calls = []

      def fetch(self, url):
        self.calls.append(url)
        if url == (SplitOriginPreflightTest.SERVICE_ORIGIN + "/realms/"
                   + run_realm + "/.well-known/openid-configuration"):
          return 200, keycloakctl_cli.canonical_json({"issuer":
              SplitOriginPreflightTest.SERVICE_ORIGIN + "/realms/" + run_realm})
        if url == (SplitOriginPreflightTest.ASSOCIATION_ORIGIN
                   + "/.well-known/assetlinks.json"):
          return 200, SplitOriginPreflightTest.ASSETLINKS
        return 404, b""

    adapter = Adapter()
    remote = {"public_origin": self.SERVICE_ORIGIN,
        "rp_public_origin": self.SERVICE_ORIGIN,
        "assetlinks_origin": self.ASSOCIATION_ORIGIN,
        "assetlinks_sha256": sha256(self.ASSETLINKS).hexdigest(),
        "proxy_ip": "100.64.0.10"}

    keycloakctl_cli.verify_readiness_origins(
        remote, 3, adapter, args=SimpleNamespace(allow_live=True),
        realm=run_realm)

    self.assertEqual([
        self.SERVICE_ORIGIN + "/realms/" + run_realm
            + "/.well-known/openid-configuration",
        self.ASSOCIATION_ORIGIN + "/.well-known/assetlinks.json",
        self.SERVICE_ORIGIN + "/admin/",
        self.SERVICE_ORIGIN + "/realms/master",
        self.SERVICE_ORIGIN + "/realms/master/.well-known/openid-configuration",
        self.SERVICE_ORIGIN + "/health",
        self.SERVICE_ORIGIN + "/metrics",
        self.ASSOCIATION_ORIGIN + "/admin/",
        self.ASSOCIATION_ORIGIN + "/.well-known/assetlinks.json/extra",
        self.ASSOCIATION_ORIGIN + "/health",
        self.ASSOCIATION_ORIGIN + "/metrics"], adapter.calls)
    self.assertEqual(1, adapter.calls.count(self.SERVICE_ORIGIN
        + "/realms/master/.well-known/openid-configuration"))

  def test_v4_readiness_requires_host_serve_dependency_and_keeps_run_realm(self):
    from hashlib import sha256

    run_realm = "r-" + "a" * 32
    dependency = {"owner": "host-tailscale-serve",
                  "mode": "persistent-read-only", "run_owned_caddy": "forbidden"}

    class Adapter:
      def __init__(self):
        self.calls = []

      def fetch(self, url):
        self.calls.append(url)
        if url == (SplitOriginPreflightTest.SERVICE_ORIGIN + "/realms/"
                   + run_realm + "/.well-known/openid-configuration"):
          return 200, keycloakctl_cli.canonical_json({"issuer":
              SplitOriginPreflightTest.SERVICE_ORIGIN + "/realms/" + run_realm})
        if url == (SplitOriginPreflightTest.ASSOCIATION_ORIGIN
                   + "/.well-known/assetlinks.json"):
          return 200, SplitOriginPreflightTest.ASSETLINKS
        return 404, b""

    remote = {"public_origin": self.SERVICE_ORIGIN,
        "rp_public_origin": self.SERVICE_ORIGIN,
        "assetlinks_origin": self.ASSOCIATION_ORIGIN,
        "assetlinks_sha256": sha256(self.ASSETLINKS).hexdigest(),
        "assetlinks_dependency": dependency, "proxy_ip": "100.64.0.10"}
    adapter = Adapter()
    keycloakctl_cli.verify_readiness_origins(
        remote, 4, adapter, args=SimpleNamespace(allow_live=True), realm=run_realm)
    self.assertIn(self.SERVICE_ORIGIN + "/realms/" + run_realm
                  + "/.well-known/openid-configuration", adapter.calls)
    self.assertIn(self.ASSOCIATION_ORIGIN + "/.well-known/assetlinks.json", adapter.calls)

    missing_dependency = {key: value for key, value in remote.items()
                          if key != "assetlinks_dependency"}
    refused = Adapter()
    with self.assertRaisesRegex(keycloakctl_cli.Rejected, "pinned host Serve dependency"):
      keycloakctl_cli.verify_readiness_origins(
          missing_dependency, 4, refused, args=SimpleNamespace(allow_live=True),
          realm=run_realm)
    self.assertEqual([], refused.calls)

  def test_v3_readiness_rejects_master_realm_before_any_probe(self):
    class Adapter:
      def __init__(self):
        self.calls = []

      def fetch(self, url):
        self.calls.append(url)
        return 200, b"{}"

    adapter = Adapter()
    with self.assertRaisesRegex(keycloakctl_cli.Rejected, "run-scoped realm"):
      keycloakctl_cli.verify_readiness_discovery(
          self.SERVICE_ORIGIN, adapter, runtime_version=3, realm="master",
          args=SimpleNamespace(allow_live=True))
    self.assertEqual([], adapter.calls)

  def test_v4_serve_status_accepts_omitted_funnel_map_but_rejects_enabled_foreground(self):
    endpoint = "ben-x260.tailca8b51.ts.net:443"
    route = {"Web": {endpoint: {"Handlers": {
        "/.well-known/assetlinks.json": {"Proxy": "http://127.0.0.1:8080"}}}}}

    keycloakctl_cli.validate_tailscale_serve_status(
        keycloakctl_cli.canonical_json(route), "ben-x260.tailca8b51.ts.net")
    keycloakctl_cli.validate_tailscale_serve_status(
        keycloakctl_cli.canonical_json({**route, "AllowFunnel": {endpoint: False}}),
        "ben-x260.tailca8b51.ts.net")
    keycloakctl_cli.validate_tailscale_serve_status(
        keycloakctl_cli.canonical_json({
            **route, "Foreground": {"session": {"AllowFunnel": {endpoint: False}}}}),
        "ben-x260.tailca8b51.ts.net")

    for enabled in (
        {**route, "AllowFunnel": {endpoint: True}},
        {**route, "Foreground": {"session": {"AllowFunnel": {endpoint: True}}}},
        {**route, "AllowFunnel": {"other.example.ts.net:443": True}},
        {**route, "AllowFunnel": []},
        {**route, "AllowFunnel": {endpoint: 1}},
        {**route, "Foreground": {"session": []}},
    ):
      with self.subTest(enabled=enabled):
        with self.assertRaisesRegex(keycloakctl_cli.Rejected, "Serve Funnel policy mismatch"):
          keycloakctl_cli.validate_tailscale_serve_status(
              keycloakctl_cli.canonical_json(enabled), "ben-x260.tailca8b51.ts.net")

  def test_v4_preflight_checks_exact_host_serve_route_and_assetlinks(self):
    from hashlib import sha256

    class Adapter:
      def __init__(self):
        self.calls = []

      def fetch(self, url):
        self.calls.append(url)
        if url.endswith("/.well-known/assetlinks.json"):
          return 200, SplitOriginPreflightTest.ASSETLINKS
        if url.startswith(SplitOriginPreflightTest.SERVICE_ORIGIN):
          raise OSError("run-owned Caddy is not deployed during preflight")
        return 404, b"not found"

    adapter = Adapter()
    remote = {"target_host": "ben-x260", "target_dns_name": "ben-x260.tailca8b51.ts.net",
        "target_user": "ben", "target_ip": "100.64.0.10", "proxy_ip": "100.64.0.10",
        "proxy_topology": "same-host", "public_origin": self.SERVICE_ORIGIN,
        "rp_public_origin": self.SERVICE_ORIGIN, "assetlinks_origin": self.ASSOCIATION_ORIGIN,
        "assetlinks_sha256": sha256(self.ASSETLINKS).hexdigest(),
        "assetlinks_dependency": {"owner": "host-tailscale-serve",
            "mode": "persistent-read-only", "run_owned_caddy": "forbidden"}}
    config = {"version": 4, "profile": "readiness", "remote": remote}
    baseline = keycloakctl_cli.canonical_json({
        "target": {"tailscale_node_id": "node-1", "dns_name": remote["target_dns_name"],
                   "ip_address": remote["target_ip"]},
        "caddy_policy": {"tls": {"source": "tailscale-issued-https",
            "certificate_ref": "tls/cert.pem", "private_key_ref": "tls/key.pem",
            "directory_mode": "0700", "private_key_mode": "0600", "mount_mode": "read-only"}}})
    serve_status = {"Web": {"ben-x260.tailca8b51.ts.net:443": {
        "Handlers": {"/.well-known/assetlinks.json": {
            "Proxy": "http://127.0.0.1:8080"}}}}}
    commands = []
    fail_probe = None
    engine_latency = 15
    timeouts = {}

    def fake_run(arguments, **_kwargs):
      command = arguments[-1]
      commands.append(command)
      timeouts[command] = _kwargs["timeout"]
      if command == "podman info --format json" and engine_latency >= _kwargs["timeout"]:
        raise subprocess.TimeoutExpired(arguments, _kwargs["timeout"], stderr=b"sensitive")
      probe = {
          "tailscale status --json": "identity",
          "tailscale serve status --json": "serve-status",
          "ss -H -ltn": "listeners",
          "podman info --format json": "podman-info",
      }.get(command)
      if command.startswith("python3 -c "):
        probe = "tls-source"
      if fail_probe is not None and probe == fail_probe:
        return subprocess.CompletedProcess(arguments, 1, stdout=b"", stderr=b"sensitive")
      if command == "tailscale status --json":
        output = keycloakctl_cli.canonical_json({"Self": {"ID": "node-1",
            "DNSName": "ben-x260.tailca8b51.ts.net.", "TailscaleIPs": ["100.64.0.10"]}})
      elif command == "tailscale serve status --json":
        output = keycloakctl_cli.canonical_json(serve_status)
      elif command == "ss -H -ltn":
        output = b""
      elif command == "podman info --format json":
        output = keycloakctl_cli.canonical_json({"host": {"security": {"rootless": True}}})
      elif command.startswith("python3 -c "):
        output = keycloakctl_cli.canonical_json({"verified": True})
      else:
        output = b"tool version\\n"
      return subprocess.CompletedProcess(arguments, 0, stdout=output, stderr=b"")

    with (patch.object(keycloakctl_cli.shutil, "which", side_effect=lambda name: "/fake/" + name),
          patch.object(keycloakctl_cli, "run_bounded_subprocess", side_effect=fake_run)):
      keycloakctl_cli.perform_preflight(
          config, baseline, origin_adapter=adapter,
          args=SimpleNamespace(allow_live=True))

    self.assertIn("tailscale serve status --json", commands)
    self.assertEqual(30, timeouts["podman info --format json"])
    for command in ("tailscale status --json", "tailscale serve status --json", "ss -H -ltn"):
      self.assertEqual(10, timeouts[command])
    self.assertEqual([
        self.ASSOCIATION_ORIGIN + "/.well-known/assetlinks.json",
        self.ASSOCIATION_ORIGIN + "/admin/",
        self.ASSOCIATION_ORIGIN + "/.well-known/assetlinks.json/extra",
        self.ASSOCIATION_ORIGIN + "/health",
        self.ASSOCIATION_ORIGIN + "/metrics"], adapter.calls)

    engine_latency = 31
    commands.clear()
    with (patch.object(keycloakctl_cli.shutil, "which", side_effect=lambda name: "/fake/" + name),
          patch.object(keycloakctl_cli, "run_bounded_subprocess", side_effect=fake_run),
          self.assertRaisesRegex(keycloakctl_cli.Rejected, r"podman-info \(timeout\)$") as failure):
      keycloakctl_cli.perform_preflight(config, baseline, origin_adapter=Adapter(),
                                       args=SimpleNamespace(allow_live=True))
    self.assertNotIn("sensitive", str(failure.exception))
    self.assertEqual(1, commands.count("podman info --format json"))
    self.assertFalse(any(command.startswith("python3 -c ") for command in commands))

    engine_latency = 0
    for probe in ("identity", "serve-status", "listeners", "podman-info", "tls-source"):
      with self.subTest(probe=probe):
        fail_probe = probe
        with (patch.object(keycloakctl_cli.shutil, "which", side_effect=lambda name: "/fake/" + name),
              patch.object(keycloakctl_cli, "run_bounded_subprocess", side_effect=fake_run)):
          with self.assertRaisesRegex(
              keycloakctl_cli.Rejected, f"preflight SSH probe failed: {probe}"):
            keycloakctl_cli.perform_preflight(
                config, baseline, origin_adapter=Adapter(),
                args=SimpleNamespace(allow_live=True))

  def test_v3_preflight_does_not_probe_service_tls_before_deployment(self):
    from hashlib import sha256

    class Adapter:
      def __init__(self):
        self.calls = []

      def check_tls(self, origin):
        self.calls.append(("tls", origin))
        raise TimeoutError

      def fetch(self, url):
        self.calls.append(("fetch", url))
        return 200, SplitOriginPreflightTest.ASSETLINKS

    adapter = Adapter()
    remote = {"public_origin": self.SERVICE_ORIGIN,
        "rp_public_origin": self.SERVICE_ORIGIN,
        "assetlinks_origin": self.ASSOCIATION_ORIGIN,
        "assetlinks_sha256": sha256(self.ASSETLINKS).hexdigest(),
        "proxy_ip": "100.64.0.10"}

    keycloakctl_cli.verify_readiness_origins(
        remote, 3, adapter, args=SimpleNamespace(allow_live=True),
        phase="preflight")
    self.assertEqual([], adapter.calls)

  def test_remote_preflight_wires_both_origin_probes_after_readonly_target_checks(self):
    from hashlib import sha256

    class Adapter:
      def __init__(self):
        self.calls = []

      def check_tls(self, origin):
        self.calls.append(("tls", origin))

      def fetch(self, url):
        self.calls.append(("fetch", url))
        return 200, SplitOriginPreflightTest.ASSETLINKS

    adapter = Adapter()
    remote = {"target_host": "ben-x260", "target_dns_name": "ben-x260.tailnet.ts.net",
        "target_user": "ben", "target_ip": "100.64.0.10", "proxy_ip": "100.64.0.10",
        "proxy_topology": "same-host", "public_origin": self.SERVICE_ORIGIN,
        "rp_public_origin": self.SERVICE_ORIGIN, "assetlinks_origin": self.ASSOCIATION_ORIGIN,
        "assetlinks_sha256": sha256(self.ASSETLINKS).hexdigest(), "route_attested": True}
    config = {"version": 3, "profile": "readiness", "remote": remote}
    baseline = keycloakctl_cli.canonical_json({
        "target": {"tailscale_node_id": "node-1", "dns_name": "ben-x260.tailnet.ts.net",
            "ip_address": "100.64.0.10"},
        "caddy_policy": {"tls": {
            "source": "tailscale-issued-https", "certificate_ref": "tls/cert.pem",
            "private_key_ref": "tls/key.pem", "directory_mode": "0700",
            "private_key_mode": "0600", "mount_mode": "read-only"}}})

    def fake_run(arguments, **_kwargs):
      command = arguments[-1]
      if command == "tailscale status --json":
        output = keycloakctl_cli.canonical_json({"Self": {"ID": "node-1",
            "DNSName": "ben-x260.tailnet.ts.net.", "TailscaleIPs": ["100.64.0.10"]}})
      elif command == "ss -H -ltn":
        output = b""
      elif command == "podman info --format json":
        output = keycloakctl_cli.canonical_json({"host": {"security": {"rootless": True}}})
      elif command.startswith("python3 -c "):
        output = keycloakctl_cli.canonical_json({"verified": True})
      else:
        output = b"tool version\\n"
      return subprocess.CompletedProcess(arguments, 0, stdout=output, stderr=b"")

    with (patch.object(keycloakctl_cli.shutil, "which", side_effect=lambda name: "/fake/" + name),
          patch.object(keycloakctl_cli, "run_bounded_subprocess", side_effect=fake_run)):
      keycloakctl_cli.perform_preflight(
          config, baseline, origin_adapter=adapter,
          args=SimpleNamespace(allow_live=True))

    self.assertEqual([], adapter.calls)

    unlisted_proxy_adapter = Adapter()
    separate_host_remote = {**remote, "proxy_ip": "100.64.0.11",
                            "proxy_topology": "separate-host"}
    with (patch.object(keycloakctl_cli.shutil, "which", side_effect=lambda name: "/fake/" + name),
          patch.object(keycloakctl_cli, "run_bounded_subprocess", side_effect=fake_run)):
      with self.assertRaisesRegex(keycloakctl_cli.Rejected, "proxy identity mismatch"):
        keycloakctl_cli.perform_preflight(
            {"version": 3, "profile": "readiness", "remote": separate_host_remote},
            baseline, origin_adapter=unlisted_proxy_adapter,
            args=SimpleNamespace(allow_live=True))
    self.assertEqual([], unlisted_proxy_adapter.calls)

    def fake_run_with_proxy_peer(arguments, **kwargs):
      result = fake_run(arguments, **kwargs)
      if arguments[-1] == "tailscale status --json":
        status = json.loads(result.stdout)
        status["Peer"] = {"proxy-node": {"TailscaleIPs": ["100.64.0.11"]}}
        return subprocess.CompletedProcess(arguments, 0,
            stdout=keycloakctl_cli.canonical_json(status), stderr=b"")
      return result

    listed_proxy_adapter = Adapter()
    with (patch.object(keycloakctl_cli.shutil, "which", side_effect=lambda name: "/fake/" + name),
          patch.object(keycloakctl_cli, "run_bounded_subprocess",
                       side_effect=fake_run_with_proxy_peer)):
      keycloakctl_cli.perform_preflight(
          {"version": 3, "profile": "readiness", "remote": separate_host_remote},
          baseline, origin_adapter=listed_proxy_adapter,
          args=SimpleNamespace(allow_live=True))
    self.assertEqual([], listed_proxy_adapter.calls)

  def test_v3_preflight_rejects_assetlinks_byte_mismatch_and_redirect(self):
    from hashlib import sha256

    class Adapter:
      def __init__(self, assetlinks):
        self.assetlinks = assetlinks
        self.calls = []

      def fetch(self, url):
        self.calls.append(url)
        if url.endswith("/realms/r-" + "a" * 32 + "/.well-known/openid-configuration"):
          return 200, keycloakctl_cli.canonical_json({"issuer":
              SplitOriginPreflightTest.SERVICE_ORIGIN + "/realms/r-" + "a" * 32})
        return self.assetlinks

    remote = {"public_origin": self.SERVICE_ORIGIN,
        "rp_public_origin": self.SERVICE_ORIGIN,
        "assetlinks_origin": self.ASSOCIATION_ORIGIN,
        "assetlinks_sha256": sha256(self.ASSETLINKS).hexdigest(),
        "proxy_ip": "100.64.0.10"}
    for outcome, expected_error in (((200, self.ASSETLINKS + b" "), "byte hash mismatch"),
                                    ((302, b""), "redirect rejected")):
      adapter = Adapter(outcome)
      with self.assertRaisesRegex(keycloakctl_cli.Rejected, expected_error):
        keycloakctl_cli.verify_readiness_origins(
            remote, 3, adapter, args=SimpleNamespace(allow_live=True),
            realm="r-" + "a" * 32)
      self.assertEqual(2, len(adapter.calls))

  def test_v3_origin_config_rejects_missing_or_malformed_assetlinks_digest(self):
    base = {"version": 3, "profile": "readiness", "engine": "podman",
        "remote": {"proxy_topology": "same-host",
            "public_origin": self.SERVICE_ORIGIN,
            "rp_public_origin": self.SERVICE_ORIGIN,
            "assetlinks_origin": self.ASSOCIATION_ORIGIN}}
    for digest in (None, "f" * 63, "g" * 64):
      config = json.loads(json.dumps(base))
      if digest is not None:
        config["remote"]["assetlinks_sha256"] = digest
      with self.subTest(digest=digest):
        with self.assertRaises((ValueError, keycloakctl_cli.Rejected)):
          keycloakctl_cli.validate_config(config, "readiness")


if __name__ == "__main__":
  unittest.main()
