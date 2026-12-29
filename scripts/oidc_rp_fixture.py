"""Test-only RP fixture for offline OIDC and configured HTTPS route tests.

The public-origin configuration is an explicit static redirect/origin input; it
never trusts Host or forwarded headers and does not configure or qualify the
external proxy, browser, TLS path, or live issuer.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import re
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import secrets
import signal
import sys
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit, quote
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


_ISSUER_METADATA_DIAGNOSTICS = frozenset({
    "issuer-discovery-fetch-failed", "issuer-discovery-http-status",
    "issuer-discovery-invalid-json", "issuer-metadata-not-object",
    "issuer-identity-mismatch", "issuer-required-field-invalid",
    "issuer-configured-url-invalid", "issuer-endpoint-url-invalid",
    "issuer-endpoint-scheme-rejected", "issuer-endpoint-origin-mismatch",
    "issuer-endpoint-userinfo-rejected", "issuer-endpoint-query-fragment-rejected",
})

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


class _NoRedirect(HTTPRedirectHandler):
  def redirect_request(self, req, fp, code, msg, headers, new_url):
    return None


_ISSUER_OPENER = build_opener(ProxyHandler({}), _NoRedirect())


def _open_issuer_request(request: Request, timeout: int):
  return _ISSUER_OPENER.open(request, timeout=timeout)


@dataclass(frozen=True)
class FixtureConfig:
  """Issuer/client settings; redirect uses configured public origin or loopback."""
  issuer: str
  client_id: str
  redirect_path: str = "/callback"
  session_ttl_seconds: int = 60
  public_origin: str | None = None
  route_prefix: str = ""

  def __post_init__(self):
    parts = urlsplit(self.issuer)
    try:
      _ = parts.port
    except ValueError:
      raise ValueError("test RP issuer has an invalid port") from None
    issuer_loopback = parts.scheme == "http" and parts.hostname in ("127.0.0.1", "::1")
    issuer_public_https = parts.scheme == "https" and bool(parts.hostname)
    if (not (issuer_loopback or issuer_public_https) or not parts.netloc
        or parts.username is not None or parts.password is not None
        or parts.query or parts.fragment):
      raise ValueError("test RP issuer must be HTTP loopback or HTTPS")
    if (not self.client_id or len(self.client_id) > 128
        or not self.redirect_path.startswith("/") or self.redirect_path.startswith("//")
        or "?" in self.redirect_path or "#" in self.redirect_path
        or any(segment in (".", "..") for segment in self.redirect_path.split("/"))):
      raise ValueError("invalid test RP configuration")
    if self.route_prefix:
      if (not re.fullmatch(r"/(?:[A-Za-z0-9._~-]+)(?:/[A-Za-z0-9._~-]+)*", self.route_prefix)
          or any(segment in (".", "..") for segment in self.route_prefix.split("/"))):
        raise ValueError("invalid test RP route prefix")
    if self.public_origin is not None:
      if not self.route_prefix:
        raise ValueError("public test RP requires a fixed route prefix")
      try:
        origin = urlsplit(self.public_origin)
        _ = origin.port
      except ValueError:
        raise ValueError("invalid test RP public origin") from None
      if (origin.scheme != "https" or not origin.hostname or not origin.netloc
          or origin.username is not None or origin.password is not None
          or origin.path or origin.query or origin.fragment
          or self.public_origin != f"https://{origin.netloc}"):
        raise ValueError("invalid test RP public origin")
    if type(self.session_ttl_seconds) is not int or not 1 <= self.session_ttl_seconds <= 3600:
      raise ValueError("invalid test RP session lifetime")

  @property
  def login_path(self) -> str:
    return self.route_prefix + "/login"

  @property
  def callback_route(self) -> str:
    return self.route_prefix + self.redirect_path


PRIVATE_BIND_PORTS = {"container-private-ip-v1": 18081, "container-private-ip-v2": 8081}


class RPFixture:
  """Small HTTP fixture; all transaction/session state is bounded and memory-only."""
  def __init__(self, config: FixtureConfig):
    self.config = config
    self._lock = threading.RLock()
    self._transactions: dict[str, dict[str, object]] = {}
    self._sessions: dict[str, float] = {}
    self._server: ThreadingHTTPServer | None = None
    self._thread: threading.Thread | None = None

  @property
  def session_count(self) -> int:
    with self._lock:
      self._expire_sessions()
      return len(self._sessions)

  def start(self, *, bind_host: str | None = None, bind_port: int = 0,
      bind_mode: str | None = None, container_ip: str | None = None) -> ThreadingHTTPServer:
    if self._server is not None:
      raise RuntimeError("test RP fixture is already running")
    if bind_mode is None:
      if container_ip is not None:
        raise ValueError("container IP requires a versioned RP bind mode")
      selected_host = "127.0.0.1" if bind_host is None else bind_host
    elif bind_mode in PRIVATE_BIND_PORTS:
      if bind_host is not None or container_ip is None:
        raise ValueError("versioned private RP bind requires only one container IP")
      try:
        address = ipaddress.ip_address(container_ip)
      except ValueError:
        raise ValueError("versioned private RP bind requires an RFC1918 IPv4 address") from None
      private_networks = tuple(ipaddress.ip_network(network) for network in
          ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
      if (not isinstance(address, ipaddress.IPv4Address)
          or not any(address in network for network in private_networks)
          or str(address) != container_ip or bind_port != PRIVATE_BIND_PORTS[bind_mode]):
        raise ValueError("versioned private RP bind requires an exact RFC1918 IPv4 address and its fixed port")
      selected_host = container_ip
    else:
      raise ValueError("unsupported RP bind mode")
    try:
      address = ipaddress.ip_address(selected_host)
    except ValueError:
      raise ValueError("test RP listener must bind a literal address") from None
    if bind_mode in PRIVATE_BIND_PORTS:
      pass
    elif address.is_loopback:
      if type(bind_port) is not int or not 0 <= bind_port <= 65535:
        raise ValueError("invalid loopback RP listener port")
    elif (address.version != 4 or address not in ipaddress.ip_network("100.64.0.0/10")
        or self.config.public_origin is None or bind_port != 18081):
      raise ValueError("public RP listener must use the configured tailnet address and port")
    owner = self

    class Handler(BaseHTTPRequestHandler):
      server_version = "OfflineRPFixture"
      sys_version = ""

      def log_message(self, format, *args):
        # Deliberately discard request targets and remote-provided values.
        pass

      def do_GET(self):
        request_path = urlsplit(self.path).path
        if request_path == owner.config.login_path:
          owner._login(self)
        elif request_path == owner.config.callback_route:
          owner._callback(self)
        else:
          self._reject("route-not-found")

      def _reject(self, diagnostic=None):
        body = b"request rejected"
        self.send_response(400)
        if diagnostic == "route-not-found" or diagnostic in _ISSUER_METADATA_DIAGNOSTICS:
          self.send_header("X-Issue74-RP-Diagnostic", diagnostic)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    self._server = ThreadingHTTPServer((str(address), bind_port), Handler)
    self._server.daemon_threads = True
    self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
    self._thread.start()
    return self._server

  def wait_until_stopped(self):
    if self._thread is None:
      raise RuntimeError("test RP fixture is not running")
    self._thread.join()

  def smoke_request(self) -> None:
    if self._server is None:
      raise RuntimeError("RP fixture is not running")
    host = str(self._server.server_address[0])
    port = int(self._server.server_address[1])
    connection = http.client.HTTPConnection(host, port, timeout=2)
    try:
      connection.request("GET", "/not-a-route")
      response = connection.getresponse()
      body = response.read(1024)
      if response.status != 400 or body != b"request rejected":
        raise RuntimeError("RP fixture startup smoke failed")
    finally:
      connection.close()

  def close(self):
    if self._server is not None:
      self._server.shutdown()
      self._server.server_close()
      if self._thread is not None:
        self._thread.join(timeout=3)
      self._server = None
      self._thread = None
    with self._lock:
      self._transactions.clear()
      self._sessions.clear()

  def diagnostics(self) -> dict:
    """No values are emitted: only a fixed empty diagnostics object."""
    return {}

  def _redirect_uri(self) -> str:
    callback_path = self.config.callback_route
    if self.config.public_origin is not None:
      return self.config.public_origin + callback_path
    assert self._server is not None
    host, port = self._server.server_address
    return f"http://{host}:{port}{callback_path}"

  def _issuer_metadata(self) -> dict:
    metadata_url = self.config.issuer.rstrip("/") + "/.well-known/openid-configuration"
    try:
      with _open_issuer_request(Request(metadata_url, headers={"Accept": "application/json"}), timeout=3) as response:
        if response.status != 200:
          raise ValueError("issuer-discovery-http-status")
        try:
          metadata = json.loads(response.read(32769))
        except Exception:
          raise ValueError("issuer-discovery-invalid-json") from None
    except ValueError as error:
      if str(error) in _ISSUER_METADATA_DIAGNOSTICS:
        raise
      raise ValueError("issuer-discovery-fetch-failed") from None
    except Exception:
      raise ValueError("issuer-discovery-fetch-failed") from None
    if not isinstance(metadata, dict):
      raise ValueError("issuer-metadata-not-object")
    if metadata.get("issuer") != self.config.issuer:
      raise ValueError("issuer-identity-mismatch")
    if not all(isinstance(metadata.get(name), str) for name in
        ("authorization_endpoint", "token_endpoint", "jwks_uri")):
      raise ValueError("issuer-required-field-invalid")
    issuer_parts = urlsplit(self.config.issuer)
    try:
      issuer_origin = (issuer_parts.scheme, issuer_parts.hostname,
          issuer_parts.port or (443 if issuer_parts.scheme == "https" else 80))
    except ValueError:
      raise ValueError("issuer-configured-url-invalid") from None
    for name in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
      try:
        endpoint = urlsplit(metadata[name])
      except ValueError:
        raise ValueError("issuer-endpoint-url-invalid") from None
      try:
        endpoint_origin = (endpoint.scheme, endpoint.hostname,
            endpoint.port or (443 if endpoint.scheme == "https" else 80))
      except ValueError:
        raise ValueError("issuer-endpoint-url-invalid") from None
      allowed_scheme = endpoint.scheme == "https" or (
          endpoint.scheme == "http" and endpoint.hostname in ("127.0.0.1", "::1"))
      if not allowed_scheme:
        raise ValueError("issuer-endpoint-scheme-rejected")
      if endpoint_origin != issuer_origin:
        raise ValueError("issuer-endpoint-origin-mismatch")
      if endpoint.username is not None or endpoint.password is not None:
        raise ValueError("issuer-endpoint-userinfo-rejected")
      if endpoint.query or endpoint.fragment:
        raise ValueError("issuer-endpoint-query-fragment-rejected")
    return metadata

  def _login(self, handler):
    if self._server is None:
      handler._reject()
      return
    try:
      metadata = self._issuer_metadata()
    except ValueError as error:
      diagnostic = str(error)
      handler._reject(diagnostic if diagnostic in _ISSUER_METADATA_DIAGNOSTICS
          else "issuer-discovery-fetch-failed")
      return
    except Exception:
      handler._reject("issuer-discovery-fetch-failed")
      return
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(32)
    browser = secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    transaction = {"nonce": nonce, "verifier": verifier, "browser": browser,
        "created": time.time()}
    with self._lock:
      self._expire_sessions()
      self._transactions[state] = transaction
      while len(self._transactions) > 128:
        del self._transactions[next(iter(self._transactions))]
    parameters = urlencode({"response_type": "code", "client_id": self.config.client_id,
        "redirect_uri": self._redirect_uri(), "scope": "openid", "state": state,
        "nonce": nonce, "code_challenge": challenge, "code_challenge_method": "S256"})
    if re.fullmatch(r"/realms/r-[0-9a-f]{32}", urlsplit(self.config.issuer).path):
      parameters += "&client_data=" + quote(json.dumps({
          "redirect_uris": [self._redirect_uri()], "client_id": self.config.client_id},
          separators=(",", ":"), sort_keys=True), safe="")
    handler.send_response(302)
    handler.send_header("Location", metadata["authorization_endpoint"] + "?" + parameters)
    cookie_path = self.config.route_prefix or "/"
    secure = "; Secure" if self.config.public_origin is not None else ""
    handler.send_header("Set-Cookie",
        f"rp_browser={browser}; HttpOnly; SameSite=Lax; Path={cookie_path}{secure}")
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Content-Length", "0")
    handler.end_headers()

  def _callback(self, handler):
    query = parse_qs(urlsplit(handler.path).query, keep_blank_values=True)
    required = {"code", "state"}
    allowed = required | {"iss", "session_state"}
    if (not required.issubset(query) or not set(query).issubset(allowed)
        or any(len(values) != 1 or not values[0] for values in query.values())
        or ("iss" in query and query["iss"][0] != self.config.issuer)
        or ("session_state" in query and len(query["session_state"][0]) > 4096)):
      handler._reject()
      return
    code, state = query["code"][0], query["state"][0]
    cookie = SimpleCookie()
    try:
      cookie.load(handler.headers.get("Cookie", ""))
    except Exception:
      handler._reject()
      return
    morsel = cookie.get("rp_browser")
    if morsel is None:
      handler._reject()
      return
    with self._lock:
      transaction = self._transactions.get(state)
      if (not transaction or not hmac.compare_digest(str(transaction["browser"]), morsel.value)
          or time.time() - float(transaction["created"]) > 300):
        handler._reject()
        return
      del self._transactions[state]
    try:
      metadata = self._issuer_metadata()
      token_response = self._exchange(metadata["token_endpoint"], code,
          str(transaction["verifier"]))
      claims = self._validate_id_token(str(token_response.get("id_token", "")),
          metadata["jwks_uri"], str(transaction["nonce"]))
      if not claims.get("sub"):
        raise ValueError("invalid ID token")
    except Exception:
      handler._reject()
      return
    with self._lock:
      self._expire_sessions()
      while len(self._sessions) >= 128:
        del self._sessions[next(iter(self._sessions))]
      self._sessions[secrets.token_urlsafe(32)] = time.time() + self.config.session_ttl_seconds
    body = b"authenticated"
    handler.send_response(200)
    handler.send_header("Content-Type", "text/plain; charset=utf-8")
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)

  def _exchange(self, endpoint: str, code: str, verifier: str) -> dict:
    body = urlencode({"grant_type": "authorization_code", "code": code,
        "redirect_uri": self._redirect_uri(), "client_id": self.config.client_id,
        "code_verifier": verifier}).encode("ascii")
    request = Request(endpoint, data=body, headers={
        "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}, method="POST")
    with _open_issuer_request(request, timeout=3) as response:
      if response.status != 200:
        raise ValueError("token exchange failed")
      result = json.loads(response.read(32769))
    if not isinstance(result, dict):
      raise ValueError("token response invalid")
    return result

  def _validate_id_token(self, token: str, jwks_uri: str, expected_nonce: str) -> dict:
    pieces = token.split(".")
    if len(token) > 32768 or len(pieces) != 3 or not all(pieces):
      raise ValueError("invalid ID token")

    def decode(part):
      if re.fullmatch(r"[A-Za-z0-9_-]+", part) is None:
        raise ValueError("invalid ID token encoding")
      padded = part + "=" * (-len(part) % 4)
      return base64.b64decode(padded, altchars=b"-_", validate=True)

    def object_json(raw):
      def unique(items):
        result = {}
        for key, value in items:
          if key in result:
            raise ValueError("duplicate JSON member")
          result[key] = value
        return result
      value = json.loads(raw, object_pairs_hook=unique)
      if not isinstance(value, dict):
        raise ValueError("invalid JWT JSON")
      return value

    header = object_json(decode(pieces[0]))
    claims = object_json(decode(pieces[1]))
    if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
      raise ValueError("invalid ID token algorithm")
    with _open_issuer_request(Request(jwks_uri, headers={"Accept": "application/json"}), timeout=3) as response:
      if response.status != 200:
        raise ValueError("issuer keys unavailable")
      jwks = json.loads(response.read(65537))
    keys = [key for key in jwks.get("keys", []) if isinstance(key, dict)
        and key.get("kid") == header["kid"] and key.get("kty") == "RSA"
        and key.get("alg") == "RS256" and key.get("use") == "sig"
        and ("key_ops" not in key or "verify" in key.get("key_ops", []))]
    if len(keys) != 1:
      raise ValueError("issuer signing key is ambiguous")
    jwk = keys[0]
    modulus = int.from_bytes(decode(jwk["n"]), "big")
    exponent = int.from_bytes(decode(jwk["e"]), "big")
    if modulus.bit_length() < 2048 or exponent < 3 or exponent % 2 == 0:
      raise ValueError("invalid issuer signing key")
    public_key = rsa.RSAPublicNumbers(exponent, modulus).public_key()
    signature = decode(pieces[2])
    public_key.verify(signature, (pieces[0] + "." + pieces[1]).encode("ascii"),
        padding.PKCS1v15(), hashes.SHA256())
    now = int(time.time())
    exp, issued = claims.get("exp"), claims.get("iat")
    aud = claims.get("aud")
    audience_valid = (aud == self.config.client_id if isinstance(aud, str) else
        isinstance(aud, list) and len(aud) == 1 and type(aud[0]) is str
        and aud[0] == self.config.client_id)
    azp = claims.get("azp")
    # The loopback fake issuer shares this host clock; nbf has zero skew.
    if (claims.get("iss") != self.config.issuer or not audience_valid
        or ("azp" in claims and azp != self.config.client_id)
        or claims.get("nonce") != expected_nonce or not isinstance(claims.get("sub"), str)
        or type(exp) is not int or type(issued) is not int
        or exp <= now or exp > now + 3600 or issued > now + 60 or issued < now - 3600
        or ("nbf" in claims and (type(claims["nbf"]) is not int or claims["nbf"] > now))):
      raise ValueError("ID token claims invalid")
    return claims

  def _expire_sessions(self):
    now = time.time()
    self._sessions = {key: deadline for key, deadline in self._sessions.items() if deadline > now}


def main(argv: list[str] | None = None) -> int:
  parser = argparse.ArgumentParser(description="Test-only OIDC relying-party fixture")
  modes = parser.add_mutually_exclusive_group(required=True)
  modes.add_argument("--smoke", action="store_true",
      help="start, probe, and stop a loopback listener without issuer access")
  modes.add_argument("--serve", action="store_true",
      help="serve the explicitly configured test RP on a loopback or tailnet address")
  parser.add_argument("--issuer", help="exact configured issuer URL")
  parser.add_argument("--client-id", help="public OIDC client identifier")
  parser.add_argument("--public-origin", help="exact external HTTPS origin, without a path")
  parser.add_argument("--route-prefix", help="fixed public RP path prefix, e.g. /rp")
  parser.add_argument("--bind-host", help="literal listener address; no wildcard or hostname")
  parser.add_argument("--bind-mode", choices=tuple(PRIVATE_BIND_PORTS),
      help="versioned listener mode; private modes bind only the exact RFC1918 container IP")
  parser.add_argument("--container-ip", help="exact RFC1918 IPv4 address assigned inside the RP container")
  parser.add_argument("--port", type=int, default=18081,
      help="listener port (18081 for tailnet/private v1, 8081 for private v2; zero is loopback-only)")
  parser.add_argument("--session-ttl-seconds", type=int, default=60)
  cli_args = list(sys.argv[1:] if argv is None else argv)
  for option in ("--bind-mode", "--container-ip"):
    occurrences = sum(1 for item in cli_args if item == option or item.startswith(option + "="))
    if occurrences > 1:
      parser.error(f"{option} may be specified only once")
  args = parser.parse_args(cli_args)
  if args.smoke:
    if any((args.issuer, args.client_id, args.public_origin, args.route_prefix,
            args.bind_host, args.bind_mode, args.container_ip)) or args.port != 18081 or args.session_ttl_seconds != 60:
      parser.error("--smoke does not accept serving configuration")
    fixture = RPFixture(FixtureConfig("http://127.0.0.1:1/issuer", "local-smoke"))
    try:
      fixture.start()
      fixture.smoke_request()
    except Exception:
      print("RP fixture smoke failed", file=sys.stderr)
      return 1
    finally:
      fixture.close()
    print("RP fixture smoke passed")
    return 0

  if (not args.issuer or not args.client_id or not args.public_origin
      or args.route_prefix is None):
    parser.error("--serve requires issuer, client ID, public origin, and route prefix")
  if args.bind_mode in PRIVATE_BIND_PORTS:
    expected_port = PRIVATE_BIND_PORTS[args.bind_mode]
    if args.container_ip is None or args.bind_host is not None or args.port != expected_port:
      parser.error(f"{args.bind_mode} requires one --container-ip, no --bind-host, and port {expected_port}")
  elif not args.bind_host or args.container_ip is not None:
    parser.error("legacy --serve requires --bind-host and does not accept --container-ip")
  try:
    fixture = RPFixture(FixtureConfig(args.issuer, args.client_id,
        session_ttl_seconds=args.session_ttl_seconds,
        public_origin=args.public_origin, route_prefix=args.route_prefix))
    if args.bind_mode in PRIVATE_BIND_PORTS:
      server = fixture.start(bind_mode=args.bind_mode, container_ip=args.container_ip,
          bind_port=args.port)
    else:
      server = fixture.start(bind_host=args.bind_host, bind_port=args.port)
  except (OSError, ValueError):
    print("RP fixture configuration or listener failed", file=sys.stderr)
    return 2

  def stop(_signum, _frame):
    raise SystemExit(0)

  signal.signal(signal.SIGTERM, stop)
  print(f"RP fixture ready; port={server.server_port}", flush=True)
  try:
    fixture.wait_until_stopped()
  except KeyboardInterrupt:
    return 0
  finally:
    fixture.close()
  return 0


__all__ = ["FixtureConfig", "RPFixture", "main"]


if __name__ == "__main__":
  raise SystemExit(main())
