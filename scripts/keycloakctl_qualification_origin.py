"""Public origin and association readbacks for #66.

Inputs are internal: the future authorized coordinator must derive host, IP and
body digest from its sealed context and package/signer from the exact verified
component artifact. This adapter does not make those upstream inputs trusted.
"""
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
import socket
import ssl
from threading import Timer
from time import monotonic
from urllib.parse import urlsplit

from scripts.keycloakctl_cli import (
  MAX_REMOTE_OUTPUT_BYTES, Rejected, require_tailnet_proxy_ip,
)
from scripts.keycloakctl_evidence import HEX_PATTERN, RUN_ID_PATTERN
from scripts.keycloakctl_qualification_policy import Observation, _projection, _unique_members

_CASE = "LOGIN-01"
_SOURCE = "public-origin"
_HTTPS_OBSERVATION = "https_origin_verified"
_PROXY_OBSERVATION = "proxy_behavior_verified"
_ASSOCIATION_OBSERVATIONS = (
  "assetlinks_served_without_redirect",
  "assetlinks_wallet_package_matches",
  "assetlinks_wallet_signer_matches",
)
_RELATION = "delegate_permission/common.handle_all_urls"
_FINGERPRINT = re.compile(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){31}\Z")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST = re.compile(rf"{_LABEL}(?:\.{_LABEL})+\Z")
_PACKAGE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+\Z")
_REQUEST_SECONDS = 10
_HEADER = re.compile(rb"([!#$%&'*+.^_`|~0-9A-Za-z-]+):([\x20-\x7e\t]*)")


def _read_http(stream):
  def line():
    raw = stream.readline(8193)
    if len(raw) > 8192 or not raw.endswith(b"\r\n"):
      raise ValueError("invalid HTTPS line framing")
    return raw[:-2]

  def exact(count):
    data = stream.read(count)
    if len(data) != count:
      raise ValueError("incomplete HTTPS body")
    return data

  status_line = re.fullmatch(rb"HTTP/1\.([01]) ([2-5][0-9]{2})(?: [\x20-\x7e]*)?", line())
  if status_line is None:
    raise ValueError("invalid HTTPS status")
  minor_version, status = status_line[1], int(status_line[2])
  headers = {}
  for _ in range(100):
    raw = line()
    if not raw:
      break
    field = _HEADER.fullmatch(raw)
    if field is None:
      raise ValueError("invalid HTTPS header")
    headers.setdefault(field[1].lower(), []).append(field[2].strip())
  else:
    raise ValueError("too many HTTPS headers")
  lengths = headers.get(b"content-length", [])
  encodings = headers.get(b"transfer-encoding", [])
  if b"content-encoding" in headers or (minor_version == b"0" and encodings):
    raise ValueError("unsupported HTTPS encoding")
  if not encodings and len(lengths) == 1 and re.fullmatch(rb"[0-9]{1,10}", lengths[0]):
    size = int(lengths[0])
    if size > MAX_REMOTE_OUTPUT_BYTES:
      raise ValueError("HTTPS body too large")
    body = exact(size)
  elif not lengths and [value.lower() for value in encodings] == [b"chunked"]:
    data = bytearray()
    for _ in range(MAX_REMOTE_OUTPUT_BYTES + 1):
      size_line = line()
      if re.fullmatch(rb"[0-9a-fA-F]{1,8}", size_line) is None:
        raise ValueError("invalid HTTPS chunk size")
      size = int(size_line, 16)
      if size == 0:
        if line():
          raise ValueError("unsupported HTTPS trailers")
        body = bytes(data)
        break
      if size > MAX_REMOTE_OUTPUT_BYTES - len(data):
        raise ValueError("HTTPS body too large")
      data.extend(exact(size))
      if exact(2) != b"\r\n":
        raise ValueError("invalid HTTPS chunk delimiter")
    else:
      raise ValueError("incomplete HTTPS chunk stream")
  elif status in (204, 304) and not lengths and not encodings:
    body = b""
  else:
    raise ValueError("unsupported HTTPS framing")
  media = headers.get(b"content-type", [])
  return (status, media[0].decode("ascii").lower() if len(media) == 1 else "", body,
          b"x-issue74-rp-diagnostic" in headers)


class OriginSourceRejected(ValueError):
  """Fixed, value-free error for invalid source inputs."""


@dataclass(frozen=True)
class RouteReadback:
  """HTTP evidence only; no claim of target or proxy resource ownership."""

  run_id: str
  intent_sha256: str
  projection_sha256: str
  probe_id: str
  outcome: str


class OriginHTTPSReader:
  """Single bounded GET; dial a pinned address with normal host/SNI checks."""

  def __init__(self, proxy_ip):
    self.proxy_ip = require_tailnet_proxy_ip(proxy_ip)

  def fetch_with_headers(self, url):
    parsed = urlsplit(url)
    host, port, path = parsed.hostname, parsed.port or 443, parsed.path or "/"
    authority = host if port == 443 else f"{host}:{port}"
    if (parsed.scheme != "https" or not _matches(_HOST, host) or port not in (443, 8443)
        or parsed.netloc != authority or parsed.query or parsed.fragment
        or re.fullmatch(r"/[A-Za-z0-9._/-]*", path) is None):
      raise ValueError("invalid qualification HTTPS route")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_default_certs(ssl.Purpose.SERVER_AUTH)
    deadline = monotonic() + _REQUEST_SECONDS

    def interrupt(sock):
      try:
        sock.shutdown(socket.SHUT_RDWR)
      except OSError:
        pass

    with socket.create_connection((self.proxy_ip, port), timeout=_REQUEST_SECONDS) as raw:
      with context.wrap_socket(raw, server_hostname=host, do_handshake_on_connect=False) as tls:
        timer = Timer(max(0, deadline - monotonic()), interrupt, args=(tls,))
        timer.daemon = True
        timer.start()
        try:
          tls.do_handshake()
          tls.sendall(f"GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n".encode("ascii"))
          with tls.makefile("rb") as stream:
            result = _read_http(stream)
          if monotonic() >= deadline:
            raise TimeoutError
          return result
        finally:
          timer.cancel()


def _matches(pattern, value):
  return type(value) is str and pattern.fullmatch(value) is not None


def _bind(run_id, intent_sha256, projection_raw, root, host, target_ip, observations):
  if (not _matches(RUN_ID_PATTERN, run_id) or not _matches(HEX_PATTERN, intent_sha256)
      or not _matches(_HOST, host) or len(host) > 253 or not host.endswith(".ts.net")):
    raise OriginSourceRejected("public origin source binding rejected")
  try:
    require_tailnet_proxy_ip(target_ip)
    _, expected = _projection(projection_raw, root)
    if not set(observations) <= set(expected[_CASE]):
      raise ValueError
  except (OSError, ValueError, TypeError, KeyError, Rejected):
    raise OriginSourceRejected("public origin source binding rejected") from None
  projection_digest = sha256(projection_raw).hexdigest()

  def fact(observation_id, status):
    return Observation(_CASE, observation_id, run_id, intent_sha256, projection_digest, status, _SOURCE)

  return fact


def _get(url, target_ip):
  try:
    status, media_type, body, rp_diagnostic = OriginHTTPSReader(proxy_ip=target_ip).fetch_with_headers(url)
  except (OSError, TypeError, ValueError):
    return None
  if (type(status) is not int or not 100 <= status <= 599
      or type(media_type) is not str or type(body) is not bytes or type(rp_diagnostic) is not bool
      or len(body) > MAX_REMOTE_OUTPUT_BYTES):
    return None
  return status, media_type, body, rp_diagnostic


def _fetch(url, target_ip):
  response = _get(url, target_ip)
  if response is None:
    return "blocked", b""
  status, media_type, body, _ = response
  if 300 <= status < 400:
    return "fail", b""
  if status != 200:
    return "blocked", b""
  return ("pass", body) if media_type == "application/json" else ("fail", b"")


def _parse_json(body):
  def reject_constant(_):
    raise ValueError

  return json.loads(body.decode("utf-8"), object_pairs_hook=_unique_members,
                    parse_constant=reject_constant)


def _read_targets(body):
  """Extract exact same-statement package and signer pairs, not raw evidence."""
  statements = _parse_json(body)
  if type(statements) is not list:
    raise ValueError
  targets = {}
  for statement in statements:
    if type(statement) is not dict:
      raise ValueError
    relations = statement.get("relation")
    target = statement.get("target")
    if type(relations) is not list or any(type(relation) is not str for relation in relations):
      raise ValueError
    if _RELATION not in relations:
      continue
    if type(target) is not dict:
      raise ValueError
    if target.get("namespace") != "android_app":
      continue
    package = target.get("package_name")
    pins = target.get("sha256_cert_fingerprints")
    if (type(package) is not str or not _PACKAGE.fullmatch(package)
        or type(pins) is not list or not pins
        or any(type(pin) is not str or not _FINGERPRINT.fullmatch(pin) for pin in pins)):
      raise ValueError
    targets.setdefault(package, set()).update(pin.replace(":", "").lower() for pin in pins)
  return targets


def read_service_origin(*, run_id: str, intent_sha256: str, projection_raw: bytes,
                        root: Path, host: str, target_ip: str) -> tuple[Observation, ...]:
  """Read exact realm and advertised endpoints using normal TLS trust.

  This is a host observation only: it does not prove the proxy policy,
  certificate behavior in Android, or the Wallet's browser handoff.
  """
  fact = _bind(run_id, intent_sha256, projection_raw, root, host, target_ip, (_HTTPS_OBSERVATION,))
  issuer = f"https://{host}:8443/realms/r-{run_id}"
  outcome, body = _fetch(issuer + "/.well-known/openid-configuration", target_ip)
  if outcome == "pass":
    expected = {"issuer": issuer, **{key: f"{issuer}/protocol/openid-connect/{suffix}"
                for key, suffix in (("authorization_endpoint", "auth"),
                                    ("token_endpoint", "token"), ("jwks_uri", "certs"))}}
    try:
      metadata = _parse_json(body)
      if type(metadata) is not dict or any(metadata.get(key) != value for key, value in expected.items()):
        outcome = "fail"
    except (ValueError, RecursionError):
      outcome = "fail"
  return (fact(_HTTPS_OBSERVATION, outcome),)


def read_proxy_routes(*, run_id: str, intent_sha256: str, projection_raw: bytes,
                      root: Path, host: str, target_ip: str) -> tuple[RouteReadback, ...]:
  """Collect route behavior without starting a login or changing Serve.

  The coordinator must pair these results with fresh same-run proxy ownership,
  configuration, and Serve readback before classifying proxy behavior.
  """
  _bind(run_id, intent_sha256, projection_raw, root, host, target_ip, (_PROXY_OBSERVATION,))
  service = f"https://{host}:8443"
  association = f"https://{host}"
  probes = (
    ("rp-callback-empty", service, "/rp/callback", 400),
    ("service-admin", service, "/admin/", 404),
    ("service-master", service, "/realms/master", 404),
    ("service-master-discovery", service, "/realms/master/.well-known/openid-configuration", 404),
    ("service-management", service, "/management/", 404),
    ("service-health", service, "/health", 404),
    ("service-metrics", service, "/metrics", 404),
    ("association-admin", association, "/admin/", 404),
    ("association-extra-path", association, "/.well-known/assetlinks.json/extra", 404),
    ("association-health", association, "/health", 404),
    ("association-metrics", association, "/metrics", 404),
  )
  digest = sha256(projection_raw).hexdigest()
  results = []
  for probe_id, origin, path, expected in probes:
    response = _get(origin + path, target_ip)
    if response is None or response[0] >= 500:
      outcome = "blocked"
    elif (response[0] != expected or
          (probe_id == "rp-callback-empty" and
           (response[2] != b"request rejected" or response[3]))):
      outcome = "fail"
    else:
      outcome = "pass"
    results.append(RouteReadback(run_id, intent_sha256, digest, probe_id, outcome))
  return tuple(results)


def read_association(*, run_id: str, intent_sha256: str, projection_raw: bytes,
                     root: Path, host: str, target_ip: str, expected_body_sha256: str,
                     wallet_package: str, wallet_signer: str) -> tuple[Observation, ...]:
  """Make one standard-port, hostname-verified, pinned HTTPS read.

  No observation here proves device App Links, Serve ownership, or proxy policy.
  Unavailable or malformed transport results must not become case passes.
  """
  if (not _matches(HEX_PATTERN, expected_body_sha256) or not _matches(HEX_PATTERN, wallet_signer)
      or not _matches(_PACKAGE, wallet_package) or len(wallet_package) > 255):
    raise OriginSourceRejected("association source binding rejected")
  fact = _bind(run_id, intent_sha256, projection_raw, root, host, target_ip, _ASSOCIATION_OBSERVATIONS)
  served, package, signer = _ASSOCIATION_OBSERVATIONS
  outcome, body = _fetch(f"https://{host}/.well-known/assetlinks.json", target_ip)
  if outcome != "pass":
    return (fact(served, outcome),)
  if sha256(body).hexdigest() != expected_body_sha256:
    return (fact(served, "fail"),)
  try:
    targets = _read_targets(body)
  except (ValueError, UnicodeError, RecursionError):
    return (fact(served, "fail"),)
  return (fact(served, "pass"), fact(package, "pass" if wallet_package in targets else "fail"),
          fact(signer, "pass" if wallet_signer in targets.get(wallet_package, ()) else "fail"))
