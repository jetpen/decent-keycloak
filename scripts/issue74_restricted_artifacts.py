"""Explicit offline reader for hash-pinned restricted Keycloak config artifacts."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit


DEFAULT_STORE = Path.home() / ".local/share/keycloakctl/restricted-artifacts"
STORE_ENV = "KEYCLOAKCTL_RESTRICTED_ARTIFACT_STORE"
MAX_ARTIFACT_BYTES = 65536
_REFERENCE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}\.json$")
_PKCE_ATTRIBUTE = "pkce.code.challenge.method"


class Rejected(Exception):
  """Fixed safe rejection; messages never contain artifact values or paths."""


@dataclass(frozen=True)
class RestrictedConfigs:
  realm: dict
  oidc_client: dict
  realm_bytes: bytes
  oidc_client_bytes: bytes


def _unique_members(pairs):
  result = {}
  for key, value in pairs:
    if key in result:
      raise ValueError
    result[key] = value
  return result


def _reject_number(_value):
  raise ValueError


def _parse_json(raw: bytes):
  return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_members,
                    parse_constant=_reject_number, parse_float=_reject_number)


def _reference(value) -> str:
  if type(value) is not str or _REFERENCE.fullmatch(value) is None:
    raise Rejected("restricted config artifacts are unavailable or invalid")
  return value


def _open_store() -> int:
  store = Path(os.environ.get(STORE_ENV, str(DEFAULT_STORE)))
  fd = None
  try:
    info = store.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
      raise ValueError
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
      raise ValueError
    fd = os.open(store, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    opened = os.fstat(fd)
    if (not stat.S_ISDIR(opened.st_mode) or opened.st_uid != os.getuid()
        or stat.S_IMODE(opened.st_mode) != 0o700
        or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)):
      raise ValueError
    result = fd
    fd = None
    return result
  except (OSError, ValueError):
    raise Rejected("restricted config artifacts are unavailable or invalid") from None
  finally:
    if fd is not None:
      os.close(fd)


def _read_artifact(store_fd: int, ref, expected_hash) -> tuple[bytes, dict]:
  name = _reference(ref)
  if type(expected_hash) is not str or re.fullmatch(r"[a-f0-9]{64}", expected_hash) is None:
    raise Rejected("restricted config artifacts are unavailable or invalid")
  try:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=store_fd)
    with os.fdopen(fd, "rb", buffering=0) as source:
      info = os.fstat(source.fileno())
      if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
          or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > MAX_ARTIFACT_BYTES):
        raise ValueError
      raw = bytearray()
      while len(raw) <= MAX_ARTIFACT_BYTES:
        chunk = source.read(MAX_ARTIFACT_BYTES + 1 - len(raw))
        if not chunk:
          break
        raw.extend(chunk)
      if len(raw) > MAX_ARTIFACT_BYTES or sha256(raw).hexdigest() != expected_hash:
        raise ValueError
    parsed = _parse_json(bytes(raw))
    if type(parsed) is not dict:
      raise ValueError
    return bytes(raw), parsed
  except (OSError, UnicodeError, ValueError, TypeError, RecursionError, json.JSONDecodeError):
    raise Rejected("restricted config artifacts are unavailable or invalid") from None


def _validate_representations(realm: dict, client: dict, baseline: dict) -> None:
  if set(realm) != {"realm", "enabled"}:
    raise ValueError
  if type(realm["realm"]) is not str or not realm["realm"] or realm["enabled"] is not True:
    raise ValueError

  # Keycloak 26.8 ClientRepresentation exposes these top-level create fields;
  # PKCE's S256 policy is represented by its `attributes` entry.
  expected_client_fields = {
      "clientId", "enabled", "protocol", "publicClient", "standardFlowEnabled",
      "redirectUris", "attributes",
  }
  if set(client) != expected_client_fields:
    raise ValueError
  if (type(client["clientId"]) is not str or not client["clientId"]
      or client["enabled"] is not True or client["protocol"] != "openid-connect"
      or client["publicClient"] is not True or client["standardFlowEnabled"] is not True):
    raise ValueError
  route = baseline.get("route")
  if type(route) is not dict or type(route.get("public_origin")) is not str:
    raise ValueError
  origin = route["public_origin"].removesuffix("/")
  try:
    parsed_origin = urlsplit(origin)
    port = parsed_origin.port
    canonical_origin = (parsed_origin.scheme == "https" and parsed_origin.hostname is not None
        and "." in parsed_origin.hostname and (port is None or 1 <= port <= 65535) and parsed_origin.username is None
        and parsed_origin.password is None and parsed_origin.path == ""
        and parsed_origin.query == "" and parsed_origin.fragment == ""
        and origin == f"https://{parsed_origin.netloc}" and origin == origin.lower())
  except ValueError:
    canonical_origin = False
  if (not canonical_origin
      or client["redirectUris"] != [origin + "/rp/callback"]):
    raise ValueError
  if client["attributes"] != {_PKCE_ATTRIBUTE: "S256"}:
    raise ValueError


def _validated_artifact_reference(value) -> tuple[str, str]:
  if type(value) is not dict or set(value) != {"artifact_ref", "sha256"}:
    raise ValueError
  ref = _reference(value["artifact_ref"])
  digest = value["sha256"]
  if type(digest) is not str or re.fullmatch(r"[a-f0-9]{64}", digest) is None:
    raise ValueError
  return ref, digest


def _validate_baseline_config_inputs(baseline: dict) -> tuple[dict, dict, str]:
  if (type(baseline) is not dict
      or baseline.get("document_type") != "environment-baseline"
      or type(baseline.get("schema_version")) is not int
      or baseline["schema_version"] not in (3, 4)):
    raise ValueError
  constraints = baseline.get("software_constraints")
  if type(constraints) is not dict:
    raise ValueError
  realm_ref, realm_hash = _validated_artifact_reference(constraints.get("realm_config"))
  client_ref, client_hash = _validated_artifact_reference(constraints.get("oidc_client_config"))
  if realm_ref == client_ref:
    raise ValueError
  route = baseline.get("route")
  if type(route) is not dict:
    raise ValueError
  public_origin = route.get("public_origin")
  rp_origin = route.get("rp_public_origin")
  if type(public_origin) is not str or type(rp_origin) is not str:
    raise ValueError
  normalized_origin = public_origin.removesuffix("/")
  if rp_origin != normalized_origin:
    raise ValueError
  service = urlsplit(normalized_origin)
  assetlinks_origin = route.get("assetlinks_origin")
  association = urlsplit(assetlinks_origin) if type(assetlinks_origin) is str else None
  if (service.scheme != "https" or not service.hostname or service.port != 8443
      or service.netloc != f"{service.hostname}:8443"
      or service.username is not None or service.password is not None
      or service.path or service.query or service.fragment
      or association is None or association.scheme != "https"
      or association.hostname != service.hostname or association.port is not None
      or association.netloc != service.hostname
      or association.username is not None or association.password is not None
      or association.path or association.query or association.fragment
      or route.get("assetlinks_path") != "/.well-known/assetlinks.json"
      or route.get("service_path_allowlist") != ["/realms/", "/rp/callback"]):
    raise ValueError
  policy = baseline.get("caddy_policy")
  if (type(policy) is not dict
      or set(policy) != {"image_reference", "image_digest", "template_ref",
                         "template_sha256", "network_scope", "host_binding", "published_ports",
                         "backend_host_ports", "tls"}
      or type(policy.get("image_reference")) is not str or not policy["image_reference"]
      or type(policy.get("image_digest")) is not str
      or re.fullmatch(r"sha256:[a-f0-9]{64}", policy["image_digest"]) is None
      or type(policy.get("template_ref")) is not str or not policy["template_ref"]
      or type(policy.get("template_sha256")) is not str
      or re.fullmatch(r"[a-f0-9]{64}", policy["template_sha256"]) is None
      or policy.get("network_scope") != "run-scoped-private-podman-network"
      or policy.get("host_binding") != "target-tailscale-ip"
      or policy.get("published_ports") != ([8443] if baseline["schema_version"] == 4 else [443, 8443])
      or policy.get("backend_host_ports") is not False):
    raise ValueError
  tls = policy.get("tls")
  if (type(tls) is not dict
      or set(tls) != {"source", "certificate_ref", "private_key_ref", "directory_mode",
                      "private_key_mode", "mount_mode"}
      or tls.get("source") != "tailscale-issued-https"
      or type(tls.get("certificate_ref")) is not str or not tls["certificate_ref"]
      or type(tls.get("private_key_ref")) is not str or not tls["private_key_ref"]
      or tls.get("directory_mode") != "0700"
      or tls.get("private_key_mode") != "0600"
      or tls.get("mount_mode") != "read-only"):
    raise ValueError
  return {"artifact_ref": realm_ref, "sha256": realm_hash}, \
         {"artifact_ref": client_ref, "sha256": client_hash}, normalized_origin


def load_restricted_configs(baseline: dict) -> RestrictedConfigs:
  """Read only the two selected artifacts from a v3 structurally bound baseline."""
  try:
    realm_binding, client_binding, _origin = _validate_baseline_config_inputs(baseline)
    store_fd = _open_store()
    try:
      realm_raw, realm = _read_artifact(
          store_fd, realm_binding["artifact_ref"], realm_binding["sha256"])
      client_raw, client = _read_artifact(
          store_fd, client_binding["artifact_ref"], client_binding["sha256"])
    finally:
      os.close(store_fd)
    _validate_representations(realm, client, baseline)
    return RestrictedConfigs(realm, client, realm_raw, client_raw)
  except (KeyError, TypeError, ValueError):
    raise Rejected("restricted config artifacts are unavailable or invalid") from None
