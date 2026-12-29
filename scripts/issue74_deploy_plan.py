"""Local intent-derived deployment plan; not a remote operation or observation."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
from hashlib import sha256
from datetime import datetime, timezone
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
RUN_RE = re.compile(r"[0-9a-f]{32}\Z")
IMAGE_RE = re.compile(r"sha256:[0-9a-f]{64}\Z")
MAX_BYTES = 65536
FILENAME = "deploy-plan.json"


def utc_now() -> datetime:
  return datetime.now(timezone.utc)


class DeployPlanRejected(ValueError):
  """Fixed refusal for an invalid local deployment plan."""


def _unique_members(pairs):
  result = {}
  for key, value in pairs:
    if key in result:
      raise ValueError
    result[key] = value
  return result


def _parse(raw: bytes):
  return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_members,
                    parse_constant=lambda _v: (_ for _ in ()).throw(ValueError()),
                    parse_float=lambda _v: (_ for _ in ()).throw(ValueError()))


def _canonical(value: dict) -> bytes:
  return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def _json_values_equal(left, right) -> bool:
  if type(left) is not type(right):
    return False
  if type(left) is dict:
    return left.keys() == right.keys() and all(
        _json_values_equal(left[key], right[key]) for key in left)
  if type(left) is list:
    return len(left) == len(right) and all(
        _json_values_equal(a, b) for a, b in zip(left, right))
  return left == right


def _validate_intent(run_id: str, intent_raw: bytes, config_raw: bytes,
                     now: datetime | None = None) -> dict:
  if (type(run_id) is not str or RUN_RE.fullmatch(run_id) is None
      or type(intent_raw) is not bytes or len(intent_raw) > MAX_BYTES
      or type(config_raw) is not bytes or len(config_raw) > 8192):
    raise ValueError
  from scripts import keycloakctl_cli
  intent = _parse(intent_raw)
  test_config = _parse(config_raw)
  keycloakctl_cli.validate_config(test_config, intent.get("profile"))
  scope = (intent.get("planned_remote_operations") if type(intent) is dict
           and intent.get("schema_version") in (2, 3) else
           intent.get("remote_operations") if type(intent) is dict else None)
  version = intent.get("schema_version") if type(intent) is dict else None
  profile = intent.get("profile") if type(intent) is dict else None
  expected_v4_scope = (list(keycloakctl_cli.REMOTE_OPERATIONS_BY_PROFILE[profile])
                       if profile in keycloakctl_cli.REMOTE_OPERATIONS_BY_PROFILE else None)
  cleanup_only_scope = (version in (4, 5, 6, 7, 8) and scope == []
                        and intent.get("cleanup_operations") == ["teardown"])
  expected_scope = expected_v4_scope if version in (4, 5, 6, 7, 8) else (["publish"] if version == 2 else ["publish", "deploy"])
  if (type(intent) is not dict or intent.get("run_id") != run_id
      or type(version) is not int or version not in (2, 3, 4, 5, 6, 7, 8)
      or intent.get("profile") not in ("readiness", "qualification")
      or intent.get("scope") != "local-only" or intent.get("status") != "verified"
      or (version in (2, 3) and (scope != expected_scope
                                 or "remote_operations" in intent))
      or (version in (4, 5, 6, 7, 8) and ((scope != expected_scope and not cleanup_only_scope)
                            or intent.get("cleanup_operations") != ["teardown"]
                            or "window" in intent or "planned_remote_operations" in intent))
      or (version == 2 and "window" not in intent)
      or (version in (3, 4, 5, 6, 7, 8) and "window" in intent)
      or (version in (2, 3, 4) and "helper_jar_sha256" in intent)
      or (version in (5, 6) and type(intent.get("helper_jar_sha256")) is not str)
      or (version in (7, 8) and (profile != "readiness" or "helper_jar_sha256" in intent))
      or ("helper_jar_sha256" in intent
          and (type(intent["helper_jar_sha256"]) is not str
               or re.fullmatch(r"[0-9a-f]{64}", intent["helper_jar_sha256"]) is None))
      or intent.get("operations") != ["local-preflight", "local-build", "local-test"]
      or intent.get("config_sha256") != sha256(config_raw).hexdigest()
      or type(intent.get("target")) is not dict
      or type(intent.get("provider_image_id")) is not str or IMAGE_RE.fullmatch(intent["provider_image_id"]) is None
      or type(intent.get("rp_fixture_image_id")) is not str or IMAGE_RE.fullmatch(intent["rp_fixture_image_id"]) is None):
    raise ValueError
  target = intent["target"]
  from scripts import keycloakctl_cli as cli
  # The target and local plan are derived exclusively from the sealed intent;
  # current runtime config may only corroborate its locator/user fields.
  if type(target.get("dns_name")) is not str or type(target.get("os_account")) is not str:
    raise ValueError
  remote = test_config.get("remote", {})
  if (type(remote) is not dict
      or remote.get("target_dns_name") != target["dns_name"]
      or remote.get("target_user") != target["os_account"]):
    raise ValueError
  if version in (6, 7, 8):
    topology = intent.get("run_topology")
    remote = test_config.get("remote", {})
    expected_config_version = 4 if version == 8 else 3
    if (test_config.get("version") != expected_config_version
        or type(target.get("ip_address")) is not str
        or remote.get("target_ip") != target["ip_address"]
        or remote.get("proxy_ip") != target["ip_address"]
        or remote.get("proxy_topology") != "same-host"
        or remote.get("assetlinks_sha256") != intent.get("assetlinks_sha256")
        or type(intent.get("caddy_image_id")) is not str
        or IMAGE_RE.fullmatch(intent["caddy_image_id"]) is None
        or any(type(intent.get(key)) is not str
               or re.fullmatch(r"[0-9a-f]{64}", intent[key]) is None
               for key in ("caddyfile_sha256", "assetlinks_sha256"))
        or topology != {"network_scope": "run-scoped-private-podman-network",
          "caddy": {"host_ip": target["ip_address"], "host_binding": "target-tailscale-ip",
                    "published_ports": [8443] if version == 8 else [443, 8443]},
          "backends": {"host_published_ports": []}}
        or (version == 8 and intent.get("assetlinks_dependency") != {
            "owner": "host-tailscale-serve", "mode": "persistent-read-only",
            "run_owned_caddy": "forbidden"})):
      raise ValueError
  instant = utc_now() if now is None else now
  if instant.tzinfo is None or instant.utcoffset() is None:
    raise ValueError
  # V3/v4 approval has no expiry window; active/revoked/superseded state is
  # manually checked out of band and never inferred from this local record.
  return intent


def build_plan(run_id: str, intent_raw: bytes, config_raw: bytes,
               *, now: datetime | None = None) -> dict:
  try:
    intent = _validate_intent(run_id, intent_raw, config_raw, now)
    import jsonschema
    from scripts import keycloakctl_cli
    schema = _parse((ROOT / "config/keycloakctl/issue74-deploy-plan.schema.json").read_bytes())
    jsonschema.Draft202012Validator.check_schema(schema)
    plan_validator = jsonschema.Draft202012Validator(
        schema, format_checker=keycloakctl_cli.strict_intent_format_checker(jsonschema))
    target = intent["target"]
    resources = [
      {"role": "provider", "resource_id": f"decent-keycloak-provider-{run_id}",
       "owner_run_id": run_id, "image_id": intent["provider_image_id"], "state": "not_started"},
      {"role": "rp-fixture", "resource_id": f"decent-keycloak-rp-fixture-{run_id}",
       "owner_run_id": run_id, "image_id": intent["rp_fixture_image_id"], "state": "not_started"},
    ]
    version = intent["schema_version"]
    if version in (6, 7, 8):
      resources.append({"role": "caddy", "resource_id": f"issue74-caddy-{run_id}",
        "owner_run_id": run_id, "image_id": intent["caddy_image_id"], "state": "not_started"})
    record = {"document_type": "keycloakctl-local-deploy-plan",
              "schema_version": 3 if version == 8 else 2 if version in (6, 7) else 1,
              "run_id": run_id,
              "intent_sha256": sha256(intent_raw).hexdigest(),
              "config_sha256": sha256(config_raw).hexdigest(), "target": target,
              "resources": resources, "status": "local-intent-only"}
    if version in (6, 7, 8):
      record["run_topology"] = intent["run_topology"]
      record["caddyfile_sha256"] = intent["caddyfile_sha256"]
      if version != 8:
        record["assetlinks_sha256"] = intent["assetlinks_sha256"]
      record["caddy_tls"] = intent["caddy_tls"]
      if version == 8:
        record["assetlinks_dependency"] = intent["assetlinks_dependency"]
    plan_validator = jsonschema.Draft202012Validator(
        schema, format_checker=keycloakctl_cli.strict_intent_format_checker(jsonschema))
    if list(plan_validator.iter_errors(record)):
      raise ValueError
    return record
  except DeployPlanRejected:
    raise
  except Exception:
    raise DeployPlanRejected("deploy plan refused") from None


def _open_run_directory(run_id: str, root: Path) -> int:
  if RUN_RE.fullmatch(run_id) is None:
    raise ValueError
  flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
  fd = os.open(root, flags)
  try:
    for part in ("target", "keycloakctl", "runs", run_id):
      child = os.open(part, flags, dir_fd=fd)
      os.close(fd)
      fd = child
    info = os.fstat(fd)
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
      raise ValueError
    return fd
  except Exception:
    os.close(fd)
    raise


def _read_at(directory: int, name: str) -> bytes:
  fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
  with os.fdopen(fd, "rb", buffering=0) as stream:
    info = os.fstat(stream.fileno())
    if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
        or info.st_size > MAX_BYTES):
      raise ValueError
    raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
      raise ValueError
    return raw


def persist_plan(run_id: str, intent_raw: bytes, config_raw: bytes, *,
                 root: Path = ROOT, now: datetime | None = None) -> dict:
  record = build_plan(run_id, intent_raw, config_raw, now=now)
  raw = _canonical(record)
  directory = -1
  temporary = f".{FILENAME}.{uuid4().hex}.tmp"
  owned = False
  try:
    directory = _open_run_directory(run_id, root)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=directory)
    owned = True
    try:
      view = memoryview(raw)
      while view:
        written = os.write(fd, view)
        if written <= 0:
          raise OSError
        view = view[written:]
      os.fsync(fd)
    finally:
      os.close(fd)
    try:
      os.link(temporary, FILENAME, src_dir_fd=directory, dst_dir_fd=directory,
              follow_symlinks=False)
    except FileExistsError:
      # Another invocation may have won the write-once race with these exact
      # canonical bytes. Accept only that identical record; never overwrite it.
      if _read_at(directory, FILENAME) != raw:
        raise
    os.unlink(temporary, dir_fd=directory)
    owned = False
    os.fsync(directory)
    if _read_at(directory, FILENAME) != raw:
      raise ValueError
    return _parse(raw)
  except Exception:
    raise DeployPlanRejected("deploy plan persistence refused") from None
  finally:
    if directory >= 0:
      if owned:
        try:
          os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
          pass
      os.close(directory)


def read_plan(run_id: str, intent_raw: bytes, config_raw: bytes, *,
              root: Path = ROOT, now: datetime | None = None) -> dict:
  try:
    expected_record = build_plan(run_id, intent_raw, config_raw,
                                 now=utc_now() if now is None else now)
    expected = _canonical(expected_record)
    directory = _open_run_directory(run_id, root)
    try:
      raw = _read_at(directory, FILENAME)
    finally:
      os.close(directory)
    record = _parse(raw)
    if not _json_values_equal(record, expected_record) or _canonical(record) != raw:
      raise ValueError
    return record
  except DeployPlanRejected:
    raise
  except Exception:
    raise DeployPlanRejected("deploy plan readback refused") from None
