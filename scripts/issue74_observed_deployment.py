"""Offline production boundary for durable observer-fact artifacts only."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
from hashlib import sha256
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "config/keycloakctl/issue74-observed-deployment.schema.json"
RUN_RE = re.compile(r"[0-9a-f]{32}\Z")
IMAGE_RE = re.compile(r"sha256:[0-9a-f]{64}\Z")
MAX_BYTES = 65536
FILENAME = "deployment-observation.json"


class ObservationRejected(ValueError):
  """Fixed, value-free failure at the observer-record boundary."""


def _unique_object_from_pairs(pairs):
  result = {}
  for key, value in pairs:
    if key in result:
      raise ValueError
    result[key] = value
  return result


def _parse_strict_json(raw: bytes):
  return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object_from_pairs,
                    parse_constant=lambda _v: (_ for _ in ()).throw(ValueError()),
                    parse_float=lambda _v: (_ for _ in ()).throw(ValueError()))


def _format_checker(jsonschema, keycloakctl_cli):
  checker = keycloakctl_cli.strict_intent_format_checker(jsonschema)
  registered_checker = jsonschema.FormatChecker()
  checker.checkers["ipv4"] = registered_checker.checkers["ipv4"]
  checker.checkers["ipv6"] = registered_checker.checkers["ipv6"]
  return checker


def _intent_binding(run_id: str, intent_raw: bytes) -> tuple[dict, str]:
  if type(run_id) is not str or RUN_RE.fullmatch(run_id) is None or type(intent_raw) is not bytes or len(intent_raw) > MAX_BYTES:
    raise ValueError
  intent = _parse_strict_json(intent_raw)
  if type(intent) is not dict or intent.get("run_id") != run_id:
    raise ValueError
  import jsonschema
  from scripts import keycloakctl_cli
  keycloakctl_cli.validate_run_intent_document(intent)
  intent_validator = jsonschema.Draft202012Validator(
      keycloakctl_cli.run_intent_schema(), format_checker=_format_checker(jsonschema, keycloakctl_cli))
  if list(intent_validator.iter_errors(intent)):
    raise ValueError
  return intent, sha256(intent_raw).hexdigest()


def _schema():
  return _parse_strict_json(SCHEMA_PATH.read_bytes())


def validate_observation(facts: object, run_id: str, intent_raw: bytes) -> dict:
  try:
    import jsonschema
    from scripts import keycloakctl_cli
    intent, digest = _intent_binding(run_id, intent_raw)
    schema = _schema()
    jsonschema.Draft202012Validator.check_schema(schema)
    checker = _format_checker(jsonschema, keycloakctl_cli)
    if list(jsonschema.Draft202012Validator(schema, format_checker=checker).iter_errors(facts)):
      raise ValueError
    expected = {
      "document_type": "keycloakctl-observed-deployment", "schema_version": 1,
      "run_id": run_id, "intent_sha256": digest, "target": intent["target"],
      "provider_image_id": intent["provider_image_id"],
      "rp_fixture_image_id": intent["rp_fixture_image_id"],
    }
    if type(facts) is not dict or any(facts.get(key) != value for key, value in expected.items()):
      raise ValueError
    # Require exact JSON types when binding observer-supplied objects to intent.
    if json.dumps(facts["target"], sort_keys=True, separators=(",", ":")) != json.dumps(intent["target"], sort_keys=True, separators=(",", ":")):
      raise ValueError
    seen = set()
    roles = set()
    for observed in facts["containers"]:
      if (observed["owner_run_id"] != run_id or observed["target"] != intent["target"]
          or observed["container_id"] in seen or observed["role"] in roles):
        raise ValueError
      seen.add(observed["container_id"])
      roles.add(observed["role"])
      expected_image = (intent["provider_image_id"] if observed["role"] == "provider"
                        else intent["rp_fixture_image_id"])
      if observed["image_id"] != expected_image:
        raise ValueError
    if roles != {"provider", "rp-fixture"}:
      raise ValueError
    return facts
  except Exception:
    raise ObservationRejected("observed deployment record rejected") from None


def _read_at(directory: int, name: str) -> bytes:
  fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
  with os.fdopen(fd, "rb", buffering=0) as stream:
    info = os.fstat(stream.fileno())
    if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > MAX_BYTES:
      raise ValueError
    raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
      raise ValueError
    return raw


def _run_directory(run_id: str, root: Path, *, create: bool = False) -> int:
  # Open each directory without following symlinks; run state is never created here.
  parts = ("target", "keycloakctl", "runs", run_id)
  fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
  try:
    for part in parts:
      if create and part != run_id:
        try:
          os.mkdir(part, 0o700, dir_fd=fd)
        except FileExistsError:
          pass
      child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
      info = os.fstat(child)
      if part == run_id and (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077):
        os.close(child)
        raise ValueError
      os.close(fd)
      fd = child
    result = fd
    fd = -1
    return result
  finally:
    if fd >= 0:
      os.close(fd)


def persist_observation(facts: object, run_id: str, intent_raw: bytes, *, root: Path = ROOT) -> dict:
  record = validate_observation(facts, run_id, intent_raw)
  raw = (json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")
  directory = -1
  temporary = f".{FILENAME}.{uuid4().hex}.tmp"
  owned = False
  try:
    directory = _run_directory(run_id, root)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    owned = True
    try:
      view = memoryview(raw)
      while view:
        count = os.write(fd, view)
        if count <= 0:
          raise OSError
        view = view[count:]
      os.fsync(fd)
    finally:
      os.close(fd)
    # link is write-once: never replace an existing artifact or preserve partial bytes.
    os.link(temporary, FILENAME, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
    os.unlink(temporary, dir_fd=directory)
    owned = False
    os.fsync(directory)
    readback = _read_at(directory, FILENAME)
    parsed = _parse_strict_json(readback)
    validate_observation(parsed, run_id, intent_raw)
    if readback != raw:
      raise ValueError
    return parsed
  except Exception:
    raise ObservationRejected("observed deployment persistence rejected") from None
  finally:
    if directory >= 0:
      if owned:
        try:
          os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
          pass
      os.close(directory)


def read_observation(run_id: str, intent_raw: bytes, *, root: Path = ROOT) -> dict:
  try:
    # Reject invalid run/intent before opening run-state paths; validation repeats
    # binding checks against the persisted record after it is read.
    _intent_binding(run_id, intent_raw)
    directory = _run_directory(run_id, root)
    try:
      raw = _read_at(directory, FILENAME)
    finally:
      os.close(directory)
    record = _parse_strict_json(raw)
    validate_observation(record, run_id, intent_raw)
    return record
  except Exception:
    raise ObservationRejected("observed deployment readback rejected") from None
