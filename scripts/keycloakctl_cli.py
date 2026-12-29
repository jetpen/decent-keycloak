"""Local repository lifecycle CLI; build fetches pinned prerequisites before isolated image builds."""

from __future__ import annotations

import argparse
import base64
from contextlib import ExitStack, contextmanager
from decimal import Decimal
from hashlib import sha256
import ipaddress
import json
import os
from pathlib import Path
import posixpath
import re
import selectors
import shlex
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Mapping
from typing import TypedDict
import zipfile
from scripts import keycloakctl_local_gates
from scripts import keycloakctl_baseline_store
from scripts.keycloakctl_source import IMAGE_BUILD_ARTIFACTS_BY_TARGET, PROVIDER_IMAGE_NAME
from urllib.parse import urlsplit
from uuid import uuid4


ROOT = Path(__file__).resolve().parents[1]
LOCAL_PROFILES = ("dev", "ci")
LIVE_PROFILES = ("readiness", "qualification")
REMOTE_OPERATIONS_BY_PROFILE = {
  "readiness": ("preflight", "publish", "deploy", "configure", "verify-readiness"),
  "qualification": ("preflight", "publish", "deploy", "configure", "integration-test", "verify-qualification"),
}
CLEANUP_OPERATIONS = ("teardown",)
FULL_PROFILES = (*LOCAL_PROFILES, *LIVE_PROFILES)
PROFILES = FULL_PROFILES
MAX_JSON_BYTES = 8192
MAX_REMOTE_OUTPUT_BYTES = 65536
PYTHON_TEST_STAGE_TIMEOUT_SECONDS = 1800
READINESS_DISCOVERY_ATTEMPTS = 40
READINESS_DISCOVERY_INTERVAL_SECONDS = 3.0
RESERVATIONS = (".keycloakctl", "run-ids")
RUNS = ("target", "keycloakctl", "runs")
PREPARE = ("setup", "preflight", "build", "test", "publish", "deploy", "configure")
PLANS = {
  "dev": ("setup", "build", "test"),
  "ci": ("setup", "build", "test"),
  "readiness": (*PREPARE, "verify readiness", "teardown"),
  "qualification": (*PREPARE, "manual Android evidence", "integration-test", "verify qualification"),
}
LIVE_PHASES = {"publish", "deploy", "configure", "integration-test", "verify readiness", "verify qualification", "teardown"}
TEST_STEPS = ("java-tests", "surefire", "python-tests", "python-compile", "image-smoke", "rp-fixture-smoke", "diff-check")


def acceptance_plan(profile: str, *, pull_base_images: bool = False) -> dict:
  """Describe the ordered stages actually executed by local acceptance."""
  if profile not in ("offline", "ci"):
    raise ValueError("acceptance plan supports only offline and ci profiles")
  if pull_base_images and profile != "offline":
    raise ValueError("--pull-base-images is supported only for the offline profile")
  local_gate = [sys.executable, "-m", "scripts.keycloakctl_local_gates"]
  steps = [
      {"name": "preflight", "action": "check local tools, versions, and selected container engine"},
      {"name": "java-tests", "command": ["mvn", "--batch-mode", "--no-transfer-progress", "package"]},
      {"name": "surefire", "command": local_gate + ["verify-surefire"]},
      {"name": "provider-service-registration", "command": local_gate + ["verify-provider"]},
      {"name": "python-tests", "command": local_gate + ["python-tests"]},
      {"name": "python-compile", "command": local_gate + ["python-compile"]},
  ]
  if pull_base_images:
    steps.append({"name": "base-image-pull", "action": "pull digest-pinned base images with the selected local engine"})
  steps.extend([
      {"name": "provider-image-build", "action": "build and record the provider image"},
      {"name": "rp-fixture-image-build", "action": "build the test-only RP fixture image"},
      {"name": "image-smoke", "action": "smoke the provider image"},
      {"name": "rp-fixture-smoke", "action": "smoke the RP fixture image offline"},
      {"name": "diff-check", "command": local_gate + ["diff-check"]},
      {"name": "cleanup", "action": "record cleanup=not_run; retain built images"},
  ])
  return {"profile": profile, "steps": steps}


IMAGE_FINGERPRINT_TARGETS = tuple(sorted(IMAGE_BUILD_ARTIFACTS_BY_TARGET))
PHASE_HELP = {
  "preflight": "check local toolchain/engine prerequisites; readiness/qualification also have read-only remote target probes",
  "build": "package the provider, fetch and verify locked resolver inputs, then build the provider and test RP images",
  "test": "run acceptance checks and image smokes; Python checks fetch pinned prerequisites",
  "publish": "candidate-only: transfers the two pinned same-run image IDs and records exact target-manifest readback; live qualification remains open",
  "deploy": "start the run-owned service on the verified target (v6/v7 publish Caddy on :443/:8443; v8 publishes only :8443); requires --allow-live on this invocation",
  "configure": "stage the run-scoped realm/client from bound owner artifacts and create the teardown verifier; requires --allow-live on this invocation",
  "integration-test": "deferred/unavailable: qualification cases are not run by this candidate",
  "verify": "run-intent-bound readiness: read public OIDC discovery, then create a one-shot synthetic user in the run-owned realm and drive the real RP callback; policy denial gates remain inconclusive",
  "teardown": "remove journal-verified run-owned resources and read back exact absence; requires --allow-live on this invocation",
  "promote": "separately authorized registry promotion of a retained immutable image",
  "wallet-login-intent": "seal a write-once local intent for the distinct 13-gate wallet-login qualification profile",
  "wallet-login-qualification": "run the standalone 13-gate wallet-login live qualification against a verified local Podman provider image and matching run-intent",
}


class Rejected(Exception):
  """A fixed, user-safe diagnostic (never an input value or path)."""


class Unavailable(Rejected):
  """An eligible phase which the foundation does not execute."""


PUBLISH_DIAGNOSTICS = {
    "target-identity": {"verification-failed"},
    "local-image-save": {"start-failed", "missing-stdout", "command-failed", "timeout"},
    "ssh-transfer": {"start-failed", "timeout", "authentication-expired", "remote-exit", "transport-failed"},
    "target-image-load": {"command-failed"},
    "target-image-readback": {"command-failed", "mismatch"},
    "target-manifest": {"write-failed", "readback-failed"},
    "publish-response": {"invalid", "mismatch"},
    "publish-transfer": {"operation-failed"},
}


class PublishTransferFailure(Exception):
  """A non-replayable publish failure with only fixed diagnostic fields."""

  def __init__(self, stage: str, category: str, exit_code: int | None = None):
    allowed = PUBLISH_DIAGNOSTICS.get(stage)
    if (allowed is None or category not in allowed
        or (exit_code is not None and
            (type(exit_code) is not int or not 1 <= exit_code <= 255))):
      stage, category, exit_code = "publish-transfer", "operation-failed", None
    self.diagnostic: dict[str, str | int] = {"stage": stage, "category": category}
    if exit_code is not None:
      self.diagnostic["exit_code"] = exit_code
    super().__init__("publish transfer failed")


class OutputLimitExceeded(Exception):
  """A bounded subprocess emitted more data than the caller may parse."""


class BuildPrerequisiteError(Exception):
  """A locked resolver input could not be materialized or verified."""

  def __init__(self, step: str, returncode: int | None = None):
    super().__init__()
    self.step = step
    self.returncode = returncode

  def diagnostics(self) -> dict[str, str | int]:
    result: dict[str, str | int] = {"step": self.step}
    if isinstance(self.returncode, int) and 1 <= self.returncode <= 255:
      result["returncode"] = self.returncode
    else:
      result["failure_kind"] = "exec-error"
    return result


class Parser(argparse.ArgumentParser):
  def error(self, message):
    if (self.prog.endswith("wallet-login-qualification")
        and "--allow-live" in message):
      self.exit(2, "error: wallet-login-qualification requires --allow-live on this invocation\n")
    # Keep deploy's mandatory config omission specific without echoing values.
    if self.prog.endswith(" deploy") and "--config" in message:
      self.exit(2, "error: deploy requires --config\n")
    self.exit(2, "error: invalid arguments; see --help\n")


def unique_members(pairs):
  result = {}
  for key, value in pairs:
    if key in result:
      raise ValueError
    result[key] = value
  return result


def reject_number(_value):
  raise ValueError


def parse_json(raw: bytes):
  return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_members,
                    parse_constant=reject_number, parse_float=reject_number)


def parse_podman_info_json(raw: bytes):
  """Parse Podman's standard info document without weakening artifact JSON."""
  return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_members,
                    parse_constant=reject_number, parse_float=Decimal)


def read_regular(path: Path | str, *, dir_fd: int | None = None,
                 max_bytes: int = MAX_JSON_BYTES,
                 expected_mode: int | None = None) -> bytes:
  fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
  with os.fdopen(fd, "rb", buffering=0) as source:
    info = os.fstat(source.fileno())
    if (not stat.S_ISREG(info.st_mode) or info.st_size > max_bytes
        or (expected_mode is not None and stat.S_IMODE(info.st_mode) != expected_mode)):
      raise ValueError
    raw = bytearray()
    while len(raw) <= max_bytes:
      chunk = source.read(max_bytes + 1 - len(raw))
      if not chunk:
        return bytes(raw)
      raw.extend(chunk)
    raise ValueError


def read_bounded_regular(path: Path | str, limit: int, *, dir_fd: int | None = None) -> bytes:
  return read_regular(path, dir_fd=dir_fd, max_bytes=limit)


def read_restricted_baseline(path: Path | str) -> bytes:
  """Read a #73 baseline only through its private XDG content-addressed store."""
  try:
    return keycloakctl_baseline_store.read_baseline(path)
  except keycloakctl_baseline_store.RestrictedBaselineError:
    raise Rejected("invalid artifacts or bindings") from None


def config_schema():
  return json.loads((ROOT / "config/keycloakctl/config.schema.json").read_text(encoding="utf-8"))


def config_fields():
  return config_schema()["properties"]


def schema_forbids_remote(schema: dict, profile: str | None) -> bool:
  condition = schema.get("if", {}).get("properties", {}).get("profile", {})
  then = schema.get("then", {})
  forbidden = then.get("not", {}).get("required", [])
  return profile in condition.get("enum", []) and "remote" in forbidden


def validate_config(value, profile: str | None) -> None:
  schema = config_schema()
  fields = schema["properties"]
  required = set(schema["required"])
  allowed = set(fields)
  if type(value) is not dict or not required <= value.keys() <= allowed:
    raise ValueError
  if schema_forbids_remote(schema, value.get("profile")):
    if "remote" in value:
      raise ValueError
  version_rule = fields["version"]
  allowed_versions = version_rule.get("enum", [version_rule.get("const")])
  if (type(value.get("version")) is not int
      or value["version"] not in allowed_versions):
    raise ValueError
  profile_rule = fields["profile"]
  if value.get("profile") not in profile_rule["enum"]:
    raise ValueError
  if profile is not None and value["profile"] != profile:
    raise Rejected("configuration profile does not match")
  if "engine" in value and value["engine"] not in fields["engine"]["enum"]:
    raise ValueError
  if "remote" not in value:
    return
  remote = value["remote"]
  remote_schema = fields["remote"]
  rules = remote_schema["properties"]
  if type(remote) is not dict or not remote.keys() <= rules.keys():
    raise ValueError
  for name, entry in remote.items():
    rule = rules[name]
    if "$ref" in rule:
      rule = fields["remote"]["properties"]["target_ip"]
    if name == "assetlinks_dependency":
      if entry != {"owner": "host-tailscale-serve",
                   "mode": "persistent-read-only", "run_owned_caddy": "forbidden"}:
        raise ValueError
    elif "enum" in rule:
      if entry not in rule["enum"]:
        raise ValueError
    elif rule.get("type") == "boolean":
      if type(entry) is not bool:
        raise ValueError
    elif (type(entry) is not str or len(entry) > rule.get("maxLength", 253)
          or re.fullmatch(rule["pattern"], entry) is None):
      raise ValueError
  version = value["version"]
  if version == 1 and ("proxy_topology" in remote or "assetlinks_origin" in remote
                       or "assetlinks_sha256" in remote or "assetlinks_dependency" in remote):
    raise ValueError
  if version in (2, 3, 4) and "proxy_topology" not in remote:
    raise ValueError
  if version == 2 and ("assetlinks_origin" in remote or "assetlinks_sha256" in remote
                       or "assetlinks_dependency" in remote):
    raise ValueError
  if version == 3 and (not {"proxy_topology", "public_origin", "rp_public_origin",
                            "assetlinks_origin", "assetlinks_sha256"} <= remote.keys()
                       or "assetlinks_dependency" in remote):
    raise ValueError
  if version == 4 and not {"proxy_topology", "public_origin", "rp_public_origin",
                           "assetlinks_origin", "assetlinks_sha256",
                           "assetlinks_dependency"} <= remote.keys():
    raise ValueError
  if ("proxy_topology" in remote
      and {"target_ip", "proxy_ip"} <= remote.keys()):
    same_node = remote["proxy_ip"] == remote["target_ip"]
    if (remote["proxy_topology"] == "same-host") != same_node:
      raise ValueError
  if ("public_origin" in remote and "rp_public_origin" in remote
      and remote["public_origin"] != remote["rp_public_origin"]):
    raise ValueError
  if version in (3, 4):
    service = urlsplit(remote["public_origin"])
    rp_service = urlsplit(remote["rp_public_origin"])
    association = urlsplit(remote["assetlinks_origin"])
    if (service.scheme != "https" or service.netloc != f"{service.hostname}:8443"
        or rp_service != service or association.scheme != "https"
        or association.netloc != association.hostname
        or association.hostname != service.hostname):
      raise ValueError
  if "assetlinks_origin" in remote:
    assetlinks_host = urlsplit(remote["assetlinks_origin"]).hostname
    service_hosts = {urlsplit(remote[field]).hostname
                     for field in ("public_origin", "rp_public_origin") if field in remote}
    if service_hosts and service_hosts != {assetlinks_host}:
      raise ValueError


def validate_artifact_bytes(baseline_raw: bytes, projection_raw: bytes,
                            config_raw: bytes) -> dict[str, str]:
  """Validate strict artifact schemas and cross-bindings from the supplied bytes."""
  try:
    import jsonschema

    schema = parse_json(read_bounded_regular(
        ROOT / "config/keycloakctl/issue74-artifact.schema.json", 65536))
    canonical_projection_raw = read_bounded_regular(
        ROOT / "config/keycloakctl/issue66-case-projection.json", 65536)
    config_validation_schema = parse_json(read_bounded_regular(
        ROOT / "config/keycloakctl/config.schema.json", 65536))
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.Draft202012Validator.check_schema(config_validation_schema)
    artifact_format_checker = jsonschema.FormatChecker()
    validator = jsonschema.Draft202012Validator(
        schema, format_checker=artifact_format_checker)
    config_validator = jsonschema.Draft202012Validator(
        config_validation_schema, format_checker=jsonschema.FormatChecker())

    baseline = parse_json(baseline_raw)
    projection = parse_json(projection_raw)
    config = parse_json(config_raw)
    if (list(validator.iter_errors(baseline))
        or list(validator.iter_errors(projection))
        or list(config_validator.iter_errors(config))):
      raise ValueError
    validate_config(config, None)
    case_ids = ["LOGIN-01", "TLS-01", "TLS-02", *(f"NEG-{number:02d}" for number in range(1, 8))]
    canonical_projection = json.dumps(
        projection, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False).encode("utf-8")
    if (projection_raw != canonical_projection_raw
        or projection_raw != canonical_projection
        or sha256(config_raw).hexdigest() != baseline["runtime_config"]["sha256"]
        or sha256(projection_raw).hexdigest() != baseline["case_inventory"]["sha256"]
        or baseline["case_inventory"]["case_ids"] != case_ids
        or projection["case_ids"] != case_ids
        or set(projection["cases"]) != set(case_ids)):
      raise ValueError
    remote = config.get("remote", {})
    route = baseline["route"]
    if config["version"] in (3, 4):
      # The split-origin and Serve-backed configurations bind the same exact
      # HTTPS route inputs; v4 additionally requires its persistent Serve pin.
      if ((config["version"] == 4 and baseline.get("schema_version") != 4)
          or (config["version"] == 3 and baseline.get("schema_version") == 4)
          or (config["version"] == 4 and remote.get("assetlinks_dependency") != {
              "owner": "host-tailscale-serve", "mode": "persistent-read-only",
              "run_owned_caddy": "forbidden"})
          or route["assetlinks_origin"] != remote["assetlinks_origin"]
          or route["assetlinks_path"] != "/.well-known/assetlinks.json"
          or route["service_path_allowlist"] != ["/realms/", "/rp/callback"]):
        raise ValueError
    # Only the baseline's public_origin grammar permits a single trailing slash.
    # Ignore it for comparison, never for hashing; keep the exact host and port.
    origin = route["public_origin"].removesuffix("/")
    if (route["rp_public_origin"] != origin
        or any(remote[field] != origin for field in ("public_origin", "rp_public_origin") if field in remote)):
      raise ValueError
    # Bounded offline target binding: remote DNS name -> baseline dns_name,
    # SSH user -> os_account, and target IP -> ip_address when the baseline has
    # one. target_host is an SSH alias, not a DNS/IP synonym; proxy_ip is a
    # separate hop. Neither is inferred from baseline target data.
    target = baseline["target"]
    if (type(remote) is dict
        and (("target_dns_name" in remote
              and remote["target_dns_name"] != target["dns_name"])
             or ("target_user" in remote
                 and remote["target_user"] != target["os_account"])
             or ("target_ip" in remote and "ip_address" in target
                 and remote["target_ip"] != target["ip_address"]))):
      raise ValueError
    return {"baseline_sha256": sha256(baseline_raw).hexdigest(),
            "projection_sha256": sha256(projection_raw).hexdigest()}
  except Rejected:
    raise
  except Exception:
    # Do not surface paths, raw artifact values, schema diagnostics, or exception context.
    raise Rejected("invalid artifacts or bindings") from None


def validate_artifact_inputs(baseline_path: str, projection_path: str, config_path: str) -> None:
  """Strictly validate adopted-design artifact shapes and exact-byte cross-bindings."""
  try:
    baseline_raw = read_restricted_baseline(baseline_path)
    projection_raw = read_bounded_regular(projection_path, 65536)
    config_raw = read_regular(config_path)
  except Exception:
    raise Rejected("invalid artifacts or bindings") from None
  validate_artifact_bytes(baseline_raw, projection_raw, config_raw)


def run_intent_schema():
  return parse_json(read_bounded_regular(
      ROOT / "config/keycloakctl/issue74-run-intent.schema.json", 65536))


def strict_intent_format_checker(jsonschema):
  """Strict checker for candidate intent/plan timestamps, preserving URI behavior."""
  checker = jsonschema.FormatChecker()
  from datetime import datetime
  artifact_checker = jsonschema.FormatChecker()

  @checker.checks("date-time")
  def valid_date_time(value):
    try:
      return parse_intent_datetime(value, datetime) is not None
    except (TypeError, ValueError):
      return False

  uri_check = artifact_checker.checkers.get("uri")
  if uri_check is not None:
    checker.checkers["uri"] = uri_check

  return checker


def parse_intent_datetime(value, datetime_type=None):
  """Parse canonical UTC timestamps without losing fractional-second precision."""
  if type(value) is not str or re.fullmatch(
      r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z",
      value) is None:
    raise ValueError
  if datetime_type is None:
    from datetime import datetime as datetime_type
  whole_seconds, separator, fraction = value[:-1].partition(".")
  parsed = datetime_type.fromisoformat(whole_seconds + "+00:00")
  if parsed.tzinfo is None or parsed.utcoffset() is None:
    raise ValueError
  return parsed, Decimal(f"0.{fraction}") if separator else Decimal(0)


def validate_run_plan_bytes(plan_raw: bytes, profile: str,
                            baseline_raw: bytes, projection_raw: bytes,
                            config_raw: bytes) -> dict:
  """Validate a separate candidate-local run plan, then resolve its bindings."""
  try:
    # Validate the baseline's full strict schema before reading any expected
    # fields from it. This helper is also called directly during resume/seal.
    validate_artifact_bytes(baseline_raw, projection_raw, config_raw)
    import jsonschema
    plan_schema = parse_json(read_bounded_regular(
        ROOT / "config/keycloakctl/issue74-local-run-plan.schema.json", 65536))
    plan_validator = jsonschema.Draft202012Validator(plan_schema, format_checker=strict_intent_format_checker(jsonschema))
    plan = parse_json(plan_raw)
    if list(plan_validator.iter_errors(plan)):
      raise ValueError
    baseline = parse_json(baseline_raw)
    expected_ids = ["LOGIN-01", "TLS-01", "TLS-02", *(f"NEG-{number:02d}" for number in range(1, 8))]
    config = parse_json(config_raw)
    if (type(plan) is not dict or type(config) is not dict
        or config.get("profile") != profile or plan["profile"] != profile
        or type(plan["schema_version"]) is not int
        or plan["schema_version"] not in (1, 2, 3, 4, 5, 6, 7, 8)
        or plan["scope"] != "local-only"
        or plan["operations"] != ["local-preflight", "local-build", "local-test"]
        or (plan["schema_version"] == 1 and ("planned_remote_operations" in plan or "remote_operations" in plan))
        or (plan["schema_version"] == 2 and
            (profile not in LIVE_PROFILES or plan.get("planned_remote_operations") != ["publish"]
             or "remote_operations" in plan))
        or (plan["schema_version"] == 3 and
            (profile not in LIVE_PROFILES or plan.get("planned_remote_operations") != ["publish", "deploy"]
             or "window" in plan or "remote_operations" in plan))
        or (plan["schema_version"] in (4, 5, 6, 7, 8) and
            (profile not in LIVE_PROFILES
             or plan.get("remote_operations") not in ([], list(REMOTE_OPERATIONS_BY_PROFILE[profile]))
             or plan.get("cleanup_operations") != list(CLEANUP_OPERATIONS)
             or "planned_remote_operations" in plan or "window" in plan))
        or (plan["schema_version"] in (1, 2) and "window" not in plan)
        or plan["case_ids"] != (expected_ids if profile == "qualification" else [])):
      raise ValueError
    if plan["schema_version"] in (1, 2):
      normal_start, normal_start_fraction = parse_intent_datetime(plan["window"]["starts_at"])
      normal_end, normal_end_fraction = parse_intent_datetime(plan["window"]["ends_at"])
      cleanup_start, cleanup_start_fraction = parse_intent_datetime(plan["window"]["cleanup_grace"]["starts_at"])
      cleanup_end, cleanup_end_fraction = parse_intent_datetime(plan["window"]["cleanup_grace"]["ends_at"])
      if (normal_start > normal_end
          or (normal_start == normal_end and normal_start_fraction >= normal_end_fraction)
          or cleanup_start > cleanup_end
          or (cleanup_start == cleanup_end and cleanup_start_fraction >= cleanup_end_fraction)
          or cleanup_start < normal_end
          or (cleanup_start == normal_end and cleanup_start_fraction < normal_end_fraction)):
        raise ValueError
    if type(baseline) is not dict:
      raise ValueError
    resolved = {
        "baseline_pointer": {"baseline_id": baseline["baseline_id"],
                             "revision": baseline["revision"],
                             "sha256": sha256(baseline_raw).hexdigest()},
        "target": baseline["target"], "operations": plan["operations"],
        "case_ids": plan["case_ids"],
        "assigned_operators": plan["assigned_operators"],
        "run_plan_sha256": sha256(plan_raw).hexdigest()
    }
    if plan["schema_version"] in (1, 2):
      resolved["window"] = plan["window"]
    if plan["schema_version"] in (2, 3):
      resolved["planned_remote_operations"] = plan["planned_remote_operations"]
    if plan["schema_version"] in (4, 5, 6, 7, 8):
      resolved["remote_operations"] = plan["remote_operations"]
      resolved["cleanup_operations"] = plan["cleanup_operations"]
    if "helper_jar_sha256" in plan:
      resolved["helper_jar_sha256"] = plan["helper_jar_sha256"]
    if plan["schema_version"] in (6, 7, 8):
      resolved["caddy_image_id"] = plan["caddy_image_id"]
      template_name = "caddyfile.v8.template" if plan["schema_version"] == 8 else "caddyfile.template"
      template = read_bounded_regular(ROOT / "config/keycloakctl" / template_name, 65536)
      resolved.update(resolve_run_intent_v6_bindings(
          baseline, config, plan, template, baseline["caddy_policy"]["template_sha256"]))
    return resolved
  except Rejected:
    raise
  except Exception:
    raise Rejected("invalid local run plan") from None


def verify_local_caddy_image_policy(image_id: str, policy: dict) -> None:
  """Require the immutable local image ID to carry the approved repository digest."""
  try:
    reference = policy["image_reference"]
    digest = policy["image_digest"]
    if (type(reference) is not str or type(digest) is not str
        or re.fullmatch(r"sha256:[0-9a-f]{64}", digest) is None):
      raise ValueError
    repository = reference.rsplit(":", 1)[0] if ":" in reference.rsplit("/", 1)[-1] else reference
    expected_repo_digest = f"{repository}@{digest}"
    inspected = json.loads(local_command("podman", ["image", "inspect", image_id],
        max_output_bytes=1024 * 1024, timeout=20))
    if (type(inspected) is not list or len(inspected) != 1
        or type(inspected[0]) is not dict
        or normalize_image_id(inspected[0].get("Id")) != normalize_image_id(image_id)
        or type(inspected[0].get("RepoDigests")) is not list
        or expected_repo_digest not in inspected[0]["RepoDigests"]):
      raise ValueError
  except Exception:
    raise Rejected("Caddy image does not match the approved baseline digest") from None


def resolve_run_intent_v6_bindings(baseline: dict, config: dict, plan: dict,
                                   template_bytes: bytes,
                                   template_sha256: str) -> dict:
  """Resolve v6's run-specific Caddy, Asset Links, and private topology bindings."""
  try:
    policy = baseline["caddy_policy"]
    tls = policy["tls"]
    target = baseline["target"]
    route = baseline["route"]
    remote = config["remote"]
    image_id = plan["caddy_image_id"]
    version8 = plan.get("schema_version") == 8
    expected_config_version = 4 if version8 else 3
    serve_dependency = {"owner": "host-tailscale-serve",
                        "mode": "persistent-read-only", "run_owned_caddy": "forbidden"}
    if (type(plan.get("schema_version")) is not int or plan["schema_version"] not in (6, 7, 8)
        or type(image_id) is not str
        or re.fullmatch(r"sha256:[0-9a-f]{64}", image_id) is None
        or policy["image_reference"] != "docker.io/library/caddy:2.11.9"
        or re.fullmatch(r"sha256:[0-9a-f]{64}", policy["image_digest"]) is None
        or policy["network_scope"] != "run-scoped-private-podman-network"
        or policy["host_binding"] != "target-tailscale-ip"
        or policy["published_ports"] != ([8443] if version8 else [443, 8443])
        or (version8 and (baseline.get("schema_version") != 4
                          or config.get("version") != expected_config_version
                          or remote.get("assetlinks_dependency") != serve_dependency))
        or (not version8 and baseline.get("schema_version") not in (None, 3))
        or policy["backend_host_ports"] is not False
        or type(tls) is not dict
        or set(tls) != {"source", "certificate_ref", "private_key_ref",
                        "directory_mode", "private_key_mode", "mount_mode"}
        or tls.get("source") != "tailscale-issued-https"
        or any(type(tls.get(field)) is not str or not tls[field]
               for field in ("certificate_ref", "private_key_ref"))
        or any(".." in Path(tls[field]).parts or Path(tls[field]).is_absolute()
               for field in ("certificate_ref", "private_key_ref"))
        or tls.get("directory_mode") != "0700"
        or tls.get("private_key_mode") != "0600"
        or tls.get("mount_mode") != "read-only"
        or type(target.get("ip_address")) is not str
        or type(route.get("public_origin")) is not str
        or type(remote.get("assetlinks_sha256")) is not str
        or re.fullmatch(r"[0-9a-f]{64}", remote["assetlinks_sha256"]) is None
        or type(config.get("version")) is not int or config["version"] != expected_config_version):
      raise ValueError
    verify_local_caddy_image_policy(image_id, policy)
    service_url = urlsplit(route["public_origin"].removesuffix("/"))
    rp_url = urlsplit(route["rp_public_origin"])
    association_url = urlsplit(route["assetlinks_origin"])
    if (service_url.scheme != "https" or service_url.port != 8443
        or service_url.path or service_url.query or service_url.fragment
        or service_url.username is not None or service_url.password is not None
        or rp_url != service_url or association_url.scheme != "https"
        or association_url.hostname != service_url.hostname
        or association_url.port is not None or association_url.path
        or association_url.query or association_url.fragment
        or association_url.username is not None or association_url.password is not None):
      raise ValueError
    from scripts import issue74_caddyfile
    rendered = (issue74_caddyfile.render_caddyfile_v8(
        template_bytes, template_sha256, service_url.hostname) if version8 else
        issue74_caddyfile.render_caddyfile(
            template_bytes, template_sha256, service_url.hostname))
    if (template_sha256 != policy["template_sha256"]
        or service_url.hostname != association_url.hostname):
      raise ValueError
    return {
        "caddy_image_id": image_id,
        "caddyfile_sha256": sha256(rendered).hexdigest(),
        "assetlinks_sha256": remote["assetlinks_sha256"],
        "caddy_tls": dict(tls),
        "run_topology": {
            "network_scope": "run-scoped-private-podman-network",
            "caddy": {"host_ip": target["ip_address"],
                      "host_binding": "target-tailscale-ip",
                      "published_ports": [8443] if version8 else [443, 8443]},
            "backends": {"host_published_ports": []},
        },
        **({"assetlinks_dependency": {"owner": "host-tailscale-serve",
              "mode": "persistent-read-only", "run_owned_caddy": "forbidden"}}
           if version8 else {}),
    }
  except Exception:
    raise Rejected("invalid v6 run-intent bindings") from None


def validate_run_intent_document(intent: dict) -> None:
  """Validate the sealed intent object using its checked-in strict schema."""
  try:
    import jsonschema
    schema = run_intent_schema()
    jsonschema.Draft202012Validator.check_schema(schema)
    validator = jsonschema.Draft202012Validator(
        schema, format_checker=strict_intent_format_checker(jsonschema))
    if list(validator.iter_errors(intent)):
      raise ValueError
    if (type(intent) is dict and intent.get("schema_version") in (6, 7, 8)
        and intent.get("run_topology", {}).get("caddy", {}).get("host_ip")
        != intent.get("target", {}).get("ip_address")):
      raise ValueError
  except Exception:
    raise ValueError("invalid run intent") from None


def load_config_source(path: str, profile: str | None) -> tuple[dict, bytes]:
  try:
    raw = read_regular(path)
    value = parse_json(raw)
    validate_config(value, profile)
    return value, raw
  except (OSError, ValueError, RecursionError):
    raise Rejected("invalid configuration") from None


def load_config(path: str, profile: str | None) -> dict:
  return load_config_source(path, profile)[0]


def canonical_json(value: dict) -> bytes:
  return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


@contextmanager
def open_directory(parts, *, create=False):
  """Walk real, repository-relative directories without following symlinks."""
  flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
  with ExitStack() as opened:
    fd = os.open(ROOT, flags)
    opened.callback(os.close, fd)
    for part in parts:
      if create:
        try:
          os.mkdir(part, 0o700, dir_fd=fd)
        except FileExistsError:
          pass
        else:
          os.fsync(fd)
      fd = os.open(part, flags, dir_fd=fd)
      opened.callback(os.close, fd)
    yield fd


def write_exclusive(directory: int, name: str, data: bytes) -> None:
  flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
  fd = os.open(name, flags, 0o600, dir_fd=directory)
  with os.fdopen(fd, "wb") as output:
    output.write(data)
    output.flush()
    os.fsync(output.fileno())
  os.fsync(directory)


def persist_teardown_result(state: dict, intent_sha256: str, result: dict) -> dict:
  """Persist and read back a bounded, sanitized teardown result."""
  required_resources = {"keycloak-container", "rp-container", "caddy-container",
                       "network", "keycloak-data-volume", "podman-secret"}
  if (type(result) is not dict
      or set(result) != {"status", "method", "resources"}
      or result.get("status") != "verified-absent"
      or result.get("method") != "read-only-inventory"
      or type(result.get("resources")) is not dict
      or set(result["resources"]) != required_resources
      or any(value != "absent" for value in result["resources"].values())):
    raise Rejected("teardown result invalid")
  receipt = {"version": 1, "run_id": state["run_id"],
             "intent_sha256": intent_sha256, "status": result["status"],
             "method": result["method"], "resources": dict(result["resources"])}
  raw = canonical_json(receipt)
  try:
    with open_directory((*RUNS, state["run_id"])) as directory:
      try:
        write_exclusive(directory, "teardown-result.json", raw)
      except FileExistsError:
        if read_regular("teardown-result.json", dir_fd=directory,
                        expected_mode=0o600) != raw:
          raise Rejected("teardown result readback conflict") from None
      if read_regular("teardown-result.json", dir_fd=directory,
                      expected_mode=0o600) != raw:
        raise Rejected("teardown result readback conflict")
  except Rejected:
    raise
  except (OSError, ValueError, RecursionError):
    raise Rejected("teardown result could not be persisted") from None
  return receipt


def replace_regular_atomic(directory: int, name: str, data: bytes) -> None:
  """Durably replace a regular receipt through a private same-directory temp."""
  temporary = f".{name}.{uuid4().hex}.tmp"
  owned = False
  fd = None
  try:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(temporary, flags, 0o600, dir_fd=directory)
    owned = True
    offset = 0
    while offset < len(data):
      written = os.write(fd, data[offset:])
      if written <= 0:
        raise OSError("short write to publish state temp")
      offset += written
    os.fsync(fd)
    os.close(fd)
    fd = None
    os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
    owned = False
    os.fsync(directory)
    if read_regular(name, dir_fd=directory) != data:
      raise Rejected("publish state readback conflict")
  finally:
    if fd is not None:
      os.close(fd)
    if owned:
      try:
        os.unlink(temporary, dir_fd=directory)
      except FileNotFoundError:
        pass


def read_run(run_id: str) -> dict:
  if re.fullmatch(r"[0-9a-f]{32}", run_id) is None:
    raise Rejected("invalid run ID")
  expected = None
  run_exists = False
  try:
    try:
      with open_directory(RESERVATIONS) as reservations:
        expected = read_regular(run_id, dir_fd=reservations)
    except FileNotFoundError:
      pass
    with open_directory((*RUNS, run_id)) as directory:
      run_exists = True
      raw = read_regular("manifest.json", dir_fd=directory)
    if sha256(raw).hexdigest().encode("ascii") != expected:
      raise ValueError
    state = parse_json(raw)
    if (type(state) is not dict or state.keys() != {"version", "run_id", "profile", "config_sha256", "completed"}
        or type(state["version"]) is not int or state["version"] != 1 or state["run_id"] != run_id
        or state["profile"] not in PROFILES or state["completed"] != ["setup"]
        or type(state["config_sha256"]) is not str or re.fullmatch(r"[0-9a-f]{64}", state["config_sha256"]) is None):
      raise ValueError
    return state
  except FileNotFoundError:
    raise Rejected("unknown run ID" if expected is None and not run_exists else "run readback conflict") from None
  except (OSError, ValueError, RecursionError):
    raise Rejected("run readback conflict") from None


def create_run(config: dict, *, config_raw: bytes | None = None) -> dict:
  run_id = uuid4().hex
  config_bytes = canonical_json(config) if config_raw is None else config_raw
  state = {"version": 1, "run_id": run_id, "profile": config["profile"],
           "config_sha256": sha256(config_bytes).hexdigest(), "completed": ["setup"]}
  raw = canonical_json(state)
  try:
    # Reserve first, outside Maven's target directory. Never remove a claim,
    # even if a crash or a conflicting run directory prevents setup completing.
    with open_directory(RESERVATIONS, create=True) as reservations:
      write_exclusive(reservations, run_id, sha256(raw).hexdigest().encode("ascii"))
    with open_directory(RUNS, create=True) as runs, ExitStack() as opened:
      os.mkdir(run_id, 0o700, dir_fd=runs)
      os.fsync(runs)
      directory = os.open(run_id, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=runs)
      opened.callback(os.close, directory)
      write_exclusive(directory, "manifest.json", raw)
  except FileExistsError:
    raise Rejected("run ID already reserved or run directory exists") from None
  except OSError:
    raise Rejected("run setup storage error") from None
  if read_run(run_id) != state:
    raise Rejected("run readback conflict")
  return state


def checked_run(args) -> tuple[dict, dict | None]:
  state = read_run(args.run_id)
  profile = getattr(args, "profile", None)
  if profile is not None and profile != state["profile"]:
    raise Rejected("run profile does not match")
  config = None
  if args.config is not None:
    if getattr(args, "command", None) in ("full", "publish", "deploy"):
      config, config_raw = load_config_source(args.config, state["profile"])
      args.config_raw = config_raw
      config_digest = sha256(config_raw).hexdigest()
    elif getattr(args, "command", None) == "preflight":
      config, config_raw = load_config_source(args.config, state["profile"])
      args.config_raw = config_raw
      config_digest = sha256(config_raw).hexdigest()
      # setup records the canonical form; full-created runs preserve their
      # exact input bytes. Prefer an exact match, and retain setup compatibility
      # only when the state digest is the canonical config digest.
      if (config_digest != state["config_sha256"]
          and sha256(canonical_json(config)).hexdigest() == state["config_sha256"]):
        config_digest = state["config_sha256"]
    else:
      config, config_raw = load_config_source(args.config, state["profile"])
      config_digest = sha256(config_raw).hexdigest()
      if (config_digest != state["config_sha256"]
          and sha256(canonical_json(config)).hexdigest() == state["config_sha256"]):
        config_raw = canonical_json(config)
        config_digest = state["config_sha256"]
      args.config_raw = config_raw
    if config_digest != state["config_sha256"]:
      raise Rejected("run configuration readback conflict")
  return state, config


def publish_target_and_intent(state: dict, config: dict,
                              operation: str = "publish") -> tuple[dict, str, str]:
  """Validate the same-run seal and target before a scoped remote operation."""
  if state["profile"] not in LIVE_PROFILES:
    raise Rejected(f"{operation} requires a readiness or qualification run")
  try:
    with open_directory((*RUNS, state["run_id"])) as directory:
      raw = read_regular("run-intent.json", dir_fd=directory, expected_mode=0o600)
      source_raw = read_regular("source-manifest.json", dir_fd=directory,
                                max_bytes=SOURCE_MANIFEST_MAX_RAW, expected_mode=0o600)
    intent = parse_json(raw)
    source = parse_json(source_raw)
    if type(intent) is not dict or type(source) is not dict:
      raise ValueError
    schema_version = intent.get("schema_version")
    if schema_version in (4, 5, 6, 7, 8):
      if ("remote_operations" not in intent or "cleanup_operations" not in intent
          or "planned_remote_operations" in intent):
        raise ValueError
    elif schema_version in (2, 3):
      if ("planned_remote_operations" not in intent or "remote_operations" in intent
          or "cleanup_operations" in intent):
        raise ValueError
    else:
      raise ValueError
    bindings = {field: intent[field] for field in (
        "baseline_sha256", "projection_sha256", "run_plan_sha256", "baseline_pointer",
        "target", "operations", "case_ids", "assigned_operators")}
    if "window" in intent:
      bindings["window"] = intent["window"]
    if "planned_remote_operations" in intent:
      bindings["planned_remote_operations"] = intent["planned_remote_operations"]
    if "remote_operations" in intent:
      bindings["remote_operations"] = intent["remote_operations"]
    if "cleanup_operations" in intent:
      bindings["cleanup_operations"] = intent["cleanup_operations"]
    if "helper_jar_sha256" in intent:
      bindings["helper_jar_sha256"] = intent["helper_jar_sha256"]
    if schema_version in (6, 7):
      for field in ("caddy_image_id", "caddyfile_sha256", "assetlinks_sha256", "caddy_tls", "run_topology"):
        bindings[field] = intent[field]
    elif schema_version == 8:
      for field in ("caddy_image_id", "caddyfile_sha256", "caddy_tls", "run_topology", "assetlinks_dependency"):
        bindings[field] = intent[field]
    validate_persisted_full_intent(
        state, bindings,
        allow_source_drift_for_teardown=(operation == "teardown"
                                         and state["profile"] == "readiness"))
    marker_expected = canonical_json({"version": 1, "run_id": state["run_id"],
        "intent_sha256": sha256(raw).hexdigest(),
        "source_manifest_sha256": sha256(source_raw).hexdigest()})
    with open_directory(RESERVATIONS) as reservations:
      marker = read_regular(f"{state['run_id']}.full-sealed", dir_fd=reservations,
                            expected_mode=0o600)
    target_record = intent["target"]
    node_id = target_record.get("tailscale_node_id")
    if type(node_id) is not str or not node_id or len(node_id) > 256:
      raise ValueError
    username, host = target_record["os_account"], target_record["dns_name"]
    if (marker != marker_expected
        or intent["run_id"] != state["run_id"]
        or intent["status"] != "verified" or intent["scope"] != "local-only"
        or intent.get("schema_version") not in (2, 3, 4, 5, 6, 7, 8)
        or (intent.get("schema_version") in (2, 3) and operation not in intent.get("planned_remote_operations", []))
        or (intent.get("schema_version") in (4, 5, 6, 7, 8) and
            ((operation == "teardown" and intent.get("cleanup_operations") != list(CLEANUP_OPERATIONS))
             or (operation != "teardown"
                 and operation not in intent.get("remote_operations", []))))
        or (intent.get("schema_version") in (4, 5, 6, 7, 8) and
            (intent.get("remote_operations") not in ([], list(REMOTE_OPERATIONS_BY_PROFILE[intent["profile"]]))
             or intent.get("cleanup_operations") != list(CLEANUP_OPERATIONS)
             ))
        or (intent.get("schema_version") in (2, 3) and
            intent.get("planned_remote_operations") != (
                ["publish"] if intent.get("schema_version") == 2 else ["publish", "deploy"]))
        or (intent.get("profile") == "readiness" and intent.get("case_ids") != [])
        or (intent.get("profile") == "qualification" and intent.get("case_ids") != [
            "LOGIN-01", "TLS-01", "TLS-02", *(f"NEG-{index:02d}" for index in range(1, 8))])
        or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}", username) is None
        or re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*", host) is None):
      raise ValueError
    remote = config.get("remote", {})
    if (type(remote) is not dict
        or ("target_dns_name" in remote and remote["target_dns_name"] != host)
        or ("target_user" in remote and remote["target_user"] != username)):
      raise ValueError
    return intent, f"{username}@{host}", sha256(raw).hexdigest()
  except Rejected:
    raise
  except (OSError, ValueError, KeyError, TypeError, RecursionError):
    raise Rejected("run-intent readback conflict") from None


def validate_sealed_preflight_scope(state: dict, config: dict | None) -> None:
  """When a v4/v5 seal exists, require preflight to be in its bound scope."""
  if state["profile"] not in LIVE_PROFILES:
    return
  try:
    intent_raw = None
    with open_directory((*RUNS, state["run_id"])) as directory:
      try:
        intent_raw = read_regular("run-intent.json", dir_fd=directory)
      except FileNotFoundError:
        pass
    marker_raw = None
    try:
      with open_directory(RESERVATIONS) as reservations:
        marker_raw = read_regular(f"{state['run_id']}.full-sealed", dir_fd=reservations,
                                  expected_mode=0o600)
    except FileNotFoundError:
      pass
    if intent_raw is None:
      if marker_raw is not None:
        publish_target_and_intent(state, config or {}, operation="preflight")
      return
    intent = parse_json(intent_raw)
    if type(intent) is not dict:
      raise ValueError
    if intent.get("schema_version") in (4, 5, 6, 7, 8):
      publish_target_and_intent(state, config or {}, operation="preflight")
    elif intent.get("schema_version") not in (1, 2, 3):
      raise ValueError
  except Rejected:
    raise
  except (OSError, ValueError, RecursionError):
    raise Rejected("run-intent readback conflict") from None


def validate_plan_config_binding(intent: dict, config: dict) -> None:
  target = intent["target"]
  remote = config.get("remote", {})
  if type(target) is not dict or type(remote) is not dict:
    raise Rejected("run configuration does not match deploy intent")
  if (remote.get("target_dns_name") != target.get("dns_name")
      or remote.get("target_user") != target.get("os_account")):
    raise Rejected("run configuration does not match deploy intent")


TARGET_ADAPTER_FACTORY = None


def issue74_target_adapter(args, operation: str, state: dict | None = None,
                           config: dict | None = None):
  """Build the target adapter from the same sealed run-intent as its plan."""
  if operation not in ("deploy", "configure", "verify-readiness", "teardown"):
    raise Rejected("target operation is not supported")
  if not getattr(args, "allow_live", False):
    raise Rejected(f"{operation} requires --allow-live on this invocation")
  factory = TARGET_ADAPTER_FACTORY
  if type(state) is not dict or type(config) is not dict:
    raise Rejected(f"{operation} requires a checked run and configuration")
  intent, _target, intent_digest = publish_target_and_intent(
      state, config, operation=operation)
  validate_plan_config_binding(intent, config)
  schema_version = intent.get("schema_version")
  supported = (schema_version in (6, 7, 8) and operation in ("deploy", "configure", "verify-readiness", "teardown")) or (schema_version == 5 and operation == "teardown")
  if not supported:
    raise Rejected(f"{operation} requires a schema-v6 run-intent")
  if operation == "teardown":
    if intent.get("cleanup_operations") != ["teardown"]:
      raise Rejected("teardown is not allowed by the run-intent")
  elif operation not in intent.get("remote_operations", []):
    raise Rejected(f"{operation} is not allowed by the run-intent")
  if factory is not None:
    return factory(args, operation)
  caddyfile_bytes = assetlinks_bytes = None
  if schema_version in (6, 7, 8) and operation != "teardown":
    try:
      if schema_version != 8:
        assetlinks_path = getattr(args, "assetlinks", None)
        if assetlinks_path:
          assetlinks_bytes = read_bounded_regular(assetlinks_path, 16384)
        else:
          with open_directory((*RUNS, state["run_id"])) as run_directory:
            assetlinks_bytes = read_regular("assetlinks.json", dir_fd=run_directory,
                                            expected_mode=0o600)
        if sha256(assetlinks_bytes).hexdigest() != intent["assetlinks_sha256"]:
          raise ValueError
      template_path = (ROOT / "config/keycloakctl/caddyfile.v8.template" if schema_version == 8
                       else ROOT / "config/keycloakctl/caddyfile.template")
      template_bytes = read_bounded_regular(template_path, 65536)
      from scripts import issue74_caddyfile
      hostname = urlsplit(config["remote"]["public_origin"]).hostname
      render = issue74_caddyfile.render_caddyfile_v8 if schema_version == 8 else issue74_caddyfile.render_caddyfile
      caddyfile_bytes = render(template_bytes, sha256(template_bytes).hexdigest(), hostname)
      if sha256(caddyfile_bytes).hexdigest() != intent["caddyfile_sha256"]:
        raise ValueError
    except Exception:
      raise Rejected("Caddy artifacts do not match the sealed run-intent") from None
  baseline_raw = None
  if operation == "configure":
    try:
      baseline_raw = read_restricted_baseline(args.baseline)
      projection_raw = read_bounded_regular(args.projection, 65536)
      _config, config_raw = load_config_source(args.config, state["profile"])
      bindings = validate_artifact_bytes(baseline_raw, projection_raw, config_raw)
      if (bindings["baseline_sha256"] != intent.get("baseline_sha256")
          or bindings["projection_sha256"] != intent.get("projection_sha256")):
        raise Rejected("configure artifacts do not match the sealed run-intent")
    except Rejected:
      raise
    except Exception:
      raise Rejected("configure artifacts do not match the sealed run-intent") from None
  from scripts import issue74_remote_adapter
  try:
    return issue74_remote_adapter.TailscalePodmanAdapter(
        target=intent["target"], run_id=state["run_id"],
        provider_image_id=intent["provider_image_id"],
        rp_fixture_image_id=intent["rp_fixture_image_id"],
        bound_intent_sha256=intent_digest, baseline_raw=baseline_raw,
        caddy_image_id=intent.get("caddy_image_id") if schema_version in (6, 7, 8) else None,
        caddyfile_sha256=intent.get("caddyfile_sha256") if schema_version in (6, 7, 8) else None,
        assetlinks_sha256=intent.get("assetlinks_sha256") if schema_version in (6, 7) else None,
        caddy_tls=intent.get("caddy_tls") if schema_version in (6, 7, 8) else None,
        caddyfile_bytes=caddyfile_bytes, assetlinks_bytes=assetlinks_bytes,
        caddy_intent_version=schema_version if schema_version in (6, 7, 8) else 7)
  except issue74_remote_adapter.RemoteOperationRejected:
    raise Rejected(f"{operation} target adapter configuration rejected") from None


def dispatch_issue74_target_operation(operation: str, state: dict, config: dict,
                                     args, adapter=None) -> dict:
  """Public-dispatch seam shared by target lifecycle verbs and fake CLI tests."""
  from scripts import issue74_target_lifecycle
  from scripts import issue74_attempt_journal
  if operation not in ("deploy", "configure", "verify-readiness", "teardown"):
    raise Rejected("target operation is not supported")
  if not getattr(args, "allow_live", False):
    raise Rejected(f"{operation} requires --allow-live on this invocation")
  intent, _target, intent_digest = publish_target_and_intent(state, config, operation=operation)
  validate_plan_config_binding(intent, config)
  schema_version = intent.get("schema_version")
  supported = (schema_version in (6, 7, 8) and operation in ("deploy", "configure", "verify-readiness", "teardown")) or (schema_version == 5 and operation == "teardown")
  if not supported:
    raise Rejected(f"{operation} requires a schema-v6 run-intent")
  if operation == "teardown":
    if intent.get("cleanup_operations") != ["teardown"]:
      raise Rejected("teardown is not allowed by the run-intent")
  elif operation not in intent.get("remote_operations", []):
    raise Rejected(f"{operation} is not allowed by the run-intent")
  if operation == "deploy":
    plan = execute_deploy_plan(state, config, args)
    intent_raw = canonical_json(intent)
  else:
    if adapter is None:
      raise Unavailable(f"{operation} unavailable; target adapter is not implemented")
    from scripts import issue74_deploy_plan
    with open_directory((*RUNS, state["run_id"])) as directory:
      intent_raw = read_regular("run-intent.json", dir_fd=directory, expected_mode=0o600)
    config_raw = getattr(args, "config_raw", None) or canonical_json(config)
    plan = issue74_deploy_plan.read_plan(state["run_id"], intent_raw, config_raw, root=ROOT)
  if adapter is None:
    raise Unavailable(f"{operation} unavailable; target adapter is not implemented")
  if getattr(adapter, "bound_intent_sha256", intent_digest) != intent_digest:
    raise Rejected("run-intent readback conflict")
  if operation == "deploy":
    try:
      return issue74_target_lifecycle.deploy(
          intent, plan, state["run_id"], ROOT, adapter, intent_raw=intent_raw)
    except issue74_target_lifecycle.LifecycleRejected as error:
      receipt = getattr(error, "startup_failure", None)
      detail = str(error)
      if receipt is not None:
        filename = "startup-failure.json"
        try:
          if (receipt["run_id"] != state["run_id"] or receipt["intent_sha256"] != intent_digest):
            raise ValueError
          raw = canonical_json(receipt)
          with open_directory((*RUNS, state["run_id"])) as directory:
            try:
              write_exclusive(directory, filename, raw)
            except FileExistsError:
              pass  # Never replace a prior failure observation.
            if read_regular(filename, dir_fd=directory, expected_mode=0o600) != raw:
              raise ValueError
          detail += "; startup failure evidence saved to startup-failure.json"
        except (OSError, ValueError, Rejected):
          detail += "; startup failure evidence could not be verified on disk"
      raise Rejected(detail) from None
  if operation == "configure":
    try:
      deployed = issue74_target_lifecycle.deployed_from_journal(
          intent, plan, state["run_id"], intent_raw, adapter)
      return issue74_target_lifecycle.configure(
          intent, plan, state["run_id"], ROOT, adapter, deployed,
          intent_raw=intent_raw)
    except (issue74_target_lifecycle.LifecycleRejected,
            issue74_attempt_journal.JournalRejected) as error:
      receipt = getattr(error, "configure_failure", None)
      detail = str(error)
      if (type(receipt) is dict
          and set(receipt) == {"version", "run_id", "intent_sha256", "step", "category"}
          and receipt.get("version") == 1
          and receipt.get("run_id") == state["run_id"]
          and receipt.get("intent_sha256") == intent_digest
          and receipt.get("step") in {
              "input-validation", "deployed-state-readback", "journal-readback",
              "realm-source-read", "realm-source-digest", "realm-config-stage",
              "realm-config-readback", "client-source-read", "client-source-digest",
              "client-config-stage", "client-config-readback",
              "temporary-admin-account-readback", "admin-helper",
              "deployment-record-persist"}
          and receipt.get("category") == "operation-failed"):
        try:
          raw = canonical_json(receipt)
          with open_directory((*RUNS, state["run_id"])) as directory:
            try:
              write_exclusive(directory, "configure-failure.json", raw)
            except FileExistsError:
              pass
            if read_regular("configure-failure.json", dir_fd=directory,
                            expected_mode=0o600) != raw:
              raise ValueError
          detail += "; configure failure evidence saved to configure-failure.json"
        except (OSError, ValueError, Rejected):
          detail += "; configure failure evidence could not be verified on disk"
      raise Rejected(detail) from None
  if operation == "verify-readiness":
    return perform_readiness_verification(args, state, config, adapter)
  try:
    if schema_version in (6, 7, 8):
      teardown = issue74_target_lifecycle.teardown_from_journal(
          intent, plan, state["run_id"], ROOT, adapter, intent_raw=intent_raw)
      if teardown is True:
        inventory = adapter.read_teardown_absence_inventory(state["run_id"])
        expected_resources = {"keycloak-container", "rp-container", "caddy-container",
                              "network", "keycloak-data-volume", "podman-secret"}
        if (type(inventory) is not dict
            or inventory.get("run_private_directory_absent") is not True
            or type(inventory.get("resources")) is not dict
            or set(inventory["resources"]) != expected_resources
            or any(value != "absent" for value in inventory["resources"].values())):
          raise Rejected("teardown absence readback unresolved")
        teardown = {"status": "verified-absent", "method": "read-only-inventory",
                    "resources": dict(inventory["resources"])}
      return {"teardown": teardown}
    record = getattr(adapter, "read_ownership_record", lambda _run_id: None)(state["run_id"])
    if record is None:
      return {"teardown": issue74_target_lifecycle.teardown_from_journal(
          intent, plan, state["run_id"], ROOT, adapter, intent_raw=intent_raw)}
    return {"teardown": issue74_target_lifecycle.teardown(
        intent, plan, state["run_id"], ROOT, adapter, record,
        intent_raw=intent_raw)}
  except (issue74_target_lifecycle.LifecycleRejected,
          issue74_attempt_journal.JournalRejected) as error:
    raise Rejected(str(error)) from None


def execute_deploy_plan(state: dict, config: dict | None, args) -> dict:
  if config is None:
    raise Rejected("deploy requires --config")
  from scripts import issue74_deploy_plan
  intent, _target, intent_sha256 = publish_target_and_intent(
      state, config, operation="deploy")
  validate_plan_config_binding(intent, config)
  if intent.get("schema_version") not in (6, 7, 8):
    raise Rejected("deploy requires a schema-v6/v7/v8 run-intent")
  if "deploy" not in intent.get("remote_operations", []):
    raise Rejected("deploy is not allowed by the sealed run-intent operation allowlist")
  try:
    with open_directory((*RUNS, state["run_id"])) as directory:
      intent_raw = read_regular("run-intent.json", dir_fd=directory,
                                expected_mode=0o600)
    if intent_raw != canonical_json(intent):
      raise Rejected("run-intent readback conflict")
    if sha256(intent_raw).hexdigest() != intent_sha256:
      raise Rejected("run-intent readback conflict")
    record = issue74_deploy_plan.persist_plan(state["run_id"], intent_raw,
                                             args.config_raw, root=ROOT)
    readback = issue74_deploy_plan.read_plan(state["run_id"], intent_raw,
                                             args.config_raw, root=ROOT)
    if record != readback:
      raise Rejected("deploy plan readback conflict")
    return readback
  except issue74_deploy_plan.DeployPlanRejected:
    raise Rejected("deploy plan refused") from None


PUBLISH_REMOTE_HELPER = """import ipaddress, json, os, re, secrets, stat, subprocess, sys
image_id, run_id, component, target_ref, intent_sha256, target_dns, target_user, scope, expected_node_id, target_ip = sys.argv[1:11]
def run(args): return subprocess.run(args, stdin=sys.stdin.buffer if args[-1] == "load" else None, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False)
def inspect(image):
  result = run(["podman", "image", "inspect", "--format", "{{.Id}}", image])
  value = result.stdout.decode().strip()
  if value == image_id.removeprefix("sha256:"): value = "sha256:" + value
  if result.returncode or value != image_id: raise RuntimeError()
  return value
def canonical(value): return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\\n").encode()
def open_secure_directory(path):
  if not os.path.isabs(path): raise RuntimeError()
  flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
  fd = os.open("/", flags)
  try:
    for part in [value for value in path.split("/") if value]:
      try: os.mkdir(part, 0o700, dir_fd=fd)
      except FileExistsError: pass
      else: os.fsync(fd)
      child = os.open(part, flags, dir_fd=fd)
      info = os.fstat(child)
      sticky_shared = bool(info.st_mode & stat.S_ISVTX)
      if (not stat.S_ISDIR(info.st_mode)
          or info.st_uid not in (0, os.getuid())
          or (info.st_mode & 0o022 and not sticky_shared)):
        os.close(child)
        raise RuntimeError()
      os.close(fd)
      fd = child
    info = os.fstat(fd)
    if info.st_uid != os.getuid() or info.st_mode & 0o077: raise RuntimeError()
    return fd
  except Exception:
    os.close(fd)
    raise
def manifest_directory():
  data_home = os.environ.get("XDG_DATA_HOME", "")
  if data_home:
    if not os.path.isabs(data_home): raise RuntimeError()
  else:
    home = os.environ.get("HOME", "")
    if not home or not os.path.isabs(home): raise RuntimeError()
    data_home = os.path.join(home, ".local", "share")
  return os.path.join(data_home, "decent-keycloak", "publish-manifests")
def read_existing(name, expected, directory_fd):
  fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0), dir_fd=directory_fd)
  try:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077: raise RuntimeError()
    chunks = []
    size = 0
    while True:
      part = os.read(fd, 8192)
      if not part: break
      size += len(part)
      if size > 8192: raise RuntimeError()
      chunks.append(part)
    raw = b"".join(chunks)
    if raw != expected: raise RuntimeError()
    return raw
  finally: os.close(fd)
stage = "target-identity"
diagnostic_category = "verification-failed"
exit_code = None
try:
  if (re.fullmatch(r"[0-9a-f]{32}", run_id) is None
      or component not in ("provider", "rp-fixture", "caddy")
      or re.fullmatch(r"sha256:[0-9a-f]{64}", image_id) is None
      or re.fullmatch(r"[0-9a-f]{64}", intent_sha256) is None
      or re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*", target_dns) is None
      or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}", target_user) is None
      or type(expected_node_id) is not str or not expected_node_id or len(expected_node_id) > 256
      or scope != "local-only"
      or target_ref != "decent-keycloak:publish-" + run_id + "-" + component): raise RuntimeError()
  identity = run(["tailscale", "status", "--json"])
  if identity.returncode:
    exit_code = identity.returncode
    raise RuntimeError()
  expected_ip = str(ipaddress.ip_address(target_ip))
  status = json.loads(identity.stdout)
  self_status = status.get("Self") if type(status) is dict else None
  observed_node_id = self_status.get("ID") if type(self_status) is dict else None
  observed_dns = self_status.get("DNSName") if type(self_status) is dict else None
  addresses = self_status.get("TailscaleIPs") if type(self_status) is dict else None
  if type(addresses) is not list or any(type(address) is not str for address in addresses):
    raise RuntimeError()
  observed_ips = [str(ipaddress.ip_address(address)) for address in addresses]
  if (observed_node_id != expected_node_id or type(observed_dns) is not str
      or observed_dns.rstrip(".").lower() != target_dns.rstrip(".").lower()
      or expected_ip not in observed_ips): raise RuntimeError()
  stage = "target-image-load"
  diagnostic_category = "command-failed"
  loaded = run(["podman", "load"])
  if loaded.returncode:
    exit_code = loaded.returncode
    raise RuntimeError()
  stage = "target-image-readback"
  diagnostic_category = "mismatch"
  inspect(image_id)
  record = {"component": component, "document_type": "decent-keycloak-publish-reference", "image_id": image_id,
      "intent_sha256": intent_sha256, "run_id": run_id, "scope": scope,
      "target": {"tailscale_node_id": expected_node_id, "dns_name": target_dns,
          "ip_address": target_ip, "os_account": target_user},
      "target_ref": target_ref, "version": 1}
  expected = canonical(record)
  stage = "target-manifest"
  diagnostic_category = "write-failed"
  directory_fd = open_secure_directory(manifest_directory())
  name = run_id + "-" + component + ".json"
  temporary = name + ".tmp-" + secrets.token_hex(16)
  temporary_created = False
  try:
    try:
      fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=directory_fd)
      temporary_created = True
      try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077: raise RuntimeError()
        view = memoryview(expected)
        while view:
          written = os.write(fd, view)
          if written <= 0: raise RuntimeError()
          view = view[written:]
        os.fsync(fd)
      finally: os.close(fd)
      try:
        os.link(temporary, name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd, follow_symlinks=False)
      except FileExistsError:
        diagnostic_category = "readback-failed"
        read_existing(name, expected, directory_fd)
      else:
        os.fsync(directory_fd)
      diagnostic_category = "readback-failed"
      if read_existing(name, expected, directory_fd) != expected: raise RuntimeError()
    finally:
      if temporary_created:
        try:
          os.unlink(temporary, dir_fd=directory_fd)
          os.fsync(directory_fd)
        except FileNotFoundError:
          pass
  finally: os.close(directory_fd)
  print(json.dumps({"ok": True, "image_id": image_id, "manifest": name,
      "manifest_record": record}, sort_keys=True))
except Exception:
  diagnostic = {"stage": stage, "category": diagnostic_category}
  if type(exit_code) is int and 1 <= exit_code <= 255:
    diagnostic["exit_code"] = exit_code
  print(json.dumps({"ok": False, "diagnostic": diagnostic}, sort_keys=True))
  sys.exit(2)
"""


def verify_publish_target_peer(target_node_id: str, target_dns: str,
                               target_ip: str) -> str:
  """Bind the Tailscale SSH destination to the intended peer before transfer."""
  try:
    expected_ip = ipaddress.ip_address(target_ip)
    status = parse_json(local_command("tailscale", ["status", "--json"],
        max_output_bytes=1024 * 1024, timeout=15).encode("utf-8"))
    peers = status.get("Peer") if type(status) is dict else None
    if type(peers) is not dict:
      raise ValueError
    self_status = status.get("Self")
    if type(self_status) is dict and self_status.get("Expired") is True:
      raise PublishTransferFailure("ssh-transfer", "authentication-expired")
    matches = [peer for peer in peers.values()
               if type(peer) is dict and peer.get("ID") == target_node_id]
    if len(matches) != 1:
      raise ValueError
    peer = matches[0]
    if peer.get("Expired") is True:
      raise PublishTransferFailure("ssh-transfer", "authentication-expired")
    peer_dns = peer.get("DNSName")
    peer_ips = peer.get("TailscaleIPs")
    if (peer.get("Online") is not True or type(peer_dns) is not str
        or peer_dns.rstrip(".").lower() != target_dns.rstrip(".").lower()
        or type(peer_ips) is not list or not peer_ips
        or any(type(value) is not str for value in peer_ips)
        or str(expected_ip) not in {str(ipaddress.ip_address(value)) for value in peer_ips}):
      raise ValueError
    return str(expected_ip)
  except (Rejected, ValueError, TypeError, AttributeError, RecursionError):
    raise Rejected("publish target identity check failed") from None


def _validated_publish_diagnostic(value: object) -> dict | None:
  if type(value) is not dict or set(value) not in (
      {"stage", "category"}, {"stage", "category", "exit_code"}):
    return None
  stage, category = value.get("stage"), value.get("category")
  if (type(stage) is not str or type(category) is not str
      or stage not in PUBLISH_DIAGNOSTICS
      or category not in PUBLISH_DIAGNOSTICS[stage]):
    return None
  if "exit_code" in value and (
      type(value["exit_code"]) is not int or not 1 <= value["exit_code"] <= 255):
    return None
  return dict(value)


def _remote_publish_failure(output: bytes) -> PublishTransferFailure | None:
  try:
    value = parse_json(output.strip().splitlines()[-1])
    if type(value) is not dict or set(value) != {"ok", "diagnostic"} or value["ok"] is not False:
      return None
    diagnostic = _validated_publish_diagnostic(value["diagnostic"])
    if diagnostic is None:
      return None
    return PublishTransferFailure(**diagnostic)
  except Exception:
    return None


def transfer_publish_image(target: str, image_id: str, target_ref: str, *,
    intent_sha256: str, target_dns: str, target_user: str, target_node_id: str,
    target_ip: str, scope: str) -> dict:
  """Stream a pinned local image ID over Tailscale SSH."""
  if (type(target) is not str or target.count("@") != 1
      or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}", target.split("@", 1)[0]) is None
      or re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*", target.split("@", 1)[1]) is None
      or re.fullmatch(r"sha256:[0-9a-f]{64}", image_id) is None
      or re.fullmatch(r"decent-keycloak:publish-[0-9a-f]{32}-(?:provider|rp-fixture|caddy)", target_ref) is None):
    raise Rejected("publish input invalid")
  match = re.fullmatch(r"decent-keycloak:publish-([0-9a-f]{32})-(provider|rp-fixture|caddy)", target_ref)
  if match is None:
    raise Rejected("publish input invalid")
  run_id, component = match.groups()
  manifest_name = f"{run_id}-{component}.json"
  try:
    ipaddress.ip_address(target_ip)
  except (ValueError, TypeError):
    raise Rejected("publish context invalid") from None
  if (re.fullmatch(r"[0-9a-f]{64}", intent_sha256) is None or scope != "local-only"
      or type(target_node_id) is not str or not target_node_id or len(target_node_id) > 256
      or re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*", target_dns) is None
      or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}", target_user) is None
      or target != f"{target_user}@{target_dns}"):
    raise Rejected("publish context invalid")
  try:
    ssh_host = verify_publish_target_peer(target_node_id, target_dns, target_ip)
  except PublishTransferFailure:
    raise
  except Exception:
    raise PublishTransferFailure("target-identity", "verification-failed") from None
  ssh_target = f"{target_user}@{ssh_host}"
  remote_command = shlex.join(["python3", "-c", PUBLISH_REMOTE_HELPER, image_id, run_id, component, target_ref,
      intent_sha256, target_dns, target_user, scope, target_node_id, target_ip])
  save = remote = None
  failure_stage = "local-image-save"
  failure_category = "start-failed"
  try:
    save = subprocess.Popen(["podman", "save", "--format", "oci-archive", image_id],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    if save.stdout is None:
      raise PublishTransferFailure("local-image-save", "missing-stdout")
    failure_stage = "ssh-transfer"
    failure_category = "start-failed"
    failure_category = "timeout"
    transfer = run_bounded_subprocess(
        ["tailscale", "ssh", ssh_target, remote_command], timeout=900,
        stdout_limit=MAX_REMOTE_OUTPUT_BYTES, stderr_limit=4096, stdin=save.stdout)
    save.stdout.close()
    output = transfer.stdout
    if transfer.returncode != 0:
      remote_failure = _remote_publish_failure(output)
      if remote_failure is not None:
        raise remote_failure
      code = transfer.returncode
      raise PublishTransferFailure("ssh-transfer", "remote-exit",
          code if type(code) is int and 1 <= code <= 255 else None)
    failure_stage = "local-image-save"
    failure_category = "timeout"
    save_status = save.wait(timeout=30)
    if save_status != 0:
      code = save_status if type(save_status) is int else None
      raise PublishTransferFailure("local-image-save", "command-failed",
          code if type(code) is int and 1 <= code <= 255 else None)
    failure_stage = "publish-response"
    failure_category = "invalid"
    try:
      response = parse_json(output.strip().splitlines()[-1])
    except Exception:
      raise PublishTransferFailure("publish-response", "invalid") from None
    expected_record = {"component": component, "document_type": "decent-keycloak-publish-reference",
        "image_id": image_id, "intent_sha256": intent_sha256, "run_id": run_id,
        "scope": scope, "target": {"tailscale_node_id": target_node_id,
            "dns_name": target_dns, "ip_address": target_ip, "os_account": target_user},
        "target_ref": target_ref, "version": 1}
    failure_category = "mismatch"
    if response != {"ok": True, "image_id": image_id,
        "manifest": manifest_name, "manifest_record": expected_record}:
      raise PublishTransferFailure("publish-response", "mismatch")
    return response
  except BaseException as error:
    for process in (remote, save):
      if process is not None and process.poll() is None:
        process.kill()
        try:
          process.communicate()
        except Exception:
          pass
    if isinstance(error, PublishTransferFailure) or not isinstance(error, Exception):
      raise
    if isinstance(error, subprocess.TimeoutExpired):
      raise PublishTransferFailure(failure_stage, "timeout") from None
    if isinstance(error, OSError):
      raise PublishTransferFailure(failure_stage,
          "transport-failed" if failure_stage == "ssh-transfer" else failure_category) from None
    raise PublishTransferFailure("publish-transfer", "operation-failed") from None
  finally:
    if save is not None and save.poll() is None:
      save.kill()
      save.wait()


def publish_attempt_path(state: dict) -> tuple[str, ...]:
  return (*RUNS, state["run_id"])


def read_publish_attempt(state: dict, intent: dict, intent_sha256: str,
    bundle: dict) -> dict:
  run_id = state["run_id"]
  target = {field: intent["target"][field] for field in (
      "tailscale_node_id", "dns_name", "ip_address", "os_account")}
  expected_images = {}
  for component in ("provider", "rp-fixture"):
    image_id = bundle["records"][component]["image_id"]
    expected_images[component] = {"image_id": image_id,
        "target_ref": f"decent-keycloak:publish-{run_id}-{component}"}
  if intent.get("schema_version") in (6, 7, 8):
    expected_images["caddy"] = {"image_id": intent["caddy_image_id"],
        "target_ref": f"decent-keycloak:publish-{run_id}-caddy"}
  expected = {"version": 1, "run_id": run_id, "intent_sha256": intent_sha256,
      "scope": "local-only", "target": target, "images": expected_images}
  try:
    with open_directory(publish_attempt_path(state)) as directory:
      raw = read_regular("publish-attempt.json", dir_fd=directory, expected_mode=0o600)
    value = parse_json(raw)
    if (type(value) is not dict or canonical_json(value) != raw
        or value.keys() != {"version", "run_id", "intent_sha256", "scope", "target", "images"}
        or value["version"] != 1 or type(value["version"]) is not int
        or value["run_id"] != run_id or value["intent_sha256"] != intent_sha256
        or value["scope"] != "local-only" or value["target"] != target
        or type(value["images"]) is not dict or set(value["images"]) - set(expected_images)):
      raise ValueError
    for component, image_state in value["images"].items():
      common = expected_images[component]
      if (type(image_state) is not dict
          or image_state.get("image_id") != common["image_id"]
          or image_state.get("target_ref") != common["target_ref"]
          or image_state.get("status") not in ("attempted", "verified")):
        raise ValueError
      expected_keys = {"image_id", "target_ref", "status"}
      if image_state["status"] == "attempted" and "diagnostic" in image_state:
        diagnostic = _validated_publish_diagnostic(image_state["diagnostic"])
        if diagnostic != image_state["diagnostic"]:
          raise ValueError
        expected_keys.add("diagnostic")
      if image_state["status"] == "verified":
        expected_keys.add("readback")
        record = {"component": component, "document_type": "decent-keycloak-publish-reference",
            "image_id": common["image_id"], "intent_sha256": intent_sha256,
            "run_id": run_id, "scope": "local-only", "target": target,
            "target_ref": common["target_ref"], "version": 1}
        expected_readback = {"ok": True, "image_id": common["image_id"],
            "manifest": f"{run_id}-{component}.json", "manifest_record": record}
        if ("readback" not in image_state
            or canonical_json(image_state["readback"]) != canonical_json(expected_readback)):
          raise ValueError
      if image_state.keys() != expected_keys:
        raise ValueError
    return value
  except FileNotFoundError:
    return {**expected, "images": {}}
  except (OSError, ValueError, RecursionError):
    raise Rejected("publish state readback conflict") from None


def persist_publish_attempt(state: dict, value: dict, *, create: bool = False) -> None:
  raw = canonical_json(value)
  try:
    with open_directory(publish_attempt_path(state)) as directory:
      if create:
        write_exclusive(directory, "publish-attempt.json", raw)
        if read_regular("publish-attempt.json", dir_fd=directory,
                        expected_mode=0o600) != raw:
          raise Rejected("publish state readback conflict")
      else:
        replace_regular_atomic(directory, "publish-attempt.json", raw)
  except Rejected:
    raise
  except (OSError, ValueError):
    raise Rejected("publish state storage unavailable") from None


def perform_publish(args, state: dict, config: dict | None) -> None:
  """Transfer only the sealed image IDs, recording each non-replayable attempt."""
  if config is None:
    raise Rejected("publish requires --config")
  intent, target, intent_sha256 = publish_target_and_intent(state, config)
  bundle = read_build_bundle(state)
  if bundle is None:
    raise Rejected("publish requires verified same-run build receipts")
  test_receipt = read_test_receipt(state, bundle)
  if test_receipt is None:
    raise Rejected("publish requires verified same-run test receipt")
  validate_persisted_full_intent(state, {
      "baseline_sha256": intent["baseline_sha256"],
      "projection_sha256": intent["projection_sha256"],
      "run_plan_sha256": intent["run_plan_sha256"],
      "baseline_pointer": intent["baseline_pointer"], "target": intent["target"],
      "operations": intent["operations"], "case_ids": intent["case_ids"],
      "assigned_operators": intent["assigned_operators"],
      **({"window": intent["window"]} if "window" in intent else {}),
      **({"planned_remote_operations": intent["planned_remote_operations"]}
         if "planned_remote_operations" in intent else {}),
      **({"remote_operations": intent["remote_operations"]} if "remote_operations" in intent else {}),
      **({"cleanup_operations": intent["cleanup_operations"]} if "cleanup_operations" in intent else {})})
  attempt = read_publish_attempt(state, intent, intent_sha256, bundle)
  images = attempt["images"]
  components = ("provider", "rp-fixture", *(('caddy',) if intent.get("schema_version") in (6, 7, 8) else ()))
  for component in components:
    entry = images.get(component)
    if entry is not None and entry["status"] == "attempted":
      raise Rejected("publish outcome unresolved; replay is blocked")
  created = not images
  transferred = False
  for component in components:
    if component in images:
      continue
    image_id = (intent["caddy_image_id"] if component == "caddy"
                else bundle["records"][component]["image_id"])
    target_ref = f"decent-keycloak:publish-{state['run_id']}-{component}"
    images[component] = {"image_id": image_id, "target_ref": target_ref,
                         "status": "attempted"}
    persist_publish_attempt(state, attempt, create=created)
    created = False
    try:
      response = transfer_publish_image(target, image_id, target_ref,
          intent_sha256=intent_sha256, target_dns=intent["target"]["dns_name"],
          target_user=intent["target"]["os_account"],
          target_node_id=intent["target"]["tailscale_node_id"],
          target_ip=intent["target"]["ip_address"], scope=intent["scope"])
    except Exception as error:
      diagnostic = (error.diagnostic if isinstance(error, PublishTransferFailure)
                    else {"stage": "publish-transfer", "category": "operation-failed"})
      diagnostic = _validated_publish_diagnostic(diagnostic)
      if diagnostic is None:
        diagnostic = {"stage": "publish-transfer", "category": "operation-failed"}
      images[component]["diagnostic"] = diagnostic
      persist_publish_attempt(state, attempt)
      summary = (f"; stage={diagnostic['stage']} category={diagnostic['category']}" +
                 (f" exit_code={diagnostic['exit_code']}" if "exit_code" in diagnostic else ""))
      raise Rejected("publish transfer failed; outcome unresolved" + summary) from None
    expected_record = {"component": component,
        "document_type": "decent-keycloak-publish-reference", "image_id": image_id,
        "intent_sha256": intent_sha256, "run_id": state["run_id"], "scope": intent["scope"],
        "target": {field: intent["target"][field] for field in (
            "tailscale_node_id", "dns_name", "ip_address", "os_account")},
        "target_ref": target_ref, "version": 1}
    expected_response = {"ok": True, "image_id": image_id,
        "manifest": f"{state['run_id']}-{component}.json", "manifest_record": expected_record}
    if canonical_json(response) != canonical_json(expected_response):
      raise Rejected("publish target readback conflict")
    images[component] = {"image_id": image_id, "target_ref": target_ref,
                         "status": "verified", "readback": response}
    persist_publish_attempt(state, attempt)
    transferred = True
  if transferred:
    print("publish verified; target manifest readback recorded for transferred image(s)")
  else:
    print("previously transferred; recorded target manifest readbacks match this run; no transfer or fresh target check performed")


def new_run(args) -> tuple[dict, dict]:
  config_raw = None
  if args.config is not None:
    config, config_raw = load_config_source(args.config, args.profile)
  else:
    profile = args.profile or "dev"
    config = {"version": 1, "profile": profile, "engine": "docker" if profile == "ci" else "podman"}
    config_raw = canonical_json(config)
  if getattr(args, "command", None) == "full":
    return create_run(config, config_raw=config_raw), config
  return create_run(config), config


def authorize(phase: str, args) -> None:
  if phase in LIVE_PHASES or phase == "preflight":
    if not args.allow_live:
      raise Rejected(f"{phase} requires --allow-live on this invocation")
    # Optional legacy audit fields are not approval and do not grant scope.
    reference = getattr(args, "approval_ref", None)
    digest = getattr(args, "approval_sha256", None)
    if ((reference is not None or digest is not None)
        and ((reference is None) != (digest is None) or not reference
             or re.fullmatch(r"[0-9a-fA-F]{64}", digest or "") is None)):
      raise Rejected(f"{phase} has invalid optional legacy audit metadata")
  if phase == "promote" and not args.allow_publish:
    raise Rejected("promote requires --allow-publish on this invocation")


def require_live_invocation_authorization(phase: str, args) -> None:
  if args is None or not getattr(args, "allow_live", False):
    raise Rejected(f"{phase} requires --allow-live on this invocation")
  authorize(phase, args)


def next_phase(state: dict) -> str | None:
  plan = PLANS[state["profile"]]
  completed = phase_completion(state)
  pending = plan[len(completed):]
  return pending[0] if pending else None


def phase_completion(state: dict) -> list[str]:
  completed = list(state["completed"])
  if state["profile"] not in LOCAL_PROFILES:
    return completed
  bundle = read_build_bundle(state)
  if bundle is None:
    return completed
  completed.append("build")
  if read_test_receipt(state, bundle) is not None:
    completed.append("test")
  return completed


def guard_phase(phase: str, state: dict, config: dict | None) -> None:
  profile = state["profile"]
  if phase == "verify readiness":
    if profile != "readiness":
      raise Rejected("verify readiness requires a readiness run")
    # This is a read-only probe scoped by the sealed run-intent in public dispatch;
    # it does not depend on the unsupported deploy/configure phase cursor.
    return
  if phase == "promote":
    return
  if phase == "teardown":
    # Cleanup is unavailable until scope binds exact resource IDs and a remote
    # observer can prove ownership/absence; phase history is not authority.
    raise Rejected("teardown requires exact run-owned deployment readback")
  elif phase == "publish":
    if profile not in LIVE_PROFILES:
      raise Rejected("publish requires a readiness or qualification run")
  elif phase == "deploy":
    if profile not in LIVE_PROFILES:
      raise Rejected("deploy requires a readiness or qualification run")
    if config is None:
      raise Rejected("deploy requires --config")
  elif phase == "preflight":
    # Preflight is read-only, so it may be repeated at any lifecycle point.
    pass
  else:
    if phase not in PLANS[profile]:
      raise Rejected("phase is not supported by run profile")
    completed = phase_completion(state)
    expected = next_phase(state)
    if expected != phase and phase not in completed:
      raise Rejected(f"invalid phase order; next phase is {expected or 'none'}")

  if phase == "preflight" and profile in LIVE_PROFILES:
    validate_sealed_preflight_scope(state, config)
    remote = (config or {}).get("remote", {})
    config_version = (config or {}).get("version")
    required = {"target_user", "target_dns_name", "target_ip", "proxy_ip",
                "public_origin", "rp_public_origin"}
    if config_version in (3, 4):
      required |= {"assetlinks_origin", "assetlinks_sha256"}
    if config_version == 4:
      required.add("assetlinks_dependency")
    topology = remote.get("proxy_topology")
    invalid_topology = required <= remote.keys() and (
        (config_version == 1 and remote["target_ip"] == remote["proxy_ip"])
        or (config_version in (2, 3, 4) and topology == "same-host"
            and remote["target_ip"] != remote["proxy_ip"])
        or (config_version in (2, 3, 4) and topology == "separate-host"
            and remote["target_ip"] == remote["proxy_ip"]))
    if (not required <= remote.keys() or remote.get("route_attested") is not True
        or invalid_topology
        or urlsplit(remote["public_origin"]).hostname.endswith(".invalid")):
      raise Rejected("preflight requires matching operator inputs and route-attestation acknowledgement")


TAILSCALE_IPV4_NETWORK = ipaddress.ip_network("100.64.0.0/10")


def require_tailnet_proxy_ip(value: str | None) -> str:
  """Return a canonical Tailscale IPv4 or reject before any v3 probe."""
  try:
    address = ipaddress.IPv4Address(value)
  except (ipaddress.AddressValueError, TypeError):
    raise Rejected("v3 probes require the configured tailnet proxy IPv4") from None
  if str(address) != value or address not in TAILSCALE_IPV4_NETWORK:
    raise Rejected("v3 probes require the configured tailnet proxy IPv4")
  return str(address)


class ReadinessDiscoveryAdapter:
  """Probe origins, optionally pinning v3 traffic to the configured tailnet proxy."""
  def __init__(self, proxy_ip: str | None = None):
    self.proxy_ip = proxy_ip

  def check_tls(self, origin: str) -> None:
    parsed = urlsplit(origin)
    context = ssl.create_default_context()
    connect_host = self.proxy_ip or parsed.hostname
    with socket.create_connection((connect_host, parsed.port or 443), timeout=10) as raw:
      with context.wrap_socket(raw, server_hostname=parsed.hostname):
        pass

  def fetch(self, url: str) -> tuple[int, bytes]:
    if self.proxy_ip is not None:
      return self._fetch_pinned(url)

    import urllib.error
    import urllib.request

    class NoRedirect(urllib.request.HTTPRedirectHandler):
      def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

    opener = urllib.request.build_opener(NoRedirect)
    try:
      with opener.open(url, timeout=10) as response:
        return response.status, response.read(MAX_REMOTE_OUTPUT_BYTES + 1)
    except urllib.error.HTTPError as response:
      return response.code, b""

  def _fetch_pinned(self, url: str) -> tuple[int, bytes]:
    import http.client

    parsed = urlsplit(url)
    host = parsed.hostname
    if (parsed.scheme != "https" or not host
        or parsed.username is not None or parsed.password is not None
        or parsed.fragment):
      raise ValueError("pinned readiness fetch requires an HTTPS URL")

    class PinnedHTTPSConnection(http.client.HTTPSConnection):
      def __init__(self, host: str, port: int, connect_ip: str):
        self._ssl_context = ssl.create_default_context()
        self._connect_ip = connect_ip
        super().__init__(host, port=port, timeout=10, context=self._ssl_context)

      def connect(self) -> None:
        raw = socket.create_connection((self._connect_ip, self.port),
                                       timeout=self.timeout)
        try:
          self.sock = self._ssl_context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
          raw.close()
          raise

    path = parsed.path or "/"
    if parsed.query:
      path += "?" + parsed.query
    connection = PinnedHTTPSConnection(host, parsed.port or 443,
                                        self.proxy_ip)
    try:
      connection.request("GET", path, headers={"Connection": "close"})
      response = connection.getresponse()
      return response.status, response.read(MAX_REMOTE_OUTPUT_BYTES + 1)
    finally:
      connection.close()


def verify_readiness_discovery(public_origin: str, adapter=None,
                              runtime_version: int = 1, *, realm: str | None = None,
                              args=None, proxy_ip: str | None = None,
                              phase: str = "verify readiness") -> None:
  """Require the configured service origin to serve its exact Keycloak issuer."""
  require_live_invocation_authorization(phase, args)
  if (type(public_origin) is not str or len(public_origin) > 267
      or public_origin.endswith("/") or type(runtime_version) is not int
      or runtime_version not in (1, 2, 3, 4)):
    raise Rejected("verify readiness requires an operator-provided service origin")
  try:
    parsed = urlsplit(public_origin)
  except ValueError:
    raise Rejected("verify readiness requires an operator-provided service origin") from None
  if ".invalid" in (parsed.hostname or ""):
    raise Rejected("verify readiness requires an operator-provided service origin")
  if (parsed.scheme != "https" or not parsed.netloc or parsed.username is not None
      or parsed.password is not None or parsed.path or parsed.query or parsed.fragment
      or (runtime_version in (3, 4) and parsed.netloc != f"{parsed.hostname}:8443")):
    raise Rejected("verify readiness requires an operator-provided service origin")
  if runtime_version in (3, 4):
    if type(realm) is not str or re.fullmatch(r"r-[0-9a-f]{32}", realm) is None:
      raise Rejected("verify readiness requires the run-scoped realm")
    proxy_ip = require_tailnet_proxy_ip(proxy_ip)
    issuer = public_origin + "/realms/" + realm
  else:
    issuer = public_origin + "/keycloak/realms/master"
  url = issuer + "/.well-known/openid-configuration"
  if adapter is None:
    adapter = ReadinessDiscoveryAdapter(proxy_ip=proxy_ip if runtime_version in (3, 4) else None)
  elif (runtime_version in (3, 4) and isinstance(adapter, ReadinessDiscoveryAdapter)
        and adapter.proxy_ip != proxy_ip):
    raise Rejected("v3 readiness adapter must be pinned to the configured tailnet proxy IPv4")
  last_error = "readiness OIDC discovery unavailable"
  for attempt in range(READINESS_DISCOVERY_ATTEMPTS):
    try:
      status, body = adapter.fetch(url)
    except (OSError, TimeoutError, UnicodeError, ValueError, TypeError, RecursionError):
      last_error = "readiness OIDC discovery unavailable"
    else:
      if type(status) is not int:
        raise Rejected("readiness OIDC discovery response is invalid")
      if 300 <= status < 400:
        raise Rejected("readiness OIDC discovery redirect rejected")
      if status != 200:
        last_error = "readiness OIDC discovery HTTP failure"
      else:
        if type(body) is not bytes or len(body) > MAX_REMOTE_OUTPUT_BYTES:
          raise Rejected("readiness OIDC discovery response is invalid")
        try:
          document = parse_json(body)
        except (UnicodeError, ValueError, TypeError, RecursionError):
          last_error = "readiness OIDC discovery unavailable"
        else:
          if type(document) is not dict or document.get("issuer") != issuer:
            raise Rejected("readiness OIDC discovery issuer mismatch")
          return
    if attempt + 1 < READINESS_DISCOVERY_ATTEMPTS:
      time.sleep(READINESS_DISCOVERY_INTERVAL_SECONDS)
  raise Rejected(last_error)


def verify_readiness_service_tls(origin: str, adapter=None, *, args=None,
                                 proxy_ip: str | None = None,
                                 phase: str = "preflight") -> None:
  """Verify service-origin TLS without requesting a Keycloak route."""
  require_live_invocation_authorization(phase, args)
  try:
    parsed = urlsplit(origin)
  except (TypeError, ValueError):
    raise Rejected("preflight requires the v3 service HTTPS origin") from None
  if (type(origin) is not str or len(origin) > 267
      or parsed.scheme != "https" or not parsed.hostname
      or parsed.netloc != f"{parsed.hostname}:8443"
      or parsed.username is not None or parsed.password is not None
      or parsed.path or parsed.query or parsed.fragment
      or ".invalid" in parsed.hostname):
    raise Rejected("preflight requires the v3 service HTTPS origin")
  proxy_ip = require_tailnet_proxy_ip(proxy_ip)
  if adapter is None:
    adapter = ReadinessDiscoveryAdapter(proxy_ip=proxy_ip)
  elif (isinstance(adapter, ReadinessDiscoveryAdapter)
        and adapter.proxy_ip != proxy_ip):
    raise Rejected("v3 readiness adapter must be pinned to the configured tailnet proxy IPv4")
  try:
    adapter.check_tls(origin)
  except (OSError, TimeoutError, UnicodeError, ValueError, TypeError):
    raise Rejected("preflight service TLS unavailable") from None


def verify_readiness_assetlinks(origin: str, expected_sha256: str,
                                adapter=None, *, args=None,
                                proxy_ip: str | None = None,
                                phase: str = "verify readiness") -> None:
  """Require exact redirect-free bytes at the canonical HTTPS association route."""
  require_live_invocation_authorization(phase, args)
  if (type(origin) is not str or len(origin) > 267 or origin.endswith("/")
      or type(expected_sha256) is not str
      or re.fullmatch(r"[a-f0-9]{64}", expected_sha256) is None):
    raise Rejected("verify readiness requires an Asset Links origin and SHA-256")
  try:
    parsed = urlsplit(origin)
  except ValueError:
    raise Rejected("verify readiness requires standard-port HTTPS Asset Links origin") from None
  if (parsed.scheme != "https" or not parsed.hostname or parsed.netloc != parsed.hostname
      or parsed.username is not None or parsed.password is not None
      or parsed.path or parsed.query or parsed.fragment
      or ".invalid" in parsed.hostname):
    raise Rejected("verify readiness requires standard-port HTTPS Asset Links origin")
  proxy_ip = require_tailnet_proxy_ip(proxy_ip)
  if adapter is None:
    adapter = ReadinessDiscoveryAdapter(proxy_ip=proxy_ip)
  elif (isinstance(adapter, ReadinessDiscoveryAdapter)
        and adapter.proxy_ip != proxy_ip):
    raise Rejected("v3 readiness adapter must be pinned to the configured tailnet proxy IPv4")
  url = origin + "/.well-known/assetlinks.json"
  last_error = "readiness Asset Links unavailable"
  for attempt in range(READINESS_DISCOVERY_ATTEMPTS):
    try:
      status, body = adapter.fetch(url)
    except (OSError, TimeoutError, UnicodeError, ValueError, TypeError, RecursionError):
      last_error = "readiness Asset Links unavailable"
    else:
      if type(status) is not int:
        raise Rejected("readiness Asset Links response is invalid")
      if 300 <= status < 400:
        raise Rejected("readiness Asset Links redirect rejected")
      if status != 200:
        last_error = "readiness Asset Links HTTP failure"
      else:
        if type(body) is not bytes or len(body) > MAX_REMOTE_OUTPUT_BYTES:
          raise Rejected("readiness Asset Links response is invalid")
        if sha256(body).hexdigest() != expected_sha256:
          raise Rejected("readiness Asset Links byte hash mismatch")
        return
    if attempt + 1 < READINESS_DISCOVERY_ATTEMPTS:
      time.sleep(READINESS_DISCOVERY_INTERVAL_SECONDS)
  raise Rejected(last_error)


def verify_readiness_denials(service_origin: str, association_origin: str,
                             adapter=None, *, args=None,
                             proxy_ip: str | None = None,
                             phase: str = "verify readiness",
                             include_service_origin: bool = True) -> None:
  """Require non-contract ingress paths to be rejected by available routes."""
  require_live_invocation_authorization(phase, args)
  proxy_ip = require_tailnet_proxy_ip(proxy_ip)
  if adapter is None:
    adapter = ReadinessDiscoveryAdapter(proxy_ip=proxy_ip)
  elif (isinstance(adapter, ReadinessDiscoveryAdapter)
        and adapter.proxy_ip != proxy_ip):
    raise Rejected("v3 readiness adapter must be pinned to the configured tailnet proxy IPv4")
  probes = []
  if include_service_origin:
    probes.append((service_origin, ("/admin/", "/realms/master",
                                   "/realms/master/.well-known/openid-configuration",
                                   "/health", "/metrics")))
  probes.append((association_origin, ("/admin/", "/.well-known/assetlinks.json/extra",
                                      "/health", "/metrics")))
  for origin, paths in probes:
    for path in paths:
      try:
        status, body = adapter.fetch(origin + path)
      except (OSError, TimeoutError, UnicodeError, ValueError, TypeError,
              RecursionError):
        raise Rejected("readiness public denial probe unavailable") from None
      if (type(status) is not int or type(body) is not bytes
          or len(body) > MAX_REMOTE_OUTPUT_BYTES):
        raise Rejected("readiness public denial response is invalid")
      if 300 <= status < 400:
        raise Rejected("readiness public denial redirect rejected")
      if status != 404:
        raise Rejected("readiness public route is not denied")


def verify_readiness_origins(remote: dict, runtime_version: int, adapter=None, *,
                             args=None, phase: str = "verify readiness",
                             realm: str | None = None) -> None:
  """Check preflight TLS or post-config run-scoped v3 routes and Asset Links."""
  require_live_invocation_authorization(phase, args)
  if (type(remote) is not dict or type(runtime_version) is not int
      or runtime_version not in (1, 2, 3, 4)):
    raise Rejected("readiness requires a valid runtime configuration")
  service_origin = remote.get("public_origin")
  if type(service_origin) is not str:
    raise Rejected("readiness requires a service origin")
  if runtime_version not in (3, 4):
    if phase != "preflight":
      verify_readiness_discovery(service_origin, adapter,
                                 runtime_version=runtime_version, args=args,
                                 phase=phase)
    return
  if runtime_version == 4 and remote.get("assetlinks_dependency") != {
      "owner": "host-tailscale-serve", "mode": "persistent-read-only",
      "run_owned_caddy": "forbidden"}:
    raise Rejected("readiness requires the pinned host Serve dependency")
  association_origin = remote.get("assetlinks_origin")
  assetlinks_sha256 = remote.get("assetlinks_sha256")
  if type(association_origin) is not str or type(assetlinks_sha256) is not str:
    raise Rejected("readiness requires an Asset Links origin and SHA-256")
  if remote.get("rp_public_origin") != service_origin:
    raise Rejected("readiness service origin mismatch")
  try:
    service = urlsplit(service_origin)
    association = urlsplit(association_origin)
  except ValueError:
    raise Rejected("readiness origin/port binding mismatch") from None
  if (service.scheme != "https" or service.netloc != f"{service.hostname}:8443"
      or association.scheme != "https" or association.netloc != association.hostname
      or association.hostname != service.hostname):
    raise Rejected("readiness origin/port binding mismatch")
  proxy_ip = require_tailnet_proxy_ip(remote.get("proxy_ip"))
  if adapter is None:
    adapter = ReadinessDiscoveryAdapter(proxy_ip=proxy_ip)
  elif (isinstance(adapter, ReadinessDiscoveryAdapter)
        and adapter.proxy_ip != proxy_ip):
    raise Rejected("v3 readiness adapter must be pinned to the configured tailnet proxy IPv4")
  if phase == "preflight":
    if runtime_version == 4:
      verify_readiness_assetlinks(association_origin, assetlinks_sha256, adapter,
                                  args=args, proxy_ip=proxy_ip, phase=phase)
      verify_readiness_denials(
          service_origin, association_origin, adapter, args=args,
          proxy_ip=proxy_ip, phase=phase,
          include_service_origin=phase != "preflight")
    return
  if phase == "verify readiness":
    verify_readiness_discovery(service_origin, adapter, runtime_version=runtime_version,
                               realm=realm, args=args, proxy_ip=proxy_ip,
                               phase=phase)
    verify_readiness_assetlinks(association_origin, assetlinks_sha256, adapter,
                                args=args, proxy_ip=proxy_ip, phase=phase)
    verify_readiness_denials(service_origin, association_origin, adapter,
                             args=args, proxy_ip=proxy_ip, phase=phase)
    return
  raise Rejected("unsupported v3 readiness probe phase")


def _readiness_failure_category(error: Exception) -> str:
  """Project a readiness exception into a fixed, non-sensitive category."""
  if type(error).__name__ == "LifecycleRejected":
    return "deployed-state-unresolved"
  if type(error).__name__ == "RemoteOperationRejected":
    return "adapter-operation-failed"
  if isinstance(error, TimeoutError):
    return "timeout"
  if isinstance(error, OSError):
    return "transport-failed"
  if isinstance(error, (ValueError, TypeError, KeyError, RecursionError)):
    return "invalid-response"
  return "operation-failed"


def _readiness_failure_diagnostic(adapter):
  """Keep only the helper's strict readiness substep and bounded facts."""
  from scripts import issue74_admin_rest
  value = getattr(adapter, "last_diagnostic", None)
  projected = issue74_admin_rest.validate_readiness_login_failure(value)
  if projected is None:
    return None
  diagnostic = {"stage": projected["stage"], "step": projected["step"],
                "category": projected["category"]}
  if "status" in projected:
    diagnostic["http_status"] = projected["status"]
  if "facts" in projected:
    diagnostic["facts"] = dict(projected["facts"])
  return diagnostic


def _persist_readiness_failure(state: dict, intent_raw: bytes,
                               step: str, error: Exception,
                               diagnostic: dict | None = None) -> None:
  allowed_steps = {
      "ownership-record-read", "ownership-record-validation",
      "network-readback", "deploy-plan-readback", "deployed-state-readback",
      "origin-verification", "rp-login", "login-result-validation",
      "readiness-record-persist",
  }
  if step not in allowed_steps:
    step = "readiness-verification"
  receipt = {"document_type": "keycloakctl-readiness-failure",
      "schema_version": 2, "run_id": state["run_id"],
      "intent_sha256": sha256(intent_raw).hexdigest(), "step": step,
      "category": _readiness_failure_category(error)}
  if diagnostic is not None:
    receipt["diagnostic"] = diagnostic
  raw = canonical_json(receipt)
  with open_directory((*RUNS, state["run_id"])) as directory:
    try:
      write_exclusive(directory, "readiness-failure.json", raw)
    except FileExistsError:
      if read_regular("readiness-failure.json", dir_fd=directory,
                      expected_mode=0o600) != raw:
        raise Rejected("readiness failure record conflict") from None
    if read_regular("readiness-failure.json", dir_fd=directory,
                    expected_mode=0o600) != raw:
      raise Rejected("readiness failure record readback conflict")


def perform_readiness_verification(args, state: dict, config: dict, adapter) -> dict:
  """Exercise the owned RP route, but keep unadopted denial policies inconclusive."""
  require_live_invocation_authorization("verify readiness", args)
  from scripts import issue74_deployment_record
  from scripts import issue74_deploy_plan
  from scripts import issue74_target_lifecycle
  intent, _target, _digest = publish_target_and_intent(
      state, config, operation="verify-readiness")
  if intent.get("schema_version") not in (6, 7, 8):
    raise Rejected("verify readiness requires a schema-v6/v7/v8 run-intent")
  failure_step = "ownership-record-read"
  try:
    with open_directory((*RUNS, state["run_id"])) as directory:
      intent_raw = read_regular("run-intent.json", dir_fd=directory,
                                expected_mode=0o600)
      try:
        read_regular("readiness-record.json", dir_fd=directory,
                     expected_mode=0o600)
      except FileNotFoundError:
        pass
      else:
        raise Rejected("readiness record already exists for this run")
      try:
        read_regular("readiness-failure.json", dir_fd=directory,
                     expected_mode=0o600)
      except FileNotFoundError:
        pass
      else:
        raise Rejected("readiness failure record already exists for this run")
    record = adapter.read_ownership_record(state["run_id"])
    if record is None:
      raise ValueError
    failure_step = "ownership-record-validation"
    issue74_deployment_record.validate_record(record, state["run_id"], intent_raw)
    failure_step = "network-readback"
    network = adapter.read_resource_by_locator(
        "network", f"issue74-{state['run_id']}")
    if type(network) is not dict or type(network.get("id")) is not str:
      raise ValueError
    failure_step = "deploy-plan-readback"
    config_raw = getattr(args, "config_raw", None) or canonical_json(config)
    plan = issue74_deploy_plan.read_plan(
        state["run_id"], intent_raw, config_raw, root=ROOT)
    failure_step = "deployed-state-readback"
    deployed = issue74_target_lifecycle.deployed_from_journal(
        intent, plan, state["run_id"], intent_raw, adapter)
    remote = config.get("remote")
    if type(remote) is not dict:
      raise ValueError
    origin = remote.get("public_origin")
    failure_step = "origin-verification"
    verify_readiness_origins(remote, config.get("version", 1), args=args,
                             phase="verify readiness",
                             realm="r-" + state["run_id"]
                             if config.get("version") in (3, 4) else None)
    issuer_path = ("/realms/r-" if config.get("version") in (3, 4)
                   else "/keycloak/realms/r-")
    failure_step = "rp-login"
    result = adapter.run_readiness_login(public_origin=origin,
        issuer=origin + issuer_path + state["run_id"],
        client_id="c-" + state["run_id"])
    failure_step = "login-result-validation"
    if result != {"status": "authenticated"}:
      raise ValueError
    failure_step = "host-serve-readback"
    issue74_target_lifecycle._verify_host_serve_dependency(intent, adapter)
    readiness_record = {
        "document_type": "keycloakctl-readiness-only",
        "schema_version": 1, "run_id": state["run_id"],
        "intent_sha256": sha256(intent_raw).hexdigest(),
        "deployment_record_sha256": sha256(canonical_json(record)).hexdigest(),
        "qualification_eligible": False, "login_flow": "pass",
        "public_admin_denial": "pass",
        "public_management_denial": "pass", "overall": "pass"}
    raw = canonical_json(readiness_record)
    failure_step = "readiness-record-persist"
    with open_directory((*RUNS, state["run_id"])) as directory:
      try:
        write_exclusive(directory, "readiness-record.json", raw)
      except FileExistsError:
        if read_regular("readiness-record.json", dir_fd=directory,
                        expected_mode=0o600) != raw:
          raise ValueError
      if read_regular("readiness-record.json", dir_fd=directory,
                      expected_mode=0o600) != raw:
        raise ValueError
    return readiness_record
  except Rejected:
    raise
  except Exception as error:
    try:
      _persist_readiness_failure(state, intent_raw, failure_step, error,
          diagnostic=_readiness_failure_diagnostic(adapter)
          if failure_step == "rp-login" else None)
    except Exception:
      pass
    raise Rejected("readiness remains inconclusive; deployment readback or flow failed") from None


def record_qualification_evidence(args) -> None:
  """Ingest caller-supplied local observations; this does not execute cases."""
  from scripts import keycloakctl_evidence

  if re.fullmatch(r"[0-9a-f]{32}", args.run_id) is None:
    raise Rejected("invalid run ID")
  state = read_run(args.run_id)
  if state["profile"] != "qualification":
    raise Rejected("qualification evidence requires a qualification run")
  try:
    input_raw = read_bounded_regular(args.checkpoint, 65536)
    document = parse_json(input_raw)
    projection_raw = read_bounded_regular(
        ROOT / "config/keycloakctl/issue66-case-projection.json", 65536)
    with open_directory((*RUNS, args.run_id)) as directory:
      intent_raw = read_regular("run-intent.json", dir_fd=directory,
                                expected_mode=0o600)
      marker_raw = read_regular("full-seal-marker.json", dir_fd=directory,
                                expected_mode=0o600)
    intent = parse_json(intent_raw)
    intent_digest = sha256(intent_raw).hexdigest()
    marker = parse_json(marker_raw)
    if (type(intent) is not dict
        or canonical_json(intent) != intent_raw
        or intent.get("document_type") != "keycloakctl-local-run-intent"
        or type(intent.get("schema_version")) is not int
        or intent.get("schema_version") not in (1, 2, 3, 4, 5)
        or intent.get("run_id") != args.run_id
        or intent.get("profile") != "qualification"
        or re.fullmatch(r"[0-9a-f]{64}", intent.get("source_manifest_sha256", "")) is None
        or intent.get("projection_sha256") != sha256(projection_raw).hexdigest()):
      raise ValueError
    expected_marker = canonical_json({
        "version": 1, "run_id": args.run_id,
        "intent_sha256": intent_digest,
        "source_manifest_sha256": intent["source_manifest_sha256"],
    })
    if marker_raw != expected_marker or marker != parse_json(expected_marker):
      raise ValueError
    receipt = keycloakctl_evidence.validate_qualification_observations(
        document, run_id=args.run_id, run_intent_sha256=intent_digest,
        projection_raw=projection_raw)
    receipt_raw = canonical_json(receipt)
    diagnostic = receipt["document_type"] == "keycloakctl-qualification-diagnostic"
    filename = "qualification-diagnostic.json" if diagnostic else "qualification-receipt.json"
    other_filename = "qualification-receipt.json" if diagnostic else "qualification-diagnostic.json"
    claim_name = "qualification-outcome-claim.json"
    claim_raw = canonical_json({
        "version": 1,
        "run_id": args.run_id,
        "document_type": receipt["document_type"],
        "sha256": sha256(receipt_raw).hexdigest(),
    })
    with open_directory((*RUNS, args.run_id)) as directory:
      try:
        read_regular(other_filename, dir_fd=directory, max_bytes=65536,
                     expected_mode=0o600)
      except FileNotFoundError:
        pass
      else:
        raise Rejected("qualification outcome conflicts with existing record")
      try:
        write_exclusive(directory, claim_name, claim_raw)
      except FileExistsError:
        existing_claim = read_regular(claim_name, dir_fd=directory,
                                      max_bytes=1024, expected_mode=0o600)
        if existing_claim != claim_raw:
          raise Rejected("qualification outcome already claimed") from None
        try:
          existing_output = read_regular(filename, dir_fd=directory,
                                         max_bytes=65536, expected_mode=0o600)
        except FileNotFoundError:
          existing_output = None
        if existing_output is not None:
          if existing_output != receipt_raw:
            raise Rejected("qualification evidence readback conflict")
          message = ("qualification diagnostic already exists" if diagnostic
                     else "qualification receipt already exists")
          raise Rejected(message)
      if read_regular(claim_name, dir_fd=directory, max_bytes=1024,
                      expected_mode=0o600) != claim_raw:
        raise Rejected("qualification outcome claim readback conflict")
      try:
        write_exclusive(directory, filename, receipt_raw)
      except FileExistsError:
        existing_output = read_regular(filename, dir_fd=directory,
                                       max_bytes=65536, expected_mode=0o600)
        if existing_output != receipt_raw:
          raise Rejected("qualification evidence readback conflict") from None
      if read_regular(filename, dir_fd=directory,
                      max_bytes=65536, expected_mode=0o600) != receipt_raw:
        raise Rejected("qualification evidence readback conflict")
  except Rejected:
    raise
  except ValueError:
    raise Rejected("invalid qualification evidence or run-intent binding") from None
  except (OSError, KeyError, TypeError, RecursionError):
    raise Rejected("invalid qualification evidence or run-intent binding") from None
  if diagnostic:
    print("qualification diagnostic recorded; non_qualifying")
  else:
    print("qualification evidence recorded; result non_qualifying")


def attempt_phase(phase: str, state: dict, config: dict | None, args=None) -> None:
  if phase == "preflight" and state.get("profile") in LIVE_PROFILES:
    if not getattr(args, "allow_live", False):
      raise Rejected("preflight requires --allow-live on this invocation")
    authorize(phase, args)
  guard_phase(phase, state, config)
  if phase == "verify readiness":
    raise Rejected("verify readiness must use the authorized CLI dispatcher")
  if phase == "deploy":
    if args is None:
      raise Rejected("deploy requires --config")
    adapter = issue74_target_adapter(args, phase, state, config)
    deployed = dispatch_issue74_target_operation(phase, state, config or {}, args, adapter)
    print(f"deploy operation completed; journal state: {deployed['journal']['state']}")
    return
  if phase == "preflight":
    if state["profile"] in LOCAL_PROFILES:
      perform_local_preflight(config, state["profile"])
    else:
      if config is None:
        raise Rejected("preflight requires --config")
      baseline_raw, projection_raw = preflight_artifact_bytes(args, config)
      perform_preflight(config, baseline_raw, args=args)
      tls_status = ("TLS source metadata was verified; "
                    if config.get("version") in (3, 4) else "")
      print(
          "preflight partial checks passed; fixed-port availability is only a snapshot; "
          + tls_status
          + "proxy internals, Android App Links state, RP login, "
          "and admin/management denial remain unverified")
    if state["profile"] in LOCAL_PROFILES:
      print("preflight passed")
    return
  raise Unavailable(f"{phase} unavailable in the offline foundation")


def preflight_artifact_bytes(args, config: dict) -> tuple[bytes, bytes]:
  """Capture required baseline/projection bytes, then validate their binding."""
  baseline_path = getattr(args, "baseline", None)
  projection_path = getattr(args, "projection", None)
  if not baseline_path or not projection_path:
    raise Rejected("preflight requires --baseline and --projection")
  try:
    baseline_raw = read_restricted_baseline(baseline_path)
    projection_raw = read_bounded_regular(projection_path, 65536)
    config_raw = canonical_json(config) if getattr(args, "config_raw", None) is None else args.config_raw
    # The same validator used by full binds both route fields and exact config
    # bytes before preflight checks the required target IP or invokes probes.
    validate_artifact_bytes(baseline_raw, projection_raw, config_raw)
    baseline = parse_json(baseline_raw)
    remote = config.get("remote", {})
    target = baseline["target"]
    if (remote.get("target_dns_name") != target["dns_name"]
        or remote.get("target_user") != target["os_account"]
        or type(target.get("ip_address")) is not str
        or remote.get("target_ip") != target["ip_address"]):
      raise Rejected("preflight target does not match pinned baseline")
    return baseline_raw, projection_raw
  except Rejected:
    raise
  except (OSError, UnicodeError, ValueError, TypeError, KeyError, RecursionError):
    raise Rejected("invalid artifacts or bindings") from None


def validate_free_tailnet_ports(output: bytes, target_ip: str) -> None:
  """Reject target or wildcard listeners on the two fixed tailnet ports."""
  try:
    text = output.decode("utf-8", errors="strict")
    target = ipaddress.ip_address(target_ip)
  except (UnicodeError, ValueError, TypeError):
    raise Rejected("preflight invalid port response") from None

  fixed_ports = {"18080", "18081"}
  for line in text.splitlines():
    if not line:
      continue
    fields = line.split()
    if len(fields) != 5 or fields[0] != "LISTEN":
      raise Rejected("preflight invalid port response")
    local = fields[3]
    address, separator, port = local.rpartition(":")
    if not separator or not port.isascii() or not port.isdecimal():
      raise Rejected("preflight invalid port response")
    if port not in fixed_ports:
      continue
    if address.startswith("[") and address.endswith("]"):
      address = address[1:-1]
    if address == "*":
      raise Rejected("preflight fixed port unavailable")
    try:
      listener = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
      raise Rejected("preflight invalid port response") from None
    if listener.is_unspecified or listener == target:
      raise Rejected("preflight fixed port unavailable")


def tailscale_status_contains_ip(status: dict, expected_ip: str) -> bool:
  """Check that an address belongs to the target's current tailnet view."""
  if type(status) is not dict:
    return False
  nodes = [status.get("Self")]
  peers = status.get("Peer")
  if type(peers) is dict:
    nodes.extend(peers.values())
  for node in nodes:
    if type(node) is not dict:
      continue
    addresses = node.get("TailscaleIPs")
    if type(addresses) is list and expected_ip in addresses:
      return True
  return False


def preflight_tls_check_command(baseline: dict) -> str:
  """Build a read-only remote check for owner-pinned TLS file metadata."""
  try:
    tls = baseline["caddy_policy"]["tls"]
    payload = {
        "node_id": baseline["target"]["tailscale_node_id"],
        "dns_name": baseline["target"]["dns_name"],
        "ip_address": baseline["target"]["ip_address"],
        "tls": tls,
    }
    if (type(tls) is not dict
        or set(tls) != {"source", "certificate_ref", "private_key_ref",
                        "directory_mode", "private_key_mode", "mount_mode"}
        or tls.get("source") != "tailscale-issued-https"
        or tls.get("directory_mode") != "0700"
        or tls.get("private_key_mode") != "0600"
        or tls.get("mount_mode") != "read-only"):
      raise ValueError
    for field in ("certificate_ref", "private_key_ref"):
      ref = tls.get(field)
      if (type(ref) is not str or ref.startswith("/")
          or any(part in ("", ".", "..") for part in ref.split("/"))
          or re.fullmatch(r"[A-Za-z0-9._/-]+", ref) is None):
        raise ValueError
    if tls["certificate_ref"] == tls["private_key_ref"]:
      raise ValueError
  except (KeyError, TypeError, ValueError):
    raise Rejected("preflight TLS policy is invalid") from None
  script = r'''import ipaddress,json,os,stat,subprocess,sys
p=json.loads(sys.argv[1]); t=p["tls"]
status=json.loads(subprocess.run(["tailscale","status","--json"],check=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10).stdout)
s=status.get("Self") or {}; ips=s.get("TailscaleIPs")
if (s.get("ID")!=p["node_id"] or s.get("DNSName","").rstrip(".").lower()!=p["dns_name"].rstrip(".").lower() or type(ips) is not list or p["ip_address"] not in ips): raise SystemExit(2)
home=os.environ.get("HOME")
if type(home) is not str or not os.path.isabs(home): raise SystemExit(3)
def check(ref,mode=None):
  fd=os.open(home,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
  try:
    if os.fstat(fd).st_uid!=os.geteuid(): raise RuntimeError()
    parts=ref.split("/")
    for part in parts[:-1]:
      child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
      if os.fstat(child).st_uid!=os.geteuid(): os.close(child); raise RuntimeError()
      os.close(fd); fd=child
    if stat.S_IMODE(os.fstat(fd).st_mode)!=int(t["directory_mode"],8): raise RuntimeError()
    f=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
    try:
      i=os.fstat(f)
      if not stat.S_ISREG(i.st_mode) or i.st_uid!=os.geteuid() or (mode is not None and stat.S_IMODE(i.st_mode)!=int(mode,8)): raise RuntimeError()
    finally: os.close(f)
  finally: os.close(fd)
check(t["certificate_ref"])
check(t["private_key_ref"],t["private_key_mode"])
print(json.dumps({"verified":True},separators=(",",":")))
'''
  return shlex.join(["python3", "-c", script,
                     json.dumps(payload, sort_keys=True, separators=(",", ":"))])


def validate_tailscale_serve_status(raw: bytes, dns_name: str) -> None:
  """Require one exact, tailnet-only Asset Links handler and no Funnel."""
  if (type(raw) is not bytes or len(raw) > MAX_REMOTE_OUTPUT_BYTES
      or type(dns_name) is not str):
    raise Rejected("preflight Serve status is invalid")
  hostname = dns_name.rstrip(".").lower()
  if re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", hostname) is None:
    raise Rejected("preflight Serve status is invalid")
  try:
    status = parse_json(raw)
  except (UnicodeError, ValueError, RecursionError):
    raise Rejected("preflight Serve status is invalid") from None
  endpoint = hostname + ":443"
  web = status.get("Web") if type(status) is dict else None
  endpoint_config = web.get(endpoint) if type(web) is dict else None
  handlers = (endpoint_config.get("Handlers")
              if type(endpoint_config) is dict else None)
  if (type(handlers) is not dict or set(handlers) != {"/.well-known/assetlinks.json"}):
    raise Rejected("preflight Serve route mismatch")
  handler = handlers["/.well-known/assetlinks.json"]
  if type(handler) is not dict:
    raise Rejected("preflight Serve route mismatch")
  handler_fields = [key for key in ("Proxy", "Path", "Text") if key in handler]
  if (len(handler_fields) != 1 or type(handler[handler_fields[0]]) is not str
      or not handler[handler_fields[0]]):
    raise Rejected("preflight Serve route mismatch")
  def has_enabled_funnel(config: dict, *, foreground: bool = False) -> bool:
    funnel = config.get("AllowFunnel", {})
    if (type(funnel) is not dict
        or any(type(key) is not str or not key or type(value) is not bool
               for key, value in funnel.items())):
      raise Rejected("preflight Serve Funnel policy mismatch")
    if any(funnel.values()):
      return True
    nested = config.get("Foreground", {})
    if type(nested) is not dict or (foreground and nested):
      raise Rejected("preflight Serve Funnel policy mismatch")
    for session_id, session_config in nested.items():
      if (type(session_id) is not str or not session_id
          or type(session_config) is not dict):
        raise Rejected("preflight Serve Funnel policy mismatch")
      if has_enabled_funnel(session_config, foreground=True):
        return True
    return False

  if has_enabled_funnel(status):
    raise Rejected("preflight Serve Funnel policy mismatch")


def perform_preflight(config: dict | None, baseline_raw: bytes, origin_adapter=None,
                      *, args=None) -> None:
  """Read-only target identity, TLS, fixed-port, and rootless-engine checks."""
  require_live_invocation_authorization("preflight", args)
  remote = (config or {}).get("remote", {})
  try:
    expected_node_id = parse_json(baseline_raw)["target"]["tailscale_node_id"]
  except (UnicodeError, ValueError, TypeError, KeyError, RecursionError):
    raise Rejected("preflight invalid baseline identity") from None
  target_host = remote.get("target_host", "ben-x260")
  target_dns_name = remote.get("target_dns_name")
  target_user = remote.get("target_user")
  target_ip = remote["target_ip"]
  if not isinstance(target_host, str) or re.fullmatch(
      r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*", target_host) is None:
    raise Rejected("preflight requires a valid SSH target")
  if not isinstance(target_user, str) or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}", target_user) is None:
    raise Rejected("preflight requires a valid SSH user")
  for tool, arguments in (("tailscale", ["version"]), ("podman", ["--version"])):
    executable = shutil.which(tool)
    if executable is None:
      raise Rejected("preflight local tool check failed")
    try:
      result = run_bounded_subprocess([executable, *arguments], timeout=5)
    except (OSError, subprocess.TimeoutExpired, OutputLimitExceeded):
      raise Rejected("preflight local tool check failed") from None
    if result.returncode:
      raise Rejected("preflight local tool check failed")

  tailscale = shutil.which("tailscale")
  if tailscale is None:
    raise Rejected("preflight local tool check failed")

  target = f"{target_user}@{target_host}"

  def run_remote(probe: str, command: str, *, timeout: float = 10) -> subprocess.CompletedProcess:
    try:
      result = run_bounded_subprocess([tailscale, "ssh", target, command], timeout=timeout)
    except subprocess.TimeoutExpired:
      raise Rejected(f"preflight SSH probe failed: {probe} (timeout)") from None
    except (OSError, UnicodeError, OutputLimitExceeded):
      raise Rejected(f"preflight SSH probe failed: {probe}") from None
    if result.returncode:
      raise Rejected(f"preflight SSH probe failed: {probe}")
    return result

  identity = run_remote("identity", "tailscale status --json")
  try:
    status = parse_json(identity.stdout)
  except (UnicodeError, ValueError, RecursionError):
    raise Rejected("preflight invalid identity response") from None
  self_status = status.get("Self") if type(status) is dict else None
  node_id = self_status.get("ID") if type(self_status) is dict else None
  dns_name = self_status.get("DNSName") if type(self_status) is dict else None
  addresses = self_status.get("TailscaleIPs") if type(self_status) is dict else None
  expected_name = target_dns_name.rstrip(".").lower() if isinstance(target_dns_name, str) else ""
  observed_name = dns_name.rstrip(".").lower() if isinstance(dns_name, str) else ""
  if (type(expected_node_id) is not str or type(node_id) is not str
      or node_id != expected_node_id or observed_name != expected_name
      or type(addresses) is not list or target_ip not in addresses):
    raise Rejected("preflight identity mismatch")
  if (config or {}).get("version") in (3, 4):
    proxy_ip = require_tailnet_proxy_ip(remote.get("proxy_ip"))
    topology = remote.get("proxy_topology")
    if (topology not in ("same-host", "separate-host")
        or (topology == "same-host" and proxy_ip != target_ip)
        or (topology == "separate-host" and proxy_ip == target_ip)
        or not tailscale_status_contains_ip(status, proxy_ip)):
      raise Rejected("preflight proxy identity mismatch")
  if (config or {}).get("version") == 4:
    try:
      serve = run_remote("serve-status", "tailscale serve status --json")
      validate_tailscale_serve_status(serve.stdout, target_dns_name)
    except Rejected:
      raise
    except (UnicodeError, ValueError, TypeError, RecursionError):
      raise Rejected("preflight Serve status check failed") from None

  listeners = run_remote("listeners", "ss -H -ltn")
  validate_free_tailnet_ports(listeners.stdout, target_ip)

  # Rootless engine initialization can take longer than the other SSH probes.
  podman = run_remote("podman-info", "podman info --format json", timeout=30)
  try:
    info = parse_podman_info_json(podman.stdout)
  except (UnicodeError, ValueError, RecursionError):
    raise Rejected("preflight invalid Podman response") from None
  if (type(info) is not dict or type(info.get("host")) is not dict
      or type(info["host"].get("security")) is not dict
      or info["host"]["security"].get("rootless") is not True):
    raise Rejected("preflight not rootless")

  if (config or {}).get("version") in (3, 4):
    try:
      baseline = parse_json(baseline_raw)
      tls_result = run_remote("tls-source", preflight_tls_check_command(baseline))
      tls_metadata = parse_json(tls_result.stdout)
    except Rejected:
      raise
    except (UnicodeError, ValueError, TypeError, KeyError, RecursionError):
      raise Rejected("preflight TLS source check failed") from None
    if tls_metadata != {"verified": True}:
      raise Rejected("preflight TLS source check failed")
    verify_readiness_origins(remote, config.get("version", 1), origin_adapter, args=args,
                             phase="preflight")

  # This read-only listener snapshot catches current conflicts only; it does not
  # reserve either port or verify proxy ownership, firewall policy, or forwarding.


def run_bounded_subprocess(arguments: list[str], *, timeout: float,
                           stdout_limit: int = MAX_REMOTE_OUTPUT_BYTES,
                           stderr_limit: int = MAX_REMOTE_OUTPUT_BYTES,
                           cwd: Path | None = None, env: dict | None = None,
                           stdin=None) -> subprocess.CompletedProcess:
  """Capture bounded output with nonblocking reads and process-group cleanup."""
  if os.name != "posix":
    raise OSError("bounded subprocess capture requires POSIX pipe support")
  if any(type(limit) is not int or limit < 0
         for limit in (stdout_limit, stderr_limit)):
    raise ValueError("subprocess output limits must be nonnegative integers")

  selector = selectors.DefaultSelector()
  process = None
  streams = {}
  buffers = {"stdout": bytearray(), "stderr": bytearray()}

  def terminate_group() -> None:
    if process is None:
      return
    try:
      os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
      pass
    except OSError:
      if process.poll() is None:
        process.kill()

  def reap_process() -> None:
    if process is None:
      return
    try:
      process.wait(timeout=1)
    except subprocess.TimeoutExpired:
      process.kill()
      process.wait()

  def close_streams() -> None:
    if process is not None:
      for pipe in (process.stdout, process.stderr):
        if pipe is None:
          continue
        try:
          selector.unregister(pipe.fileno())
        except (KeyError, OSError, ValueError):
          pass
        try:
          pipe.close()
        except (OSError, ValueError):
          pass
    try:
      selector.close()
    except OSError:
      pass

  timed_out = False
  overflow = False
  capture_error = False
  try:
    process = subprocess.Popen(
        arguments, cwd=ROOT if cwd is None else cwd, env=env, stdin=stdin,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        bufsize=0, start_new_session=True)
    if stdin is not None and hasattr(stdin, "close"):
      stdin.close()
    assert process.stdout is not None and process.stderr is not None
    for name, pipe, limit in (("stdout", process.stdout, stdout_limit),
                              ("stderr", process.stderr, stderr_limit)):
      descriptor = pipe.fileno()
      streams[descriptor] = (pipe, buffers[name], limit)
      os.set_blocking(descriptor, False)
      selector.register(descriptor, selectors.EVENT_READ)

    deadline = time.monotonic() + timeout
    while selector.get_map():
      remaining = deadline - time.monotonic()
      if remaining <= 0:
        timed_out = True
        break
      events = selector.select(remaining)
      if not events:
        if time.monotonic() >= deadline:
          timed_out = True
          break
        continue
      for key, _ in events:
        descriptor = key.fd
        pipe, destination, limit = streams[descriptor]
        try:
          chunk = os.read(descriptor, min(8192, limit - len(destination) + 1))
        except BlockingIOError:
          continue
        except OSError:
          capture_error = True
          break
        if not chunk:
          selector.unregister(descriptor)
          pipe.close()
          del streams[descriptor]
          continue
        if len(destination) + len(chunk) > limit:
          overflow = True
          break
        destination.extend(chunk)
      if overflow or capture_error:
        break

    if not (timed_out or overflow or capture_error):
      # EOF on both pipes does not mean the process has exited. An empty
      # selector cannot wake us on exit, so wait with the original deadline.
      try:
        process.wait(timeout=max(0, deadline - time.monotonic()))
      except subprocess.TimeoutExpired:
        timed_out = True
    if timed_out or overflow or capture_error:
      terminate_group()
    reap_process()
  except BaseException:
    terminate_group()
    reap_process()
    close_streams()
    raise

  assert process is not None
  returncode = process.returncode
  close_streams()
  if timed_out:
    raise subprocess.TimeoutExpired(arguments, timeout,
        output=bytes(buffers["stdout"]), stderr=bytes(buffers["stderr"]))
  if overflow or capture_error:
    raise OutputLimitExceeded
  return subprocess.CompletedProcess(arguments, returncode, bytes(buffers["stdout"]),
                                     bytes(buffers["stderr"]))


def local_command(executable: str, arguments: list[str], *, max_output_bytes: int = 65536,
                  timeout: float = 15) -> str:
  """Run a bounded, read-only local probe; never expose its output to users."""
  path = shutil.which(executable)
  if path is None:
    raise Rejected("preflight local tool check failed")
  try:
    result = run_bounded_subprocess(
        [path, *arguments], timeout=timeout, stdout_limit=max_output_bytes,
        stderr_limit=MAX_REMOTE_OUTPUT_BYTES)
  except (OSError, subprocess.TimeoutExpired, OutputLimitExceeded):
    raise Rejected("preflight local tool check failed") from None
  if result.returncode:
    raise Rejected("preflight local tool check failed")
  try:
    return (result.stdout + b"\n" + result.stderr).decode("utf-8", errors="strict")
  except UnicodeError:
    raise Rejected("preflight local tool check failed") from None


def version_match(pattern: str, output: str) -> tuple[int, ...] | None:
  match = re.search(pattern, output, flags=re.IGNORECASE)
  if match is None:
    return None
  try:
    return tuple(int(part) for part in match.group(1).split("."))
  except (ValueError, AttributeError):
    return None


def validate_inventory_entry(entry: object, identifier_field: str) -> bool:
  if not isinstance(entry, dict):
    return False
  image_id = entry.get(identifier_field)
  if not isinstance(image_id, str):
    return False
  return image_id == image_id.strip() and normalize_image_id(image_id) is not None


def validate_inventory(output: str, *, docker: bool) -> bool:
  try:
    if docker:
      entries = [json.loads(line) for line in output.splitlines() if line.strip()]
      return all(validate_inventory_entry(entry, "ID") for entry in entries)
    entries = json.loads(output)
    return (type(entries) is list
            and all(validate_inventory_entry(entry, "Id") for entry in entries))
  except (ValueError, RecursionError):
    return False


def endpoint_is_local(endpoint: object, *, docker: bool) -> bool:
  if type(endpoint) is not str or not endpoint or endpoint.strip() != endpoint:
    return False
  if endpoint.startswith("unix://"):
    path = endpoint[7:]
    return path.startswith("/") and not path.startswith("//")
  return docker and endpoint.lower().startswith("npipe://./pipe/")


def engine_config_path(value: str | Path) -> Path:
  path = Path(value)
  return path if path.is_absolute() else ROOT / path


def docker_endpoint() -> str | None:
  """Resolve Docker's selected endpoint from local configuration only."""
  try:
    docker_dir = engine_config_path(os.environ.get("DOCKER_CONFIG", Path.home() / ".docker"))
    if os.environ.get("DOCKER_HOST") and not os.environ.get("DOCKER_CONTEXT"):
      return os.environ["DOCKER_HOST"]
    context_name = os.environ.get("DOCKER_CONTEXT")
    settings_path = docker_dir / "config.json"
    if settings_path.exists():
      settings = json.loads(settings_path.read_text(encoding="utf-8"))
      if type(settings) is not dict:
        return None
      context_name = context_name or settings.get("currentContext") or "default"
    else:
      context_name = context_name or "default"
    if context_name == "default":
      return "unix:///var/run/docker.sock"
    for metadata_path in (docker_dir / "contexts" / "meta").glob("*/*.json"):
      metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
      if type(metadata) is dict and metadata.get("Name") == context_name:
        endpoints = metadata.get("Endpoints")
        endpoint = endpoints.get("docker") if type(endpoints) is dict else None
        return endpoint.get("Host") if type(endpoint) is dict else None
    return None
  except (OSError, ValueError, RecursionError):
    return None


def podman_endpoint_is_local() -> bool:
  """Reject selected remote Podman connections without invoking Podman."""
  try:
    if "CONTAINER_HOST" in os.environ:
      if not endpoint_is_local(os.environ["CONTAINER_HOST"], docker=False):
        return False
    selected = os.environ.get("CONTAINER_CONNECTION")
    paths = []
    if os.environ.get("PODMAN_CONNECTIONS_CONF"):
      paths.append(engine_config_path(os.environ["PODMAN_CONNECTIONS_CONF"]))
    config_home = engine_config_path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    paths.append(config_home / "containers" / "podman-connections.json")
    for path in paths:
      if not path.exists():
        continue
      config = json.loads(path.read_text(encoding="utf-8"))
      if type(config) is not dict:
        return False
      connections = config.get("Connection list", config.get("connections", []))
      if type(connections) is not list:
        return False
      name = selected or config.get("Default", config.get("default"))
      if not name:
        continue
      matching = [item for item in connections
                  if type(item) is dict and item.get("Name", item.get("name")) == name]
      if len(matching) != 1:
        return False
      uri = matching[0].get("URI", matching[0].get("uri"))
      return endpoint_is_local(uri, docker=False)
    return selected is None and "CONTAINER_HOST" not in os.environ
  except (OSError, ValueError, RecursionError):
    return False


def perform_local_preflight(config: dict | None, profile: str) -> None:
  """Validate the local toolchain and explicitly selected local container engine."""
  if sys.version_info[:3] != (3, 11, 13):
    raise Rejected("preflight local tool check failed")
  checks = (
      ("java", ["-version"], r'(?:openjdk|java) version\s+["\']?(\d+(?:\.\d+)*)'),
      ("mvn", ["-version"], r"Apache Maven\s+(\d+(?:\.\d+){1,2})"),
      ("git", ["--version"], r"git version\s+(\d+(?:\.\d+){1,2})"),
  )
  for executable, arguments, pattern in checks:
    version = version_match(pattern, local_command(executable, arguments))
    if version is None or (executable == "java" and version[0] != 21):
      raise Rejected("preflight local tool check failed")

  engine = (config or {}).get("engine", "docker" if profile == "ci" else "podman")
  if engine == "docker":
    if not endpoint_is_local(docker_endpoint(), docker=True):
      raise Rejected("preflight local tool check failed")
  elif engine == "podman":
    if not podman_endpoint_is_local():
      raise Rejected("preflight local tool check failed")
  else:
    raise Rejected("preflight local tool check failed")

  engine_version = version_match(
      r"(?:podman version|docker version)\s+(\d+(?:\.\d+){1,2})",
      local_command(engine, ["--version"]))
  if engine_version is None:
    raise Rejected("preflight local tool check failed")
  if engine == "docker":
    daemon = version_match(r"(\d+(?:\.\d+){1,2})",
                           local_command(engine, ["version", "--format", "{{.Server.Version}}" ]))
    buildx = version_match(r"buildx\s+v?(\d+(?:\.\d+){1,2})",
                           local_command(engine, ["buildx", "version"]))
    inventory = local_command(engine, ["image", "ls", "--no-trunc", "--format", "{{json .}}"],
                              max_output_bytes=2 * 1024 * 1024)
    if daemon is None or buildx is None or not validate_inventory(inventory, docker=True):
      raise Rejected("preflight local tool check failed")
  else:
    try:
      info = json.loads(local_command(engine, ["info", "--format", "json"]))
    except (ValueError, RecursionError):
      raise Rejected("preflight local tool check failed") from None
    if (type(info) is not dict or type(info.get("host")) is not dict
        or type(info["host"].get("security")) is not dict
        or info["host"]["security"].get("rootless") is not True):
      raise Rejected("preflight local tool check failed")
    inventory = local_command(engine, ["images", "--no-trunc", "--format", "json"],
                              max_output_bytes=2 * 1024 * 1024, timeout=60)
    if not validate_inventory(inventory, docker=False):
      raise Rejected("preflight local tool check failed")


def build_image(engine: str, run_id: str, name: str, dockerfile: str, context: str, *,
    resolver_sources: Path | None = None, binary_dependencies: Path | None = None,
    source_revision: str | None = None, image_source_sha256: str | None = None,
    image_artifacts_sha256: str | None = None) -> str:
  tag = f"localhost/decent-keycloak/{name}:{run_id}"
  command = [engine, "build", "--no-cache", "--network=none",
             "--label", f"io.decent-keycloak.run-id={run_id}", "--tag", tag,
             "--file", dockerfile]
  if name == "rp-fixture":
    if binary_dependencies is None:
      raise RuntimeError("RP fixture dependency context is unavailable")
    command.extend(["--build-context", f"binary-dependencies={binary_dependencies}"])
  if name == "provider":
    if (resolver_sources is None or binary_dependencies is None or source_revision is None
        or image_source_sha256 is None or image_artifacts_sha256 is None):
      raise RuntimeError("provider build contexts are unavailable")
    command.extend(["--build-arg", f"LIFECYCLE_RUN_ID={run_id}",
                    "--build-arg", f"SOURCE_REVISION={source_revision}",
                    "--build-arg", f"IMAGE_SOURCE_SHA256={image_source_sha256}",
                    "--build-arg", f"IMAGE_ARTIFACTS_SHA256={image_artifacts_sha256}",
                    "--target", "runtime", "--build-context",
                    f"identity-src={resolver_sources / 'identity'}", "--build-context",
                    f"registry-src={resolver_sources / 'registry'}", "--build-context",
                    f"binary-dependencies={binary_dependencies}"])
  command.append(context)
  result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=False)
  if result.returncode:
    raise RuntimeError("image build failed")
  inspect = subprocess.run([engine, "image", "inspect", "--format", "{{.Id}}", tag],
      cwd=ROOT, capture_output=True, text=True, check=False)
  image_id = normalize_image_id(inspect.stdout)
  if inspect.returncode or image_id is None:
    raise RuntimeError("image readback failed")
  return image_id


class ProviderBuildFingerprints(TypedDict):
  image_source_sha256: str
  image_source_file_count: int
  image_artifacts_sha256: str
  image_artifact_file_count: int


def provider_build_fingerprints() -> tuple[str, ProviderBuildFingerprints]:
  from scripts.keycloakctl_source import fingerprint_source

  try:
    fingerprints = fingerprint_source(include_build_artifacts=True, image_target="runtime")
  except (OSError, RuntimeError, ValueError):
    raise Rejected("build source inputs unavailable") from None
  revision = subprocess.run(["git", "rev-parse", "--verify", "HEAD"], cwd=ROOT,
      capture_output=True, text=True, check=False)
  source_revision = revision.stdout.strip()
  if revision.returncode or re.fullmatch(r"[0-9a-f]{40,64}", source_revision) is None:
    raise Rejected("build source revision unavailable")
  source_sha256 = fingerprints.get("image_source_sha256")
  source_count = fingerprints.get("image_source_file_count")
  artifacts_sha256 = fingerprints.get("image_artifacts_sha256")
  artifact_count = fingerprints.get("image_artifact_file_count")
  if (not isinstance(source_sha256, str) or re.fullmatch(r"[0-9a-f]{64}", source_sha256) is None
      or type(source_count) is not int or source_count < 1
      or not isinstance(artifacts_sha256, str)
      or re.fullmatch(r"[0-9a-f]{64}", artifacts_sha256) is None
      or type(artifact_count) is not int
      or artifact_count != len(IMAGE_BUILD_ARTIFACTS_BY_TARGET["runtime"])):
    raise Rejected("build source fingerprints unavailable")
  return source_revision, {
      "image_source_sha256": source_sha256,
      "image_source_file_count": source_count,
      "image_artifacts_sha256": artifacts_sha256,
      "image_artifact_file_count": artifact_count,
  }


def materialize_resolver_build_inputs(directory: Path) -> tuple[Path, Path]:
  sources = directory / "sources"
  dependencies = directory / "binary-dependencies"
  environment = dict(os.environ)
  environment["PYTHONDONTWRITEBYTECODE"] = "1"
  environment["GIT_TERMINAL_PROMPT"] = "0"
  commands = (
      [sys.executable, "container/build_resolver_runtime.py", "--materialize-sources",
       "--sources-directory", str(sources)],
      [sys.executable, "container/build_resolver_runtime.py", "--materialize-binary-dependencies",
       "--binary-dependencies-directory", str(dependencies)],
      [sys.executable, "container/verify_resolver_runtime_inputs.py", "--sources", str(sources),
       "--dependencies", str(dependencies)],
  )
  for step, command in zip(("materialize-sources", "materialize-binary-dependencies",
                            "verify-inputs"), commands, strict=True):
    try:
      result = subprocess.run(command, cwd=ROOT, env=environment,
                              capture_output=True, text=True, check=False)
    except OSError:
      raise BuildPrerequisiteError(step) from None
    if result.returncode:
      raise BuildPrerequisiteError(step, result.returncode)
  return sources, dependencies


def verify_image_id(engine: str, image_id: str) -> bool:
  inspect = subprocess.run([engine, "image", "inspect", "--format", "{{.Id}}", image_id],
      cwd=ROOT, capture_output=True, text=True, check=False)
  return inspect.returncode == 0 and normalize_image_id(inspect.stdout) == image_id


def wallet_login_image_readback(image_id: str, run_id: str) -> bool:
  """Require the immutable provider image and its run-owned retained tag in Podman."""
  if (not isinstance(image_id, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", image_id) is None
      or not isinstance(run_id, str) or re.fullmatch(r"[a-f0-9]{1,64}", run_id) is None):
    return False
  tag = f"{PROVIDER_IMAGE_NAME}:{run_id}"
  for image in (image_id, tag):
    try:
      result = run_bounded_subprocess(
          ["podman", "image", "inspect", "--format", "{{.Id}}", image],
          timeout=10, stdout_limit=4096, stderr_limit=4096, cwd=ROOT)
    except Exception:
      return False
    if (result.returncode != 0 or not isinstance(result.stdout, bytes)
        or normalize_image_id(result.stdout.decode("ascii", errors="ignore")) != image_id):
      return False
  return True


def build_wallet_login_intent_record(state: dict, bundle: dict, test_receipt: dict) -> tuple[dict, bytes]:
  """Bind the distinct wallet profile to the verified local build/test artifacts."""
  from scripts import keycloakctl_wallet_intent

  if test_receipt.get("test_source_sha256") != test_source_digest():
    raise Rejected("wallet-login test receipt source does not match current source")
  try:
    source_revision, image_fingerprints = provider_build_fingerprints()
    with open_directory((*RUNS, state["run_id"])) as directory:
      test_raw = read_regular("test.json", dir_fd=directory, expected_mode=0o600)
    image = bundle["records"]["provider"]["image_id"]
    record = keycloakctl_wallet_intent.build_wallet_login_intent(
        run_id=state["run_id"], config_sha256=state["config_sha256"],
        build_bundle_sha256=sha256(canonical_json(bundle)).hexdigest(),
        build_receipt_sha256=sha256(canonical_json(bundle["receipt"])).hexdigest(),
        test_receipt_sha256=sha256(test_raw).hexdigest(),
        test_source_sha256=test_receipt["test_source_sha256"],
        provider_image_id=image, source_revision=source_revision,
        image_source_sha256=image_fingerprints["image_source_sha256"],
        image_source_file_count=image_fingerprints["image_source_file_count"],
        image_artifacts_sha256=image_fingerprints["image_artifacts_sha256"],
        image_artifact_file_count=image_fingerprints["image_artifact_file_count"],
        root=keycloakctl_wallet_intent.SOURCE_ROOT)
    return record, canonical_json(record)
  except Rejected:
    raise
  except Exception:
    raise Rejected("wallet-login run-intent inputs unavailable") from None


def seal_wallet_login_run_intent(args) -> int:
  """Persist/read back the write-once local intent without starting runtime adapters."""
  from scripts import keycloakctl_wallet_intent

  try:
    state = read_run(args.run_id)
    bundle = read_build_bundle(state)
    if bundle is None:
      raise Rejected("wallet-login run-intent requires a verified local build")
    test_receipt = read_test_receipt(state, bundle)
    if test_receipt is None:
      raise Rejected("wallet-login run-intent requires a verified local test receipt")
    _record, raw = build_wallet_login_intent_record(state, bundle, test_receipt)
    try:
      with open_directory((*RUNS, args.run_id)) as directory:
        try:
          write_exclusive(directory, keycloakctl_wallet_intent.INTENT_FILENAME, raw)
        except FileExistsError:
          existing = read_regular(keycloakctl_wallet_intent.INTENT_FILENAME,
                                  dir_fd=directory, expected_mode=0o600)
          if existing != raw:
            raise Rejected("wallet-login run-intent readback conflict") from None
        if read_regular(keycloakctl_wallet_intent.INTENT_FILENAME,
                        dir_fd=directory, expected_mode=0o600) != raw:
          raise Rejected("wallet-login run-intent readback conflict")
    except Rejected:
      raise
    except Exception:
      raise Rejected("wallet-login run-intent storage unavailable") from None
    print("wallet-login run-intent: target/keycloakctl/runs/" + args.run_id
          + "/" + keycloakctl_wallet_intent.INTENT_FILENAME)
    return 0
  except Rejected as error:
    print(f"error: {error}", file=sys.stderr)
    return 2


def read_wallet_login_run_intent(state: dict, bundle: dict, test_receipt: dict) -> tuple[dict, str]:
  """Verify the exact wallet profile/scope and artifact binding before runtime access."""
  from scripts import keycloakctl_wallet_intent

  try:
    with open_directory((*RUNS, state["run_id"])) as directory:
      raw = read_regular(keycloakctl_wallet_intent.INTENT_FILENAME,
                         dir_fd=directory, expected_mode=0o600)
    _record, _expected_raw = build_wallet_login_intent_record(state, bundle, test_receipt)
    return _record, keycloakctl_wallet_intent.validate_wallet_login_intent(
        raw, _record, root=keycloakctl_wallet_intent.SOURCE_ROOT)
  except FileNotFoundError:
    raise Rejected("wallet-login run-intent required; run wallet-login-intent first") from None
  except keycloakctl_wallet_intent.WalletLoginIntentRejected as error:
    raise Rejected(str(error)) from None
  except Rejected:
    raise
  except Exception:
    raise Rejected("wallet-login run-intent readback conflict") from None


def run_wallet_login_live_adapter(run_id: str, image_id: str, adapters=None) -> dict:
  """Run the legacy matrix and adversarial profiles, projecting only safe gates."""
  from scripts import keycloakctl_wallet_login

  adapter = adapters or keycloakctl_wallet_login.WalletLoginQualificationAdapters(ROOT)
  try:
    exit_code, matrix, adversarial = adapter.live_evidence(run_id, image_id)
    if type(exit_code) is not int or exit_code < 0:
      raise ValueError
  except Exception:
    exit_code, matrix, adversarial = 2, None, None
  statuses = keycloakctl_wallet_login.classify(matrix or {}, adversarial or {})
  if type(statuses) is not dict or set(statuses) != set(keycloakctl_wallet_login.WALLET_LOGIN_GATES):
    statuses = {name: "inconclusive" for name in keycloakctl_wallet_login.WALLET_LOGIN_GATES}
  classification = "complete" if exit_code == 0 and statuses == keycloakctl_wallet_login.EXPECTED_GATE_STATUSES else (
      "partial" if matrix is not None or adversarial is not None else "unavailable")
  return {"exit_code": exit_code, "gate_statuses": statuses,
          "evidence_classification": classification}


def run_wallet_login_qualification(args) -> int:
  """Qualify a verified provider image bound to an existing local keycloakctl run."""
  from scripts import keycloakctl_wallet_login

  try:
    state = read_run(args.run_id)
    bundle = read_build_bundle(state)
    if bundle is None:
      raise Rejected("wallet-login qualification requires a verified local build")
    test_receipt = read_test_receipt(state, bundle)
    if test_receipt is None:
      raise Rejected("wallet-login qualification requires a verified local test receipt")
    if test_receipt["test_source_sha256"] != test_source_digest():
      raise Rejected("wallet-login test receipt source does not match current source")
    wallet_intent, wallet_intent_sha256 = read_wallet_login_run_intent(
        state, bundle, test_receipt)
    if not podman_endpoint_is_local():
      raise Rejected("wallet-login qualification requires a local Podman endpoint")
    image_id = wallet_intent["provider_image_id"]
    if not wallet_login_image_readback(image_id, args.run_id):
      raise Rejected("wallet-login provider image readback failed")
    source = wallet_intent["source"]
    image = {"status": "built", "engine": "podman",
        "run_owned_tag": f"{PROVIDER_IMAGE_NAME}:{args.run_id}",
        "immutable_id": image_id, "retained": True}
    with open_directory((*RUNS, args.run_id)) as directory:
      test_raw = read_regular("test.json", dir_fd=directory)
      test_digest = sha256(test_raw).hexdigest()
      attempted = {
          "version": 4, "run_id": args.run_id, "profile": "wallet-login-qualification",
          "wallet_login_run_intent_sha256": wallet_intent_sha256,
          "target": "local-podman",
          "runtime_profiles": list(keycloakctl_wallet_login.WALLET_LOGIN_RUNTIME_PROFILES),
          "gate_names": list(keycloakctl_wallet_login.WALLET_LOGIN_GATES),
          "test_source_sha256": test_receipt["test_source_sha256"],
          "status": "attempted",
          "build_receipt_sha256": bundle["digest"],
          "test_receipt_sha256": test_digest,
          "image": image,
          "source": source,
      }
      attempted_raw = canonical_json(attempted)
      write_exclusive(directory, "wallet-login-attempt.json", attempted_raw)
      if read_regular("wallet-login-attempt.json", dir_fd=directory, expected_mode=0o600) != attempted_raw:
        raise Rejected("wallet-login attempt readback conflict")
  except FileExistsError:
    raise Rejected("wallet-login attempt already exists for this run") from None
  except Rejected:
    raise
  except (OSError, ValueError, KeyError, TypeError, RecursionError):
    raise Rejected("wallet-login run/build readback conflict") from None
  evidence = run_wallet_login_live_adapter(args.run_id, image_id)
  expected = keycloakctl_wallet_login.EXPECTED_GATE_STATUSES
  raw_gates = evidence.get("gate_statuses") if type(evidence) is dict else None
  if type(raw_gates) is not dict or set(raw_gates) != set(expected):
    gates = {name: "inconclusive" for name in keycloakctl_wallet_login.WALLET_LOGIN_GATES}
  else:
    gates = {name: (raw_gates[name] if raw_gates[name] in {"pass", "fail", "inconclusive", "unavailable"}
                    else "inconclusive") for name in keycloakctl_wallet_login.WALLET_LOGIN_GATES}
  exit_code = evidence.get("exit_code") if type(evidence) is dict else 2
  if type(exit_code) is not int or exit_code < 0:
    exit_code = 2
  classification = evidence.get("evidence_classification") if type(evidence) is dict else None
  if classification not in {"complete", "partial", "unavailable"}:
    classification = "partial"
  status = ("complete" if exit_code == 0 and gates == expected
            and classification == "complete" else "failed")
  receipt = {
      "version": 4, "profile": "wallet-login-qualification", "run_id": args.run_id,
      "wallet_login_run_intent_sha256": wallet_intent_sha256,
      "exit_code": exit_code,
      "build_receipt_sha256": bundle["digest"],
      "test_receipt_sha256": test_digest,
      "test_source_sha256": test_receipt["test_source_sha256"],
      "target": "local-podman",
      "runtime_profiles": list(keycloakctl_wallet_login.WALLET_LOGIN_RUNTIME_PROFILES),
      "image": image,
      "source": source,
      "status": status,
      "evidence_classification": classification,
      "wallet_login_acceptance_gates": gates,
  }
  try:
    raw = canonical_json(receipt)
    with open_directory((*RUNS, args.run_id)) as directory:
      write_exclusive(directory, "wallet-login-receipt.json", raw)
      if read_regular("wallet-login-receipt.json", dir_fd=directory, expected_mode=0o600) != raw:
        raise Rejected("wallet-login receipt readback conflict")
  except FileExistsError:
    raise Rejected("wallet-login receipt already exists for this run") from None
  except Rejected:
    raise
  except (OSError, ValueError):
    raise Rejected("wallet-login receipt storage unavailable") from None
  print("wallet-login qualification receipt: target/keycloakctl/runs/" + args.run_id
        + "/wallet-login-receipt.json")
  return 0 if status == "complete" else 2


def normalize_image_id(value: str) -> str | None:
  image_id = value.strip()
  if re.fullmatch(r"[0-9a-f]{64}", image_id):
    return "sha256:" + image_id
  if re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
    return image_id
  return None


def build_source_digest() -> str:
  digest = sha256()
  paths = {
      "container/Dockerfile", "container/rp-fixture/Dockerfile",
      "container/build_resolver_runtime.py", "container/verify_resolver_runtime_inputs.py",
      "container/resolver-runtime.lock.json", "container/resolver-binary-dependencies.lock.json",
      "container/resolver-requirements.lock.txt", "container/resolver-build-requirements.lock.txt",
      "container/registry-lock-constraints.txt", "container/resolver-requirements.in",
      "container/rotation_registry_roundtrip.py", "container/patch_resolver_runtime.py",
      "container/pinned_lookup_outcomes.py", "requirements/rp-fixture.lock",
      "scripts/test_pinned_dht_peer_outcomes.py", "scripts/test_pinned_registry_lookup_outcomes.py",
      "scripts/test_pinned_adversarial_identity_peer.py", "scripts/test_rotation_registry_roundtrip.py",
      "scripts/rotation_registry_roundtrip.py", "scripts/issue5_adversarial_cases.py",
      "scripts/oidc_rp_fixture.py", "pom.xml",
      "target/decent-keycloak-wallet-authenticator-spike-0.1.0-SNAPSHOT.jar",
      "target/providers/java-json-canonicalization-1.1.jar",
      "target/providers/core-3.4.0.jar",
  }
  for directory in ("src/main/java", "src/main/resources"):
    root = ROOT / directory
    if not root.is_dir():
      raise ValueError
    paths.update(path.relative_to(ROOT).as_posix() for path in root.rglob("*") if path.is_file())
  for relative in sorted(paths):
    path = ROOT / relative
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
      raise ValueError
    name = relative.encode("utf-8")
    content = path.read_bytes()
    digest.update(len(name).to_bytes(4, "big"))
    digest.update(name)
    digest.update(len(content).to_bytes(8, "big"))
    digest.update(content)
  return digest.hexdigest()


def read_build_record(directory: int, name: str, run_id: str) -> dict | None:
  try:
    raw = read_regular(name, dir_fd=directory)
  except FileNotFoundError:
    return None
  value = parse_json(raw)
  if (type(value) is not dict or value.get("version") != 1 or value.get("run_id") != run_id
      or value.get("status") != "verified" or type(value.get("image_id")) is not str
      or re.fullmatch(r"sha256:[0-9a-f]{64}", value["image_id"]) is None
      or type(value.get("source_sha256")) is not str
      or re.fullmatch(r"[0-9a-f]{64}", value["source_sha256"]) is None
      or type(value.get("config_sha256")) is not str
      or re.fullmatch(r"[0-9a-f]{64}", value["config_sha256"]) is None):
    raise ValueError
  return value


def read_build_bundle(state: dict) -> dict | None:
  try:
    with open_directory((*RUNS, state["run_id"])) as directory:
      raw = read_regular("build.json", dir_fd=directory)
      value = parse_json(raw)
      if (type(value) is not dict or value.keys() != {"version", "run_id", "status", "images"}
          or type(value["version"]) is not int or value["version"] != 1
          or value["run_id"] != state["run_id"] or value["status"] != "complete"):
        raise ValueError
      records = {name: read_build_record(directory, f"{name}.json", state["run_id"])
                 for name in ("provider", "rp-fixture")}
      provider = records["provider"]
      fixture = records["rp-fixture"]
      if provider is None or fixture is None:
        raise ValueError
      records = {"provider": provider, "rp-fixture": fixture}
      if (value["images"] != records
          or any(record["config_sha256"] != state["config_sha256"] for record in records.values())
          or len({record["source_sha256"] for record in records.values()}) != 1):
        raise ValueError
      return {"receipt": value, "digest": sha256(raw).hexdigest(), "records": records}
  except FileNotFoundError:
    return None
  except (OSError, ValueError, RecursionError):
    raise Rejected("build state readback conflict") from None


def read_test_receipt(state: dict, bundle: dict) -> dict | None:
  try:
    with open_directory((*RUNS, state["run_id"])) as directory:
      value = parse_json(read_regular("test.json", dir_fd=directory))
  except FileNotFoundError:
    return None
  except (OSError, ValueError, RecursionError):
    raise Rejected("test state readback conflict") from None
  expected_keys = {"version", "run_id", "status", "build_sha256", "test_source_sha256",
                   "config_sha256", "provider_image_id", "steps"}
  expected_steps = [{"name": name, "status": "pass"} for name in TEST_STEPS]
  if (type(value) is not dict or value.keys() != expected_keys
      or type(value["version"]) is not int or value["version"] != 2
      or value["run_id"] != state["run_id"] or value["status"] != "complete"
      or value["build_sha256"] != bundle["digest"]
      or value["config_sha256"] != state["config_sha256"]
      or value["provider_image_id"] != bundle["records"]["provider"]["image_id"]
      or value["steps"] != expected_steps
      or any(type(value[field]) is not str or re.fullmatch(r"[0-9a-f]{64}", value[field]) is None
             for field in ("build_sha256", "test_source_sha256", "config_sha256"))):
    raise Rejected("test state readback conflict")
  return value


def test_source_digest() -> str:
  digest = sha256()
  paths = {path for directory in (ROOT / "scripts", ROOT / "container")
           for path in directory.rglob("*.py") if path.is_file()}
  paths.update(ROOT / relative for relative in (
      "container/resolver-runtime.lock.json", "container/resolver-binary-dependencies.lock.json",
      "container/resolver-requirements.lock.txt", "container/resolver-build-requirements.lock.txt",
      "requirements/issue8-oidc.lock", "pom.xml", "keycloakctl"))
  config_root = ROOT / "config/keycloakctl"
  if not config_root.is_dir():
    raise ValueError
  paths.update(path for path in config_root.rglob("*") if path.is_file())
  source_root = ROOT / "src"
  if not source_root.is_dir():
    raise ValueError
  paths.update(path for path in source_root.rglob("*") if path.is_file())
  maven_config = ROOT / ".mvn"
  if maven_config.is_dir():
    paths.update(path for path in maven_config.rglob("*") if path.is_file())
  for path in sorted(paths):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
      raise ValueError
    name = path.relative_to(ROOT).as_posix().encode("utf-8")
    content = path.read_bytes()
    digest.update(len(name).to_bytes(4, "big"))
    digest.update(name)
    digest.update(len(content).to_bytes(8, "big"))
    digest.update(content)
  return digest.hexdigest()


def record_build_failure(state: dict, phase: str) -> None:
  with open_directory((*RUNS, state["run_id"])) as directory:
    failure = {"version": 1, "run_id": state["run_id"], "phase": phase, "status": "failed"}
    write_exclusive(directory, f"failure-{uuid4().hex}.json", canonical_json(failure))


def package_provider_for_build(state: dict) -> bool:
  environment = dict(os.environ)
  environment["PYTHONDONTWRITEBYTECODE"] = "1"
  environment["GIT_TERMINAL_PROMPT"] = "0"
  environment["MAVEN_SKIP_RC"] = "1"
  command = ["mvn", "--batch-mode", "--no-transfer-progress", "package"]
  try:
    result = subprocess.run(command, cwd=ROOT, env=environment,
        capture_output=True, text=True, check=False, timeout=900)
  except (OSError, subprocess.TimeoutExpired):
    result = None
  if result is not None and result.returncode == 0:
    return True
  record_build_failure(state, "provider-package")
  return False


def perform_build(state: dict, config: dict | None) -> None:
  run_id = state["run_id"]
  engine = (config or {}).get("engine", "podman")
  if engine not in {"podman", "docker"}:
    raise Rejected("unsupported local build engine")
  try:
    with open_directory((*RUNS, run_id)) as run_directory:
      existing_records = {name: read_build_record(run_directory, f"{name}.json", run_id)
                          for name in ("provider", "rp-fixture")}
  except (OSError, ValueError, RecursionError):
    raise Rejected("build state readback conflict") from None
  if not any(existing_records.values()) and not package_provider_for_build(state):
    raise Unavailable("offline provider package failed")
  try:
    try:
      source_sha256 = build_source_digest()
    except (OSError, ValueError):
      raise Rejected("build source inputs unavailable") from None
    source_revision, image_fingerprints = provider_build_fingerprints()
    with open_directory((*RUNS, run_id)) as run_directory:
      try:
        records = {name: read_build_record(run_directory, f"{name}.json", run_id)
                   for name in ("provider", "rp-fixture")}
        for record in records.values():
          if (record is not None and (record["source_sha256"] != source_sha256
              or record["config_sha256"] != state["config_sha256"])):
            raise Rejected("build source or configuration readback conflict")
          if record is not None and not verify_image_id(engine, record["image_id"]):
            raise Rejected("build image readback conflict")
        if any(record is None for record in records.values()):
          with tempfile.TemporaryDirectory(prefix=f"keycloakctl-{run_id}-") as temporary:
            try:
              sources, dependencies = materialize_resolver_build_inputs(Path(temporary))
            except BuildPrerequisiteError as error:
              failure = {"version": 1, "run_id": run_id,
                         "phase": "resolver-inputs", "status": "failed",
                         "diagnostics": error.diagnostics()}
              write_exclusive(run_directory, f"failure-{uuid4().hex}.json", canonical_json(failure))
              raise Unavailable("provider build prerequisites failed") from None
            for name, dockerfile, context in (
                ("provider", "container/Dockerfile", "."),
                ("rp-fixture", "container/rp-fixture/Dockerfile", ".")):
              if records[name] is not None:
                continue
              try:
                if name == "provider":
                  image_id = build_image(engine, run_id, name, dockerfile, context,
                      resolver_sources=sources, binary_dependencies=dependencies,
                      source_revision=source_revision,
                      image_source_sha256=image_fingerprints["image_source_sha256"],
                      image_artifacts_sha256=image_fingerprints["image_artifacts_sha256"])
                else:
                  image_id = build_image(engine, run_id, name, dockerfile, context,
                      binary_dependencies=dependencies)
                record = {"version": 1, "run_id": run_id, "status": "verified", "image_id": image_id,
                          "source_sha256": source_sha256, "config_sha256": state["config_sha256"]}
                write_exclusive(run_directory, f"{name}.json", canonical_json(record))
                records[name] = record
              except (OSError, RuntimeError, FileExistsError):
                failure = {"version": 1, "run_id": run_id, "phase": name, "status": "failed"}
                write_exclusive(run_directory, f"failure-{uuid4().hex}.json", canonical_json(failure))
                raise Unavailable(f"{name} build or image readback failed") from None
        result = {"version": 1, "run_id": run_id, "status": "complete",
                  "images": records}
        try:
          write_exclusive(run_directory, "build.json", canonical_json(result))
        except FileExistsError:
          existing = parse_json(read_regular("build.json", dir_fd=run_directory))
          if existing != result:
            raise Rejected("build readback conflict") from None
      except Rejected:
        raise
      except (OSError, ValueError, RecursionError):
        raise Rejected("build state readback conflict") from None
  except Rejected:
    raise
  except OSError:
    raise Rejected("build state storage error") from None
  print("build verified")


def python_suite_failure_diagnostics(result: subprocess.CompletedProcess) -> dict:
  """Project unittest output to bounded, non-sensitive failure metadata."""
  stdout = result.stdout if isinstance(result.stdout, str) else ""
  stderr = result.stderr if isinstance(result.stderr, str) else ""
  output = stdout + "\n" + stderr
  summary = re.search(r"\bRan ([0-9]{1,6}) tests? in [0-9]+(?:\.[0-9]+)?s", output)
  failed = re.search(r"\bFAILED \(([^)\n]{1,200})\)", output)

  def count_matches(label: str) -> int:
    match = re.search(rf"(?:^|,\s*){label}=([0-9]{{1,6}})(?:,|$)", failed.group(1)) if failed else None
    return int(match.group(1)) if match else 0

  test_ids = []
  for match in re.finditer(r"^(?:FAIL|ERROR): ([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*)$", output, re.MULTILINE):
    test_id = match.group(1)
    if test_id not in test_ids:
      test_ids.append(test_id)
    if len(test_ids) == 20:
      break
  diagnostics = {
      "returncode": result.returncode if type(result.returncode) is int else 255,
      "tests_run": int(summary.group(1)) if summary else None,
      "failure_count": count_matches("failures"),
      "error_count": count_matches("errors"),
      "test_ids": test_ids,
  }
  gate = re.search(
      r"^canonical Python gate failed: ([a-z][a-z-]{1,63}) returncode=([1-9][0-9]{0,2})$",
      output, re.MULTILINE)
  allowed_gates = {
      "resolver-source-materialization", "resolver-dependency-materialization",
      "resolver-input-verification", "oidc-wheel-download", "resolver-wheelhouse-extraction",
      "resolver-dependency-install", "oidc-dependency-install", "resolver-runtime-patching",
  }
  if gate and gate.group(1) in allowed_gates and int(gate.group(2)) <= 255:
    diagnostics["gate"] = gate.group(1)
  failure_kind = re.search(
      r"^canonical Python diagnostic: oidc-wheel-download failure_kind=([a-z-]{1,32})$",
      output, re.MULTILINE)
  if failure_kind and failure_kind.group(1) in {
      "tls", "dns", "network", "hash-mismatch", "package-unavailable",
      "storage", "permission", "exec-error", "unknown",
  }:
    diagnostics["failure_kind"] = failure_kind.group(1)
  return diagnostics


def python_suite_execution_diagnostics(error: Exception) -> dict:
  """Project parent-runner failures to fixed categories without exception text."""
  if isinstance(error, subprocess.TimeoutExpired):
    return {"execution_error": "timeout"}
  if isinstance(error, OSError):
    return {"execution_error": "spawn-failed"}
  return {"execution_error": "unknown"}


def record_test_failure(state: dict, phase: str, diagnostics: dict | None = None) -> None:
  with open_directory((*RUNS, state["run_id"])) as directory:
    failure = {"version": 1, "run_id": state["run_id"], "phase": phase, "status": "failed"}
    if diagnostics is not None:
      failure["diagnostics"] = diagnostics
    write_exclusive(directory, f"failure-{uuid4().hex}.json", canonical_json(failure))


def perform_test(state: dict, config: dict | None) -> None:
  bundle = read_build_bundle(state)
  if bundle is None:
    raise Rejected("verified build receipt required before test")
  engine = (config or {}).get("engine", "podman")
  if engine not in {"podman", "docker"}:
    raise Rejected("unsupported local test engine")
  try:
    source_sha256 = build_source_digest()
    test_sha256 = test_source_digest()
  except (OSError, ValueError):
    raise Rejected("test source inputs unavailable") from None
  records = bundle["records"]
  if (any(record["source_sha256"] != source_sha256 for record in records.values())
      or any(record["config_sha256"] != state["config_sha256"] for record in records.values())):
    raise Rejected("test build source or configuration readback conflict")
  for record in records.values():
    if not verify_image_id(engine, record["image_id"]):
      raise Rejected("test build image readback conflict")
  provider_image_id = records["provider"]["image_id"]
  prior = read_test_receipt(state, bundle)
  if prior is not None:
    if prior["test_source_sha256"] != test_sha256:
      raise Rejected("test source readback conflict")
    print("test verified")
    return

  environment = dict(os.environ)
  environment["PYTHONDONTWRITEBYTECODE"] = "1"
  environment["GIT_TERMINAL_PROMPT"] = "0"
  environment["MAVEN_SKIP_RC"] = "1"
  before_surefire = keycloakctl_local_gates.surefire_report_snapshot(root=ROOT)
  java_tests_command = ["mvn", "--offline", "--batch-mode", "--no-transfer-progress", "package"]
  try:
    java_tests = subprocess.run(java_tests_command, cwd=ROOT, env=environment,
        capture_output=True, text=True, check=False, timeout=900)
  except (OSError, subprocess.TimeoutExpired):
    record_test_failure(state, "java-tests")
    raise Unavailable("offline Java test suite failed") from None
  if java_tests.returncode:
    record_test_failure(state, "java-tests")
    raise Unavailable("offline Java test suite failed")

  before_json = json.dumps({str(path): list(facts) for path, facts in before_surefire.items()},
                           sort_keys=True, separators=(",", ":"))
  surefire_command = [sys.executable, "-m", "scripts.keycloakctl_local_gates",
                      "verify-surefire", "--before-json", before_json]
  try:
    surefire = subprocess.run(surefire_command, cwd=ROOT, env=environment,
        capture_output=True, text=True, check=False, timeout=120)
  except (OSError, subprocess.TimeoutExpired):
    record_test_failure(state, "surefire")
    raise Unavailable("Surefire verification failed") from None
  if surefire.returncode:
    record_test_failure(state, "surefire")
    raise Unavailable("Surefire verification failed")

  try:
    python_tests = subprocess.run([sys.executable, "-m", "scripts.keycloakctl_local_gates", "python-tests"],
        cwd=ROOT, env=environment, capture_output=True, text=True, check=False,
        timeout=PYTHON_TEST_STAGE_TIMEOUT_SECONDS)
  except (OSError, subprocess.TimeoutExpired) as error:
    record_test_failure(state, "python-tests",
                        python_suite_execution_diagnostics(error))
    raise Unavailable("Python acceptance suite failed") from None
  if python_tests.returncode:
    record_test_failure(state, "python-tests", python_suite_failure_diagnostics(python_tests))
    raise Unavailable("Python acceptance suite failed")

  compile_command = [sys.executable, "-m", "scripts.keycloakctl_local_gates", "python-compile"]
  try:
    python_compile = subprocess.run(compile_command, cwd=ROOT, env=environment,
        capture_output=True, text=True, check=False, timeout=120)
  except (OSError, subprocess.TimeoutExpired):
    record_test_failure(state, "python-compile")
    raise Unavailable("Python compilation failed") from None
  if python_compile.returncode:
    record_test_failure(state, "python-compile")
    raise Unavailable("Python compilation failed")

  smoke_command = [engine, "run", "--rm", "--network=none", "--entrypoint",
                   "/opt/keycloak/bin/kc.sh", provider_image_id, "--version"]
  try:
    smoke = subprocess.run(smoke_command, cwd=ROOT, capture_output=True, text=True,
                           check=False, timeout=120)
    from scripts.keycloakctl_source import java_21_runtime
  except (OSError, subprocess.TimeoutExpired):
    record_test_failure(state, "image-smoke")
    raise Unavailable("provider image smoke failed") from None
  smoke_output = smoke.stdout + smoke.stderr
  if (smoke.returncode or "Keycloak 26.8.0" not in smoke_output
      or not java_21_runtime(smoke_output)):
    record_test_failure(state, "image-smoke")
    raise Unavailable("provider image smoke failed")

  fixture_image_id = records["rp-fixture"]["image_id"]
  fixture_smoke_command = [engine, "run", "--rm", "--network=none", fixture_image_id, "--smoke"]
  try:
    fixture_smoke = subprocess.run(fixture_smoke_command, cwd=ROOT, capture_output=True,
        text=True, check=False, timeout=120)
  except (OSError, subprocess.TimeoutExpired):
    record_test_failure(state, "rp-fixture-smoke")
    raise Unavailable("RP fixture image smoke failed") from None
  if fixture_smoke.returncode or fixture_smoke.stdout.strip() != "RP fixture smoke passed":
    record_test_failure(state, "rp-fixture-smoke")
    raise Unavailable("RP fixture image smoke failed")

  fixture_help_command = [engine, "run", "--rm", "--network=none",
      fixture_image_id, "--help"]
  try:
    fixture_help = subprocess.run(fixture_help_command, cwd=ROOT, capture_output=True,
        text=True, check=False, timeout=120)
  except (OSError, subprocess.TimeoutExpired):
    record_test_failure(state, "rp-fixture-smoke")
    raise Unavailable("RP fixture image service CLI smoke failed") from None
  required_service_options = ("--serve", "--issuer", "--client-id", "--public-origin",
                              "--route-prefix", "--bind-host", "--port")
  if (fixture_help.returncode
      or any(option not in fixture_help.stdout for option in required_service_options)):
    record_test_failure(state, "rp-fixture-smoke")
    raise Unavailable("RP fixture image service CLI smoke failed")

  diff_command = [sys.executable, "-m", "scripts.keycloakctl_local_gates", "diff-check"]
  try:
    diff_check = subprocess.run(diff_command, cwd=ROOT, env=environment,
        capture_output=True, text=True, check=False, timeout=120)
  except (OSError, subprocess.TimeoutExpired):
    record_test_failure(state, "diff-check")
    raise Unavailable("diff check failed") from None
  if diff_check.returncode:
    record_test_failure(state, "diff-check")
    raise Unavailable("diff check failed")

  receipt: dict | None = None
  try:
    if test_source_digest() != test_sha256:
      record_test_failure(state, "test-inputs-changed")
      raise Unavailable("test inputs changed during execution")
    receipt = {"version": 2, "run_id": state["run_id"], "status": "complete",
               "build_sha256": bundle["digest"], "test_source_sha256": test_sha256,
               "config_sha256": state["config_sha256"], "provider_image_id": provider_image_id,
               "steps": [{"name": name, "status": "pass"} for name in TEST_STEPS]}
    with open_directory((*RUNS, state["run_id"])) as directory:
      write_exclusive(directory, "test.json", canonical_json(receipt))
  except FileExistsError:
    existing = read_test_receipt(state, bundle)
    if receipt is None or existing is None or existing != receipt:
      raise Rejected("test state readback conflict") from None
  except (OSError, ValueError):
    raise Rejected("test state storage error") from None
  print("test verified")


def make_parser() -> Parser:
  local_plans = "\n".join(
      f"  {profile}: {' -> '.join(PLANS[profile])}" for profile in LOCAL_PROFILES)
  historical_plans = "\n".join(
      f"  {profile}: {' -> '.join(PLANS[profile])}" for profile in LIVE_PROFILES)
  help_text = f"""\
Profiles: `dev` and `ci` are local profiles; `readiness` and `qualification` are
separate run profiles. `setup` and `full` accept all four. `full --new-run`
allocates a unique run ID; `full --run-id RUN_ID` resumes only that existing
run. Both forms perform local preflight/build/test, seal a local-only run-intent,
and stop before publish or any other remote mutation. For readiness and qualification
this is still local preparation only; it does not call the remote preflight adapter.
`full` has no live-operation flag. `wallet-login-qualification --run-id RUN_ID
--allow-live` is a separate live capability bound to the already-built provider
image in that local run; it is not a `full` profile or the fixed ten-case
qualification profile.
{local_plans}

Profile plans available in the phase model (not all phases are implemented):
{historical_plans}

`preflight` requires `--allow-live` on every standalone invocation before it
reads the run manifest; for local profiles this permits only local tool/engine
checks. For readiness and qualification, standalone preflight additionally
performs existing read-only remote target probes after required operator inputs/route attestation; it does not mutate remote state and is not approval. `full` does not invoke those remote probes.

Run-intent-bound remote operations are `publish`, `deploy`, `configure`,
`integration-test`, `verify readiness`, `verify qualification`, and `teardown`.
`verify readiness` makes up to 40 bounded HTTPS OIDC discovery requests to
`remote.public_origin`, then drives a one-shot synthetic-user RP callback via the
public origin. Its sanitized record marks public denial policy inconclusive, so
no full readiness pass is claimed. Discovery retries I/O/timeout, malformed-JSON,
and non-200 failures every 3 seconds, with a 10-second timeout per request.
Redirects and issuer mismatches are rejected immediately. It does not change
Tailscale Serve, proxy, or tunnel configuration and does not advance phase state.
Schema v4 uses distinct
normal-operation and cleanup-only teardown scopes, v3 binds no `window`, and
v1/v2 remain historical formats. `--allow-live` on the current invocation is
sufficient authorization to initiate its one run-intent-bound operation. This
may start Tailscale SSH and trigger Tailscale authentication; that authentication establishes transport identity, not an
additional approval. No external approval record, reference/hash, or status
reader is required. Optional `--approval-ref`/`--approval-sha256` legacy
metadata is not required and does not authorize an action. `publish` transfers
the two exact same-run image IDs over Tailscale SSH, records a durable
per-image attempted state before each transfer, and records only a verified
write-once target-manifest readback. An unresolved attempt blocks replay.
This is candidate-only implementation evidence, not a live transfer or
criterion acceptance. `deploy` supports schema-v6/v7 legacy topology and schema-v8 Serve-backed topology; schema-v5 intents are teardown-only. V6/V7 preserve their intent-bound Caddyfile/Asset Links artifacts, private Keycloak/RP backends, and target Tailscale Caddy ports 443/8443. V8 publishes only target-IP :8443, keeps the backends private, and treats persistent host-owned Tailscale Serve on standard HTTPS :443 as a read-only Asset Links dependency; the run-owned Caddy lifecycle does not stage or mount Asset Links. V7 is the readiness contract and omits the unused helper-JAR digest; v6 retains its prior helper binding. `verify readiness` reads back the run-intent, attempt journal, and ownership record, then creates a strong synthetic user with a one-shot helper and exercises the real RP callback. Plaintext credentials remain in helper memory; public route and management denial policies stay inconclusive until exact statuses are adopted.
`teardown` uses the durable
journal to preflight ownership, remove exact run-owned resources with readback,
then remove the bootstrap secret/private files only after verifying the exact
temporary admin is gone. These lifecycle paths have fake-adapter coverage only;
no live deployment, configure, or teardown has been exercised. Every remote
invocation is separately authorized by its own `--allow-live`; authorization is
not persisted. Commands fail before mutation unless the authenticated target
matches the sealed run-intent.
`promote --allow-publish` is a separate existing registry publication gate,
unrelated to remote Keycloak actions.

The offline and CI acceptance profiles run the same provider and RP fixture
image builds/smokes, retain local images, and record cleanup as not run.
Issue #74 remains incomplete. Each remote action is authorized only when its
invocation supplies `--allow-live`. `verify readiness` now has an offline-tested synthetic OIDC callback path, but its
public denial policy is inconclusive; DNS/TLS, proxy routing, and App Links are
not fully qualified. Live #66 case execution and qualification remain unavailable. The offline `record-qualification-evidence` command accepts only an explicit checkpoint, binds its fixed ten-case expected observations to the canonical projection and same-run intent digest, and requires case entries in canonical projection order. Observation subsets may be supplied in any order and are normalized into projection order. A well-formed incomplete checkpoint with explicit unobserved observations writes a mode-0600 write-once `qualification-diagnostic.json` preserving distinct per-case statuses and safe evidence owner/link; it claims the run first in `qualification-outcome-claim.json`, which binds the exact record type and canonical bytes digest across receipt/diagnostic choices. A retry may finish a missing record only from the identical claim and exact bytes. It is diagnostic-only, non-qualifying, and not an integrated #66 receipt. It never writes the final `qualification-receipt.json`. Complete receipts remain sanitized and always `non_qualifying`. Operator-supplied observations remain unverified; neither record proves a live run or Issue #74/#66 completion. Malformed cases or observation partitions write neither record nor claim. Production deploy/configure/teardown implementations are not evidence
of live acceptance.
"""
  parser = Parser(prog="keycloakctl", description=__doc__, allow_abbrev=False, epilog=help_text,
                  formatter_class=argparse.RawDescriptionHelpFormatter)
  commands = parser.add_subparsers(dest="command", required=True)
  authorization_help = (" --allow-live on this invocation is sufficient authorization to initiate its one "
                        "run-intent-bound remote operation. It may start Tailscale SSH and prompt for "
                        "Tailscale authentication, which verifies transport identity rather than approval. "
                        "Optional legacy --approval-ref/--approval-sha256 metadata is not required and does "
                        "not authorize an action.")
  def add_live_authorization_arguments(command):
    command.add_argument("--allow-live", action="store_true",
                         help="authorize initiating this bound remote operation")
    command.add_argument("--approval-ref", metavar="REF",
                         help="optional legacy audit metadata; not required or authorization")
    command.add_argument("--approval-sha256", metavar="HASH",
                         help="optional legacy audit metadata; not required or authorization")

  descriptions = {"setup": "prepare or reopen a local run", "validate-config": "validate non-secret JSON offline",
                  "validate-artifacts": "validate adopted-design baseline/projection artifacts offline",
                  "acceptance": "run local acceptance stages and write a durable receipt",
                  **{name: description + (authorization_help if name in LIVE_PHASES or name in ("verify", "preflight") else "")
                     for name, description in PHASE_HELP.items()},
                  "full": "run local preflight/build/test, seal local run-intent, and stop before remote mutations"}
  descriptions["promote"] = PHASE_HELP["promote"] + (
      "; a separate existing publication gate requiring --allow-publish, not environment owner approval")
  for name, description in descriptions.items():
    command = commands.add_parser(name, help=description, description=description, allow_abbrev=False)
    if name not in ("acceptance", "validate-artifacts", "deploy", "wallet-login-intent", "wallet-login-qualification"):
      command.add_argument("--config", required=name in ("validate-config", "full", "configure", "teardown"), metavar="FILE",
                           help="non-secret JSON file, relative to the caller if not absolute")
    if name == "validate-artifacts":
      command.add_argument("--baseline", required=True, metavar="FILE",
                           help="content-addressed baseline in the private XDG baseline store")
      command.add_argument("--projection", required=True, metavar="FILE",
                           help="public canonical source-bound case projection JSON")
      command.add_argument("--config", required=True, metavar="FILE",
                           help="exact non-secret runtime configuration bytes")
    if name == "full":
      command.add_argument("--baseline", required=True, metavar="FILE",
                           help="content-addressed baseline in the private XDG baseline store")
      command.add_argument("--projection", required=True, metavar="FILE",
                           help="public canonical source-bound case projection JSON")
      command.add_argument("--run-plan", required=True, metavar="FILE",
                           help="candidate-local schema-backed run scope input")
    if name == "deploy":
      command.add_argument("--config", required=True, metavar="FILE",
                           help="same exact non-secret runtime config used to seal the run")
      command.add_argument("--assetlinks", metavar="FILE",
                           help="exact Asset Links bytes bound by a schema-v6/v7 intent")
      add_live_authorization_arguments(command)
    if name == "preflight":
      command.add_argument("--baseline", metavar="FILE",
                           help="content-addressed baseline in the private XDG baseline store")
      command.add_argument("--projection", metavar="FILE",
                           help="exact adopted-design case-projection bytes; required for remote preflight")
    if name == "configure":
      command.add_argument("--baseline", required=True, metavar="FILE",
                           help="content-addressed baseline in the private XDG baseline store")
      command.add_argument("--projection", required=True, metavar="FILE",
                           help="public canonical source-bound case projection JSON")
      command.add_argument("--assetlinks", metavar="FILE",
                           help="exact Asset Links bytes bound by a schema-v6/v7 intent")
    if name == "acceptance":
      command.add_argument("--profile", choices=("offline", "ci"), required=True)
      command.add_argument("--pull-base-images", action="store_true",
                           help="pull digest-pinned Dockerfile bases before local image builds (offline profile only)")
    elif name in ("setup", "validate-config", "full"):
      profile_choices = config_fields()["profile"]["enum"] if name == "validate-config" else (
          FULL_PROFILES if name == "full" else PROFILES)
      command.add_argument("--profile", choices=profile_choices,
                           required=name == "full")
    if name == "full":
      selection = command.add_mutually_exclusive_group(required=True)
      selection.add_argument("--new-run", action="store_true")
      selection.add_argument("--run-id")
    elif name not in ("validate-config", "validate-artifacts", "acceptance"):
      command.add_argument("--run-id", required=name not in ("setup", "promote"))
    if (name in LIVE_PHASES or name in ("verify", "preflight")) and name != "deploy":
      add_live_authorization_arguments(command)
    if name == "verify":
      command.add_argument("scope", choices=LIVE_PROFILES)
      command.add_argument("--assetlinks", metavar="FILE",
                           help="exact Asset Links bytes bound by a schema-v6/v7 readiness intent")
    if name == "promote":
      command.add_argument("--receipt", required=True, help="reviewed promotion receipt")
      command.add_argument("--allow-publish", action="store_true", help="required on this invocation")
      command.add_argument("--destination", required=True, help="explicit docker:// registry/repository:rc-tag")
    if name == "wallet-login-qualification":
      command.add_argument("--allow-live", action="store_true", required=True,
                           help="authorize this live qualification attempt only")
  evidence = commands.add_parser(
      "record-qualification-evidence",
      help="validate explicit local #66 observations and write a non-qualifying receipt",
      description=("ingest an operator-supplied checkpoint only; does not execute cases, "
                   "authenticate evidence, or qualify Issue #66"), allow_abbrev=False)
  evidence.add_argument("--run-id", required=True)
  evidence.add_argument("--checkpoint", required=True, metavar="FILE",
                        help="explicit strict JSON observation input; never fetched implicitly")
  fingerprints = commands.add_parser(
      "image-fingerprints", help="print image source/artifact fingerprints",
      description="print image source/artifact fingerprints", allow_abbrev=False)
  fingerprints.add_argument("--target", choices=IMAGE_FINGERPRINT_TARGETS, required=True)
  fingerprints.add_argument("--field", choices=("image_source_sha256", "image_artifacts_sha256"),
                            required=True)
  images = commands.add_parser(
      "images", help="manage local image retention", description="manage local image retention",
      allow_abbrev=False)
  images.add_argument("--engine", choices=("podman", "docker"),
                      help="container engine (default: CONTAINER_ENGINE, then Podman/Docker)")
  image_actions = images.add_subparsers(dest="image_action", required=True)
  cleanup = image_actions.add_parser(
      "cleanup", help="remove expired, inactive repository-built images only", allow_abbrev=False)
  cleanup.add_argument("--max-age-days", type=int, help="retention age in days")
  for action in ("pin", "unpin"):
    pin = image_actions.add_parser(action, help=f"{action} a named local image retention tag",
                                   allow_abbrev=False)
    pin.add_argument("image")
    pin.add_argument("name")
  extend = image_actions.add_parser(
      "extend", help="extend local image retention for a bounded number of days", allow_abbrev=False)
  extend.add_argument("image")
  extend.add_argument("days", type=int)
  return parser


def acceptance_source_provenance() -> dict:
  """Return shared keycloakctl provenance for the current source tree."""
  from scripts.keycloakctl_source import fingerprint_source, local_source_provenance
  return {**local_source_provenance(ROOT), **fingerprint_source(root=ROOT)}


def surefire_report_snapshot() -> dict[Path, tuple[int, int, int]]:
  return keycloakctl_local_gates.surefire_report_snapshot(root=ROOT)


def verify_surefire_reports(before_maven: dict[Path, tuple[int, int, int]] | None = None) -> int:
  return keycloakctl_local_gates.verify_surefire_reports(before_maven, root=ROOT)


def verify_diff_check() -> int:
  return keycloakctl_local_gates.verify_diff_check(root=ROOT)


def verify_provider_registration() -> int:
  return keycloakctl_local_gates.verify_provider_registration(root=ROOT)


def write_acceptance_receipt(receipt: dict) -> Path:
  directory = ROOT / "target/keycloakctl/acceptance"
  directory.mkdir(parents=True, exist_ok=True)
  path = directory / f"{receipt['run_id']}.json"
  temporary = directory / f".{receipt['run_id']}.tmp"
  with temporary.open("xb") as output:
    output.write(canonical_json(receipt))
    output.flush()
    os.fsync(output.fileno())
  os.replace(temporary, path)
  return path


def run_acceptance(profile: str, *, pull_base_images: bool = False) -> int:
  """Run the local offline acceptance profile and persist its outcome."""
  if profile not in ("offline", "ci"):
    print("error: acceptance supports only the offline and ci profiles", file=sys.stderr)
    return 2
  if pull_base_images and profile != "offline":
    print("error: --pull-base-images is supported only for the offline profile", file=sys.stderr)
    return 2
  try:
    source = acceptance_source_provenance()
  except (OSError, UnicodeError, RuntimeError, ValueError):
    receipt = {"version": 2, "run_id": uuid4().hex, "profile": profile,
               "status": "failed", "source": {"provenance_status": "unavailable"},
               "stages": [{"name": "source-provenance", "status": "fail"},
                          {"name": "cleanup", "status": "not_run"}]}
    try:
      path = write_acceptance_receipt(receipt)
    except OSError:
      print("error: acceptance source provenance unavailable; failure receipt could not be written",
            file=sys.stderr)
      return 2
    print(f"error: acceptance source provenance unavailable; receipt: {path}", file=sys.stderr)
    return 2
  receipt = {"version": 2, "run_id": uuid4().hex, "profile": profile,
             "status": "running", "source": source, "stages": []}
  try:
    if pull_base_images:
      status = acceptance_run_stages(profile, receipt, pull_base_images=True)
    else:
      status = acceptance_run_stages(profile, receipt)
  except Exception:
    status = 2
  if status:
    receipt["status"] = "failed"
    try:
      path = write_acceptance_receipt(receipt)
    except OSError:
      print("error: acceptance failure receipt could not be written", file=sys.stderr)
      return 2
    failed_stages = [stage["name"] for stage in receipt["stages"]
                     if stage["status"] == "fail"]
    if failed_stages:
      stage_list = ", ".join(failed_stages)
      print(f"error: acceptance stage failed ({stage_list}); receipt: {path}",
            file=sys.stderr)
    else:
      print(f"error: acceptance stage failed; receipt: {path}", file=sys.stderr)
    return 2
  receipt["status"] = "complete"
  try:
    path = write_acceptance_receipt(receipt)
    stored = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_members)
    if stored != receipt:
      raise ValueError
  except (OSError, UnicodeError, ValueError, TypeError, json.JSONDecodeError):
    print("error: acceptance receipt verification failed", file=sys.stderr)
    return 2
  print(f"acceptance verified: {path}")
  return 0


def pinned_container_base_images(root: Path = ROOT) -> tuple[str, ...]:
  """Return unique digest-pinned external bases from repository Dockerfiles."""
  dockerfiles = (root / "container/Dockerfile", root / "container/rp-fixture/Dockerfile")
  images = []
  seen_images = set()
  for dockerfile in dockerfiles:
    stages = set()
    try:
      lines = dockerfile.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
      raise RuntimeError("container Dockerfile unavailable") from None
    for line in lines:
      words = line.partition("#")[0].split()
      if not words or words[0].upper() != "FROM":
        continue
      image_index = 1
      while image_index < len(words) and words[image_index].startswith("--"):
        image_index += 1
      if image_index >= len(words):
        raise RuntimeError("container Dockerfile has an invalid FROM instruction")
      image = words[image_index]
      if image.lower() not in stages:
        if not re.fullmatch(r".+@sha256:[0-9a-f]{64}", image):
          raise RuntimeError("container base images must be pinned by digest")
        if image not in seen_images:
          seen_images.add(image)
          images.append(image)
      alias_index = image_index + 1
      if alias_index + 1 < len(words) and words[alias_index].upper() == "AS":
        stages.add(words[alias_index + 1].lower())
  if not images:
    raise RuntimeError("no pinned container base images found")
  return tuple(images)


def pull_container_base_images(engine: str, *, root: Path = ROOT) -> None:
  """Pull only digest-pinned external bases named by the local Dockerfiles."""
  if engine not in ("docker", "podman"):
    raise ValueError("unsupported local container engine")
  for image in pinned_container_base_images(root):
    try:
      result = subprocess.run([engine, "pull", image], cwd=root, capture_output=True,
                              text=True, check=False, timeout=900)
    except (OSError, subprocess.TimeoutExpired):
      raise RuntimeError("pinned container base image pull failed") from None
    if result.returncode:
      raise RuntimeError("pinned container base image pull failed")


def acceptance_build_bundle(state: dict, config: dict) -> tuple[dict, str]:
  """Read back acceptance images without rerunning the already-passed test suites."""
  bundle = read_build_bundle(state)
  if bundle is None:
    raise Rejected("verified build receipt required before image smoke")
  engine = config.get("engine", "podman")
  if engine not in {"podman", "docker"}:
    raise Rejected("unsupported local test engine")
  try:
    source_sha256 = build_source_digest()
  except (OSError, ValueError):
    raise Rejected("image smoke source inputs unavailable") from None
  records = bundle["records"]
  if (any(record["source_sha256"] != source_sha256 for record in records.values())
      or any(record["config_sha256"] != state["config_sha256"] for record in records.values())):
    raise Rejected("image smoke build source or configuration readback conflict")
  for record in records.values():
    if not verify_image_id(engine, record["image_id"]):
      raise Rejected("image smoke build image readback conflict")
  return bundle, engine


def perform_acceptance_image_smoke(state: dict, config: dict) -> None:
  """Smoke the built provider image after acceptance's test stages have passed."""
  bundle, engine = acceptance_build_bundle(state, config)
  provider_image_id = bundle["records"]["provider"]["image_id"]
  command = [engine, "run", "--rm", "--network=none", "--entrypoint",
             "/opt/keycloak/bin/kc.sh", provider_image_id, "--version"]
  try:
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True,
                            check=False, timeout=120)
    from scripts.keycloakctl_source import java_21_runtime
  except (OSError, subprocess.TimeoutExpired):
    raise Unavailable("provider image smoke failed") from None
  output = result.stdout + result.stderr
  if result.returncode or "Keycloak 26.8.0" not in output or not java_21_runtime(output):
    raise Unavailable("provider image smoke failed")


def perform_acceptance_fixture_smoke(state: dict, config: dict) -> None:
  """Smoke the RP fixture image independently of the already-run Python suite."""
  bundle, engine = acceptance_build_bundle(state, config)
  fixture_image_id = bundle["records"]["rp-fixture"]["image_id"]
  command = [engine, "run", "--rm", "--network=none", fixture_image_id, "--smoke"]
  try:
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True,
                            check=False, timeout=120)
  except (OSError, subprocess.TimeoutExpired):
    raise Unavailable("RP fixture image smoke failed") from None
  if result.returncode or result.stdout.strip() != "RP fixture smoke passed":
    raise Unavailable("RP fixture image smoke failed")
  help_command = [engine, "run", "--rm", "--network=none", fixture_image_id, "--help"]
  try:
    help_result = subprocess.run(help_command, cwd=ROOT, capture_output=True,
                                 text=True, check=False, timeout=120)
  except (OSError, subprocess.TimeoutExpired):
    raise Unavailable("RP fixture image service CLI smoke failed") from None
  required_options = ("--serve", "--issuer", "--client-id", "--public-origin",
                      "--route-prefix", "--bind-host", "--port")
  if (help_result.returncode
      or any(option not in help_result.stdout for option in required_options)):
    raise Unavailable("RP fixture image service CLI smoke failed")


def acceptance_run_stages(profile: str, receipt: dict, *, pull_base_images: bool = False) -> int:
  """Execute offline local gates and retain their run-scoped images."""
  engine = "docker" if os.environ.get("CI", "").lower() == "true" else "podman"
  config = {"version": 1, "profile": "dev", "engine": engine}
  state = create_run(config)
  receipt["run_id"] = state["run_id"]
  write_acceptance_receipt(receipt)
  engine = config["engine"]
  failed = False
  def record(name: str, status: str) -> None:
    receipt["stages"].append({"name": name, "status": status})
    write_acceptance_receipt(receipt)
  def stage(name: str, action) -> bool:
    nonlocal failed
    try:
      action()
      record(name, "pass")
      return True
    except Exception:
      record(name, "fail")
      failed = True
      return False
  try:
    if not stage("preflight", lambda: perform_local_preflight(config, "dev")):
      return 2
    before = surefire_report_snapshot()
    if not stage("java-tests", lambda: require_zero(run_acceptance_command("maven", before))): return 2
    if not stage("surefire", lambda: require_zero(verify_surefire_reports(before))): return 2
    if not stage("provider-service-registration", lambda: require_zero(verify_provider_registration())): return 2
    if not stage("python-tests", lambda: require_zero(run_acceptance_command("python-tests"))): return 2
    if not stage("python-compile", lambda: require_zero(run_acceptance_command("python-compile"))): return 2
    if pull_base_images and not stage("base-image-pull", lambda: pull_container_base_images(engine)): return 2
    if not stage("provider-image-build", lambda: perform_build(state, config)): return 2
    record("rp-fixture-image-build", "pass")
    if not stage("image-smoke", lambda: perform_acceptance_image_smoke(state, config)): return 2
    if not stage("rp-fixture-smoke", lambda: perform_acceptance_fixture_smoke(state, config)): return 2
    if not stage("diff-check", lambda: require_zero(verify_diff_check())): return 2
  finally:
    record("cleanup", "not_run")
  return 2 if failed else 0


def require_zero(result: int) -> None:
  if result != 0:
    raise RuntimeError("acceptance stage failed")


def run_acceptance_command(stage: str, before=None) -> int:
  environment = dict(os.environ)
  environment.update({"PYTHONDONTWRITEBYTECODE": "1", "GIT_TERMINAL_PROMPT": "0", "MAVEN_SKIP_RC": "1"})
  if stage == "maven":
    command = ["mvn", "--batch-mode", "--no-transfer-progress", "package"]
  elif stage == "python-tests":
    return keycloakctl_local_gates.run_python_tests(root=ROOT)
  elif stage == "python-compile":
    return keycloakctl_local_gates.compile_sources(root=ROOT)
  else:
    return 1
  try:
    return subprocess.run(command, cwd=ROOT, env=environment, capture_output=True,
                          text=True, check=False, timeout=900).returncode
  except (OSError, subprocess.TimeoutExpired):
    return 1


def run_image_fingerprints(target: str, field: str) -> int:
  """Print one validated fingerprint for an image target and its build inputs."""
  from scripts.keycloakctl_source import IMAGE_BUILD_ARTIFACTS_BY_TARGET, fingerprint_source
  if target not in IMAGE_BUILD_ARTIFACTS_BY_TARGET:
    raise Rejected("unknown image target")
  if field not in ("image_source_sha256", "image_artifacts_sha256"):
    raise Rejected("unknown image fingerprint field")
  try:
    fingerprints = fingerprint_source(include_build_artifacts=True,
        image_target=target, root=ROOT)
  except (OSError, RuntimeError, ValueError):
    raise Rejected("image fingerprint failed") from None
  value = fingerprints.get(field)
  if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
    raise Rejected("image fingerprint result is invalid")
  print(value)
  return 0


def run_image_lifecycle(args: argparse.Namespace) -> int:
  """Run a public local image-retention operation through the shared helpers."""
  from scripts import image_lifecycle
  try:
    engine = image_lifecycle.selected_engine(args.engine)
    if args.image_action == "cleanup":
      max_age_days = args.max_age_days
      if max_age_days is None:
        max_age_days = int(os.environ.get(
            "DECENT_IMAGE_RETENTION_DAYS", str(image_lifecycle.DEFAULT_RETENTION_DAYS)))
      result = image_lifecycle.cleanup_images(engine, max_age_days=max_age_days)
      print(json.dumps({"status": "pass", **result}, sort_keys=True))
    elif args.image_action == "pin":
      image_lifecycle.pin_image(engine, args.image, args.name)
      print("pin=created")
    elif args.image_action == "unpin":
      image_lifecycle.unpin_image(engine, args.image, args.name)
      print("pin=removed")
    else:
      image_lifecycle.extend_image(engine, args.image, args.days)
      print("retention=extended")
    return 0
  except (OSError, RuntimeError, ValueError) as error:
    print(f"image lifecycle failed: {type(error).__name__}: {error}", file=sys.stderr)
    return 2


def validate_run_intent_inputs(config: dict, profile: str, *, config_raw: bytes) -> None:
  """Validate the exact local configuration bytes before full starts work."""
  parsed = parse_json(config_raw)
  if type(parsed) is not dict or parsed != config or parsed.get("profile") != profile:
    raise ValueError("run intent configuration mismatch")
  if type(parsed.get("version")) is not int or parsed["version"] not in (1, 2, 3, 4):
    raise ValueError("run intent configuration version invalid")


def source_cli_helper_sha256(source: dict, *, include_caddyfile_helper: bool = False) -> str:
  """Fingerprint the captured CLI entry point and its lifecycle helpers."""
  paths = {"keycloakctl", "scripts/keycloakctl_cli.py", "scripts/keycloakctl_source.py"}
  if include_caddyfile_helper:
    paths.add("scripts/issue74_caddyfile.py")
  entries = {entry["path"]: entry for entry in source["files"]
             if type(entry) is dict and entry.get("path") in paths}
  if entries.keys() != paths:
    raise ValueError("CLI/helper identity missing from source manifest")
  return sha256(canonical_json(entries)).hexdigest()


def write_full_seal_completion_marker(state: dict, intent_raw: bytes,
                                      source_manifest_raw: bytes) -> None:
  """Write/read back a completion marker outside target after a full seal."""
  marker_name = f"{state['run_id']}.full-sealed"
  marker_raw = canonical_json({"version": 1, "run_id": state["run_id"],
                               "intent_sha256": sha256(intent_raw).hexdigest(),
                               "source_manifest_sha256": sha256(source_manifest_raw).hexdigest()})
  try:
    with open_directory(RESERVATIONS, create=True) as reservations:
      try:
        write_exclusive(reservations, marker_name, marker_raw)
      except FileExistsError:
        if read_regular(marker_name, dir_fd=reservations, expected_mode=0o600) != marker_raw:
          raise Rejected("run-intent readback conflict") from None
      if read_regular(marker_name, dir_fd=reservations, expected_mode=0o600) != marker_raw:
        raise Rejected("run-intent readback conflict")
  except OSError:
    raise Rejected("run-intent storage unavailable") from None


def validate_persisted_full_intent(state: dict, artifact_hashes: dict[str, str],
    *, source_includes: tuple[str, ...] = (),
    allow_source_drift_for_teardown: bool = False) -> None:
  """Fail closed on prior full-seal evidence before any local work."""
  try:
    with open_directory((*RUNS, state["run_id"])) as directory:
      try:
        intent_raw = read_regular("run-intent.json", dir_fd=directory, expected_mode=0o600)
      except FileNotFoundError:
        intent_raw = None
      try:
        source_raw = read_regular("source-manifest.json", dir_fd=directory,
                                  max_bytes=SOURCE_MANIFEST_MAX_RAW, expected_mode=0o600)
      except FileNotFoundError:
        source_raw = None
      marker_name = f"{state['run_id']}.full-sealed"
      marker_from_run = False
      try:
        with open_directory(RESERVATIONS) as reservations:
          marker_raw = read_regular(marker_name, dir_fd=reservations, expected_mode=0o600)
      except FileNotFoundError:
        marker_raw = None
      if source_raw is not None and intent_raw is None and marker_raw is None:
        with open_directory((*RUNS, state["run_id"])) as directory:
          try:
            read_regular("full-seal-marker.json", dir_fd=directory,
                        max_bytes=65536, expected_mode=0o600)
          except FileNotFoundError:
            pass
          else:
            raise ValueError
      marker = None

      if marker_raw is not None:
        marker = parse_json(marker_raw)
        if (type(marker) is not dict
            or marker.keys() != {"version", "run_id", "intent_sha256", "source_manifest_sha256"}
            or type(marker["version"]) is not int or marker["version"] != 1
            or marker["run_id"] != state["run_id"]
            or type(marker["intent_sha256"]) is not str
            or re.fullmatch(r"[0-9a-f]{64}", marker["intent_sha256"]) is None
            or type(marker["source_manifest_sha256"]) is not str
            or re.fullmatch(r"[0-9a-f]{64}", marker["source_manifest_sha256"]) is None
            or canonical_json(marker) != marker_raw):
          raise ValueError


      source_includes = tuple(source_includes)
      if allow_source_drift_for_teardown and (
          intent_raw is None or source_raw is None or marker_raw is None):
        raise ValueError
      if source_raw is not None:
        source_document = parse_json(source_raw)
        source_includes = tuple(entry["path"] for entry in source_document.get("files", [])
                                if type(entry) is dict and type(entry.get("path")) is str)
        if (not allow_source_drift_for_teardown
            and capture_source_manifest(includes=source_includes) != source_raw):
          raise ValueError
      if intent_raw is None and source_raw is not None and marker_raw is None:
        # An interrupted pre-seal run may resume only while the captured source is unchanged.
        return
      if intent_raw is None and source_raw is None:
        if marker_raw is not None:
          raise ValueError
        return
      if marker_raw is not None and (intent_raw is None or source_raw is None or marker is None
          or sha256(intent_raw).hexdigest() != marker["intent_sha256"]
          or sha256(source_raw).hexdigest() != marker["source_manifest_sha256"]):
        raise ValueError
      if source_raw is None:
        raise ValueError
      source_includes = tuple(source_includes)
      if (not allow_source_drift_for_teardown
          and capture_source_manifest(includes=source_includes) != source_raw):
        raise ValueError
      source = parse_json(source_raw)
      if (type(source) is not dict or source.keys() != {"version", "files"}
          or type(source["version"]) is not int or source["version"] != 1
          or type(source["files"]) is not list
          or canonical_json(source) != source_raw):
        raise ValueError
      if intent_raw is None:
        # The source manifest is durably installed before the intent; a crash
        # here is safe to resume only while the exact captured inputs still match.
        if marker_raw is not None:
          raise ValueError
        return
      intent = parse_json(intent_raw)
      intent_schema_version = (8 if intent.get("schema_version") == 8 else
                               7 if intent.get("schema_version") == 7 else
                               6 if intent.get("schema_version") == 6 else
                               5 if intent.get("schema_version") == 5 else
                               4 if intent.get("schema_version") == 4 else
                               3 if intent.get("schema_version") == 3 else
                               2 if intent.get("schema_version") == 2 else 1)
      expected_keys = {"document_type", "schema_version", "run_id", "profile", "config_sha256", "baseline_sha256",
                       "projection_sha256", "build_sha256", "test_source_sha256",
                       "source_manifest_sha256", "source_manifest_count", "cli_helper_sha256",
                       "provider_image_id", "rp_fixture_image_id", "build_receipt_sha256",
                       "test_receipt_sha256", "status", "scope"}
      if intent_schema_version == 1:
        if artifact_hashes.get("run_plan_sha256"):
          # The first full-seal schema gains a run plan but predates v2 scope.
          expected_keys.update({"run_plan_sha256", "baseline_pointer", "target", "operations",
                                "case_ids", "assigned_operators", "window"})
      elif intent_schema_version == 2:
        expected_keys.update({"run_plan_sha256", "baseline_pointer", "target", "operations",
                              "case_ids", "assigned_operators", "window", "planned_remote_operations"})
      elif intent_schema_version == 3:
        expected_keys.update({"run_plan_sha256", "baseline_pointer", "target", "operations",
                              "case_ids", "assigned_operators", "planned_remote_operations"})
      elif intent_schema_version == 4:
        expected_keys.update({"run_plan_sha256", "baseline_pointer", "target", "operations",
                              "case_ids", "assigned_operators", "remote_operations", "cleanup_operations"})
      elif intent_schema_version == 5:
        expected_keys.update({"run_plan_sha256", "baseline_pointer", "target", "operations",
                              "case_ids", "assigned_operators", "remote_operations", "cleanup_operations",
                              "helper_jar_sha256"})
      elif intent_schema_version == 6:
        expected_keys.update({"run_plan_sha256", "baseline_pointer", "target", "operations",
                              "case_ids", "assigned_operators", "remote_operations", "cleanup_operations",
                              "helper_jar_sha256", "caddy_image_id", "caddyfile_sha256",
                              "assetlinks_sha256", "caddy_tls", "run_topology"})
      elif intent_schema_version == 7:
        expected_keys.update({"run_plan_sha256", "baseline_pointer", "target", "operations",
                              "case_ids", "assigned_operators", "remote_operations", "cleanup_operations",
                              "caddy_image_id", "caddyfile_sha256", "assetlinks_sha256",
                              "caddy_tls", "run_topology"})
      elif intent_schema_version == 8:
        expected_keys.update({"run_plan_sha256", "baseline_pointer", "target", "operations",
                              "case_ids", "assigned_operators", "remote_operations", "cleanup_operations",
                              "caddy_image_id", "caddyfile_sha256", "assetlinks_sha256",
                              "caddy_tls", "run_topology", "assetlinks_dependency"})
      validate_run_intent_document(intent)
      if (type(intent) is not dict or intent.keys() != expected_keys
          or (intent_schema_version in (2, 3, 4, 5, 6, 7, 8) and "run_plan_sha256" not in artifact_hashes)
          or (intent_schema_version in (2, 3) and
              artifact_hashes.get("planned_remote_operations") != (
                  ["publish"] if intent_schema_version == 2 else ["publish", "deploy"]))
          or (intent_schema_version in (5, 6)
              and artifact_hashes.get("helper_jar_sha256") != intent.get("helper_jar_sha256"))
          or (intent_schema_version in (4, 5, 6, 7, 8) and
              (artifact_hashes.get("remote_operations") != intent.get("remote_operations")
               or artifact_hashes.get("cleanup_operations") != intent.get("cleanup_operations")
               ))
          or intent["document_type"] != "keycloakctl-local-run-intent"
          or type(intent["schema_version"]) is not int or intent["schema_version"] != intent_schema_version
          or intent["run_id"] != state["run_id"] or intent["profile"] != state["profile"]
          or intent["config_sha256"] != state["config_sha256"]
          or intent["baseline_sha256"] != artifact_hashes["baseline_sha256"]
          or intent["projection_sha256"] != artifact_hashes["projection_sha256"]
          or any(intent[field] != artifact_hashes[field] for field in
                 ("run_plan_sha256", "baseline_pointer", "operations",
                  "case_ids", "assigned_operators", "planned_remote_operations", "remote_operations",
                  "cleanup_operations", "helper_jar_sha256", "caddy_image_id",
                  "caddyfile_sha256", "assetlinks_sha256", "caddy_tls", "run_topology")
                  if field in artifact_hashes and field in intent)
          or (intent_schema_version in (1, 2) and "window" in artifact_hashes
              and intent.get("window") != artifact_hashes["window"])
          or ("target" in artifact_hashes and any(
              intent["target"].get(field) != artifact_hashes["target"].get(field)
              for field in ("tailscale_node_id", "dns_name", "os_account")
              if field in artifact_hashes["target"]))
          or any(type(intent[field]) is not str
                 or re.fullmatch(r"[0-9a-f]{64}", intent[field]) is None
                 for field in ("build_sha256", "test_source_sha256", "cli_helper_sha256",
                               "build_receipt_sha256", "test_receipt_sha256"))
          or any(type(intent[field]) is not str
                 or re.fullmatch(r"sha256:[0-9a-f]{64}", intent[field]) is None
                 for field in ("provider_image_id", "rp_fixture_image_id"))
          or intent["status"] != "verified" or intent["scope"] != "local-only"
          or intent["source_manifest_sha256"] != sha256(source_raw).hexdigest()
          or type(intent["source_manifest_count"]) is not int
          or intent["source_manifest_count"] != len(source["files"])):
        raise ValueError
      if type(intent.get("baseline_pointer")) is not dict or type(intent["baseline_pointer"].get("revision")) is not int:
        raise ValueError
      if (type(intent["source_manifest_count"]) is not int
          or type(intent["baseline_pointer"]) is not dict
          or type(intent["baseline_pointer"].get("revision")) is not int
          or type(intent["schema_version"]) is not int):
        raise ValueError
      if canonical_json(intent) != intent_raw:
        raise ValueError
      bundle = read_build_bundle(state)
      test_receipt = None if bundle is None else read_test_receipt(state, bundle)
      if (bundle is None or test_receipt is None
          or sha256(canonical_json(bundle)).hexdigest() != intent["build_sha256"]
          or test_receipt["test_source_sha256"] != intent["test_source_sha256"]
          or sha256(canonical_json(bundle["receipt"])).hexdigest() != intent["build_receipt_sha256"]
          or sha256(canonical_json(test_receipt)).hexdigest() != intent["test_receipt_sha256"]
          or bundle["records"]["provider"]["image_id"] != intent["provider_image_id"]
          or bundle["records"]["rp-fixture"]["image_id"] != intent["rp_fixture_image_id"]
          or intent["cli_helper_sha256"] != source_cli_helper_sha256(
              source, include_caddyfile_helper=intent_schema_version in (6, 7, 8))):
        raise ValueError
  except Rejected:
    raise Rejected("run-intent readback conflict") from None
  except Exception:
    raise Rejected("run-intent readback conflict") from None


def validate_full_intent_input_selection(args: argparse.Namespace, state: dict,
    config: dict, *, config_raw: bytes, baseline_raw: bytes | None = None,
    projection_raw: bytes | None = None, run_plan_raw: bytes | None = None) -> dict[str, str]:
  """Validate selected local run inputs before preflight/build/test side effects."""
  if state["profile"] not in FULL_PROFILES or args.profile != state["profile"]:
    raise Rejected("full profile does not match")
  if sha256(config_raw).hexdigest() != state["config_sha256"]:
    raise Rejected("run configuration readback conflict")
  if (getattr(args, "baseline", None) is None) != (getattr(args, "projection", None) is None):
    raise Rejected("full requires both baseline and projection")
  if getattr(args, "baseline", None) is None:
    raise Rejected("full requires baseline and projection for intent sealing")
  if getattr(args, "run_plan", None) is None:
    raise Rejected("full requires --run-plan")
  try:
    validate_run_intent_inputs(config, state["profile"], config_raw=config_raw)
    baseline_raw = (read_restricted_baseline(args.baseline)
                    if baseline_raw is None else baseline_raw)
    projection_raw = (read_bounded_regular(args.projection, 65536)
                      if projection_raw is None else projection_raw)
    run_plan_path = getattr(args, "run_plan", None)
    if not run_plan_path:
      raise Rejected("full requires --run-plan")
    run_plan_raw = (read_bounded_regular(run_plan_path, 65536)
                    if run_plan_raw is None else run_plan_raw)
    artifacts = validate_artifact_bytes(baseline_raw, projection_raw, config_raw)
    run_plan = validate_run_plan_bytes(run_plan_raw, state["profile"],
                                       baseline_raw, projection_raw, config_raw)
    return {**artifacts, **run_plan}
  except Rejected:
    raise
  except (OSError, UnicodeError, ValueError, TypeError, RecursionError):
    raise Rejected("invalid artifacts or bindings") from None


def validate_full_intent_selection_bytes(args, state: dict, config: dict,
    *, config_raw: bytes, baseline_raw: bytes, projection_raw: bytes,
    run_plan_raw: bytes) -> dict[str, str]:
  """Validate already-captured input bytes without reopening caller paths."""
  if state["profile"] not in FULL_PROFILES or args.profile != state["profile"]:
    raise Rejected("full profile does not match")
  if sha256(config_raw).hexdigest() != state["config_sha256"]:
    raise Rejected("run configuration readback conflict")
  validate_run_intent_inputs(config, state["profile"], config_raw=config_raw)
  artifacts = validate_artifact_bytes(baseline_raw, projection_raw, config_raw)
  run_plan = validate_run_plan_bytes(run_plan_raw, state["profile"],
                                     baseline_raw, projection_raw, config_raw)
  return {**artifacts, **run_plan}


SOURCE_MANIFEST_MAX_FILES = 100_000
SOURCE_MANIFEST_MAX_BYTES = 2 * 1024 * 1024 * 1024
SOURCE_MANIFEST_MAX_RAW = 32 * 1024 * 1024
FULL_INPUT_LOCKS_GUARD = threading.Lock()
FULL_INPUT_LOCKS: dict[str, threading.RLock] = {}
SOURCE_MANIFEST_EXCLUDED_PREFIXES = (
    ".git/", ".keycloakctl/", "target/", "scripts/__pycache__/",
    "container/__pycache__/", ".pytest_cache/", "container/.cache/resolver-downloads/",
    "container/identity-src/", "container/registry-src/", "container/sources/",
)


def capture_source_manifest(root: Path | None = None, *, excludes: tuple[str, ...] = (),
                            includes: tuple[str, ...] = ()) -> bytes:
  """Hash tracked and untracked source files after explicit generated exclusions."""
  root = ROOT if root is None else root
  excluded_prefixes = (*SOURCE_MANIFEST_EXCLUDED_PREFIXES, *excludes)
  commands = (
      ["git", "-C", str(root), "-c", "core.quotepath=false", "ls-files", "-z"],
      ["git", "-C", str(root), "-c", "core.quotepath=false", "ls-files", "--others", "-z"],
  )
  paths: set[str] = set()
  for command in commands:
    try:
      process = subprocess.Popen(command, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
      assert process.stdout is not None
      try:
        output = process.stdout.read(SOURCE_MANIFEST_MAX_RAW + 1)
      finally:
        process.stdout.close()
      if len(output) > SOURCE_MANIFEST_MAX_RAW:
        process.terminate()
        process.wait()
        raise Rejected("source manifest selection unavailable")
      returncode = process.wait()
    except Rejected:
      raise
    except OSError:
      raise Rejected("source manifest selection unavailable") from None
    if returncode:
      raise Rejected("source manifest selection unavailable")
    try:
      paths.update(os.fsdecode(raw).encode("utf-8").decode("utf-8")
                   for raw in output.split(b"\0") if raw)
    except (UnicodeError, ValueError):
      raise Rejected("source manifest path invalid") from None

  paths.update(includes)
  excluded = lambda path: path.startswith(excluded_prefixes)
  selected = sorted((path for path in paths if not excluded(path) or path in includes),
                    key=lambda item: item.encode("utf-8"))
  if len(selected) > SOURCE_MANIFEST_MAX_FILES:
    raise Rejected("source manifest exceeds bounds")
  entries = []
  total = 0
  processed: set[str] = set()
  index = 0
  while index < len(selected):
    relative = selected[index]
    index += 1
    if relative in processed:
      continue
    processed.add(relative)
    parts = relative.split("/")
    if (not relative or relative.startswith("/") or "\\\\" in relative
        or any(part in ("", ".", "..") for part in parts)):
      raise Rejected("source manifest path invalid")
    try:
      with ExitStack() as opened:
        directory_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        opened.callback(os.close, directory_fd)
        for part in parts[:-1]:
          directory_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory_fd)
          opened.callback(os.close, directory_fd)
        before = os.stat(parts[-1], dir_fd=directory_fd, follow_symlinks=False)
        if stat.S_ISLNK(before.st_mode):
          target = os.readlink(parts[-1], dir_fd=directory_fd)
          after_link = os.stat(parts[-1], dir_fd=directory_fd, follow_symlinks=False)
          if ((before.st_dev, before.st_ino, before.st_mode, before.st_mtime_ns, before.st_ctime_ns) !=
              (after_link.st_dev, after_link.st_ino, after_link.st_mode, after_link.st_mtime_ns, after_link.st_ctime_ns)):
            raise Rejected("source manifest changed during capture")
          if not target or target.startswith("/") or "\\\\" in target:
            raise Rejected("source manifest contains unsupported symlink")
          target_relative = posixpath.normpath(posixpath.join(posixpath.dirname(relative), target))
          if target_relative in (".", "..") or target_relative.startswith("../") or excluded(target_relative):
            raise Rejected("source manifest contains unsupported symlink")
          target_parts = target_relative.split("/")
          target_directory_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
          opened.callback(os.close, target_directory_fd)
          for target_part in target_parts[:-1]:
            target_directory_fd = os.open(target_part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                           dir_fd=target_directory_fd)
            opened.callback(os.close, target_directory_fd)
          target_info = os.stat(target_parts[-1], dir_fd=target_directory_fd,
                                follow_symlinks=False)
          if not stat.S_ISREG(target_info.st_mode):
            raise Rejected("source manifest contains unsupported symlink target")
          if target_relative not in processed and target_relative not in selected[index:]:
            selected.append(target_relative)
          entries.append({"path": relative, "mode": format(stat.S_IMODE(before.st_mode), "04o"),
                          "sha256": sha256(os.fsencode(target)).hexdigest(),
                          "type": "symlink", "target": target})
          continue
        if not stat.S_ISREG(before.st_mode):
          raise Rejected("source manifest contains unsupported entry")
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
        try:
          opened_info = os.fstat(fd)
          if not stat.S_ISREG(opened_info.st_mode) or (before.st_dev, before.st_ino) != (opened_info.st_dev, opened_info.st_ino):
            raise Rejected("source manifest contains unsupported entry")
          digest = sha256()
          size = 0
          while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
              break
            size += len(chunk)
            total += len(chunk)
            if total > SOURCE_MANIFEST_MAX_BYTES:
              raise Rejected("source manifest exceeds bounds")
            digest.update(chunk)
          after = os.fstat(fd)
          if ((opened_info.st_size, opened_info.st_mtime_ns, opened_info.st_ctime_ns) !=
              (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
              or stat.S_IMODE(opened_info.st_mode) != stat.S_IMODE(after.st_mode) or size != after.st_size):
            raise Rejected("source manifest changed during capture")
        finally:
          os.close(fd)
    except Rejected:
      raise
    except (OSError, ValueError):
      raise Rejected("source manifest input unavailable") from None
    entries.append({"path": relative, "mode": format(stat.S_IMODE(before.st_mode), "04o"),
                    "sha256": digest.hexdigest()})
  entries.sort(key=lambda entry: entry["path"].encode("utf-8"))
  if len(entries) > SOURCE_MANIFEST_MAX_FILES:
    raise Rejected("source manifest exceeds bounds")
  raw = canonical_json({"version": 1, "files": entries})
  if len(raw) > SOURCE_MANIFEST_MAX_RAW:
    raise Rejected("source manifest exceeds bounds")
  return raw


def full_input_lock(root: Path) -> threading.RLock:
  """Serialize full local phases for each canonical source-tree path."""
  key = str(root.resolve())
  with FULL_INPUT_LOCKS_GUARD:
    lock = FULL_INPUT_LOCKS.get(key)
    if lock is None:
      lock = threading.RLock()
      FULL_INPUT_LOCKS[key] = lock
    return lock


def snapshot_run_state(source: Path, destination: Path) -> None:
  """Copy only regular, run-owned files into a temporary local-phase workspace."""
  if not source.exists():
    raise Rejected("run state unavailable for local snapshot")
  source_info = source.lstat()
  if not stat.S_ISDIR(source_info.st_mode):
    raise Rejected("run state unavailable for local snapshot")
  destination.mkdir(mode=0o700, parents=True)
  for entry in source.iterdir():
    info = entry.lstat()
    target = destination / entry.name
    if stat.S_ISREG(info.st_mode):
      target.write_bytes(read_regular(entry, max_bytes=SOURCE_MANIFEST_MAX_BYTES))
      os.chmod(target, stat.S_IMODE(info.st_mode))
    elif stat.S_ISDIR(info.st_mode) and entry.name == "build-inputs":
      target.mkdir(mode=0o700)
      for artifact in entry.iterdir():
        artifact_info = artifact.lstat()
        if not stat.S_ISREG(artifact_info.st_mode):
          raise Rejected("run build inputs unavailable for local snapshot")
        copied = target / artifact.name
        copied.write_bytes(read_regular(artifact, max_bytes=SOURCE_MANIFEST_MAX_BYTES))
        os.chmod(copied, stat.S_IMODE(artifact_info.st_mode))
    else:
      raise Rejected("run state unavailable for local snapshot")


def archive_snapshot_build_inputs(snapshot: Path, run_id: str) -> None:
  """Keep generated provider build inputs with the run for deterministic resume."""
  artifacts = ("target/decent-keycloak-wallet-authenticator-spike-0.1.0-SNAPSHOT.jar",
               "target/providers/java-json-canonicalization-1.1.jar",
               "target/providers/core-3.4.0.jar")
  paths = [snapshot / relative for relative in artifacts]
  if not all(path.is_file() and not path.is_symlink() for path in paths):
    return
  build_inputs = snapshot / "target/keycloakctl/runs" / run_id / "build-inputs"
  build_inputs.mkdir(mode=0o700, exist_ok=True)
  for path in paths:
    raw = read_regular(path, max_bytes=SOURCE_MANIFEST_MAX_BYTES)
    destination = build_inputs / path.name
    if destination.exists():
      if read_regular(destination, max_bytes=SOURCE_MANIFEST_MAX_BYTES) != raw:
        raise Rejected("run build input readback conflict")
    else:
      write_raw_exclusive(destination, raw, 0o600)


def write_raw_exclusive(path: Path, data: bytes, mode: int) -> None:
  flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
  fd = os.open(path, flags, mode)
  os.fchmod(fd, mode)
  with os.fdopen(fd, "wb") as output:
    output.write(data)
    output.flush()
    os.fsync(output.fileno())


def install_snapshot_run_state(snapshot: Path, run_id: str) -> None:
  """Read back phase outputs into the durable run directory without replacement."""
  source = snapshot / "target/keycloakctl/runs" / run_id
  target_parts = (*RUNS, run_id)
  with open_directory(target_parts, create=True) as target_dir:
    for entry in source.iterdir():
      info = entry.lstat()
      if stat.S_ISREG(info.st_mode):
        raw = read_regular(entry, max_bytes=SOURCE_MANIFEST_MAX_BYTES)
        if entry.name == "manifest.json":
          continue
        try:
          write_exclusive(target_dir, entry.name, raw)
        except FileExistsError:
          if read_regular(entry.name, dir_fd=target_dir,
                          max_bytes=SOURCE_MANIFEST_MAX_BYTES) != raw:
            raise Rejected("run state readback conflict") from None
      elif stat.S_ISDIR(info.st_mode) and entry.name == "build-inputs":
        try:
          os.mkdir(entry.name, 0o700, dir_fd=target_dir)
          os.fsync(target_dir)
        except FileExistsError:
          pass
        build_dir = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=target_dir)
        try:
          for artifact in entry.iterdir():
            if not artifact.is_file() or artifact.is_symlink():
              raise Rejected("run build inputs unavailable for readback")
            raw = read_regular(artifact, max_bytes=SOURCE_MANIFEST_MAX_BYTES)
            try:
              write_exclusive(build_dir, artifact.name, raw)
            except FileExistsError:
              if read_regular(artifact.name, dir_fd=build_dir,
                              max_bytes=SOURCE_MANIFEST_MAX_BYTES) != raw:
                raise Rejected("run build input readback conflict") from None
        finally:
          os.close(build_dir)
      else:
        raise Rejected("run state unavailable for readback")
  reservation_source = snapshot.joinpath(*RESERVATIONS)
  for marker in reservation_source.iterdir():
    if marker.name == run_id:
      continue
    raw = read_regular(marker, max_bytes=65536, expected_mode=0o600)
    with open_directory(RESERVATIONS, create=True) as reservations:
      try:
        write_exclusive(reservations, marker.name, raw)
      except FileExistsError:
        if read_regular(marker.name, dir_fd=reservations, expected_mode=0o600) != raw:
          raise Rejected("run-intent readback conflict") from None
      if read_regular(marker.name, dir_fd=reservations, expected_mode=0o600) != raw:
        raise Rejected("run-intent readback conflict")


@contextmanager
def full_input_snapshot(source_manifest_raw: bytes, run_id: str, selected_paths: dict[str, bytes]):
  """Run local phases against a private materialization of the validated inputs."""
  original_root = ROOT
  try:
    from scripts import keycloakctl_source as source_module
    original_source_root = source_module.ROOT
  except ImportError:
    source_module = None
    original_source_root = None
  try:
    source = parse_json(source_manifest_raw)
    if type(source) is not dict or source.keys() != {"version", "files"} \
        or type(source["files"]) is not list or canonical_json(source) != source_manifest_raw:
      raise ValueError
    with tempfile.TemporaryDirectory(prefix="keycloakctl-full-inputs-") as temporary:
      snapshot = Path(temporary)
      entries = source["files"]
      for entry in entries:
        if type(entry) is not dict or type(entry.get("path")) is not str:
          raise ValueError
        relative = entry["path"]
        parts = relative.split("/")
        if (not relative or relative.startswith("/")
            or any(part in ("", ".", "..") for part in parts)):
          raise ValueError
        destination = snapshot.joinpath(*parts)
        destination.parent.mkdir(parents=True, exist_ok=True)
        if entry.get("type") == "symlink":
          target = entry.get("target")
          if type(target) is not str or not target or target.startswith("/") or "\\" in target:
            raise ValueError
          destination.symlink_to(target)
          continue
        if (set(entry) != {"path", "mode", "sha256"}
            or type(entry.get("mode")) is not str
            or re.fullmatch(r"0[0-7]{3}", entry["mode"]) is None
            or type(entry.get("sha256")) is not str
            or re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]) is None):
          raise ValueError
        source_path = ROOT.joinpath(*parts)
        raw = read_regular(source_path, max_bytes=SOURCE_MANIFEST_MAX_BYTES)
        if sha256(raw).hexdigest() != entry["sha256"]:
          raise Rejected("source inputs changed before local phases")
        write_raw_exclusive(destination, raw, int(entry["mode"], 8))
      for relative, raw in selected_paths.items():
        destination = snapshot.joinpath(*relative.split("/"))
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.exists() or destination.is_symlink():
          if not destination.is_file() or destination.is_symlink() \
              or read_regular(destination, max_bytes=65536) != raw:
            raise Rejected("full input snapshot mismatch")
          continue
        write_raw_exclusive(destination, raw, 0o600)
      run_directory = snapshot / "target/keycloakctl/runs" / run_id
      run_directory.mkdir(mode=0o700, parents=True)
      actual_run_dir = ROOT.joinpath(*RUNS, run_id)
      # The reserved run state and build outputs are copied by exact regular-file
      # readback; no external tree is made visible to the local phase handlers.
      if not actual_run_dir.is_dir():
        raise Rejected("run state unavailable for local snapshot")
      for state_file in actual_run_dir.iterdir():
        info = state_file.lstat()
        if not stat.S_ISREG(info.st_mode):
          raise Rejected("run state unavailable for local snapshot")
        if state_file.name == "manifest.json":
          continue
        write_raw_exclusive(run_directory / state_file.name,
            read_regular(state_file, max_bytes=SOURCE_MANIFEST_MAX_BYTES),
            stat.S_IMODE(info.st_mode))
      original_reservation = ROOT.joinpath(*RESERVATIONS, run_id)
      reservation_raw = read_regular(original_reservation)
      reservation = snapshot.joinpath(*RESERVATIONS)
      reservation.mkdir(mode=0o700, parents=True, exist_ok=True)
      write_raw_exclusive(reservation / run_id, reservation_raw, 0o600)
      try:
        with open_directory(RESERVATIONS) as reservations:
          marker_raw = read_regular(f"{run_id}.full-sealed", dir_fd=reservations,
                                   max_bytes=65536, expected_mode=0o600)
      except FileNotFoundError:
        marker_raw = None
      if marker_raw is not None:
        marker = parse_json(marker_raw)
        if (type(marker) is not dict or marker.get("run_id") != run_id
            or marker.keys() != {"version", "run_id", "intent_sha256", "source_manifest_sha256"}
            or marker.get("version") != 1 or canonical_json(marker) != marker_raw):
          raise Rejected("run-intent readback conflict")
        try:
          write_raw_exclusive(reservation / f"{run_id}.full-sealed", marker_raw, 0o600)
        except FileExistsError:
          if read_regular(reservation / f"{run_id}.full-sealed", expected_mode=0o600) != marker_raw:
            raise Rejected("run-intent readback conflict") from None
      archived_inputs = snapshot / "target/keycloakctl/runs" / run_id / "build-inputs"
      if archived_inputs.is_dir():
        for artifact in archived_inputs.iterdir():
          if not artifact.is_file() or artifact.is_symlink():
            raise Rejected("run build inputs unavailable for resume")
          target = snapshot / "target/providers" / artifact.name
          target.parent.mkdir(parents=True, exist_ok=True)
          write_raw_exclusive(target, read_regular(artifact,
              max_bytes=SOURCE_MANIFEST_MAX_BYTES), 0o600)
          if artifact.name == "decent-keycloak-wallet-authenticator-spike-0.1.0-SNAPSHOT.jar":
            target = snapshot / "target" / artifact.name
            write_raw_exclusive(target, read_regular(artifact,
                max_bytes=SOURCE_MANIFEST_MAX_BYTES), 0o600)
      else:
        for relative in ("target/decent-keycloak-wallet-authenticator-spike-0.1.0-SNAPSHOT.jar",
                         "target/providers/java-json-canonicalization-1.1.jar",
                         "target/providers/core-3.4.0.jar"):
          source_artifact = ROOT / relative
          try:
            raw = read_regular(source_artifact, max_bytes=SOURCE_MANIFEST_MAX_BYTES)
          except FileNotFoundError:
            continue
          target = snapshot / relative
          target.parent.mkdir(parents=True, exist_ok=True)
          write_raw_exclusive(target, raw, stat.S_IMODE(source_artifact.stat().st_mode))
      common_dir_result = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--git-common-dir"],
          capture_output=True, text=True, check=False)
      head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
          capture_output=True, text=True, check=False)
      if common_dir_result.returncode or head.returncode \
          or not re.fullmatch(r"[0-9a-f]{40,64}", head.stdout.strip()):
        raise Rejected("source snapshot unavailable")
      git_init = subprocess.run(["git", "-C", str(snapshot), "init", "-q"],
          capture_output=True, text=True, check=False)
      if git_init.returncode:
        raise Rejected("source snapshot unavailable")
      git_metadata = snapshot / ".git"
      alternates = git_metadata / "objects/info/alternates"
      alternates.parent.mkdir(parents=True, exist_ok=True)
      alternates.write_text(str((Path(common_dir_result.stdout.strip()) if Path(common_dir_result.stdout.strip()).is_absolute()
          else ROOT / common_dir_result.stdout.strip()).resolve() / "objects") + "\n", encoding="utf-8")
      (git_metadata / "HEAD").write_text(head.stdout.strip() + "\n", encoding="ascii")
      read_tree = subprocess.run(["git", "-C", str(snapshot), "read-tree", "HEAD"],
          capture_output=True, text=True, check=False)
      if read_tree.returncode:
        raise Rejected("source snapshot unavailable")
      if capture_source_manifest(snapshot, includes=tuple(selected_paths)) != source_manifest_raw:
        raise Rejected("source inputs changed while snapshotting")
      globals()["ROOT"] = snapshot
      if source_module is not None:
        source_module.ROOT = snapshot
      try:
        yield snapshot
      finally:
        # Preserve generated prerequisites and run evidence even when a stage fails.
        archive_snapshot_build_inputs(snapshot, run_id)
        globals()["ROOT"] = original_root
        if source_module is not None:
          source_module.ROOT = original_source_root
        install_snapshot_run_state(snapshot, run_id)


  except (OSError, ValueError, KeyError, TypeError, RecursionError):
    raise Rejected("source snapshot unavailable") from None
  except Rejected:
    raise
  finally:
    globals()["ROOT"] = original_root
    if source_module is not None:
      source_module.ROOT = original_source_root


def load_full_input_artifacts(args, config_raw: bytes) -> tuple[bytes, bytes, bytes]:
  """Capture the exact caller-selected artifact bytes before validation or phases."""
  baseline_raw = read_restricted_baseline(args.baseline)
  projection_raw = read_bounded_regular(args.projection, 65536)
  run_plan_raw = read_bounded_regular(args.run_plan, 65536)
  if sha256(read_bounded_regular(args.config, MAX_JSON_BYTES)).digest() != sha256(config_raw).digest():
    raise Rejected("run configuration readback conflict")
  return baseline_raw, projection_raw, run_plan_raw


def input_snapshot_excludes(args) -> tuple[str, ...]:
  """Exclude externally supplied run inputs from repo capture only when inside ROOT."""
  excluded = []
  for value in (args.baseline, args.projection, args.run_plan, args.config):
    try:
      path = Path(value)
      resolved = path if path.is_absolute() else ROOT / path
      relative = resolved.resolve().relative_to(ROOT.resolve()).as_posix()
    except (OSError, ValueError):
      continue
    excluded.append(relative)
  return tuple(excluded)


def full_source_manifest(args) -> bytes:
  """Capture candidate inputs while binding exact caller-selected artifacts."""
  return capture_source_manifest(includes=tuple(selected_path_snapshot(args)))


def selected_path_snapshot(args) -> dict[str, bytes]:
  """Preserve caller-selected artifacts even if their files change mid-run."""
  captured = {}
  for argument, limit in (("baseline", 65536), ("projection", 65536),
                          ("run_plan", 65536), ("config", MAX_JSON_BYTES)):
    value = getattr(args, argument, None)
    if value is None:
      continue
    path = Path(value)
    resolved = path if path.is_absolute() else ROOT / path
    try:
      relative = resolved.resolve().relative_to(ROOT.resolve()).as_posix()
    except (OSError, ValueError):
      continue
    captured[relative] = (read_restricted_baseline(resolved) if argument == "baseline"
                          else read_bounded_regular(resolved, limit))
  return captured


def full_source_snapshot(args) -> tuple[bytes, dict[str, bytes]]:
  """Atomically serialize full invocations and bind an immutable local snapshot."""
  with full_input_lock(ROOT):
    selected = selected_path_snapshot(args)
    source_raw = full_source_manifest(args)
    if selected != selected_path_snapshot(args):
      raise Rejected("full input selection changed during snapshot")
    return source_raw, selected


def seal_local_run_intent(state: dict, source_manifest_raw: bytes,
                          artifact_hashes: dict[str, str]) -> None:
  """Bind source and artifact inputs with read-back verified local build/test receipts."""
  bundle = read_build_bundle(state)
  if bundle is None:
    raise Rejected("verified local build required before run-intent")
  test_receipt = read_test_receipt(state, bundle)
  if test_receipt is None:
    raise Rejected("verified local test required before run-intent")

  source_manifest = parse_json(source_manifest_raw)
  if type(source_manifest) is not dict or canonical_json(source_manifest) != source_manifest_raw:
    raise Rejected("source manifest invalid")
  baseline_raw = state["baseline_raw"]
  projection_raw = state["projection_raw"]
  config_raw = state["config_raw"]
  run_plan_raw = state["run_plan_raw"]
  plan = validate_run_plan_bytes(run_plan_raw,
                                 state["profile"], baseline_raw, projection_raw, config_raw)
  if (sha256(baseline_raw).hexdigest() != artifact_hashes["baseline_sha256"]
      or sha256(projection_raw).hexdigest() != artifact_hashes["projection_sha256"]
      or sha256(config_raw).hexdigest() != state["config_sha256"]
      or any(artifact_hashes.get(field) != value for field, value in plan.items())):
    raise Rejected("run-intent input selection changed")
  source_sha256 = sha256(source_manifest_raw).hexdigest()
  intent = {
      "document_type": "keycloakctl-local-run-intent",
      "schema_version": (8 if parse_json(run_plan_raw).get("schema_version") == 8 else
                         7 if parse_json(run_plan_raw).get("schema_version") == 7 else
                         6 if "caddy_image_id" in plan else
                         5 if "helper_jar_sha256" in artifact_hashes else
                         4 if "remote_operations" in plan else
                         3 if plan.get("planned_remote_operations") == ["publish", "deploy"]
                         else 2 if "planned_remote_operations" in plan else 1),
      "run_id": state["run_id"],
      "profile": state["profile"],
      "config_sha256": state["config_sha256"],
      "baseline_sha256": artifact_hashes["baseline_sha256"],
      "projection_sha256": artifact_hashes["projection_sha256"],
      **plan,
      **({"helper_jar_sha256": artifact_hashes["helper_jar_sha256"]}
         if "helper_jar_sha256" in artifact_hashes else {}),
      **({field: plan[field] for field in
          ("caddy_image_id", "caddyfile_sha256", "assetlinks_sha256", "run_topology")
          if field in plan}),
      "build_sha256": sha256(canonical_json(bundle)).hexdigest(),
      "test_source_sha256": test_receipt["test_source_sha256"],
      "source_manifest_sha256": source_sha256,
      "source_manifest_count": len(source_manifest["files"]),
      "cli_helper_sha256": source_cli_helper_sha256(
          source_manifest, include_caddyfile_helper="caddy_image_id" in plan),
      "provider_image_id": bundle["records"]["provider"]["image_id"],
      "rp_fixture_image_id": bundle["records"]["rp-fixture"]["image_id"],
      "build_receipt_sha256": sha256(canonical_json(bundle["receipt"])).hexdigest(),
      "test_receipt_sha256": sha256(canonical_json(test_receipt)).hexdigest(),
      "status": "verified",
      "scope": "local-only",
  }
  validate_run_intent_document(intent)
  raw = canonical_json(intent)
  try:
    with open_directory((*RUNS, state["run_id"])) as directory:
      try:
        write_exclusive(directory, "source-manifest.json", source_manifest_raw)
      except FileExistsError:
        if read_regular("source-manifest.json", dir_fd=directory, max_bytes=SOURCE_MANIFEST_MAX_RAW) != source_manifest_raw:
          raise Rejected("source manifest readback conflict") from None
      if read_regular("source-manifest.json", dir_fd=directory, max_bytes=SOURCE_MANIFEST_MAX_RAW) != source_manifest_raw:
        raise Rejected("source manifest readback conflict")
      manifest_info = os.stat("source-manifest.json", dir_fd=directory, follow_symlinks=False)
      if not stat.S_ISREG(manifest_info.st_mode) or stat.S_IMODE(manifest_info.st_mode) != 0o600:
        raise Rejected("source manifest permissions invalid")
      try:
        write_exclusive(directory, "run-intent.json", raw)
      except FileExistsError:
        if read_regular("run-intent.json", dir_fd=directory, expected_mode=0o600) != raw:
          raise Rejected("run-intent readback conflict") from None
        intent_info = os.stat("run-intent.json", dir_fd=directory, follow_symlinks=False)
        if not stat.S_ISREG(intent_info.st_mode) or stat.S_IMODE(intent_info.st_mode) != 0o600:
          raise Rejected("run-intent permissions invalid")
      if read_regular("run-intent.json", dir_fd=directory, expected_mode=0o600) != raw:
        raise Rejected("run-intent readback conflict")
      intent_info = os.stat("run-intent.json", dir_fd=directory, follow_symlinks=False)
      if not stat.S_ISREG(intent_info.st_mode) or stat.S_IMODE(intent_info.st_mode) != 0o600:
        raise Rejected("run-intent permissions invalid")
    marker_raw = canonical_json({"version": 1, "run_id": state["run_id"],
                                 "intent_sha256": sha256(raw).hexdigest(),
                                 "source_manifest_sha256": sha256(source_manifest_raw).hexdigest()})
    marker_path = ROOT / "target/keycloakctl/runs" / state["run_id"] / "full-seal-marker.json"
    with open_directory((*RUNS, state["run_id"])) as directory:
      try:
        write_exclusive(directory, "full-seal-marker.json", marker_raw)
      except FileExistsError:
        if read_regular("full-seal-marker.json", dir_fd=directory,
                        max_bytes=65536, expected_mode=0o600) != marker_raw:
          raise Rejected("run-intent readback conflict") from None
      if read_regular("full-seal-marker.json", dir_fd=directory,
                      max_bytes=65536, expected_mode=0o600) != marker_raw:
        raise Rejected("run-intent readback conflict")
    marker_name = f"{state['run_id']}.full-sealed"
    with open_directory(RESERVATIONS) as reservations:
      try:
        write_exclusive(reservations, marker_name, marker_raw)
      except FileExistsError:
        if read_regular(marker_name, dir_fd=reservations, expected_mode=0o600) != marker_raw:
          raise Rejected("run-intent readback conflict") from None
      if read_regular(marker_name, dir_fd=reservations, expected_mode=0o600) != marker_raw:
        raise Rejected("run-intent readback conflict")
  except OSError:
    raise Rejected("run-intent storage unavailable") from None


def main(argv: list[str] | None = None) -> int:
  parser = make_parser()
  try:
    args = parser.parse_args(argv)
  except SystemExit:
    if argv and argv[0] == "deploy" and "--config" not in argv:
      print("error: deploy requires --config", file=sys.stderr)
      return 2
    raise
  if args.command == "deploy" and not getattr(args, "config", None):
    print("error: deploy requires --config", file=sys.stderr)
    return 2
  try:
    if args.command == "image-fingerprints":
      return run_image_fingerprints(args.target, args.field)
    if args.command == "images":
      return run_image_lifecycle(args)
    if args.command == "acceptance":
      if args.pull_base_images:
        return run_acceptance(args.profile, pull_base_images=True)
      return run_acceptance(args.profile)
    elif args.command == "validate-artifacts":
      validate_artifact_inputs(args.baseline, args.projection, args.config)
      print("artifacts valid")
    elif args.command == "validate-config":
      load_config(args.config, args.profile)
      print("configuration valid")
    elif args.command == "record-qualification-evidence":
      record_qualification_evidence(args)
    elif args.command == "setup":
      state, _ = new_run(args) if args.run_id is None else checked_run(args)
      print(state["run_id"])
    elif args.command == "full":
      if args.new_run:
        # Validate every fallible local input gate before claiming a run ID.
        config, config_raw = load_config_source(args.config, args.profile)
        provisional_state = {"profile": config["profile"],
                             "config_sha256": sha256(config_raw).hexdigest()}
        artifact_hashes = {}
        if getattr(args, "run_plan", None) is None:
          raise Rejected("full requires --run-plan")
        provisional_state.update({"baseline_path": args.baseline, "projection_path": args.projection,
                                  "run_plan_path": args.run_plan, "config_path": args.config})
        baseline_raw, projection_raw, run_plan_raw = load_full_input_artifacts(args, config_raw)
        artifact_hashes = validate_full_intent_selection_bytes(args, provisional_state, config,
            config_raw=config_raw, baseline_raw=baseline_raw,
            projection_raw=projection_raw, run_plan_raw=run_plan_raw)
        source_manifest_raw, selected_paths = full_source_snapshot(args)
        state = create_run(config, config_raw=config_raw)
        state["source_manifest_raw"] = source_manifest_raw
        state.update({"baseline_path": args.baseline, "projection_path": args.projection,
                      "run_plan_path": args.run_plan, "config_path": args.config,
                      "baseline_raw": baseline_raw, "projection_raw": projection_raw,
                      "run_plan_raw": run_plan_raw, "config_raw": config_raw,
                      "input_path_excludes": tuple(selected_paths)})
        print(state["run_id"], flush=True)
      else:
        state, config = checked_run(args)
        if state["profile"] not in FULL_PROFILES:
          raise Rejected("full profile does not match")
        if config is None:
          raise Rejected("full requires --config")
        config, config_raw = load_config_source(args.config, state["profile"])
        baseline_raw, projection_raw, run_plan_raw = load_full_input_artifacts(args, config_raw)
        input_plan = validate_run_plan_bytes(run_plan_raw, state["profile"],
                                             baseline_raw, projection_raw, config_raw)
        artifacts = validate_artifact_bytes(baseline_raw, projection_raw, config_raw)
        if sha256(config_raw).hexdigest() != state["config_sha256"]:
          raise Rejected("run configuration readback conflict")
        artifact_hashes = {**artifacts, **input_plan}
        validate_persisted_full_intent(state, artifact_hashes,
            source_includes=tuple(selected_path_snapshot(args)))
        state.update({"baseline_path": args.baseline, "projection_path": args.projection,
                      "run_plan_path": args.run_plan, "config_path": args.config,
                      "baseline_raw": baseline_raw, "projection_raw": projection_raw,
                      "run_plan_raw": run_plan_raw, "config_raw": config_raw})
        source_manifest_raw, selected_paths = full_source_snapshot(args)
        state["source_manifest_raw"] = source_manifest_raw
        state["input_path_excludes"] = tuple(selected_paths)
      excludes = input_snapshot_excludes(args)
      with full_input_lock(ROOT):
        selected_paths_snapshot = selected_path_snapshot(args)
        current_manifest = full_source_manifest(args)
        if current_manifest != state["source_manifest_raw"]:
          raise Rejected("source inputs changed before local phases")
        selected_paths = selected_path_snapshot(args)
        if selected_paths != selected_paths_snapshot:
          raise Rejected("full input selection changed during snapshot")
        with full_input_snapshot(state["source_manifest_raw"], state["run_id"], selected_paths_snapshot):
          perform_local_preflight(config, state["profile"])
          perform_build(state, config)
          perform_test(state, config)
          if capture_source_manifest(includes=tuple(selected_paths_snapshot)) != state["source_manifest_raw"]:
            raise Rejected("source inputs changed during local phases")
          seal_local_run_intent(state, state["source_manifest_raw"], artifact_hashes)
      print("full verified; local run-intent sealed; no remote operations performed")
    elif args.command == "promote":
      authorize("promote", args)
      from scripts import keycloakctl_promote
      return keycloakctl_promote.run_promotion(
          args.receipt, args.destination, allow_publish=args.allow_publish, root=ROOT)
    elif args.command == "wallet-login-intent":
      return seal_wallet_login_run_intent(args)
    elif args.command == "wallet-login-qualification":
      return run_wallet_login_qualification(args)
    else:
      phase = f"verify {args.scope}" if args.command == "verify" else args.command
      if phase == "deploy" and not getattr(args, "config", None):
        raise Rejected("deploy requires --config")
      if phase == "deploy" and not getattr(args, "allow_live", False):
        raise Rejected("deploy requires --allow-live on this invocation")
      if phase != "preflight":
        authorize(phase, args)
      if phase == "verify readiness" and not getattr(args, "config", None):
        raise Rejected("verify readiness requires --config")
      initial_state = None
      if phase == "preflight":
        # Profile selection is stored in the protected run manifest. Authorize
        # before reading it so an unauthorized caller cannot distinguish a
        # known run ID from an unknown one.
        authorize("preflight", args)
        initial_state = read_run(args.run_id)
        if initial_state["profile"] in LIVE_PROFILES:
          if not getattr(args, "baseline", None) or not getattr(args, "projection", None):
            raise Rejected("preflight requires --baseline and --projection")
      state, config = checked_run(args)
      if (phase not in ("preflight", "verify readiness", "integration-test", "publish", "deploy", "configure", "teardown")
          and phase in LIVE_PHASES and config is not None
          and config.get("version") == 3):
        raise Rejected("runtime-config v3 remote lifecycle operation is not implemented")
      if phase in ("configure", "teardown"):
        if state["profile"] not in LIVE_PROFILES:
          raise Rejected(f"{phase} requires a readiness or qualification run")
        intent, _target, intent_digest = publish_target_and_intent(state, config or {}, operation=phase)
        version = intent.get("schema_version")
        if ((phase == "teardown" and version not in (5, 6, 7, 8))
            or (phase == "configure" and version not in (6, 7, 8))):
          raise Rejected(f"{phase} requires a schema-v6 run-intent")
      if phase == "preflight":
        validate_sealed_preflight_scope(state, config)
      if (state["profile"] in LIVE_PROFILES
          and phase in LIVE_PHASES - {"publish", "deploy", "teardown", "preflight"}):
        operation = phase.replace(" ", "-")
        intent, _target, _digest = publish_target_and_intent(state, config or {}, operation=operation)
        if phase == "integration-test":
          if state["profile"] != "qualification":
            raise Rejected("integration-test requires a qualification run")
          if intent.get("schema_version") != 5:
            raise Rejected("integration-test requires a schema-v5 run-intent")
          raise Unavailable("integration-test unavailable: qualification executor is not implemented")
      if phase == "deploy" and (config is None or getattr(args, "config_raw", None) is None):
        raise Rejected("deploy requires --config")
      if initial_state is not None and state["profile"] != initial_state["profile"]:
        raise Rejected("run readback conflict")
      if phase == "build":
        guard_phase(phase, state, config)
        perform_build(state, config)
      elif phase == "test":
        guard_phase(phase, state, config)
        perform_test(state, config)
      elif phase == "publish":
        guard_phase(phase, state, config)
        perform_publish(args, state, config)
      elif phase == "deploy":
        guard_phase(phase, state, config)
        adapter = issue74_target_adapter(args, phase, state, config or {})
        deployed = dispatch_issue74_target_operation(phase, state, config or {}, args, adapter)
        print(f"deploy operation completed; journal state: {deployed['journal']['state']}")
      elif phase == "verify readiness":
        if config is None:
          raise Rejected("verify readiness requires --config")
        adapter = issue74_target_adapter(args, "verify-readiness", state, config)
        result = dispatch_issue74_target_operation(
            "verify-readiness", state, config, args, adapter)
        print("readiness record: ready (not qualification eligible)")
      elif phase == "configure" or phase == "teardown":
        adapter = issue74_target_adapter(args, phase, state, config or {})
        result = dispatch_issue74_target_operation(phase, state, config or {}, args, adapter)
        teardown_result = result.get("teardown") if phase == "teardown" else None
        if type(teardown_result) is dict:
          receipt = persist_teardown_result(state, intent_digest, teardown_result)
          print(f"teardown result: {receipt['status']}; readback verified")
      else:
        attempt_phase(phase, state, config, args)
    return 0
  except Rejected as error:
    print(f"error: {error}", file=sys.stderr)
    return 3 if isinstance(error, Unavailable) else 2


if __name__ == "__main__":
  raise SystemExit(main())
