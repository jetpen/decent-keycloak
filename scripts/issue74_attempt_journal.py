"""Durable, fail-closed attempt journal for the run-scoped target lifecycle."""
from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "config/keycloakctl/issue74-attempt-journal.schema.json"
RUN_RE = re.compile(r"[0-9a-f]{32}\Z")
HASH_RE = re.compile(r"[0-9a-f]{64}\Z")


class JournalRejected(ValueError):
  """Fixed refusal for invalid, stale, or unresolved attempt journal data."""


def _unique_members(pairs):
  value = {}
  for key, item in pairs:
    if key in value:
      raise ValueError
    value[key] = item
  return value


def _parse(raw: bytes) -> Any:
  if type(raw) is not bytes or len(raw) > 65536:
    raise ValueError
  return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_members,
                    parse_constant=lambda _item: (_ for _ in ()).throw(ValueError()),
                    parse_float=lambda _item: (_ for _ in ()).throw(ValueError()))


def canonical_journal(journal: dict) -> bytes:
  return json.dumps(journal, sort_keys=True, separators=(",", ":"),
                    ensure_ascii=True).encode("ascii")


def _intent_binding(intent_raw: bytes, run_id: str):
  intent = _parse(intent_raw)
  if (type(intent) is not dict or intent.get("schema_version") not in (5, 6, 7, 8)
      or type(intent.get("schema_version")) is not int or intent.get("run_id") != run_id
      or intent.get("status") != "verified" or intent.get("scope") != "local-only"
      or type(intent.get("remote_operations")) is not list
      or intent.get("cleanup_operations") != ["teardown"]
      or (intent.get("schema_version") in (5, 6)
          and (type(intent.get("helper_jar_sha256")) is not str
               or HASH_RE.fullmatch(intent["helper_jar_sha256"]) is None))
      or (intent.get("schema_version") == 7
          and (intent.get("profile") != "readiness" or "helper_jar_sha256" in intent))):
    raise ValueError
  if intent["schema_version"] in (6, 7, 8):
    topology = intent.get("run_topology")
    caddy = topology.get("caddy") if type(topology) is dict else None
    backends = topology.get("backends") if type(topology) is dict else None
    expected_ports = [8443] if intent["schema_version"] == 8 else [443, 8443]
    if (type(intent.get("caddy_image_id")) is not str
        or re.fullmatch(r"sha256:[0-9a-f]{64}", intent["caddy_image_id"]) is None
        or type(intent.get("caddyfile_sha256")) is not str
        or HASH_RE.fullmatch(intent["caddyfile_sha256"]) is None
        or (intent["schema_version"] != 8 and (type(intent.get("assetlinks_sha256")) is not str
             or HASH_RE.fullmatch(intent["assetlinks_sha256"]) is None))
        or (intent["schema_version"] == 8 and intent.get("assetlinks_dependency") != {
            "owner": "host-tailscale-serve", "mode": "persistent-read-only",
            "run_owned_caddy": "forbidden"})
        or type(caddy) is not dict
        or caddy.get("host_ip") != intent.get("target", {}).get("ip_address")
        or caddy.get("published_ports") != expected_ports
        or caddy.get("host_binding") != "target-tailscale-ip"
        or type(topology) is not dict
        or topology.get("network_scope") != "run-scoped-private-podman-network"
        or type(backends) is not dict or backends.get("host_published_ports") != []):
      raise ValueError
  return hashlib.sha256(intent_raw).hexdigest(), intent


def _validate_resources(resources: list, run_id: str, intent: dict) -> None:
  identities = set()
  for entry in resources:
    if type(entry) is not dict or entry.get("owner_run_id") != run_id:
      raise ValueError
    kind = entry["kind"]
    resource_id = entry.get("resource_id")
    locator = entry.get("locator")
    if resource_id is None and locator is None:
      raise ValueError
    identity = (kind, resource_id if resource_id is not None else locator)
    if identity in identities:
      raise ValueError
    identities.add(identity)
    state = entry["state"]
    if state in ("created", "verified", "removing") and resource_id is None:
      raise ValueError
    if state == "absent" and resource_id is None and locator is None:
      raise ValueError
    if kind in ("realm", "client") and state not in ("planned", "creating"):
      if any(type(entry.get(field)) is not str for field in ("config_sha256", "source_sha256")):
        raise ValueError
    if kind == "temporary-secret-file" and (entry.get("file_mode") != 0o600
        or entry.get("directory_mode") != 0o700 or type(entry.get("path")) is not str):
      raise ValueError
    if kind == "caddy-container":
      if (intent.get("schema_version") not in (6, 7, 8)
          or entry.get("image_id") != intent.get("caddy_image_id")
          or entry.get("config_sha256") != intent.get("caddyfile_sha256")
          or type(entry.get("network_id")) is not str):
        raise ValueError
    if kind == "caddy-config":
      config_bindings = {
          "Caddyfile": ("caddyfile", "caddyfile_sha256"),
          "assetlinks.json": ("assetlinks", "assetlinks_sha256"),
      }
      binding = config_bindings.get(locator)
      expected_path = (f"$HOME/.local/state/keycloakctl/runs/{run_id}/{locator}"
                       if type(locator) is str else None)
      if (intent.get("schema_version") not in (6, 7, 8) or binding is None
          or (intent.get("schema_version") == 8 and locator != "Caddyfile")
          or entry.get("resource_id") != binding[0]
          or entry.get("path") != expected_path
          or entry.get("config_sha256") != intent.get(binding[1])
          or entry.get("file_mode") != 0o600
          or entry.get("directory_mode") != 0o700):
        raise ValueError
    if kind == "tls-material-mount":
      tls = intent.get("caddy_tls")
      expected_mounts = {
          "/run/keycloakctl/tls/certificate.pem": ("certificate_ref", "caddy-tls-cert"),
          "/run/keycloakctl/tls/private-key.pem": ("private_key_ref", "caddy-tls-key"),
      }
      destination = entry.get("mount_destination")
      binding = expected_mounts.get(destination)
      if (intent.get("schema_version") not in (6, 7, 8) or type(tls) is not dict
          or binding is None
          or entry.get("locator") != binding[1]
          or entry.get("resource_id") != binding[1]
          or entry.get("source_ref") != tls.get(binding[0])
          or entry.get("read_only") is not True
          or entry.get("file_mode") != 0o600
          or entry.get("directory_mode") != 0o700):
        raise ValueError


def validate_journal(journal: Any, run_id: str, intent_raw: bytes) -> bool:
  try:
    import jsonschema
    if type(run_id) is not str or RUN_RE.fullmatch(run_id) is None:
      raise ValueError
    schema = _parse(SCHEMA_PATH.read_bytes())
    jsonschema.Draft202012Validator.check_schema(schema)
    if list(jsonschema.Draft202012Validator(schema).iter_errors(journal)):
      raise ValueError
    intent_sha256, intent = _intent_binding(intent_raw, run_id)
    expected_journal_version = 2 if intent["schema_version"] in (6, 7, 8) else 1
    if (type(journal) is not dict or journal["schema_version"] != expected_journal_version
        or journal["run_id"] != run_id
        or journal["intent_sha256"] != intent_sha256):
      raise ValueError
    if journal["state"] == "deploying" and "deploy" not in intent["remote_operations"]:
      raise ValueError
    if journal["state"] == "configuring" and "configure" not in intent["remote_operations"]:
      raise ValueError
    if journal["state"] in ("teardown-required", "tearing-down", "complete") and not intent["cleanup_operations"]:
      raise ValueError
    _validate_resources(journal["resources"], run_id, intent)
    if (journal["state"] == "complete"
        and any(entry["state"] != "absent" for entry in journal["resources"])):
      raise ValueError
    return True
  except Exception:
    raise JournalRejected("attempt journal rejected") from None


def new_journal(intent: dict, plan: dict, run_id: str, operation: str,
                intent_raw: bytes | None = None) -> dict:
  try:
    if intent_raw is None:
      intent_raw = canonical_journal(intent)
    elif type(intent_raw) is not bytes or _parse(intent_raw) != intent:
      raise ValueError
    intent_sha256, bound_intent = _intent_binding(intent_raw, run_id)
    if operation not in ("deploy", "configure", "teardown"):
      raise ValueError
    if operation == "teardown":
      if bound_intent["cleanup_operations"] != ["teardown"]:
        raise ValueError
      state = "tearing-down"
    else:
      if operation not in bound_intent["remote_operations"]:
        raise ValueError
      state = "deploying" if operation == "deploy" else "configuring"
    if (type(plan) is not dict or plan.get("run_id") != run_id
        or plan.get("intent_sha256") != intent_sha256):
      raise ValueError
    if bound_intent["schema_version"] in (6, 7, 8):
      resources = plan.get("resources")
      caddy_resources = [item for item in resources if type(item) is dict
                         and item.get("role") == "caddy"] if type(resources) is list else []
      expected_plan_version = 3 if bound_intent["schema_version"] == 8 else 2
      if (plan.get("schema_version") != expected_plan_version or len(caddy_resources) != 1
          or caddy_resources[0].get("owner_run_id") != run_id
          or caddy_resources[0].get("image_id") != bound_intent["caddy_image_id"]
          or plan.get("caddyfile_sha256") != bound_intent["caddyfile_sha256"]
          or (bound_intent["schema_version"] != 8 and
              plan.get("assetlinks_sha256") != bound_intent["assetlinks_sha256"])
          or (bound_intent["schema_version"] == 8 and
              plan.get("assetlinks_dependency") != bound_intent["assetlinks_dependency"])
          or plan.get("caddy_tls") != bound_intent["caddy_tls"]
          or plan.get("run_topology") != bound_intent["run_topology"]):
        raise ValueError
    journal = {"document_type": "keycloakctl-local-attempt-journal",
               "schema_version": 2 if bound_intent["schema_version"] in (6, 7, 8) else 1,
               "run_id": run_id, "operation": operation,
               "intent_sha256": intent_sha256,
               "plan_sha256": hashlib.sha256(canonical_journal(plan)).hexdigest(),
               "state": state, "resources": []}
    if not validate_journal(journal, run_id, intent_raw):
      raise ValueError
    return journal
  except JournalRejected:
    raise
  except Exception:
    raise JournalRejected("attempt journal rejected") from None


def _check_update(previous: dict | None, journal: dict) -> None:
  if previous is None:
    if journal["resources"]:
      raise ValueError
    return
  if type(previous) is not dict or type(journal) is not dict:
    raise ValueError
  if (previous["run_id"] != journal["run_id"]
      or previous["intent_sha256"] != journal["intent_sha256"]
      or previous["plan_sha256"] != journal["plan_sha256"]):
    raise ValueError
  allowed_states = {
      "deploying": {"deploying", "configuring", "teardown-required", "tearing-down"},
      "configuring": {"configuring", "teardown-required", "tearing-down", "complete"},
      "teardown-required": {"teardown-required", "tearing-down"},
      "tearing-down": {"tearing-down", "complete"},
      "complete": {"complete"},
  }
  if journal["state"] not in allowed_states[previous["state"]]:
    raise ValueError
  transitions = {
      "planned": {"planned", "creating", "removing", "absent"},
      "creating": {"creating", "created", "verified", "uncertain", "removing", "absent"},
      "created": {"created", "verified", "removing", "absent"},
      "verified": {"verified", "removing", "absent"},
      "uncertain": {"uncertain", "created", "verified", "removing", "absent"},
      "removing": {"removing", "absent"},
      "absent": {"absent"},
  }
  old = {(item["kind"], item.get("locator") or item.get("resource_id")): item
         for item in previous["resources"]}
  new = {(item["kind"], item.get("locator") or item.get("resource_id")): item
         for item in journal["resources"]}
  if not set(old) <= set(new):
    raise ValueError
  for key, entry in old.items():
    replacement = new[key]
    if replacement["state"] not in transitions[entry["state"]]:
      raise ValueError
    if entry.get("resource_id") is not None and replacement.get("resource_id") != entry["resource_id"]:
      raise ValueError
    for field in entry:
      if field in ("state", "resource_id"):
        continue
      if field in replacement and replacement[field] != entry[field]:
        raise ValueError
  for key in set(new) - set(old):
    if new[key]["state"] not in ("planned", "creating"):
      raise ValueError


def persist_journal(journal: dict, run_id: str, intent_raw: bytes, adapter) -> dict:
  try:
    validate_journal(journal, run_id, intent_raw)
    reader = getattr(adapter, "read_attempt_journal", None)
    writer = getattr(adapter, "write_attempt_journal", None)
    if not callable(reader) or not callable(writer):
      raise ValueError
    previous = reader(run_id)
    if previous is not None:
      validate_journal(previous, run_id, intent_raw)
    _check_update(previous, journal)
    expected_digest = None if previous is None else hashlib.sha256(canonical_journal(previous)).hexdigest()
    writer(copy.deepcopy(journal), expected_digest=expected_digest)
    observed = reader(run_id)
    if observed != journal or not validate_journal(observed, run_id, intent_raw):
      raise ValueError
    return observed
  except JournalRejected:
    raise
  except Exception:
    raise JournalRejected("attempt journal persistence unresolved") from None


def record_resource_progress(journal: dict, intent_raw: bytes, adapter,
                             resource: dict, *, state: str | None = None,
                             journal_state: str | None = None) -> dict:
  updated = copy.deepcopy(journal)
  if journal_state is not None:
    updated["state"] = journal_state
  identity = (resource["kind"], resource.get("locator") or resource.get("resource_id"))
  resources = {(item["kind"], item.get("locator") or item.get("resource_id")): item
               for item in updated["resources"]}
  candidate = copy.deepcopy(resource)
  if state is not None:
    candidate["state"] = state
  if identity in resources:
    prior = resources[identity]
    prior_state = prior["state"]
    candidate.setdefault("owner_run_id", prior["owner_run_id"])
    candidate.setdefault("spec_sha256", prior["spec_sha256"])
    if prior.get("resource_id") is not None:
      candidate.setdefault("resource_id", prior["resource_id"])
    candidate["state"] = state or prior_state
    updated["resources"] = [candidate if (item["kind"], item.get("locator") or item.get("resource_id")) == identity
                             else item for item in updated["resources"]]
  else:
    updated["resources"].append(candidate)
  return persist_journal(updated, journal["run_id"], intent_raw, adapter)


def load_journal(run_id: str, intent_raw: bytes, adapter) -> dict:
  try:
    reader = getattr(adapter, "read_attempt_journal", None)
    if not callable(reader):
      raise ValueError
    journal = reader(run_id)
    if type(journal) is not dict or not validate_journal(journal, run_id, intent_raw):
      raise ValueError
    return journal
  except JournalRejected:
    raise
  except Exception:
    raise JournalRejected("attempt journal readback unresolved") from None
