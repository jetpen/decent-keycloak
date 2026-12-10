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
  if (type(intent) is not dict or intent.get("schema_version") != 5
      or type(intent.get("schema_version")) is not int or intent.get("run_id") != run_id
      or intent.get("status") != "verified" or intent.get("scope") != "local-only"
      or type(intent.get("remote_operations")) is not list
      or intent.get("cleanup_operations") != ["teardown"]
      or type(intent.get("helper_jar_sha256")) is not str
      or HASH_RE.fullmatch(intent["helper_jar_sha256"]) is None):
    raise ValueError
  return hashlib.sha256(intent_raw).hexdigest(), intent


def _validate_resources(resources: list, run_id: str) -> None:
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
    if (type(journal) is not dict or journal["run_id"] != run_id
        or journal["intent_sha256"] != intent_sha256):
      raise ValueError
    if journal["state"] == "deploying" and "deploy" not in intent["remote_operations"]:
      raise ValueError
    if journal["state"] == "configuring" and "configure" not in intent["remote_operations"]:
      raise ValueError
    if journal["state"] in ("teardown-required", "tearing-down", "complete") and not intent["cleanup_operations"]:
      raise ValueError
    _validate_resources(journal["resources"], run_id)
    if (journal["state"] == "complete"
        and any(entry["state"] != "absent" for entry in journal["resources"])):
      raise ValueError
    return True
  except Exception:
    raise JournalRejected("attempt journal rejected") from None


def new_journal(intent: dict, plan: dict, run_id: str, operation: str) -> dict:
  try:
    intent_raw = canonical_journal(intent)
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
    journal = {"document_type": "keycloakctl-local-attempt-journal",
               "schema_version": 1, "run_id": run_id, "operation": operation,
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
