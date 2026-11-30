"""Local-only ownership/readback contract; no remote adapters or CLI path."""
from __future__ import annotations

import json
import re
from hashlib import sha256
from pathlib import Path

SCHEMA_PATH = Path(__file__).resolve().parents[1] / "config/keycloakctl/issue74-deployment-resources.schema.json"
RUN_RE = re.compile(r"[0-9a-f]{32}\Z")



class RecordRejected(ValueError):
    """Fixed failure for invalid/unresolved local ownership assertions."""


def record_schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _intent_binding(intent_raw: bytes, run_id: str) -> str:
    if type(intent_raw) is not bytes or len(intent_raw) > 65536:
        raise ValueError
    def unique_members(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError
            result[key] = value
        return result
    intent = json.loads(intent_raw.decode("utf-8"), object_pairs_hook=unique_members,
                       parse_constant=lambda _value: (_ for _ in ()).throw(ValueError()),
                       parse_float=lambda _value: (_ for _ in ()).throw(ValueError()))
    if type(intent) is not dict or intent.get("run_id") != run_id:
        raise ValueError
    return sha256(intent_raw).hexdigest()


def validate_record(record: object, run_id: str, intent_raw: bytes) -> bool:
    try:
        import jsonschema
        schema = record_schema()
        jsonschema.Draft202012Validator.check_schema(schema)
        if list(jsonschema.Draft202012Validator(schema).iter_errors(record)):
            raise ValueError
        intent_sha256 = _intent_binding(intent_raw, run_id)
        if (type(record) is not dict or record["run_id"] != run_id
                or record["intent_sha256"] != intent_sha256
                or RUN_RE.fullmatch(run_id) is None):
            raise ValueError
        identifiers = set()
        for resource in record["resources"]:
            if resource["owner_run_id"] != run_id:
                raise ValueError
            identifier = resource["resource_id"]
            if identifier in identifiers:
                raise ValueError
            identifiers.add(identifier)
        return True
    except Exception:
        raise RecordRejected("deployment resource record rejected") from None


def _validated_resources(record: dict, run_id: str, intent_raw: bytes) -> list[dict]:
    validate_record(record, run_id, intent_raw)
    return record["resources"]


def teardown_targets(record: dict, run_id: str, intent_raw: bytes, adapter) -> list[tuple[str, str]]:
    """Return exact owned IDs only after adapter readback agrees for every entry."""
    resources = _validated_resources(record, run_id, intent_raw)
    targets = [(item["kind"], item["resource_id"]) for item in resources]
    observed = []
    try:
        for item in resources:
            owner = adapter.read_owner(item["kind"], item["resource_id"])
            if owner != run_id:
                raise ValueError
            observed.append((item["kind"], item["resource_id"]))
    except Exception:
        raise RecordRejected("deployment resource readback rejected") from None
    if observed != targets:
        raise RecordRejected("deployment resource readback rejected")
    return targets


def verify_absent(record: dict, run_id: str, intent_raw: bytes, adapter) -> bool:
    """Verify every declared exact ID is absent; never inspect by wildcard."""
    resources = _validated_resources(record, run_id, intent_raw)
    try:
        if any(adapter.read_owner(item["kind"], item["resource_id"]) is not None for item in resources):
            raise ValueError
    except Exception:
        raise RecordRejected("deployment resource absence not verified") from None
    return True


def teardown_owned(record: dict, run_id: str, intent_raw: bytes, adapter) -> bool:
    """Fake-adapter-compatible coordinator. This contract is not live evidence."""
    targets = teardown_targets(record, run_id, intent_raw, adapter)
    try:
        for kind, resource_id in targets:
            adapter.remove(kind, resource_id)
    except Exception:
        raise RecordRejected("deployment resource removal unresolved") from None
    return verify_absent(record, run_id, intent_raw, adapter)
