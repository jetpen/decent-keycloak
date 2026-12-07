"""Strict Issue #74 wallet-login qualification run-intent."""
from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path

from scripts import keycloakctl_wallet_login

INTENT_FILENAME = "wallet-login-run-intent.json"
SCHEMA_PATH = Path("config/keycloakctl/wallet-login-run-intent.schema.json")
SOURCE_ROOT = Path(__file__).resolve().parents[1]
SOURCE_PATHS = (
  Path("scripts/keycloakctl_cli.py"),
  Path("scripts/keycloakctl_wallet_intent.py"),
  Path("scripts/keycloakctl_wallet_login.py"),
  SCHEMA_PATH,
)


class WalletLoginIntentRejected(ValueError):
  """The wallet qualification intent is missing, malformed, or mismatched."""


def canonical_json(value: object) -> bytes:
  return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def wallet_intent_source_sha256(root: Path) -> str:
  """Hash the CLI, intent validator, gate definition, and strict schema by path and bytes."""
  digest = sha256()
  for relative in sorted(SOURCE_PATHS, key=lambda item: item.as_posix()):
    try:
      path_raw = relative.as_posix().encode("utf-8")
      content = (root / relative).read_bytes()
    except OSError:
      raise WalletLoginIntentRejected("wallet run-intent source unavailable") from None
    digest.update(len(path_raw).to_bytes(4, "big"))
    digest.update(path_raw)
    digest.update(len(content).to_bytes(8, "big"))
    digest.update(content)
  return digest.hexdigest()


def build_wallet_login_intent(*, run_id: str, config_sha256: str,
    build_bundle_sha256: str, build_receipt_sha256: str,
    test_receipt_sha256: str, test_source_sha256: str,
    provider_image_id: str, source_revision: str,
    image_source_sha256: str, image_source_file_count: int,
    image_artifacts_sha256: str, image_artifact_file_count: int,
    root: Path) -> dict:
  """Build the immutable intent for exactly the standalone 13-gate operation."""
  record = {
    "document_type": "keycloakctl-wallet-login-run-intent",
    "schema_version": 1,
    "run_id": run_id,
    "profile": "wallet-login-qualification",
    "target": "local-podman",
    "operations": ["wallet-login-qualification"],
    "case_ids": list(keycloakctl_wallet_login.WALLET_LOGIN_GATES),
    "runtime_profiles": list(keycloakctl_wallet_login.WALLET_LOGIN_RUNTIME_PROFILES),
    "config_sha256": config_sha256,
    "build_bundle_sha256": build_bundle_sha256,
    "build_receipt_sha256": build_receipt_sha256,
    "test_receipt_sha256": test_receipt_sha256,
    "test_source_sha256": test_source_sha256,
    "provider_image_id": provider_image_id,
    "source": {
      "source_revision": source_revision,
      "image_source_sha256": image_source_sha256,
      "image_source_file_count": image_source_file_count,
      "image_artifacts_sha256": image_artifacts_sha256,
      "image_artifact_file_count": image_artifact_file_count,
      "wallet_intent_source_sha256": wallet_intent_source_sha256(root),
    },
    "status": "verified",
    "scope": "local-only",
  }
  validate_wallet_login_intent(canonical_json(record), record, root=root)
  return record


def parse_wallet_login_intent(raw: bytes) -> dict:
  """Parse canonical bytes and enforce the closed, fixed wallet operation scope."""
  try:
    if type(raw) is not bytes or len(raw) > 65536:
      raise ValueError
    record = json.loads(raw)
    expected_keys = {
      "document_type", "schema_version", "run_id", "profile", "target", "operations",
      "case_ids", "runtime_profiles", "config_sha256", "build_bundle_sha256",
      "build_receipt_sha256", "test_receipt_sha256", "test_source_sha256",
      "provider_image_id", "source", "status", "scope",
    }
    source_keys = {
      "source_revision", "image_source_sha256", "image_source_file_count",
      "image_artifacts_sha256", "image_artifact_file_count", "wallet_intent_source_sha256",
    }
    source = record.get("source") if type(record) is dict else None
    digest_fields = ("config_sha256", "build_bundle_sha256", "build_receipt_sha256",
                     "test_receipt_sha256", "test_source_sha256")
    if (type(record) is not dict or canonical_json(record) != raw
        or record.keys() != expected_keys
        or type(record.get("schema_version")) is not int or record["schema_version"] != 1
        or type(record.get("run_id")) is not str or len(record["run_id"]) != 32
        or any(char not in "0123456789abcdef" for char in record["run_id"])
        or record.get("document_type") != "keycloakctl-wallet-login-run-intent"
        or record.get("profile") != "wallet-login-qualification"
        or record.get("target") != "local-podman"
        or record.get("operations") != ["wallet-login-qualification"]
        or record.get("case_ids") != list(keycloakctl_wallet_login.WALLET_LOGIN_GATES)
        or record.get("runtime_profiles") != list(keycloakctl_wallet_login.WALLET_LOGIN_RUNTIME_PROFILES)
        or any(type(record.get(field)) is not str or len(record[field]) != 64
               or any(char not in "0123456789abcdef" for char in record[field])
               for field in digest_fields)
        or type(record.get("provider_image_id")) is not str
        or not record["provider_image_id"].startswith("sha256:")
        or len(record["provider_image_id"]) != 71
        or any(char not in "0123456789abcdef" for char in record["provider_image_id"][7:])
        or type(source) is not dict or source.keys() != source_keys
        or type(source.get("source_revision")) is not str
        or (source["source_revision"] != "unavailable" and len(source["source_revision"]) != 40)
        or type(source.get("image_source_file_count")) is not int or source["image_source_file_count"] < 0
        or type(source.get("image_artifact_file_count")) is not int or source["image_artifact_file_count"] < 0
        or any(type(source.get(field)) is not str or len(source[field]) != 64
               or any(char not in "0123456789abcdef" for char in source[field])
               for field in ("image_source_sha256", "image_artifacts_sha256", "wallet_intent_source_sha256"))
        or record.get("status") != "verified" or record.get("scope") != "local-only"):
      raise ValueError
    if source["source_revision"] != "unavailable" and any(
        char not in "0123456789abcdef" for char in source["source_revision"]):
      raise ValueError
    return record
  except WalletLoginIntentRejected:
    raise
  except Exception:
    raise WalletLoginIntentRejected("wallet-login run-intent readback conflict") from None


def validate_wallet_login_intent(raw: bytes, expected: dict, *, root: Path) -> str:
  """Require canonical bytes exactly matching the current source/build/test inputs."""
  try:
    record = parse_wallet_login_intent(raw)
    if type(expected) is not dict or canonical_json(record) != canonical_json(expected):
      raise ValueError
    return sha256(raw).hexdigest()
  except WalletLoginIntentRejected:
    raise
  except Exception:
    raise WalletLoginIntentRejected("wallet-login run-intent readback conflict") from None
