"""Guarded registry promotion for a retained, receipt-qualified image."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import uuid

from scripts import keycloakctl_source
from scripts.keycloakctl_wallet_intent import (
  INTENT_FILENAME, WalletLoginIntentRejected, parse_wallet_login_intent,
)
from scripts.keycloakctl_wallet_login import (
  EXPECTED_GATE_STATUSES, WALLET_LOGIN_GATES, WALLET_LOGIN_RUNTIME_PROFILES,
)

ROOT = Path(__file__).resolve().parents[1]
IMAGE_NAME = keycloakctl_source.PROVIDER_IMAGE_NAME


class _PromotionFailure(Exception):
  def __init__(self, code: int):
    self.code = code


class PromotionAdapters:
  """Thin OS/registry boundaries; tests replace these without bypassing policy."""
  def __init__(self, root: Path):
    self.root = root

  def text(self, command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, cwd=self.root, text=True, capture_output=True, check=False)

  def binary(self, command: list[str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(command, cwd=self.root, capture_output=True, check=False)

  def run(self, command: list[str]) -> int:
    return subprocess.run(command, cwd=self.root, check=False).returncode

  def fingerprint_image_source(self, source_revision: str) -> dict:
    try:
      source = keycloakctl_source.fingerprint_image_source_at_revision(
          source_revision, root=self.root)
      artifacts = keycloakctl_source.fingerprint_source(
          include_build_artifacts=True, image_target="runtime", root=self.root)
    except (OSError, RuntimeError, ValueError):
      raise ValueError("promotion image inputs are unavailable") from None
    return {
        **source,
        "image_artifacts_sha256": artifacts.get("image_artifacts_sha256"),
        "image_artifact_file_count": artifacts.get("image_artifact_file_count"),
    }

  def trusted_revision(self, source_revision: str) -> bool:
    fetch = self.text([
        "git", "fetch", "--no-tags", "origin",
        "+refs/heads/main:refs/remotes/origin/main",
    ])
    if fetch.returncode:
      return False
    ancestor = self.text([
        "git", "merge-base", "--is-ancestor", source_revision, "origin/main",
    ])
    return ancestor.returncode == 0

  def image_metadata(self, engine: str, image_id: str) -> dict | None:
    result = self.text([engine, "image", "inspect", "--format", "{{json .}}", image_id])
    if result.returncode:
      return None
    payload = json.loads(result.stdout)
    if isinstance(payload, list):
      payload = payload[0] if len(payload) == 1 else None
    if not isinstance(payload, dict) or normalize_image_id(str(payload.get("Id", ""))) != image_id:
      return None
    return payload


def normalize_image_id(value: str) -> str | None:
  image_id = value.strip()
  if re.fullmatch(r"[0-9a-f]{64}", image_id):
    return "sha256:" + image_id
  if re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
    return image_id
  return None


def unique_json_object(pairs):
  result = {}
  for key, value in pairs:
    if key in result:
      raise ValueError("duplicate JSON member")
    result[key] = value
  return result


def _image_labels(metadata: dict) -> dict:
  config = metadata.get("Config")
  labels = config.get("Labels") if isinstance(config, dict) else None
  if not isinstance(labels, dict):
    labels = metadata.get("Labels")
  return labels if isinstance(labels, dict) else {}


def read_wallet_login_intent(root: Path, run_id: str) -> bytes:
  """Read a private, regular run-intent without following path symlinks."""
  directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
  descriptors = []
  try:
    directory_fd = os.open(root, directory_flags)
    descriptors.append(directory_fd)
    for part in ("target", "keycloakctl", "runs", run_id):
      directory_fd = os.open(part, directory_flags, dir_fd=directory_fd)
      descriptors.append(directory_fd)
    intent_fd = os.open(INTENT_FILENAME,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    descriptors.append(intent_fd)
    metadata = os.fstat(intent_fd)
    if (not stat.S_ISREG(metadata.st_mode) or stat.S_IMODE(metadata.st_mode) != 0o600
        or metadata.st_size > 65536):
      raise ValueError
    with os.fdopen(intent_fd, "rb", closefd=False) as intent_file:
      raw = intent_file.read(65537)
    if len(raw) > 65536:
      raise ValueError
    return raw
  except (OSError, ValueError):
    raise ValueError("promotion wallet-login run-intent is unavailable or unsafe") from None
  finally:
    for descriptor in reversed(descriptors):
      os.close(descriptor)


def validate_wallet_login_intent_binding(receipt: dict, root: Path) -> None:
  raw = read_wallet_login_intent(root, receipt["run_id"])
  if hashlib.sha256(raw).hexdigest() != receipt["wallet_login_run_intent_sha256"]:
    raise ValueError("promotion wallet-login run-intent digest does not match receipt")
  try:
    intent = parse_wallet_login_intent(raw)
  except WalletLoginIntentRejected:
    raise ValueError("promotion wallet-login run-intent is invalid") from None
  source = receipt["source"]
  if (intent["run_id"] != receipt["run_id"]
      or intent["profile"] != receipt["profile"]
      or intent["target"] != receipt["target"]
      or intent["runtime_profiles"] != receipt["runtime_profiles"]
      or intent["build_receipt_sha256"] != receipt["build_receipt_sha256"]
      or intent["test_receipt_sha256"] != receipt["test_receipt_sha256"]
      or intent["test_source_sha256"] != receipt["test_source_sha256"]
      or intent["provider_image_id"] != receipt["image"]["immutable_id"]
      or intent["source"] != source):
    raise ValueError("promotion wallet-login run-intent does not match receipt")


def promotion_source_from_receipt(receipt: object, adapters: PromotionAdapters) -> tuple[str, str, str, str]:
  """Validate a versioned keycloakctl wallet-login receipt and retained image."""
  expected_receipt_keys = {
      "version", "profile", "run_id", "exit_code", "build_receipt_sha256",
      "test_receipt_sha256", "test_source_sha256", "target", "runtime_profiles",
      "image", "source", "status", "evidence_classification",
      "wallet_login_acceptance_gates",
  }
  if type(receipt) is not dict:
    raise ValueError("promotion requires a successful wallet-login-qualification receipt")
  version = receipt.get("version")
  if version == 4:
    expected_receipt_keys.add("wallet_login_run_intent_sha256")
  digest_fields = ["build_receipt_sha256", "test_receipt_sha256", "test_source_sha256"]
  if version == 4:
    digest_fields.append("wallet_login_run_intent_sha256")
  if (receipt.keys() != expected_receipt_keys
      or type(version) is not int or version not in {3, 4}
      or receipt.get("profile") != "wallet-login-qualification"
      or receipt.get("target") != "local-podman"
      or receipt.get("runtime_profiles") != list(WALLET_LOGIN_RUNTIME_PROFILES)
      or receipt.get("status") != "complete" or receipt.get("exit_code") != 0
      or receipt.get("evidence_classification") != "complete"
      or any(not isinstance(receipt.get(field), str)
             or re.fullmatch(r"[0-9a-f]{64}", receipt[field]) is None
             for field in digest_fields)):
    raise ValueError("promotion requires a successful wallet-login-qualification receipt")
  gates = receipt.get("wallet_login_acceptance_gates")
  if (type(gates) is not dict or gates.keys() != set(WALLET_LOGIN_GATES)):
    raise ValueError("promotion receipt has incomplete acceptance gates")
  if gates != EXPECTED_GATE_STATUSES:
    raise ValueError("promotion requires all wallet-login acceptance gates to pass")
  image = receipt.get("image")
  expected_image_keys = {"status", "engine", "run_owned_tag", "immutable_id", "retained"}
  if (type(image) is not dict or image.keys() != expected_image_keys
      or image.get("status") != "built" or image.get("retained") is not True):
    raise ValueError("promotion requires explicit retention of the accepted local image")
  engine = image.get("engine")
  if engine != "podman":
    raise ValueError("promotion receipt has an unsupported local engine")
  image_id = normalize_image_id(image.get("immutable_id", ""))
  run_id = receipt.get("run_id")
  tag = image.get("run_owned_tag")
  if (not isinstance(run_id, str) or re.fullmatch(r"[a-f0-9]{1,64}", run_id) is None
      or not isinstance(tag, str) or tag != f"{IMAGE_NAME}:{run_id}"
      or image_id is None):
    raise ValueError("promotion receipt has invalid retained image provenance")
  source = receipt.get("source")
  expected_source_keys = {
      "source_revision", "image_source_sha256", "image_source_file_count",
      "image_artifacts_sha256", "image_artifact_file_count",
  }
  if version == 4:
    expected_source_keys.add("wallet_intent_source_sha256")
  if type(source) is not dict or source.keys() != expected_source_keys:
    raise ValueError("promotion receipt lacks complete image-input fingerprints")
  revision = source.get("source_revision")
  source_hash = source.get("image_source_sha256")
  source_count = source.get("image_source_file_count")
  artifact_hash = source.get("image_artifacts_sha256")
  artifact_count = source.get("image_artifact_file_count")
  expected_artifacts = keycloakctl_source.IMAGE_BUILD_ARTIFACTS_BY_TARGET.get("runtime")
  if (not isinstance(revision, str) or re.fullmatch(r"[0-9a-f]{40,64}", revision) is None
      or not isinstance(source_hash, str) or re.fullmatch(r"[0-9a-f]{64}", source_hash) is None
      or type(source_count) is not int or source_count < 1
      or not isinstance(artifact_hash, str) or re.fullmatch(r"[0-9a-f]{64}", artifact_hash) is None
      or type(artifact_count) is not int or expected_artifacts is None
      or artifact_count != len(expected_artifacts)
      or (version == 4 and (not isinstance(source.get("wallet_intent_source_sha256"), str)
          or re.fullmatch(r"[0-9a-f]{64}", source["wallet_intent_source_sha256"]) is None))):
    raise ValueError("promotion receipt lacks complete image-input fingerprints")
  if version == 4:
    if len(run_id) != 32:
      raise ValueError("promotion receipt has invalid wallet-login run identity")
    validate_wallet_login_intent_binding(receipt, adapters.root)
  actual = adapters.fingerprint_image_source(revision)
  if (actual.get("image_source_sha256") != source_hash
      or actual.get("image_source_file_count") != source_count
      or actual.get("image_artifacts_sha256") != artifact_hash
      or actual.get("image_artifact_file_count") != artifact_count):
    raise ValueError("promotion image input fingerprints do not match receipt")
  return engine, tag, image_id, revision


def promotion_image_provenance_matches(metadata: dict | None, receipt: object) -> bool:
  if not isinstance(metadata, dict) or not isinstance(receipt, dict):
    return False
  image = receipt.get("image")
  source = receipt.get("source")
  if not isinstance(image, dict) or not isinstance(source, dict):
    return False
  labels = _image_labels(metadata)
  return (
      normalize_image_id(str(metadata.get("Id", ""))) == normalize_image_id(image.get("immutable_id", ""))
      and labels.get("io.decent.image.repository") == "https://github.com/jetpen/decent-keycloak"
      and labels.get("io.decent.image.component") == "decent-keycloak"
      and labels.get("io.decent.image.role") == "wallet-provider"
      and labels.get("io.decent.lifecycle.run-id") == receipt.get("run_id")
      and labels.get("io.decent.image.source-revision") == source.get("source_revision")
      and labels.get("io.decent.image.source-sha256") == source.get("image_source_sha256")
      and labels.get("io.decent.image.artifacts-sha256") == source.get("image_artifacts_sha256"))


def validate_release_candidate_destination(destination: str) -> str:
  if not isinstance(destination, str) or not destination.startswith("docker://"):
    raise ValueError("destination must use the docker:// registry transport")
  reference = destination[len("docker://"):]
  pattern = (r"[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]{1,5})?/"
      r"[a-z0-9]+(?:[._/-][a-z0-9]+)*:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
  if re.fullmatch(pattern, reference) is None or "@" in reference:
    raise ValueError("destination must be a registry repository with an explicit tag and no credentials")
  tag = reference.rsplit(":", 1)[1]
  if "rc" not in tag.casefold() and "candidate" not in tag.casefold():
    raise ValueError("destination tag must identify a release candidate")
  return destination


def manifest_identity(raw_manifest: bytes, expected_image_id: str) -> tuple[str, str]:
  try:
    manifest = json.loads(raw_manifest, object_pairs_hook=unique_json_object)
  except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as error:
    raise ValueError("registry manifest is invalid") from error
  config = manifest.get("config") if isinstance(manifest, dict) else None
  config_digest = config.get("digest") if isinstance(config, dict) else None
  if not isinstance(config_digest, str) or config_digest != expected_image_id:
    raise ValueError("manifest image identity does not match accepted immutable ID")
  return "sha256:" + hashlib.sha256(raw_manifest).hexdigest(), config_digest


def immutable_registry_reference(destination: str, manifest_digest: str) -> str:
  destination = validate_release_candidate_destination(destination)
  if not isinstance(manifest_digest, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", manifest_digest) is None:
    raise ValueError("registry manifest digest is invalid")
  return destination[len("docker://"):] + "@" + manifest_digest


def _image_inspect_command(engine: str, image: str) -> list[str]:
  return [engine, "image", "inspect", "--format", "{{.Id}}", image]


def _write_receipt(path: Path, receipt: dict) -> None:
  path.parent.mkdir(parents=True, exist_ok=True)
  temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
  flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
  descriptor = os.open(temporary, flags, 0o600)
  try:
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
      output.write(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
      output.flush()
      os.fsync(output.fileno())
    os.link(temporary, path)
    os.unlink(temporary)
    directory = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
      os.fsync(directory)
    finally:
      os.close(directory)
    stored = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_json_object)
    if stored != receipt:
      raise OSError("promotion receipt readback mismatch")
  except BaseException:
    try:
      os.unlink(temporary)
    except FileNotFoundError:
      pass
    raise


def run_promotion(receipt_path: str, destination: str, *, allow_publish: bool,
                  adapters: PromotionAdapters | None = None, root: Path | None = None) -> int:
  """Publish one accepted image only after explicit invocation authorization."""
  if not allow_publish:
    print("promote requires --allow-publish on this invocation", file=sys.stderr)
    return 2
  root = ROOT if root is None else root
  adapters = PromotionAdapters(root) if adapters is None else adapters
  try:
    destination = validate_release_candidate_destination(destination)
    path = Path(receipt_path).expanduser()
    if not path.is_absolute():
      path = root / path
    raw_receipt = path.read_bytes()
    receipt = json.loads(raw_receipt, object_pairs_hook=unique_json_object)
    engine, source_tag, image_id, revision = promotion_source_from_receipt(receipt, adapters)
  except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
    print("error: promotion preflight failed: receipt or destination rejected", file=sys.stderr)
    return 2
  if not adapters.trusted_revision(revision):
    print("promotion requires an image built from a commit already merged into origin/main", file=sys.stderr)
    return 2
  if adapters.text([engine, "--version"]).returncode:
    print("promotion preflight failed: container engine unavailable", file=sys.stderr)
    return 2
  if adapters.text(["skopeo", "--version"]).returncode:
    print("promotion preflight failed: Skopeo unavailable", file=sys.stderr)
    return 2
  info_command = ([engine, "info", "--format", "{{json .}}"] if engine == "docker"
      else [engine, "info", "--format", "json"])
  if adapters.text(info_command).returncode:
    print("promotion preflight failed: container engine daemon unavailable", file=sys.stderr)
    return 2

  promotion_id = uuid.uuid4().hex
  temp_tag = f"{IMAGE_NAME}:promotion-{promotion_id}"
  promotion_path = root / "target/keycloakctl/promotions" / f"{promotion_id}.json"
  promotion = {
      "schema_version": 1, "promotion_id": promotion_id, "status": "failed",
      "source_receipt_sha256": hashlib.sha256(raw_receipt).hexdigest(),
      "source_image_id": image_id, "source_run_tag": source_tag, "destination": destination,
      "steps": {"local_tag": "not_run", "local_manifest": "not_run",
          "registry_copy": "not_run", "registry_readback": "not_run",
          "temporary_tag_cleanup": "not_run"},
  }
  failure_code = 1
  made_tag = False
  try:
    collision = adapters.text(_image_inspect_command(engine, temp_tag))
    if collision.returncode == 0:
      promotion["failure_category"] = "temporary_tag_collision"
      failure_code = 2
      raise _PromotionFailure(failure_code)
    source = adapters.text(_image_inspect_command(engine, source_tag))
    if source.returncode or normalize_image_id(source.stdout) != image_id:
      promotion["failure_category"] = "retained_source_image_mismatch"
      failure_code = 2
      raise _PromotionFailure(failure_code)
    metadata = adapters.image_metadata(engine, image_id)
    if not promotion_image_provenance_matches(metadata, receipt):
      promotion["failure_category"] = "retained_image_provenance_mismatch"
      failure_code = 2
      raise _PromotionFailure(failure_code)
    transport = "containers-storage" if engine == "podman" else "docker-daemon"
    # Refuse an already occupied destination. A racing writer remains a registry
    # capability limitation; the subsequent immutable readback detects conflict.
    already = adapters.binary(["skopeo", "inspect", "--raw", destination])
    if already.returncode == 0:
      promotion["failure_category"] = "destination_already_exists"
      failure_code = 2
      raise _PromotionFailure(failure_code)
    if adapters.run([engine, "image", "tag", image_id, temp_tag]):
      promotion["failure_category"] = "local_tag_failed"
      failure_code = 1
      raise _PromotionFailure(failure_code)
    made_tag = True
    tagged = adapters.text(_image_inspect_command(engine, temp_tag))
    if tagged.returncode or normalize_image_id(tagged.stdout) != image_id:
      promotion["failure_category"] = "temporary_tag_identity_mismatch"
      failure_code = 2
      raise _PromotionFailure(failure_code)
    promotion["steps"]["local_tag"] = "pass"
    local = adapters.binary(["skopeo", "inspect", "--raw", f"{transport}:{temp_tag}"])
    if local.returncode:
      promotion["failure_category"] = "local_manifest_unavailable"
      failure_code = 1
      raise _PromotionFailure(failure_code)
    source_digest, _ = manifest_identity(local.stdout, image_id)
    promotion["source_manifest_digest"] = source_digest
    promotion["steps"]["local_manifest"] = "pass"
    if adapters.run(["skopeo", "copy", "--preserve-digests",
        f"{transport}:{temp_tag}", destination]):
      promotion["failure_category"] = "registry_copy_failed"
      failure_code = 1
      raise _PromotionFailure(failure_code)
    promotion["steps"]["registry_copy"] = "pass"
    remote = adapters.binary(["skopeo", "inspect", "--raw", destination])
    if remote.returncode:
      promotion["failure_category"] = "registry_readback_failed"
      failure_code = 1
      raise _PromotionFailure(failure_code)
    remote_digest, config_digest = manifest_identity(remote.stdout, image_id)
    if remote_digest != source_digest:
      promotion["failure_category"] = "registry_manifest_digest_mismatch"
      failure_code = 2
      raise _PromotionFailure(failure_code)
    promotion.update({"registry_manifest_digest": remote_digest,
        "remote_config_digest": config_digest,
        "immutable_reference": immutable_registry_reference(destination, remote_digest),
        "status": "pass"})
    promotion["steps"]["registry_readback"] = "pass"
    failure_code = 0
    raise _PromotionFailure(failure_code)
  except _PromotionFailure as error:
    failure_code = error.code
  except (OSError, ValueError, json.JSONDecodeError, RecursionError):
    promotion["failure_category"] = "promotion_validation_failed"
    failure_code = 2
  finally:
    if made_tag:
      current = adapters.text(_image_inspect_command(engine, temp_tag))
      if current.returncode == 0 and normalize_image_id(current.stdout) == image_id:
        removed = adapters.run([engine, "image", "rm", temp_tag])
        remaining = adapters.text(_image_inspect_command(engine, temp_tag))
        cleanup_code = 0 if removed == 0 and remaining.returncode != 0 else 2
      else:
        cleanup_code = 0 if current.returncode != 0 else 2
      promotion["steps"]["temporary_tag_cleanup"] = "pass" if cleanup_code == 0 else "fail"
      if cleanup_code:
        promotion["status"] = "failed"
        promotion["failure_category"] = "temporary_tag_cleanup_failed"
        failure_code = 2
    else:
      promotion["steps"]["temporary_tag_cleanup"] = "not_needed"
    if failure_code and "failure_category" not in promotion:
      promotion["failure_category"] = "promotion_failed"
    _write_receipt(promotion_path, promotion)
    print("promotion receipt: " + str(promotion_path))
    if failure_code == 0:
      print("promotion immutable reference: " + promotion["immutable_reference"])
  return failure_code
