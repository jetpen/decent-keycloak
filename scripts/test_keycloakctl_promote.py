import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

from scripts import keycloakctl_cli, keycloakctl_promote


ROOT = Path(__file__).resolve().parents[1]


class FakePromotionAdapters:
  def __init__(self, root, image_id, source_fingerprint, manifest):
    self.root = root
    self.image_id = image_id
    self.run_id = "abc"
    self.source_fingerprint = {
        **source_fingerprint,
        "image_artifacts_sha256": source_fingerprint.get("image_artifacts_sha256", "e" * 64),
        "image_artifact_file_count": source_fingerprint.get(
            "image_artifact_file_count",
            len(keycloakctl_promote.keycloakctl_source.IMAGE_BUILD_ARTIFACTS_BY_TARGET["runtime"])),
    }
    self.manifest = manifest
    self.temp_tag = None
    self.remote_manifest = None
    self.artifact_label = self.source_fingerprint["image_artifacts_sha256"]
    self.calls = []
    self.trusted = True
    self.destination_exists = False
    self.readback_manifest = None
    self.metadata_valid = True
    self.cleanup_fails = False

  def text(self, command):
    self.calls.append(("text", tuple(command)))
    if command[0] in {"podman", "docker", "skopeo"} and len(command) == 2:
      return CompletedProcess(command, 0, "version", "")
    if command[0] in {"podman", "docker"} and command[1] == "info":
      return CompletedProcess(command, 0, "{}", "")
    if command[0] in {"podman", "docker"} and command[1:3] == ["image", "inspect"]:
      image = command[-1]
      present = image == f"{keycloakctl_promote.IMAGE_NAME}:{self.run_id}"
      if image == self.temp_tag:
        present = True
      if image == self.temp_tag and self.temp_tag is None:
        present = False
      return CompletedProcess(command, 0 if present else 1,
          self.image_id if present else "", "")
    return CompletedProcess(command, 0, "", "")

  def binary(self, command):
    self.calls.append(("binary", tuple(command)))
    if command[0] != "skopeo" or command[1:3] != ["inspect", "--raw"]:
      return CompletedProcess(command, 2, b"", b"unsupported fake command")
    target = command[-1]
    if target.startswith("containers-storage:") or target.startswith("docker-daemon:"):
      return CompletedProcess(command, 0, self.manifest, b"")
    if self.remote_manifest is not None:
      return CompletedProcess(command, 0,
          self.remote_manifest if self.readback_manifest is None else self.readback_manifest, b"")
    if self.destination_exists:
      return CompletedProcess(command, 0, self.manifest, b"")
    return CompletedProcess(command, 1, b"", b"not found")

  def run(self, command):
    self.calls.append(("run", tuple(command)))
    if command[0] in {"podman", "docker"} and command[1:3] == ["image", "tag"]:
      self.temp_tag = command[-1]
    elif command[0] in {"podman", "docker"} and command[1:3] == ["image", "rm"]:
      if self.cleanup_fails:
        return 1
      self.temp_tag = None
    elif command[0] == "skopeo" and command[1] == "copy":
      self.remote_manifest = self.manifest
    return 0

  def fingerprint_image_source(self, source_revision):
    return self.source_fingerprint

  def trusted_revision(self, source_revision):
    self.calls.append(("trusted_revision", source_revision))
    return self.trusted

  def image_metadata(self, engine, image_id):
    self.calls.append(("image_metadata", image_id))
    source = self.source_fingerprint
    receipt = PromotionMigrationTests.valid_receipt(self.image_id, source)
    labels = {
        "io.decent.image.repository": "https://github.com/jetpen/decent-keycloak",
        "io.decent.image.component": "decent-keycloak",
        "io.decent.image.role": "wallet-provider",
        "io.decent.lifecycle.run-id": self.run_id,
        "io.decent.image.source-revision": receipt["source"]["source_revision"],
        "io.decent.image.source-sha256": source["image_source_sha256"],
        "io.decent.image.artifacts-sha256": self.artifact_label,
    }
    if not self.metadata_valid:
      labels["io.decent.image.source-revision"] = "a" * 40
    return {"Id": image_id, "Config": {"Labels": labels}}


class PromotionMigrationTests(unittest.TestCase):
  @staticmethod
  def install_cli_fixture(root):
    schema = root / "config/keycloakctl/config.schema.json"
    schema.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "config/keycloakctl/config.schema.json", schema)

  @staticmethod
  def valid_receipt(image_id, source_fingerprint):
    artifact_hash = source_fingerprint.get("image_artifacts_sha256", "e" * 64)
    artifact_count = source_fingerprint.get(
        "image_artifact_file_count",
        len(keycloakctl_promote.keycloakctl_source.IMAGE_BUILD_ARTIFACTS_BY_TARGET["runtime"]))
    gates = dict(keycloakctl_promote.EXPECTED_GATE_STATUSES)
    return {
        "version": 3, "profile": "wallet-login-qualification", "exit_code": 0,
        "run_id": "abc", "status": "complete", "evidence_classification": "complete",
        "build_receipt_sha256": "1" * 64, "test_receipt_sha256": "2" * 64,
        "test_source_sha256": "3" * 64, "target": "local-podman",
        "runtime_profiles": ["default", "wallet-login-adversarial"],
        "source": {
            "source_revision": "f" * 40,
            "image_source_sha256": source_fingerprint["image_source_sha256"],
            "image_source_file_count": source_fingerprint["image_source_file_count"],
            "image_artifacts_sha256": artifact_hash,
            "image_artifact_file_count": artifact_count,
        },
        "wallet_login_acceptance_gates": gates,
        "image": {"status": "built", "engine": "podman",
            "run_owned_tag": "localhost/decent-keycloak/provider:abc",
            "immutable_id": image_id, "retained": True},
    }

  @staticmethod
  def valid_v4_receipt(image_id, source_fingerprint):
    receipt = PromotionMigrationTests.valid_receipt(image_id, source_fingerprint)
    receipt["version"] = 4
    receipt["run_id"] = "a" * 32
    receipt["wallet_login_run_intent_sha256"] = "4" * 64
    receipt["source"]["wallet_intent_source_sha256"] = "7" * 64
    receipt["image"]["run_owned_tag"] = f"localhost/decent-keycloak/provider:{receipt['run_id']}"
    return receipt

  @staticmethod
  def wallet_login_intent(receipt):
    source = receipt["source"]
    return {
        "document_type": "keycloakctl-wallet-login-run-intent",
        "schema_version": 1,
        "run_id": receipt["run_id"],
        "profile": "wallet-login-qualification",
        "target": "local-podman",
        "operations": ["wallet-login-qualification"],
        "case_ids": list(keycloakctl_promote.WALLET_LOGIN_GATES),
        "runtime_profiles": list(keycloakctl_promote.WALLET_LOGIN_RUNTIME_PROFILES),
        "config_sha256": "5" * 64,
        "build_bundle_sha256": "6" * 64,
        "build_receipt_sha256": receipt["build_receipt_sha256"],
        "test_receipt_sha256": receipt["test_receipt_sha256"],
        "test_source_sha256": receipt["test_source_sha256"],
        "provider_image_id": receipt["image"]["immutable_id"],
        "source": {**source, "wallet_intent_source_sha256": "7" * 64},
        "status": "verified",
        "scope": "local-only",
    }

  def test_v4_receipt_is_accepted_only_when_its_persisted_intent_matches(self):
    image_id = "sha256:" + "a" * 64
    fingerprint = {
        "image_source_sha256": "d" * 64,
        "image_source_file_count": 11,
        "image_artifacts_sha256": "e" * 64,
        "image_artifact_file_count": len(
            keycloakctl_promote.keycloakctl_source.IMAGE_BUILD_ARTIFACTS_BY_TARGET["runtime"]),
    }
    with tempfile.TemporaryDirectory() as directory:
      root = Path(directory)
      receipt = self.valid_v4_receipt(image_id, fingerprint)
      intent = self.wallet_login_intent(receipt)
      from scripts.keycloakctl_wallet_intent import canonical_json
      intent_raw = canonical_json(intent)
      receipt["wallet_login_run_intent_sha256"] = hashlib.sha256(intent_raw).hexdigest()
      run_dir = root / "target/keycloakctl/runs" / receipt["run_id"]
      run_dir.mkdir(parents=True)
      intent_path = run_dir / "wallet-login-run-intent.json"
      intent_path.write_bytes(intent_raw)
      intent_path.chmod(0o600)
      adapters = keycloakctl_promote.PromotionAdapters(root)
      with patch.object(adapters, "fingerprint_image_source", return_value={
          **fingerprint,
          "image_artifacts_sha256": intent["source"]["image_artifacts_sha256"],
          "image_artifact_file_count": intent["source"]["image_artifact_file_count"],
      }) as fingerprint_image_source:
        result = keycloakctl_promote.promotion_source_from_receipt(receipt, adapters)
        fingerprint_image_source.assert_called_once_with("f" * 40)

    self.assertEqual(("podman", receipt["image"]["run_owned_tag"], image_id, "f" * 40), result)

  def test_v4_intent_hash_mismatch_fails_before_promotion_adapters(self):
    image_id = "sha256:" + "a" * 64
    fingerprint = {
        "image_source_sha256": "d" * 64,
        "image_source_file_count": 11,
        "image_artifacts_sha256": "e" * 64,
        "image_artifact_file_count": len(
            keycloakctl_promote.keycloakctl_source.IMAGE_BUILD_ARTIFACTS_BY_TARGET["runtime"]),
    }
    with tempfile.TemporaryDirectory() as directory:
      root = Path(directory)
      receipt = self.valid_v4_receipt(image_id, fingerprint)
      intent = self.wallet_login_intent(receipt)
      from scripts.keycloakctl_wallet_intent import canonical_json
      intent_raw = canonical_json(intent)
      receipt["wallet_login_run_intent_sha256"] = "8" * 64
      run_dir = root / "target/keycloakctl/runs" / receipt["run_id"]
      run_dir.mkdir(parents=True)
      intent_path = run_dir / "wallet-login-run-intent.json"
      intent_path.write_bytes(intent_raw)
      intent_path.chmod(0o600)
      adapters = keycloakctl_promote.PromotionAdapters(root)
      with patch.object(adapters, "fingerprint_image_source", return_value=fingerprint) as fingerprint_image_source:
        with self.assertRaises(ValueError):
          keycloakctl_promote.promotion_source_from_receipt(receipt, adapters)
        fingerprint_image_source.assert_not_called()

    self.assertFalse((root / "target/keycloakctl/promotions").exists())

  def test_promotion_adapter_combines_source_and_runtime_artifact_fingerprints(self):
    root = Path("/promotion-root")
    revision = "f" * 40
    source = {"image_source_sha256": "a" * 64, "image_source_file_count": 11}
    artifacts = {"image_artifacts_sha256": "b" * 64, "image_artifact_file_count": 3}
    with (
        patch.object(keycloakctl_promote.keycloakctl_source,
            "fingerprint_image_source_at_revision", return_value=source) as source_fingerprint,
        patch.object(keycloakctl_promote.keycloakctl_source,
            "fingerprint_source", return_value=artifacts) as artifact_fingerprint,
    ):
      result = keycloakctl_promote.PromotionAdapters(root).fingerprint_image_source(revision)
    self.assertEqual({**source, **artifacts}, result)
    source_fingerprint.assert_called_once_with(revision, root=root)
    artifact_fingerprint.assert_called_once_with(
        include_build_artifacts=True, image_target="runtime", root=root)

  def test_incomplete_v3_receipt_metadata_fails_before_promotion_adapters(self):
    image_id = "sha256:" + "a" * 64
    fingerprint = {"image_source_sha256": "d" * 64, "image_source_file_count": 11}
    mutations = (
        ("version", 2),
        ("evidence_classification", "partial"),
        ("build_receipt_sha256", "not-a-digest"),
        ("test_receipt_sha256", None),
        ("test_source_sha256", "not-a-digest"),
        ("target", "remote-podman"),
        ("runtime_profiles", ["default"]),
        ("unexpected", "unrecognized"),
    )
    for field, value in mutations:
      with self.subTest(field=field), tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        self.install_cli_fixture(root)
        receipt = self.valid_receipt(image_id, fingerprint)
        if value is None:
          del receipt[field]
        else:
          receipt[field] = value
        source = root / "wallet-qualification.json"
        source.write_text(json.dumps(receipt), encoding="utf-8")
        adapters = FakePromotionAdapters(root, image_id, fingerprint, b"{}")
        with (patch.object(keycloakctl_cli, "ROOT", root),
              patch.object(keycloakctl_promote, "PromotionAdapters", return_value=adapters)):
          result = keycloakctl_cli.main([
              "promote", "--receipt", str(source), "--destination",
              "docker://registry.example/team/provider:v1.0.0-rc.1", "--allow-publish",
          ])
        self.assertEqual(2, result)
        self.assertEqual([], adapters.calls)
        self.assertFalse((root / "target/keycloakctl/promotions").exists())

  def test_public_dispatch_promotes_and_reads_back_immutable_receipt(self):
    image_id = "sha256:" + "a" * 64
    fingerprint = {"image_source_sha256": "d" * 64, "image_source_file_count": 11}
    manifest = json.dumps({"schemaVersion": 2, "config": {"digest": image_id}, "layers": []},
        separators=(",", ":")).encode("utf-8")
    with tempfile.TemporaryDirectory() as directory:
      root = Path(directory)
      self.install_cli_fixture(root)
      source = root / "wallet-qualification.json"
      source.write_text(json.dumps(self.valid_receipt(image_id, fingerprint)), encoding="utf-8")
      adapters = FakePromotionAdapters(root, image_id, fingerprint, manifest)
      with (patch.object(keycloakctl_cli, "ROOT", root),
            patch.object(keycloakctl_promote, "PromotionAdapters", return_value=adapters)):
        result = keycloakctl_cli.main([
            "promote", "--receipt", str(source), "--destination",
            "docker://registry.example/team/provider:v1.0.0-rc.1", "--allow-publish",
        ])
      self.assertEqual(0, result)
      receipts = list((root / "target/keycloakctl/promotions").glob("*.json"))
      self.assertEqual(1, len(receipts))
      persisted = json.loads(receipts[0].read_text(encoding="utf-8"))
      expected_manifest_digest = "sha256:" + hashlib.sha256(manifest).hexdigest()
      self.assertEqual("pass", persisted["status"])
      self.assertEqual(expected_manifest_digest, persisted["source_manifest_digest"])
      self.assertEqual(expected_manifest_digest, persisted["registry_manifest_digest"])
      self.assertEqual(image_id, persisted["remote_config_digest"])
      self.assertEqual(
          "registry.example/team/provider:v1.0.0-rc.1@" + expected_manifest_digest,
          persisted["immutable_reference"],
      )
      self.assertEqual("pass", persisted["steps"]["temporary_tag_cleanup"])
      self.assertIsNone(adapters.temp_tag)

  def test_public_dispatch_promotes_v4_receipt_only_with_run_intent_readback(self):
    image_id = "sha256:" + "a" * 64
    fingerprint = {
        "image_source_sha256": "d" * 64,
        "image_source_file_count": 11,
        "image_artifacts_sha256": "e" * 64,
        "image_artifact_file_count": len(
            keycloakctl_promote.keycloakctl_source.IMAGE_BUILD_ARTIFACTS_BY_TARGET["runtime"]),
    }
    manifest = json.dumps({"schemaVersion": 2, "config": {"digest": image_id}, "layers": []},
        separators=(",", ":")).encode("utf-8")
    with tempfile.TemporaryDirectory() as directory:
      root = Path(directory)
      self.install_cli_fixture(root)
      receipt = self.valid_v4_receipt(image_id, fingerprint)
      from scripts.keycloakctl_wallet_intent import canonical_json
      intent_raw = canonical_json(self.wallet_login_intent(receipt))
      receipt["wallet_login_run_intent_sha256"] = hashlib.sha256(intent_raw).hexdigest()
      receipt_path = root / "wallet-qualification.json"
      receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
      run_dir = root / "target/keycloakctl/runs" / receipt["run_id"]
      run_dir.mkdir(parents=True)
      intent_path = run_dir / "wallet-login-run-intent.json"
      intent_path.write_bytes(intent_raw)
      intent_path.chmod(0o600)
      adapters = FakePromotionAdapters(root, image_id, fingerprint, manifest)
      adapters.run_id = receipt["run_id"]
      with (patch.object(keycloakctl_cli, "ROOT", root),
            patch.object(keycloakctl_promote, "PromotionAdapters", return_value=adapters)):
        result = keycloakctl_cli.main([
            "promote", "--receipt", str(receipt_path), "--destination",
            "docker://registry.example/team/provider:v1.0.0-rc.1", "--allow-publish",
        ])

      self.assertEqual(0, result)
      promotions = list((root / "target/keycloakctl/promotions").glob("*.json"))
      self.assertEqual(1, len(promotions))
      persisted = json.loads(promotions[0].read_text(encoding="utf-8"))
      self.assertEqual("pass", persisted["status"])
      self.assertEqual(receipt["image"]["run_owned_tag"], persisted["source_run_tag"])

  def test_v4_public_dispatch_refuses_missing_run_intent_before_adapters(self):
    image_id = "sha256:" + "a" * 64
    fingerprint = {"image_source_sha256": "d" * 64, "image_source_file_count": 11}
    with tempfile.TemporaryDirectory() as directory:
      root = Path(directory)
      self.install_cli_fixture(root)
      receipt = self.valid_v4_receipt(image_id, fingerprint)
      receipt_path = root / "wallet-qualification.json"
      receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
      adapters = FakePromotionAdapters(root, image_id, fingerprint, b"{}")
      with (patch.object(keycloakctl_cli, "ROOT", root),
            patch.object(keycloakctl_promote, "PromotionAdapters", return_value=adapters)):
        result = keycloakctl_cli.main([
            "promote", "--receipt", str(receipt_path), "--destination",
            "docker://registry.example/team/provider:v1.0.0-rc.1", "--allow-publish",
        ])

      self.assertEqual(2, result)
      self.assertEqual([], adapters.calls)
      self.assertFalse((root / "target/keycloakctl/promotions").exists())

  def test_artifact_fingerprint_mismatch_fails_before_any_promotion_calls(self):
    image_id = "sha256:" + "a" * 64
    fingerprint = {
        "image_source_sha256": "d" * 64,
        "image_source_file_count": 11,
        "image_artifacts_sha256": "c" * 64,
        "image_artifact_file_count": len(
            keycloakctl_promote.keycloakctl_source.IMAGE_BUILD_ARTIFACTS_BY_TARGET["runtime"]),
    }
    mismatches = (
        ("image_artifacts_sha256", "e" * 64),
        ("image_artifact_file_count", fingerprint["image_artifact_file_count"] + 1),
    )
    for field, value in mismatches:
      with self.subTest(field=field), tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        self.install_cli_fixture(root)
        receipt = self.valid_receipt(image_id, fingerprint)
        receipt["source"][field] = value
        source = root / "wallet-qualification.json"
        source.write_text(json.dumps(receipt), encoding="utf-8")
        adapters = FakePromotionAdapters(root, image_id, fingerprint, b"{}")
        adapters.artifact_label = receipt["source"]["image_artifacts_sha256"]
        with (patch.object(keycloakctl_cli, "ROOT", root),
              patch.object(keycloakctl_promote, "PromotionAdapters", return_value=adapters)):
          result = keycloakctl_cli.main([
              "promote", "--receipt", str(source), "--destination",
              "docker://registry.example/team/provider:v1.0.0-rc.1", "--allow-publish",
          ])
        self.assertEqual(2, result)
        self.assertEqual([], adapters.calls)
        self.assertFalse((root / "target/keycloakctl/promotions").exists())

  def test_malformed_receipt_is_rejected_before_adapters_or_mutation(self):
    with tempfile.TemporaryDirectory() as directory:
      root = Path(directory)
      self.install_cli_fixture(root)
      source = root / "failed.json"
      source.write_text('{"profile":"not-wallet-qualification"}', encoding="utf-8")
      with patch.object(keycloakctl_cli, "ROOT", root):
        result = keycloakctl_cli.main([
            "promote", "--receipt", str(source), "--destination",
            "docker://registry.example/team/provider:v1.0.0-rc.1", "--allow-publish",
        ])
      self.assertEqual(2, result)
      self.assertFalse((root / "target/keycloakctl/promotions").exists())

  def test_gate_mismatch_fails_before_registry_or_engine_calls(self):
    image_id = "sha256:" + "a" * 64
    fingerprint = {"image_source_sha256": "d" * 64, "image_source_file_count": 11}
    receipt = self.valid_receipt(image_id, fingerprint)
    receipt["wallet_login_acceptance_gates"]["current_identity"] = "fail"
    with tempfile.TemporaryDirectory() as directory:
      root = Path(directory)
      self.install_cli_fixture(root)
      source = root / "wallet-qualification.json"
      source.write_text(json.dumps(receipt), encoding="utf-8")
      adapters = FakePromotionAdapters(root, image_id, fingerprint, b"{}")
      with (patch.object(keycloakctl_cli, "ROOT", root),
            patch.object(keycloakctl_promote, "PromotionAdapters", return_value=adapters)):
        result = keycloakctl_cli.main([
            "promote", "--receipt", str(source), "--destination",
            "docker://registry.example/team/provider:v1.0.0-rc.1", "--allow-publish",
        ])
      self.assertEqual(2, result)
      self.assertEqual([], adapters.calls)
      self.assertFalse((root / "target/keycloakctl/promotions").exists())

  def test_untrusted_source_stops_before_engine_or_registry_calls(self):
    image_id = "sha256:" + "a" * 64
    fingerprint = {"image_source_sha256": "d" * 64, "image_source_file_count": 11}
    with tempfile.TemporaryDirectory() as directory:
      root = Path(directory)
      self.install_cli_fixture(root)
      source = root / "wallet-qualification.json"
      source.write_text(json.dumps(self.valid_receipt(image_id, fingerprint)), encoding="utf-8")
      adapters = FakePromotionAdapters(root, image_id, fingerprint, b"{}")
      adapters.trusted = False
      with (patch.object(keycloakctl_cli, "ROOT", root),
            patch.object(keycloakctl_promote, "PromotionAdapters", return_value=adapters)):
        result = keycloakctl_cli.main([
            "promote", "--receipt", str(source), "--destination",
            "docker://registry.example/team/provider:v1.0.0-rc.1", "--allow-publish",
        ])
      self.assertEqual(2, result)
      self.assertEqual([("trusted_revision", "f" * 40)], adapters.calls)
      self.assertFalse((root / "target/keycloakctl/promotions").exists())

  def test_image_label_mismatch_refuses_before_temporary_tag_or_registry_copy(self):
    image_id = "sha256:" + "a" * 64
    fingerprint = {"image_source_sha256": "d" * 64, "image_source_file_count": 11}
    manifest = json.dumps({"config": {"digest": image_id}, "layers": []}).encode()
    with tempfile.TemporaryDirectory() as directory:
      root = Path(directory)
      self.install_cli_fixture(root)
      source = root / "wallet-qualification.json"
      source.write_text(json.dumps(self.valid_receipt(image_id, fingerprint)), encoding="utf-8")
      adapters = FakePromotionAdapters(root, image_id, fingerprint, manifest)
      adapters.metadata_valid = False
      with (patch.object(keycloakctl_cli, "ROOT", root),
            patch.object(keycloakctl_promote, "PromotionAdapters", return_value=adapters)):
        result = keycloakctl_cli.main([
            "promote", "--receipt", str(source), "--destination",
            "docker://registry.example/team/provider:v1.0.0-rc.1", "--allow-publish",
        ])
      self.assertEqual(2, result)
      self.assertFalse(any(call[0] == "run" for call in adapters.calls))
      self.assertFalse(any(call[0] == "binary" for call in adapters.calls))

  def test_existing_registry_destination_is_not_overwritten(self):
    image_id = "sha256:" + "a" * 64
    fingerprint = {"image_source_sha256": "d" * 64, "image_source_file_count": 11}
    manifest = json.dumps({"config": {"digest": image_id}, "layers": []}).encode()
    with tempfile.TemporaryDirectory() as directory:
      root = Path(directory)
      self.install_cli_fixture(root)
      source = root / "wallet-qualification.json"
      source.write_text(json.dumps(self.valid_receipt(image_id, fingerprint)), encoding="utf-8")
      adapters = FakePromotionAdapters(root, image_id, fingerprint, manifest)
      adapters.destination_exists = True
      with (patch.object(keycloakctl_cli, "ROOT", root),
            patch.object(keycloakctl_promote, "PromotionAdapters", return_value=adapters)):
        result = keycloakctl_cli.main([
            "promote", "--receipt", str(source), "--destination",
            "docker://registry.example/team/provider:v1.0.0-rc.1", "--allow-publish",
        ])
      self.assertEqual(2, result)
      self.assertFalse(any(call[0] == "run" and call[1][1] == "copy" for call in adapters.calls))

  def test_registry_readback_mismatch_fails_and_removes_owned_temporary_tag(self):
    image_id = "sha256:" + "a" * 64
    fingerprint = {"image_source_sha256": "d" * 64, "image_source_file_count": 11}
    manifest = json.dumps({"config": {"digest": image_id}, "layers": []},
        separators=(",", ":")).encode()
    mismatched = json.dumps({"config": {"digest": image_id}, "layers": [{"digest": "sha256:" + "b" * 64}]},
        separators=(",", ":")).encode()
    with tempfile.TemporaryDirectory() as directory:
      root = Path(directory)
      self.install_cli_fixture(root)
      source = root / "wallet-qualification.json"
      source.write_text(json.dumps(self.valid_receipt(image_id, fingerprint)), encoding="utf-8")
      adapters = FakePromotionAdapters(root, image_id, fingerprint, manifest)
      adapters.readback_manifest = mismatched
      with (patch.object(keycloakctl_cli, "ROOT", root),
            patch.object(keycloakctl_promote, "PromotionAdapters", return_value=adapters)):
        result = keycloakctl_cli.main([
            "promote", "--receipt", str(source), "--destination",
            "docker://registry.example/team/provider:v1.0.0-rc.1", "--allow-publish",
        ])
      self.assertEqual(2, result)
      self.assertIsNone(adapters.temp_tag)
      persisted = json.loads(next((root / "target/keycloakctl/promotions").glob("*.json")).read_text())
      self.assertEqual("registry_manifest_digest_mismatch", persisted["failure_category"])
      self.assertEqual("pass", persisted["steps"]["temporary_tag_cleanup"])

  def test_cleanup_failure_overrides_promotion_success_in_persisted_receipt(self):
    image_id = "sha256:" + "a" * 64
    fingerprint = {"image_source_sha256": "d" * 64, "image_source_file_count": 11}
    manifest = json.dumps({"config": {"digest": image_id}, "layers": []},
        separators=(",", ":")).encode()
    with tempfile.TemporaryDirectory() as directory:
      root = Path(directory)
      self.install_cli_fixture(root)
      source = root / "wallet-qualification.json"
      source.write_text(json.dumps(self.valid_receipt(image_id, fingerprint)), encoding="utf-8")
      adapters = FakePromotionAdapters(root, image_id, fingerprint, manifest)
      adapters.cleanup_fails = True
      with (patch.object(keycloakctl_cli, "ROOT", root),
            patch.object(keycloakctl_promote, "PromotionAdapters", return_value=adapters)):
        result = keycloakctl_cli.main([
            "promote", "--receipt", str(source), "--destination",
            "docker://registry.example/team/provider:v1.0.0-rc.1", "--allow-publish",
        ])
      self.assertEqual(2, result)
      persisted = json.loads(next((root / "target/keycloakctl/promotions").glob("*.json")).read_text())
      self.assertEqual("failed", persisted["status"])
      self.assertEqual("fail", persisted["steps"]["temporary_tag_cleanup"])

  def test_trusted_revision_refreshes_main_before_ancestry_check(self):
    with tempfile.TemporaryDirectory() as temporary:
      adapters = keycloakctl_promote.PromotionAdapters(Path(temporary))
      fetched = CompletedProcess([], 0, "", "")
      ancestor = CompletedProcess([], 0, "", "")
      with patch.object(adapters, "text", side_effect=(fetched, ancestor)) as text:
        self.assertTrue(adapters.trusted_revision("a" * 40))
      self.assertEqual([
          (["git", "fetch", "--no-tags", "origin",
            "+refs/heads/main:refs/remotes/origin/main"],),
          (["git", "merge-base", "--is-ancestor", "a" * 40, "origin/main"],),
      ], [call.args for call in text.call_args_list])

      with patch.object(adapters, "text", return_value=CompletedProcess([], 1, "", "")) as text:
        self.assertFalse(adapters.trusted_revision("b" * 40))
      text.assert_called_once_with([
          "git", "fetch", "--no-tags", "origin",
          "+refs/heads/main:refs/remotes/origin/main"])

      with patch.object(adapters, "text", side_effect=(fetched, CompletedProcess([], 1, "", ""))):
        self.assertFalse(adapters.trusted_revision("c" * 40))

  def test_manifest_identity_binds_config_digest_to_accepted_image_id(self):
    image_id = "sha256:" + "a" * 64
    manifest = json.dumps({"schemaVersion": 2, "config": {"digest": image_id},
        "layers": []}, separators=(",", ":")).encode()

    digest, config_digest = keycloakctl_promote.manifest_identity(manifest, image_id)

    self.assertEqual("sha256:" + hashlib.sha256(manifest).hexdigest(), digest)
    self.assertEqual(image_id, config_digest)
    altered = json.dumps({"schemaVersion": 2, "config": {"digest": "sha256:" + "b" * 64},
        "layers": []}, separators=(",", ":")).encode()
    with self.assertRaisesRegex(ValueError, "image identity"):
      keycloakctl_promote.manifest_identity(altered, image_id)

  def test_release_candidate_destination_rejects_credentials_and_non_rc_tags(self):
    valid = "docker://registry.example.invalid/team/provider:v1.0.0-rc.1"
    self.assertEqual(valid, keycloakctl_promote.validate_release_candidate_destination(valid))
    digest = "sha256:" + "a" * 64
    self.assertEqual("registry.example.invalid/team/provider:v1.0.0-rc.1@" + digest,
        keycloakctl_promote.immutable_registry_reference(valid, digest))
    with self.assertRaisesRegex(ValueError, "digest"):
      keycloakctl_promote.immutable_registry_reference(valid, "latest")
    for invalid in (
        "docker://user@registry.example.invalid/team/provider:v1.0.0-rc.1",
        "docker://registry.example.invalid/team/provider:latest",
    ):
      with self.assertRaises(ValueError):
        keycloakctl_promote.validate_release_candidate_destination(invalid)

  def test_public_promote_requires_authorization_before_receipt_access(self):
    result = keycloakctl_cli.main([
        "promote", "--receipt", "/missing/receipt.json",
        "--destination", "docker://registry.example/team/app:v1-rc1",
    ])

    self.assertEqual(2, result)


if __name__ == "__main__":
  unittest.main()
