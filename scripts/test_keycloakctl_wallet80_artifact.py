from __future__ import annotations

import hashlib
import io
import json
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import Mock, patch

from scripts import keycloakctl_wallet80_artifact as wallet80


SOURCE_COMMIT = "f560379267526361e2dcb9bfcb0f4ee63e2460e4"
APK_SHA256 = "0db642d3eaca31cc56a7d44b1352b8df70f7df38bef84e6882d85058beb632ba"
SIGNER_SHA256 = "47c24a9850edb62a3c35d0807b85e247b873d1752216536b97908281ace0ef66"
PACKAGE = "org.decentwallet.wallet.client.qualification"
VERSION_CODE = "2"
VERSION_NAME = "0.2.0-qualification"


class Wallet80ArtifactVerifierTests(unittest.TestCase):
  def setUp(self):
    self.temporary = tempfile.TemporaryDirectory()
    self.addCleanup(self.temporary.cleanup)
    self.bundle = Path(self.temporary.name)
    apk_output = io.BytesIO()
    with zipfile.ZipFile(apk_output, "w") as apk_archive:
      apk_archive.writestr("assets/qualification-provenance.json", json.dumps({
          "source_revision": SOURCE_COMMIT,
          "trust_config_sha256": "none",
          "offline": True,
      }))
    self.apk = apk_output.getvalue()
    self.fixture = {
        "assetlinks_sha256": "1" * 64,
        "page_sha256": "2" * 64,
        "challenge_response_sha256": "3" * 64,
        "server_source_sha256": "4" * 64,
    }
    target_details = {
        "Pixel_9": {
            "fingerprint": "google/sdk_gphone16k_x86_64/emu64xa16k:17/CP41.260828.004.A7/16296984:user/dev-keys",
            "page_size": 16384, "browser_version": "157.0.8103.46",
        },
        "Medium_Phone": {
            "fingerprint": "google/sdk_gphone_x86/generic_x86:8.0.0/OSR1.170901.043/4456315:user/release-keys",
            "page_size": None, "browser_version": "101.0.4951.61",
        },
    }
    self.target_data = {}
    for name, api, abi in (("Pixel_9", "37", "x86_64"),
                           ("Medium_Phone", "26", "x86")):
      target = {
          "source_commit": SOURCE_COMMIT,
          "avd": name,
          "api": api,
          "abi": abi,
          **target_details[name],
          "fixture": dict(self.fixture),
          "results": [
              {
                  "flavor": "Qualification",
                  "gradle_exit": 0,
                  "fresh_reports": 1,
                  "instrumentation_apk_sha256": "5" * 64,
                  "apk_sha256": APK_SHA256,
                  "apk_signer_sha256": SIGNER_SHA256,
                  "artifact": {
                      "package": PACKAGE,
                      "version_code": VERSION_CODE,
                      "version_name": VERSION_NAME,
                      "provenance": {
                          "source_revision": SOURCE_COMMIT,
                          "trust_config_sha256": "none",
                          "offline": True,
                      },
                  },
                  "totals": {"tests": 10, "failures": 0, "errors": 0, "skipped": 0},
                  "inventory_matches": True,
                  "totals_match": True,
                  "cases": [{"class": "Test", "test": "qualification", "status": "passed"}],
              },
              {
                  "flavor": "Standard",
                  "gradle_exit": 0,
                  "fresh_reports": 1,
                  "instrumentation_apk_sha256": "6" * 64,
                  "totals": {"tests": 8, "failures": 0, "errors": 0, "skipped": 0},
                  "inventory_matches": True,
                  "totals_match": True,
                  "cases": [{"class": "Test", "test": "standard", "status": "passed"}],
              },
          ],
      }
      self.target_data[name] = target

    self.receipt = {
        "schema": "wallet-component-qualification-receipt-v1",
        "issue": "https://github.com/jetpen/decent-wallet/issues/80",
        "scope": "Standalone Android Wallet component",
        "source_commit": SOURCE_COMMIT,
        "clean_worktree": True,
        "matrix_status": "passed",
        "publication_status": "published_as_qualification_prerelease",
        "totals": {"tests": 36, "failures": 0, "errors": 0, "skipped": 0},
        "targets": [self.target_data["Medium_Phone"], self.target_data["Pixel_9"]],
        "host_tests": {
            "qualification_client": {"tests": 51, "failures": 0, "errors": 0, "skipped": 0, "skipped_suites": []},
            "standard_client": {"tests": 51, "failures": 0, "errors": 0, "skipped": 0, "skipped_suites": []},
            "wallet_platform": {"tests": 192, "failures": 0, "errors": 0, "skipped": 1,
                                "skipped_suites": ["org.decentwallet.wallet.android.AndroidDirectDhtRegistryInteropTest"]},
        },
        "runner_sha256": "7" * 64,
        "artifact": {
            "package": PACKAGE,
            "version_code": VERSION_CODE,
            "version_name": VERSION_NAME,
            "provenance": {"source_revision": SOURCE_COMMIT, "trust_config_sha256": "none", "offline": True},
            "file": "wallet-qualification.apk",
            "sha256": APK_SHA256,
            "signer_certificate_sha256": SIGNER_SHA256,
            "excluded_fixture_tls_markers_check": "reviewed",
        },
        "fixture_versioning": "fixture source bound",
        "identity_pseudonym": "test:synthetic",
        "privacy_audit": "reviewed",
        "reports": {"Medium_Phone": "Medium_Phone-results.json", "Pixel_9": "Pixel_9-results.json"},
        "limits": [
            "Platform hostname mismatch uses verifier-input control after validating real fixture hostname on trusted session.",
            "Standard-debug production Activity tests use an in-process loopback fixture; qualification APK browser and import tests are separate.",
            "No Keycloak, Registry, Storage, RP, or OIDC integration.",
        ],
        "merged_commit": "70711f17784c6814ce1be3dfc048f595a7cf32e6",
        "verified_source_and_merge_tree": "2820df47f9813f109da6692c21746c6193cdc176",
        "merged_pr": "https://github.com/jetpen/decent-wallet/pull/81",
        "deferred_tls_followup": "https://github.com/jetpen/decent-wallet/issues/82",
        "hostname_mismatch_disposition": "maintainer accepted stated limitation",
    }
    self.files = {
        "wallet80-component-receipt.json": json.dumps(self.receipt, sort_keys=True).encode(),
        "wallet-qualification.apk": self.apk,
        "Pixel_9-results.json": json.dumps(self._report("Pixel_9"), sort_keys=True).encode(),
        "Medium_Phone-results.json": json.dumps(self._report("Medium_Phone"), sort_keys=True).encode(),
        "wallet80-component-receipt.md": b"synthetic Wallet #80 summary",
    }
    self._write_files()
    wallet80.ASSET_SHA256 = {name: hashlib.sha256(content).hexdigest()
                             for name, content in self.files.items()}
    self.runner = Mock(side_effect=self._tool_result)

  def _report(self, name):
    return dict(self.target_data[name])

  def _write_files(self):
    for name, content in self.files.items():
      (self.bundle / name).write_bytes(content)

  @staticmethod
  def _tool_result(command, **_kwargs):
    if command[0].endswith("apksigner"):
      return CompletedProcess(command, 0,
          "Verifies\nVerified using v2 scheme (APK Signature Scheme v2): true\n"
          "Number of signers: 1\nV2 Signer: certificate SHA-256 digest: " + SIGNER_SHA256 + "\n", "")
    if command[0].endswith("apkanalyzer"):
      return CompletedProcess(command, 0, f"{PACKAGE}\t{VERSION_CODE}\t{VERSION_NAME}\n", "")
    raise AssertionError(f"unexpected tool: {command}")

  def _verify(self):
    return wallet80.verify_wallet80_artifact_bundle(
        self.bundle, sdk_path=Path("/fake/android-sdk"), runner=self.runner)

  def test_valid_bundle_returns_component_provenance_not_integrated_qualification(self):
    before = sorted(path.name for path in self.bundle.iterdir())
    result = self._verify()

    self.assertEqual("wallet80-component-artifact-provenance-v1", result["evidence_type"])
    self.assertTrue(result["verified"])
    self.assertFalse(result["integrated_qualification"])
    self.assertEqual(SOURCE_COMMIT, result["source_commit"])
    self.assertEqual(APK_SHA256, result["apk"]["sha256"])
    self.assertEqual(SIGNER_SHA256, result["apk"]["signer_sha256"])
    self.assertEqual({"Pixel_9", "Medium_Phone"}, set(result["reports"]))
    self.assertEqual(before, sorted(path.name for path in self.bundle.iterdir()))

  def test_release_asset_digest_mismatch_stops_before_android_tools(self):
    (self.bundle / "wallet-qualification.apk").write_bytes(b"changed")

    with self.assertRaises(wallet80.ArtifactVerificationError):
      self._verify()

    self.runner.assert_not_called()

  def test_receipt_report_disagreement_is_rejected_even_when_release_hash_is_rebound(self):
    report = json.loads(self.files["Pixel_9-results.json"])
    report["results"][0]["artifact"]["version_code"] = "99"
    self.files["Pixel_9-results.json"] = json.dumps(report, sort_keys=True).encode()
    self._write_files()
    wallet80.ASSET_SHA256["Pixel_9-results.json"] = hashlib.sha256(
        self.files["Pixel_9-results.json"]).hexdigest()

    with self.assertRaises(wallet80.ArtifactVerificationError):
      self._verify()

  def test_duplicate_json_members_are_rejected(self):
    raw = self.files["wallet80-component-receipt.json"].replace(
        b'"schema": "wallet-component-qualification-receipt-v1"',
        b'"schema": "wallet-component-qualification-receipt-v1", "schema": "wallet-component-qualification-receipt-v1"')
    (self.bundle / "wallet80-component-receipt.json").write_bytes(raw)
    wallet80.ASSET_SHA256["wallet80-component-receipt.json"] = hashlib.sha256(raw).hexdigest()

    with self.assertRaises(wallet80.ArtifactVerificationError):
      self._verify()

  def test_mismatched_apk_package_or_signer_is_rejected(self):
    self.runner.side_effect = [
        CompletedProcess(["apksigner"], 0,
            "Verifies\nVerified using v2 scheme (APK Signature Scheme v2): true\n"
            "Number of signers: 1\nV2 Signer: certificate SHA-256 digest: " + "8" * 64 + "\n", ""),
    ]
    with self.assertRaises(wallet80.ArtifactVerificationError):
      self._verify()
    self.assertEqual(1, self.runner.call_count)

  def test_android_tool_failure_is_fail_closed(self):
    self.runner.side_effect = lambda command, **_kwargs: CompletedProcess(command, 1, "", "bad apk")

    with self.assertRaises(wallet80.ArtifactVerificationError):
      self._verify()

  def test_symlinked_artifact_is_rejected(self):
    target = self.bundle / "wallet-qualification.apk"
    target.unlink()
    target.symlink_to(self.bundle / "Pixel_9-results.json")

    with self.assertRaises(wallet80.ArtifactVerificationError):
      self._verify()

    self.runner.assert_not_called()

  def test_embedded_source_provenance_mismatch_is_rejected(self):
    apk_output = io.BytesIO()
    with zipfile.ZipFile(apk_output, "w") as apk_archive:
      apk_archive.writestr("assets/qualification-provenance.json", json.dumps({
          "source_revision": "0" * 40,
          "trust_config_sha256": "none",
          "offline": True,
      }))

    with self.assertRaises(wallet80.ArtifactVerificationError):
      wallet80._validate_embedded_provenance(apk_output.getvalue())

  def test_cli_help_names_all_five_release_assets(self):
    output = StringIO()
    with redirect_stdout(output), self.assertRaises(SystemExit) as raised:
      wallet80.parse_args(["--help"])

    self.assertEqual(0, raised.exception.code)
    self.assertIn(
      "directory containing the five exact Wallet #80 release assets",
      " ".join(output.getvalue().split()),
    )

  def test_public_cli_emits_only_nonqualifying_component_provenance(self):
    output = StringIO()
    verified = {
        "evidence_type": "wallet80-component-artifact-provenance-v1",
        "verified": True,
        "integrated_qualification": False,
    }
    with patch.object(wallet80, "verify_wallet80_artifact_bundle", return_value=verified) as verifier:
      with redirect_stdout(output):
        status = wallet80.main([str(self.bundle), "--android-sdk", "/sdk"])

    self.assertEqual(0, status)
    self.assertEqual(json.dumps(verified, sort_keys=True, separators=(",", ":")), output.getvalue().strip())
    verifier.assert_called_once_with(self.bundle, sdk_path=Path("/sdk"))


if __name__ == "__main__":
  unittest.main()
