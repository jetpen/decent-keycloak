"""Offline provenance verification for the published Wallet #80 release.

This verifies exact release assets and their internal component metadata. It is
not an integrated qualification observation and performs no network or writes.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any, Callable

RELEASE_TAG = "wallet-android-qualification-issue80"
RELEASE_URL = (
    "https://github.com/jetpen/decent-wallet/releases/tag/"
    "wallet-android-qualification-issue80"
)
SOURCE_COMMIT = "f560379267526361e2dcb9bfcb0f4ee63e2460e4"
APK_SHA256 = "0db642d3eaca31cc56a7d44b1352b8df70f7df38bef84e6882d85058beb632ba"
SIGNER_SHA256 = "47c24a9850edb62a3c35d0807b85e247b873d1752216536b97908281ace0ef66"
PACKAGE = "org.decentwallet.wallet.client.qualification"
VERSION_CODE = "2"
VERSION_NAME = "0.2.0-qualification"
TRUST_CONFIG_SHA256 = "none"

# SHA-256 values are the immutable release-asset digests read from GitHub's
# release metadata. The verifier never fetches or trusts caller-supplied hashes.
ASSET_SHA256: dict[str, str] = {
    "wallet80-component-receipt.json":
        "f9f50448e8e1e54461c73742114cff13bc0c6e5c277b7f683f93b2166d9b3c24",
    "wallet-qualification.apk": APK_SHA256,
    "Pixel_9-results.json":
        "c0bf7a903c6defd6f9b79ae8a2bef91818e0e3eec84512facc0e5eea6210d3c6",
    "Medium_Phone-results.json":
        "bb515654158a02866de7e80ffafe3e8f322e31535e203c297fdb2bcc906e06d4",
    "wallet80-component-receipt.md":
        "a5c49a61f70095d8951c8357adf16f927fd75d01c629058c9341d3eb36e45526",
}

_MAX_ARTIFACT_BYTES = {
    "wallet80-component-receipt.json": 128 * 1024,
    "wallet-qualification.apk": 64 * 1024 * 1024,
    "Pixel_9-results.json": 64 * 1024,
    "Medium_Phone-results.json": 64 * 1024,
    "wallet80-component-receipt.md": 16 * 1024,
}
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_RECEIPT_FIELDS = frozenset((
    "schema", "issue", "scope", "source_commit", "clean_worktree",
    "matrix_status", "publication_status", "totals", "targets",
    "host_tests", "runner_sha256", "artifact", "fixture_versioning",
    "identity_pseudonym", "privacy_audit", "reports", "limits",
    "merged_commit", "verified_source_and_merge_tree", "merged_pr",
    "deferred_tls_followup", "hostname_mismatch_disposition",
))
_TARGET_DETAILS = {
    "Pixel_9": {
        "api": "37", "abi": "x86_64", "page_size": 16384,
        "browser_version": "157.0.8103.46",
        "fingerprint": "google/sdk_gphone16k_x86_64/emu64xa16k:17/CP41.260828.004.A7/16296984:user/dev-keys",
    },
    "Medium_Phone": {
        "api": "26", "abi": "x86", "page_size": None,
        "browser_version": "101.0.4951.61",
        "fingerprint": "google/sdk_gphone_x86/generic_x86:8.0.0/OSR1.170901.043/4456315:user/release-keys",
    },
}


class ArtifactVerificationError(ValueError):
  """A Wallet component artifact bundle is not the approved release input."""


def _invalid() -> ArtifactVerificationError:
  return ArtifactVerificationError("Wallet #80 component artifacts failed verification")


def _unique_members(pairs: list[tuple[str, object]]) -> dict[str, object]:
  result: dict[str, object] = {}
  for key, value in pairs:
    if key in result:
      raise _invalid()
    result[key] = value
  return result


def _read_artifact(directory: Path, name: str) -> bytes:
  path = directory / name
  flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
  try:
    descriptor = os.open(path, flags)
    try:
      metadata = os.fstat(descriptor)
      if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > _MAX_ARTIFACT_BYTES[name]:
        raise _invalid()
      chunks = []
      remaining = _MAX_ARTIFACT_BYTES[name] + 1
      while remaining:
        chunk = os.read(descriptor, min(64 * 1024, remaining))
        if not chunk:
          break
        chunks.append(chunk)
        remaining -= len(chunk)
      data = b"".join(chunks)
      if len(data) > _MAX_ARTIFACT_BYTES[name]:
        raise _invalid()
      return data
    finally:
      os.close(descriptor)
  except ArtifactVerificationError:
    raise
  except OSError:
    raise _invalid() from None


def _parse_json(data: bytes) -> dict[str, Any]:
  try:
    value = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_members)
  except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError):
    raise _invalid() from None
  if type(value) is not dict:
    raise _invalid()
  return value


def _is_digest(value: object) -> bool:
  return type(value) is str and _HEX64.fullmatch(value) is not None


def _require(condition: bool) -> None:
  if not condition:
    raise _invalid()


def _validate_count_object(value: object, *, tests: int, skipped: int = 0) -> bool:
  if type(value) is not dict or set(value) != {"tests", "failures", "errors", "skipped"}:
    return False
  assert isinstance(value, dict)
  if any(type(value[key]) is not int or value[key] < 0
         for key in ("tests", "failures", "errors", "skipped")):
    return False
  return (value["tests"] == tests and value["failures"] == 0
          and value["errors"] == 0 and value["skipped"] == skipped)


def _validate_target(target: object, name: str) -> dict[str, Any]:
  _require(type(target) is dict)
  assert isinstance(target, dict)
  required = {
      "source_commit", "avd", "api", "abi", "fingerprint", "page_size",
      "browser_version", "fixture", "results",
  }
  _require(set(target) == required)
  _require(target["source_commit"] == SOURCE_COMMIT and target["avd"] == name)
  for field, expected in _TARGET_DETAILS[name].items():
    _require(target[field] == expected)
  _require(type(target["fixture"]) is dict
           and set(target["fixture"]) == {
               "assetlinks_sha256", "page_sha256",
               "challenge_response_sha256", "server_source_sha256",
           }
           and all(_is_digest(value) for value in target["fixture"].values()))

  results = target["results"]
  _require(type(results) is list and len(results) == 2)
  by_flavor = {}
  for result in results:
    _require(type(result) is dict and result.get("flavor") in ("Qualification", "Standard"))
    _require(result["flavor"] not in by_flavor)
    by_flavor[result["flavor"]] = result
  _require(set(by_flavor) == {"Qualification", "Standard"})
  qualification = by_flavor["Qualification"]
  standard = by_flavor["Standard"]
  _require(qualification.get("gradle_exit") == 0
           and type(qualification.get("gradle_exit")) is int
           and qualification.get("fresh_reports") == 1
           and type(qualification.get("fresh_reports")) is int
           and qualification.get("inventory_matches") is True
           and qualification.get("totals_match") is True
           and _validate_count_object(qualification.get("totals"), tests=10))
  _require(standard.get("gradle_exit") == 0
           and type(standard.get("gradle_exit")) is int
           and standard.get("fresh_reports") == 1
           and type(standard.get("fresh_reports")) is int
           and standard.get("inventory_matches") is True
           and standard.get("totals_match") is True
           and _validate_count_object(standard.get("totals"), tests=8))

  artifact = qualification.get("artifact")
  _require(type(artifact) is dict
           and artifact == {
               "package": PACKAGE,
               "version_code": VERSION_CODE,
               "version_name": VERSION_NAME,
               "provenance": {
                   "source_revision": SOURCE_COMMIT,
                   "trust_config_sha256": TRUST_CONFIG_SHA256,
                   "offline": True,
               },
           })
  _require(qualification.get("apk_sha256") == APK_SHA256
           and qualification.get("apk_signer_sha256") == SIGNER_SHA256)
  for result in (qualification, standard):
    cases = result.get("cases")
    _require(type(cases) is list and len(cases) > 0)
    _require(all(type(case) is dict and case.get("status") == "passed"
                 and type(case.get("class")) is str and type(case.get("test")) is str
                 for case in cases))
  return target


def _validate_receipt(receipt: dict[str, Any], reports: dict[str, dict[str, Any]]) -> None:
  _require(set(receipt) == _RECEIPT_FIELDS)
  _require(receipt["schema"] == "wallet-component-qualification-receipt-v1")
  _require(receipt["issue"] == "https://github.com/jetpen/decent-wallet/issues/80")
  _require(receipt["scope"] == "Standalone Android Wallet component")
  _require(receipt["source_commit"] == SOURCE_COMMIT and receipt["clean_worktree"] is True)
  _require(receipt["matrix_status"] == "passed")
  _require(receipt["publication_status"] == "published_as_qualification_prerelease")
  _require(_validate_count_object(receipt["totals"], tests=36))
  _require(_is_digest(receipt["runner_sha256"]))

  artifact = receipt["artifact"]
  _require(type(artifact) is dict and artifact.get("file") == "wallet-qualification.apk"
           and artifact.get("package") == PACKAGE
           and artifact.get("version_code") == VERSION_CODE
           and artifact.get("version_name") == VERSION_NAME
           and artifact.get("sha256") == APK_SHA256
           and artifact.get("signer_certificate_sha256") == SIGNER_SHA256
           and artifact.get("provenance") == {
               "source_revision": SOURCE_COMMIT,
               "trust_config_sha256": TRUST_CONFIG_SHA256,
               "offline": True,
           })
  _require(receipt["reports"] == {
      "Medium_Phone": "Medium_Phone-results.json",
      "Pixel_9": "Pixel_9-results.json",
  })
  _require(type(receipt["targets"]) is list and len(receipt["targets"]) == 2)
  targets = {}
  for target in receipt["targets"]:
    _require(type(target) is dict and target.get("avd") in _TARGET_DETAILS)
    name = target["avd"]
    _require(name not in targets)
    targets[name] = target
  _require(set(targets) == set(_TARGET_DETAILS))
  for name in _TARGET_DETAILS:
    target = _validate_target(targets[name], name)
    report = reports[name]
    _require(report == target)

  _require(receipt["merged_commit"] == "70711f17784c6814ce1be3dfc048f595a7cf32e6")
  _require(receipt["verified_source_and_merge_tree"] == "2820df47f9813f109da6692c21746c6193cdc176")
  _require(receipt["merged_pr"] == "https://github.com/jetpen/decent-wallet/pull/81")
  _require(receipt["deferred_tls_followup"] == "https://github.com/jetpen/decent-wallet/issues/82")
  host = receipt["host_tests"]
  _require(type(host) is dict and set(host) == {
      "qualification_client", "standard_client", "wallet_platform"})
  for suite, count in (("qualification_client", 51), ("standard_client", 51)):
    item = host[suite]
    _require(type(item) is dict and set(item) == {
        "tests", "failures", "errors", "skipped", "skipped_suites"}
             and _validate_count_object(
                 {key: item[key] for key in ("tests", "failures", "errors", "skipped")},
                 tests=count)
             and item["skipped_suites"] == [])
  platform = host["wallet_platform"]
  _require(type(platform) is dict and set(platform) == {
      "tests", "failures", "errors", "skipped", "skipped_suites"}
           and _validate_count_object(
               {key: platform[key] for key in ("tests", "failures", "errors", "skipped")},
               tests=192, skipped=1)
           and platform["skipped_suites"] == [
               "org.decentwallet.wallet.android.AndroidDirectDhtRegistryInteropTest"])
  _require(type(receipt["limits"]) is list and len(receipt["limits"]) == 3
           and all(type(item) is str for item in receipt["limits"]))
  _require(any("No Keycloak, Registry, Storage, RP, or OIDC integration" in item
               for item in receipt["limits"]))


def _validate_embedded_provenance(apk_bytes: bytes) -> None:
  provenance_path = "assets/qualification-provenance.json"
  try:
    with zipfile.ZipFile(io.BytesIO(apk_bytes)) as archive:
      matches = [entry for entry in archive.infolist() if entry.filename == provenance_path]
      _require(len(matches) == 1)
      entry = matches[0]
      _require(not entry.is_dir() and entry.file_size <= 4096 and not (entry.flag_bits & 1))
      provenance = _parse_json(archive.read(entry))
  except ArtifactVerificationError:
    raise
  except (OSError, zipfile.BadZipFile, RuntimeError, ValueError):
    raise _invalid() from None
  _require(provenance == {
      "source_revision": SOURCE_COMMIT,
      "trust_config_sha256": TRUST_CONFIG_SHA256,
      "offline": True,
  })


def _run_android_tools(apk_path: Path, sdk_path: Path,
                       runner: Callable[..., subprocess.CompletedProcess]) -> tuple[str, str, str]:
  signer_tool = sdk_path / "build-tools/37.0.0/apksigner"
  analyzer_tool = sdk_path / "cmdline-tools/latest/bin/apkanalyzer"
  try:
    signer = runner(
        [str(signer_tool), "verify", "--verbose", "--print-certs", str(apk_path)],
        check=False, capture_output=True, text=True, timeout=30,
    )
    _require(signer.returncode == 0 and "Verifies" in signer.stdout
             and "Number of signers: 1" in signer.stdout
             and "Verified using v2 scheme (APK Signature Scheme v2): true" in signer.stdout)
    match = re.search(
        r"V2 Signer: certificate SHA-256 digest: ([0-9a-f]{64})\b", signer.stdout)
    _require(match is not None)
    assert match is not None
    signer_digest = match.group(1)
    _require(signer_digest == SIGNER_SHA256)
    summary = runner(
        [str(analyzer_tool), "apk", "summary", str(apk_path)],
        check=False, capture_output=True, text=True, timeout=30,
    )
    _require(summary.returncode == 0)
    fields = summary.stdout.strip().split("\t")
    _require(len(fields) == 3)
    package, version_code, version_name = fields
    return signer_digest, package, version_code + "\0" + version_name
  except ArtifactVerificationError:
    raise
  except (OSError, subprocess.SubprocessError, AttributeError, TypeError, IndexError):
    raise _invalid() from None


def verify_wallet80_artifact_bundle(artifact_dir: Path, *, sdk_path: Path | None = None,
                                    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run) -> dict[str, Any]:
  """Verify the pinned Wallet #80 component release bundle offline.

  The result is typed as upstream component-artifact provenance. It does not
  authenticate any integrated #66 observation or qualify the complete flow.
  """
  try:
    if not isinstance(artifact_dir, Path):
      raise _invalid()
    directory_stat = artifact_dir.lstat()
    if not stat.S_ISDIR(directory_stat.st_mode):
      raise _invalid()
    if sdk_path is None:
      sdk_value = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
      if not sdk_value:
        raise _invalid()
      sdk_path = Path(sdk_value)
    if not isinstance(sdk_path, Path):
      raise _invalid()

    entries = list(artifact_dir.iterdir())
    _require({entry.name for entry in entries} == set(ASSET_SHA256)
             and all(not entry.is_symlink() for entry in entries))
    contents = {name: _read_artifact(artifact_dir, name) for name in ASSET_SHA256}
    _require(all(_is_digest(expected) for expected in ASSET_SHA256.values()))
    digests = {name: hashlib.sha256(data).hexdigest() for name, data in contents.items()}
    _require(digests == ASSET_SHA256)

    receipt = _parse_json(contents["wallet80-component-receipt.json"])
    reports = {
        "Pixel_9": _parse_json(contents["Pixel_9-results.json"]),
        "Medium_Phone": _parse_json(contents["Medium_Phone-results.json"]),
    }
    _validate_receipt(receipt, reports)
    _validate_embedded_provenance(contents["wallet-qualification.apk"])

    apk_path = artifact_dir / "wallet-qualification.apk"
    signer_digest, package, versions = _run_android_tools(apk_path, sdk_path, runner)
    version_code, version_name = versions.split("\0", 1)
    _require(signer_digest == SIGNER_SHA256 and package == PACKAGE
             and version_code == VERSION_CODE and version_name == VERSION_NAME)

    return {
        "evidence_type": "wallet80-component-artifact-provenance-v1",
        "verified": True,
        "integrated_qualification": False,
        "release": {"tag": RELEASE_TAG, "url": RELEASE_URL},
        "source_commit": SOURCE_COMMIT,
        "apk": {
            "sha256": APK_SHA256,
            "package": PACKAGE,
            "version_code": VERSION_CODE,
            "version_name": VERSION_NAME,
            "signer_sha256": SIGNER_SHA256,
            "trust_config_sha256": TRUST_CONFIG_SHA256,
        },
        "reports": {
            name: {"sha256": digests[f"{name}-results.json"], "api": _TARGET_DETAILS[name]["api"]}
            for name in _TARGET_DETAILS
        },
        "release_assets_sha256": dict(sorted(digests.items())),
        "receipt_sha256": digests["wallet80-component-receipt.json"],
    }
  except ArtifactVerificationError:
    raise
  except (OSError, TypeError, ValueError, KeyError, AttributeError, RecursionError):
    raise _invalid() from None


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
  parser = argparse.ArgumentParser(description=__doc__)
  parser.add_argument("artifact_dir", type=Path,
                      help="directory containing the five exact Wallet #80 release assets")
  parser.add_argument("--android-sdk", type=Path,
                      default=Path(os.environ.get("ANDROID_HOME")
                                   or os.environ.get("ANDROID_SDK_ROOT", ".")),
                      help="Android SDK root containing the pinned verification tools")
  return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
  args = parse_args(argv)
  try:
    result = verify_wallet80_artifact_bundle(args.artifact_dir, sdk_path=args.android_sdk)
  except ArtifactVerificationError as error:
    print(str(error), file=sys.stderr)
    return 1
  print(json.dumps(result, sort_keys=True, separators=(",", ":")))
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
