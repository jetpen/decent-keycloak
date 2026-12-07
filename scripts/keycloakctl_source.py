"""Source provenance and image-input fingerprints used by keycloakctl."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
PROVIDER_IMAGE_NAME = "localhost/decent-keycloak/provider"
IMAGE_SOURCE_FILES = (
  "container/Dockerfile",
  "container/rotation_registry_roundtrip.py",
  "container/verify_resolver_runtime_inputs.py",
  "container/patch_resolver_runtime.py",
  "container/pinned_lookup_outcomes.py",
  "scripts/test_pinned_dht_peer_outcomes.py",
  "scripts/test_pinned_registry_lookup_outcomes.py",
  "scripts/test_pinned_adversarial_identity_peer.py",
  "scripts/test_rotation_registry_roundtrip.py",
  "scripts/rotation_registry_roundtrip.py",
  "scripts/issue5_adversarial_cases.py",
)
IMAGE_SOURCE_DIRECTORIES = ("src/main/java", "src/main/resources")
IMAGE_BUILD_ARTIFACT_FILES = (
  "target/decent-keycloak-wallet-authenticator-spike-0.1.0-SNAPSHOT.jar",
  "target/providers/java-json-canonicalization-1.1.jar",
  "target/providers/core-3.4.0.jar",
)
IMAGE_BUILD_ARTIFACTS_BY_TARGET = {
  "runtime": IMAGE_BUILD_ARTIFACT_FILES,
  "issue7-user-readback-test-runtime": IMAGE_BUILD_ARTIFACT_FILES + (
    "target/issue7-user-readback-provider.jar",),
  "issue7-store-recovery-test-runtime": IMAGE_BUILD_ARTIFACT_FILES + (
    "target/issue7-fault-provider.jar",),
  "issue6-postconsume-test-runtime": IMAGE_BUILD_ARTIFACT_FILES + (
    "target/issue6-postconsume-receipt-failure-provider.jar",),
  "issue6-callback-gate-test-runtime": IMAGE_BUILD_ARTIFACT_FILES + (
    "target/issue6-postconsume-callback-gate-failure-provider.jar",),
}


def _digest_named_contents(items: list[tuple[str, bytes]]) -> tuple[str, int]:
  digest = hashlib.sha256()
  for relative, payload in sorted(items):
    relative_bytes = relative.encode("utf-8")
    digest.update(len(relative_bytes).to_bytes(4, "big"))
    digest.update(relative_bytes)
    digest.update(len(payload).to_bytes(8, "big"))
    digest.update(payload)
  return digest.hexdigest(), len(items)


def _digest_named_files(paths: list[Path], *, root: Path) -> tuple[str, int]:
  return _digest_named_contents([
      (path.relative_to(root).as_posix(), path.read_bytes()) for path in paths])


def fingerprint_image_source_at_revision(source_revision: str, *, root: Path = ROOT) -> dict:
  """Read image-source inputs from a Git commit, excluding worktree-only changes."""
  if re.fullmatch(r"[0-9a-f]{40,64}", source_revision) is None:
    raise ValueError("source revision is invalid")
  command = ["git", "ls-tree", "-r", "--name-only", "-z", source_revision,
      "--", *IMAGE_SOURCE_DIRECTORIES]
  tree = subprocess.run(command, cwd=root, capture_output=True, check=False)
  if tree.returncode:
    raise ValueError("source revision is unavailable")
  source_paths: set[str] = set(IMAGE_SOURCE_FILES)
  for raw_path in tree.stdout.split(b"\0"):
    if raw_path:
      source_paths.add(raw_path.decode("utf-8"))
  contents = []
  for relative in sorted(source_paths):
    result = subprocess.run(["git", "show", f"{source_revision}:{relative}"],
        cwd=root, capture_output=True, check=False)
    if result.returncode:
      raise ValueError("source revision lacks an image source input")
    contents.append((relative, result.stdout))
  source_hash, source_count = _digest_named_contents(contents)
  return {"image_source_sha256": source_hash, "image_source_file_count": source_count}


def fingerprint_source(*, include_build_artifacts: bool = False,
    image_target: str = "runtime", root: Path = ROOT) -> dict:
  """Fingerprint repository inputs and target-specific artifacts used by an image."""
  source_paths = {root / relative for relative in IMAGE_SOURCE_FILES}
  for relative in IMAGE_SOURCE_DIRECTORIES:
    directory = root / relative
    if directory.is_dir():
      source_paths.update(path for path in directory.rglob("*") if path.is_file())
  missing_sources = [path for path in source_paths if not path.is_file()]
  if missing_sources:
    raise RuntimeError("unable to fingerprint a required container image source input")
  source_hash, source_count = _digest_named_files(list(source_paths), root=root)
  fingerprint = {"image_source_sha256": source_hash,
                 "image_source_file_count": source_count}
  if include_build_artifacts:
    artifact_files = IMAGE_BUILD_ARTIFACTS_BY_TARGET.get(image_target)
    if artifact_files is None:
      raise ValueError("unknown container image target for artifact fingerprint")
    artifact_paths = [root / relative for relative in artifact_files]
    if any(not path.is_file() for path in artifact_paths):
      raise RuntimeError("unable to fingerprint a required container image artifact")
    artifact_hash, artifact_count = _digest_named_files(artifact_paths, root=root)
    fingerprint.update({"image_artifacts_sha256": artifact_hash,
                        "image_artifact_file_count": artifact_count})
  return fingerprint


def java_21_runtime(output: str) -> bool:
  """Accept any Java 21 patch/build from either JDK or Keycloak smoke output."""
  for line in output.splitlines():
    candidate = line.split(":", 1)[1].strip() if line.startswith("JVM:") else line
    match = re.search(r'(?:version\s+)?"?(\d+)(?:[.+_-]|\s|"|$)', candidate)
    if match and int(match.group(1)) == 21:
      return True
  return False


def local_source_provenance(root: Path | None = None) -> dict:
  """Fingerprint the commit and exact tracked/untracked worktree contents."""
  root = ROOT if root is None else root
  try:
    revision = subprocess.run(["git", "rev-parse", "--verify", "HEAD"], cwd=root,
        capture_output=True, text=True, check=False)
    status = subprocess.run(["git", "status", "--porcelain=v1", "--untracked-files=all",
        "--", ".", ":!target/**"], cwd=root, capture_output=True, text=True, check=False)
    tracked_diff = subprocess.run(["git", "diff", "--binary", "--no-color", "--no-ext-diff",
        "--no-textconv", "--diff-algorithm=myers", "--no-indent-heuristic", "--no-renames",
        "--unified=3", "--inter-hunk-context=0", "--src-prefix=a/", "--dst-prefix=b/",
        "HEAD", "--", ".", ":!target/**"], cwd=root, capture_output=True, check=False)
    untracked = subprocess.run(["git", "ls-files", "--others", "--exclude-standard", "-z"],
        cwd=root, capture_output=True, text=True, check=False)
  except OSError as error:
    raise RuntimeError("local source provenance unavailable") from error
  value = revision.stdout.strip()
  if (revision.returncode or status.returncode or tracked_diff.returncode or untracked.returncode
      or re.fullmatch(r"[0-9a-f]{40,64}", value) is None):
    raise RuntimeError("local source provenance unavailable")
  digest = hashlib.sha256()
  digest.update(b"tracked-diff\0")
  digest.update(tracked_diff.stdout)
  untracked_paths = sorted(path for path in untracked.stdout.split("\0")
      if path and not path.startswith("target/"))
  for relative in untracked_paths:
    try:
      contents = (root / relative).read_bytes()
    except OSError as error:
      raise RuntimeError("local source provenance unavailable") from error
    digest.update(len(relative.encode("utf-8")).to_bytes(8, "big"))
    digest.update(relative.encode("utf-8"))
    digest.update(len(contents).to_bytes(8, "big"))
    digest.update(contents)
  return {"source_revision": value, "worktree_clean": status.stdout == "",
          "worktree_diff_sha256": digest.hexdigest(),
          "worktree_untracked_file_count": len(untracked_paths)}
