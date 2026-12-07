"""Public contract tests for the repository lifecycle CLI."""

import hashlib
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))

from scripts import keycloakctl_local_gates
from scripts import lifecycle
from scripts import keycloakctl_cli
from scripts import wallet_login_live_e2e as probe
from scripts.lifecycle import _engine_command, image_smoke_command, normalize_image_id


ROOT = Path(__file__).parents[1]
CLI = ROOT / "scripts" / "lifecycle.py"


class LifecycleCliTest(unittest.TestCase):
  def run_cli(self, *args):
    return subprocess.run(
        [sys.executable, str(CLI), *args],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )

  def test_wallet_login_legacy_profile_refuses_before_lifecycle_adapters(self):
    stderr = StringIO()
    with mock.patch.object(lifecycle, "run_profile") as run_profile, \
        mock.patch.object(lifecycle, "preflight") as preflight, \
        mock.patch.object(lifecycle, "container_engine") as engine, \
        redirect_stderr(stderr):
      with self.assertRaises(SystemExit) as raised:
        lifecycle.main(["run", "wallet-login-qualification", "--allow-live"])

    self.assertEqual(2, raised.exception.code)
    self.assertIn("keycloakctl wallet-login-qualification", stderr.getvalue())
    run_profile.assert_not_called()
    preflight.assert_not_called()
    engine.assert_not_called()

  def test_wallet_login_run_profile_refuses_before_adapters(self):
    stderr = StringIO()
    with mock.patch.object(lifecycle, "preflight") as preflight, \
        mock.patch.object(lifecycle, "container_engine") as engine, \
        redirect_stderr(stderr):
      result = lifecycle.run_profile("wallet-login-qualification")

    self.assertEqual(2, result)
    self.assertIn("./keycloakctl wallet-login-qualification", stderr.getvalue())
    preflight.assert_not_called()
    engine.assert_not_called()

  def test_legacy_local_preflight_delegates_to_keycloakctl_owner(self):
    with mock.patch.object(lifecycle, "container_engine", return_value="podman"), \
        mock.patch.object(keycloakctl_cli, "perform_local_preflight") as owned_preflight, \
        mock.patch.object(lifecycle, "check_tool") as legacy_tool_check, \
        mock.patch.object(lifecycle, "check_java_21") as legacy_java_check, \
        mock.patch.object(lifecycle.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")):
      self.assertEqual(0, lifecycle.preflight())
    owned_preflight.assert_called_once_with({"engine": "podman"}, "dev")
    legacy_tool_check.assert_not_called()
    legacy_java_check.assert_not_called()

  def test_legacy_local_preflight_fails_closed_when_keycloakctl_owner_rejects(self):
    with mock.patch.object(lifecycle, "container_engine", return_value="podman"), \
        mock.patch.object(keycloakctl_cli, "perform_local_preflight",
            side_effect=keycloakctl_cli.Rejected("local preflight refused")) as owned_preflight, \
        mock.patch.object(lifecycle, "check_tool") as legacy_tool_check, \
        mock.patch.object(lifecycle, "check_java_21") as legacy_java_check:
      self.assertEqual(2, lifecycle.preflight())
    owned_preflight.assert_called_once_with({"engine": "podman"}, "dev")
    legacy_tool_check.assert_not_called()
    legacy_java_check.assert_not_called()

  def test_local_provenance_failure_writes_a_preflight_failure_receipt(self):
    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      with mock.patch.object(lifecycle, "ROOT", root), \
          mock.patch.object(lifecycle, "preflight", return_value=0), \
          mock.patch.object(lifecycle, "fingerprint_source", return_value={"image_source_sha256": "a" * 64,
              "image_source_file_count": 12}), \
          mock.patch.object(lifecycle, "local_source_provenance",
              side_effect=RuntimeError("local source provenance unavailable")), \
          mock.patch.object(lifecycle, "container_engine", return_value="podman"), \
          redirect_stdout(StringIO()):
        self.assertEqual(2, lifecycle.run_profile("ci"))
      receipts = list((root / "target/lifecycle/evidence").glob("*.json"))
      self.assertEqual(1, len(receipts))
      receipt = json.loads(receipts[0].read_text(encoding="utf-8"))
      self.assertEqual(2, receipt["exit_code"])
      self.assertEqual("fail", receipt["steps"]["preflight"]["status"])
      self.assertEqual("source_provenance_unavailable", receipt["steps"]["preflight"]["detail"])
      self.assertEqual("unavailable", receipt["source"]["provenance_status"])
      self.assertEqual("pass", receipt["steps"]["teardown"]["status"])

  def test_local_source_provenance_preserves_git_execution_errors(self):
    with mock.patch("scripts.keycloakctl_source.subprocess.run",
        side_effect=FileNotFoundError("git")):
      with self.assertRaisesRegex(RuntimeError, "provenance unavailable"):
        lifecycle.local_source_provenance()

  def test_wheelhouse_extract_rejects_nonflat_members_without_writing_outside_destination(self):
    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      valid_archive = root / "valid.tar.gz"
      source = root / "resolver-1.0-py3-none-any.whl"
      source.write_bytes(b"wheel bytes")
      source_distribution = root / "resolver-src-1.0.tar.gz"
      source_distribution.write_bytes(b"source distribution")
      with tarfile.open(valid_archive, "w:gz") as archive:
        archive.add(source, arcname=source.name)
        archive.add(source_distribution, arcname=source_distribution.name)
      extracted = root / "extracted"
      self.assertEqual(0, lifecycle.extract_verified_wheelhouse(valid_archive, extracted))
      self.assertEqual(b"wheel bytes", (extracted / source.name).read_bytes())
      self.assertEqual(b"source distribution", (extracted / source_distribution.name).read_bytes())

      malicious_archive = root / "malicious.tar.gz"
      with tarfile.open(malicious_archive, "w:gz") as archive:
        member = tarfile.TarInfo("../escape.whl")
        member.size = 4
        archive.addfile(member, io.BytesIO(b"evil"))
      rejected = root / "rejected"
      self.assertEqual(2, lifecycle.extract_verified_wheelhouse(malicious_archive, rejected))
      self.assertFalse(rejected.exists())
      self.assertFalse((root.parent / "escape.whl").exists())

  def test_issue61_native_role_contract_is_in_canonical_python_suite(self):
    self.assertIn("scripts.test_issue61_native_roles", lifecycle.PYTHON_TESTS)
    self.assertIn("scripts.test_keycloakctl_publish", lifecycle.PYTHON_TESTS)

  def test_python_suite_fetches_hash_locked_wheels_then_installs_offline(self):
    self.assertEqual(lifecycle.PYTHON_TESTS, keycloakctl_local_gates.PYTHON_TESTS)
    with mock.patch.object(keycloakctl_local_gates, "run", return_value=0) as run, \
        mock.patch.object(keycloakctl_local_gates, "extract_verified_wheelhouse", return_value=0) as extract, \
        mock.patch.object(keycloakctl_local_gates.subprocess, "run", return_value=subprocess.CompletedProcess(
            [], 0, "Ran 21 tests in 0.5s\\n", "")) as suite_run:
      self.assertEqual(0, keycloakctl_local_gates.run_python_tests())

    self.assertEqual([sys.executable, "-m", "unittest", *keycloakctl_local_gates.PYTHON_TESTS, "-q"],
                     suite_run.call_args.args[0])
    calls = run.call_args_list
    commands = [call.args[0] for call in calls]
    source_fetch = next(command for command in commands if "--materialize-sources" in command)
    binary_fetch = next(command for command in commands if "--materialize-binary-dependencies" in command)
    verify = next(command for command in commands if "container/verify_resolver_runtime_inputs.py" in command)
    oidc_download = next(command for command in commands if command[1:3] == ["-m", "pip"]
                         and "download" in command)
    oidc_install = next(command for command in commands if command[1:3] == ["-m", "pip"]
                         and "install" in command and command[-1:] == ["requirements/issue8-oidc.lock"])
    resolver_install = next(command for command in commands if command[1:3] == ["-m", "pip"]
                            and "install" in command
                            and command[-1:] == ["container/resolver-requirements.lock.txt"])

    self.assertIn("--dependencies", verify)
    self.assertIn("--require-hashes", oidc_download)
    self.assertIn("--only-binary=:all:", oidc_download)
    self.assertIn("https://pypi.org/simple", oidc_download)
    for install in (resolver_install, oidc_install):
      self.assertIn("--no-index", install)
      self.assertIn("--find-links", install)
      self.assertIn("--require-hashes", install)
    self.assertLess(commands.index(source_fetch), commands.index(binary_fetch))
    self.assertLess(commands.index(binary_fetch), commands.index(oidc_download))
    self.assertLess(commands.index(oidc_download), commands.index(oidc_install))
    self.assertEqual(1, extract.call_count)
    self.assertFalse(any("resolver-wheelhouse.tar.gz" in str(path) for path in ROOT.rglob("resolver-wheelhouse.tar.gz")))

  def test_python_suite_timeout_fails_closed_and_cleans_temp(self):
    created = []
    timeout_values = []
    original_temporary_directory = tempfile.TemporaryDirectory

    def track_temporary_directory(*args, **kwargs):
      temporary = original_temporary_directory(*args, **kwargs)
      created.append(Path(temporary.name))
      return temporary

    def timeout_suite(command, **kwargs):
      timeout_values.append(kwargs.get("timeout"))
      raise subprocess.TimeoutExpired(command, kwargs.get("timeout"))

    with (
        mock.patch.object(keycloakctl_local_gates, "run", return_value=0),
        mock.patch.object(keycloakctl_local_gates, "extract_verified_wheelhouse", return_value=0),
        mock.patch.object(keycloakctl_local_gates.tempfile, "TemporaryDirectory", side_effect=track_temporary_directory),
        mock.patch.object(keycloakctl_local_gates.subprocess, "run", side_effect=timeout_suite),
    ):
      try:
        result = lifecycle.run_python_tests()
      except subprocess.TimeoutExpired:
        result = "raised"

    self.assertEqual(124, result)
    self.assertEqual([900], timeout_values)
    self.assertEqual(1, len(created))
    self.assertFalse(created[0].exists())

  def test_java_21_detection_accepts_any_java_21_patch_and_rejects_other_majors(self):
    self.assertTrue(lifecycle.java_21_runtime("openjdk version \"21.0.13\" 2026-10-20\n"))
    self.assertTrue(lifecycle.java_21_runtime("openjdk version \"21\" 2026-10-20\n"))
    self.assertTrue(lifecycle.java_21_runtime("Keycloak 26.8.0\nJVM: 21.0.13+9-LTS\n"))
    self.assertFalse(lifecycle.java_21_runtime("openjdk version \"17.0.13\" 2026-10-20\n"))
    self.assertFalse(lifecycle.java_21_runtime("openjdk version \"27.0.1\" 2026-10-21\n"))
    self.assertFalse(lifecycle.java_21_runtime("Keycloak 26.8.0\nJVM: 17.0.13\n"))

  def test_podman_and_docker_image_ids_are_normalized(self):
    raw_id = "a" * 64
    self.assertEqual(f"sha256:{raw_id}", normalize_image_id(raw_id))
    image_id = normalize_image_id(f"sha256:{raw_id}")
    self.assertIsNotNone(image_id)
    assert image_id is not None
    self.assertEqual(f"sha256:{raw_id}", image_id)
    self.assertIsNone(normalize_image_id("short-id"))
    self.assertEqual(
        ["podman", "run", "--rm", "--entrypoint", "/opt/keycloak/bin/kc.sh",
         f"sha256:{raw_id}", "--version"],
        image_smoke_command("podman", image_id),
    )

  def test_both_container_engines_receive_the_run_scoped_dependency_context(self):
    sources = Path("/run/source-checkouts")
    dependencies = Path("/run/binary-dependencies")
    for engine in ("docker", "podman"):
      command = _engine_command(engine, "candidate", sources, dependencies, run_id="e" * 32)
      self.assertIn(f"binary-dependencies={dependencies}", command)
      self.assertIn(f"identity-src={sources / 'identity'}", command)
      self.assertIn(f"registry-src={sources / 'registry'}", command)

  def test_both_build_engines_label_every_build_stage_with_the_run_owner(self):
    sources = Path("/run/source-checkouts")
    dependencies = Path("/run/binary-dependencies")
    run_id = "e" * 32
    for engine in ("docker", "podman"):
      command = _engine_command(engine, "candidate", sources, dependencies, run_id=run_id,
          source_revision="f" * 40, source_sha256="a" * 64, artifacts_sha256="b" * 64)
      self.assertIn(f"LIFECYCLE_RUN_ID={run_id}", command)
      self.assertIn("SOURCE_REVISION=" + "f" * 40, command)
      self.assertIn("IMAGE_SOURCE_SHA256=" + "a" * 64, command)
      self.assertIn("IMAGE_ARTIFACTS_SHA256=" + "b" * 64, command)
      self.assertIn("--build-arg", command)
      self.assertEqual([engine, "image", "rm", "sha256:" + "a" * 64],
          lifecycle._image_remove_command(engine, "sha256:" + "a" * 64))
      self.assertEqual([engine, "image", "rm", "tag"],
          lifecycle._image_remove_tag_command(engine, "tag"))
      self.assertEqual([engine, "image", "tag", "source", "target"],
          lifecycle._image_tag_command(engine, "source", "target"))
      self.assertEqual([engine, "image", "ls", "--all", "--no-trunc", "--quiet"],
          lifecycle._image_inventory_command(engine))

    dockerfile = (ROOT / "container/Dockerfile").read_text()
    stages = [line for line in dockerfile.splitlines() if line.startswith("FROM ")]
    labels = [line for line in dockerfile.splitlines()
              if "io.decent.lifecycle.run-id" in line]
    self.assertEqual(len(stages), len(labels), "every Dockerfile stage must carry the run owner label")
    for argument in ("ARG SOURCE_REVISION", "ARG IMAGE_SOURCE_SHA256", "ARG IMAGE_ARTIFACTS_SHA256"):
      self.assertEqual(len(stages), dockerfile.count(argument),
          f"every Dockerfile stage must require {argument}")
    self.assertEqual(len(stages), dockerfile.count('case "$IMAGE_SOURCE_SHA256"'))
    self.assertEqual(len(stages), dockerfile.count('case "$IMAGE_ARTIFACTS_SHA256"'))
    self.assertNotIn("IMAGE_SOURCE_SHA256=unknown", dockerfile)
    self.assertNotIn("IMAGE_ARTIFACTS_SHA256=unknown", dockerfile)

  def test_fingerprint_source_ignores_docs_lifecycle_and_project_configuration(self):
    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      source = root / "src/main/java/example/Provider.java"
      for relative in lifecycle.IMAGE_SOURCE_FILES:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("image input\n")
      source.parent.mkdir(parents=True, exist_ok=True)
      source.write_text("source code\n")
      excluded = (root / "README.md", root / "scripts/lifecycle.py", root / "pom.xml",
          root / "container/resolver-runtime.lock.json")
      for path in excluded:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("excluded input\n")
      with mock.patch.object(lifecycle, "ROOT", root):
        baseline = lifecycle.fingerprint_source()
        self.assertEqual({"image_source_sha256", "image_source_file_count"}, set(baseline))
        self.assertEqual(12, baseline["image_source_file_count"])
        for path in excluded:
          path.write_text("changed but excluded\n")
        self.assertEqual(baseline, lifecycle.fingerprint_source())
        source.write_text("changed image input\n")
        self.assertNotEqual(baseline["image_source_sha256"],
            lifecycle.fingerprint_source()["image_source_sha256"])

  def test_fingerprint_source_includes_target_specific_artifacts_and_cli_reports_hashes(self):
    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      for relative in lifecycle.IMAGE_SOURCE_FILES:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("source input" + chr(10))
      artifact_files = sorted({relative for files in lifecycle.IMAGE_BUILD_ARTIFACTS_BY_TARGET.values()
          for relative in files})
      for relative in artifact_files:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("compiled jar" + chr(10))
      config_schema = root / "config/keycloakctl/config.schema.json"
      config_schema.parent.mkdir(parents=True, exist_ok=True)
      config_schema.write_bytes((ROOT / "config/keycloakctl/config.schema.json").read_bytes())
      with mock.patch.object(lifecycle, "ROOT", root), \
          mock.patch.object(keycloakctl_cli, "ROOT", root):
        before_build = lifecycle.fingerprint_source()
        runtime = lifecycle.fingerprint_source(include_build_artifacts=True)
        issue6 = lifecycle.fingerprint_source(include_build_artifacts=True,
            image_target="issue6-postconsume-test-runtime")
        issue7 = lifecycle.fingerprint_source(include_build_artifacts=True,
            image_target="issue7-store-recovery-test-runtime")
        self.assertEqual(3, runtime["image_artifact_file_count"])
        self.assertEqual(4, issue6["image_artifact_file_count"])
        self.assertEqual(4, issue7["image_artifact_file_count"])
        self.assertNotIn("image_artifacts_sha256", before_build)
        test_artifact = root / lifecycle.IMAGE_BUILD_ARTIFACTS_BY_TARGET[
            "issue6-postconsume-test-runtime"][-1]
        test_artifact.write_text("different compiled injector jar" + chr(10))
        changed_issue6 = lifecycle.fingerprint_source(include_build_artifacts=True,
            image_target="issue6-postconsume-test-runtime")
        unchanged_runtime = lifecycle.fingerprint_source(include_build_artifacts=True)
        self.assertNotEqual(issue6["image_artifacts_sha256"],
            changed_issue6["image_artifacts_sha256"])
        self.assertEqual(runtime["image_artifacts_sha256"],
            unchanged_runtime["image_artifacts_sha256"])
        for target in lifecycle.IMAGE_BUILD_ARTIFACTS_BY_TARGET:
          output = StringIO()
          with redirect_stdout(output):
            self.assertEqual(0, keycloakctl_cli.main([
                "image-fingerprints", "--target", target, "--field", "image_artifacts_sha256"]))
          self.assertRegex(output.getvalue().strip(), r"^[0-9a-f]{64}$")

  def test_image_fingerprint_fails_closed_when_target_artifact_is_missing(self):
    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      for relative in lifecycle.IMAGE_SOURCE_FILES:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("source input" + chr(10))
      for relative in lifecycle.IMAGE_BUILD_ARTIFACTS_BY_TARGET["runtime"]:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("runtime artifact" + chr(10))
      with mock.patch.object(lifecycle, "ROOT", root):
        with self.assertRaisesRegex(RuntimeError, "required container image artifact"):
          lifecycle.fingerprint_source(include_build_artifacts=True,
              image_target="issue6-postconsume-test-runtime")

  def test_preflight_runs_before_evidence_directory_is_created(self):
    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      evidence = root / "target/lifecycle/evidence"

      def preflight_before_write(*, live=False):
        self.assertFalse(evidence.exists())
        return 1

      with mock.patch.object(lifecycle, "ROOT", root), \
          mock.patch.object(lifecycle, "preflight", side_effect=preflight_before_write), \
          mock.patch.object(lifecycle, "fingerprint_source", return_value={}), \
          mock.patch.object(lifecycle, "local_source_provenance",
              return_value={"source_revision": "c" * 40, "worktree_clean": False}):
        result = lifecycle.run_profile("offline")

      self.assertEqual(2, result)
      receipts = list(evidence.glob("*.json"))
      self.assertEqual(1, len(receipts))
      receipt = json.loads(receipts[0].read_text())
      self.assertEqual("fail", receipt["steps"]["preflight"]["status"])

  def test_interrupted_current_stage_is_recorded_and_later_stage_remains_not_run(self):
    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      with mock.patch.object(lifecycle, "ROOT", root), \
          mock.patch.object(lifecycle, "preflight", return_value=0), \
          mock.patch.object(lifecycle, "fingerprint_source", return_value={}), \
          mock.patch.object(lifecycle, "local_source_provenance",
              return_value={"source_revision": "c" * 40, "worktree_clean": False}), \
          mock.patch.object(lifecycle, "container_engine", return_value="docker"), \
          mock.patch.object(lifecycle, "run", side_effect=KeyboardInterrupt):
        result = lifecycle.run_profile("offline")

      self.assertEqual(130, result)
      receipt = json.loads(next((root / "target/lifecycle/evidence").glob("*.json")).read_text())
      self.assertEqual("interrupted", receipt["steps"]["java-tests"]["status"])
      self.assertEqual("not_run", receipt["steps"]["surefire"]["status"])
      self.assertEqual("pass", receipt["steps"]["evidence"]["status"])
      self.assertEqual("pass", receipt["steps"]["teardown"]["status"])

  def test_interrupted_resolver_materialization_is_recorded_without_masking_cleanup(self):
    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      with mock.patch.object(lifecycle, "ROOT", root), \
          mock.patch.object(lifecycle, "preflight", return_value=0), \
          mock.patch.object(lifecycle, "fingerprint_source", return_value={}), \
          mock.patch.object(lifecycle, "local_source_provenance",
              return_value={"source_revision": "c" * 40, "worktree_clean": False}), \
          mock.patch.object(lifecycle, "container_engine", return_value="docker"), \
          mock.patch.object(lifecycle, "run", side_effect=[0, KeyboardInterrupt()]), \
          mock.patch.object(lifecycle, "verify_surefire", return_value=0), \
          mock.patch.object(lifecycle, "run_python_tests", return_value=0), \
          mock.patch.object(lifecycle, "compile_sources", return_value=0):
        result = lifecycle.run_profile("offline")

      self.assertEqual(130, result)
      receipt = json.loads(next((root / "target/lifecycle/evidence").glob("*.json")).read_text())
      self.assertEqual("interrupted", receipt["steps"]["resolver-sources"]["status"])
      self.assertEqual("not_run", receipt["steps"]["provider-service-registration"]["status"])
      self.assertEqual("pass", receipt["cleanup"]["status"])

  def test_run_profile_retains_image_only_with_opt_in_and_matching_owned_id(self):
    image_id = "sha256:" + "a" * 64
    baseline_id = "sha256:" + "b" * 64
    absent = subprocess.CompletedProcess([], 1, "", "")
    present = subprocess.CompletedProcess([], 0, image_id + "\n", "")
    owner_run_id = {"value": ""}
    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      def fake_run(command, **_kwargs):
        if "build" in command:
          build_tag = command[command.index("--tag") + 1]
          owner_run_id["value"] = build_tag.rsplit("lifecycle-", 1)[1]
        return 0

      def fake_capture(command):
        if command == ["git", "rev-parse", "--verify", "HEAD"]:
          return subprocess.CompletedProcess([], 0, "c" * 40, "")
        if "{{json .}}" in command:
          payload = [{"Id": image_id, "Parent": "", "Config": {"Labels": {
              "io.decent.lifecycle.run-id": owner_run_id["value"]}}}]
          return subprocess.CompletedProcess([], 0, json.dumps(payload), "")
        if command[1:3] == ["image", "ls"]:
          ids = [baseline_id]
          if owner_run_id["value"]:
            ids.append(image_id)
          return subprocess.CompletedProcess([], 0, "\n".join(ids) + "\n", "")
        if "{{.Id}}" in command:
          return absent if not owner_run_id["value"] else present
        return present
      with mock.patch.object(lifecycle, "ROOT", root), \
          mock.patch.object(lifecycle, "preflight", return_value=0), \
          mock.patch.object(lifecycle, "fingerprint_source", return_value={
              "image_source_sha256": "1" * 64, "image_artifacts_sha256": "2" * 64,
              "image_artifact_file_count": 3}), \
          mock.patch.object(lifecycle, "local_source_provenance",
              return_value={"source_revision": "c" * 40, "worktree_clean": True}), \
          mock.patch.object(lifecycle, "container_engine", return_value="podman"), \
          mock.patch.object(lifecycle, "core_test_stages", return_value=[]), \
          mock.patch.object(lifecycle, "run", side_effect=fake_run), \
          mock.patch.object(lifecycle, "verify_provider", return_value=0), \
          mock.patch.object(lifecycle, "_run_capture",
              return_value=(0, "Keycloak 26.8.0\nJVM: 21.0.13+9")), \
          mock.patch.object(lifecycle, "diff_check", return_value=0), \
          mock.patch.object(lifecycle, "capture_command", side_effect=fake_capture), \
          mock.patch.object(lifecycle, "_cleanup_owned_images", return_value={
              "status": "pass", "image_retained": True, "removed_image_count": 0,
              "removed_image_ids": [], "unowned_new_image_count": 0,
              "inconclusive_image_count": 0}) as cleanup:
        result = lifecycle.run_profile("offline", retain_image=True)

      receipt = json.loads(next((root / "target/lifecycle/evidence").glob("*.json")).read_text())
      self.assertEqual(0, result)
      self.assertTrue(receipt["image"]["retained"])
      self.assertEqual(1, receipt["image"]["baseline_image_count"])
      self.assertEqual([baseline_id], receipt["image"]["baseline_image_ids"])
      self.assertEqual(64, len(receipt["image"]["baseline_image_ids_sha256"]))
      self.assertEqual(hashlib.sha256(b"\n".join(
          image_id.encode() for image_id in receipt["image"]["baseline_image_ids"])).hexdigest(),
          receipt["image"]["baseline_image_ids_sha256"])

      self.assertTrue(receipt["cleanup"]["image_retained"])
      self.assertEqual("pass", receipt["cleanup"]["status"])
      cleanup.assert_called_once()

  def _run_profile_with_fake_engine(self, *, build_outcome="success", retain=False,
      change_owner_before_removal=False, add_unowned_image=False, removal_noop=False,
      uninspectable_transient_image=False,
      known_owned_transient_becomes_uninspectable=False,
      change_image_inputs_after_build=False):
    baseline_id = "sha256:" + "b" * 64
    runtime_id = "sha256:" + "a" * 64
    builder_id = "sha256:" + "c" * 64
    base_stage_id = "sha256:" + "d" * 64
    transient_id = "sha256:" + "e" * 64
    images = {baseline_id: {"Parent": "", "owner": "upstream"}}
    tags = {"pre-existing:keep": baseline_id}
    run_id = None
    inventory_calls = 0
    changed = False
    removals = []

    def inspected_image(image_id):
      record = images.get(image_id)
      if uninspectable_transient_image and image_id == transient_id:
        payload = [{"Id": image_id, "Parent": record["Parent"], "Config": {"Labels": {}}}]
        return subprocess.CompletedProcess([], 0, json.dumps(payload), "")
      if known_owned_transient_becomes_uninspectable and image_id == transient_id and inventory_calls > 2:
        return subprocess.CompletedProcess([], 1, "", "not found")
      if record is None:
        return subprocess.CompletedProcess([], 1, "", "not found")
      labels = {"io.decent.lifecycle.run-id": record["owner"]}
      payload = [{"Id": image_id, "Parent": record["Parent"], "Config": {"Labels": labels}}]
      return subprocess.CompletedProcess([], 0, json.dumps(payload), "")

    def capture(command):
      nonlocal inventory_calls, changed
      if command == ["git", "rev-parse", "--verify", "HEAD"]:
        return subprocess.CompletedProcess([], 0, "c" * 40, "")
      if command[1:3] == ["image", "ls"]:
        inventory_calls += 1
        return subprocess.CompletedProcess([], 0, "\n".join(sorted(images)) + "\n", "")
      if command[1:3] == ["image", "inspect"]:
        image = command[-1]
        image_id = tags.get(image, image if image in images else None)
        if "{{json .}}" in command:
          if (change_owner_before_removal and image_id == builder_id
              and not changed and inventory_calls > 2):
            changed = True
            images[builder_id]["owner"] = "another-run"
          return inspected_image(image_id) if image_id else subprocess.CompletedProcess([], 1, "", "not found")
        if "{{.Id}}" in command:
          return subprocess.CompletedProcess([], 0 if image_id else 1,
              (image_id + "\n") if image_id else "", "")
      return subprocess.CompletedProcess([], 1, "", "unexpected engine command")

    def engine_run(command, **_kwargs):
      nonlocal run_id
      if "build" in command:
        build_tag = command[command.index("--tag") + 1]
        run_id = build_tag.rsplit("lifecycle-", 1)[1]
        images[base_stage_id] = {"Parent": "", "owner": run_id}
        images[builder_id] = {"Parent": base_stage_id, "owner": run_id}
        images[runtime_id] = {"Parent": builder_id, "owner": run_id}
        if uninspectable_transient_image or known_owned_transient_becomes_uninspectable:
          # Podman may list an intermediate builder ID whose inspect metadata
          # is unavailable; removing its owned parent/runtime deletes it too.
          images[transient_id] = {"Parent": builder_id, "owner": run_id}
        if add_unowned_image:
          images["sha256:" + "f" * 64] = {"Parent": "", "owner": "unrelated-run"}
        tags[build_tag] = runtime_id
        if build_outcome == "interrupt":
          raise KeyboardInterrupt
        return 7 if build_outcome == "failure" else 0
      if command[1:3] == ["image", "rm"]:
        target = command[-1]
        image_id = tags.pop(target, target)
        removals.append(image_id)
        if not removal_noop:
          images.pop(image_id, None)
          if uninspectable_transient_image and image_id == builder_id:
            images.pop(transient_id, None)
          for tag, tagged_id in list(tags.items()):
            if tagged_id == image_id:
              del tags[tag]
        return 0
      return 0

    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      original_fingerprint = {
          "image_source_sha256": "a" * 64, "image_source_file_count": 1,
          "image_artifacts_sha256": "b" * 64, "image_artifact_file_count": 3}
      changed_fingerprint = {**original_fingerprint, "image_artifacts_sha256": "c" * 64}
      fingerprint_results = [original_fingerprint, original_fingerprint,
          changed_fingerprint if change_image_inputs_after_build else original_fingerprint]
      def fingerprint_source_for_run(**_kwargs):
        return dict(fingerprint_results.pop(0))
      with mock.patch.object(lifecycle, "ROOT", root), \
          mock.patch.object(lifecycle, "preflight", return_value=0), \
          mock.patch.object(lifecycle, "fingerprint_source", side_effect=fingerprint_source_for_run), \
          mock.patch.object(lifecycle, "local_source_provenance",
              return_value={"source_revision": "c" * 40, "worktree_clean": True}), \
          mock.patch.object(lifecycle, "container_engine", return_value="podman"), \
          mock.patch.object(lifecycle, "core_test_stages", return_value=[]), \
          mock.patch.object(lifecycle, "run", side_effect=engine_run), \
          mock.patch.object(lifecycle, "verify_provider", return_value=0), \
          mock.patch.object(lifecycle, "_run_capture",
              return_value=(0, "Keycloak 26.8.0\nJVM: 21.0.13+9")), \
          mock.patch.object(lifecycle, "diff_check", return_value=0), \
          mock.patch.object(lifecycle, "capture_command", side_effect=capture):
        try:
          result = lifecycle.run_profile("offline", retain_image=retain)
        except SystemExit as error:
          result = 0 if error.code is None else int(error.code)
      receipt = json.loads(next((root / "target/lifecycle/evidence").glob("*.json")).read_text())
    return result, receipt, images, removals, baseline_id, runtime_id, builder_id, base_stage_id

  def test_successful_run_removes_all_new_owned_images_but_preserves_preexisting_image(self):
    result, receipt, images, removals, baseline, runtime, builder, base_stage = \
        self._run_profile_with_fake_engine()

    self.assertEqual(0, result)
    self.assertEqual("c" * 40, receipt["source"]["source_revision"])
    self.assertIs(receipt["source"]["worktree_clean"], True)
    self.assertRegex(receipt["source"]["image_source_sha256"], r"\A[0-9a-f]{64}\Z")
    self.assertEqual({baseline}, set(images))
    self.assertNotIn(runtime, images)
    self.assertEqual([runtime, builder, base_stage], removals)
    self.assertEqual("pass", receipt["cleanup"]["status"])
    self.assertEqual(3, receipt["cleanup"]["removed_image_count"])
    self.assertEqual(1, receipt["cleanup"]["baseline_image_count"])
    self.assertEqual([baseline], receipt["cleanup"]["baseline_image_ids"])

  def test_changed_image_input_during_container_build_fails_and_cleans_owned_images(self):
    result, receipt, images, removals, baseline, *_ = \
        self._run_profile_with_fake_engine(change_image_inputs_after_build=True)

    self.assertEqual(2, result)
    self.assertEqual("fail", receipt["steps"]["provider-image"]["status"])
    self.assertEqual("image_inputs_changed_during_build",
        receipt["steps"]["provider-image"]["detail"])
    self.assertEqual({baseline}, set(images))
    self.assertEqual("pass", receipt["cleanup"]["status"])
    self.assertEqual(3, len(removals))

  def test_cleanup_accepts_engine_pruned_owned_parents_after_exact_inventory_readback(self):
    run_id = "d" * 32
    base_id = "sha256:" + "a" * 64
    parent_id = "sha256:" + "b" * 64
    child_id = "sha256:" + "c" * 64
    remaining = {base_id, parent_id, child_id}
    removals = []
    metadata = {
        base_id: {"Id": base_id, "Parent": "", "Config": {
            "Labels": {"io.decent.lifecycle.run-id": run_id}}},
        parent_id: {"Id": parent_id, "Parent": base_id, "Config": {
            "Labels": {"io.decent.lifecycle.run-id": run_id}}},
        child_id: {"Id": child_id, "Parent": parent_id, "Config": {
            "Labels": {"io.decent.lifecycle.run-id": run_id}}},
    }

    def remove(_engine, image_id):
      removals.append(image_id)
      if image_id == child_id:
        remaining.clear()
      return 0

    with mock.patch.object(lifecycle, "_image_inventory", side_effect=lambda _engine: set(remaining)), \
        mock.patch.object(lifecycle, "_image_metadata",
            side_effect=lambda _engine, image_id: metadata.get(image_id)), \
        mock.patch.object(lifecycle, "_remove_image_by_id", side_effect=remove):
      result = lifecycle._cleanup_owned_images("podman", set(), run_id)

    self.assertEqual([child_id], removals)
    self.assertEqual("pass", result["status"])
    self.assertEqual(0, result["inconclusive_image_count"])
    self.assertEqual(set(), remaining)

  def test_failed_and_interrupted_builds_remove_all_partial_run_owned_images(self):
    for outcome, expected_code in (("failure", 7), ("interrupt", 130)):
      with self.subTest(outcome=outcome):
        result, receipt, images, removals, baseline, *_ = self._run_profile_with_fake_engine(
            build_outcome=outcome)
        self.assertEqual(expected_code, result)
        self.assertEqual({baseline}, set(images))
        self.assertEqual(3, len(removals))
        self.assertEqual("pass", receipt["cleanup"]["status"])
        self.assertEqual(3, receipt["cleanup"]["removed_image_count"])

  def test_retain_image_keeps_only_the_exact_final_runtime_image(self):
    result, receipt, images, removals, baseline, runtime, *_ = \
        self._run_profile_with_fake_engine(retain=True)

    self.assertEqual(0, result)
    self.assertEqual({baseline, runtime}, set(images))
    self.assertEqual("pass", receipt["cleanup"]["status"])
    self.assertTrue(receipt["cleanup"]["image_retained"])
    self.assertEqual(2, receipt["cleanup"]["removed_image_count"])
    self.assertNotIn(runtime, removals)

  def test_uninspectable_transient_id_removed_transitively_does_not_fail_cleanup(self):
    result, receipt, images, removals, baseline, runtime, builder, base_stage = \
        self._run_profile_with_fake_engine(uninspectable_transient_image=True)
    transient = "sha256:" + "e" * 64

    self.assertEqual(0, result)
    self.assertEqual({baseline}, set(images))
    self.assertEqual([runtime, builder, base_stage], removals)
    self.assertNotIn(transient, images)
    self.assertEqual("pass", receipt["cleanup"]["status"])
    self.assertEqual(4, receipt["cleanup"]["candidate_image_count"])
    self.assertEqual(3, receipt["cleanup"]["removed_image_count"])
    self.assertEqual(0, receipt["cleanup"]["inconclusive_image_count"])

  def test_uninspectable_transient_id_that_survives_cleanup_fails_closed(self):
    result, receipt, images, _removals, baseline, *_ = \
        self._run_profile_with_fake_engine(
            uninspectable_transient_image=True, removal_noop=True)
    transient = "sha256:" + "e" * 64

    self.assertNotEqual(0, result)
    self.assertEqual({baseline, transient, "sha256:" + "a" * 64,
        "sha256:" + "c" * 64, "sha256:" + "d" * 64}, set(images))
    self.assertEqual("fail", receipt["cleanup"]["status"])
    self.assertGreater(receipt["cleanup"]["inconclusive_image_count"], 0)

  def test_previously_identified_owned_transient_that_becomes_uninspectable_fails_closed(self):
    result, receipt, images, _removals, _baseline, *_ = \
        self._run_profile_with_fake_engine(
            known_owned_transient_becomes_uninspectable=True)
    transient = "sha256:" + "e" * 64

    self.assertNotEqual(0, result)
    self.assertIn(transient, images)
    self.assertEqual("fail", receipt["cleanup"]["status"])
    self.assertGreater(receipt["cleanup"]["inconclusive_image_count"], 0)

  def test_changed_run_ownership_label_is_preserved_and_cleanup_fails_closed(self):
    result, receipt, images, removals, baseline, _, builder, *_ = \
        self._run_profile_with_fake_engine(change_owner_before_removal=True)

    self.assertNotEqual(0, result)
    self.assertIn(builder, images)
    self.assertEqual("another-run", images[builder]["owner"])
    self.assertNotIn(builder, removals)
    self.assertEqual("fail", receipt["cleanup"]["status"])

  def test_cleanup_inventory_or_readback_failure_fails_the_lifecycle(self):
    result, receipt, *_ = self._run_profile_with_fake_engine()
    self.assertEqual(0, result)

    with mock.patch.object(lifecycle, "capture_command",
        return_value=subprocess.CompletedProcess([], 1, "", "engine unavailable")):
      with self.assertRaisesRegex(RuntimeError, "image_inventory_unavailable"):
        lifecycle._cleanup_owned_images("podman", set(), "f" * 32)

  def test_successful_remove_command_without_exact_id_readback_fails_lifecycle(self):
    result, receipt, images, removals, baseline, *_ = self._run_profile_with_fake_engine(
        removal_noop=True)

    self.assertNotEqual(0, result)
    self.assertTrue(removals)
    self.assertGreater(receipt["cleanup"]["inconclusive_image_count"], 0)
    self.assertEqual("fail", receipt["cleanup"]["status"])
    self.assertIn(baseline, images)

  def test_unowned_new_image_is_preserved_without_failing_owned_cleanup(self):
    result, receipt, images, removals, baseline, *_ = self._run_profile_with_fake_engine(
        add_unowned_image=True)
    upstream_new = "sha256:" + "f" * 64

    self.assertEqual(0, result)
    self.assertEqual({baseline, upstream_new}, set(images))
    self.assertNotIn(upstream_new, removals)
    self.assertEqual(1, receipt["cleanup"]["unowned_new_image_count"])
    self.assertEqual("pass", receipt["cleanup"]["status"])

  def test_git_revision_fingerprint_uses_committed_image_sources_not_dirty_worktree(self):
    with tempfile.TemporaryDirectory(prefix="image-source-revision-") as temporary:
      root = Path(temporary)
      for relative in lifecycle.IMAGE_SOURCE_FILES:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(f"committed:{relative}".encode())
      for relative in lifecycle.IMAGE_SOURCE_DIRECTORIES:
        path = root / relative / "fingerprint-fixture.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(f"committed:{relative}".encode())
      for command in (
          ["git", "init", "--quiet"],
          ["git", "config", "user.email", "fixture@example.invalid"],
          ["git", "config", "user.name", "Fingerprint Fixture"],
          ["git", "add", "--all"],
          ["git", "commit", "--quiet", "-m", "image-source fixture"]):
        subprocess.run(command, cwd=root, check=True, capture_output=True)
      revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
      with mock.patch.object(lifecycle, "ROOT", root):
        committed = lifecycle.fingerprint_image_source_at_revision(revision)
        self.assertEqual(lifecycle.fingerprint_source(), committed)
        changed_path = root / "container/Dockerfile"
        changed_path.write_bytes(b"dirty source")
        self.assertNotEqual(lifecycle.fingerprint_source(), committed)
        self.assertEqual(committed, lifecycle.fingerprint_image_source_at_revision(revision))

  def test_promotion_requires_complete_live_receipt_and_explicit_image_retention(self):
    image_id = "sha256:" + "a" * 64
    gates = {
        name: ("unavailable" if name in lifecycle.WALLET_LOGIN_ADVERSARIAL_CASES else "pass")
        for name in lifecycle.WALLET_LOGIN_GATES
    }
    receipt = {
        "profile": "wallet-login-qualification", "exit_code": 0, "run_id": "abc",
        "source": {"source_revision": "f" * 40, "image_source_sha256": "d" * 64,
            "image_source_file_count": 11, "image_artifacts_sha256": "e" * 64,
            "image_artifact_file_count": 3},
        "wallet_login_acceptance_gates": gates,
        "image": {"status": "built", "engine": "podman",
            "run_owned_tag": f"{lifecycle.IMAGE_NAME}:lifecycle-abc",
            "immutable_id": image_id, "retention_requested": True, "retained": True},
        "cleanup": {"status": "pass", "image_retained": True, "retained_image_id": image_id},
    }
    metadata = {"Id": image_id, "Config": {"Labels": {
        "io.decent.image.repository": "https://github.com/jetpen/decent-keycloak",
        "io.decent.image.component": "decent-keycloak", "io.decent.image.role": "wallet-provider",
        "io.decent.lifecycle.run-id": "abc", "io.decent.image.source-revision": "f" * 40,
        "io.decent.image.source-sha256": "d" * 64, "io.decent.image.artifacts-sha256": "e" * 64}}}
    self.assertTrue(lifecycle.promotion_image_provenance_matches(metadata, receipt))
    metadata["Config"]["Labels"]["io.decent.image.source-revision"] = "a" * 40
    self.assertFalse(lifecycle.promotion_image_provenance_matches(metadata, receipt))
    metadata["Config"]["Labels"]["io.decent.image.source-revision"] = "f" * 40
    metadata["Id"] = "sha256:" + "b" * 64
    self.assertFalse(lifecycle.promotion_image_provenance_matches(metadata, receipt))

    with mock.patch.object(lifecycle, "fingerprint_image_source_at_revision",
        return_value={"image_source_sha256": "d" * 64, "image_source_file_count": 11}):
      self.assertEqual(("podman", f"{lifecycle.IMAGE_NAME}:lifecycle-abc", image_id, "f" * 40),
          lifecycle.promotion_source_from_receipt(receipt))
    recorded_source = receipt["source"]
    receipt["source"] = {**recorded_source,
        "source_revision": subprocess.check_output(["git", "rev-parse", "HEAD"],
            cwd=ROOT, text=True).strip(),
        "image_source_sha256": "0" * 64}
    with self.assertRaisesRegex(ValueError, "source fingerprint does not match source revision"):
      lifecycle.promotion_source_from_receipt(receipt)
    receipt["source"] = recorded_source
    receipt["cleanup"]["image_retained"] = False
    with self.assertRaisesRegex(ValueError, "cleanup retention does not match"):
      lifecycle.promotion_source_from_receipt(receipt)
    receipt["cleanup"]["image_retained"] = True
    receipt["cleanup"]["retained_image_id"] = "sha256:" + "b" * 64
    with self.assertRaisesRegex(ValueError, "cleanup retention does not match"):
      lifecycle.promotion_source_from_receipt(receipt)
    receipt["cleanup"]["retained_image_id"] = image_id
    receipt["image"]["run_owned_tag"] = f"{lifecycle.IMAGE_NAME}:lifecycle-other"
    with self.assertRaisesRegex(ValueError, "tag does not match"):
      lifecycle.promotion_source_from_receipt(receipt)
    receipt["image"]["run_owned_tag"] = f"{lifecycle.IMAGE_NAME}:lifecycle-abc"
    receipt["wallet_login_acceptance_gates"]["exact_missing_identity"] = "not_run"
    with self.assertRaisesRegex(ValueError, "acceptance gates"):
      lifecycle.promotion_source_from_receipt(receipt)

  def test_promotion_only_accepts_source_commits_on_fresh_trusted_main(self):
    trusted = subprocess.CompletedProcess([], 0, "", "")
    unmerged = subprocess.CompletedProcess([], 1, "", "")
    with mock.patch.object(lifecycle, "capture_command", side_effect=[trusted, trusted]) as capture:
      self.assertTrue(lifecycle.is_trusted_promotion_revision("a" * 40))
    self.assertEqual([
        mock.call([
            "git", "fetch", "--no-tags", "origin", "+refs/heads/main:refs/remotes/origin/main"]),
        mock.call(["git", "merge-base", "--is-ancestor", "a" * 40, "origin/main"]),
    ], capture.call_args_list)
    with mock.patch.object(lifecycle, "capture_command", side_effect=[trusted, unmerged]):
      self.assertFalse(lifecycle.is_trusted_promotion_revision("b" * 40))
    with mock.patch.object(lifecycle, "capture_command", return_value=unmerged) as capture:
      self.assertFalse(lifecycle.is_trusted_promotion_revision("c" * 40))
    capture.assert_called_once_with([
        "git", "fetch", "--no-tags", "origin", "+refs/heads/main:refs/remotes/origin/main"])
    self.assertFalse(lifecycle.is_trusted_promotion_revision("not-a-commit"))

  def test_promotion_manifest_witness_binds_manifest_and_config_to_accepted_image_id(self):
    image_id = "sha256:" + "a" * 64
    manifest = json.dumps({"schemaVersion": 2, "config": {"digest": image_id},
        "layers": []}, separators=(",", ":")).encode()

    digest, config_digest = lifecycle.manifest_identity(manifest, image_id)

    self.assertEqual("sha256:" + hashlib.sha256(manifest).hexdigest(), digest)
    self.assertEqual(image_id, config_digest)
    altered = json.dumps({"schemaVersion": 2, "config": {"digest": "sha256:" + "b" * 64},
        "layers": []}, separators=(",", ":")).encode()
    with self.assertRaisesRegex(ValueError, "image identity"):
      lifecycle.manifest_identity(altered, image_id)

  def test_release_candidate_destination_rejects_credentials_and_non_rc_tags(self):
    valid = "docker://registry.example.invalid/team/provider:v1.0.0-rc.1"
    self.assertEqual(valid, lifecycle.validate_release_candidate_destination(valid))
    digest = "sha256:" + "a" * 64
    self.assertEqual("registry.example.invalid/team/provider:v1.0.0-rc.1@" + digest,
        lifecycle.immutable_registry_reference(valid, digest))
    with self.assertRaisesRegex(ValueError, "digest"):
      lifecycle.immutable_registry_reference(valid, "latest")
    for invalid in (
        "docker://user@registry.example.invalid/team/provider:v1.0.0-rc.1",
        "docker://registry.example.invalid/team/provider:latest",
    ):
      with self.assertRaises(ValueError):
        lifecycle.validate_release_candidate_destination(invalid)

  def test_promotion_requires_explicit_publish_opt_in_before_reading_receipt(self):
    result = self.run_cli("promote", "--receipt", "missing.json", "--destination",
        "docker://registry.example.invalid/team/provider:v1.0.0-rc.1")

    self.assertNotEqual(0, result.returncode)
    self.assertIn("--allow-publish", result.stderr)

  def make_git_worktree(self, root: Path):
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Lifecycle Test"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "lifecycle@example.invalid"], check=True)
    (root / "tracked.txt").write_text("baseline\n")
    subprocess.run(["git", "-C", str(root), "add", "tracked.txt"], check=True)
    subprocess.run(["git", "-C", str(root), "commit", "-qm", "baseline"], check=True)

  def test_local_diff_check_catches_tracked_worktree_edits(self):
    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      self.make_git_worktree(root)
      (root / "tracked.txt").write_text("changed \n")
      with mock.patch.object(lifecycle, "ROOT", root):
        with mock.patch.dict(lifecycle.os.environ, {"PR_BASE_SHA": ""}):
          result = lifecycle.diff_check()

    self.assertNotEqual(0, result)

  def test_local_diff_check_catches_untracked_files_before_staging(self):
    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      self.make_git_worktree(root)
      (root / "new.py").write_text("untracked \n")
      with mock.patch.object(lifecycle, "ROOT", root):
        with mock.patch.dict(lifecycle.os.environ, {"PR_BASE_SHA": ""}):
          result = lifecycle.diff_check()

    self.assertNotEqual(0, result)

  def test_lifecycle_cli_no_longer_exposes_migrated_image_fingerprint_command(self):
    result = self.run_cli("--help")
    self.assertEqual(0, result.returncode, result.stderr)
    self.assertNotIn("image-fingerprints", result.stdout)

  def test_lists_named_profiles_and_distinguishes_live_qualification(self):
    result = self.run_cli("profiles", "--json")

    self.assertEqual(0, result.returncode, result.stderr)
    profiles = json.loads(result.stdout)
    self.assertEqual({"offline", "ci", "wallet-login-qualification", "remote-test-host"}, set(profiles))
    self.assertFalse(profiles["offline"]["live"])
    self.assertFalse(profiles["wallet-login-qualification"]["live"])
    self.assertFalse(profiles["wallet-login-qualification"]["enabled"])
    self.assertEqual("./keycloakctl wallet-login-qualification",
        profiles["wallet-login-qualification"]["replacement"])
    self.assertTrue(profiles["remote-test-host"]["live"])

  def test_live_profile_refuses_to_start_without_explicit_opt_in(self):
    result = self.run_cli("run", "wallet-login-qualification", "--plan")

    self.assertNotEqual(0, result.returncode)
    self.assertIn("--allow-live", result.stderr)

  def test_plan_is_json_and_uses_the_canonical_python_suite(self):
    stages = dict(lifecycle.core_test_stages())
    module_prefix = [sys.executable, "-m", "scripts.keycloakctl_local_gates"]
    self.assertEqual(module_prefix + ["verify-surefire"], stages["surefire"])
    self.assertEqual(module_prefix + ["python-tests"], stages["python-tests"])
    self.assertEqual(module_prefix + ["python-compile"], stages["python-compile"])
    plan_steps = {step["name"]: step["command"] for step in lifecycle.plan("offline")["steps"]
                  if "command" in step}
    self.assertEqual(module_prefix + ["verify-provider"], plan_steps["provider-service-registration"])
    self.assertEqual(module_prefix + ["diff-check"], plan_steps["diff-check"])
    self.assertTrue(all("scripts/lifecycle.py" not in command for command in stages.values()
                        if command is not None))

  def test_lifecycle_compatibility_gate_functions_delegate_to_keycloakctl(self):
    checks = (
        ("verify_surefire", "verify_surefire_reports", 7),
        ("run_python_tests", "run_python_tests", 8),
        ("compile_sources", "compile_sources", 9),
        ("verify_provider", "verify_provider_registration", 10),
        ("diff_check", "verify_diff_check", 11),
    )
    for compatibility_name, owner_name, status in checks:
      with self.subTest(gate=compatibility_name), \
          mock.patch.object(keycloakctl_local_gates, owner_name, return_value=status) as owner:
        self.assertEqual(status, getattr(lifecycle, compatibility_name)())
      owner.assert_called_once_with(root=lifecycle.ROOT)

    result = self.run_cli("run", "offline", "--plan", "--json")

    self.assertEqual(0, result.returncode, result.stderr)
    plan = json.loads(result.stdout)
    self.assertEqual("offline", plan["profile"])
    names = [step["name"] for step in plan["steps"]]
    self.assertIn("java-tests", names)
    self.assertIn("python-tests", names)
    self.assertIn("provider-image", names)
    self.assertIn("resolver-sources", names)
    self.assertIn("resolver-dependencies", names)
    self.assertIn("evidence", names)
    self.assertIn("teardown", names)
    suite = next(step for step in plan["steps"] if step["name"] == "python-tests")
    self.assertEqual("python-tests", suite["command"][-1])

  def test_ci_and_local_offline_profiles_share_one_definition(self):
    local = self.run_cli("run", "offline", "--plan", "--json")
    ci = self.run_cli("run", "ci", "--plan", "--json")

    self.assertEqual(0, local.returncode, local.stderr)
    self.assertEqual(0, ci.returncode, ci.stderr)
    self.assertEqual(json.loads(local.stdout)["steps"], json.loads(ci.stdout)["steps"])

  def test_remote_test_host_profile_requires_explicit_live_opt_in(self):
    result = self.run_cli("run", "remote-test-host", "--plan")

    self.assertNotEqual(0, result.returncode)
    self.assertIn("--allow-live", result.stderr)

  def test_remote_test_host_uses_strict_local_container_prerequisites(self):
    with tempfile.TemporaryDirectory() as temporary:
      observed = {}
      def fail_preflight(**kwargs):
        observed.update(kwargs)
        return 2
      with mock.patch.object(lifecycle, "ROOT", Path(temporary)), \
          mock.patch.object(lifecycle, "preflight", side_effect=fail_preflight), \
          mock.patch.object(lifecycle, "fingerprint_source", return_value={}), \
          mock.patch.object(lifecycle, "core_test_stages", return_value=[]):
        result = lifecycle.run_profile("remote-test-host")
      self.assertEqual(2, result)
      self.assertEqual({"live": True, "remote_test_host": True}, observed)

  def test_remote_preflight_requires_a_complete_sanitized_readiness_record(self):
    complete = {"ok": True, "host_matches": True, "rootless_podman": True,
        "port_free": True, "serve_unused": True,
        "run_image_tags_available": True}
    with mock.patch.object(lifecycle.remote_test_host, "run_target", return_value=complete) as run:
      status, facts = lifecycle.remote_test_host_preflight("a" * 32)
    self.assertEqual(0, status)
    self.assertTrue(facts["ssh_available"])
    self.assertEqual(set(complete) - {"ok"} | {"ssh_available"}, set(facts))
    self.assertEqual("preflight", run.call_args.args[1])
    self.assertEqual("a" * 32, run.call_args.args[2])
    self.assertEqual(lifecycle.REMOTE_TEST_HOST, run.call_args.kwargs["host"])

  def test_remote_preflight_records_sanitized_target_rejection_without_claiming_ssh_failed(self):
    with mock.patch.object(lifecycle.remote_test_host, "run_target",
        side_effect=lifecycle.remote_test_host.TargetOperationRejected("target_serve_in_use")):
      status, facts = lifecycle.remote_test_host_preflight("a" * 32)
    self.assertEqual(2, status)
    self.assertEqual({"ssh_available": True, "target_ready": False,
        "failure_category": "target_serve_in_use"}, facts)

  def test_remote_preflight_redacts_target_failures_from_receipt_facts(self):
    with mock.patch.object(lifecycle.remote_test_host, "run_target",
        side_effect=RuntimeError("private diagnostic text")):
      status, facts = lifecycle.remote_test_host_preflight("a" * 32)
    self.assertEqual(2, status)
    self.assertEqual({"ssh_available": False}, facts)
    self.assertNotIn("private diagnostic text", json.dumps(facts))

  def test_remote_test_host_preflight_failure_stops_before_build_stages(self):
    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      with mock.patch.object(lifecycle, "ROOT", root), \
          mock.patch.object(lifecycle, "preflight", return_value=0), \
          mock.patch.object(lifecycle, "fingerprint_source", return_value={}), \
          mock.patch.object(lifecycle, "container_engine", return_value="podman"), \
          mock.patch.object(lifecycle, "remote_test_host_preflight", create=True,
              return_value=(2, {"reason": "ssh_unavailable"})) as remote_preflight, \
          mock.patch.object(lifecycle, "core_test_stages", side_effect=[[],
              AssertionError("local build/test stages must not start")]):
        result = lifecycle.run_profile("remote-test-host")

      receipt = json.loads(next((root / "target/lifecycle/evidence").glob("*.json")).read_text())
      self.assertEqual(2, result)
      remote_preflight.assert_called_once()
      self.assertEqual("fail", receipt["steps"]["remote-preflight"]["status"])
      self.assertEqual("not_built", receipt["image"]["status"])

  def test_remote_test_host_plan_contains_tailnet_only_remote_lifecycle_steps(self):
    result = self.run_cli("run", "remote-test-host", "--plan", "--json", "--allow-live")

    self.assertEqual(0, result.returncode, result.stderr)
    plan = json.loads(result.stdout)
    steps = {step["name"]: step for step in plan["steps"]}
    for name in ("remote-setup", "remote-preflight", "remote-image-transfer",
        "remote-deploy", "remote-oidc-discovery", "remote-teardown"):
      self.assertIn(name, steps)
    self.assertIn("tailnet-only", steps["remote-setup"]["action"])
    self.assertIn("configured remote test-host identity", steps["remote-preflight"]["action"])
    self.assertIn("--allow-live", steps["remote-deploy"]["requires"])
    self.assertIn("run-scoped", steps["remote-image-transfer"]["action"])
    self.assertIn("without changing decent-keycloak:latest", steps["remote-image-transfer"]["action"])
    plan_json = json.dumps(plan).lower()
    self.assertNotIn("tailscale funnel", plan_json)
    self.assertNotIn("--funnel", plan_json)
    self.assertNotIn("ben-x260", plan_json)

  def test_live_profile_plan_is_retired_in_favor_of_intent_bound_keycloakctl(self):
    result = self.run_cli("run", "wallet-login-qualification", "--plan", "--json", "--allow-live")

    self.assertEqual(2, result.returncode)
    self.assertIn("legacy wallet-login-qualification is disabled", result.stderr)
    self.assertIn("./keycloakctl wallet-login-qualification", result.stderr)


  def test_wallet_login_qualification_requires_exact_complete_gate_set(self):
    expected = {
        name: ("unavailable" if name in lifecycle.WALLET_LOGIN_ADVERSARIAL_CASES else "pass")
        for name in lifecycle.WALLET_LOGIN_GATES
    }
    self.assertTrue(lifecycle.wallet_login_acceptance_gate_set_complete(expected))
    self.assertFalse(lifecycle.wallet_login_acceptance_gate_set_complete({
        key: value for key, value in expected.items() if key != "runtime_provider"}))
    inconclusive = dict(expected)
    inconclusive["account_denial_concurrency"] = "inconclusive"
    self.assertFalse(lifecycle.wallet_login_acceptance_gate_set_complete(inconclusive))

  def test_adversarial_gates_only_record_unavailable_for_two_complete_failed_closed_attempts(self):
    cases = {
        "malformed_result": "hostile-peer-malformed",
        "history_incomplete": "hostile-peer-history-incomplete",
        "ambiguous_registry_result": "hostile-peer-ambiguous",
        "mixed_legacy_rotated_head": "hostile-peer-mixed-head",
    }
    def attempt(label):
      return {
          "fixture_evidence": "test-only-hostile-peer",
          "fixture": label,
          "fixture_source_sha256": "a" * 64,
          "fixture_case_constants_sha256": "b" * 64,
          "direct_resolution": "unavailable",
          "provider_http": 503,
          "status_http": 200,
          "status_pending": True,
          "no_acceptance_or_callback": True,
          "no_authorization_code": True,
          "fixture_cli_key_observed": True,
          "fixture_provider_key_observed": True,
          "fixture_all_provider_peers_observed": True,
      }
    evidence = {"registry_matrix": {
        name: {"attempts": [attempt(label), attempt(label)]}
        for name, label in cases.items()
    }}

    statuses = lifecycle.wallet_login_adversarial_gate_statuses(evidence)
    self.assertEqual({name: "unavailable" for name in cases}, statuses)

    evidence["registry_matrix"]["malformed_result"]["attempts"][0]["direct_resolution"] = "not_found"
    evidence["registry_matrix"]["history_incomplete"]["attempts"][1]["provider_http"] = 200
    statuses = lifecycle.wallet_login_adversarial_gate_statuses(evidence)
    self.assertEqual("inconclusive", statuses["malformed_result"])
    self.assertEqual("inconclusive", statuses["history_incomplete"])
    self.assertEqual("unavailable", statuses["ambiguous_registry_result"])

    self.assertEqual('pass', lifecycle.wallet_login_account_denial_gate_status({
        'account_denial_concurrency': {
            'case_count': 3, 'max_concurrent_flows': 3,
            'overlap_observed': True, 'all_policy_denied': True,
            'all_request_correlated': True,
        },
        'account_denial_cases': {
            name: {
                'outcome': 'policy_denied', 'current_registry_proof_http': 403,
                'local_account_mapping_decision_observed': True,
                'request_correlated_denial': True, 'status_pending': True,
                'no_acceptance_or_callback': True, 'no_authorization_code': True,
                'response_body_safe': True, 'headers_safe': True,
                'location_safe': True, 'redirects_safe': True,
            }
            for name in ('unmapped-account', 'disabled-account', 'ambiguous-account')
        }}))
    self.assertEqual('inconclusive', lifecycle.wallet_login_account_denial_gate_status({
        'account_denial_concurrency': {
            'case_count': 3, 'max_concurrent_flows': 3,
            'overlap_observed': True, 'all_policy_denied': True,
        }}))
    self.assertEqual('fail', lifecycle.wallet_login_account_denial_gate_status({
        'account_denial_concurrency': {
            'case_count': 3, 'max_concurrent_flows': 2,
            'overlap_observed': True, 'all_policy_denied': True,
            'all_request_correlated': False,
        }}))
    self.assertEqual('inconclusive', lifecycle.wallet_login_account_denial_gate_status({
        'account_denial_concurrency': {
            'case_count': 3, 'max_concurrent_flows': 3,
            'overlap_observed': True, 'all_policy_denied': True,
            'all_request_correlated': True,
        },
        'account_denial_cases': {
            'unmapped-account': {
                'outcome': 'policy_denied', 'current_registry_proof_http': 403,
                'local_account_mapping_decision_observed': True,
                'request_correlated_denial': True, 'status_pending': True,
                'no_acceptance_or_callback': True, 'no_authorization_code': True,
                'response_body_safe': True, 'headers_safe': True,
                'location_safe': True, 'redirects_safe': True,
            },
        }}))

  def test_runtime_provider_witness_is_projected_from_successful_current_identity_attempt(self):
    request_id = "0123456789abcdef0123456789abcdef"
    marker = (f"(executor-thread-1) Wallet proof transaction consumed "
        f"(request={request_id}, provider=infinispan)")
    evidence = {
        "resolver_runtime": {
            "runtime_qualification_status": "runtime_facts_verified",
            "database_mode_effective": "dev-file", "cache_mode_effective": "local",
            "single_use_object_provider_ids": ["infinispan"],
            "single_use_object_provider_evidence": "not_observed",
            "single_use_object_provider_path": "unavailable",
        },
        "registry_matrix": {"current_identity": {"attempts": [
            {
                "provider_http": 202, "outcome": "current_accepted", "exact_readback": True,
                "transaction_consume_witness": "observed",
                "transaction_consume_provider_id": "infinispan",
                "transaction_consume_marker_count": 1,
                "transaction_consume_marker": marker,
            },
            {
                "provider_http": 202, "outcome": "current_accepted", "exact_readback": True,
                "transaction_consume_witness": "observed",
                "transaction_consume_provider_id": "infinispan",
                "transaction_consume_marker_count": 1,
                "transaction_consume_marker": (
                    "(executor-thread-2) Wallet proof transaction consumed "
                    "(request=abcdefabcdefabcdefabcdefabcdefab, provider=infinispan)"),
            },
        ]}},
    }
    projected = probe.sanitize_live_checkpoint(evidence)
    runtime = projected["resolver_runtime"]
    self.assertEqual("infinispan", runtime["single_use_object_provider_path"])
    self.assertEqual("request_correlated_consumed_transaction",
        runtime["single_use_object_provider_evidence"])
    self.assertEqual(2, runtime["transaction_consume_witness_count"])
    self.assertEqual("pass", lifecycle.wallet_login_runtime_provider_gate_status(projected))
    self.assertNotIn(request_id, json.dumps(projected))
    self.assertNotIn("transaction_consume_marker", json.dumps(projected))
    incomplete = json.loads(json.dumps(evidence))
    incomplete["registry_matrix"]["current_identity"]["attempts"] = []
    incomplete_projection = probe.sanitize_live_checkpoint(incomplete)
    self.assertNotIn("transaction_consume_witness_count",
        incomplete_projection["resolver_runtime"])
    self.assertEqual("inconclusive", lifecycle.wallet_login_runtime_provider_gate_status(
        incomplete_projection))

  def test_runtime_provider_gate_requires_effective_selected_provider_facts(self):
    self.assertEqual('inconclusive', lifecycle.wallet_login_runtime_provider_gate_status({}))
    self.assertEqual('pass', lifecycle.wallet_login_runtime_provider_gate_status({
        'resolver_runtime': {
            'runtime_qualification_status': 'runtime_facts_verified',
            'single_use_object_provider_path': 'infinispan',
            'single_use_object_provider_evidence': 'request_correlated_consumed_transaction',
            'transaction_consume_witness_count': 1,
            'database_mode_effective': 'dev-file', 'cache_mode_effective': 'local',
        }}))
    self.assertEqual('pass', lifecycle.wallet_login_runtime_provider_gate_status({
        'resolver_runtime': {
            'runtime_qualification_status': 'runtime_facts_verified',
            'single_use_object_provider_path': 'infinispan',
            'single_use_object_provider_evidence': 'request_correlated_consumed_transaction',
            'transaction_consume_witness_count': 2,
            'database_mode_effective': 'dev-file', 'cache_mode_effective': 'local',
        }}))
    self.assertEqual('inconclusive', lifecycle.wallet_login_runtime_provider_gate_status({
        'resolver_runtime': {'runtime_qualification_status': 'open_runtime_facts_unavailable',
            'single_use_object_provider_path': 'unavailable',
            'database_mode_effective': 'unavailable', 'cache_mode_effective': 'unavailable'}}))
    self.assertEqual('inconclusive', lifecycle.wallet_login_runtime_provider_gate_status({
        'resolver_runtime': {
            'runtime_qualification_status': 'runtime_facts_verified',
            'single_use_object_provider_path': 'infinispan',
            'single_use_object_provider_evidence': 'request_correlated_consumed_transaction',
            'transaction_consume_witness_count': 3,
            'database_mode_effective': 'dev-file', 'cache_mode_effective': 'local',
        }}))

  def test_unavailable_bootstrap_readbacks_survive_sanitizer_and_reach_gate(self):
    attempts = [{
        "attempt_number": number,
        "direct_resolution": "unavailable", "provider_http": 503,
        "status_http": 200, "status_pending": True,
        "no_acceptance_or_callback": True, "no_authorization_code": True,
        "outcome": "registry_unavailable",
    } for number in (1, 2)]
    evidence = probe.sanitize_live_checkpoint({"registry_matrix": {
        "unavailable_registry": {
            "attempts": attempts,
            "bootstrap_override_readback": True,
            "bootstrap_restore_readback": True,
        },
    }})
    self.assertEqual("pass", lifecycle.wallet_login_matrix_gate_statuses(evidence)["registry_unavailable"])

  def test_live_matrix_gates_require_complete_two_attempt_receipts(self):
    current = lambda: {
        "direct_resolution": "resolved", "exact_readback": True,
        "provider_http": 202, "status_http": 200, "status_pending": False,
        "outcome": "current_accepted",
    }
    missing = lambda: {
        "direct_resolution": "not_found", "provider_http": 401,
        "status_http": 200, "status_pending": True,
        "no_acceptance_or_callback": True, "no_authorization_code": True,
        "provider_identity_log_read": True,
        "provider_identity_not_found_observed": True,
        "provider_identity_not_found_marker_count": 1,
        "outcome": "provider_not_found",
    }
    unavailable = lambda: {
        "direct_resolution": "unavailable", "provider_http": 503,
        "status_http": 200, "status_pending": True,
        "no_acceptance_or_callback": True, "no_authorization_code": True,
        "bootstrap_override_readback": True, "bootstrap_restore_readback": True,
        "outcome": "registry_unavailable",
    }
    rotation = lambda sequence: {
        "direct_resolution": "resolved", "exact_readback": True,
        "provider_http": 202, "rotation_publish": "passed",
        "current_sequence": sequence, "stale_key_proof_http": 401,
        "current_key_proof_http": 202,
        "stale_transaction_remains_pending": True,
        "current_transaction_accepted": True,
        "independent_rotation_readback": True,
        "outcome": "current_accepted",
    }
    evidence = {
        "wallet_login_qualification": {"stage": "complete"},
        "registry_matrix": {
            "current_identity": {"attempts": [current(), current()]},
            "missing_identity": {"attempts": [missing(), missing()]},
            "unavailable_registry": {"attempts": [unavailable(), unavailable()],
            "bootstrap_override_readback": True, "bootstrap_restore_readback": True},
            "rotation": {"attempts": [rotation(2), rotation(3)]},
        },
        "rotated_identity_case": {"local_mapping_persisted": True},
    }

    statuses = lifecycle.wallet_login_matrix_gate_statuses(evidence)
    self.assertEqual({
        "current_identity": "pass",
        "exact_missing_identity": "pass",
        "registry_unavailable": "pass",
        "valid_current_key_proof": "pass",
        "stale_key_denial": "pass",
        "owner_key_rotation": "pass",
        "independent_rotation_readback": "pass",
        "account_denial_concurrency": "inconclusive",
        "runtime_provider": "inconclusive",
    }, statuses)

    self.assertEqual('inconclusive', lifecycle.wallet_login_matrix_gate_statuses({
        'registry_matrix': {'unavailable_registry': {'attempts': [
            {key: value for key, value in unavailable().items() if key != 'bootstrap_restore_readback'},
            unavailable(),
        ]}}
    })['registry_unavailable'])
    self.assertEqual('fail', lifecycle.wallet_login_matrix_gate_statuses({
        'registry_matrix': {'unavailable_registry': {
            'attempts': [unavailable(), unavailable()],
            'bootstrap_override_readback': True, 'bootstrap_restore_readback': False,
        }}
    })['registry_unavailable'])

    evidence["registry_matrix"]["missing_identity"]["attempts"][1]["direct_resolution"] = "unavailable"
    self.assertEqual("fail", lifecycle.wallet_login_matrix_gate_statuses(evidence)["exact_missing_identity"])
    evidence["registry_matrix"]["rotation"]["attempts"][0].pop("independent_rotation_readback")
    self.assertEqual("inconclusive", lifecycle.wallet_login_matrix_gate_statuses(evidence)["independent_rotation_readback"])


if __name__ == "__main__":
  unittest.main()
