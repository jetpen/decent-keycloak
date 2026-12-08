"""Public contract tests for the repository lifecycle CLI."""

import hashlib
import json
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))

from scripts import keycloakctl_local_gates
from scripts import lifecycle
from scripts import keycloakctl_cli
from scripts import wallet_login_live_e2e as probe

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

  def test_legacy_run_help_identifies_acceptance_delegation(self):
    result = self.run_cli("run", "--help")
    self.assertEqual(0, result.returncode, result.stderr)
    self.assertIn("legacy profile entrypoint; offline/ci delegate to keycloakctl acceptance", result.stdout)

  def test_legacy_offline_cli_dispatches_to_keycloakctl_acceptance(self):
    with mock.patch.object(keycloakctl_cli, "main", return_value=0) as owner:
      self.assertEqual(0, lifecycle.main(["run", "offline", "--retain-image"]))
    owner.assert_called_once_with(["acceptance", "--profile", "offline"])

  def test_legacy_direct_offline_runner_dispatches_to_keycloakctl_acceptance(self):
    with tempfile.TemporaryDirectory() as temporary, \
        mock.patch.object(lifecycle, "ROOT", Path(temporary)), \
        mock.patch.object(lifecycle, "fingerprint_source", return_value={}), \
        mock.patch.object(lifecycle, "local_source_provenance", return_value={}), \
        mock.patch.object(lifecycle, "preflight", return_value=2), \
        mock.patch.object(keycloakctl_cli, "main", return_value=0) as owner:
      self.assertEqual(0, lifecycle.run_profile("offline"))
    owner.assert_called_once_with(["acceptance", "--profile", "offline"])

  def test_legacy_ci_cli_dispatches_to_keycloakctl_acceptance(self):
    with mock.patch.object(keycloakctl_cli, "main", return_value=0) as owner:
      self.assertEqual(0, lifecycle.main(["run", "ci"]))
    owner.assert_called_once_with(["acceptance", "--profile", "ci"])

  def test_legacy_pull_base_option_keeps_its_compatibility_runner(self):
    with mock.patch.object(lifecycle, "run_profile", return_value=0) as legacy_runner, \
        mock.patch.object(keycloakctl_cli, "main") as owner:
      self.assertEqual(0, lifecycle.main(["run", "offline", "--pull-base-images"]))
    legacy_runner.assert_called_once_with("offline", pull_base=True, retain_image=False)
    owner.assert_not_called()

  def test_legacy_pull_base_option_dispatches_to_keycloakctl_acceptance(self):
    with mock.patch.object(keycloakctl_cli, "main", return_value=0) as owner, \
        mock.patch.object(lifecycle, "_run_legacy_profile") as legacy_runner:
      self.assertEqual(0, lifecycle.run_profile("offline", pull_base=True))
    owner.assert_called_once_with(["acceptance", "--profile", "offline", "--pull-base-images"])
    legacy_runner.assert_not_called()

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
        result = lifecycle._run_legacy_profile("offline")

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
        result = lifecycle._run_legacy_profile("offline")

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
        result = lifecycle._run_legacy_profile("offline")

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
        result = lifecycle._run_legacy_profile("offline", retain_image=True)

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
          result = lifecycle._run_legacy_profile("offline", retain_image=retain)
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

  def test_legacy_promote_dispatches_through_keycloakctl_owner(self):
    destination = "docker://registry.example.invalid/team/provider:v1.0.0-rc.1"
    arguments = ["promote", "--receipt", "receipt.json", "--destination", destination,
                 "--allow-publish"]
    with mock.patch.object(keycloakctl_cli, "main", return_value=17) as owned_main:
      result = lifecycle.main(arguments)

    self.assertEqual(17, result)
    owned_main.assert_called_once_with(arguments)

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
    self.assertIn("cleanup=not_run", profiles["offline"]["description"])
    self.assertNotIn("teardown", profiles["offline"]["description"].lower())
    self.assertIn("retain", profiles["offline"]["description"].lower())
    self.assertFalse(profiles["wallet-login-qualification"]["live"])
    self.assertFalse(profiles["wallet-login-qualification"]["enabled"])
    self.assertEqual("./keycloakctl wallet-login-qualification",
        profiles["wallet-login-qualification"]["replacement"])
    self.assertTrue(profiles["remote-test-host"]["live"])
    self.assertFalse(profiles["remote-test-host"]["enabled"])
    self.assertEqual("./keycloakctl verify readiness --run-id RUN_ID --config FILE --allow-live",
        profiles["remote-test-host"]["replacement"])

  def test_retired_remote_test_host_profile_plan_is_non_operational(self):
    plan = lifecycle.plan("remote-test-host")

    self.assertFalse(plan["enabled"])
    self.assertEqual("./keycloakctl verify readiness --run-id RUN_ID --config FILE --allow-live",
        plan["replacement"])
    self.assertEqual([], plan["steps"])

  def test_retired_remote_test_host_public_dispatch_refuses_before_adapters(self):
    stderr = StringIO()
    with mock.patch.object(lifecycle, "run_profile") as run_profile, \
         mock.patch.object(lifecycle, "plan") as plan, \
         redirect_stderr(stderr):
      with self.assertRaises(SystemExit) as raised:
        lifecycle.main(["run", "remote-test-host", "--allow-live"])

    self.assertEqual(2, raised.exception.code)
    self.assertIn("./keycloakctl verify readiness", stderr.getvalue())
    run_profile.assert_not_called()
    plan.assert_not_called()

  def test_retired_remote_test_host_run_profile_refuses_before_preflight_and_remote_adapters(self):
    stderr = StringIO()
    with tempfile.TemporaryDirectory() as temporary:
      with mock.patch.object(lifecycle, "ROOT", Path(temporary)), \
           mock.patch.object(lifecycle, "preflight", return_value=1) as preflight, \
           mock.patch.object(lifecycle, "fingerprint_source", return_value={}), \
           mock.patch.object(lifecycle, "write_receipt"), \
           mock.patch.object(lifecycle, "container_engine", return_value="podman"), \
           mock.patch.object(lifecycle, "remote_test_host_preflight") as remote_preflight, \
           mock.patch.object(lifecycle.remote_test_host, "remote_lifecycle") as remote_lifecycle, \
           redirect_stderr(stderr):
        result = lifecycle.run_profile("remote-test-host")

    self.assertEqual(2, result)
    self.assertIn("./keycloakctl verify readiness", stderr.getvalue())
    preflight.assert_not_called()
    remote_preflight.assert_not_called()
    remote_lifecycle.assert_not_called()

  def test_live_profile_refuses_to_start_without_explicit_opt_in(self):
    result = self.run_cli("run", "wallet-login-qualification", "--plan")

    self.assertNotEqual(0, result.returncode)
    self.assertIn("--allow-live", result.stderr)

  def test_offline_and_ci_plans_describe_keycloakctl_acceptance_stages(self):
    expected = [
        "preflight", "java-tests", "surefire", "provider-service-registration",
        "python-tests", "python-compile", "provider-image-build",
        "rp-fixture-image-build", "image-smoke", "rp-fixture-smoke",
        "diff-check", "cleanup",
    ]
    for profile in ("offline", "ci"):
      with self.subTest(profile=profile):
        result = self.run_cli("run", profile, "--plan", "--json")
        self.assertEqual(0, result.returncode, result.stderr)
        plan = json.loads(result.stdout)
        self.assertEqual(expected, [step["name"] for step in plan["steps"]])
        self.assertEqual(profile, plan["profile"])
        self.assertNotIn("teardown", [step["name"] for step in plan["steps"]])

  def test_plan_reports_offline_only_base_image_pulling(self):
    offline = self.run_cli("run", "offline", "--plan", "--json", "--pull-base-images")
    self.assertEqual(0, offline.returncode, offline.stderr)
    names = [step["name"] for step in json.loads(offline.stdout)["steps"]]
    self.assertEqual("base-image-pull", names[names.index("python-compile") + 1])

    ci = self.run_cli("run", "ci", "--plan", "--json", "--pull-base-images")
    self.assertNotEqual(0, ci.returncode)
    self.assertIn("supported only for the offline profile", ci.stderr)

  def test_plan_is_json_and_uses_the_canonical_python_suite(self):
    stages = dict(lifecycle.core_test_stages())
    module_prefix = [sys.executable, "-m", "scripts.keycloakctl_local_gates"]
    self.assertEqual(module_prefix + ["verify-surefire"], stages["surefire"])
    self.assertEqual(module_prefix + ["python-tests"], stages["python-tests"])
    self.assertEqual(module_prefix + ["python-compile"], stages["python-compile"])
    plan_steps = {step["name"]: step["command"] for step in lifecycle.plan("offline")["steps"]
                  if "command" in step}
    self.assertEqual(module_prefix + ["verify-surefire"], plan_steps["surefire"])
    self.assertEqual(module_prefix + ["python-tests"], plan_steps["python-tests"])
    self.assertEqual(module_prefix + ["python-compile"], plan_steps["python-compile"])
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
    self.assertEqual([
        "preflight", "java-tests", "surefire", "provider-service-registration",
        "python-tests", "python-compile", "provider-image-build",
        "rp-fixture-image-build", "image-smoke", "rp-fixture-smoke",
        "diff-check", "cleanup",
    ], names)
    suite = next(step for step in plan["steps"] if step["name"] == "python-tests")
    self.assertEqual("python-tests", suite["command"][-1])

  def test_ci_and_local_offline_profiles_share_one_definition(self):
    local = self.run_cli("run", "offline", "--plan", "--json")
    ci = self.run_cli("run", "ci", "--plan", "--json")

    self.assertEqual(0, local.returncode, local.stderr)
    self.assertEqual(0, ci.returncode, ci.stderr)
    self.assertEqual(json.loads(local.stdout)["steps"], json.loads(ci.stdout)["steps"])

  def test_remote_test_host_profile_is_retired_before_authorization_check(self):
    result = self.run_cli("run", "remote-test-host", "--plan")

    self.assertNotEqual(0, result.returncode)
    self.assertIn("legacy remote-test-host is disabled", result.stderr)
    self.assertIn("./keycloakctl verify readiness", result.stderr)

  def test_remote_preflight_callable_refuses_before_legacy_adapter_access(self):
    with mock.patch.object(lifecycle.remote_test_host, "run_target") as run:
      status, facts = lifecycle.remote_test_host_preflight("a" * 32)

    self.assertEqual(2, status)
    self.assertEqual({}, facts)
    run.assert_not_called()

  def test_remote_test_host_plan_is_retired_in_favor_of_readiness_verification(self):
    result = self.run_cli("run", "remote-test-host", "--plan", "--json", "--allow-live")

    self.assertNotEqual(0, result.returncode)
    self.assertIn("legacy remote-test-host is disabled", result.stderr)
    self.assertIn("./keycloakctl verify readiness", result.stderr)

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
