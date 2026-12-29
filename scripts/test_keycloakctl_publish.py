"""Public offline tests for sealed run-intent image publication."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from hashlib import sha256
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts import keycloakctl_cli as cli
from scripts import test_keycloakctl as keycloakctl_tests

ROOT = Path(__file__).resolve().parents[1]


class PublishDispatchTest(unittest.TestCase):
  def setUp(self):
    if self._testMethodName in (
        "test_issue74_docs_describe_write_once_publish_and_open_gates",
        "test_manifest_created_by_independent_writer_at_final_commit_is_never_overwritten",
        "test_matching_prior_manifest_is_idempotent_and_conflicting_mapping_fails",
        "test_remote_manifest_binds_exact_validated_intent_and_target_scope",
        "test_remote_manifest_rejects_symlinked_data_path",
        "test_remote_manifest_uses_home_fallback_when_xdg_data_home_is_unset",
        "test_remote_manifest_rejects_insecure_data_directory_permissions",
        "test_interrupted_manifest_write_leaves_no_partial_final_or_temp_file",
        "test_final_manifest_is_complete_canonical_and_mode_0600_after_install",
        "test_transport_streams_only_the_requested_id_to_tailscale_and_checks_response",
        "test_transport_projects_remote_helper_failure_without_raw_output",
        "test_target_identity_mismatch_prevents_image_stream_start",
        "test_publish_target_identity_accepts_bound_ipv6_literal",
        "test_transfer_by_id_cannot_overwrite_an_existing_target_tag",
    ):
      return
    self.root_tmp = tempfile.TemporaryDirectory(prefix="keycloakctl-publish-")
    self.root = Path(self.root_tmp.name)
    self.target_state_root = self.root / "target-state"
    self.target_state_root.mkdir(mode=0o700)
    self.root_patch = patch.object(cli, "ROOT", self.root)
    self.root_patch.start()
    self.addCleanup(self.root_patch.stop)
    from scripts import issue74_deploy_plan
    self.deploy_root_patch = patch.object(issue74_deploy_plan, "ROOT", self.root)
    self.deploy_root_patch.start()
    self.addCleanup(self.deploy_root_patch.stop)
    self.helper = keycloakctl_tests.FullLocalOnlyTest()
    self.helper.setUp()
    self.addCleanup(self.helper.doCleanups)
    self.addCleanup(self.root_tmp.cleanup)
    profile = ("qualification" if self._testMethodName in (
        "test_qualification_v2_seals_publish_intent_for_later_dispatch",
        "test_integration_test_dispatch_is_explicitly_unavailable_without_execution_or_state_change",
        "test_integration_test_missing_allow_live_refuses_before_intent_state_or_adapter_access",
    ) else "readiness")
    origin = "https://keycloak.example.net:8443"
    self.config = {"version": 3, "profile": profile, "engine": "podman", "remote": {
        "public_origin": origin, "rp_public_origin": origin,
        "assetlinks_origin": "https://keycloak.example.net", "assetlinks_sha256": "d" * 64,
        "target_host": "ben-x260", "target_dns_name": "keycloak.example.net",
        "target_user": "operator", "proxy_topology": "same-host"}}
    _, self.config_raw, self.baseline, self.projection = self.helper._full_artifact_fixture(
        self.root, config_raw=cli.canonical_json(self.config), profile=profile)
    if self._testMethodName != "test_v1_local_only_intent_cannot_authorize_publish":
      plan_path = self.root / "target/keycloakctl-local-run-plan.json"
      plan = json.loads(plan_path.read_bytes())
      deploy_scope = self._testMethodName.startswith(("test_deploy_", "test_public_deploy_"))
      if deploy_scope:
        plan["schema_version"] = 3
        plan["planned_remote_operations"] = ["publish", "deploy"]
      else:
        plan["schema_version"] = 2
        plan["planned_remote_operations"] = ["publish"]
        if self._testMethodName != "test_intent_seals_planned_publish_scope_and_resume_rejects_scope_mutation":
          plan_path.write_bytes(cli.canonical_json(plan))
      if deploy_scope:
        plan.pop("window", None)
      if self._testMethodName in (
          "test_integration_test_dispatch_is_explicitly_unavailable_without_execution_or_state_change",
          "test_integration_test_missing_allow_live_refuses_before_intent_state_or_adapter_access",
      ):
        plan["schema_version"] = 5
        plan.pop("planned_remote_operations", None)
        plan.pop("window", None)
        plan["remote_operations"] = list(cli.REMOTE_OPERATIONS_BY_PROFILE["qualification"])
        plan["cleanup_operations"] = ["teardown"]
        plan["helper_jar_sha256"] = "d" * 64
      plan_path.write_bytes(cli.canonical_json(plan))
    self.config_path = self.root / "runtime.json"
    self.config_path.write_bytes(self.config_raw)
    import shutil
    shutil.copy2(ROOT / "keycloakctl", self.root / "keycloakctl")
    shutil.copy2(ROOT / "scripts/keycloakctl_cli.py", self.root / "scripts/keycloakctl_cli.py")
    shutil.copy2(ROOT / "scripts/keycloakctl_local_gates.py", self.root / "scripts/keycloakctl_local_gates.py")
    shutil.copy2(ROOT / "scripts/keycloakctl_source.py", self.root / "scripts/keycloakctl_source.py")
    shutil.copy2(ROOT / "scripts/issue74_deploy_plan.py", self.root / "scripts/issue74_deploy_plan.py")
    (self.root / ".gitignore").write_text("target/\n.keycloakctl/\n")
    import subprocess
    for command in (["git", "init", "-q", str(self.root)],
        ["git", "-C", str(self.root), "config", "user.email", "test@example.invalid"],
        ["git", "-C", str(self.root), "config", "user.name", "Test"]):
      subprocess.run(command, check=True)
    (self.root / "tracked-source.txt").write_text("publish source\n")
    subprocess.run(["git", "-C", str(self.root), "add", ".gitignore", "tracked-source.txt"], check=True)
    subprocess.run(["git", "-C", str(self.root), "commit", "-qm", "fixture"], check=True)
    self.run_id = None
    self.stdout = io.StringIO()
    self.stderr = io.StringIO()
    self._seal_run()

  def _seal_run(self):
    records = None
    def fake_build(state, _config):
      nonlocal records
      records = {name: {"version": 1, "run_id": state["run_id"], "status": "verified",
          "image_id": "sha256:" + ("1" if name == "provider" else "2") * 64,
          "source_sha256": "c" * 64, "config_sha256": state["config_sha256"]}
          for name in ("provider", "rp-fixture")}
      receipt = {"version": 1, "run_id": state["run_id"], "status": "complete", "images": records}
      with cli.open_directory(("target", "keycloakctl", "runs", state["run_id"])) as directory:
        for name, record in records.items():
          cli.write_exclusive(directory, f"{name}.json", cli.canonical_json(record))
        cli.write_exclusive(directory, "build.json", cli.canonical_json(receipt))
    def fake_test(state, _config):
      bundle = cli.read_build_bundle(state)
      if bundle is None:
        raise AssertionError("fake build receipt missing")
      receipt = {"version": 2, "run_id": state["run_id"], "status": "complete",
          "build_sha256": bundle["digest"], "test_source_sha256": "a" * 64,
          "config_sha256": state["config_sha256"],
          "provider_image_id": bundle["records"]["provider"]["image_id"],
          "steps": [{"name": name, "status": "pass"} for name in cli.TEST_STEPS]}
      with cli.open_directory(("target", "keycloakctl", "runs", state["run_id"])) as directory:
        cli.write_exclusive(directory, "test.json", cli.canonical_json(receipt))
    with (patch.object(cli, "perform_local_preflight"),
          patch.object(cli, "perform_build", side_effect=fake_build),
          patch.object(cli, "perform_test", side_effect=fake_test),
          patch.object(cli, "perform_publish", side_effect=AssertionError("full reached publish")),
          patch.object(cli, "transfer_publish_image", create=True,
                       side_effect=AssertionError("full reached transport")),
          patch.object(cli, "perform_preflight", side_effect=AssertionError("full reached remote preflight")),
          redirect_stdout(self.stdout), redirect_stderr(self.stderr)):
      result = cli.main(["full", "--profile", self.config["profile"], "--new-run", "--config", str(self.config_path),
          "--baseline", str(self.baseline), "--projection", str(self.projection), "--run-plan",
          str(self.root / "target/keycloakctl-local-run-plan.json")])
    self.assertEqual(0, result, f"stderr={self.stderr.getvalue()} stdout={self.stdout.getvalue()}")
    self.run_id = self.stdout.getvalue().splitlines()[0]

  def _publish(self, *extra):
    return cli.main(["publish", "--run-id", self.run_id, "--config", str(self.config_path), *extra])

  def _deploy(self, *extra):
    return cli.main(["deploy", "--run-id", self.run_id, "--config", str(self.config_path),
        *extra])

  def test_teardown_retains_effective_config_bytes_for_sealed_run(self):
    self.config_path.write_text(json.dumps(self.config, indent=2) + "\n")
    import argparse
    args = argparse.Namespace(command="teardown", run_id=self.run_id, profile=None,
                              config=str(self.config_path))

    state, config = cli.checked_run(args)

    self.assertEqual(self.run_id, state["run_id"])
    self.assertEqual(self.config, config)
    self.assertEqual(cli.canonical_json(config), args.config_raw)

  def test_deploy_requires_per_invocation_authorization_before_state_or_helpers(self):
    from scripts import issue74_deploy_plan
    before = self._state_files()
    for extra in ((),
                  ("--allow-live", "--approval-ref", "audit-only"),
                  ("--allow-live", "--approval-sha256", "a" * 64),
                  ("--allow-live", "--approval-ref", "audit-only", "--approval-sha256", "bad")):
      with self.subTest(extra=extra), patch.object(
          issue74_deploy_plan, "persist_plan", side_effect=AssertionError("plan helper reached")) as helper, \
          redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        result = self._deploy(*extra)
      self.assertEqual(2, result)
      helper.assert_not_called()
      self.assertEqual(before, self._state_files())

  def test_public_deploy_rejects_legacy_intent_before_plan_write(self):
    from scripts import issue74_deploy_plan
    before = self._state_files()
    with (patch.object(cli, "transfer_publish_image", create=True,
                       side_effect=AssertionError("deploy reached transfer")),
          patch.object(cli, "perform_preflight", side_effect=AssertionError("deploy reached preflight")),
          redirect_stdout(io.StringIO()), redirect_stderr(self.stderr)):
      result = cli.main(["deploy", "--run-id", self.run_id, "--config", str(self.config_path),
          "--allow-live"])
    self.assertEqual(2, result, self.stderr.getvalue())
    self.assertIn("deploy requires a schema-v6 run-intent", self.stderr.getvalue())
    self.assertNotIn("audit-only", self.stderr.getvalue())
    self.assertEqual(before, self._state_files())
    self.assertFalse((self.root / "target/keycloakctl/runs" / self.run_id /
                      (issue74_deploy_plan.FILENAME or "deploy-plan.json")).exists())

  def test_deploy_scope_rejects_v2_publish_only_intent_and_leaves_bytes_unchanged(self):
    from scripts import issue74_deploy_plan
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    plan_path = self.root / "target/keycloakctl-local-run-plan.json"
    plan = json.loads(plan_path.read_bytes())
    plan["schema_version"] = 2
    plan["planned_remote_operations"] = ["publish"]
    plan_path.write_bytes(cli.canonical_json(plan))
    before = self._state_files()
    calls = []
    with patch.object(issue74_deploy_plan, "persist_plan", side_effect=lambda *args, **kwargs: calls.append(args)), \
         redirect_stdout(io.StringIO()), redirect_stderr(self.stderr):
      result = self._deploy("--allow-live", "--approval-ref", "audit-only",
          "--approval-sha256", "a" * 64)
    self.assertEqual(2, result)
    self.assertIn("run-intent readback conflict", self.stderr.getvalue())
    self.assertEqual([], calls)
    self.assertEqual(before, self._state_files())

  def test_deploy_v3_intent_is_rejected_without_plan_or_external_access(self):
    from scripts import issue74_deploy_plan
    before = self._state_files()
    with (patch.object(issue74_deploy_plan, "persist_plan",
                       side_effect=AssertionError("legacy plan write attempted")),
          patch.object(cli, "transfer_publish_image", create=True,
                       side_effect=AssertionError("deploy reached transfer")),
          redirect_stdout(io.StringIO()), redirect_stderr(self.stderr)):
      result = self._deploy("--allow-live", "--approval-ref", "audit-only",
          "--approval-sha256", "a" * 64)
    self.assertEqual(2, result)
    self.assertIn("deploy requires a schema-v6 run-intent", self.stderr.getvalue())
    self.assertEqual(before, self._state_files())
    self.assertFalse((self.root / "target/keycloakctl/runs" / self.run_id /
                      (issue74_deploy_plan.FILENAME or "deploy-plan.json")).exists())

  def test_deploy_rejects_missing_config_and_target_mismatch_before_plan_write(self):
    from scripts import issue74_deploy_plan
    auth = ("--allow-live", "--approval-ref", "audit-only", "--approval-sha256", "a" * 64)
    with redirect_stdout(io.StringIO()), redirect_stderr(self.stderr):
      missing_config = cli.main(["deploy", "--run-id", self.run_id, "--allow-live", "--approval-ref", "audit-only",
          "--approval-sha256", "a" * 64])
    self.assertEqual(2, missing_config)
    self.assertIn("deploy requires --config", self.stderr.getvalue())
    changed = dict(self.config)
    changed["remote"] = {**self.config["remote"], "target_dns_name": "other.example.net"}
    changed_path = self.root / "other-runtime.json"
    changed_path.write_bytes(cli.canonical_json(changed))
    with redirect_stdout(io.StringIO()), redirect_stderr(self.stderr):
      result = cli.main(["deploy", "--run-id", self.run_id, "--config", str(changed_path), *auth])
    self.assertEqual(2, result)
    self.assertIn("run configuration readback conflict", self.stderr.getvalue())
    self.assertFalse((self.root / "target/keycloakctl/runs" / self.run_id /
                      (issue74_deploy_plan.FILENAME or "deploy-plan.json")).exists())

  def _state_files(self):
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    return {path.name: path.read_bytes() for path in run_dir.iterdir() if path.is_file()}

  def test_intent_seals_planned_publish_scope_and_resume_rejects_scope_mutation(self):
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    intent_path = run_dir / "run-intent.json"
    sealed = json.loads(intent_path.read_bytes())
    self.assertEqual(2, sealed["schema_version"])
    self.assertEqual(["publish"], sealed["planned_remote_operations"])
    before = intent_path.read_bytes()
    source_before = (run_dir / "source-manifest.json").read_bytes()
    plan_path = self.root / "target/keycloakctl-local-run-plan.json"
    plan = json.loads(plan_path.read_bytes())
    plan["planned_remote_operations"] = []
    plan_path.write_bytes(cli.canonical_json(plan))
    with (patch.object(cli, "perform_local_preflight", side_effect=AssertionError("preflight reached")),
          patch.object(cli, "perform_build", side_effect=AssertionError("build reached")),
          patch.object(cli, "perform_test", side_effect=AssertionError("test reached")),
          redirect_stdout(io.StringIO()), redirect_stderr(self.stderr)):
      result = cli.main(["full", "--profile", "readiness", "--run-id", self.run_id,
          "--config", str(self.config_path), "--baseline", str(self.baseline),
          "--projection", str(self.projection), "--run-plan", str(plan_path)])
    self.assertEqual(2, result)
    self.assertIn("invalid local run plan", self.stderr.getvalue())
    self.assertEqual(before, intent_path.read_bytes())
    self.assertEqual(source_before, (run_dir / "source-manifest.json").read_bytes())

  def test_full_generates_and_resumes_v5_locally_without_remote_dispatch(self):
    plan_path = self.root / "target/keycloakctl-local-run-plan.json"
    plan = json.loads(plan_path.read_bytes())
    plan["schema_version"] = 5
    plan.pop("planned_remote_operations", None)
    plan.pop("window", None)
    plan["remote_operations"] = []
    plan["cleanup_operations"] = ["teardown"]
    plan["helper_jar_sha256"] = "d" * 64
    plan_path.write_bytes(cli.canonical_json(plan))

    self.stdout = io.StringIO()
    self.stderr = io.StringIO()
    self._seal_run()
    run_id = self.run_id or ""
    run_dir = self.root / "target/keycloakctl/runs" / run_id
    intent_path = run_dir / "run-intent.json"
    intent = json.loads(intent_path.read_bytes())
    self.assertEqual(5, intent["schema_version"])
    self.assertEqual("d" * 64, intent["helper_jar_sha256"])
    self.assertEqual([], intent["remote_operations"])
    self.assertEqual(["teardown"], intent["cleanup_operations"])

    self.stdout = io.StringIO()
    self.stderr = io.StringIO()
    with (patch.object(cli, "perform_local_preflight"),
          patch.object(cli, "perform_build"),
          patch.object(cli, "perform_test"),
          patch.object(cli, "perform_publish", side_effect=AssertionError("full dispatched publish")),
          patch.object(cli, "perform_preflight", side_effect=AssertionError("full dispatched remote preflight")),
          redirect_stdout(self.stdout), redirect_stderr(self.stderr)):
      resumed = cli.main(["full", "--run-id", run_id, "--profile", "readiness",
          "--config", str(self.config_path), "--baseline", str(self.baseline),
          "--projection", str(self.projection), "--run-plan", str(plan_path)])
    self.assertEqual(0, resumed, self.stderr.getvalue())
    self.assertIn("no remote operations performed", self.stdout.getvalue())
    self.assertEqual(intent, json.loads(intent_path.read_bytes()))
    self.assertIn("binding only", __import__("json").loads(
        (ROOT / "config/keycloakctl/issue74-local-run-plan.schema.json").read_bytes()
    )["properties"]["helper_jar_sha256"]["description"].lower())

    sealed_bytes = intent_path.read_bytes()
    original_plan_bytes = plan_path.read_bytes()
    tampered = json.loads(original_plan_bytes)
    tampered["helper_jar_sha256"] = "e" * 64
    plan_path.write_bytes(cli.canonical_json(tampered))
    side_effects = []
    with (patch.object(cli, "perform_local_preflight", side_effect=lambda *_: side_effects.append("preflight")),
          patch.object(cli, "perform_build", side_effect=lambda *_: side_effects.append("build")),
          patch.object(cli, "perform_test", side_effect=lambda *_: side_effects.append("test")),
          redirect_stdout(io.StringIO()), redirect_stderr(self.stderr)):
      rejected = cli.main(["full", "--run-id", run_id, "--profile", "readiness",
          "--config", str(self.config_path), "--baseline", str(self.baseline),
          "--projection", str(self.projection), "--run-plan", str(plan_path)])
    self.assertEqual(2, rejected)
    self.assertEqual([], side_effects)
    self.assertEqual(sealed_bytes, intent_path.read_bytes())
    self.assertNotEqual(original_plan_bytes, plan_path.read_bytes())

    plan_path.write_bytes(original_plan_bytes)
    tampered_plan_bytes = json.loads(original_plan_bytes)
    tampered_plan_bytes["assigned_operators"]["scope_ref"] = "different-scope"
    plan_path.write_bytes(cli.canonical_json(tampered_plan_bytes))
    with (patch.object(cli, "perform_local_preflight", side_effect=lambda *_: side_effects.append("preflight")),
          patch.object(cli, "perform_build", side_effect=lambda *_: side_effects.append("build")),
          patch.object(cli, "perform_test", side_effect=lambda *_: side_effects.append("test")),
          redirect_stdout(io.StringIO()), redirect_stderr(self.stderr)):
      rejected_plan_bytes = cli.main(["full", "--run-id", run_id, "--profile", "readiness",
          "--config", str(self.config_path), "--baseline", str(self.baseline),
          "--projection", str(self.projection), "--run-plan", str(plan_path)])
    self.assertEqual(2, rejected_plan_bytes)
    self.assertEqual([], side_effects)
    self.assertEqual(sealed_bytes, intent_path.read_bytes())

  def test_valid_v5_deploy_reads_back_local_plan_then_stops_at_adapter_boundary(self):
    plan_path = self.root / "target/keycloakctl-local-run-plan.json"
    plan = json.loads(plan_path.read_bytes())
    plan["schema_version"] = 5
    plan.pop("planned_remote_operations", None)
    plan.pop("window", None)
    plan["remote_operations"] = list(cli.REMOTE_OPERATIONS_BY_PROFILE["readiness"])
    plan["cleanup_operations"] = ["teardown"]
    plan["helper_jar_sha256"] = "d" * 64
    plan_path.write_bytes(cli.canonical_json(plan))
    self.stdout = io.StringIO()
    self.stderr = io.StringIO()
    self._seal_run()
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    intent_raw = (run_dir / "run-intent.json").read_bytes()
    adapters = []
    with (patch.object(cli, "transfer_publish_image", side_effect=lambda *a, **k: adapters.append("transfer")),
          patch.object(cli, "perform_preflight", side_effect=lambda *a, **k: adapters.append("preflight")),
          patch.object(cli, "TARGET_ADAPTER_FACTORY", side_effect=AssertionError("v5 reached adapter")) as factory,
          redirect_stdout(io.StringIO()), redirect_stderr(self.stderr)):
      result = self._deploy("--allow-live")
    self.assertEqual(2, result, self.stderr.getvalue())
    factory.assert_not_called()
    self.assertIn("requires a schema-v6 run-intent", self.stderr.getvalue())
    self.assertEqual([], adapters)
    self.assertFalse((run_dir / "deploy-plan.json").exists())

  def test_configure_and_teardown_reject_v4_before_any_external_adapter(self):
    plan_path = self.root / "target/keycloakctl-local-run-plan.json"
    plan = json.loads(plan_path.read_bytes())
    plan["schema_version"] = 4
    plan.pop("planned_remote_operations", None)
    plan.pop("window", None)
    plan["remote_operations"] = list(cli.REMOTE_OPERATIONS_BY_PROFILE["readiness"])
    plan["cleanup_operations"] = ["teardown"]
    plan.pop("helper_jar_sha256", None)
    plan_path.write_bytes(cli.canonical_json(plan))
    self.stdout = io.StringIO()
    self.stderr = io.StringIO()
    self._seal_run()
    run_id = self.run_id or ""
    self.assertEqual(4, json.loads((self.root / "target/keycloakctl/runs" / run_id /
                                   "run-intent.json").read_bytes())["schema_version"])
    from scripts import issue74_deploy_plan
    for command in ("deploy", "configure", "teardown"):
      self.stderr = io.StringIO()
      with (patch.object(issue74_deploy_plan, "persist_plan",
                         side_effect=AssertionError(f"{command} wrote a deploy plan")),
            patch.object(cli, "transfer_publish_image", create=True,
                         side_effect=AssertionError(f"{command} reached transfer")),
            patch.object(cli, "perform_preflight",
                         side_effect=AssertionError(f"{command} reached preflight")),
            redirect_stdout(io.StringIO()), redirect_stderr(self.stderr)):
        args = [command, "--run-id", run_id, "--config", str(self.config_path), "--allow-live"]
        if command == "configure":
          args.extend(("--baseline", "baseline.json", "--projection", "projection.json"))
        result = cli.main(args)
      self.assertEqual(2, result, self.stderr.getvalue())
      self.assertIn(f"{command} requires a schema-v6 run-intent", self.stderr.getvalue())

  def test_v1_local_only_intent_cannot_authorize_publish(self):
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    intent = json.loads((run_dir / "run-intent.json").read_bytes())
    self.assertEqual(1, intent["schema_version"])
    self.assertNotIn("planned_remote_operations", intent)
    calls = []
    with (patch.object(cli, "transfer_publish_image", create=True,
                       side_effect=lambda *args, **kwargs: calls.append(args)),
          redirect_stdout(io.StringIO()), redirect_stderr(self.stderr)):
      result = self._publish("--allow-live", "--approval-ref", "audit-only",
          "--approval-sha256", "a" * 64)
    self.assertEqual(2, result)
    self.assertEqual([], calls)
    self.assertIn("run-intent readback conflict", self.stderr.getvalue())
    self.assertFalse((run_dir / "publish-attempt.json").exists())

  def test_qualification_v2_seals_publish_intent_for_later_dispatch(self):
    assert self.run_id is not None
    intent_path = self.root / "target/keycloakctl/runs" / self.run_id / "run-intent.json"
    intent = json.loads(intent_path.read_bytes())
    self.assertEqual("qualification", intent["profile"])
    self.assertEqual(2, intent["schema_version"])
    self.assertEqual(["publish"], intent["planned_remote_operations"])

  def test_integration_test_missing_allow_live_refuses_before_intent_state_or_adapter_access(self):
    assert self.run_id is not None
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    intent = json.loads((run_dir / "run-intent.json").read_bytes())
    self.assertEqual("qualification", intent["profile"])
    self.assertEqual(5, intent["schema_version"])
    self.assertEqual(list(cli.REMOTE_OPERATIONS_BY_PROFILE["qualification"]), intent["remote_operations"])
    before = self._state_files()
    attempts = []
    with (patch.object(cli, "checked_run", side_effect=AssertionError("intent read before authorization")),
          patch.object(cli, "attempt_phase", side_effect=lambda *args: attempts.append(args)),
          patch.object(cli, "TARGET_ADAPTER_FACTORY", side_effect=AssertionError("adapter invoked")),
          redirect_stdout(io.StringIO()), redirect_stderr(self.stderr)):
      result = cli.main(["integration-test", "--run-id", self.run_id, "--config",
          str(self.config_path)])

    self.assertEqual(2, result, self.stderr.getvalue())
    self.assertIn("integration-test requires --allow-live", self.stderr.getvalue())
    self.assertEqual([], attempts)
    self.assertEqual(before, self._state_files())

  def test_integration_test_dispatch_is_explicitly_unavailable_without_execution_or_state_change(self):
    assert self.run_id is not None
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    intent = json.loads((run_dir / "run-intent.json").read_bytes())
    self.assertEqual("qualification", intent["profile"])
    self.assertEqual(5, intent["schema_version"])
    self.assertEqual(list(cli.REMOTE_OPERATIONS_BY_PROFILE["qualification"]), intent["remote_operations"])

    before = self._state_files()
    attempts = []
    with (patch.object(cli, "attempt_phase", side_effect=lambda *args: attempts.append(args)),
          patch.object(cli, "TARGET_ADAPTER_FACTORY", side_effect=AssertionError("adapter invoked")),
          redirect_stdout(self.stdout), redirect_stderr(self.stderr)):
      result = cli.main(["integration-test", "--run-id", self.run_id, "--config",
          str(self.config_path), "--allow-live"])

    self.assertEqual(3, result, self.stderr.getvalue())
    self.assertIn("integration-test unavailable", self.stderr.getvalue())
    self.assertEqual([], attempts)
    self.assertEqual(before, self._state_files())

  def test_missing_authorization_or_malformed_legacy_metadata_fails_closed(self):
    before = self._state_files()
    invalid_args = (
        (),
        ("--allow-live", "--approval-ref", "audit-only"),
        ("--allow-live", "--approval-sha256", "a" * 64),
        ("--allow-live", "--approval-ref", "audit-only", "--approval-sha256", "bad"),
    )
    for args in invalid_args:
      with self.subTest(args=args):
        calls = []
        with patch.object(cli, "transfer_publish_image", create=True,
                          side_effect=lambda *values: calls.append(values)), \
             redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
          result = self._publish(*args)
        self.assertEqual(2, result)
        self.assertEqual([], calls)
        self.assertEqual(before, self._state_files())

  def test_seal_mismatch_is_rejected_before_transport_or_publish_state_write(self):
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    original = (run_dir / "provider.json").read_bytes()
    record = json.loads(original)
    record["image_id"] = "sha256:" + "9" * 64
    (run_dir / "provider.json").write_bytes(cli.canonical_json(record))
    before = self._state_files()
    calls = []
    with patch.object(cli, "transfer_publish_image", create=True,
                      side_effect=lambda *values: calls.append(values)), \
         redirect_stdout(io.StringIO()), redirect_stderr(self.stderr):
      result = self._publish("--allow-live", "--approval-ref", "audit-only",
          "--approval-sha256", "a" * 64)
    self.assertEqual(2, result)
    self.assertIn("run-intent readback conflict", self.stderr.getvalue())
    self.assertEqual([], calls)
    self.assertEqual(before, self._state_files())

  def test_keycloakctl_executable_rejects_missing_authorization_before_external_calls(self):
    import os
    import subprocess
    bin_dir = self.root.with_name(self.root.name + "-fake-bin")
    bin_dir.mkdir()
    import shutil
    self.addCleanup(shutil.rmtree, bin_dir, ignore_errors=True)
    (bin_dir / "podman").write_text(
        "#!/usr/bin/env python3\nimport os, sys\nopen(os.environ['FAKE_CALLS'],'a').write('podman\\n')\nsys.stdout.buffer.write(b'fake archive')\n")
    (bin_dir / "tailscale").write_text(
        "#!/usr/bin/env python3\nimport json, os, re, sys\nopen(os.environ['FAKE_CALLS'],'a').write('tailscale\\n')\n"
        "command=sys.argv[3]; image_id=re.search(r'sha256:[0-9a-f]{64}',command).group(0); target_ref=re.search(r'decent-keycloak:publish-[0-9a-f]{32}-(?:provider|rp-fixture)',command).group(0); print(json.dumps({'ok':True,'image_id':image_id,'target_ref':target_ref},sort_keys=True))\n")
    for tool in ("podman", "tailscale"):
      (bin_dir / tool).chmod(0o755)
    environment = dict(os.environ)
    environment["PATH"] = str(bin_dir) + os.pathsep + environment["PATH"]
    environment["FAKE_CALLS"] = str(self.root / "fake-external-calls")
    environment["PYTHONPATH"] = os.pathsep.join(path for path in sys.path if path)
    command = [sys.executable, str(self.root / "keycloakctl"), "publish",
        "--run-id", self.run_id, "--config", str(self.config_path)]
    result = subprocess.run(command, cwd=self.root, env=environment,
        capture_output=True, text=True, check=False)
    self.assertEqual(2, result.returncode)
    self.assertIn("publish requires --allow-live", result.stderr)
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    self.assertFalse((run_dir / "publish-attempt.json").exists())
    self.assertFalse((run_dir / "publish.json").exists())
    self.assertFalse((self.root / "fake-external-calls").exists())


  def test_target_identity_mismatch_prevents_image_stream_start(self):
    valid_peer = {"ID": "node-17", "DNSName": "keycloak.example.net.",
        "TailscaleIPs": ["192.0.2.17"], "Online": True}
    cases = (
        {**valid_peer, "ID": "node-other"},
        {**valid_peer, "DNSName": "other.example.net."},
        {**valid_peer, "TailscaleIPs": ["192.0.2.18"]},
        {**valid_peer, "TailscaleIPs": ["192.0.2.17", "invalid"]},
        {**valid_peer, "Online": False},
    )
    for peer in cases:
      with self.subTest(peer=peer):
        status = {"Peer": {"nodekey:fixture": peer}}
        with patch.object(cli, "local_command", return_value=json.dumps(status)):
          with patch.object(cli.subprocess, "Popen",
              side_effect=AssertionError("archive or SSH process started before identity check")) as popen:
            with self.assertRaises(cli.PublishTransferFailure) as caught:
              cli.transfer_publish_image("operator@keycloak.example.net",
                  "sha256:" + "1" * 64,
                  "decent-keycloak:publish-" + "a" * 32 + "-provider",
                  intent_sha256="d" * 64, target_dns="keycloak.example.net",
                  target_user="operator", target_node_id="node-17",
                  target_ip="192.0.2.17", scope="local-only")
            self.assertEqual({"stage": "target-identity", "category": "verification-failed"},
                             caught.exception.diagnostic)
            self.assertNotIn("invalid", str(caught.exception))
            popen.assert_not_called()

  def test_publish_target_identity_accepts_bound_ipv6_literal(self):
    target_ip = "fd7a:115c:a1e0::17"
    status = {"Peer": {"nodekey:fixture": {"ID": "node-17",
        "DNSName": "keycloak.example.net.", "TailscaleIPs": [target_ip],
        "Online": True}}}
    with patch.object(cli, "local_command", return_value=json.dumps(status)) as probe:
      ssh_host = cli.verify_publish_target_peer("node-17", "keycloak.example.net", target_ip)
    self.assertEqual(target_ip, ssh_host)
    probe.assert_called_once_with("tailscale", ["status", "--json"],
        max_output_bytes=1024 * 1024, timeout=15)

  def test_transport_streams_only_the_requested_id_to_tailscale_and_checks_response(self):
    image_id = "sha256:" + "1" * 64
    target = "operator@keycloak.example.net"
    run_id = "a" * 32
    ref = f"decent-keycloak:publish-{run_id}-provider"
    calls = []
    events = []
    class FakeSaveProcess:
      def __init__(self, command, **kwargs):
        self.command = command
        self.stdout = io.BytesIO(b"local archive")
        self.returncode = 0
        events.append("podman")
        calls.append((command, kwargs, self))
      def wait(self, timeout=None): return 0
      def poll(self): return self.returncode
      def kill(self): self.returncode = -9
    def fake_bounded(arguments, **kwargs):
      events.append("tailscale")
      calls.append((arguments, kwargs, None))
      component = ref.rsplit("-", 1)[1]
      record = {"component": component, "document_type": "decent-keycloak-publish-reference",
          "image_id": image_id, "intent_sha256": "d" * 64, "run_id": run_id,
          "scope": "local-only", "target": {"tailscale_node_id": "node-17",
              "dns_name": "keycloak.example.net", "ip_address": "192.0.2.17",
              "os_account": "operator"},
          "target_ref": ref, "version": 1}
      output = json.dumps({"ok": True, "image_id": image_id,
          "manifest": f"{run_id}-{component}.json", "manifest_record": record}).encode()
      return cli.subprocess.CompletedProcess(arguments, 0, output, b"")
    status = {"Peer": {"nodekey:fixture": {"ID": "node-17",
        "DNSName": "keycloak.example.net.", "TailscaleIPs": ["192.0.2.17"],
        "Online": True}}}
    def fake_status(*_args, **_kwargs):
      events.append("identity")
      return json.dumps(status)
    with (patch.object(cli, "local_command", side_effect=fake_status) as identity_probe,
          patch.object(cli.subprocess, "Popen", side_effect=FakeSaveProcess),
          patch.object(cli, "run_bounded_subprocess", side_effect=fake_bounded)):
      response = cli.transfer_publish_image(target, image_id, ref, intent_sha256="d" * 64,
          target_dns="keycloak.example.net", target_user="operator",
          target_node_id="node-17", target_ip="192.0.2.17", scope="local-only")
    self.assertEqual(["identity", "podman", "tailscale"], events)
    identity_probe.assert_called_once_with("tailscale", ["status", "--json"],
        max_output_bytes=1024 * 1024, timeout=15)
    self.assertEqual("sha256:" + "1" * 64, response["image_id"])
    self.assertEqual("a" * 32 + "-provider.json", response["manifest"])
    self.assertEqual("d" * 64, response["manifest_record"]["intent_sha256"])
    self.assertEqual(["podman", "save", "--format", "oci-archive", image_id], calls[0][0])
    self.assertEqual(["tailscale", "ssh", "operator@192.0.2.17"], calls[1][0][:3])
    self.assertIn(image_id, calls[1][0][3])
    self.assertIn(ref, calls[1][0][3])
    self.assertIn("provider", calls[1][0][3])
    remote_args = cli.shlex.split(calls[1][0][3])
    self.assertEqual([image_id, run_id, "provider", ref, "d" * 64, "keycloak.example.net",
        "operator", "local-only", "node-17", "192.0.2.17"], remote_args[-10:])
    self.assertFalse(any(command[:2] == ["podman", "tag"] for command, _kwargs, _proc in calls))
    self.assertIs(calls[0][2].stdout, calls[1][1]["stdin"])

  def test_transport_projects_only_explicit_tailscale_expiry_status(self):
    image_id = "sha256:" + "1" * 64
    ref = f"decent-keycloak:publish-{'a' * 32}-provider"
    target = {"ID": "node-17", "DNSName": "keycloak.example.net.",
        "TailscaleIPs": ["192.0.2.17"], "Online": True}
    statuses = (
        {"Self": {"ID": "local", "Expired": True}, "Peer": {"target": target}},
        {"Self": {"ID": "local", "Expired": False},
         "Peer": {"target": {**target, "Expired": True}}},
    )
    for status in statuses:
      with self.subTest(expired_node="Self" if status["Self"]["Expired"] else "Peer"):
        with (patch.object(cli, "local_command", return_value=json.dumps(status)),
              patch.object(cli.subprocess, "Popen",
                  side_effect=AssertionError("expired identity reached archive transfer")) as spawn):
          with self.assertRaises(cli.PublishTransferFailure) as caught:
            cli.transfer_publish_image("operator@keycloak.example.net", image_id, ref,
                intent_sha256="d" * 64, target_dns="keycloak.example.net",
                target_user="operator", target_node_id="node-17", target_ip="192.0.2.17",
                scope="local-only")
        self.assertEqual({"stage": "ssh-transfer", "category": "authentication-expired"},
                         caught.exception.diagnostic)
        spawn.assert_not_called()

  def test_transport_timeout_and_remote_failure_remain_distinct_from_auth_expiry(self):
    image_id = "sha256:" + "1" * 64
    run_id = "a" * 32
    ref = f"decent-keycloak:publish-{run_id}-provider"
    status = {"Self": {"ID": "local", "Expired": False},
        "Peer": {"nodekey:fixture": {"ID": "node-17",
            "DNSName": "keycloak.example.net.", "TailscaleIPs": ["192.0.2.17"],
            "Online": True, "Expired": False}}}
    outcomes = (
        (b"tailscale ssh: authentication expired", "exit", 255, "remote-exit"),
        (b"network request timed out", "timeout", 1, "timeout"),
        (b"remote command failed", "exit", 17, "remote-exit"),
    )
    for stderr, mode, returncode, expected_category in outcomes:
      with self.subTest(category=expected_category, stderr=stderr):
        class FakeSaveProcess:
          def __init__(self, command, **_kwargs):
            self.command = command
            self.returncode = 0
            self.stdout = io.BytesIO(b"archive")
          def wait(self, timeout=None): return self.returncode
          def poll(self): return self.returncode
          def kill(self): self.returncode = -9
        def fake_bounded(arguments, **_kwargs):
          if mode == "timeout":
            raise cli.subprocess.TimeoutExpired(arguments, 1, stderr=stderr)
          return cli.subprocess.CompletedProcess(arguments, returncode, b"", stderr)
        with (patch.object(cli, "local_command", return_value=json.dumps(status)),
              patch.object(cli.subprocess, "Popen", side_effect=FakeSaveProcess),
              patch.object(cli, "run_bounded_subprocess", side_effect=fake_bounded)):
          with self.assertRaises(cli.PublishTransferFailure) as caught:
            cli.transfer_publish_image("operator@keycloak.example.net", image_id, ref,
                intent_sha256="d" * 64, target_dns="keycloak.example.net",
                target_user="operator", target_node_id="node-17", target_ip="192.0.2.17",
                scope="local-only")
        expected = {"stage": "ssh-transfer", "category": expected_category}
        if mode == "exit":
          expected["exit_code"] = returncode
        self.assertEqual(expected, caught.exception.diagnostic)

  def test_transport_projects_remote_helper_failure_without_raw_output(self):
    image_id = "sha256:" + "1" * 64
    run_id = "a" * 32
    ref = f"decent-keycloak:publish-{run_id}-caddy"
    failure = {"ok": False, "diagnostic": {"stage": "target-manifest",
        "category": "write-failed", "exit_code": 7}}
    processes = []
    class FakeSaveProcess:
      def __init__(self, command, **_kwargs):
        self.command = command
        self.returncode = 0
        self.stdout = io.BytesIO(b"archive")
      def wait(self, timeout=None): return self.returncode
      def poll(self): return self.returncode
      def kill(self): self.returncode = -9
    def fake_bounded(arguments, **_kwargs):
      return cli.subprocess.CompletedProcess(arguments, 2, json.dumps(failure).encode(), b"")
    status = {"Peer": {"nodekey:fixture": {"ID": "node-17",
        "DNSName": "keycloak.example.net.", "TailscaleIPs": ["192.0.2.17"],
        "Online": True}}}
    with (patch.object(cli, "local_command", return_value=json.dumps(status)),
          patch.object(cli.subprocess, "Popen", side_effect=FakeSaveProcess),
          patch.object(cli, "run_bounded_subprocess", side_effect=fake_bounded)):
      with self.assertRaises(cli.PublishTransferFailure) as caught:
        cli.transfer_publish_image("operator@keycloak.example.net", image_id, ref,
            intent_sha256="d" * 64, target_dns="keycloak.example.net",
            target_user="operator", target_node_id="node-17", target_ip="192.0.2.17",
            scope="local-only")
    self.assertEqual({"stage": "target-manifest", "category": "write-failed",
        "exit_code": 7}, caught.exception.diagnostic)
    self.assertNotIn("archive", str(caught.exception))

  def test_transfer_by_id_cannot_overwrite_an_existing_target_tag(self):
    import os
    import shutil
    import subprocess
    import tarfile
    import io

    podman = shutil.which("podman")
    if podman is None:
      self.skipTest("Podman is not installed")
    with tempfile.TemporaryDirectory(prefix="kc-", dir="/tmp") as tmp:
      root = Path(tmp)
      run_id = "a" * 32
      component = "provider"
      target_ref = f"decent-keycloak:publish-{run_id}-{component}"
      collision_tag = "localhost/" + target_ref

      def store(name):
        path = root / name
        (path / "root").mkdir(parents=True)
        (path / "run").mkdir()
        return path

      def podman_in(path, *args, input=None):
        result = subprocess.run([podman, "--root", str(path / "root"),
            "--runroot", str(path / "run"), "--storage-driver", "vfs",
            "--events-backend", "file", *args], input=input,
            capture_output=True, check=False, timeout=60)
        self.assertEqual(0, result.returncode,
            f"podman {args!r} failed: {result.stderr.decode(errors='replace')}")
        return result

      def rootfs(name, contents):
        path = root / f"{name}.tar"
        with tarfile.open(path, "w") as archive:
          data = contents.encode("utf-8")
          member = tarfile.TarInfo("payload.txt")
          member.size = len(data)
          archive.addfile(member, io.BytesIO(data))
        return path

      target_store = store("target")
      source_store = store("source")
      podman_in(target_store, "import",
          str(rootfs("target-image", "old target image")), collision_tag)
      podman_in(source_store, "import",
          str(rootfs("source-image", "pinned source image")), collision_tag)
      def image_id_in(path, reference):
        value = podman_in(path, "image", "inspect", "--format", "{{.Id}}",
            reference).stdout.decode().strip()
        return value if value.startswith("sha256:") else "sha256:" + value
      original_target_id = image_id_in(target_store, collision_tag)
      image_id = image_id_in(source_store, collision_tag)
      self.assertRegex(image_id, r"^sha256:[0-9a-f]{64}$")
      self.assertNotEqual(original_target_id, image_id)

      bin_dir = root / "bin"
      bin_dir.mkdir()
      podman_wrapper = bin_dir / "podman"
      podman_wrapper.write_text(
          "#!/bin/sh\nexec " + podman +
          " --root \"$PODMAN_SOURCE_ROOT/root\" --runroot \"$PODMAN_SOURCE_ROOT/run\""
          " --storage-driver vfs --events-backend file \"$@\"\n")
      tailscale_wrapper = bin_dir / "tailscale"
      tailscale_wrapper.write_text(
          "#!/usr/bin/env python3\n"
          "import json, os, shlex, subprocess, sys\n"
          "args = shlex.split(sys.argv[3])[-10:]\n"
          "image_id, run_id, component, _target_ref = args[:4]\n"
          "podman = os.environ['PODMAN_BINARY']\n"
          "prefix = [podman, '--root', os.environ['PODMAN_TARGET_ROOT'] + '/root',"
          " '--runroot', os.environ['PODMAN_TARGET_ROOT'] + '/run', '--storage-driver',"
          " 'vfs', '--events-backend', 'file']\n"
          "archive = sys.stdin.buffer.read()\n"
          "loaded = subprocess.run(prefix + ['load'], input=archive, capture_output=True)\n"
          "if loaded.returncode: sys.exit(20)\n"
          "tag = os.environ['PODMAN_COLLISION_TAG']\n"
          "target = subprocess.run(prefix + ['image', 'inspect', '--format', '{{.Id}}', tag], capture_output=True, text=True)\n"
          "def full(value):\n return value.strip() if value.strip().startswith('sha256:') else 'sha256:' + value.strip()\n"
          "if target.returncode or full(target.stdout) != os.environ['PODMAN_ORIGINAL_TARGET_ID']: sys.exit(21)\n"
          "image = subprocess.run(prefix + ['image', 'inspect', '--format', '{{.Id}}', image_id], capture_output=True, text=True)\n"
          "if image.returncode or full(image.stdout) != image_id: sys.exit(22)\n"
          "tags = subprocess.run(prefix + ['image', 'inspect', '--format', '{{json .RepoTags}}', image_id], capture_output=True, text=True)\n"
          "allowed_tags = {image_id, 'localhost/' + image_id}\n"
          "if tags.returncode or not set(json.loads(tags.stdout)).issubset(allowed_tags): sys.exit(23)\n"
          "intent_sha256, target_dns, target_user, scope, target_node_id, target_ip = args[4:]\n"
          "record = {'component': component, 'document_type': 'decent-keycloak-publish-reference', 'image_id': image_id, 'intent_sha256': intent_sha256, 'run_id': run_id, 'scope': scope, 'target': {'tailscale_node_id': target_node_id, 'dns_name': target_dns, 'ip_address': target_ip, 'os_account': target_user}, 'target_ref': _target_ref, 'version': 1}\n"
          "print(json.dumps({'ok': True, 'image_id': image_id, 'manifest': run_id + '-' + component + '.json', 'manifest_record': record}, sort_keys=True))\n")
      podman_wrapper.chmod(0o755)
      tailscale_wrapper.chmod(0o755)
      env = dict(os.environ)
      env.update({
          "PATH": str(bin_dir) + os.pathsep + env["PATH"],
          "PODMAN_BINARY": podman,
          "PODMAN_SOURCE_ROOT": str(source_store),
          "PODMAN_TARGET_ROOT": str(target_store),
          "PODMAN_COLLISION_TAG": collision_tag,
          "PODMAN_ORIGINAL_TARGET_ID": original_target_id,
      })
      status = {"Peer": {"nodekey:fixture": {"ID": "node-17",
          "DNSName": "target.example.", "TailscaleIPs": ["192.0.2.17"],
          "Online": True}}}
      with patch.object(cli, "local_command", return_value=json.dumps(status)):
        with patch.dict(os.environ, env):
          response = cli.transfer_publish_image("operator@target.example", image_id,
              target_ref, intent_sha256="d" * 64, target_dns="target.example",
              target_user="operator", target_node_id="node-17",
              target_ip="192.0.2.17", scope="local-only")
      self.assertEqual(image_id, response["image_id"])
      self.assertEqual(f"{run_id}-{component}.json", response["manifest"])
      self.assertEqual("target.example", response["manifest_record"]["target"]["dns_name"])
      self.assertEqual(original_target_id, image_id_in(target_store, collision_tag))
      tags = json.loads(podman_in(target_store, "image", "inspect", "--format",
          "{{json .RepoTags}}", image_id).stdout.decode().strip())
      self.assertTrue(set(tags).issubset({image_id, "localhost/" + image_id}))
      self.assertNotIn(collision_tag, tags)

  def test_unsealed_readiness_run_is_rejected_before_publish_state_or_transport(self):
    state = cli.create_run(self.config, config_raw=self.config_raw)
    calls = []
    with patch.object(cli, "transfer_publish_image", create=True,
                      side_effect=lambda *values: calls.append(values)), \
         redirect_stdout(io.StringIO()), redirect_stderr(self.stderr):
      result = cli.main(["publish", "--run-id", state["run_id"], "--config",
          str(self.config_path), "--allow-live", "--approval-ref", "audit-only",
          "--approval-sha256", "a" * 64])
    self.assertEqual(2, result)
    self.assertIn("run-intent readback conflict", self.stderr.getvalue())
    self.assertEqual([], calls)
    run_dir = self.root / "target/keycloakctl/runs" / state["run_id"]
    self.assertFalse((run_dir / "publish-attempt.json").exists())

  def _run_remote_manifest_helper(self, root, *, race_writer=None, use_xdg=True,
                                  observed_node_id="node-17", observed_dns="target.example.",
                                  observed_ip="192.0.2.17", identity_returncode=0,
                                  load_returncode=0, component="provider"):
    import types
    image_id = "sha256:" + "1" * 64
    run_id = "a" * 32
    ref = f"decent-keycloak:publish-{run_id}-{component}"
    commands = []
    def fake_run(command, **_kwargs):
      commands.append(command)
      if command == ["tailscale", "status", "--json"]:
        identity = {"Self": {"ID": observed_node_id, "DNSName": observed_dns,
            "TailscaleIPs": [observed_ip]}}
        return types.SimpleNamespace(returncode=identity_returncode,
            stdout=json.dumps(identity).encode())
      if command == ["podman", "load"]:
        return types.SimpleNamespace(returncode=load_returncode, stdout=b"SECRET_LOAD_OUTPUT")
      if command == ["podman", "image", "inspect", "--format", "{{.Id}}", image_id]:
        return types.SimpleNamespace(returncode=0, stdout=image_id.encode())
      raise AssertionError(command)
    fake_subprocess = types.SimpleNamespace(run=fake_run, PIPE=-1, DEVNULL=-3)
    helper = cli.PUBLISH_REMOTE_HELPER
    output = io.StringIO()
    import os
    real_link = os.link
    injected = False
    def create_writer(source, destination, *, src_dir_fd=None, dst_dir_fd=None, follow_symlinks=True):
      nonlocal injected
      if race_writer is not None and not injected:
        injected = True
        race_writer(root / "xdg/decent-keycloak/publish-manifests" / destination)
      return real_link(source, destination, src_dir_fd=src_dir_fd,
          dst_dir_fd=dst_dir_fd, follow_symlinks=follow_symlinks)
    with patch.dict(sys.modules, {"subprocess": fake_subprocess}), \
         patch.dict(os.environ, {"XDG_DATA_HOME": str(root / "xdg") if use_xdg else "", "HOME": str(root / "home")}), \
         patch.object(os, "link", side_effect=create_writer), \
         patch.object(sys, "argv", ["remote-helper", image_id, run_id, component, ref,
             "d" * 64, "target.example", "operator", "local-only", "node-17", "192.0.2.17"]), \
         redirect_stdout(output):
      try:
        exec(compile(helper, "<publish-remote-helper>", "exec"), {})
        code = 0
      except SystemExit as exited:
        code = exited.code
    base = root / "xdg" if use_xdg else root / "home/.local/share"
    return code, json.loads(output.getvalue()), base / "decent-keycloak/publish-manifests" / f"{run_id}-{component}.json", commands

  def test_remote_manifest_accepts_intent_bound_caddy_image(self):
    with tempfile.TemporaryDirectory(prefix="publish-caddy-") as tmp:
      code, result, path, _commands = self._run_remote_manifest_helper(
          Path(tmp), component="caddy")
      self.assertEqual(0, code)
      self.assertEqual("caddy", json.loads(path.read_bytes())["component"])
      self.assertEqual("caddy", result["manifest_record"]["component"])
      self.assertEqual("a" * 32 + "-caddy.json", result["manifest"])

  def test_remote_manifest_binds_exact_validated_intent_and_target_scope(self):
    with tempfile.TemporaryDirectory(prefix="publish-manifest-binding-") as tmp:
      code, result, path, commands = self._run_remote_manifest_helper(Path(tmp))
      self.assertEqual(0, code)
      record = json.loads(path.read_bytes())
      self.assertEqual({"component", "document_type", "image_id", "intent_sha256",
          "run_id", "scope", "target", "target_ref", "version"}, set(record))
      self.assertEqual("d" * 64, record["intent_sha256"])
      self.assertEqual({"tailscale_node_id": "node-17", "dns_name": "target.example",
          "ip_address": "192.0.2.17", "os_account": "operator"}, record["target"])
      self.assertEqual([["tailscale", "status", "--json"], ["podman", "load"],
          ["podman", "image", "inspect", "--format", "{{.Id}}", "sha256:" + "1" * 64]],
          commands)
      self.assertEqual("local-only", record["scope"])
      self.assertEqual("a" * 32, record["run_id"])
      self.assertEqual("provider", record["component"])
      self.assertEqual("decent-keycloak:publish-" + "a" * 32 + "-provider", record["target_ref"])
      self.assertEqual("sha256:" + "1" * 64, record["image_id"])
      self.assertEqual("a" * 32 + "-provider.json", result["manifest"])

  def test_remote_manifest_rejects_target_identity_mismatch_before_loading_image(self):
    cases = (
        ("different-node", "target.example.", "192.0.2.17", 0),
        ("node-17", "other.example.", "192.0.2.17", 0),
        ("node-17", "target.example.", "192.0.2.18", 0),
        ("node-17", "target.example.", "192.0.2.17", 1),
    )
    for node_id, dns_name, ip_address, identity_status in cases:
      with self.subTest(node_id=node_id, dns_name=dns_name, ip_address=ip_address,
                        identity_status=identity_status), tempfile.TemporaryDirectory(
          prefix="publish-manifest-wrong-node-") as tmp:
        code, result, path, commands = self._run_remote_manifest_helper(Path(tmp),
            observed_node_id=node_id, observed_dns=dns_name, observed_ip=ip_address,
            identity_returncode=identity_status)
        self.assertEqual(2, code)
        expected_diagnostic = {"stage": "target-identity", "category": "verification-failed"}
        if identity_status:
          expected_diagnostic["exit_code"] = identity_status
        self.assertEqual({"ok": False, "diagnostic": expected_diagnostic}, result)
        self.assertEqual([["tailscale", "status", "--json"]], commands)
        self.assertFalse(path.exists())

  def test_remote_manifest_projects_bounded_target_image_load_failure(self):
    with tempfile.TemporaryDirectory(prefix="publish-manifest-load-failure-") as tmp:
      code, result, path, commands = self._run_remote_manifest_helper(
          Path(tmp), load_returncode=23)
      self.assertEqual(2, code)
      self.assertEqual({"ok": False, "diagnostic": {
          "stage": "target-image-load", "category": "command-failed", "exit_code": 23}}, result)
      self.assertEqual([["tailscale", "status", "--json"], ["podman", "load"]], commands)
      self.assertFalse(path.exists())
      self.assertNotIn("SECRET_LOAD_OUTPUT", json.dumps(result))

  def test_remote_manifest_uses_home_fallback_when_xdg_data_home_is_unset(self):
    with tempfile.TemporaryDirectory(prefix="publish-manifest-home-") as tmp:
      code, _result, path, _ = self._run_remote_manifest_helper(Path(tmp), use_xdg=False)
      self.assertEqual(0, code)
      self.assertTrue(path.is_file())
      self.assertIn("/.local/share/decent-keycloak/publish-manifests/", str(path))

  def test_remote_manifest_rejects_symlinked_data_path(self):
    with tempfile.TemporaryDirectory(prefix="publish-manifest-symlink-") as tmp:
      root = Path(tmp)
      (root / "outside").mkdir()
      (root / "xdg").symlink_to(root / "outside", target_is_directory=True)
      code, result, _path, _ = self._run_remote_manifest_helper(root)
      self.assertEqual(2, code)
      self.assertFalse(result["ok"])
      self.assertFalse(list((root / "outside").iterdir()))

  def test_remote_manifest_rejects_insecure_data_directory_permissions(self):
    with tempfile.TemporaryDirectory(prefix="publish-manifest-mode-") as tmp:
      root = Path(tmp)
      destination = root / "xdg/decent-keycloak/publish-manifests"
      destination.mkdir(parents=True)
      destination.chmod(0o777)
      code, result, _path, _ = self._run_remote_manifest_helper(root)
      self.assertEqual(2, code)
      self.assertFalse(result["ok"])
      self.assertFalse(list(destination.iterdir()))

  def test_manifest_created_by_independent_writer_at_final_commit_is_never_overwritten(self):
    with tempfile.TemporaryDirectory(prefix="publish-manifest-race-") as tmp:
      root = Path(tmp)
      conflict = b'{"independent":"writer"}\n'
      def writer(path): path.write_bytes(conflict)
      code, result, path, commands = self._run_remote_manifest_helper(root, race_writer=writer)
      self.assertEqual(2, code)
      self.assertEqual({"ok": False, "diagnostic":
          {"stage": "target-manifest", "category": "readback-failed"}}, result)
      self.assertEqual(conflict, path.read_bytes())
      self.assertEqual([], list(path.parent.glob("*.tmp-*")))
      self.assertFalse(any(command[:2] == ["podman", "tag"] for command in commands))

  def test_interrupted_manifest_write_leaves_no_partial_final_or_temp_file(self):
    with tempfile.TemporaryDirectory(prefix="publish-manifest-interrupted-") as tmp:
      root = Path(tmp)
      real_write = __import__("os").write
      interrupted = False
      def partial_then_fail(fd, data):
        nonlocal interrupted
        if not interrupted:
          interrupted = True
          real_write(fd, bytes(data[:7]))
          raise OSError("simulated interrupted write")
        return real_write(fd, data)
      with patch("os.write", side_effect=partial_then_fail):
        code, result, path, _commands = self._run_remote_manifest_helper(root)
      self.assertEqual(2, code)
      self.assertEqual({"ok": False, "diagnostic":
          {"stage": "target-manifest", "category": "write-failed"}}, result)
      self.assertFalse(path.exists())
      self.assertEqual([], list(path.parent.glob("*.tmp-*")))

  def test_final_manifest_is_complete_canonical_and_mode_0600_after_install(self):
    with tempfile.TemporaryDirectory(prefix="publish-manifest-complete-") as tmp:
      code, _result, path, _commands = self._run_remote_manifest_helper(Path(tmp))
      raw = path.read_bytes()
      self.assertEqual(0, code)
      self.assertEqual(cli.canonical_json(json.loads(raw)), raw)
      self.assertEqual(0o600, path.stat().st_mode & 0o777)
      self.assertEqual([], list(path.parent.glob("*.tmp-*")))

  def test_matching_prior_manifest_is_idempotent_and_conflicting_mapping_fails(self):
    with tempfile.TemporaryDirectory(prefix="publish-manifest-existing-") as tmp:
      root = Path(tmp)
      path = root / "xdg/decent-keycloak/publish-manifests" / ("a" * 32 + "-provider.json")
      path.parent.mkdir(parents=True, mode=0o700)
      expected = cli.canonical_json({"component": "provider", "document_type": "decent-keycloak-publish-reference",
          "image_id": "sha256:" + "1" * 64, "intent_sha256": "d" * 64, "run_id": "a" * 32,
          "scope": "local-only", "target": {"tailscale_node_id": "node-17",
              "dns_name": "target.example", "ip_address": "192.0.2.17",
              "os_account": "operator"},
          "target_ref": "decent-keycloak:publish-" + "a" * 32 + "-provider", "version": 1})
      path.write_bytes(expected); path.chmod(0o600)
      code, result, readback, _ = self._run_remote_manifest_helper(root)
      self.assertEqual(0, code)
      self.assertEqual("sha256:" + "1" * 64, result["image_id"])
      self.assertEqual(expected, readback.read_bytes())
      self.assertEqual(0o600, readback.stat().st_mode & 0o777)
      self.assertFalse(any(command[:2] == ["podman", "tag"] for command in _))
      conflict = expected.replace(b"1" * 64, b"2" * 64)
      path.write_bytes(conflict)
      code, result, readback, _ = self._run_remote_manifest_helper(root)
      self.assertEqual(2, code)
      self.assertEqual(conflict, readback.read_bytes())

  def test_issue74_docs_describe_write_once_publish_and_open_gates(self):
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    contributing = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    inventory = readme.split("This inventory", 1)[1].split("`container/Dockerfile`", 1)[0]
    self.assertNotIn("publication", inventory)
    self.assertNotIn("Run-scoped publication records", readme)
    self.assertNotIn("write-once manifest", readme)
    self.assertIn("[CONTRIBUTING.md](CONTRIBUTING.md)", readme)
    self.assertNotIn("docs/acceptance/issue-74-offline-migration-map.md", readme)
    self.assertNotIn("current manifest-backed Issue #74 publication evidence and qualification scope", readme)
    self.assertIn(
        "For any future explicitly published release candidate, the owner-approved manual policy is to "
        "check named consumers and pinned digests every 3 days, then retire an unconsumed candidate by day 7 "
        "only after confirming no consumer references it. Active consumers require a named, time-bounded exception; "
        "this remote policy is not a registry-enforced TTL and is outside the Issue #74 local-only candidate.",
        readme)
    self.assertIn("Wallet evidence is synthetic-adapter-only and no live wallet qualification has passed.", contributing)
    self.assertIn(
        "The later live lifecycle attempt, recorded in `docs/acceptance/issue-74-offline-migration-map.md`, "
        "executed publish with target image-manifest readback, then deploy and configure; readiness failed at RP issuer discovery "
        "and teardown was verified absent. This does not establish wallet qualification or Issue #73 Criterion 3 acceptance.",
        contributing)
    self.assertIn("--allow-live` is the operator's explicit per-invocation authorization", contributing)
    self.assertIn("not another approval gate", contributing)
    self.assertIn("and Registry promotion remain gated", contributing)

  def test_public_publish_transfers_both_bound_images_and_persists_verified_readback(self):
    bundle = cli.read_build_bundle(cli.read_run(self.run_id))
    intent, target, intent_sha256 = cli.publish_target_and_intent(
        cli.read_run(self.run_id), self.config)
    calls = []
    def fake_transfer(actual_target, image_id, target_ref, **bindings):
      calls.append((actual_target, image_id, target_ref, bindings))
      component = "rp-fixture" if target_ref.endswith("-rp-fixture") else "provider"
      record = {"component": component, "document_type": "decent-keycloak-publish-reference",
          "image_id": image_id, "intent_sha256": intent_sha256, "run_id": self.run_id,
          "scope": "local-only", "target": {"tailscale_node_id": intent["target"]["tailscale_node_id"],
              "dns_name": intent["target"]["dns_name"],
              "ip_address": intent["target"]["ip_address"],
              "os_account": intent["target"]["os_account"]}, "target_ref": target_ref, "version": 1}
      return {"ok": True, "image_id": image_id,
          "manifest": f"{self.run_id}-{component}.json", "manifest_record": record}
    with (patch.object(cli, "transfer_publish_image", side_effect=fake_transfer),
          redirect_stdout(io.StringIO()) as output, redirect_stderr(self.stderr)):
      result = self._publish("--allow-live")
    self.assertEqual(0, result, self.stderr.getvalue())
    self.assertEqual("", self.stderr.getvalue())
    self.assertIn("publish verified", output.getvalue())
    self.assertEqual(target, calls[0][0])
    self.assertEqual([bundle["records"][name]["image_id"] for name in ("provider", "rp-fixture")],
        [call[1] for call in calls])
    for call, component in zip(calls, ("provider", "rp-fixture")):
      self.assertEqual(f"decent-keycloak:publish-{self.run_id}-{component}", call[2])
      self.assertEqual({"intent_sha256": intent_sha256,
          "target_dns": intent["target"]["dns_name"],
          "target_user": intent["target"]["os_account"],
          "target_node_id": intent["target"]["tailscale_node_id"],
          "target_ip": intent["target"]["ip_address"], "scope": intent["scope"]}, call[3])
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    receipt = json.loads((run_dir / "publish-attempt.json").read_bytes())
    self.assertEqual(self.run_id, receipt["run_id"])
    self.assertEqual(intent_sha256, receipt["intent_sha256"])
    self.assertEqual(intent["target"], receipt["target"])
    self.assertEqual(["verified", "verified"], [receipt["images"][name]["status"]
        for name in ("provider", "rp-fixture")])
    self.assertEqual(calls[0][2], receipt["images"]["provider"]["target_ref"])
    self.assertEqual(calls[1][2], receipt["images"]["rp-fixture"]["target_ref"])
    self.assertEqual(intent["target"], receipt["images"]["provider"]["readback"]["manifest_record"]["target"])
    self.assertEqual(intent["target"], receipt["images"]["rp-fixture"]["readback"]["manifest_record"]["target"])
    self.assertEqual(0o600, (run_dir / "publish-attempt.json").stat().st_mode & 0o777)
    no_transfer = []
    with (patch.object(cli, "transfer_publish_image",
                       side_effect=lambda *args, **kwargs: no_transfer.append(args)),
          redirect_stdout(io.StringIO()) as resumed_output, redirect_stderr(self.stderr)):
      resumed = self._publish("--allow-live")
    self.assertEqual(0, resumed, self.stderr.getvalue())
    self.assertEqual([], no_transfer)
    self.assertEqual(
        "previously transferred; recorded target manifest readbacks match this run; no transfer or fresh target check performed\n",
        resumed_output.getvalue())

  def test_public_v6_publish_transfers_the_intent_pinned_caddy_image(self):
    assert self.run_id is not None
    state = cli.read_run(self.run_id)
    intent, target, intent_sha256 = cli.publish_target_and_intent(state, self.config)
    intent.update(schema_version=6, caddy_image_id="sha256:" + "3" * 64)
    calls = []

    def fake_transfer(actual_target, image_id, target_ref, **bindings):
      calls.append((actual_target, image_id, target_ref, bindings))
      component = next(name for name in ("provider", "rp-fixture", "caddy")
                       if target_ref.endswith("-" + name))
      record = {"component": component,
          "document_type": "decent-keycloak-publish-reference", "image_id": image_id,
          "intent_sha256": intent_sha256, "run_id": self.run_id,
          "scope": "local-only", "target": {field: intent["target"][field]
              for field in ("tailscale_node_id", "dns_name", "ip_address", "os_account")},
          "target_ref": target_ref, "version": 1}
      return {"ok": True, "image_id": image_id,
          "manifest": f"{self.run_id}-{component}.json", "manifest_record": record}

    with (patch.object(cli, "publish_target_and_intent",
                       return_value=(intent, target, intent_sha256)),
          patch.object(cli, "validate_persisted_full_intent"),
          patch.object(cli, "transfer_publish_image", side_effect=fake_transfer),
          redirect_stdout(io.StringIO()), redirect_stderr(self.stderr)):
      result = self._publish("--allow-live")
    self.assertEqual(0, result, self.stderr.getvalue())
    self.assertEqual(["provider", "rp-fixture", "caddy"],
        [next(name for name in ("provider", "rp-fixture", "caddy")
              if call[2].endswith("-" + name)) for call in calls])
    self.assertEqual(intent["caddy_image_id"], calls[-1][1])
    self.assertEqual(f"decent-keycloak:publish-{self.run_id}-caddy", calls[-1][2])
    attempt = json.loads((self.root / "target/keycloakctl/runs" / self.run_id /
        "publish-attempt.json").read_bytes())
    self.assertEqual("verified", attempt["images"]["caddy"]["status"])
    self.assertEqual(intent["caddy_image_id"], attempt["images"]["caddy"]["readback"]["image_id"])

  def test_public_v7_publish_transfers_intent_pinned_caddy_image_without_helper_digest(self):
    assert self.run_id is not None
    state = cli.read_run(self.run_id)
    intent, target, intent_sha256 = cli.publish_target_and_intent(state, self.config)
    intent.update(schema_version=7, caddy_image_id="sha256:" + "3" * 64)
    intent.pop("helper_jar_sha256", None)
    calls = []

    def fake_transfer(actual_target, image_id, target_ref, **bindings):
      calls.append((actual_target, image_id, target_ref, bindings))
      component = next(name for name in ("provider", "rp-fixture", "caddy")
                       if target_ref.endswith("-" + name))
      record = {"component": component,
          "document_type": "decent-keycloak-publish-reference", "image_id": image_id,
          "intent_sha256": intent_sha256, "run_id": self.run_id,
          "scope": "local-only", "target": {field: intent["target"][field]
              for field in ("tailscale_node_id", "dns_name", "ip_address", "os_account")},
          "target_ref": target_ref, "version": 1}
      return {"ok": True, "image_id": image_id,
          "manifest": f"{self.run_id}-{component}.json", "manifest_record": record}

    with (patch.object(cli, "publish_target_and_intent",
                       return_value=(intent, target, intent_sha256)),
          patch.object(cli, "validate_persisted_full_intent"),
          patch.object(cli, "transfer_publish_image", side_effect=fake_transfer),
          redirect_stdout(io.StringIO()), redirect_stderr(self.stderr)):
      result = self._publish("--allow-live")
    self.assertEqual(0, result, self.stderr.getvalue())
    self.assertEqual(["provider", "rp-fixture", "caddy"],
        [next(name for name in ("provider", "rp-fixture", "caddy")
              if call[2].endswith("-" + name)) for call in calls])
    self.assertEqual(intent["caddy_image_id"], calls[-1][1])
    attempt = json.loads((self.root / "target/keycloakctl/runs" / self.run_id /
        "publish-attempt.json").read_bytes())
    self.assertEqual("verified", attempt["images"]["caddy"]["status"])
    self.assertEqual(intent["caddy_image_id"], attempt["images"]["caddy"]["readback"]["image_id"])

  def test_public_publish_rejects_manifest_for_wrong_target_node(self):
    assert self.run_id is not None
    intent, _target, intent_sha256 = cli.publish_target_and_intent(
        cli.read_run(self.run_id), self.config)
    calls = []
    def wrong_node_readback(_target, image_id, target_ref, **_bindings):
      calls.append(target_ref)
      component = "rp-fixture" if target_ref.endswith("-rp-fixture") else "provider"
      record = {"component": component, "document_type": "decent-keycloak-publish-reference",
          "image_id": image_id, "intent_sha256": intent_sha256, "run_id": self.run_id,
          "scope": "local-only", "target": {"tailscale_node_id": "different-node",
              "dns_name": intent["target"]["dns_name"],
              "os_account": intent["target"]["os_account"]},
          "target_ref": target_ref, "version": 1}
      return {"ok": True, "image_id": image_id,
          "manifest": f"{self.run_id}-{component}.json", "manifest_record": record}
    with (patch.object(cli, "transfer_publish_image", side_effect=wrong_node_readback),
          redirect_stdout(io.StringIO()), redirect_stderr(self.stderr)):
      result = self._publish("--allow-live")
    self.assertEqual(2, result)
    self.assertIn("target readback conflict", self.stderr.getvalue())
    self.assertEqual([f"decent-keycloak:publish-{self.run_id}-provider"], calls)
    attempt = json.loads((self.root / "target/keycloakctl/runs" / self.run_id /
        "publish-attempt.json").read_bytes())
    self.assertEqual("attempted", attempt["images"]["provider"]["status"])

  def test_public_publish_persists_transport_auth_expiry_without_raw_diagnostic(self):
    assert self.run_id is not None
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    intent, _target, _intent_sha256 = cli.publish_target_and_intent(
        cli.read_run(self.run_id), self.config)
    status = {"Self": {"Expired": False}, "Peer": {"fixture": {
        "ID": intent["target"]["tailscale_node_id"],
        "DNSName": intent["target"]["dns_name"] + ".",
        "TailscaleIPs": [intent["target"]["ip_address"]],
        "Online": True, "Expired": True}}}
    with (patch.object(cli, "validate_persisted_full_intent"),
          patch.object(cli, "local_command", return_value=json.dumps(status)),
          patch.object(cli.subprocess, "Popen",
              side_effect=AssertionError("expired target reached archive transfer")) as spawn,
          redirect_stdout(self.stdout), redirect_stderr(self.stderr)):
      result = self._publish("--allow-live")
    self.assertEqual(2, result)
    self.assertIn("stage=ssh-transfer category=authentication-expired",
                  self.stderr.getvalue())
    spawn.assert_not_called()
    attempt_raw = (run_dir / "publish-attempt.json").read_bytes()
    attempt = json.loads(attempt_raw)
    self.assertEqual("attempted", attempt["images"]["provider"]["status"])
    self.assertEqual({"stage": "ssh-transfer", "category": "authentication-expired"},
        attempt["images"]["provider"]["diagnostic"])
    self.assertNotIn(b"Expired", attempt_raw)
    self.assertNotIn("Expired", self.stderr.getvalue())
    self.assertNotIn("tailscale ssh", self.stderr.getvalue())

  def test_failed_transfer_persists_only_bounded_publish_diagnostic(self):
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    def fail(*_args, **_kwargs):
      raise cli.PublishTransferFailure("ssh-transfer", "authentication-expired") from RuntimeError(
          "SECRET_RAW_TRANSFER_DETAIL")
    with (patch.object(cli, "transfer_publish_image", side_effect=fail),
          redirect_stdout(io.StringIO()), redirect_stderr(self.stderr)):
      result = self._publish("--allow-live")
    self.assertEqual(2, result)
    attempt_raw = (run_dir / "publish-attempt.json").read_bytes()
    attempt = json.loads(attempt_raw)
    self.assertEqual("attempted", attempt["images"]["provider"]["status"])
    self.assertEqual({"stage": "ssh-transfer", "category": "authentication-expired"},
                     attempt["images"]["provider"]["diagnostic"])
    self.assertNotIn(b"SECRET_RAW_TRANSFER_DETAIL", attempt_raw)
    self.assertNotIn("SECRET_RAW_TRANSFER_DETAIL", self.stderr.getvalue())

  def test_failed_transfer_is_durable_before_call_and_restart_blocks_replay(self):
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    calls = []
    def fail_after_durable_attempt(*args, **kwargs):
      calls.append(args[1])
      attempt = json.loads((run_dir / "publish-attempt.json").read_bytes())
      self.assertEqual("attempted", attempt["images"]["provider"]["status"])
      raise TimeoutError("uncertain synthetic transfer")
    with (patch.object(cli, "transfer_publish_image", side_effect=fail_after_durable_attempt),
          redirect_stdout(io.StringIO()), redirect_stderr(self.stderr)):
      result = self._publish("--allow-live")
    self.assertEqual(2, result)
    self.assertIn("outcome unresolved", self.stderr.getvalue())
    self.assertEqual(1, len(calls))
    attempted = json.loads((run_dir / "publish-attempt.json").read_bytes())
    self.assertEqual("attempted", attempted["images"]["provider"]["status"])
    retry_calls = []
    with (patch.object(cli, "transfer_publish_image", side_effect=lambda *a, **k: retry_calls.append(a)),
          redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors):
      retry = self._publish("--allow-live")
    self.assertEqual(2, retry)
    self.assertIn("replay is blocked", errors.getvalue())
    self.assertEqual([], retry_calls)
    self.assertEqual(attempted, json.loads((run_dir / "publish-attempt.json").read_bytes()))

  def test_verified_first_image_and_uncertain_second_image_remain_non_replayable(self):
    state = cli.read_run(self.run_id)
    intent, _target, intent_sha256 = cli.publish_target_and_intent(state, self.config)
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    calls = []
    def transfer(_target, image_id, target_ref, **_bindings):
      component = "rp-fixture" if target_ref.endswith("-rp-fixture") else "provider"
      calls.append(component)
      if component == "rp-fixture":
        raise OSError("uncertain second image transfer")
      record = {"component": component, "document_type": "decent-keycloak-publish-reference",
          "image_id": image_id, "intent_sha256": intent_sha256, "run_id": self.run_id,
          "scope": "local-only", "target": {"tailscale_node_id": intent["target"]["tailscale_node_id"],
              "dns_name": intent["target"]["dns_name"],
              "ip_address": intent["target"]["ip_address"],
              "os_account": intent["target"]["os_account"]}, "target_ref": target_ref, "version": 1}
      return {"ok": True, "image_id": image_id,
          "manifest": f"{self.run_id}-{component}.json", "manifest_record": record}
    with (patch.object(cli, "transfer_publish_image", side_effect=transfer),
          redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors):
      result = self._publish("--allow-live")
    self.assertEqual(2, result)
    self.assertEqual(["provider", "rp-fixture"], calls)
    receipt = json.loads((run_dir / "publish-attempt.json").read_bytes())
    self.assertEqual("verified", receipt["images"]["provider"]["status"])
    self.assertEqual("attempted", receipt["images"]["rp-fixture"]["status"])
    replay_calls = []
    with (patch.object(cli, "transfer_publish_image", side_effect=lambda *a, **k: replay_calls.append(a)),
          redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as replay_errors):
      retry = self._publish("--allow-live")
    self.assertEqual(2, retry)
    self.assertIn("replay is blocked", replay_errors.getvalue())
    self.assertEqual([], replay_calls)

  def test_executable_process_death_preserves_attempt_and_restart_reaches_no_helper(self):
    import os
    import subprocess
    import sys
    bin_dir = self.root.with_name(self.root.name + "-publish-bin")
    bin_dir.mkdir()
    self.addCleanup(__import__("shutil").rmtree, bin_dir, ignore_errors=True)
    call_log = self.root.with_name(self.root.name + "-publish-calls")
    self.addCleanup(lambda: call_log.unlink(missing_ok=True))
    podman = bin_dir / "podman"
    podman.write_text(f"#!{sys.executable}\nimport sys\nsys.stdout.buffer.write(b'fake image archive')\n")
    tailscale = bin_dir / "tailscale"
    tailscale.write_text(
        f"#!{sys.executable}\n"
        "import json, os, shlex, signal, sys\n"
        "if sys.argv[1:] == ['status', '--json']:\n"
        " print(json.dumps({'Peer': {'fixture': {'ID': 'node-17', 'DNSName': 'keycloak.example.net.', 'TailscaleIPs': ['192.0.2.17'], 'Online': True}}}))\n"
        " sys.exit(0)\n"
        f"log = {str(call_log)!r}\n"
        "args = shlex.split(sys.argv[3])[-10:]\n"
        "image_id, run_id, component, target_ref, intent_sha256, target_dns, target_user, scope, target_node_id, target_ip = args\n"
        "with open(log, 'a') as output: output.write(component + '\\n')\n"
        "if os.environ.get('FAKE_PUBLISH_KILL') == '1': os.kill(os.getppid(), signal.SIGKILL)\n"
        "record = {'component': component, 'document_type': 'decent-keycloak-publish-reference', 'image_id': image_id, 'intent_sha256': intent_sha256, 'run_id': run_id, 'scope': scope, 'target': {'tailscale_node_id': target_node_id, 'dns_name': target_dns, 'ip_address': target_ip, 'os_account': target_user}, 'target_ref': target_ref, 'version': 1}\n"
        "print(json.dumps({'ok': True, 'image_id': image_id, 'manifest': run_id + '-' + component + '.json', 'manifest_record': record}, sort_keys=True))\n")
    podman.chmod(0o755)
    tailscale.chmod(0o755)
    environment = dict(os.environ)
    environment["PATH"] = str(bin_dir) + os.pathsep + environment["PATH"]
    environment["PYTHONPATH"] = os.pathsep.join(path for path in sys.path if path)
    environment["FAKE_PUBLISH_KILL"] = "1"
    command = [sys.executable, str(self.root / "keycloakctl"), "publish", "--run-id",
        self.run_id, "--config", str(self.config_path), "--allow-live"]
    killed = subprocess.run(command, cwd=self.root, env=environment,
        capture_output=True, text=True, check=False)
    self.assertEqual(-9, killed.returncode, killed.stderr)
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    attempt = json.loads((run_dir / "publish-attempt.json").read_bytes())
    self.assertEqual("attempted", attempt["images"]["provider"]["status"])
    self.assertEqual(["provider"], call_log.read_text().splitlines())
    environment["FAKE_PUBLISH_KILL"] = "0"
    restarted = subprocess.run(command, cwd=self.root, env=environment,
        capture_output=True, text=True, check=False)
    self.assertEqual(2, restarted.returncode, restarted.stderr)
    self.assertIn("replay is blocked", restarted.stderr)
    self.assertEqual(["provider"], call_log.read_text().splitlines())


class AtomicReplaceOwnershipTest(unittest.TestCase):
  def test_collision_preserves_competing_temp_and_destination(self):
    with tempfile.TemporaryDirectory(prefix="publish-atomic-collision-") as tmp:
      root = Path(tmp)
      destination = root / "receipt.json"
      destination.write_bytes(b"existing destination")
      collision = root / (".receipt.json." + "a" * 32 + ".tmp")
      collision.write_bytes(b"other writer's temp")
      unrelated = root / ".receipt.json.unrelated.tmp"
      unrelated.write_bytes(b"unrelated temp")
      fd = cli.os.open(root, cli.os.O_RDONLY | getattr(cli.os, "O_DIRECTORY", 0))
      try:
        with patch.object(cli, "uuid4", return_value=type("FixedUUID", (), {"hex": "a" * 32})()):
          with self.assertRaises(FileExistsError):
            cli.replace_regular_atomic(fd, "receipt.json", b"replacement")
      finally:
        cli.os.close(fd)
      self.assertEqual(b"other writer's temp", collision.read_bytes())
      self.assertEqual(b"existing destination", destination.read_bytes())
      self.assertEqual(b"unrelated temp", unrelated.read_bytes())

  def test_interrupted_owned_temp_is_removed_without_touching_collision(self):
    with tempfile.TemporaryDirectory(prefix="publish-atomic-interrupt-") as tmp:
      root = Path(tmp)
      destination = root / "receipt.json"
      destination.write_bytes(b"existing destination")
      collision = root / (".receipt.json." + "b" * 32 + ".tmp")
      collision.write_bytes(b"other writer's temp")
      owned_temp = root / (".receipt.json." + "c" * 32 + ".tmp")
      fd = cli.os.open(root, cli.os.O_RDONLY | getattr(cli.os, "O_DIRECTORY", 0))
      real_write = cli.os.write
      calls = 0
      def partial_then_fail(target_fd, data):
        nonlocal calls
        calls += 1
        if calls == 1:
          return real_write(target_fd, data[:1])
        raise OSError("simulated interrupted temp write")
      try:
        with patch.object(cli, "uuid4", return_value=type("FixedUUID", (), {"hex": "c" * 32})()), \
             patch.object(cli.os, "write", side_effect=partial_then_fail):
          with self.assertRaisesRegex(OSError, "simulated interrupted temp write"):
            cli.replace_regular_atomic(fd, "receipt.json", b"replacement")
      finally:
        cli.os.close(fd)
      self.assertEqual(b"existing destination", destination.read_bytes())
      self.assertEqual(b"other writer's temp", collision.read_bytes())
      self.assertFalse(owned_temp.exists())
      self.assertEqual([collision.name], sorted(path.name for path in root.glob(".*.tmp")))


if __name__ == "__main__":
  unittest.main()
