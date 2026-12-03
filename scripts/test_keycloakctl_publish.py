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
    profile = ("qualification" if self._testMethodName ==
               "test_qualification_v2_seals_publish_intent_for_later_dispatch" else "readiness")
    origin = "https://keycloak.example.net:8443"
    self.config = {"version": 1, "profile": profile, "engine": "podman", "remote": {
        "public_origin": origin, "rp_public_origin": origin,
        "target_host": "ben-x260", "target_dns_name": "keycloak.example.net", "target_user": "operator"}}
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
      plan_path.write_bytes(cli.canonical_json(plan))
    self.config_path = self.root / "runtime.json"
    self.config_path.write_bytes(self.config_raw)
    import shutil
    shutil.copy2(ROOT / "keycloakctl", self.root / "keycloakctl")
    shutil.copy2(ROOT / "scripts/keycloakctl_cli.py", self.root / "scripts/keycloakctl_cli.py")
    shutil.copy2(ROOT / "scripts/keycloakctl_local_gates.py", self.root / "scripts/keycloakctl_local_gates.py")
    shutil.copy2(ROOT / "scripts/keycloakctl_source.py", self.root / "scripts/keycloakctl_source.py")
    shutil.copy2(ROOT / "scripts/issue74_deploy_plan.py", self.root / "scripts/issue74_deploy_plan.py")
    shutil.copy2(ROOT / "scripts/lifecycle.py", self.root / "scripts/lifecycle.py")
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

  def test_deploy_requires_per_invocation_authorization_before_state_or_helpers(self):
    from scripts import issue74_deploy_plan
    before = self._state_files()
    for extra in ((), ("--allow-live",),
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

  def test_public_deploy_command_records_and_reads_back_intent_only_plan_then_refuses_execution(self):
    from scripts import issue74_deploy_plan
    before = self._state_files()
    now = __import__("datetime").datetime(2027, 1, 1, 0, 30,
        tzinfo=__import__("datetime").timezone.utc)
    with (patch.object(issue74_deploy_plan, "utc_now", return_value=now),
          patch.object(cli, "transfer_publish_image", create=True,
                       side_effect=AssertionError("deploy reached transfer")),
          patch.object(cli, "perform_preflight", side_effect=AssertionError("deploy reached preflight")),
          redirect_stdout(io.StringIO()) as output, redirect_stderr(self.stderr)):
      result = cli.main(["deploy", "--run-id", self.run_id, "--config", str(self.config_path),
          "--allow-live", "--approval-ref", "audit-only", "--approval-sha256", "a" * 64])
    self.assertEqual(3, result, self.stderr.getvalue())
    self.assertIn("deploy execution withheld", self.stderr.getvalue())
    self.assertNotIn("audit-only", output.getvalue() + self.stderr.getvalue())
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    record = json.loads((run_dir / issue74_deploy_plan.FILENAME).read_bytes())
    self.assertEqual("local-intent-only", record["status"])
    self.assertEqual("keycloakctl-local-deploy-plan", record["document_type"])
    self.assertNotEqual(before, self._state_files())
    self.assertEqual(record, issue74_deploy_plan.read_plan(self.run_id,
        (run_dir / "run-intent.json").read_bytes(), self.config_raw, root=self.root, now=now))
    self.assertEqual(3, self._deploy("--allow-live", "--approval-ref", "audit-only",
        "--approval-sha256", "a" * 64))
    self.assertEqual(record, json.loads((run_dir / issue74_deploy_plan.FILENAME).read_bytes()))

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

  def test_deploy_v3_plan_is_non_expiring_but_still_refuses_execution(self):
    from scripts import issue74_deploy_plan
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    now = __import__("datetime").datetime(2030, 1, 1, 0, 0,
        tzinfo=__import__("datetime").timezone.utc)
    with (patch.object(issue74_deploy_plan, "utc_now", return_value=now),
          redirect_stdout(io.StringIO()), redirect_stderr(self.stderr)):
      result = self._deploy("--allow-live", "--approval-ref", "audit-only",
          "--approval-sha256", "a" * 64)
    self.assertEqual(3, result)
    self.assertIn("deploy execution withheld", self.stderr.getvalue())
    record = json.loads((run_dir / issue74_deploy_plan.FILENAME).read_bytes())
    self.assertEqual("local-intent-only", record["status"])
    self.assertEqual(2, len(record["resources"]))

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
                      issue74_deploy_plan.FILENAME).exists())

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

  def test_missing_or_malformed_authorization_has_zero_calls_and_no_publish_state(self):
    before = self._state_files()
    invalid_args = (
        (),
        ("--allow-live",),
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

  def test_second_image_interruption_records_partial_and_never_retries(self):
    marker = "synthetic-private-error-74"
    calls = []
    def transport(target, image_id, ref, **_context):
      calls.append((target, image_id, ref))
      if len(calls) == 2:
        raise RuntimeError(marker)
      return {"ok": True, "image_id": image_id, "manifest": ref.split("publish-", 1)[1].replace(":", "") + ".json"}
    with patch.object(cli, "transfer_publish_image", create=True, side_effect=transport), \
         redirect_stdout(io.StringIO()), redirect_stderr(self.stderr):
      result = self._publish("--allow-live", "--approval-ref", "audit-only",
          "--approval-sha256", "a" * 64)
    self.assertEqual(2, result)
    self.assertEqual(2, len(calls))
    self.assertNotIn(marker, self.stderr.getvalue())
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    receipt = json.loads((run_dir / "publish.json").read_bytes())
    self.assertEqual("partial", receipt["status"])
    self.assertEqual("verified", receipt["images"]["provider"]["status"])
    self.assertEqual("outcome_unknown", receipt["images"]["rp-fixture"]["status"])
    self.assertNotIn(marker, json.dumps(receipt))
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
      self.assertEqual(2, self._publish("--allow-live", "--approval-ref", "audit-only",
          "--approval-sha256", "a" * 64))
    self.assertEqual(2, len(calls))

  def test_progress_persistence_failure_prevents_external_transfer(self):
    calls = []
    with (
        patch.object(cli, "replace_regular_atomic", side_effect=OSError("simulated storage failure")),
        patch.object(cli, "transfer_publish_image", side_effect=lambda *args, **kwargs: calls.append(args)),
        redirect_stdout(io.StringIO()), redirect_stderr(self.stderr)):
      result = self._publish("--allow-live", "--approval-ref", "audit-only",
          "--approval-sha256", "a" * 64)
    self.assertEqual(2, result)
    self.assertIn("publish state storage unavailable", self.stderr.getvalue())
    self.assertEqual([], calls)
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    attempt = json.loads((run_dir / "publish-attempt.json").read_bytes())
    self.assertEqual("not_started", attempt["images"]["provider"]["status"])
    self.assertFalse((run_dir / "publish.json").exists())

  def test_readback_mismatch_is_sanitized_and_blocks_replay(self):
    marker = "readback-secret-74"
    calls = []
    def wrong_identity(target, image_id, ref, **_context):
      calls.append((target, image_id, ref))
      return {"ok": True, "image_id": "sha256:" + "f" * 64, "target_ref": ref}
    with patch.object(cli, "transfer_publish_image", create=True, side_effect=wrong_identity), \
         redirect_stdout(io.StringIO()), redirect_stderr(self.stderr):
      result = self._publish("--allow-live", "--approval-ref", marker,
          "--approval-sha256", "a" * 64)
    self.assertEqual(2, result)
    self.assertEqual(1, len(calls))
    self.assertNotIn(marker, self.stderr.getvalue())
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    receipt = json.loads((run_dir / "publish.json").read_bytes())
    self.assertEqual("partial", receipt["status"])
    self.assertNotIn(marker, (run_dir / "publish.json").read_text())
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
      self.assertEqual(2, self._publish("--allow-live", "--approval-ref", marker,
          "--approval-sha256", "a" * 64))
    self.assertEqual(1, len(calls))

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


  def test_sigkill_during_first_transfer_persists_unresolved_before_side_effect_and_never_retries(self):
    import os
    import signal
    import subprocess
    import shutil
    bin_dir = self.root.with_name(self.root.name + "-sigkill-fake-bin")
    bin_dir.mkdir()
    self.addCleanup(shutil.rmtree, bin_dir, ignore_errors=True)
    calls_dir = self.root / ".keycloakctl"
    calls_dir.mkdir(exist_ok=True)
    calls_path = calls_dir / "fake-external-calls"
    mutation_path = calls_dir / "remote-mutation-marker"
    (bin_dir / "podman").write_text(
        "#!/bin/sh\nprintf 'podman\\n' >> \"$FAKE_CALLS\"\nprintf 'fake archive'\n")
    (bin_dir / "tailscale").write_text(
        "#!/bin/sh\nprintf 'tailscale\\n' >> \"$FAKE_CALLS\"\nprintf 'side-effect-applied\\n' > \"$REMOTE_MUTATION\"\n"
        "kill -9 \"$PPID\"\nsleep 1\n")
    for tool in ("podman", "tailscale"):
      (bin_dir / tool).chmod(0o755)
    environment = dict(os.environ)
    environment["PATH"] = str(bin_dir) + os.pathsep + environment["PATH"]
    environment["PYTHONPATH"] = os.pathsep.join(path for path in sys.path if path)
    environment["FAKE_CALLS"] = str(calls_path)
    environment["REMOTE_MUTATION"] = str(mutation_path)
    command = [sys.executable, str(self.root / "keycloakctl"), "publish",
        "--run-id", self.run_id, "--config", str(self.config_path), "--allow-live",
        "--approval-ref", "audit-only", "--approval-sha256", "a" * 64]
    result = subprocess.run(command, cwd=self.root, env=environment,
        capture_output=True, text=True, check=False)
    self.assertEqual(-signal.SIGKILL, result.returncode,
        f"return={result.returncode} stderr={result.stderr!r} calls={calls_path.read_text() if calls_path.exists() else None!r} marker={mutation_path.exists()}")
    self.assertEqual("side-effect-applied\n", mutation_path.read_text())
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    attempt = json.loads((run_dir / "publish-attempt.json").read_bytes())
    self.assertEqual("attempted", attempt["images"]["provider"]["status"])
    self.assertFalse((run_dir / "publish.json").exists())
    calls_before = calls_path.read_text()
    self.assertIn("tailscale\n", calls_before)
    retry = subprocess.run(command, cwd=self.root, env=environment,
        capture_output=True, text=True, check=False)
    self.assertEqual(2, retry.returncode)
    self.assertIn("publish attempt already recorded", retry.stderr)
    self.assertEqual(calls_before, calls_path.read_text())

  def test_keycloakctl_executable_uses_fake_transport_for_both_pinned_images(self):
    import os
    import subprocess
    import shutil
    bin_dir = self.root.with_name(self.root.name + "-authorized-fake-bin")
    bin_dir.mkdir()
    self.addCleanup(shutil.rmtree, bin_dir, ignore_errors=True)
    (bin_dir / "podman").write_text(
        f"#!{sys.executable}\nimport sys\nsys.stdout.buffer.write(b'fake archive')\n")
    (bin_dir / "tailscale").write_text(
        f"#!{sys.executable}\nimport json, re, sys\n"
        "command=sys.argv[-1]; image_id=re.search(r'sha256:[0-9a-f]{64}',command).group(0); match=re.search(r'decent-keycloak:publish-([0-9a-f]{32})-(provider|rp-fixture)',command); print(json.dumps({'ok':True,'image_id':image_id,'manifest':match.group(1)+'-'+match.group(2)+'.json'},sort_keys=True))\n")
    for tool in ("podman", "tailscale"):
      (bin_dir / tool).chmod(0o755)
    environment = dict(os.environ)
    environment["PATH"] = str(bin_dir) + os.pathsep + environment["PATH"]
    environment["PYTHONPATH"] = os.pathsep.join(path for path in sys.path if path)
    command = [sys.executable, str(self.root / "keycloakctl"), "publish",
        "--run-id", self.run_id, "--config", str(self.config_path), "--allow-live",
        "--approval-ref", "audit-only", "--approval-sha256", "a" * 64]
    result = subprocess.run(command, cwd=self.root, env=environment,
        capture_output=True, text=True, check=False)
    self.assertEqual(0, result.returncode, result.stderr)
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    receipt = json.loads((run_dir / "publish.json").read_bytes())
    self.assertEqual("complete", receipt["status"])
    self.assertEqual(["sha256:" + "1" * 64, "sha256:" + "2" * 64],
        [receipt["images"][name]["image_id"] for name in ("provider", "rp-fixture")])
    self.assertNotIn("audit-only", (run_dir / "publish.json").read_text())

  def test_transport_streams_only_the_requested_id_to_tailscale_and_checks_response(self):
    image_id = "sha256:" + "1" * 64
    target = "operator@keycloak.example.net"
    run_id = "a" * 32
    ref = f"decent-keycloak:publish-{run_id}-provider"
    calls = []
    class FakeProcess:
      def __init__(self, command, **kwargs):
        self.command = command
        self.stdin = kwargs.get("stdin")
        self.stdout = io.BytesIO(b"local archive") if command[0] == "podman" else None
        self.returncode = 0
        calls.append((command, kwargs, self))
      def communicate(self, timeout=None):
        return (json.dumps({"ok": True, "image_id": image_id, "manifest": ref.split("publish-", 1)[1].replace(":", "") + ".json"}).encode(), b"")
      def wait(self, timeout=None): return 0
      def poll(self): return self.returncode
      def kill(self): self.returncode = -9
    with patch.object(cli.subprocess, "Popen", side_effect=FakeProcess):
      response = cli.transfer_publish_image(target, image_id, ref, intent_sha256="d" * 64,
          target_dns="keycloak.example.net", target_user="operator", scope="local-only")
    self.assertEqual({"ok": True, "image_id": image_id, "manifest": ref.split("publish-", 1)[1].replace(":", "") + ".json"}, response)
    self.assertEqual(["podman", "save", "--format", "oci-archive", image_id], calls[0][0])
    self.assertEqual(["tailscale", "ssh", target], calls[1][0][:3])
    self.assertIn(image_id, calls[1][0][3])
    self.assertIn(ref, calls[1][0][3])
    self.assertIn("provider", calls[1][0][3])
    remote_args = cli.shlex.split(calls[1][0][3])
    self.assertEqual([image_id, run_id, "provider", ref, "d" * 64, "keycloak.example.net", "operator", "local-only"], remote_args[-8:])
    self.assertFalse(any(command[:2] == ["podman", "tag"] for command, _kwargs, _proc in calls))
    self.assertIs(calls[0][2].stdout, calls[1][1]["stdin"])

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
          "args = shlex.split(sys.argv[3])[-8:]\n"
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
          "print(json.dumps({'ok': True, 'image_id': image_id, 'manifest': run_id + '-' + component + '.json'}, sort_keys=True))\n")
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
      with patch.dict(os.environ, env):
        response = cli.transfer_publish_image("operator@target.example", image_id,
            target_ref, intent_sha256="d" * 64, target_dns="target.example",
            target_user="operator", scope="local-only")
      self.assertEqual({"ok": True, "image_id": image_id,
          "manifest": f"{run_id}-{component}.json"}, response)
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

  def _run_remote_manifest_helper(self, root, *, race_writer=None, use_xdg=True):
    import types
    image_id = "sha256:" + "1" * 64
    run_id = "a" * 32
    component = "provider"
    ref = f"decent-keycloak:publish-{run_id}-{component}"
    commands = []
    def fake_run(command, **_kwargs):
      commands.append(command)
      if command == ["podman", "load"]:
        return types.SimpleNamespace(returncode=0, stdout=b"")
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
             "d" * 64, "target.example", "operator", "local-only"]), \
         redirect_stdout(output):
      try:
        exec(compile(helper, "<publish-remote-helper>", "exec"), {})
        code = 0
      except SystemExit as exited:
        code = exited.code
    base = root / "xdg" if use_xdg else root / "home/.local/share"
    return code, json.loads(output.getvalue()), base / "decent-keycloak/publish-manifests" / f"{run_id}-{component}.json", commands

  def test_remote_manifest_binds_exact_validated_intent_and_target_scope(self):
    with tempfile.TemporaryDirectory(prefix="publish-manifest-binding-") as tmp:
      code, result, path, _ = self._run_remote_manifest_helper(Path(tmp))
      self.assertEqual(0, code)
      record = json.loads(path.read_bytes())
      self.assertEqual({"component", "document_type", "image_id", "intent_sha256",
          "run_id", "scope", "target", "target_ref", "version"}, set(record))
      self.assertEqual("d" * 64, record["intent_sha256"])
      self.assertEqual({"dns_name": "target.example", "os_account": "operator"}, record["target"])
      self.assertEqual("local-only", record["scope"])
      self.assertEqual("a" * 32, record["run_id"])
      self.assertEqual("provider", record["component"])
      self.assertEqual("decent-keycloak:publish-" + "a" * 32 + "-provider", record["target_ref"])
      self.assertEqual("sha256:" + "1" * 64, record["image_id"])
      self.assertEqual("a" * 32 + "-provider.json", result["manifest"])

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
      self.assertEqual({"ok": False, "category": "image_transfer_failed"}, result)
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
      self.assertEqual({"ok": False, "category": "image_transfer_failed"}, result)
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
          "scope": "local-only", "target": {"dns_name": "target.example", "os_account": "operator"},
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
    for claim in ("fake-tested", "owner approval", "no real transfer"):
      self.assertIn(claim, contributing)
    self.assertIn("and Registry promotion remain gated", contributing)

  def test_publish_dispatch_transfers_both_exact_intent_pinned_images(self):
    calls = []
    with patch.object(cli, "transfer_publish_image", create=True, side_effect=lambda target, image_id, ref, **context: calls.append(
        (target, image_id, ref, context)) or {"ok": True, "image_id": image_id, "manifest": ref.split("publish-", 1)[1].replace(":", "") + ".json"}), \
         redirect_stdout(io.StringIO()), redirect_stderr(self.stderr):
      result = self._publish("--allow-live", "--approval-ref", "audit-record",
          "--approval-sha256", "a" * 64)
    self.assertEqual(0, result, self.stderr.getvalue())
    self.assertEqual(2, len(calls))
    self.assertEqual(["sha256:" + "1" * 64, "sha256:" + "2" * 64], [item[1] for item in calls])
    self.assertEqual(["operator@keycloak.example.net"] * 2, [item[0] for item in calls])
    intent_raw = (self.root / "target/keycloakctl/runs" / self.run_id / "run-intent.json").read_bytes()
    self.assertTrue(all(item[3] == {"intent_sha256": sha256(intent_raw).hexdigest(),
        "target_dns": "keycloak.example.net", "target_user": "operator", "scope": "local-only"}
        for item in calls))
    expected_refs = [f"decent-keycloak:publish-{self.run_id}-provider",
                     f"decent-keycloak:publish-{self.run_id}-rp-fixture"]
    self.assertEqual(expected_refs, [item[2] for item in calls])
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    receipt = json.loads((run_dir / "publish.json").read_bytes())
    self.assertEqual("complete", receipt["status"])
    self.assertEqual({"provider", "rp-fixture"}, set(receipt["images"]))
    self.assertTrue(all(item["status"] == "verified" for item in receipt["images"].values()))
    self.assertNotIn("audit-record", (run_dir / "publish.json").read_text())
    self.assertEqual(2, self._publish("--allow-live", "--approval-ref", "audit-record",
        "--approval-sha256", "a" * 64))
    self.assertEqual(2, len(calls))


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
