"""Public offline tests for sealed run-intent image publication."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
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
        "test_target_ref_created_during_load_is_not_overwritten",
        "test_contributor_docs_describe_limited_publish_scope",
    ):
      return
    self.root_tmp = tempfile.TemporaryDirectory(prefix="keycloakctl-publish-")
    self.root = Path(self.root_tmp.name)
    self.root_patch = patch.object(cli, "ROOT", self.root)
    self.root_patch.start()
    self.addCleanup(self.root_patch.stop)
    self.helper = keycloakctl_tests.FullLocalOnlyTest()
    self.helper.setUp()
    self.addCleanup(self.helper.doCleanups)
    self.addCleanup(self.root_tmp.cleanup)
    self.config, self.config_raw, self.baseline, self.projection = \
        self.helper._full_artifact_fixture(self.root,
            config_raw=cli.canonical_json({"version": 1, "profile": "readiness", "engine": "podman"}),
            profile="readiness")
    self.config_path = self.root / "runtime.json"
    self.config_path.write_bytes(self.config_raw)
    import shutil
    shutil.copy2(ROOT / "keycloakctl", self.root / "keycloakctl")
    shutil.copy2(ROOT / "scripts/keycloakctl_cli.py", self.root / "scripts/keycloakctl_cli.py")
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
      receipt = {"version": 2, "run_id": state["run_id"], "status": "complete",
          "build_sha256": bundle["digest"], "test_source_sha256": "a" * 64,
          "config_sha256": state["config_sha256"],
          "provider_image_id": bundle["records"]["provider"]["image_id"],
          "steps": [{"name": name, "status": "pass"} for name in cli.TEST_STEPS]}
      with cli.open_directory(("target", "keycloakctl", "runs", state["run_id"])) as directory:
        cli.write_exclusive(directory, "test.json", cli.canonical_json(receipt))
    with patch.object(cli, "perform_local_preflight"), patch.object(cli, "perform_build", side_effect=fake_build), \
         patch.object(cli, "perform_test", side_effect=fake_test), \
         redirect_stdout(self.stdout), redirect_stderr(self.stderr):
      result = cli.main(["full", "--profile", "readiness", "--new-run", "--config", str(self.config_path),
          "--baseline", str(self.baseline), "--projection", str(self.projection), "--run-plan",
          str(self.root / "target/keycloakctl-local-run-plan.json")])
    self.assertEqual(0, result, self.stderr.getvalue())
    self.run_id = self.stdout.getvalue().splitlines()[0]

  def _publish(self, *extra):
    return cli.main(["publish", "--run-id", self.run_id, "--config", str(self.config_path), *extra])

  def _state_files(self):
    run_dir = self.root / "target/keycloakctl/runs" / self.run_id
    return {path.name: path.read_bytes() for path in run_dir.iterdir() if path.is_file()}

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
    def transport(target, image_id, ref):
      calls.append((target, image_id, ref))
      if len(calls) == 2:
        raise RuntimeError(marker)
      return {"ok": True, "image_id": image_id, "target_ref": ref}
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

  def test_readback_mismatch_is_sanitized_and_blocks_replay(self):
    marker = "readback-secret-74"
    calls = []
    def wrong_identity(target, image_id, ref):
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


  def test_keycloakctl_executable_uses_fake_transport_for_both_pinned_images(self):
    import os
    import subprocess
    import shutil
    bin_dir = self.root.with_name(self.root.name + "-authorized-fake-bin")
    bin_dir.mkdir()
    self.addCleanup(shutil.rmtree, bin_dir, ignore_errors=True)
    (bin_dir / "podman").write_text(
        "#!/usr/bin/env python3\nimport sys\nsys.stdout.buffer.write(b'fake archive')\n")
    (bin_dir / "tailscale").write_text(
        "#!/usr/bin/env python3\nimport json, re, sys\n"
        "command=sys.argv[-1]; image_id=re.search(r'sha256:[0-9a-f]{64}',command).group(0); target_ref=re.search(r'decent-keycloak:publish-[0-9a-f]{32}-(?:provider|rp-fixture)',command).group(0); print(json.dumps({'ok':True,'image_id':image_id,'target_ref':target_ref},sort_keys=True))\n")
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
    ref = f"decent-keycloak:publish-{self.run_id}-provider"
    calls = []
    class FakeProcess:
      def __init__(self, command, **kwargs):
        self.command = command
        self.stdin = kwargs.get("stdin")
        self.stdout = io.BytesIO(b"local archive") if command[0] == "podman" else None
        self.returncode = 0
        calls.append((command, kwargs, self))
      def communicate(self, timeout=None):
        return (json.dumps({"ok": True, "image_id": image_id, "target_ref": ref}).encode(), b"")
      def wait(self, timeout=None): return 0
      def poll(self): return self.returncode
      def kill(self): self.returncode = -9
    with patch.object(cli.subprocess, "Popen", side_effect=FakeProcess):
      response = cli.transfer_publish_image(target, image_id, ref)
    self.assertEqual({"ok": True, "image_id": image_id, "target_ref": ref}, response)
    self.assertEqual(["podman", "save", "--format", "oci-archive", image_id], calls[0][0])
    self.assertEqual(["tailscale", "ssh", target], calls[1][0][:3])
    self.assertIn(image_id, calls[1][0][3])
    self.assertIn(ref, calls[1][0][3])
    self.assertIs(calls[0][2].stdout, calls[1][1]["stdin"])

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

  def test_target_ref_created_during_load_is_not_overwritten(self):
    import types
    image_id = "sha256:" + "1" * 64
    competing_id = "sha256:" + "9" * 64
    ref = "decent-keycloak:publish-" + "a" * 32 + "-provider"
    commands = []
    ref_id = None
    def fake_run(command, **_kwargs):
      nonlocal ref_id
      commands.append(command)
      if command == ["podman", "image", "exists", ref]:
        return types.SimpleNamespace(returncode=0 if ref_id else 1, stdout=b"")
      if command == ["podman", "image", "exists", image_id]:
        return types.SimpleNamespace(returncode=0, stdout=b"")
      if command == ["podman", "load"]:
        # Model another publisher installing the ref after our initial check.
        ref_id = competing_id
        return types.SimpleNamespace(returncode=0, stdout=b"")
      if command == ["podman", "image", "inspect", "--format", "{{.Id}}", image_id]:
        return types.SimpleNamespace(returncode=0, stdout=image_id.encode())
      if command == ["podman", "image", "inspect", "--format", "{{.Id}}", ref]:
        return types.SimpleNamespace(returncode=0, stdout=ref_id.encode())
      if command[:2] == ["podman", "tag"]:
        ref_id = image_id
        return types.SimpleNamespace(returncode=0, stdout=b"")
      raise AssertionError(command)
    fake_subprocess = types.SimpleNamespace(run=fake_run, PIPE=-1, DEVNULL=-3)
    output = io.StringIO()
    with patch.dict(sys.modules, {"subprocess": fake_subprocess}), \
         patch.object(sys, "argv", ["remote-helper", image_id, ref]), \
         redirect_stdout(output):
      with self.assertRaises(SystemExit) as exited:
        exec(compile(cli.PUBLISH_REMOTE_HELPER, "<publish-remote-helper>", "exec"), {})
    self.assertEqual(2, exited.exception.code)
    self.assertEqual(competing_id, ref_id)
    self.assertIn(["podman", "load"], commands)
    self.assertEqual(2, commands.count(["podman", "image", "exists", ref]), repr(commands))
    self.assertFalse(any(command[:2] == ["podman", "tag"] for command in commands))
    self.assertEqual({"ok": False, "category": "image_transfer_failed"}, json.loads(output.getvalue()))

  def test_contributor_docs_describe_limited_publish_scope(self):
    text = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    self.assertIn("transfer of the sealed provider and RP fixture images", text)
    self.assertIn("separate out-of-band owner approval", text)
    self.assertIn("No live operation was performed", text)
    self.assertNotIn("publication are deferred", text)

  def test_target_ref_conflict_stops_before_load_or_tag(self):
    import types
    image_id = "sha256:" + "1" * 64
    ref = f"decent-keycloak:publish-{self.run_id}-provider"
    commands = []
    def fake_run(command, **_kwargs):
      commands.append(command)
      return types.SimpleNamespace(returncode=0, stdout=b"")
    fake_subprocess = types.SimpleNamespace(run=fake_run, PIPE=-1, DEVNULL=-3)
    output = io.StringIO()
    with patch.dict(sys.modules, {"subprocess": fake_subprocess}), \
         patch.object(sys, "argv", ["remote-helper", image_id, ref]), \
         redirect_stdout(output):
      with self.assertRaises(SystemExit) as exited:
        exec(compile(cli.PUBLISH_REMOTE_HELPER, "<publish-remote-helper>", "exec"), {})
    self.assertEqual(2, exited.exception.code)
    self.assertEqual(["podman", "image", "exists", ref], commands[0])
    self.assertEqual(["podman", "image", "inspect", "--format", "{{.Id}}", ref], commands[1])
    self.assertEqual(2, len(commands))
    self.assertFalse(any(command[:2] == ["podman", "tag"] for command in commands))
    response = json.loads(output.getvalue())
    self.assertEqual({"ok": False, "category": "image_transfer_failed"}, response)

  def test_publish_dispatch_transfers_both_exact_intent_pinned_images(self):
    calls = []
    with patch.object(cli, "transfer_publish_image", create=True, side_effect=lambda target, image_id, ref: calls.append(
        (target, image_id, ref)) or {"ok": True, "image_id": image_id, "target_ref": ref}), \
         redirect_stdout(io.StringIO()), redirect_stderr(self.stderr):
      result = self._publish("--allow-live", "--approval-ref", "audit-record",
          "--approval-sha256", "a" * 64)
    self.assertEqual(0, result, self.stderr.getvalue())
    self.assertEqual(2, len(calls))
    self.assertEqual(["sha256:" + "1" * 64, "sha256:" + "2" * 64], [item[1] for item in calls])
    self.assertEqual(["operator@keycloak.example.net"] * 2, [item[0] for item in calls])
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


if __name__ == "__main__":
  unittest.main()
