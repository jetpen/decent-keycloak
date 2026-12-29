"""Offline tests for the narrowly scoped Issue #74 bootstrap-secret handoff."""

import json
import subprocess
import unittest
from unittest import mock

from scripts import keycloakctl_bootstrap_secret as handoff


class FakeTarget:
  def __init__(self, *, existing=None, bootstrap_status=0, corrupt_readback=False):
    self.secrets = {} if existing is None else {existing["name"]: existing}
    self.bootstrap_status = bootstrap_status
    self.corrupt_readback = corrupt_readback
    self.events = []
    self.output = []

  def inspect_secret(self, name):
    self.events.append(("inspect", name))
    secret = self.secrets.get(name)
    if secret is None:
      return None
    result = dict(secret)
    if self.corrupt_readback and len([e for e in self.events if e[0] == "inspect"]) > 1:
      result["labels"] = {"io.decent.lifecycle.run-id": "other"}
    return result

  def create_secret(self, name, *, stdin, labels):
    self.events.append(("create", name, labels))
    self.secrets[name] = {"name": name, "labels": dict(labels)}
    self.submitted = stdin
    return 0

  def run_bootstrap_helper(self, *, argv):
    self.events.append(("helper", tuple(argv)))
    self.output.append("bootstrap completed")
    return self.bootstrap_status


class BootstrapSecretHandoffTests(unittest.TestCase):
  RUN_ID = "a" * 32
  IMAGE = handoff.PINNED_KEYCLOAK_IMAGE

  SECRET = "bootstrap-secret-value"

  def invoke(self, target):
    with mock.patch.object(handoff.secrets, "token_urlsafe", return_value=self.SECRET) as generate:
      result = handoff.bootstrap_admin(target, run_id=self.RUN_ID, image=self.IMAGE,
          data_volume="issue74-keycloak-data-" + self.RUN_ID)
    return result, generate

  def test_handoff_creates_target_secret_from_stdin_and_scopes_env_to_helper(self):
    target = FakeTarget()
    result, generate = self.invoke(target)
    self.assertEqual({"ok": True,
                      "secret_ref": {"kind": "podman-secret",
                                     "name": handoff.secret_name(self.RUN_ID)},
                      "secret_retained": True}, result)
    generate.assert_called_once_with(36)
    self.assertEqual(self.SECRET.encode(), target.submitted)
    name = handoff.secret_name(self.RUN_ID)
    self.assertIn(name, target.secrets)
    self.assertNotIn(self.SECRET, repr(result))
    helper = next(event for event in target.events if event[0] == "helper")
    argv = helper[1]
    self.assertIn(self.IMAGE, argv)
    self.assertIn("--secret", argv)
    secret_mount = argv[argv.index("--secret") + 1]
    self.assertIn(name, secret_mount)
    self.assertIn("type=mount", secret_mount)
    self.assertIn("mode=0400", secret_mount)
    self.assertIn("--rm", argv)
    script = argv[-1]
    self.assertIn("/run/secrets/" + name, script)
    self.assertIn("KEYCLOAKCTL_BOOTSTRAP_ADMIN_SECRET", script)
    self.assertIn("keycloakctl-bootstrap-admin-" + self.RUN_ID, script)
    self.assertIn("--client-secret:env=KEYCLOAKCTL_BOOTSTRAP_ADMIN_SECRET", script)
    self.assertIn("bootstrap-admin service --optimized", script)
    self.assertNotIn(self.SECRET, repr(target.events))
    self.assertNotIn(self.SECRET, repr(target.output))
    self.assertNotIn("--env", argv)
    self.assertNotIn("python3", argv)
    self.assertEqual(["inspect", "create", "inspect", "helper"],
        [event[0] for event in target.events])
    self.assertEqual({name: {"name": name,
        "labels": {handoff.LABEL_RUN: self.RUN_ID,
            handoff.LABEL_PURPOSE: "bootstrap-admin"}}}, target.secrets)

  def test_missing_secret_readback_after_create_retains_secret_and_skips_helper(self):
    class NoReadback(FakeTarget):
      def inspect_secret(self, name):
        result = super().inspect_secret(name)
        return None if len([e for e in self.events if e[0] == "inspect"]) == 2 else result
    target = NoReadback()
    with self.assertRaisesRegex(handoff.HandoffError, "secret_readback_failed"):
      self.invoke(target)
    self.assertIn(handoff.secret_name(self.RUN_ID), target.secrets)
    self.assertFalse(any(event[0] == "helper" for event in target.events))
    self.assertFalse(any(event[0] == "remove" for event in target.events))

  def test_preexisting_secret_conflict_fails_before_generation_or_create(self):
    target = FakeTarget(existing={"name": handoff.secret_name(self.RUN_ID), "labels": {}})
    with mock.patch.object(handoff.secrets, "token_urlsafe") as generate:
      with self.assertRaisesRegex(handoff.HandoffError, "secret_name_conflict"):
        handoff.bootstrap_admin(target, run_id=self.RUN_ID, image=self.IMAGE,
            data_volume="issue74-keycloak-data-" + self.RUN_ID)
    generate.assert_not_called()
    self.assertEqual(["inspect"], [event[0] for event in target.events])

  def test_bootstrap_failure_retains_owned_secret_without_exposing_value(self):
    target = FakeTarget(bootstrap_status=17)
    with self.assertRaisesRegex(handoff.HandoffError, "bootstrap_helper_failed") as error:
      self.invoke(target)
    self.assertIn(handoff.secret_name(self.RUN_ID), target.secrets)
    self.assertEqual(self.SECRET.encode(), target.submitted)
    self.assertNotIn("bootstrap-secret-value", str(error.exception))
    self.assertNotIn("bootstrap-secret-value", repr(target.events))
    self.assertFalse(any(event[0] == "remove" for event in target.events))

  def test_mismatched_create_readback_retains_secret_and_skips_helper(self):
    target = FakeTarget(corrupt_readback=True)
    with self.assertRaisesRegex(handoff.HandoffError, "secret_readback_failed"):
      self.invoke(target)
    self.assertIn(handoff.secret_name(self.RUN_ID), target.secrets)
    self.assertFalse(any(event[0] == "helper" for event in target.events))
    self.assertFalse(any(event[0] == "remove" for event in target.events))

  def test_podman_adapter_submits_only_secret_name_on_argv_and_value_on_stdin(self):
    calls = []
    def runner(args, **kwargs):
      calls.append((args, kwargs))
      return subprocess.CompletedProcess(args, 0, "", "")
    adapter = handoff.TargetPodmanAdapter(run=runner)
    value = "credential-must-not-enter-argv"
    status = adapter.create_secret("run-secret", stdin=value.encode(),
        labels={handoff.LABEL_RUN: self.RUN_ID})
    self.assertEqual(0, status)
    args, kwargs = calls[0]
    self.assertEqual(["podman", "secret", "create", "--label",
        handoff.LABEL_RUN + "=" + self.RUN_ID, "run-secret", "-"], args)
    self.assertEqual(value.encode(), kwargs["input"])
    self.assertNotIn(value, repr(args))
    self.assertNotIn("--env", args)

  def test_podman_inspection_error_is_not_misclassified_as_absence(self):
    def runner(args, **_kwargs):
      return subprocess.CompletedProcess(args, 125, "", "permission denied")
    adapter = handoff.TargetPodmanAdapter(run=runner)
    with self.assertRaisesRegex(handoff.HandoffError, "secret_presence_check_failed"):
      adapter.inspect_secret("run-secret")

  def test_podman_inspect_uses_documented_default_json_array_and_spec_fields(self):
    name = handoff.secret_name(self.RUN_ID)
    labels = {handoff.LABEL_RUN: self.RUN_ID, handoff.LABEL_PURPOSE: "bootstrap-admin"}
    calls = []
    def runner(args, **kwargs):
      calls.append(args)
      if args[:3] == ["podman", "secret", "exists"]:
        return subprocess.CompletedProcess(args, 0, "", "")
      return subprocess.CompletedProcess(args, 0,
          '[{"Spec":{"Name":"' + name + '","Labels":' +
          json.dumps(labels) + '}}]', "")
    adapter = handoff.TargetPodmanAdapter(run=runner)
    self.assertEqual({"name": name, "labels": labels}, adapter.inspect_secret(name))
    self.assertEqual(["podman", "secret", "inspect", name], calls[1])

  def test_podman_secret_exists_uses_documented_absent_status_and_fails_closed_otherwise(self):
    def absent(args, **_kwargs):
      return subprocess.CompletedProcess(args, 1, "", "")
    adapter = handoff.TargetPodmanAdapter(run=absent)
    self.assertIsNone(adapter.inspect_secret("run-secret"))
    def unavailable(args, **_kwargs):
      return subprocess.CompletedProcess(args, 125, "", "engine unavailable")
    with self.assertRaisesRegex(handoff.HandoffError, "secret_presence_check_failed"):
      handoff.TargetPodmanAdapter(run=unavailable).inspect_secret("run-secret")

  def test_podman_inspection_malformed_json_fails_closed(self):
    def runner(args, **_kwargs):
      if args[:3] == ["podman", "secret", "exists"]:
        return subprocess.CompletedProcess(args, 0, "", "")
      return subprocess.CompletedProcess(args, 0, "{}", "")
    with self.assertRaisesRegex(handoff.HandoffError, "secret_inspection_invalid"):
      handoff.TargetPodmanAdapter(run=runner).inspect_secret("run-secret")

  def test_helper_payload_is_valid_bash_and_uses_pinned_image_entrypoint(self):
    name = handoff.secret_name(self.RUN_ID)
    volume = "issue74-keycloak-data-" + self.RUN_ID
    argv = handoff.bootstrap_helper_argv(
        image=self.IMAGE, name=name, run_id=self.RUN_ID, data_volume=volume)
    result = subprocess.run(["/bin/bash", "-n", "-c", argv[-1]],
        text=True, capture_output=True, check=False)
    self.assertEqual(0, result.returncode, result.stderr)
    self.assertEqual("/bin/bash", argv[argv.index("--entrypoint") + 1])
    self.assertIn("type=mount", argv[argv.index("--secret") + 1])
    self.assertIn("mode=0400", argv[argv.index("--secret") + 1])
    self.assertEqual(
        ["--volume", volume + ":/opt/keycloak/data:Z,U"],
        argv[argv.index("--volume"):argv.index("--volume") + 2])

  def test_non_pinned_keycloak_image_is_rejected_before_target_access(self):
    target = FakeTarget()
    with self.assertRaisesRegex(handoff.HandoffError, "pinned_keycloak_image_required"):
      handoff.bootstrap_admin(target, run_id=self.RUN_ID,
          image="quay.io/keycloak/keycloak@sha256:" + "b" * 64,
          data_volume="issue74-keycloak-data-" + self.RUN_ID)
    self.assertEqual([], target.events)

  def test_secret_value_is_never_in_argv_or_persistent_environment(self):
    target = FakeTarget()
    self.invoke(target)
    helper = next(event for event in target.events if event[0] == "helper")
    self.assertNotIn("bootstrap-secret-value", repr(helper[1]))
    self.assertIn("export KEYCLOAKCTL_BOOTSTRAP_ADMIN_SECRET", helper[1][-1])
    self.assertNotIn("--env", helper[1])
    self.assertNotIn("KC_BOOTSTRAP_ADMIN_PASSWORD", helper[1][-1])


if __name__ == "__main__":
  unittest.main()
