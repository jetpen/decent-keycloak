"""Offline tests for the narrowly scoped Issue #74 bootstrap-secret handoff."""

import subprocess
import unittest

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
    if self.corrupt_readback and len([e for e in self.events if e[0] == "inspect"]) > 2:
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

  def remove_secret(self, name):
    self.events.append(("remove", name))
    self.secrets.pop(name, None)
    return 0


class BootstrapSecretHandoffTests(unittest.TestCase):
  RUN_ID = "a" * 32
  IMAGE = handoff.PINNED_KEYCLOAK_IMAGE

  def invoke(self, target):
    return handoff.bootstrap_admin(target, run_id=self.RUN_ID, image=self.IMAGE,
        secret_value="bootstrap-secret-value")

  def test_handoff_creates_target_secret_from_stdin_and_scopes_env_to_helper(self):
    target = FakeTarget()
    result = self.invoke(target)
    self.assertTrue(result["ok"])
    self.assertEqual("bootstrap-secret-value", target.submitted.decode().rstrip("\n"))
    helper = next(event for event in target.events if event[0] == "helper")
    argv = helper[1]
    self.assertIn(self.IMAGE, argv)
    self.assertIn("--secret", argv)
    secret_mount = argv[argv.index("--secret") + 1]
    self.assertIn(handoff.secret_name(self.RUN_ID), secret_mount)
    self.assertIn("mode=0400", secret_mount)
    self.assertIn("--rm", argv)
    self.assertIn("--client-secret:env=KEYCLOAKCTL_BOOTSTRAP_ADMIN_SECRET", argv[-1])
    self.assertNotIn("bootstrap-secret-value", repr(target.events))
    self.assertEqual(["inspect", "create", "inspect", "helper", "inspect", "remove", "inspect"],
        [event[0] for event in target.events])
    self.assertEqual({}, target.secrets)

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

  def test_preexisting_secret_conflict_fails_before_create(self):
    target = FakeTarget(existing={"name": handoff.secret_name(self.RUN_ID), "labels": {}})
    with self.assertRaisesRegex(handoff.HandoffError, "secret_name_conflict"):
      self.invoke(target)
    self.assertEqual(["inspect"], [event[0] for event in target.events])

  def test_bootstrap_failure_retains_owned_secret_without_exposing_value(self):
    target = FakeTarget(bootstrap_status=17)
    with self.assertRaisesRegex(handoff.HandoffError, "bootstrap_helper_failed") as error:
      self.invoke(target)
    self.assertIn(handoff.secret_name(self.RUN_ID), target.secrets)
    self.assertNotIn("bootstrap-secret-value", str(error.exception))
    self.assertNotIn("bootstrap-secret-value", repr(target.events))
    self.assertFalse(any(event[0] == "remove" for event in target.events))

  def test_cleanup_requires_exact_ownership_readback_before_removing(self):
    target = FakeTarget(corrupt_readback=True)
    with self.assertRaisesRegex(handoff.HandoffError, "secret_cleanup_ownership_mismatch"):
      self.invoke(target)
    self.assertIn(handoff.secret_name(self.RUN_ID), target.secrets)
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
    with self.assertRaisesRegex(handoff.HandoffError, "secret_inspection_failed"):
      adapter.inspect_secret("run-secret")

  def test_non_pinned_keycloak_image_is_rejected_before_target_access(self):
    target = FakeTarget()
    with self.assertRaisesRegex(handoff.HandoffError, "pinned_keycloak_image_required"):
      handoff.bootstrap_admin(target, run_id=self.RUN_ID,
          image="quay.io/keycloak/keycloak@sha256:" + "b" * 64,
          secret_value="unused")
    self.assertEqual([], target.events)

  def test_secret_value_is_never_in_argv_or_persistent_environment(self):
    target = FakeTarget()
    self.invoke(target)
    helper = next(event for event in target.events if event[0] == "helper")
    self.assertNotIn("bootstrap-secret-value", repr(helper[1]))
    self.assertIn("env['KEYCLOAKCTL_BOOTSTRAP_ADMIN_SECRET'] = secret", helper[1][-1])
    self.assertNotIn("--env", helper[1])
    self.assertNotIn("KC_BOOTSTRAP_ADMIN_PASSWORD", helper[1][-1])


if __name__ == "__main__":
  unittest.main()
