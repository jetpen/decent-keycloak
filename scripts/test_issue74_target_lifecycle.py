"""Hermetic contract tests for the Issue #74 fake-only lifecycle coordinator."""
from __future__ import annotations

import copy
import hashlib
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import issue74_attempt_journal as attempt_journal
from scripts import issue74_deploy_plan
from scripts import issue74_target_lifecycle as lifecycle
from scripts import keycloakctl_cli
from scripts.test_issue74_deploy_plan import CONFIG, RUN, intent_document



def make_intent():
  intent = intent_document()
  intent.update(schema_version=5, remote_operations=["preflight", "publish", "deploy", "configure", "verify-readiness"],
                cleanup_operations=["teardown"], helper_jar_sha256="9" * 64)
  intent.pop("planned_remote_operations")
  intent["provider_image_id"] = "sha256:" + "1" * 64
  intent["rp_fixture_image_id"] = "sha256:" + "2" * 64
  intent["target"]["ip_address"] = "100.64.0.2"
  return intent


class FakeAdapter:
  def __init__(self):
    self.events = []
    self.images = {"sha256:" + "1" * 64, "sha256:" + "2" * 64}
    self.objects = {}
    self.realm = b'{"realm":"owner bytes"}\n'
    self.client = b'{"clientId":"owner bytes"}\n'
    self.secret = "UNIQUE-SECRET-MARKER"
    self.failure: str | None = None
    self.engine = "podman-rootless"
    self.mismatch: str | None = None
    self.locator_ids = {"realm": "realm-locator", "client": "client-locator"}
    self.server_ids = {"realm": "realm-server-actual", "client": "client-server-actual"}
    self.attempt = None
    self.ownership_record = None
    self.locators = {}
    self.server_resources = {}
    self.staged_configs = {}
    self.private_dir_missing = True
    self.owner_digest_mismatch = False
    self.absent_admins = set()
    self.admin_absence_verified = True
    self.stuck_removal_kind: str | None = None

  def generate_bootstrap_secret(self):
    return self.secret

  def write_ownership_record(self, record):
    self.ownership_record = copy.deepcopy(record)

  def read_ownership_record(self, run_id):
    return copy.deepcopy(self.ownership_record)

  def write_attempt_journal(self, journal, expected_digest=None):
    current_digest = (None if self.attempt is None else
                      hashlib.sha256(attempt_journal.canonical_journal(self.attempt)).hexdigest())
    if current_digest != expected_digest:
      raise RuntimeError("stale journal revision")
    self.attempt = copy.deepcopy(journal)

  def read_attempt_journal(self, run_id):
    return copy.deepcopy(self.attempt)

  def _event(self, name, *args):
    safe_args = tuple("<secret>" if value == self.secret else value for value in args)
    self.events.append((name, *safe_args))
    if self.failure == name:
      raise RuntimeError("synthetic adapter fault")

  def engine_identity(self):
    self._event("engine_identity")
    return getattr(self, "engine", "podman-rootless")

  def image_present(self, image_id):
    self._event("image_present", image_id)
    return image_id in self.images

  def create_network(self, spec):
    self._event("create_network", spec["name"])
    value = {"id": "network-exact", **copy.deepcopy(spec)}
    self.objects[("network", value["id"])] = value
    return value["id"]

  def read_network(self, resource_id):
    self._event("read_network", resource_id)
    return copy.deepcopy(self.objects.get(("network", resource_id)))

  def create_container(self, spec):
    self._event("create_container", spec["role"])
    value = dict(spec)
    value["id"] = "container-" + spec["role"]
    self.objects[("container", value["id"])] = value
    return value["id"]

  def read_container(self, resource_id):
    self._event("read_container", resource_id)
    value = copy.deepcopy(self.objects.get(("container", resource_id)))
    if value and self.mismatch == "container-image":
      value["image_id"] = "sha256:" + "f" * 64
    if value and self.mismatch == "ports":
      value["ports"] = {"admin": 9000}
    if value and self.mismatch == "labels":
      value["labels"] = {"owner": "foreign"}
    if value and self.mismatch == "network":
      value["network_id"] = "wrong-network"
    return value

  def owner_artifact_bytes(self, name, root, run_id):
    self._event("owner_artifact_bytes", name)
    return self.realm if name == "realm-source" else self.client

  def owner_artifact_sha256(self, name, root, run_id):
    self._event("owner_artifact_sha256", name)
    data = self.realm if name == "realm-source" else self.client
    if self.owner_digest_mismatch:
      return "0" * 64
    return hashlib.sha256(data).hexdigest()

  def stage_config(self, name, data, mode, directory_mode):
    self._event("stage_config", name, hashlib.sha256(data).hexdigest(), mode, directory_mode)
    self.private_dir_missing = False
    path = f"$HOME/.local/state/keycloakctl/runs/{RUN}/{name}.json"
    self.staged_configs[path] = {"bytes": data, "mode": mode, "directory_mode": directory_mode}
    return {"path": path, "sha256": hashlib.sha256(data).hexdigest(),
            "file_mode": mode, "directory_mode": directory_mode}

  def read_staged_config(self, path):
    self._event("read_staged_config", path)
    value = copy.deepcopy(self.staged_configs.get(path))
    if value and self.mismatch == "derived-config":
      value["bytes"] += b"tampered"
    return value

  def create_secret(self, secret_name, secret_value):
    self._event("create_secret", secret_name)
    self.server_resources[("podman-secret", secret_name)] = {
        "id": secret_name, "owner_run_id": RUN}
    return {"name": secret_name, "owner_run_id": RUN}

  def stage_secret_file(self, path, secret_value, mode, directory_mode):
    self._event("stage_secret_file", path, mode, directory_mode)
    self.server_resources[("temporary-secret-file", path)] = {
        "id": path, "owner_run_id": RUN, "path": path,
        "file_mode": mode, "directory_mode": directory_mode}
    return {"path": path, "file_mode": mode, "directory_mode": directory_mode}

  def bootstrap_admin(self, secret_name, root, run_id):
    self._event("bootstrap_admin", secret_name)
    self.server_resources[("temporary-admin-account", "admin-server-id")] = {
        "id": "admin-server-id", "owner_run_id": RUN}
    return {"admin_id": "admin-server-id", "secret_name": secret_name}

  def remove_private_directory(self, run_id, root):
    self._event("remove_private_directory", run_id)
    self.private_dir_missing = True

  def private_directory_absent(self, run_id, root):
    self._event("private_directory_absent", run_id)
    return self.private_dir_missing

  def remove_derived_config(self, path, digest):
    self._event("remove_derived_config", path)
    self.staged_configs.pop(path, None)

  def derived_config_absent(self, path):
    self._event("derived_config_absent", path)
    return path not in self.staged_configs

  def create_realm(self, locator, config, secret_name):
    self._event("create_realm", locator["name"])
    return self.server_ids["realm"]

  def create_client(self, locator, config, secret_name):
    self._event("create_client", locator["name"])
    return self.server_ids["client"]

  def read_server_resource(self, kind, locator):
    self._event("read_server_resource", kind, locator["name"])
    return {"id": self.server_ids[kind], "name": locator["name"],
            "marker": locator["marker"], "config_sha256": locator["config_sha256"]}

  def write_pre_create_locator(self, locator):
    self._event("write_pre_create_locator", locator["kind"])
    self.locators[locator["kind"]] = copy.deepcopy(locator)

  def read_pre_create_locator(self, kind):
    self._event("read_pre_create_locator", kind)
    return copy.deepcopy(self.locators.get(kind))

  def create_server_resource(self, kind, locator, path, secret_name):
    self._event("create_server_resource", kind)
    resource_id = self.server_ids[kind]
    self.server_resources[(kind, resource_id)] = {"id": resource_id,
        "owner_run_id": RUN, "name": locator["name"], "marker": RUN,
        "config_sha256": locator["config_sha256"]}
    return resource_id

  def read_server_resource(self, kind, locator):
    self._event("read_server_resource", kind)
    return copy.deepcopy(self.server_resources.get((kind, self.server_ids[kind])))

  def read_exact_resource(self, kind, resource_id):
    self._event("read_exact_resource", kind, resource_id)
    storage_kind = "container" if kind in ("keycloak-container", "rp-container") else kind
    value = copy.deepcopy(self.objects.get((storage_kind, resource_id))
                          or self.server_resources.get((kind, resource_id)))
    if value and kind == "temporary-admin-account" and self.mismatch == "admin":
      value["owner_run_id"] = "foreign"
    if value and storage_kind == "container" and self.mismatch == "labels":
      value["labels"] = {"io.decent.lifecycle.run-id": "foreign"}
    if value and storage_kind == "container" and self.mismatch == "ports":
      value["host_port"] = 19999
    return value

  def remove_exact_resource(self, kind, resource_id):
    self._event("remove_exact_resource", kind, resource_id)
    if kind == self.stuck_removal_kind:
      return
    storage_kind = "container" if kind in ("keycloak-container", "rp-container") else kind
    self.objects.pop((storage_kind, resource_id), None)
    self.server_resources.pop((kind, resource_id), None)
    if kind == "temporary-admin-account":
      self.absent_admins.add(resource_id)

  def admin_absent(self, resource_id):
    self._event("admin_absent", resource_id)
    return self.admin_absence_verified and resource_id in self.absent_admins


class LifecycleCoordinatorTest(unittest.TestCase):
  def setUp(self):
    self.intent = make_intent()
    self.intent_raw = json.dumps(self.intent, sort_keys=True, separators=(",", ":")).encode()
    self.plan = issue74_deploy_plan.build_plan(RUN, self.intent_raw, CONFIG)
    self.adapter = FakeAdapter()
    self.root = Path("/safe/fake-root")

  def test_deploy_pins_images_and_verifies_private_resources_before_configure(self):
    result = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    self.assertEqual("network-exact", result["network_id"])
    self.assertEqual(["image_present", "image_present"],
                     [e[0] for e in self.adapter.events if e[0] == "image_present"][:2])
    self.assertFalse(any(e[0] == "pull_image" for e in self.adapter.events))
    self.assertEqual({18080, 18081}, {item["port"] for item in result["record"]["resources"] if item["kind"] == "published-endpoint"})
    self.assertNotIn("admin", repr(result["record"]).lower())

  def test_image_absence_wrong_engine_and_readback_mismatches_fail_closed(self):
    self.adapter.images.clear()
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    self.assertFalse(any(e[0].startswith("create_") for e in self.adapter.events))
    wrong_engine = FakeAdapter()
    wrong_engine.engine = "docker-rootful"
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.deploy(self.intent, self.plan, RUN, self.root, wrong_engine)
    self.assertFalse(any(e[0].startswith("create_") for e in wrong_engine.events))
    for mismatch in ("container-image", "network", "ports", "labels"):
      adapter = FakeAdapter()
      adapter.mismatch = mismatch
      with self.subTest(mismatch=mismatch), self.assertRaises(lifecycle.LifecycleRejected):
        lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)

  def test_configure_preserves_owner_bytes_uses_derived_marker_and_distinct_server_ids(self):
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    configured = lifecycle.configure(self.intent, self.plan, RUN, self.root, self.adapter, deployed)
    self.assertEqual(b'{"realm":"owner bytes"}\n', self.adapter.realm)
    self.assertNotEqual(configured["record"]["pre_create_locators"][0]["name"], self.adapter.server_ids["realm"])
    realm_locator = configured["record"]["pre_create_locators"][0]
    self.assertEqual(hashlib.sha256(self.adapter.realm).hexdigest(), realm_locator["source_sha256"])
    self.assertEqual(configured["record"]["derived_configs"][0]["sha256"],
                     realm_locator["config_sha256"])
    self.assertEqual({"realm-marker-config", "client-marker-config"},
                     {item["kind"] for item in configured["record"]["derived_configs"]})
    self.assertTrue(all(item["file_mode"] == 0o600 and item["directory_mode"] == 0o700
                        for item in configured["record"]["derived_configs"]))

  def test_configure_rechecks_deploy_resources_before_staging(self):
    for mismatch in ("container-image", "network", "ports", "labels"):
      with self.subTest(mismatch=mismatch):
        adapter = FakeAdapter()
        deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)
        adapter.mismatch = mismatch
        with self.assertRaises(lifecycle.LifecycleRejected):
          lifecycle.configure(self.intent, self.plan, RUN, self.root, adapter, deployed)
        self.assertFalse(any(event[0] == "stage_config" for event in adapter.events))

  def test_teardown_preserves_configs_and_secrets_until_resource_absence(self):
    adapter = FakeAdapter()
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)
    configured = lifecycle.configure(self.intent, self.plan, RUN, self.root, adapter, deployed)
    adapter.stuck_removal_kind = "network"
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.teardown(self.intent, self.plan, RUN, self.root, adapter,
                         configured["record"])
    self.assertTrue(adapter.staged_configs)
    self.assertIn(("podman-secret", lifecycle.SECRET_NAME), adapter.server_resources)
    secret_path = next(item["resource_id"] for item in configured["record"]["resources"]
                       if item["kind"] == "temporary-secret-file")
    self.assertIn(("temporary-secret-file", secret_path), adapter.server_resources)
    self.assertFalse(adapter.private_dir_missing)

  def test_configure_rejects_owner_bytes_that_mismatch_the_bound_hash(self):
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    self.adapter.owner_digest_mismatch = True
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.configure(self.intent, self.plan, RUN, self.root, self.adapter, deployed)
    self.assertFalse(any(event[0] == "stage_config" for event in self.adapter.events))
    self.assertNotIn(self.adapter.secret, repr(self.adapter.events))

  def test_locator_server_id_equality_and_uncertain_creation_refuse(self):
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    self.adapter.server_ids["realm"] = "r-" + RUN
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.configure(self.intent, self.plan, RUN, self.root, self.adapter, deployed)
    self.assertNotIn(self.adapter.secret, repr(self.adapter.events))

  def test_failed_configure_retains_secret_and_configs_for_teardown(self):
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    self.adapter.failure = "create_server_resource"
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.configure(self.intent, self.plan, RUN, self.root, self.adapter, deployed)
    self.assertTrue(any(e[0] == "stage_config" for e in self.adapter.events))
    self.assertFalse(any(e[0] == "remove_resource" for e in self.adapter.events))
    self.assertNotIn(self.adapter.secret, repr(self.adapter.events))

  def test_teardown_preflights_everything_before_deletion_on_label_or_port_mismatch(self):
    for mismatch in ("labels", "ports"):
      with self.subTest(mismatch=mismatch):
        adapter = FakeAdapter()
        deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)
        configured = lifecycle.configure(self.intent, self.plan, RUN, self.root, adapter, deployed)
        before = len(adapter.events)
        adapter.mismatch = mismatch
        with self.assertRaises(lifecycle.LifecycleRejected):
          lifecycle.teardown(self.intent, self.plan, RUN, self.root, adapter, configured["record"])
        self.assertFalse(any(e[0] == "remove_exact_resource" for e in adapter.events[before:]))

  def test_teardown_order_and_exact_absent_continuation(self):
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    configured = lifecycle.configure(self.intent, self.plan, RUN, self.root, self.adapter, deployed)
    lifecycle.teardown(self.intent, self.plan, RUN, self.root, self.adapter, configured["record"])
    removed = [e[1] for e in self.adapter.events if e[0] == "remove_exact_resource"]
    self.assertEqual(["realm", "client", "temporary-admin-account", "rp-container",
                      "keycloak-container", "network", "podman-secret", "temporary-secret-file"], removed)
    event_names = [event[0] for event in self.adapter.events]
    self.assertLess(event_names.index("admin_absent"), event_names.index("remove_exact_resource", event_names.index("admin_absent") + 1))
    self.assertLess(event_names.index("remove_derived_config"),
                    event_names.index("remove_exact_resource", event_names.index("remove_derived_config")))
    before_retry = len(self.adapter.events)
    creates_before_retry = len([event for event in self.adapter.events if event[0].startswith("create_")])
    self.assertTrue(lifecycle.teardown(self.intent, self.plan, RUN, self.root,
                                       self.adapter, configured["record"]))
    retry_events = self.adapter.events[before_retry:]
    self.assertFalse(any(event[0] in ("remove_exact_resource", "remove_derived_config",
                                      "remove_private_directory") for event in retry_events))
    creates_after_retry = len([event for event in self.adapter.events if event[0].startswith("create_")])
    self.assertEqual(creates_before_retry, creates_after_retry)

  def test_teardown_requires_persisted_record_and_preflights_derived_config_bytes(self):
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    configured = lifecycle.configure(self.intent, self.plan, RUN, self.root, self.adapter, deployed)
    record = configured["record"]
    self.adapter.ownership_record = None
    before = len(self.adapter.events)
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.teardown(self.intent, self.plan, RUN, self.root, self.adapter, record)
    self.assertFalse(any(event[0] == "remove_exact_resource"
                         for event in self.adapter.events[before:]))

    self.adapter.ownership_record = copy.deepcopy(record)
    self.adapter.mismatch = "derived-config"
    before = len(self.adapter.events)
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.teardown(self.intent, self.plan, RUN, self.root, self.adapter, record)
    self.assertFalse(any(event[0] in ("remove_exact_resource", "remove_derived_config")
                         for event in self.adapter.events[before:]))

  def test_temporary_admin_is_exactly_read_back_before_realm_creation(self):
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    self.adapter.mismatch = "admin"
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.configure(self.intent, self.plan, RUN, self.root, self.adapter, deployed)
    event_names = [event[0] for event in self.adapter.events]
    self.assertIn("read_exact_resource", event_names)
    self.assertFalse(any(event[0] == "create_server_resource" for event in self.adapter.events))

  def test_uncertain_create_readback_is_not_retried_and_admin_gate_stops_later_deletes(self):
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    self.adapter.failure = "read_server_resource"
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.configure(self.intent, self.plan, RUN, self.root, self.adapter, deployed)
    create_count = len([event for event in self.adapter.events if event[0] == "create_server_resource"])
    self.assertEqual(1, create_count)
    self.assertTrue(any(event[0] == "stage_config" for event in self.adapter.events))

    adapter = FakeAdapter()
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)
    configured = lifecycle.configure(self.intent, self.plan, RUN, self.root, adapter, deployed)
    adapter.admin_absence_verified = False
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.teardown(self.intent, self.plan, RUN, self.root, adapter, configured["record"])
    events = [event[0] for event in adapter.events]
    self.assertIn("admin_absent", events)
    self.assertFalse(any(event[0] == "remove_exact_resource" and event[1] == "rp-container"
                         for event in adapter.events))

  def test_public_cli_deploy_dispatches_through_fake_adapter_and_refuses_without_authorization(self):
    adapter = FakeAdapter()
    state = {"run_id": RUN, "profile": "readiness"}
    intent = copy.deepcopy(self.intent)
    output = __import__("io").StringIO()
    errors = __import__("io").StringIO()
    def checked_deploy_run(args):
      args.config_raw = CONFIG
      return state, {}

    with (patch.object(keycloakctl_cli, "ROOT", self.root),
          patch.object(keycloakctl_cli, "config_fields", return_value={"profile": {"enum": ["dev", "ci", "readiness", "qualification"]}}),
          patch.object(keycloakctl_cli, "authorize") as authorize,
          patch.object(keycloakctl_cli, "checked_run", side_effect=checked_deploy_run),
          patch.object(keycloakctl_cli, "publish_target_and_intent",
                       return_value=(intent, "runner@host.example", "a" * 64)),
          patch.object(keycloakctl_cli, "execute_deploy_plan", return_value=self.plan),
          patch.object(keycloakctl_cli, "TARGET_ADAPTER_FACTORY",
                       return_value=adapter),
          __import__("contextlib").redirect_stdout(output)):
      result = keycloakctl_cli.main(["deploy", "--run-id", RUN,
                                     "--config", "unused.json", "--allow-live"])
    self.assertEqual(0, result)
    authorize.assert_called_once()
    self.assertIn("deploy fake-adapter path completed", output.getvalue())
    self.assertIn("create_network", [event[0] for event in adapter.events])
    self.assertTrue(attempt_journal.validate_journal(
        adapter.attempt, RUN, lifecycle._canonical_intent(intent)))

    unauthorized = FakeAdapter()
    output = __import__("io").StringIO()
    errors = __import__("io").StringIO()
    with (patch.object(keycloakctl_cli, "TARGET_ADAPTER_FACTORY",
                       return_value=unauthorized) as factory,
          __import__("contextlib").redirect_stdout(output),
          __import__("contextlib").redirect_stderr(errors)):
      result = keycloakctl_cli.main(["deploy", "--run-id", RUN,
                                     "--config", "unused.json"])
    self.assertEqual(2, result)
    factory.assert_not_called()
    self.assertFalse(unauthorized.events)
    self.assertFalse(output.getvalue())

  def test_public_cli_configure_and_teardown_dispatch_through_fake_adapter(self):
    import contextlib
    import io
    import shutil
    import tempfile

    adapter = FakeAdapter()
    state = {"run_id": RUN, "profile": "readiness"}
    intent = copy.deepcopy(self.intent)
    config = json.loads(CONFIG)
    with tempfile.TemporaryDirectory() as directory:
      root = Path(directory)
      schema_directory = root / "config/keycloakctl"
      schema_directory.mkdir(parents=True)
      source_schema = Path(keycloakctl_cli.__file__).resolve().parents[1] / "config/keycloakctl/config.schema.json"
      shutil.copyfile(source_schema, schema_directory / "config.schema.json")
      intent_schema = schema_directory / "issue74-run-intent.schema.json"
      shutil.copyfile(source_schema.parent / "issue74-run-intent.schema.json", intent_schema)
      run_dir = root
      for part in ("target", "keycloakctl", "runs", RUN):
        run_dir = run_dir / part
        run_dir.mkdir(mode=0o700)
        run_dir.chmod(0o700)
      raw = lifecycle._canonical_intent(intent)
      intent_path = run_dir / "run-intent.json"
      intent_path.write_bytes(raw)
      intent_path.chmod(0o600)
      plan = issue74_deploy_plan.persist_plan(RUN, raw, CONFIG, root=root)
      lifecycle.deploy(intent, plan, RUN, root, adapter)

      def checked_run(args):
        args.config_raw = CONFIG
        return state, config

      output = io.StringIO()
      errors = io.StringIO()
      common = (
          patch.object(keycloakctl_cli, "ROOT", root),
          patch.object(keycloakctl_cli, "authorize"),
          patch.object(keycloakctl_cli, "checked_run", side_effect=checked_run),
          patch.object(keycloakctl_cli, "publish_target_and_intent",
                       return_value=(intent, "runner@host.example", "a" * 64)),
          patch.object(keycloakctl_cli, "TARGET_ADAPTER_FACTORY", return_value=adapter),
      )
      with contextlib.ExitStack() as stack:
        for mocked in common:
          stack.enter_context(mocked)
        stack.enter_context(contextlib.redirect_stdout(output))
        stack.enter_context(contextlib.redirect_stderr(errors))
        configure_result = keycloakctl_cli.main(
            ["configure", "--run-id", RUN, "--config", "unused.json", "--allow-live"])
        teardown_result = keycloakctl_cli.main(
            ["teardown", "--run-id", RUN, "--config", "unused.json", "--allow-live"])

    self.assertEqual(0, configure_result, errors.getvalue())
    self.assertEqual(0, teardown_result, errors.getvalue())
    names = [event[0] for event in adapter.events]
    self.assertIn("stage_config", names)
    self.assertIn("create_server_resource", names)
    self.assertIn("remove_exact_resource", names)

  def test_partial_deploy_journal_precedes_uncertain_container_create_and_readback(self):
    adapter = FakeAdapter()
    adapter.failure = "read_container"
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)
    journal = attempt_journal.load_journal(RUN, self.intent_raw, adapter)
    self.assertEqual("deploy", journal["operation"])
    self.assertEqual("deploying", journal["state"])
    network = next(item for item in journal["resources"] if item["kind"] == "network")
    keycloak = next(item for item in journal["resources"]
                    if item["kind"] == "keycloak-container")
    self.assertEqual("verified", network["state"])
    self.assertEqual("creating", keycloak["state"])
    self.assertEqual("issue74-keycloak-" + RUN, keycloak["locator"])
    self.assertEqual("container-keycloak", adapter.objects[("container", "container-keycloak")]["id"])

  def test_default_adapter_fails_closed_and_full_profile_is_local_only(self):
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.deploy(self.intent, self.plan, RUN, self.root)
    self.intent["profile"] = "ci"
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)




class AttemptJournalTest(unittest.TestCase):
  def setUp(self):
    self.intent = make_intent()
    self.intent_raw = json.dumps(self.intent, sort_keys=True, separators=(",", ":")).encode("ascii")
    self.plan = issue74_deploy_plan.build_plan(RUN, self.intent_raw, CONFIG)
    self.adapter = FakeAdapter()

  def test_v1_journal_binds_intent_and_plan_and_represents_partial_resources(self):
    journal = attempt_journal.new_journal(self.intent, self.plan, RUN, "deploy")
    self.assertEqual("keycloakctl-local-attempt-journal", journal["document_type"])
    self.assertEqual(1, journal["schema_version"])
    self.assertEqual(hashlib.sha256(self.intent_raw).hexdigest(), journal["intent_sha256"])
    self.assertEqual("deploying", journal["state"])
    self.assertTrue(attempt_journal.validate_journal(journal, RUN, self.intent_raw))

    partial = copy.deepcopy(journal)
    partial["resources"] = [{
        "kind": "network", "owner_run_id": RUN, "state": "creating",
        "locator": f"issue74-{RUN}", "spec_sha256": "a" * 64,
    }]
    self.assertTrue(attempt_journal.validate_journal(partial, RUN, self.intent_raw))

  def test_journal_rejects_wrong_intent_run_owner_unknown_fields_and_secret_material(self):
    journal = attempt_journal.new_journal(self.intent, self.plan, RUN, "deploy")
    bad_records = []
    wrong_hash = copy.deepcopy(journal)
    wrong_hash["intent_sha256"] = "0" * 64
    bad_records.append(wrong_hash)
    wrong_run = copy.deepcopy(journal)
    wrong_run["run_id"] = "b" * 32
    bad_records.append(wrong_run)
    foreign = copy.deepcopy(journal)
    foreign["resources"] = [{"kind": "network", "owner_run_id": "b" * 32,
                              "state": "creating", "locator": "issue74-x",
                              "spec_sha256": "a" * 64}]
    bad_records.append(foreign)
    unknown = copy.deepcopy(journal)
    unknown["secret_value"] = "never persist"
    bad_records.append(unknown)
    for candidate in bad_records:
      with self.subTest(candidate=candidate), self.assertRaises(attempt_journal.JournalRejected):
        attempt_journal.validate_journal(candidate, RUN, self.intent_raw)

  def test_write_readback_is_exact_and_cannot_accept_stale_or_corrupt_journal(self):
    journal = attempt_journal.new_journal(self.intent, self.plan, RUN, "deploy")
    persisted = attempt_journal.persist_journal(journal, RUN, self.intent_raw, self.adapter)
    self.assertEqual(journal, persisted)
    self.assertEqual(journal, attempt_journal.load_journal(RUN, self.intent_raw, self.adapter))
    self.adapter.attempt["intent_sha256"] = "0" * 64
    with self.assertRaises(attempt_journal.JournalRejected):
      attempt_journal.load_journal(RUN, self.intent_raw, self.adapter)


if __name__ == "__main__":
  unittest.main()
