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
    self.volumes = {}
    self.realm = b'{"realm":"owner-realm","enabled":true}\n'
    self.client = (b'{"clientId":"owner-client","enabled":true,'
        b'"protocol":"openid-connect","publicClient":true,'
        b'"standardFlowEnabled":true,"redirectUris":["https://rp.example/rp/callback"],'
        b'"attributes":{"pkce.code.challenge.method":"S256"}}\n')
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
    self.admin_helper_credentials_available = True
    self.stuck_removal_kind: str | None = None
    self.bootstrap_result = None
    self.helper_result = None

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

  def create_volume(self, spec):
    self._event("create_volume", spec["name"])
    observed = {"name": spec["name"], "labels": copy.deepcopy(spec["labels"]),
                "owner_run_id": RUN, "private": True}
    self.volumes[spec["name"]] = observed
    return spec["name"]

  def read_volume(self, name):
    self._event("read_volume", name)
    return copy.deepcopy(self.volumes.get(name))

  def remove_volume(self, name):
    self._event("remove_volume", name)
    self.volumes.pop(name, None)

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
    value["running"] = False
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

  def bootstrap_admin(self, *, data_volume):
    self._event("bootstrap_admin", data_volume)
    if data_volume != f"issue74-keycloak-data-{RUN}":
      raise RuntimeError("wrong volume")
    self.server_resources[("podman-secret", lifecycle.SECRET_NAME)] = {
        "id": lifecycle.SECRET_NAME, "owner_run_id": RUN}
    self.server_resources[("temporary-admin-account",
                           "keycloakctl-bootstrap-admin-" + RUN)] = {
        "client_id": "keycloakctl-bootstrap-admin-" + RUN,
        "client_resource_id": "bootstrap-client-resource-id",
        "user_id": "bootstrap-user-resource-id", "owner_run_id": RUN}
    return copy.deepcopy(self.bootstrap_result) if self.bootstrap_result is not None else {
        "admin_id": "keycloakctl-bootstrap-admin-" + RUN,
        "secret_name": lifecycle.SECRET_NAME}

  def start_container(self, resource_id):
    self._event("start_container", resource_id)
    value = self.objects[("container", resource_id)]
    value["running"] = True
    return copy.deepcopy(value)

  def run_admin_helper(self, *, network_id, config_bytes):
    self._event("run_admin_helper", network_id)
    config = json.loads(config_bytes)
    self.server_resources[("realm", "r-" + RUN)] = {
        "id": "r-" + RUN, "owner_run_id": RUN,
        "name": config["realm"]["realm"], "marker": RUN}
    self.server_resources[("client", "client-server-actual")] = {
        "id": "client-server-actual", "owner_run_id": RUN,
        "name": config["client"]["clientId"], "marker": RUN}
    return copy.deepcopy(self.helper_result) if self.helper_result is not None else {
        "realm_id": "r-" + RUN, "client_id": "client-server-actual",
        "verifier_client_id": "verifier-client-id", "verifier_user_id": "verifier-user-id"}

  def remove_bootstrap_secret(self):
    self._event("remove_bootstrap_secret", lifecycle.SECRET_NAME)
    self.server_resources.pop(("podman-secret", lifecycle.SECRET_NAME), None)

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

  def read_temporary_admin_account(self, client_id):
    self._event("read_temporary_admin_account", client_id)
    if not self.admin_helper_credentials_available:
      raise RuntimeError("temporary-admin helper credentials are unavailable")
    value = self.server_resources.get(("temporary-admin-account", client_id))
    if value is None:
      return None
    return {key: value[key] for key in ("client_id", "client_resource_id", "user_id")}

  def remove_temporary_admin_account(self, client_id, user_id):
    self._event("remove_temporary_admin_account", client_id, user_id)
    value = self.server_resources.get(("temporary-admin-account", client_id))
    if value is not None and value.get("user_id") != user_id:
      raise RuntimeError("wrong admin account")
    self.server_resources.pop(("temporary-admin-account", client_id), None)
    for key in list(self.server_resources):
      if key[0] in ("realm", "client", "verifier-principal"):
        self.server_resources.pop(key, None)
    self.admin_helper_credentials_available = False
    return {"admin_absent": True, "realm_absent": True, "verifier_absent": True}

  def read_bootstrap_secret(self, name):
    self._event("read_bootstrap_secret", name)
    value = self.server_resources.get(("podman-secret", name))
    if value is None:
      return None
    return {"name": name, "owner_run_id": value["owner_run_id"],
            "purpose": "bootstrap-admin"}

  def read_resource_by_locator(self, kind, locator):
    self._event("read_resource_by_locator", kind, locator)
    if kind == "keycloak-data-volume":
      return copy.deepcopy(self.volumes.get(locator))
    storage_kind = "network" if kind == "network" else "container"
    value = next((item for (item_kind, _resource_id), item in self.objects.items()
                  if item_kind == storage_kind and item.get("name") == locator), None)
    return copy.deepcopy(value)

  def read_exact_resource(self, kind, resource_id):
    self._event("read_exact_resource", kind, resource_id)
    storage_kind = "container" if kind in ("keycloak-container", "rp-container") else kind
    if kind == "keycloak-data-volume":
      value = copy.deepcopy(self.volumes.get(resource_id))
    else:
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
    if kind == "keycloak-data-volume":
      self.volumes.pop(resource_id, None)
      for key in list(self.server_resources):
        if key[0] in ("realm", "client", "verifier-principal"):
          self.server_resources.pop(key, None)
    else:
      self.objects.pop((storage_kind, resource_id), None)
    self.server_resources.pop((kind, resource_id), None)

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
    volume_name = f"issue74-keycloak-data-{RUN}"
    self.assertEqual({"name": volume_name,
                      "labels": {"io.decent.lifecycle.run-id": RUN},
                      "owner_run_id": RUN, "private": True},
                     self.adapter.read_volume(volume_name))
    self.assertIn({"kind": "keycloak-data-volume", "resource_id": volume_name,
                   "owner_run_id": RUN}, result["record"]["resources"])
    keycloak = next(item for item in result["containers"] if item["role"] == "keycloak")
    self.assertEqual(volume_name, keycloak.get("data_volume"))
    self.assertEqual(["image_present", "image_present"],
                     [e[0] for e in self.adapter.events if e[0] == "image_present"][:2])
    self.assertFalse(any(e[0] == "pull_image" for e in self.adapter.events))
    self.assertEqual({18080, 18081}, {item["port"] for item in result["record"]["resources"] if item["kind"] == "published-endpoint"})
    self.assertNotIn("admin", repr(result["record"]).lower())

  def test_production_adapter_persists_journal_locally_with_compare_and_swap(self):
    import tempfile
    from scripts import issue74_remote_adapter

    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      run_dir = root / "target/keycloakctl/runs" / RUN
      run_dir.mkdir(parents=True, mode=0o700)
      run_dir.chmod(0o700)
      (run_dir / "manifest.json").write_bytes(b"{}")
      (run_dir / "manifest.json").chmod(0o600)
      with patch.object(keycloakctl_cli, "ROOT", root):
        adapter = issue74_remote_adapter.TailscalePodmanAdapter(
            target=self.intent["target"], run_id=RUN,
            provider_image_id=self.intent["provider_image_id"],
            rp_fixture_image_id=self.intent["rp_fixture_image_id"])
        self.assertIsNone(adapter.read_attempt_journal(RUN))
        journal = attempt_journal.new_journal(self.intent, self.plan, RUN, "deploy")
        attempt_journal.persist_journal(journal, RUN, self.intent_raw, adapter)
        self.assertEqual(journal, adapter.read_attempt_journal(RUN))

        entry = {"kind": "network", "owner_run_id": RUN,
                 "locator": f"issue74-{RUN}", "spec_sha256": "c" * 64,
                 "state": "planned"}
        updated = attempt_journal.record_resource_progress(
            journal, self.intent_raw, adapter, entry)
        self.assertEqual("planned", updated["resources"][0]["state"])
        before = (run_dir / "attempt-journal.json").read_bytes()
        with self.assertRaises(RuntimeError):
          adapter.write_attempt_journal(updated, expected_digest="0" * 64)
        self.assertEqual(before, (run_dir / "attempt-journal.json").read_bytes())
        self.assertEqual(0o600, (run_dir / "attempt-journal.json").stat().st_mode & 0o777)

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

  def test_deploy_bootstraps_before_starting_both_exact_containers(self):
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    names = [event[0] for event in self.adapter.events]
    self.assertIn("bootstrap_admin", names)
    self.assertEqual(2, names.count("start_container"))
    self.assertLess(names.index("bootstrap_admin"), names.index("start_container"))
    self.assertEqual({True}, {item["running"] for item in deployed["containers"]})
    journal = attempt_journal.load_journal(RUN, self.intent_raw, self.adapter)
    self.assertEqual({"podman-secret", "temporary-admin-account"},
                     {item["kind"] for item in journal["resources"]}
                     & {"podman-secret", "temporary-admin-account"})

  def test_configure_preserves_owner_bytes_uses_derived_marker_and_distinct_server_ids(self):
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    configured = lifecycle.configure(self.intent, self.plan, RUN, self.root, self.adapter, deployed)
    self.assertEqual(self.adapter.realm, self.adapter.owner_artifact_bytes("realm-source", self.root, RUN))
    self.assertNotEqual(configured["record"]["pre_create_locators"][0]["name"], self.adapter.server_ids["realm"])
    realm_locator = configured["record"]["pre_create_locators"][0]
    realm_data = json.loads(self.adapter.staged_configs[
        configured["record"]["derived_configs"][0]["path"]]["bytes"])
    client_data = json.loads(self.adapter.staged_configs[
        configured["record"]["derived_configs"][1]["path"]]["bytes"])
    self.assertEqual("r-" + RUN, realm_data["realm"])
    self.assertEqual("c-" + RUN, client_data["clientId"])
    self.assertEqual({"io.decent.lifecycle.run-id": RUN}, realm_data["attributes"])
    self.assertEqual(RUN, client_data["attributes"]["io.decent.lifecycle.run-id"])
    self.assertEqual(hashlib.sha256(self.adapter.realm).hexdigest(), realm_locator["source_sha256"])
    self.assertEqual(configured["record"]["derived_configs"][0]["sha256"],
                     realm_locator["config_sha256"])
    self.assertEqual({"realm-marker-config", "client-marker-config"},
                     {item["kind"] for item in configured["record"]["derived_configs"]})
    self.assertTrue(all(item["file_mode"] == 0o600 and item["directory_mode"] == 0o700
                        for item in configured["record"]["derived_configs"]))
    names = [event[0] for event in self.adapter.events]
    self.assertLess(names.index("bootstrap_admin"), names.index("start_container"))
    self.assertLess(names.index("start_container"), names.index("run_admin_helper"))
    self.assertNotIn("remove_bootstrap_secret", names)
    self.assertIn(("temporary-admin-account", "keycloakctl-bootstrap-admin-" + RUN),
                  self.adapter.server_resources)
    self.assertIn(("podman-secret", lifecycle.SECRET_NAME), self.adapter.server_resources)
    self.assertEqual("r-" + RUN,
        next(item["resource_id"] for item in configured["record"]["resources"]
             if item["kind"] == "realm"))
    self.assertEqual("client-server-actual",
        next(item["resource_id"] for item in configured["record"]["resources"]
             if item["kind"] == "client"))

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
    before = len(adapter.events)
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.teardown(self.intent, self.plan, RUN, self.root, adapter,
                         configured["record"])
    teardown_events = adapter.events[before:]
    self.assertTrue(adapter.staged_configs)
    names = [event[0] for event in teardown_events]
    self.assertLess(names.index("remove_temporary_admin_account"),
                    names.index("remove_bootstrap_secret"))
    self.assertIn("remove_bootstrap_secret", names)
    self.assertNotIn(("temporary-admin-account", "keycloakctl-bootstrap-admin-" + RUN),
                     adapter.server_resources)
    self.assertFalse(adapter.private_dir_missing)

  def test_configure_rejects_owner_bytes_that_mismatch_the_bound_hash(self):
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    self.adapter.owner_digest_mismatch = True
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.configure(self.intent, self.plan, RUN, self.root, self.adapter, deployed)
    self.assertFalse(any(event[0] == "stage_config" for event in self.adapter.events))
    self.assertNotIn(self.adapter.secret, repr(self.adapter.events))

  def test_run_scoped_realm_and_distinct_server_ids_are_required(self):
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    self.adapter.helper_result = {"realm_id": "foreign-realm", "client_id": "client-server-actual",
        "verifier_client_id": "verifier-client-id", "verifier_user_id": "verifier-user-id"}
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.configure(self.intent, self.plan, RUN, self.root, self.adapter, deployed)
    self.assertNotIn("remove_bootstrap_secret", [event[0] for event in self.adapter.events])
    self.assertNotIn(self.adapter.secret, repr(self.adapter.events))

  def test_failed_configure_retains_secret_and_configs_for_teardown(self):
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    self.adapter.failure = "run_admin_helper"
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.configure(self.intent, self.plan, RUN, self.root, self.adapter, deployed)
    self.assertTrue(any(e[0] == "stage_config" for e in self.adapter.events))
    self.assertFalse(any(e[0] == "remove_bootstrap_secret" for e in self.adapter.events))
    self.assertNotIn(self.adapter.secret, repr(self.adapter.events))
    journal = self.adapter.read_attempt_journal(RUN)
    self.assertIsNotNone(journal)
    secret_resources = [item for item in journal["resources"]
                        if item["kind"] == "podman-secret"]
    self.assertEqual(1, len(secret_resources))
    secret_resource = secret_resources[0]
    self.assertEqual("verified", secret_resource["state"])
    self.assertEqual(lifecycle.SECRET_NAME, secret_resource["resource_id"])
    self.assertEqual(lifecycle.SECRET_NAME, secret_resource["secret_name"])
    self.assertEqual(RUN, secret_resource["owner_run_id"])
    self.assertRegex(secret_resource["spec_sha256"], r"^[0-9a-f]{64}$")
    configs = [item for item in journal["resources"]
               if item["kind"] == "derived-config"]
    self.assertEqual(2, len(configs))
    self.assertEqual({"verified"}, {item["state"] for item in configs})
    self.assertEqual({"realm-marker-config", "client-marker-config"},
                     {Path(item["path"]).name.removesuffix(".json")
                      for item in configs})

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

  def test_teardown_uses_helper_absence_proof_without_reauthentication(self):
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    configured = lifecycle.configure(self.intent, self.plan, RUN, self.root,
                                    self.adapter, deployed)
    self.assertTrue(lifecycle.teardown(
        self.intent, self.plan, RUN, self.root, self.adapter, configured["record"]))

  def test_journal_teardown_uses_helper_absence_proof_without_reauthentication(self):
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    lifecycle.configure(self.intent, self.plan, RUN, self.root, self.adapter, deployed)
    self.assertTrue(lifecycle.teardown_from_journal(
        self.intent, self.plan, RUN, self.root, self.adapter))

  def test_journal_teardown_recovers_after_admin_removal_before_secret_failure(self):
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    lifecycle.configure(self.intent, self.plan, RUN, self.root, self.adapter, deployed)
    self.adapter.failure = "remove_bootstrap_secret"
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.teardown_from_journal(self.intent, self.plan, RUN, self.root, self.adapter)
    self.assertFalse(self.adapter.admin_helper_credentials_available)
    admin_entry = next(item for item in self.adapter.attempt["resources"]
                       if item["kind"] == "temporary-admin-account")
    self.assertEqual("absent", admin_entry["state"])
    self.adapter.failure = None
    self.assertTrue(lifecycle.teardown_from_journal(
        self.intent, self.plan, RUN, self.root, self.adapter))
    self.assertEqual("complete", self.adapter.attempt["state"])

  def test_teardown_order_and_exact_absent_continuation(self):
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    configured = lifecycle.configure(self.intent, self.plan, RUN, self.root, self.adapter, deployed)
    lifecycle.teardown(self.intent, self.plan, RUN, self.root, self.adapter, configured["record"])
    removed = [e[1] for e in self.adapter.events if e[0] == "remove_exact_resource"]
    self.assertEqual(["rp-container", "keycloak-container", "keycloak-data-volume", "network"], removed)
    event_names = [event[0] for event in self.adapter.events]
    self.assertLess(event_names.index("remove_temporary_admin_account"),
                    event_names.index("remove_bootstrap_secret"))
    self.assertLess(event_names.index("remove_bootstrap_secret"),
                    event_names.index("remove_exact_resource"))
    self.assertLess(event_names.index("remove_exact_resource"),
                    event_names.index("remove_derived_config"))
    self.assertEqual([], [event for event in self.adapter.events
                          if event[0] == "remove_exact_resource"
                          and event[1] in ("realm", "client", "verifier-principal")])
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

  def test_bootstrap_principal_must_match_run_before_container_start(self):
    self.adapter.bootstrap_result = {"admin_id": "foreign-admin",
                                     "secret_name": lifecycle.SECRET_NAME}
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    event_names = [event[0] for event in self.adapter.events]
    self.assertIn("bootstrap_admin", event_names)
    self.assertNotIn("start_container", event_names)

  def test_admin_helper_failure_is_not_retried_and_preserves_bootstrap_secret(self):
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    self.adapter.failure = "run_admin_helper"
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.configure(self.intent, self.plan, RUN, self.root, self.adapter, deployed)
    self.assertEqual(1, len([event for event in self.adapter.events if event[0] == "run_admin_helper"]))
    self.assertTrue(any(event[0] == "stage_config" for event in self.adapter.events))
    self.assertFalse(any(event[0] == "remove_bootstrap_secret" for event in self.adapter.events))

    adapter = FakeAdapter()
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)
    configured = lifecycle.configure(self.intent, self.plan, RUN, self.root, adapter, deployed)
    self.assertNotIn("admin_absent", [event[0] for event in adapter.events])
    before = len(adapter.events)
    lifecycle.teardown(self.intent, self.plan, RUN, self.root, adapter, configured["record"])
    teardown_events = adapter.events[before:]
    self.assertEqual(["rp-container", "keycloak-container", "keycloak-data-volume", "network"],
        [event[1] for event in teardown_events if event[0] == "remove_exact_resource"])

  def test_public_cli_uses_default_deploy_adapter_from_sealed_run_intent(self):
    intent = copy.deepcopy(self.intent)
    state = {"run_id": RUN, "profile": "readiness"}
    config = {"profile": "readiness", "remote": {
        "target_dns_name": intent["target"]["dns_name"],
        "target_user": intent["target"]["os_account"]}}
    adapter = object()
    args_config = CONFIG
    output = __import__("io").StringIO()

    def checked_deploy_run(args):
      args.config_raw = args_config
      return state, config

    with (patch.object(keycloakctl_cli, "ROOT", self.root),
          patch.object(keycloakctl_cli, "config_fields", return_value={"profile": {"enum": ["dev", "ci", "readiness", "qualification"]}}),
          patch.object(keycloakctl_cli, "authorize"),
          patch.object(keycloakctl_cli, "guard_phase"),
          patch.object(keycloakctl_cli, "checked_run", side_effect=checked_deploy_run),
          patch.object(keycloakctl_cli, "publish_target_and_intent",
                       return_value=(intent, "runner@host.example", "a" * 64)) as publish,
          patch.object(keycloakctl_cli, "execute_deploy_plan", return_value=self.plan),
          patch.object(keycloakctl_cli, "TARGET_ADAPTER_FACTORY", None),
          patch("scripts.issue74_remote_adapter.TailscalePodmanAdapter",
                return_value=adapter) as constructor,
          patch("scripts.issue74_target_lifecycle.deploy",
                return_value={"journal": {"state": "deploying"}}) as deploy,
          __import__("contextlib").redirect_stdout(output)):
      result = keycloakctl_cli.main(["deploy", "--run-id", RUN,
                                     "--config", "unused.json", "--allow-live"])

    self.assertEqual(0, result)
    self.assertGreaterEqual(publish.call_count, 1)
    constructor.assert_called_once_with(
        target=intent["target"], run_id=RUN,
        provider_image_id=intent["provider_image_id"],
        rp_fixture_image_id=intent["rp_fixture_image_id"],
        bound_intent_sha256="a" * 64,
        baseline_raw=None)
    deploy.assert_called_once_with(intent, self.plan, RUN, self.root, adapter)
    self.assertIn("deploy operation completed", output.getvalue())

  def test_public_cli_refuses_if_the_sealed_intent_changes_after_adapter_binding(self):
    import contextlib
    import io

    first = copy.deepcopy(self.intent)
    second = copy.deepcopy(self.intent)
    second["target"]["ip_address"] = "100.64.0.9"
    state = {"run_id": RUN, "profile": "readiness"}
    config = {"profile": "readiness", "remote": {
        "target_dns_name": first["target"]["dns_name"],
        "target_user": first["target"]["os_account"]}}
    errors = io.StringIO()

    def checked_deploy_run(args):
      args.config_raw = CONFIG
      return state, config

    with (patch.object(keycloakctl_cli, "ROOT", self.root),
          patch.object(keycloakctl_cli, "config_fields", return_value={"profile": {"enum": ["dev", "ci", "readiness", "qualification"]}}),
          patch.object(keycloakctl_cli, "authorize"),
          patch.object(keycloakctl_cli, "guard_phase"),
          patch.object(keycloakctl_cli, "checked_run", side_effect=checked_deploy_run),
          patch.object(keycloakctl_cli, "publish_target_and_intent", side_effect=[
              (first, "runner@host.example", "a" * 64),
              (second, "runner@host.example", "b" * 64)]),
          patch.object(keycloakctl_cli, "execute_deploy_plan", return_value=self.plan),
          patch.object(keycloakctl_cli, "TARGET_ADAPTER_FACTORY", None),
          patch("scripts.issue74_remote_adapter.subprocess.Popen") as popen,
          contextlib.redirect_stderr(errors)):
      result = keycloakctl_cli.main(["deploy", "--run-id", RUN,
                                     "--config", "unused.json", "--allow-live"])

    self.assertEqual(2, result)
    self.assertIn("run-intent readback conflict", errors.getvalue())
    popen.assert_not_called()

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
    self.assertIn("deploy operation completed", output.getvalue())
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
    intent.update(baseline_sha256="a" * 64, projection_sha256="b" * 64)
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

      baseline_raw = b'{"fixture":"baseline"}'
      projection_raw = b'{"fixture":"projection"}'
      data_home = root / "xdg-data"
      baseline_store = data_home / "keycloakctl/baselines"
      baseline_store.mkdir(parents=True)
      baseline_store.chmod(0o700)
      baseline_path = baseline_store / f"{hashlib.sha256(baseline_raw).hexdigest()}.json"
      baseline_path.write_bytes(baseline_raw)
      baseline_path.chmod(0o600)
      (root / "projection.json").write_bytes(projection_raw)
      output = io.StringIO()
      errors = io.StringIO()
      target_adapter = patch("scripts.issue74_remote_adapter.TailscalePodmanAdapter",
                             return_value=adapter)
      common = (
          patch.object(keycloakctl_cli, "ROOT", root),
          patch.object(keycloakctl_cli, "authorize"),
          patch.object(keycloakctl_cli, "checked_run", side_effect=checked_run),
          patch.object(keycloakctl_cli, "publish_target_and_intent",
                       return_value=(intent, "runner@host.example", "a" * 64)),
          patch.object(keycloakctl_cli, "validate_artifact_bytes", return_value={
              "baseline_sha256": "a" * 64, "projection_sha256": "b" * 64}),
          patch.object(keycloakctl_cli, "load_config_source",
                       return_value=(config, CONFIG)),
          patch.object(keycloakctl_cli, "TARGET_ADAPTER_FACTORY", None),
      )
      with contextlib.ExitStack() as stack:
        target_adapter_mock = stack.enter_context(target_adapter)
        for mocked in common:
          stack.enter_context(mocked)
        stack.enter_context(contextlib.redirect_stdout(output))
        stack.enter_context(contextlib.redirect_stderr(errors))
        stack.enter_context(patch.dict("os.environ", {"XDG_DATA_HOME": str(data_home)}))
        configure_result = keycloakctl_cli.main(
            ["configure", "--run-id", RUN, "--config", "unused.json",
             "--baseline", str(baseline_path),
             "--projection", str(root / "projection.json"), "--allow-live"])
        teardown_result = keycloakctl_cli.main(
            ["teardown", "--run-id", RUN, "--config", "unused.json", "--allow-live"])

    self.assertEqual(0, configure_result, errors.getvalue())
    self.assertEqual(0, teardown_result, errors.getvalue())
    names = [event[0] for event in adapter.events]
    self.assertIn("stage_config", names)
    self.assertIn("run_admin_helper", names)
    self.assertIn("remove_bootstrap_secret", names)
    self.assertIn("remove_exact_resource", names)
    self.assertEqual(2, target_adapter_mock.call_count)
    for index, call in enumerate(target_adapter_mock.call_args_list):
      self.assertEqual(RUN, call.kwargs["run_id"])
      self.assertEqual(intent["target"], call.kwargs["target"])
      self.assertEqual("a" * 64, call.kwargs["bound_intent_sha256"])
      self.assertEqual(baseline_raw if index == 0 else None,
                       call.kwargs["baseline_raw"])

  def test_production_adapter_persists_and_reads_back_configured_ownership_record(self):
    import shutil
    import tempfile
    from scripts import issue74_remote_adapter

    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    configured = lifecycle.configure(
        self.intent, self.plan, RUN, self.root, self.adapter, deployed)
    record = configured["record"]
    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      schema_directory = root / "config/keycloakctl"
      schema_directory.mkdir(parents=True)
      source_schema = Path(keycloakctl_cli.__file__).resolve().parents[1] / "config/keycloakctl"
      shutil.copyfile(source_schema / "issue74-run-intent.schema.json",
                      schema_directory / "issue74-run-intent.schema.json")
      run_dir = root / "target/keycloakctl/runs" / RUN
      run_dir.mkdir(parents=True, mode=0o700)
      run_dir.chmod(0o700)
      for name, raw in (("manifest.json", b"{}"), ("run-intent.json", self.intent_raw)):
        path = run_dir / name
        path.write_bytes(raw)
        path.chmod(0o600)
      with patch.object(keycloakctl_cli, "ROOT", root):
        adapter = issue74_remote_adapter.TailscalePodmanAdapter(
            target=self.intent["target"], run_id=RUN,
            provider_image_id=self.intent["provider_image_id"],
            rp_fixture_image_id=self.intent["rp_fixture_image_id"])
        adapter.write_ownership_record(record)
        self.assertEqual(record, adapter.read_ownership_record(RUN))
        before = (run_dir / "deployment-resources.json").read_bytes()
        changed = copy.deepcopy(record)
        verifier = next(item for item in changed["resources"]
                        if item["kind"] == "verifier-principal")
        verifier["verifier_user_id"] = "different-user"
        with self.assertRaises(RuntimeError):
          adapter.write_ownership_record(changed)
        self.assertEqual(before, (run_dir / "deployment-resources.json").read_bytes())

  def test_partial_configure_journal_teardown_removes_staged_configs_and_bootstrap_secret(self):
    adapter = FakeAdapter()
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)
    adapter.failure = "run_admin_helper"
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.configure(self.intent, self.plan, RUN, self.root, adapter, deployed)
    journal = attempt_journal.load_journal(RUN, self.intent_raw, adapter)
    self.assertEqual("configuring", journal["state"])
    self.assertIn(("podman-secret", lifecycle.SECRET_NAME), adapter.server_resources)
    self.assertEqual(2, len(adapter.staged_configs))

    adapter.failure = None
    self.assertTrue(lifecycle.teardown_from_journal(
        self.intent, self.plan, RUN, self.root, adapter))
    final = attempt_journal.load_journal(RUN, self.intent_raw, adapter)
    self.assertEqual("complete", final["state"])
    self.assertFalse(adapter.staged_configs)
    self.assertNotIn(("podman-secret", lifecycle.SECRET_NAME), adapter.server_resources)
    self.assertFalse(adapter.objects)
    self.assertFalse(adapter.volumes)

  def test_partial_teardown_preflights_every_resource_before_removal(self):
    adapter = FakeAdapter()
    adapter.failure = "read_container"
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)
    adapter.failure = None
    keycloak = adapter.objects[("container", "container-keycloak")]
    keycloak["labels"] = {"io.decent.lifecycle.run-id": "b" * 32}
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.teardown_from_journal(
          self.intent, self.plan, RUN, self.root, adapter)
    self.assertFalse(any(event[0] == "remove_exact_resource" for event in adapter.events))
    self.assertIn(("network", "network-exact"), adapter.objects)
    self.assertIn(f"issue74-keycloak-data-{RUN}", adapter.volumes)

  def test_partial_deploy_journal_teardown_resolves_lost_container_create(self):
    adapter = FakeAdapter()
    adapter.failure = "read_container"
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)
    journal = attempt_journal.load_journal(RUN, self.intent_raw, adapter)
    self.assertIsNone(adapter.ownership_record)
    keycloak = next(item for item in journal["resources"]
                    if item["kind"] == "keycloak-container")
    self.assertEqual("creating", keycloak["state"])
    self.assertIsNone(keycloak.get("resource_id"))

    adapter.failure = None
    self.assertTrue(lifecycle.teardown_from_journal(
        self.intent, self.plan, RUN, self.root, adapter))
    final = attempt_journal.load_journal(RUN, self.intent_raw, adapter)
    self.assertEqual("complete", final["state"])
    self.assertTrue(all(item["state"] == "absent" for item in final["resources"]))
    self.assertEqual({}, adapter.volumes)
    self.assertFalse(adapter.objects)
    removals = [event for event in adapter.events if event[0] == "remove_exact_resource"]
    self.assertEqual(["keycloak-container", "keycloak-data-volume", "network"],
                     [event[1] for event in removals])
    self.assertTrue(lifecycle.teardown_from_journal(
        self.intent, self.plan, RUN, self.root, adapter))
    self.assertEqual(3, len([event for event in adapter.events
                             if event[0] == "remove_exact_resource"]))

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
