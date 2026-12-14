"""Offline tests for the Issue #74 deployment ownership record contract."""
from __future__ import annotations

import copy
import json
import unittest
from hashlib import sha256
from pathlib import Path

from scripts import issue74_deployment_record as ownership
from scripts import keycloakctl_local_gates
from scripts.test_issue74_deploy_plan import intent_document as base_intent_document


RUN = "a" * 32
INTENT_RAW = b'{"run_id":"' + RUN.encode("ascii") + b'"}'
INTENT = sha256(INTENT_RAW).hexdigest()
def _v5_intent_bytes():
  intent = base_intent_document()
  intent["schema_version"] = 5
  intent.pop("planned_remote_operations")
  intent["remote_operations"] = []
  intent["cleanup_operations"] = ["teardown"]
  intent["helper_jar_sha256"] = "1" * 64
  intent["provider_image_id"] = "sha256:" + "6" * 64
  intent["rp_fixture_image_id"] = "sha256:" + "7" * 64
  intent["target"]["ip_address"] = "100.64.0.2"
  return json.dumps(intent, sort_keys=True, separators=(",", ":")).encode("ascii")


V5_INTENT_RAW = _v5_intent_bytes()
V5_INTENT = sha256(V5_INTENT_RAW).hexdigest()
RECORD = {
  "document_type": "keycloakctl-local-deployment-resources",
  "schema_version": 1,
  "run_id": RUN,
  "intent_sha256": INTENT,
  "resources": [
    {"kind": "container", "resource_id": "ctr-opaque-01", "owner_run_id": RUN},
    {"kind": "realm-data", "resource_id": "realm-data-ref", "owner_run_id": RUN},
    {"kind": "temporary-config", "resource_id": "cfg-ref", "owner_run_id": RUN},
    {"kind": "temporary-credential", "resource_id": "credential-ref", "owner_run_id": RUN},
    {"kind": "proxy-process", "resource_id": "proxy-ref", "owner_run_id": RUN},
    {"kind": "funnel-config", "resource_id": "funnel-ref", "owner_run_id": RUN},
  ],
}


class FakeAdapter:
  def __init__(self, resources, unrelated=(), retained=()):
    self.resources = dict(resources)
    self.unrelated = set(unrelated)
    self.retained = set(retained)
    self.removed = []
    self.reads = []
    self.fail_remove_once = False
    self.fail_remove_id = None

  def read_owner(self, kind, resource_id):
    self.reads.append((kind, resource_id))
    return self.resources.get((kind, resource_id))

  def remove(self, kind, resource_id):
    key = (kind, resource_id)
    self.removed.append(key)
    if self.fail_remove_once or resource_id == self.fail_remove_id:
      self.fail_remove_once = False
      self.fail_remove_id = None
      raise RuntimeError("synthetic removal interruption")
    self.resources.pop(key, None)


class OwnershipRecordTest(unittest.TestCase):
  def test_exact_owned_resources_plan_remove_and_verify_with_fake_adapter(self):
    expected = {(item["kind"], item["resource_id"]): RUN for item in RECORD["resources"]}
    unrelated = {("container", "other-run-container")}
    immutable = {("image", "transferred-image-id"), ("evidence", "local-evidence-ref")}
    adapter = FakeAdapter({**expected, **{item: "other-run" for item in unrelated}, **{item: "retained" for item in immutable}}, unrelated, immutable)
    targets = ownership.teardown_targets(RECORD, RUN, INTENT_RAW, adapter)
    self.assertEqual(list(expected), targets)
    self.assertEqual(list(expected), adapter.reads)
    ownership.teardown_owned(RECORD, RUN, INTENT_RAW, adapter)
    self.assertEqual(set(), set(expected) & set(adapter.resources))
    self.assertTrue(ownership.verify_absent(RECORD, RUN, INTENT_RAW, adapter))
    self.assertEqual(unrelated | immutable, set(adapter.resources))
    self.assertEqual(targets, adapter.removed)

  def test_record_binding_and_closed_shape_fail_before_adapter_access(self):
    for mutate in (
      lambda doc: doc.update(run_id="c" * 32),
      lambda doc: doc.update(intent_sha256="c" * 64),
      lambda doc: doc.update(unexpected="secret-marker-value"),
      lambda doc: doc["resources"][0].update(secret="marker"),
      lambda doc: doc["resources"][0].update(owner_run_id="c" * 32),
      lambda doc: doc["resources"].append(copy.deepcopy(doc["resources"][0])),
      lambda doc: doc["resources"].append({"kind": "realm-data", "resource_id": doc["resources"][0]["resource_id"], "owner_run_id": RUN}),
      lambda doc: doc["resources"][0].update(resource_id="*"),
    ):
      doc = copy.deepcopy(RECORD)
      mutate(doc)
      with self.subTest(doc=doc), self.assertRaises(ownership.RecordRejected):
        ownership.teardown_targets(doc, RUN, INTENT_RAW, FakeAdapter({}))

  def test_absent_recorded_ids_are_skipped_during_preflight(self):
    doc = copy.deepcopy(RECORD)
    doc["resources"] = [{"kind": "container", "resource_id": "absent", "owner_run_id": RUN}]
    adapter = FakeAdapter({})
    self.assertEqual([], ownership.teardown_targets(doc, RUN, INTENT_RAW, adapter))
    self.assertTrue(ownership.teardown_owned(doc, RUN, INTENT_RAW, adapter))
    self.assertEqual([], adapter.removed)

  def test_identity_mismatch_and_failed_readback_fail_closed(self):
    for actual_id in ("different", "unknown", "*"):
      doc = copy.deepcopy(RECORD)
      doc["resources"] = [{"kind": "container", "resource_id": "wanted", "owner_run_id": RUN}]
      adapter = FakeAdapter({("container", actual_id): RUN})
      self.assertEqual([], ownership.teardown_targets(doc, RUN, INTENT_RAW, adapter))
      self.assertEqual([], adapter.removed)

    class BrokenReadback(FakeAdapter):
      def read_owner(self, kind, resource_id):
        raise RuntimeError("unavailable")

    doc = copy.deepcopy(RECORD)
    doc["resources"] = [{"kind": "container", "resource_id": "wanted", "owner_run_id": RUN}]
    adapter = BrokenReadback({})
    with self.assertRaises(ownership.RecordRejected):
      ownership.teardown_owned(doc, RUN, INTENT_RAW, adapter)
    self.assertEqual([], adapter.removed)

  def test_retry_after_failed_fake_remove_requires_exact_owned_readback(self):
    expected = {(item["kind"], item["resource_id"]): RUN for item in RECORD["resources"]}
    adapter = FakeAdapter(expected)
    adapter.fail_remove_once = True
    with self.assertRaises(ownership.RecordRejected):
      ownership.teardown_owned(RECORD, RUN, INTENT_RAW, adapter)
    self.assertTrue(adapter.removed)
    ownership.teardown_owned(RECORD, RUN, INTENT_RAW, adapter)
    self.assertEqual(set(), set(expected) & set(adapter.resources))

  def test_retry_after_partial_delete_skips_absent_and_removes_remaining_owned_ids(self):
    expected = {(item["kind"], item["resource_id"]): RUN for item in RECORD["resources"]}
    adapter = FakeAdapter(expected)
    adapter.fail_remove_id = RECORD["resources"][1]["resource_id"]
    with self.assertRaises(ownership.RecordRejected):
      ownership.teardown_owned(RECORD, RUN, INTENT_RAW, adapter)
    first = (RECORD["resources"][0]["kind"], RECORD["resources"][0]["resource_id"])
    self.assertNotIn(first, adapter.resources)
    removed_before_retry = list(adapter.removed)

    self.assertTrue(ownership.teardown_owned(RECORD, RUN, INTENT_RAW, adapter))
    self.assertEqual(set(), set(expected) & set(adapter.resources))
    self.assertEqual(removed_before_retry + [
      (item["kind"], item["resource_id"]) for item in RECORD["resources"][1:]
    ], adapter.removed)
    self.assertTrue(ownership.verify_absent(RECORD, RUN, INTENT_RAW, adapter))

  def test_foreign_resource_blocks_all_deletes_during_preflight(self):
    expected = {(item["kind"], item["resource_id"]): RUN for item in RECORD["resources"]}
    last = RECORD["resources"][-1]
    expected[(last["kind"], last["resource_id"])] = "foreign-run"
    adapter = FakeAdapter(expected)
    with self.assertRaises(ownership.RecordRejected):
      ownership.teardown_owned(RECORD, RUN, INTENT_RAW, adapter)
    self.assertEqual([], adapter.removed)
    self.assertEqual(expected, adapter.resources)
    self.assertEqual(
      [(item["kind"], item["resource_id"]) for item in RECORD["resources"]],
      adapter.reads,
    )

  def test_empty_resource_record_is_rejected(self):
    doc = copy.deepcopy(RECORD)
    doc["resources"] = []
    adapter = FakeAdapter({})
    with self.assertRaises(ownership.RecordRejected):
      ownership.teardown_owned(doc, RUN, INTENT_RAW, adapter)
    self.assertEqual([], adapter.removed)

  def test_schema_is_closed_and_disclaims_authenticity(self):
    schema = ownership.record_schema()
    self.assertFalse(schema["additionalProperties"])
    self.assertIn("untrusted", schema["description"].lower())
    for disclaimer in ("no deployment", "owner authentication", "proof of ownership", "actual cleanup", "approval", "readiness", "qualification"):
      self.assertIn(disclaimer, schema["description"].lower())
    self.assertTrue(ownership.validate_record(RECORD, RUN, INTENT_RAW))

  def test_v1_reader_is_unchanged_and_v2_binds_exact_observables_without_credentials(self):
    self.assertEqual(1, RECORD["schema_version"])
    self.assertTrue(ownership.validate_record(RECORD, RUN, INTENT_RAW))
    v2 = {
      "document_type": "keycloakctl-local-deployment-resources", "schema_version": 2,
      "run_id": RUN, "intent_sha256": V5_INTENT,
      "helper_jar_sha256": "1" * 64,
      "config_sources": [{"name": "realm-source", "sha256": "2" * 64},
                         {"name": "client-source", "sha256": "3" * 64}],
      "derived_configs": [{"kind": "realm-marker-config", "sha256": "4" * 64,
                           "path": "$HOME/.local/state/keycloakctl/runs/" + RUN + "/realm-marker-config.json",
                           "file_mode": 384, "directory_mode": 448},
                          {"kind": "client-marker-config", "sha256": "5" * 64,
                           "path": "$HOME/.local/state/keycloakctl/runs/" + RUN + "/client-marker-config.json",
                           "file_mode": 384, "directory_mode": 448}],
      "pre_create_locators": [{"kind": "realm", "name": "r-" + RUN,
                                "marker": RUN, "source_sha256": "2" * 64,
                                "config_sha256": "4" * 64},
                               {"kind": "client", "name": "c-" + RUN,
                                "marker": RUN, "source_sha256": "3" * 64,
                                "config_sha256": "5" * 64}],
      "resources": [{"kind": "network", "resource_id": "net-immutable-01",
                     "owner_run_id": RUN},
                    {"kind": "keycloak-data-volume",
                     "resource_id": "issue74-keycloak-data-" + RUN,
                     "owner_run_id": RUN},
                    {"kind": "keycloak-container", "resource_id": "ctr-immutable-01",
                     "owner_run_id": RUN, "image_id": "sha256:" + "6" * 64,
                     "network_id": "net-immutable-01", "container_id": "ctr-immutable-01",
                     "data_volume": "issue74-keycloak-data-" + RUN},
                    {"kind": "rp-container", "resource_id": "ctr-immutable-02",
                     "owner_run_id": RUN, "image_id": "sha256:" + "7" * 64,
                     "network_id": "net-immutable-01", "container_id": "ctr-immutable-02"},
                    {"kind": "realm", "resource_id": "r-" + RUN, "owner_run_id": RUN},
                    {"kind": "client", "resource_id": "client-server-id-02", "owner_run_id": RUN},
                    {"kind": "temporary-admin-account", "resource_id": "admin-" + RUN,
                     "owner_run_id": RUN},
                    {"kind": "verifier-principal", "resource_id": "verifier-client-id",
                     "verifier_user_id": "verifier-user-id", "owner_run_id": RUN},
                    {"kind": "published-endpoint", "resource_id": "public-keycloak",
                     "owner_run_id": RUN, "address": "100.64.0.2", "port": 18080},
                    {"kind": "published-endpoint", "resource_id": "public-rp",
                     "owner_run_id": RUN, "address": "100.64.0.2", "port": 18081},
                    {"kind": "podman-secret", "resource_id": "issue74-bootstrap-admin",
                     "owner_run_id": RUN, "secret_name": "issue74-bootstrap-admin"}],
    }
    self.assertEqual(v2["pre_create_locators"][0]["name"],
                     next(item["resource_id"] for item in v2["resources"] if item["kind"] == "realm"))
    self.assertNotEqual(v2["pre_create_locators"][1]["name"],
                        next(item["resource_id"] for item in v2["resources"] if item["kind"] == "client"))
    self.assertTrue(ownership.validate_record(v2, RUN, V5_INTENT_RAW))

    class NoV2AdapterAccess:
      calls = []
      def read_owner(self, *args): self.calls.append(("read", args))
      def remove(self, *args): self.calls.append(("remove", args))

    no_v2_access = NoV2AdapterAccess()
    for operation in (ownership.teardown_targets, ownership.verify_absent, ownership.teardown_owned):
      with self.subTest(operation=operation.__name__), self.assertRaises(ownership.RecordRejected):
        operation(v2, RUN, V5_INTENT_RAW, no_v2_access)
    self.assertEqual([], no_v2_access.calls)

    for mutate in (
      lambda doc: doc.update(unexpected="x"),
      lambda doc: doc["derived_configs"][0].update(sha256="bad"),
      lambda doc: doc["derived_configs"][0].update(sha256="8" * 64),
      lambda doc: doc["derived_configs"][0].update(path="$HOME/.local/state/keycloakctl/runs/" + "b" * 32 + "/realm-marker-config.json"),
      lambda doc: doc["derived_configs"][0].update(path="$HOME/.local/state/keycloakctl/runs/" + RUN + "/client-marker-config.json"),
      lambda doc: doc["derived_configs"][0].update(file_mode=420),
      lambda doc: doc["derived_configs"][0].update(directory_mode=493),
      lambda doc: doc["derived_configs"].pop(),
      lambda doc: doc["pre_create_locators"][0].update(source_sha256="0" * 64),
      lambda doc: doc["resources"][1].update(image_id="sha256:" + "8" * 64),
      lambda doc: doc["resources"][1].update(kind="rp-container"),
      lambda doc: next(item for item in doc["resources"] if item["kind"] == "realm").update(
          resource_id="r-" + "b" * 32),
      lambda doc: next(item for item in doc["resources"] if item["kind"] == "client").update(
          resource_id=doc["pre_create_locators"][1]["name"]),
      lambda doc: doc["resources"].remove(next(item for item in doc["resources"] if item["kind"] == "realm")),
      lambda doc: doc["resources"].remove(next(item for item in doc["resources"] if item["kind"] == "client")),
      lambda doc: next(item for item in doc["resources"] if item["kind"] == "keycloak-data-volume").update(
          resource_id="issue74-keycloak-data-" + "b" * 32),
      lambda doc: next(item for item in doc["resources"] if item["kind"] == "keycloak-container").update(
          data_volume="foreign-volume"),
      lambda doc: doc["resources"].append({"kind": "published-endpoint", "resource_id": "admin",
          "owner_run_id": RUN, "address": "100.64.0.2", "port": 19000}),
      lambda doc: next(item for item in doc["resources"] if item["kind"] == "published-endpoint" and item["resource_id"] == "public-keycloak").update(address="100.64.0.3"),
      lambda doc: doc.update(helper_jar_sha256="9" * 64),
      lambda doc: next(item for item in doc["resources"] if item["kind"] == "podman-secret").update(secret_name="other-secret"),
      lambda doc: next(item for item in doc["resources"] if item["kind"] == "verifier-principal").update(verifier_user_id=""),
      lambda doc: doc.update(password="never"),
    ):
      candidate = copy.deepcopy(v2)
      mutate(candidate)
      with self.subTest(candidate=candidate), self.assertRaises(ownership.RecordRejected):
        ownership.validate_record(candidate, RUN, V5_INTENT_RAW)

  def test_acceptance_inventories_and_map_include_offline_scope(self):
    module = "scripts.test_issue74_deployment_record"
    self.assertIn("scripts.test_issue74_observed_deployment", keycloakctl_local_gates.PYTHON_TESTS)
    self.assertIn("scripts.test_issue74_target_lifecycle", keycloakctl_local_gates.PYTHON_TESTS)
    self.assertIn("scripts.test_issue74_remote_adapter", keycloakctl_local_gates.PYTHON_TESTS)
    self.assertIn("scripts.test_issue66_case_projection", keycloakctl_local_gates.PYTHON_TESTS)
    self.assertEqual(33, len(keycloakctl_local_gates.PYTHON_TESTS))
    self.assertIn("scripts.test_keycloakctl_qualification_policy", keycloakctl_local_gates.PYTHON_TESTS)
    self.assertIn("scripts.test_keycloakctl_wallet80_artifact", keycloakctl_local_gates.PYTHON_TESTS)
    self.assertEqual(len(keycloakctl_local_gates.PYTHON_TESTS),
                     len(set(keycloakctl_local_gates.PYTHON_TESTS)))
    migration_map = (Path(__file__).resolve().parents[1] / "docs/acceptance/issue-74-offline-migration-map.md").read_text()
    self.assertIn("Canonical 31-module selection", migration_map)
    self.assertIn("This map records the bounded offline/local/CI implementation, including the guarded production deploy/configure/teardown paths and their fake-tool coverage", migration_map)
    self.assertNotIn("offline deploy preparation", migration_map)
    self.assertIn("Deploy writes and reads back a run-intent-bound local plan, then dispatches through the production Tailscale SSH/rootless Podman adapter", migration_map)
    self.assertNotIn("then refuses before starting containers or calling Tailscale", migration_map)
    criteria = [line for line in migration_map.splitlines() if line.startswith(tuple(f"| {number}." for number in range(1, 11)))]
    self.assertEqual(10, len(criteria))
    criterion_nine = next(line for line in criteria if line.startswith("| 9."))
    self.assertIn("observed-record producer", criterion_nine)
    self.assertIn("public command fails closed with unavailable status", criterion_nine)
    self.assertIn("does not claim deployment", criterion_nine)
    self.assertIn("The CLI neither requires nor checks an external approval or revocation/supersession status;", migration_map)
    self.assertIn("every standalone invocation requires `--allow-live` before run-manifest reads", migration_map)
    self.assertNotIn("Revocation/supersession remains an out-of-band check", migration_map)
    self.assertIn("\n| 7. Readiness run initiated with `--allow-live` | Offline production dispatch now exercises discovery plus synthetic RP login and writes a readiness-only inconclusive record; no live readiness operation or public denial observation was performed. | Open |", migration_map)
    self.assertIn("\n| 8. Ten-case qualification/Android/sanitized receipt |", migration_map)


if __name__ == "__main__":
  unittest.main()
