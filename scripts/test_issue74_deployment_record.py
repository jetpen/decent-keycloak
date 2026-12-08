"""Offline tests for the Issue #74 deployment ownership record contract."""
from __future__ import annotations

import copy
import unittest
from hashlib import sha256
from pathlib import Path

from scripts import issue74_deployment_record as ownership
from scripts import keycloakctl_local_gates


RUN = "a" * 32
INTENT_RAW = b'{"run_id":"' + RUN.encode("ascii") + b'"}'
INTENT = sha256(INTENT_RAW).hexdigest()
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

  def test_acceptance_inventories_and_map_include_offline_scope(self):
    module = "scripts.test_issue74_deployment_record"
    self.assertIn("scripts.test_issue74_observed_deployment", keycloakctl_local_gates.PYTHON_TESTS)
    self.assertEqual(27, len(keycloakctl_local_gates.PYTHON_TESTS))
    self.assertEqual(len(keycloakctl_local_gates.PYTHON_TESTS),
                     len(set(keycloakctl_local_gates.PYTHON_TESTS)))
    migration_map = (Path(__file__).resolve().parents[1] / "docs/acceptance/issue-74-offline-migration-map.md").read_text()
    criteria = [line for line in migration_map.splitlines() if line.startswith(tuple(f"| {number}." for number in range(1, 11)))]
    self.assertEqual(10, len(criteria))
    criterion_nine = next(line for line in criteria if line.startswith("| 9."))
    self.assertIn("observed-record producer", criterion_nine)
    self.assertIn("public command fails closed with unavailable status", criterion_nine)
    self.assertIn("does not claim deployment", criterion_nine)
    self.assertIn("The CLI neither requires nor checks an external approval or revocation/supersession status;", migration_map)
    self.assertIn("with any remote probe requiring `--allow-live` on that invocation", migration_map)
    self.assertNotIn("Revocation/supersession remains an out-of-band check", migration_map)
    self.assertIn("\n| 7. Readiness run initiated with `--allow-live` | None; no readiness run or remote action has been performed. | Open |", migration_map)
    self.assertIn("\n| 8. Ten-case qualification/Android/sanitized receipt |", migration_map)


if __name__ == "__main__":
  unittest.main()
