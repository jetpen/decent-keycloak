"""Fake-only producer and durable-readback tests for observer artifacts."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from hashlib import sha256
from unittest.mock import patch

from scripts import issue74_observed_deployment as observed

RUN = "a" * 32
PROVIDER = "sha256:" + "1" * 64
RP = "sha256:" + "2" * 64
TARGET = {"tailscale_node_id": "node-opaque", "dns_name": "host.example", "os_account": "runner"}


def full_intent(target=None):
  return {"document_type": "keycloakctl-local-run-intent", "schema_version": 1,
          "run_id": RUN, "profile": "readiness", "config_sha256": "a" * 64,
          "baseline_sha256": "b" * 64, "projection_sha256": "c" * 64,
          "run_plan_sha256": "d" * 64,
          "baseline_pointer": {"baseline_id": "base-1", "revision": 1, "sha256": "b" * 64},
          "target": copy.deepcopy(TARGET if target is None else target),
          "operations": ["local-preflight", "local-build", "local-test"], "case_ids": [],
          "assigned_operators": {"principals": ["operator@example.net"], "scope_ref": "scope/operators"},
          "window": {"starts_at": "2026-12-01T00:00:00Z", "ends_at": "2026-12-01T01:00:00Z",
                     "cleanup_grace": {"starts_at": "2026-12-01T01:00:00Z",
                                       "ends_at": "2026-12-01T01:15:00Z"}},
          "build_sha256": "e" * 64, "test_source_sha256": "f" * 64,
          "source_manifest_sha256": "1" * 64, "source_manifest_count": 1,
          "cli_helper_sha256": "2" * 64, "provider_image_id": PROVIDER,
          "rp_fixture_image_id": RP, "build_receipt_sha256": "5" * 64,
          "test_receipt_sha256": "6" * 64, "status": "verified", "scope": "local-only"}


def encode_intent(value):
  return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


INTENT = encode_intent(full_intent())


def fixture():
  return {"document_type": "keycloakctl-observed-deployment", "schema_version": 1,
          "run_id": RUN, "intent_sha256": sha256(INTENT).hexdigest(), "target": copy.deepcopy(TARGET),
          "provider_image_id": PROVIDER, "rp_fixture_image_id": RP,
          "containers": [
            {"container_id": "ctr-provider", "role": "provider", "owner_run_id": RUN,
             "image_id": PROVIDER, "target": copy.deepcopy(TARGET)},
            {"container_id": "ctr-rp", "role": "rp-fixture", "owner_run_id": RUN,
             "image_id": RP, "target": copy.deepcopy(TARGET)}]}


class ObservedDeploymentTest(unittest.TestCase):
  def setUp(self):
    self.temporary = tempfile.TemporaryDirectory()
    self.root = Path(self.temporary.name)
    (self.root / "target/keycloakctl/runs" / RUN).mkdir(parents=True, mode=0o700)

  def tearDown(self):
    self.temporary.cleanup()

  def test_fake_observer_facts_persist_and_read_back_exactly_with_restrictive_mode(self):
    source = fixture()
    stored = observed.persist_observation(source, RUN, INTENT, root=self.root)
    self.assertEqual(source, stored)
    self.assertEqual(source, observed.read_observation(RUN, INTENT, root=self.root))
    path = self.root / "target/keycloakctl/runs" / RUN / observed.FILENAME
    self.assertEqual(0o600, path.stat().st_mode & 0o777)
    self.assertEqual(json.dumps(source, sort_keys=True, separators=(",", ":")) + "\n", path.read_text())
    self.assertNotIn("secret", path.read_text().lower())

  def test_foreign_owner_missing_owner_and_wrong_container_image_reject(self):
    for mutation in (
      lambda doc: doc["containers"][0].update(owner_run_id="b" * 32),
      lambda doc: doc["containers"][0].pop("owner_run_id"),
      lambda doc: doc["containers"][0].update(image_id=RP),
    ):
      doc = fixture()
      mutation(doc)
      with self.subTest(doc=doc), self.assertRaises(observed.ObservationRejected):
        observed.validate_observation(doc, RUN, INTENT)

  def test_run_intent_target_and_both_image_binding_mismatches_reject(self):
    for mutation, intent_raw in (
      (lambda doc: doc.update(run_id="b" * 32), INTENT),
      (lambda doc: doc["target"].update(dns_name="other.example"), INTENT),
      (lambda doc: doc.update(provider_image_id=RP), INTENT),
      (lambda doc: doc.update(rp_fixture_image_id=PROVIDER), INTENT),
    ):
      doc = fixture()
      mutation(doc)
      with self.assertRaises(observed.ObservationRejected):
        observed.validate_observation(doc, RUN, intent_raw)
    with self.assertRaises(observed.ObservationRejected):
      observed.validate_observation(fixture(), RUN, b'{"run_id":"' + b"b" * 32 + b'"}')

  def test_full_canonical_intent_is_required_and_exact_bytes_are_bound(self):
    minimal = json.dumps({"run_id": RUN, "target": TARGET, "provider_image_id": PROVIDER,
                          "rp_fixture_image_id": RP}, sort_keys=True, separators=(",", ":")).encode()
    with self.assertRaises(observed.ObservationRejected):
      observed.validate_observation(fixture(), RUN, minimal)
    formatted = encode_intent(full_intent()) + b"\n"
    doc = fixture()
    doc["intent_sha256"] = sha256(formatted).hexdigest()
    self.assertEqual(doc, observed.validate_observation(doc, RUN, formatted))
    with self.assertRaises(observed.ObservationRejected):
      observed.validate_observation(doc, RUN, INTENT)

  def test_registered_ipv4_and_ipv6_formats_accept_and_malformed_addresses_reject(self):
    for address in ("192.0.2.1", "2001:db8::1"):
      target = {**TARGET, "ip_address": address}
      raw = encode_intent(full_intent(target))
      doc = fixture()
      doc["target"] = copy.deepcopy(target)
      for item in doc["containers"]:
        item["target"] = copy.deepcopy(target)
      doc["intent_sha256"] = sha256(raw).hexdigest()
      self.assertEqual(doc, observed.validate_observation(doc, RUN, raw))
    for address in ("999.0.2.1", "2001:db8::xyz", "192.0.2.1/24"):
      target = {**TARGET, "ip_address": address}
      raw = encode_intent(full_intent(target))
      doc = fixture()
      doc["target"] = copy.deepcopy(target)
      for item in doc["containers"]:
        item["target"] = copy.deepcopy(target)
      doc["intent_sha256"] = sha256(raw).hexdigest()
      with self.assertRaises(observed.ObservationRejected):
        observed.validate_observation(doc, RUN, raw)

  def test_container_roles_are_exact_unique_and_tied_to_role_image(self):
    mutations = (
      lambda doc: doc["containers"][0].update(role="rp-fixture"),
      lambda doc: doc["containers"][0].update(image_id=RP),
      lambda doc: doc["containers"].append(copy.deepcopy(doc["containers"][0])),
      lambda doc: doc["containers"].append({**copy.deepcopy(doc["containers"][1]),
                                              "container_id": "ctr-extra", "image_id": PROVIDER,
                                              "role": "provider"}),
      lambda doc: doc["containers"].pop(1),
    )
    for mutation in mutations:
      doc = fixture()
      mutation(doc)
      with self.subTest(containers=doc["containers"]), self.assertRaises(observed.ObservationRejected):
        observed.validate_observation(doc, RUN, INTENT)

  def test_malformed_extra_secret_duplicate_and_foreign_target_facts_reject(self):
    cases = []
    doc = fixture(); doc["password"] = "synthetic-secret"; cases.append(doc)
    doc = fixture(); doc["containers"][0]["secret"] = "synthetic-secret"; cases.append(doc)
    doc = fixture(); doc["containers"][0]["target"]["dns_name"] = "foreign.example"; cases.append(doc)
    doc = fixture(); doc["containers"].append(copy.deepcopy(doc["containers"][0])); cases.append(doc)
    for doc in cases:
      with self.subTest(doc=doc), self.assertRaises(observed.ObservationRejected):
        observed.validate_observation(doc, RUN, INTENT)
    for raw in (b"not json", b'{"run_id":"' + RUN.encode() + b'","run_id":"' + RUN.encode() + b'"}'):
      with self.assertRaises(observed.ObservationRejected):
        observed.validate_observation(fixture(), RUN, raw)

  def test_write_once_conflict_and_interrupted_write_leave_no_partial_success_record(self):
    record = fixture()
    observed.persist_observation(record, RUN, INTENT, root=self.root)
    with self.assertRaises(observed.ObservationRejected):
      observed.persist_observation(record, RUN, INTENT, root=self.root)
    path = self.root / "target/keycloakctl/runs" / RUN / observed.FILENAME
    original = path.read_bytes()
    self.assertEqual(record, observed.read_observation(RUN, INTENT, root=self.root))
    self.assertEqual(original, path.read_bytes())

    other = "c" * 32
    other_root = self.root / "interrupted"
    other_dir = other_root / "target/keycloakctl/runs" / other
    other_dir.mkdir(parents=True, mode=0o700)
    other_intent = encode_intent({**full_intent(), "run_id": other})
    other_facts = fixture()
    other_facts.update(run_id=other, intent_sha256=sha256(other_intent).hexdigest(),
                       target=copy.deepcopy(TARGET), provider_image_id=PROVIDER,
                       rp_fixture_image_id=RP)
    other_facts["containers"] = [
      {"container_id": "ctr-provider-other", "role": "provider", "owner_run_id": other,
       "image_id": PROVIDER, "target": copy.deepcopy(TARGET)},
      {"container_id": "ctr-rp-other", "role": "rp-fixture", "owner_run_id": other,
       "image_id": RP, "target": copy.deepcopy(TARGET)},
    ]
    real_write = os.write
    write_calls = []
    def interrupted(fd, data):
      write_calls.append(len(data[:12]))
      real_write(fd, data[:12])
      raise OSError("interrupt")
    with patch.object(observed.os, "write", side_effect=interrupted):
      with self.assertRaises(observed.ObservationRejected):
        observed.persist_observation(other_facts, other, other_intent, root=other_root)
    self.assertEqual([12], write_calls)
    self.assertFalse((other_dir / observed.FILENAME).exists())
    self.assertEqual([], list(other_dir.iterdir()))

  def test_readback_conflict_rejects_without_replacing_other_artifact(self):
    path = self.root / "target/keycloakctl/runs" / RUN / observed.FILENAME
    path.write_bytes(b"foreign")
    path.chmod(0o600)
    with self.assertRaises(observed.ObservationRejected):
      observed.persist_observation(fixture(), RUN, INTENT, root=self.root)
    self.assertEqual(b"foreign", path.read_bytes())

  def test_existing_local_only_91_record_is_not_observed_evidence(self):
    from scripts import issue74_deployment_record as local_record
    with self.assertRaises(observed.ObservationRejected):
      observed.validate_observation({"document_type": "keycloakctl-local-deployment-resources"}, RUN, INTENT)


if __name__ == "__main__":
  unittest.main()
