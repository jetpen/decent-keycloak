"""Offline tests for the Issue #74 deployment ownership record contract."""
from __future__ import annotations

import copy
import json
import unittest
from hashlib import sha256
from pathlib import Path

from scripts import issue74_deployment_record as ownership
from scripts import keycloakctl_bootstrap_secret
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


def _v6_intent_bytes():
  from scripts.test_issue74_run_intent_v6 import v5_intent
  intent = v5_intent()
  intent.update(schema_version=6, run_id=RUN,
      caddy_image_id="sha256:" + "8" * 64,
      caddyfile_sha256="9" * 64, assetlinks_sha256="a" * 64,
      caddy_tls={"source": "tailscale-issued-https",
        "certificate_ref": "tls/certificate.pem", "private_key_ref": "tls/private-key.pem",
        "directory_mode": "0700", "private_key_mode": "0600", "mount_mode": "read-only"},
      run_topology={"network_scope": "run-scoped-private-podman-network",
        "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
          "published_ports": [443, 8443]},
        "backends": {"host_published_ports": []}})
  intent["target"]["ip_address"] = "100.64.0.2"
  return json.dumps(intent, sort_keys=True, separators=(",", ":")).encode("ascii")


V6_INTENT_RAW = _v6_intent_bytes()
V6_INTENT = sha256(V6_INTENT_RAW).hexdigest()


def _v3_record():
  network = "issue74-" + RUN
  volume = "issue74-keycloak-data-" + RUN
  base = f"$HOME/.local/state/keycloakctl/runs/{RUN}"
  v6_intent = json.loads(V6_INTENT_RAW)
  resources = [
    {"kind": "network", "resource_id": network, "owner_run_id": RUN},
    {"kind": "keycloak-data-volume", "resource_id": volume, "owner_run_id": RUN},
    {"kind": "keycloak-container", "resource_id": "keycloak-cid", "container_id": "keycloak-cid",
     "owner_run_id": RUN, "image_id": v6_intent["provider_image_id"], "network_id": network,
     "data_volume": volume},
    {"kind": "rp-container", "resource_id": "rp-cid", "container_id": "rp-cid",
     "owner_run_id": RUN, "image_id": v6_intent["rp_fixture_image_id"], "network_id": network},
    {"kind": "caddy-container", "resource_id": "caddy-cid", "container_id": "caddy-cid",
     "owner_run_id": RUN, "image_id": "sha256:" + "8" * 64, "network_id": network},
    {"kind": "realm", "resource_id": "r-" + RUN, "owner_run_id": RUN},
    {"kind": "client", "resource_id": "client-server-id", "owner_run_id": RUN},
    {"kind": "temporary-admin-account", "resource_id": "admin-id", "owner_run_id": RUN},
    {"kind": "verifier-principal", "resource_id": "verifier-client-id",
     "verifier_user_id": "verifier-user-id", "owner_run_id": RUN},
    {"kind": "published-endpoint", "resource_id": "assetlinks-endpoint", "owner_run_id": RUN,
     "address": "100.64.0.2", "port": 443, "container_id": "caddy-cid"},
    {"kind": "published-endpoint", "resource_id": "service-endpoint", "owner_run_id": RUN,
     "address": "100.64.0.2", "port": 8443, "container_id": "caddy-cid"},
    {"kind": "podman-secret", "resource_id": keycloakctl_bootstrap_secret.secret_name(RUN),
     "owner_run_id": RUN, "secret_name": keycloakctl_bootstrap_secret.secret_name(RUN)},
    {"kind": "caddy-config", "resource_id": "caddyfile", "owner_run_id": RUN,
     "path": base + "/Caddyfile", "file_mode": 384, "directory_mode": 448,
     "sha256": "9" * 64},
    {"kind": "caddy-config", "resource_id": "assetlinks", "owner_run_id": RUN,
     "path": base + "/assetlinks.json", "file_mode": 384, "directory_mode": 448,
     "sha256": "a" * 64},
    {"kind": "tls-material-mount", "resource_id": "caddy-tls-cert", "owner_run_id": RUN,
     "path": base + "/tls-cert.pem", "source_ref": "tls/certificate.pem",
     "file_mode": 384, "directory_mode": 448,
     "read_only": True},
    {"kind": "tls-material-mount", "resource_id": "caddy-tls-key", "owner_run_id": RUN,
     "path": base + "/tls-key.pem", "source_ref": "tls/private-key.pem",
     "file_mode": 384, "directory_mode": 448,
     "read_only": True},
  ]
  return {"document_type": "keycloakctl-local-deployment-resources", "schema_version": 3,
    "run_id": RUN, "intent_sha256": V6_INTENT,
    "helper_jar_sha256": "b" * 64,
    "config_sources": [{"name": "realm-source", "sha256": "2" * 64},
      {"name": "client-source", "sha256": "3" * 64}],
    "derived_configs": [{"kind": "realm-marker-config", "sha256": "4" * 64,
      "path": base + "/realm-marker-config.json", "file_mode": 384, "directory_mode": 448},
      {"kind": "client-marker-config", "sha256": "5" * 64,
      "path": base + "/client-marker-config.json", "file_mode": 384, "directory_mode": 448}],
    "pre_create_locators": [{"kind": "realm", "name": "r-" + RUN, "marker": RUN,
      "source_sha256": "2" * 64, "config_sha256": "4" * 64},
      {"kind": "client", "name": "c-" + RUN, "marker": RUN,
      "source_sha256": "3" * 64, "config_sha256": "5" * 64}],
    "caddyfile_sha256": "9" * 64, "assetlinks_sha256": "a" * 64,
    "caddy_tls": {"source": "tailscale-issued-https",
      "certificate_ref": "tls/certificate.pem", "private_key_ref": "tls/private-key.pem",
      "directory_mode": "0700", "private_key_mode": "0600", "mount_mode": "read-only"},
    "run_topology": {"network_scope": "run-scoped-private-podman-network",
      "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
        "published_ports": [443, 8443]},
      "backends": {"host_published_ports": []}},
    "resources": resources}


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

  def test_v3_record_schema_declares_caddy_and_private_backend_bindings(self):
    schema = ownership.record_schema()
    self.assertEqual("urn:decent-keycloak:issue-74:deployment-resources:v4", schema["$id"])
    self.assertIn(3, schema["properties"]["schema_version"]["enum"])
    self.assertIn(4, schema["properties"]["schema_version"]["enum"])
    required_v3 = next(
      branch["then"]["required"] for branch in schema["allOf"]
      if branch["if"]["properties"]["schema_version"]["const"] == 3)
    for field in ("caddyfile_sha256", "assetlinks_sha256", "run_topology", "caddy_tls"):
      self.assertIn(field, required_v3)
      self.assertIn(field, schema["properties"])
    topology = schema["$defs"]["runTopology"]
    self.assertFalse(topology["additionalProperties"])
    self.assertEqual(0, topology["properties"]["backends"]["properties"]["host_published_ports"]["maxItems"])
    self.assertEqual([[443, 8443], [8443]], topology["properties"]["caddy"]["properties"]["published_ports"]["enum"])
    v3_branch = next(branch for branch in schema["allOf"]
        if branch["if"].get("properties", {}).get("schema_version", {}).get("const") == 3)
    self.assertEqual([443, 8443], v3_branch["then"]["properties"]["run_topology"]["properties"]["caddy"]["properties"]["published_ports"]["const"])
    self.assertIn("caddy-container", schema["$defs"]["v3Resource"]["properties"]["kind"]["enum"])

  def test_v5_record_binds_v8_8443_only_without_assetlinks_resources(self):
    intent = json.loads(V6_INTENT_RAW)
    intent.update(schema_version=8, assetlinks_dependency={
        "owner": "host-tailscale-serve", "mode": "persistent-read-only",
        "run_owned_caddy": "forbidden"})
    intent.pop("helper_jar_sha256", None)
    intent["run_topology"]["caddy"]["published_ports"] = [8443]
    intent_raw = json.dumps(intent, sort_keys=True, separators=(",", ":")).encode("ascii")
    record = _v3_record()
    record["schema_version"] = 5
    record["intent_sha256"] = sha256(intent_raw).hexdigest()
    record.pop("helper_jar_sha256", None)
    record["run_topology"]["caddy"]["published_ports"] = [8443]
    record["assetlinks_dependency"] = intent["assetlinks_dependency"]
    record["resources"] = [item for item in record["resources"]
        if not (item["kind"] == "published-endpoint" and item["port"] == 443)
        and not (item["kind"] == "caddy-config" and item["resource_id"] == "assetlinks")]
    self.assertTrue(ownership.validate_record(record, RUN, intent_raw))

  def test_v4_record_binds_v7_intent_without_helper_digest(self):
    intent = json.loads(V6_INTENT_RAW)
    intent["schema_version"] = 7
    intent.pop("helper_jar_sha256")
    intent_raw = json.dumps(intent, sort_keys=True, separators=(",", ":")).encode("ascii")
    record = _v3_record()
    record["schema_version"] = 4
    record["intent_sha256"] = sha256(intent_raw).hexdigest()
    record.pop("helper_jar_sha256")
    self.assertTrue(ownership.validate_record(record, RUN, intent_raw))

    with_helper = copy.deepcopy(record)
    with_helper["helper_jar_sha256"] = "b" * 64
    with self.assertRaises(ownership.RecordRejected):
      ownership.validate_record(with_helper, RUN, intent_raw)

  def test_v3_record_binds_every_v6_intent_identity_before_readback(self):
    record = _v3_record()
    self.assertTrue(ownership.validate_record(record, RUN, V6_INTENT_RAW))
    mutations = (
      lambda value: value.update(caddyfile_sha256="f" * 64),
      lambda value: value.update(assetlinks_sha256="f" * 64),
      lambda value: value["caddy_tls"].update(private_key_ref="tls/other-key.pem"),
      lambda value: next(item for item in value["resources"]
          if item["kind"] == "tls-material-mount" and item["resource_id"] == "caddy-tls-key").update(
              source_ref="tls/other-key.pem"),
      lambda value: value["run_topology"]["caddy"].update(host_ip="100.64.0.3"),
      lambda value: next(item for item in value["resources"] if item["kind"] == "caddy-container").update(
          image_id="sha256:" + "f" * 64),
      lambda value: next(item for item in value["resources"] if item["kind"] == "published-endpoint").update(
          container_id="rp-cid"),
      lambda value: value["resources"].append({"kind": "published-endpoint",
        "resource_id": "backend-port", "owner_run_id": RUN,
        "address": "100.64.0.2", "port": 18080}),
      lambda value: value["resources"][-2].update(read_only=False),
    )
    for index, mutate in enumerate(mutations):
      candidate = copy.deepcopy(record)
      mutate(candidate)
      adapter = FakeAdapter({})
      with self.subTest(mutation=index), self.assertRaises(ownership.RecordRejected):
        ownership.teardown_targets(candidate, RUN, V6_INTENT_RAW, adapter)
      self.assertEqual([], adapter.reads)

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
                    {"kind": "podman-secret", "resource_id": keycloakctl_bootstrap_secret.secret_name(RUN),
                     "owner_run_id": RUN, "secret_name": keycloakctl_bootstrap_secret.secret_name(RUN)}],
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
    self.assertEqual(34, len(keycloakctl_local_gates.PYTHON_TESTS))
    self.assertIn("scripts.test_keycloakctl_qualification_policy", keycloakctl_local_gates.PYTHON_TESTS)
    self.assertIn("scripts.test_keycloakctl_wallet80_artifact", keycloakctl_local_gates.PYTHON_TESTS)
    self.assertEqual(34, len(set(keycloakctl_local_gates.PYTHON_TESTS)))
    migration_map = (Path(__file__).resolve().parents[1] / "docs/acceptance/issue-74-offline-migration-map.md").read_text()
    self.assertIn("Canonical 34-module selection", migration_map)
    self.assertIn("including the public schema-v6/v7/v8 deploy/configure/journal-recovery teardown paths and their fake-adapter coverage", migration_map)
    self.assertNotIn("offline deploy preparation", migration_map)
    self.assertIn("Deploy writes and reads back a run-intent-bound local plan, then dispatches through the production Tailscale SSH/rootless Podman adapter", migration_map)
    self.assertNotIn("then refuses before starting containers or calling Tailscale", migration_map)
    self.assertIn("Public CLI dispatch permits v6/v7/v8 deploy/configure/verify-readiness/teardown only after invocation-local `--allow-live` and exact-intent checks.", migration_map)
    self.assertNotIn("Public v6 readiness remains gated", migration_map)
    self.assertIn("Readiness recovers deployment state from the journal", migration_map)
    self.assertIn("Caddy-only publication at target Tailscale IP :443/:8443 for legacy v6/v7, versus only :8443 for v8 with private backends", migration_map)
    criteria = [line for line in migration_map.splitlines() if line.startswith(tuple(f"| {number}." for number in range(1, 11)))]
    self.assertEqual(10, len(criteria))
    criterion_nine = next(line for line in criteria if line.startswith("| 9."))
    self.assertIn("observed-record producer", criterion_nine)
    self.assertIn("Public CLI dispatch permits v6/v7/v8 deploy/configure/verify-readiness/teardown only after invocation-local `--allow-live` and exact-intent checks.", criterion_nine)
    self.assertIn("teardown recovers and removes only exact run-owned resources", criterion_nine)
    self.assertNotIn("deploy/configure/teardown still reject v6", criterion_nine)
    self.assertIn("The CLI neither requires nor checks an external approval or revocation/supersession status;", migration_map)
    self.assertIn("every standalone invocation requires `--allow-live` before run-manifest reads", migration_map)
    self.assertNotIn("Revocation/supersession remains an out-of-band check", migration_map)
    self.assertIn("\n| 7. Readiness run initiated with `--allow-live` | The current run `c4ac1186914a4307a68a020ee73775ab` reached readiness but failed at RP issuer discovery (HTTP 400; sanitized `issuer-discovery-fetch-failed`). No readiness-pass record was created; this does not satisfy the criterion. | Open |", migration_map)
    self.assertNotIn("preflight validates service-origin TLS without requesting a Keycloak route and checks exact, redirect-free Asset Links bytes", migration_map)
    self.assertNotIn("preflight/readiness implementation", migration_map)
    self.assertIn("\n| 8. Ten-case qualification/Android/sanitized receipt |", migration_map)


if __name__ == "__main__":
  unittest.main()
