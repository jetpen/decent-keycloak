"""Offline contract tests for the run-intent-derived deploy plan."""
from __future__ import annotations

import copy
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from hashlib import sha256
from datetime import datetime, timezone
from unittest.mock import patch

from scripts import issue74_deploy_plan as deploy_plan
from scripts import keycloakctl_cli

ROOT = Path(__file__).resolve().parents[1]
RUN = "a" * 32
PROVIDER = "sha256:" + "1" * 64
RP = "sha256:" + "2" * 64
TARGET = {"tailscale_node_id": "node-opaque", "dns_name": "host.example",
          "os_account": "runner"}
CONFIG = b'{"version":1,"profile":"readiness","engine":"podman","remote":{"target_host":"ssh-alias","target_dns_name":"host.example","target_user":"runner"}}\n'


def intent_document():
  return {
    "document_type": "keycloakctl-local-run-intent", "schema_version": 3,
    "run_id": RUN, "profile": "readiness", "config_sha256": sha256(CONFIG).hexdigest(),
    "baseline_sha256": "a" * 64, "projection_sha256": "b" * 64,
    "run_plan_sha256": "c" * 64,
    "baseline_pointer": {"baseline_id": "base-1", "revision": 1, "sha256": "a" * 64},
    "target": copy.deepcopy(TARGET),
    "operations": ["local-preflight", "local-build", "local-test"],
    "planned_remote_operations": ["publish", "deploy"], "case_ids": [],
    "assigned_operators": {"principals": ["operator@example.net"], "scope_ref": "scope/operators"},
    "build_sha256": "d" * 64, "test_source_sha256": "e" * 64,
    "source_manifest_sha256": "f" * 64, "source_manifest_count": 1,
    "cli_helper_sha256": "1" * 64, "provider_image_id": PROVIDER,
    "rp_fixture_image_id": RP, "build_receipt_sha256": "2" * 64,
    "test_receipt_sha256": "3" * 64, "status": "verified", "scope": "local-only",
  }


def intent_bytes():
  return json.dumps(intent_document(), sort_keys=True, separators=(",", ":")).encode("ascii")


class DeployPlanTest(unittest.TestCase):
  def setUp(self):
    temporary = tempfile.TemporaryDirectory(prefix="issue74-deploy-plan-")
    self.addCleanup(temporary.cleanup)
    self.root = Path(temporary.name).resolve()
    self.run_directory = self.root / "target/keycloakctl/runs" / RUN
    self.run_directory.mkdir(parents=True, mode=0o700)
    self.intent = intent_bytes()
    self.root_patch = patch.object(deploy_plan, "ROOT", self.root)
    self.root_patch.start()
    self.addCleanup(self.root_patch.stop)
    schema_dir = self.root / "config/keycloakctl"
    schema_dir.mkdir(parents=True, exist_ok=True)
    (schema_dir / "issue74-deploy-plan.schema.json").write_bytes(
        (ROOT / "config/keycloakctl/issue74-deploy-plan.schema.json").read_bytes())

  def test_plan_binds_current_config_target_and_both_exact_run_images(self):
    with patch.object(deploy_plan, "utc_now", return_value=datetime(2026, 12, 1, 0, 30,
                                                                     tzinfo=timezone.utc)):
      record = deploy_plan.build_plan(RUN, self.intent, CONFIG)
    self.assertEqual({"document_type", "schema_version", "run_id", "intent_sha256",
                      "config_sha256", "target", "resources", "status"}, set(record))
    self.assertEqual("keycloakctl-local-deploy-plan", record["document_type"])
    self.assertEqual(sha256(self.intent).hexdigest(), record["intent_sha256"])
    self.assertEqual(sha256(CONFIG).hexdigest(), record["config_sha256"])
    self.assertEqual(TARGET, record["target"])
    self.assertEqual("local-intent-only", record["status"])
    self.assertEqual([
      {"role": "provider", "resource_id": f"decent-keycloak-provider-{RUN}",
       "owner_run_id": RUN, "image_id": PROVIDER, "state": "not_started"},
      {"role": "rp-fixture", "resource_id": f"decent-keycloak-rp-fixture-{RUN}",
       "owner_run_id": RUN, "image_id": RP, "state": "not_started"},
    ], record["resources"])

  def test_schema_v3_plan_has_no_expiry_window_and_alias_is_not_target_identity(self):
    document = intent_document()
    raw = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("ascii")
    alias_config = CONFIG.replace(b"ssh-alias", b"a-different-ssh-alias")
    document["config_sha256"] = sha256(alias_config).hexdigest()
    raw = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("ascii")
    now = datetime(2030, 1, 1, 0, 0, tzinfo=timezone.utc)
    with patch.object(deploy_plan, "utc_now", return_value=now):
      record = deploy_plan.build_plan(RUN, raw, alias_config)
    self.assertEqual(TARGET, record["target"])
    self.assertEqual("local-intent-only", record["status"])

    with self.assertRaises(deploy_plan.DeployPlanRejected):
      deploy_plan.build_plan(RUN, self.intent, CONFIG + b" ")
    with self.assertRaises(deploy_plan.DeployPlanRejected):
      deploy_plan.build_plan("b" * 32, self.intent, CONFIG)

  def test_v6_plan_binds_caddy_and_preserves_private_backend_topology(self):
    document = intent_document()
    document["schema_version"] = 6
    document["helper_jar_sha256"] = "4" * 64
    document.pop("planned_remote_operations")
    document["remote_operations"] = ["preflight", "publish", "deploy", "configure", "verify-readiness"]
    document["cleanup_operations"] = ["teardown"]
    document["target"]["ip_address"] = "100.64.0.2"
    config = json.dumps({"version": 3, "profile": "readiness", "engine": "podman",
      "remote": {"target_host": "ssh-alias", "target_dns_name": "host.example",
        "target_user": "runner", "target_ip": "100.64.0.2", "proxy_ip": "100.64.0.2",
        "proxy_topology": "same-host", "public_origin": "https://host.example:8443",
        "rp_public_origin": "https://host.example:8443", "assetlinks_origin": "https://host.example",
        "assetlinks_sha256": "6" * 64, "route_attested": False}},
      sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
    document["config_sha256"] = sha256(config).hexdigest()
    document["caddy_image_id"] = "sha256:" + "4" * 64
    document["caddyfile_sha256"] = "5" * 64
    document["assetlinks_sha256"] = "6" * 64
    document["caddy_tls"] = {"source": "tailscale-issued-https",
      "certificate_ref": "tls/certificate.pem", "private_key_ref": "tls/private-key.pem",
      "directory_mode": "0700", "private_key_mode": "0600", "mount_mode": "read-only"}
    document["run_topology"] = {
      "network_scope": "run-scoped-private-podman-network",
      "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
                "published_ports": [443, 8443]},
      "backends": {"host_published_ports": []},
    }
    raw = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("ascii")
    plan = deploy_plan.build_plan(RUN, raw, config)
    self.assertEqual(2, plan["schema_version"])
    self.assertEqual(["provider", "rp-fixture", "caddy"],
                     [resource["role"] for resource in plan["resources"]])
    self.assertEqual("sha256:" + "4" * 64, plan["resources"][2]["image_id"])
    self.assertEqual("100.64.0.2", plan["run_topology"]["caddy"]["host_ip"])
    self.assertEqual([], plan["run_topology"]["backends"]["host_published_ports"])
    self.assertEqual("5" * 64, plan["caddyfile_sha256"])
    self.assertEqual("6" * 64, plan["assetlinks_sha256"])
    self.assertEqual(document["caddy_tls"], plan["caddy_tls"])

    # The sealed config's Asset Links bytes and target address are part of the
    # same v6 deployment contract; a self-consistent but divergent intent must
    # not produce an executable plan.
    for field, mutate in (
        ("assetlinks_sha256", lambda candidate: candidate.__setitem__("assetlinks_sha256", "7" * 64)),
        ("run_topology", lambda candidate: candidate["run_topology"]["caddy"].__setitem__("host_ip", "100.64.0.3")),
        ("run_topology", lambda candidate: candidate["run_topology"]["backends"].__setitem__("host_published_ports", [18080])),
    ):
      candidate = copy.deepcopy(document)
      mutate(candidate)
      candidate_raw = json.dumps(candidate, sort_keys=True, separators=(",", ":")).encode("ascii")
      with self.subTest(field=field, mutation=mutate), self.assertRaises(deploy_plan.DeployPlanRejected):
        deploy_plan.build_plan(RUN, candidate_raw, config)

  def test_v8_plan_is_v3_with_only_8443_and_no_assetlinks_caddy_artifact(self):
    document = intent_document()
    document.update(schema_version=8,
        remote_operations=["preflight", "publish", "deploy", "configure", "verify-readiness"],
        cleanup_operations=["teardown"], caddy_image_id="sha256:" + "4" * 64,
        caddyfile_sha256="5" * 64, assetlinks_sha256="6" * 64,
        caddy_tls={"source": "tailscale-issued-https",
          "certificate_ref": "tls/certificate.pem", "private_key_ref": "tls/private-key.pem",
          "directory_mode": "0700", "private_key_mode": "0600", "mount_mode": "read-only"},
        run_topology={"network_scope": "run-scoped-private-podman-network",
          "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
            "published_ports": [8443]},
          "backends": {"host_published_ports": []}},
        assetlinks_dependency={"owner": "host-tailscale-serve",
          "mode": "persistent-read-only", "run_owned_caddy": "forbidden"})
    document.pop("planned_remote_operations", None)
    document.pop("helper_jar_sha256", None)
    document["target"]["ip_address"] = "100.64.0.2"
    config = json.loads(CONFIG)
    config.update(version=4)
    config["remote"].update(target_ip="100.64.0.2", proxy_ip="100.64.0.2",
        proxy_topology="same-host", public_origin="https://host.example:8443",
        rp_public_origin="https://host.example:8443", assetlinks_origin="https://host.example",
        assetlinks_sha256="6" * 64, assetlinks_dependency={"owner": "host-tailscale-serve",
          "mode": "persistent-read-only", "run_owned_caddy": "forbidden"}, route_attested=False)
    config_raw = json.dumps(config, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    document["config_sha256"] = sha256(config_raw).hexdigest()
    raw = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
    plan = deploy_plan.build_plan(RUN, raw, config_raw)
    self.assertEqual(3, plan["schema_version"])
    self.assertEqual(["provider", "rp-fixture", "caddy"],
                     [item["role"] for item in plan["resources"]])
    self.assertEqual([8443], plan["run_topology"]["caddy"]["published_ports"])
    self.assertEqual(document["assetlinks_dependency"], plan["assetlinks_dependency"])
    self.assertNotIn("assetlinks_sha256", plan)

  def test_v7_plan_binds_caddy_without_helper_digest(self):
    document = intent_document()
    document.update(schema_version=7,
        remote_operations=["preflight", "publish", "deploy", "configure", "verify-readiness"],
        cleanup_operations=["teardown"], caddy_image_id="sha256:" + "4" * 64,
        caddyfile_sha256="5" * 64, assetlinks_sha256="6" * 64,
        caddy_tls={"source": "tailscale-issued-https",
          "certificate_ref": "tls/certificate.pem", "private_key_ref": "tls/private-key.pem",
          "directory_mode": "0700", "private_key_mode": "0600", "mount_mode": "read-only"},
        run_topology={"network_scope": "run-scoped-private-podman-network",
          "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
            "published_ports": [443, 8443]},
          "backends": {"host_published_ports": []}})
    document.pop("planned_remote_operations")
    document.pop("helper_jar_sha256", None)
    document["target"]["ip_address"] = "100.64.0.2"
    config = json.dumps({"version": 3, "profile": "readiness", "engine": "podman",
      "remote": {"target_host": "ssh-alias", "target_dns_name": "host.example",
        "target_user": "runner", "target_ip": "100.64.0.2", "proxy_ip": "100.64.0.2",
        "proxy_topology": "same-host", "public_origin": "https://host.example:8443",
        "rp_public_origin": "https://host.example:8443", "assetlinks_origin": "https://host.example",
        "assetlinks_sha256": "6" * 64, "route_attested": False}},
      sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
    document["config_sha256"] = sha256(config).hexdigest()
    raw = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("ascii")

    plan = deploy_plan.build_plan(RUN, raw, config)

    self.assertEqual(2, plan["schema_version"])
    self.assertEqual(["provider", "rp-fixture", "caddy"],
                     [resource["role"] for resource in plan["resources"]])
    self.assertNotIn("helper_jar_sha256", plan)
    self.assertEqual(document["run_topology"], plan["run_topology"])

  def test_v5_run_intent_requires_helper_jar_hash_and_keeps_v1_to_v4_readers(self):
    versions = []
    for version in (1, 2, 3, 4):
      document = intent_document()
      document["schema_version"] = version
      document.pop("planned_remote_operations", None)
      document.pop("window", None)
      document.pop("remote_operations", None)
      document.pop("cleanup_operations", None)
      if version == 1:
        document["window"] = {"starts_at": "2026-01-01T00:00:00Z",
                               "ends_at": "2026-01-02T00:00:00Z",
                               "cleanup_grace": {"starts_at": "2026-01-02T00:00:00Z",
                                                  "ends_at": "2026-01-03T00:00:00Z"}}
      elif version == 2:
        document["window"] = {"starts_at": "2026-01-01T00:00:00Z",
                               "ends_at": "2026-01-02T00:00:00Z",
                               "cleanup_grace": {"starts_at": "2026-01-02T00:00:00Z",
                                                  "ends_at": "2026-01-03T00:00:00Z"}}
        document["planned_remote_operations"] = ["publish"]
      elif version == 3:
        document["planned_remote_operations"] = ["publish", "deploy"]
      else:
        document["remote_operations"] = []
        document["cleanup_operations"] = ["teardown"]
      keycloakctl_cli.validate_run_intent_document(document)
      versions.append(version)
    v5 = intent_document()
    v5["schema_version"] = 5
    v5.pop("planned_remote_operations")
    v5["remote_operations"] = []
    v5["cleanup_operations"] = ["teardown"]
    v5["helper_jar_sha256"] = "4" * 64
    keycloakctl_cli.validate_run_intent_document(v5)
    self.assertEqual([1, 2, 3, 4], versions)
    import jsonschema
    plan_schema = json.loads((ROOT / "config/keycloakctl/issue74-local-run-plan.schema.json").read_bytes())
    plan_validator = jsonschema.Draft202012Validator(plan_schema)
    selected_plan = {"document_type": "keycloakctl-local-run-plan", "schema_version": 5,
        "profile": "readiness", "scope": "local-only",
        "operations": ["local-preflight", "local-build", "local-test"],
        "remote_operations": [], "cleanup_operations": ["teardown"], "case_ids": [],
        "assigned_operators": {"principals": ["operator"], "scope_ref": "scope"},
        "helper_jar_sha256": "4" * 64}
    self.assertFalse(list(plan_validator.iter_errors(selected_plan)))
    selected_plan["schema_version"] = 4
    self.assertTrue(list(plan_validator.iter_errors(selected_plan)))
    selected_plan.pop("helper_jar_sha256")
    self.assertFalse(list(plan_validator.iter_errors(selected_plan)))
    selected_plan["schema_version"] = 5
    selected_plan["helper_jar_sha256"] = "bad"
    self.assertTrue(list(plan_validator.iter_errors(selected_plan)))
    for bad in ("not-a-digest", None, True):
      candidate = copy.deepcopy(v5)
      candidate["helper_jar_sha256"] = bad
      with self.subTest(helper_jar_sha256=bad), self.assertRaises(ValueError):
        keycloakctl_cli.validate_run_intent_document(candidate)

  def test_v7_readiness_local_plan_omits_helper_digest_and_v6_contract_is_unchanged(self):
    import jsonschema
    plan_schema = json.loads((ROOT / "config/keycloakctl/issue74-local-run-plan.schema.json").read_bytes())
    validator = jsonschema.Draft202012Validator(plan_schema)
    plan = {"document_type": "keycloakctl-local-run-plan", "schema_version": 7,
        "profile": "readiness", "scope": "local-only",
        "operations": ["local-preflight", "local-build", "local-test"],
        "remote_operations": [], "cleanup_operations": ["teardown"], "case_ids": [],
        "assigned_operators": {"principals": ["operator"], "scope_ref": "scope"},
        "caddy_image_id": "sha256:" + "a" * 64}
    self.assertFalse(list(validator.iter_errors(plan)))
    plan["helper_jar_sha256"] = "4" * 64
    self.assertTrue(list(validator.iter_errors(plan)))

    v6 = copy.deepcopy(plan)
    v6["schema_version"] = 6
    self.assertFalse(list(validator.iter_errors(v6)))
    v6.pop("helper_jar_sha256")
    self.assertTrue(list(validator.iter_errors(v6)))

    qualification = copy.deepcopy(plan)
    qualification.pop("helper_jar_sha256")
    qualification.update(profile="qualification", case_ids=[
        "LOGIN-01", "TLS-01", "TLS-02", "NEG-01", "NEG-02", "NEG-03",
        "NEG-04", "NEG-05", "NEG-06", "NEG-07"])
    self.assertTrue(list(validator.iter_errors(qualification)))

  def test_v4_deploy_plan_persists_and_reads_back_cleanup_only_intent_scope(self):
    document = intent_document()
    document["schema_version"] = 4
    document.pop("planned_remote_operations")
    document.pop("window", None)
    document["remote_operations"] = []
    document["cleanup_operations"] = ["teardown"]
    keycloakctl_cli.validate_run_intent_document(document)
    raw = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("ascii")
    intent_path = self.run_directory / "run-intent.json"
    intent_path.write_bytes(raw)
    intent_path.chmod(0o600)
    sealed_intent_raw = intent_path.read_bytes()
    self.assertEqual(raw, sealed_intent_raw)

    now = datetime(2026, 12, 1, 0, 30, tzinfo=timezone.utc)
    with patch.object(deploy_plan, "utc_now", return_value=now):
      plan = deploy_plan.persist_plan(RUN, sealed_intent_raw, CONFIG, root=self.root)
      readback = deploy_plan.read_plan(RUN, sealed_intent_raw, CONFIG, root=self.root)

    self.assertEqual(plan, readback)
    self.assertEqual("local-intent-only", readback["status"])
    self.assertEqual(TARGET, readback["target"])
    self.assertEqual("sha256:" + "1" * 64, readback["resources"][0]["image_id"])

  def test_v4_deploy_plan_accepts_full_run_allowlist_and_rejects_scope_mutations(self):
    allowed = ["preflight", "publish", "deploy", "configure", "verify-readiness", "teardown"]
    document = intent_document()
    document["schema_version"] = 4
    document.pop("planned_remote_operations")
    document.pop("window", None)
    document["remote_operations"] = list(keycloakctl_cli.REMOTE_OPERATIONS_BY_PROFILE["readiness"])
    document["cleanup_operations"] = ["teardown"]
    allowed = document["remote_operations"]
    raw = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("ascii")
    self.assertEqual(TARGET, deploy_plan._validate_intent(RUN, raw, CONFIG)["target"])
    for mutation in (
        lambda value: value.update(remote_operations=["publish", "deploy", "configure"]),
        lambda value: value.update(remote_operations=["verify-readiness", "configure", "deploy", "publish"]),
        lambda value: value.update(remote_operations=["publish", "deploy", "configure", "verify-readiness", "teardown"]),
    ):
      candidate = copy.deepcopy(document)
      mutation(candidate)
      candidate_raw = json.dumps(candidate, sort_keys=True, separators=(",", ":")).encode("ascii")
      with self.subTest(candidate=candidate), self.assertRaises(deploy_plan.DeployPlanRejected):
        deploy_plan.build_plan(RUN, candidate_raw, CONFIG)
    qualification = copy.deepcopy(document)
    qualification["profile"] = "qualification"
    qualification["case_ids"] = ["LOGIN-01", "TLS-01", "TLS-02", *(f"NEG-{number:02d}" for number in range(1, 8))]
    qualification["remote_operations"] = list(keycloakctl_cli.REMOTE_OPERATIONS_BY_PROFILE["qualification"])
    qualification["cleanup_operations"] = ["teardown"]
    qualification_config = CONFIG.replace(b"readiness", b"qualification")
    qualification["config_sha256"] = sha256(qualification_config).hexdigest()
    qualification_raw = json.dumps(qualification, sort_keys=True, separators=(",", ":")).encode("ascii")
    self.assertEqual(TARGET, deploy_plan._validate_intent(RUN, qualification_raw, qualification_config)["target"])

  def test_plan_rejects_wrong_scope_changed_config_wrong_target_or_wrong_image(self):
    mutations = (
      lambda doc: doc.update(schema_version=2),
      lambda doc: doc.update(planned_remote_operations=["publish"]),
      lambda doc: doc.update(status="unverified"),
    )
    for mutate in mutations:
      document = intent_document()
      mutate(document)
      raw = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("ascii")
      with self.subTest(document=document), self.assertRaises(deploy_plan.DeployPlanRejected):
        deploy_plan.build_plan(RUN, raw, CONFIG)
    alias_config = CONFIG.replace(b"ssh-alias", b"other-alias")
    alias_intent = copy.deepcopy(intent_document())
    alias_intent["config_sha256"] = sha256(alias_config).hexdigest()
    alias_raw = json.dumps(alias_intent, sort_keys=True, separators=(",", ":")).encode("ascii")
    with patch.object(deploy_plan, "utc_now", return_value=datetime(2026, 12, 1, 0, 30, tzinfo=timezone.utc)):
      self.assertEqual(TARGET, deploy_plan.build_plan(RUN, alias_raw, alias_config)["target"])
    with self.assertRaises(deploy_plan.DeployPlanRejected):
      deploy_plan.build_plan(RUN, self.intent, CONFIG + b" ")
    with self.assertRaises(deploy_plan.DeployPlanRejected):
      deploy_plan.build_plan("b" * 32, self.intent, CONFIG)

  def test_persist_is_write_once_and_readback_revalidates_exact_inputs(self):
    now = datetime(2026, 12, 1, 0, 30, tzinfo=timezone.utc)
    with patch.object(deploy_plan, "utc_now", return_value=now):
      record = deploy_plan.build_plan(RUN, self.intent, CONFIG)
      stored = deploy_plan.persist_plan(RUN, self.intent, CONFIG, root=self.root)
    path = self.run_directory / deploy_plan.FILENAME
    original = path.read_bytes()
    self.assertEqual(record, stored)
    self.assertEqual(0o600, path.stat().st_mode & 0o777)
    with patch.object(deploy_plan, "utc_now", return_value=now):
      self.assertEqual(record, deploy_plan.read_plan(RUN, self.intent, CONFIG, root=self.root))
    with self.assertRaises(deploy_plan.DeployPlanRejected):
      deploy_plan.persist_plan(RUN, self.intent, CONFIG + b" ", root=self.root)
    self.assertEqual(original, path.read_bytes())

    with self.assertRaises(deploy_plan.DeployPlanRejected):
      deploy_plan.read_plan(RUN, self.intent, CONFIG + b" ", root=self.root)

  def test_interrupted_private_write_is_cleaned_without_success_record(self):
    real_write = os.write
    calls = []

    def interrupted(fd, data):
      calls.append(len(data))
      real_write(fd, data[:9])
      raise OSError("synthetic interruption")

    with (patch.object(deploy_plan.os, "write", side_effect=interrupted),
          patch.object(deploy_plan, "utc_now", return_value=datetime(
              2026, 12, 1, 0, 30, tzinfo=timezone.utc))):
      with self.assertRaises(deploy_plan.DeployPlanRejected):
        deploy_plan.persist_plan(RUN, self.intent, CONFIG, root=self.root)
    self.assertEqual(1, len(calls))
    self.assertEqual([], list(self.run_directory.iterdir()))

  def test_concurrent_identical_plan_persist_is_idempotent_after_write_once_race(self):
    now = datetime(2026, 12, 1, 0, 30, tzinfo=timezone.utc)
    barrier = threading.Barrier(2)
    real_link = os.link

    def synchronized_link(*args, **kwargs):
      barrier.wait(timeout=5)
      return real_link(*args, **kwargs)

    with (patch.object(deploy_plan.os, "link", side_effect=synchronized_link),
          patch.object(deploy_plan, "utc_now", return_value=now),
          ThreadPoolExecutor(max_workers=2) as pool):
      futures = [pool.submit(deploy_plan.persist_plan, RUN, self.intent, CONFIG,
                             root=self.root) for _ in range(2)]
      results = [future.result(timeout=10) for future in futures]

    expected = deploy_plan.build_plan(RUN, self.intent, CONFIG, now=now)
    self.assertEqual([expected, expected], results)
    path = self.run_directory / deploy_plan.FILENAME
    self.assertEqual(deploy_plan._canonical(expected), path.read_bytes())
    self.assertEqual([deploy_plan.FILENAME],
                     [entry.name for entry in self.run_directory.iterdir()])

  def test_existing_conflicting_plan_is_never_overwritten(self):
    path = self.run_directory / deploy_plan.FILENAME
    conflict = b'{"independent":"writer"}\n'
    path.write_bytes(conflict)
    path.chmod(0o600)
    with self.assertRaises(deploy_plan.DeployPlanRejected):
      deploy_plan.persist_plan(RUN, self.intent, CONFIG, root=self.root)
    self.assertEqual(conflict, path.read_bytes())


if __name__ == "__main__":
  unittest.main()
