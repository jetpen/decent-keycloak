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

  def test_v1_v2_publish_and_deploy_full_flows_keep_their_historical_window_bindings(self):
    from scripts import keycloakctl_cli as cli
    for version, scope in ((1, None), (2, ["publish"])):
      with self.subTest(version=version):
        document = intent_document()
        document["schema_version"] = version
        if scope is None:
          document.pop("planned_remote_operations", None)
        else:
          document["planned_remote_operations"] = scope
        document["window"] = {"starts_at": "2026-12-01T00:00:00Z", "ends_at": "2026-12-01T01:00:00Z",
            "cleanup_grace": {"starts_at": "2026-12-01T01:00:00Z", "ends_at": "2026-12-01T01:15:00Z"}}
        raw = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("ascii")
        cli.validate_run_intent_document(document)
        self.assertIn(b'"window"', raw)
        self.assertNotEqual(b"", raw)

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