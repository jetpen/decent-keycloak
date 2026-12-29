"""Issue #74 v6 run-intent wire-contract regression tests."""
from __future__ import annotations

import copy
import json
import re
from hashlib import sha256
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from scripts import keycloakctl_cli

ROOT = Path(__file__).resolve().parents[1]
IMAGE_ID = "sha256:" + "a" * 64
DIGEST = "b" * 64


def v5_intent():
  return {
    "document_type": "keycloakctl-local-run-intent", "schema_version": 5,
    "run_id": "1" * 32, "profile": "readiness", "config_sha256": DIGEST,
    "baseline_sha256": DIGEST, "projection_sha256": DIGEST,
    "run_plan_sha256": DIGEST,
    "baseline_pointer": {"baseline_id": "baseline-1", "revision": 1, "sha256": DIGEST},
    "target": {"tailscale_node_id": "node-1", "dns_name": "login.example.test",
               "ip_address": "100.64.0.2", "os_account": "runner"},
    "operations": ["local-preflight", "local-build", "local-test"],
    "case_ids": [], "assigned_operators": {"principals": ["operator"], "scope_ref": "scope"},
    "remote_operations": ["preflight", "publish", "deploy", "configure", "verify-readiness"],
    "cleanup_operations": ["teardown"], "helper_jar_sha256": DIGEST,
    "build_sha256": DIGEST, "test_source_sha256": DIGEST,
    "source_manifest_sha256": DIGEST, "source_manifest_count": 1,
    "cli_helper_sha256": DIGEST, "provider_image_id": IMAGE_ID,
    "rp_fixture_image_id": IMAGE_ID, "build_receipt_sha256": DIGEST,
    "test_receipt_sha256": DIGEST, "status": "verified", "scope": "local-only",
  }


class RunIntentV6Test(unittest.TestCase):
  def test_v8_template_has_only_service_listener_and_never_serves_assetlinks(self):
    from scripts import issue74_caddyfile
    template = (ROOT / "config/keycloakctl/caddyfile.v8.template").read_bytes()
    rendered = issue74_caddyfile.render_caddyfile_v8(
        template, sha256(template).hexdigest(), "login.example.test").decode()
    self.assertIn("https://login.example.test:8443", rendered)
    self.assertNotIn(":443", rendered)
    self.assertNotIn("assetlinks.json", rendered)
    self.assertIn("reverse_proxy keycloak:8080", rendered)
    self.assertIn("reverse_proxy rp:8081", rendered)

  def test_rendered_caddyfile_strips_untrusted_forwarded_header_on_both_backends(self):
    from scripts import issue74_caddyfile
    template = (ROOT / "config/keycloakctl/caddyfile.template").read_bytes()
    rendered = issue74_caddyfile.render_caddyfile(
        template, sha256(template).hexdigest(), "login.example.test").decode()
    backend_blocks = re.findall(
        r"reverse_proxy\s+(keycloak:8080|rp:8081)\s*\{([^{}]*)\}", rendered)
    self.assertEqual({"keycloak:8080", "rp:8081"},
                     {upstream for upstream, _ in backend_blocks})
    for upstream, block in backend_blocks:
      with self.subTest(upstream=upstream):
        self.assertIn("header_up -Forwarded", block)
    self.assertIn("respond 404", rendered)

  def test_v6_readiness_and_qualification_still_require_helper_jar_digest(self):
    readiness = v5_intent()
    readiness.update(schema_version=6, caddy_image_id=IMAGE_ID,
        caddyfile_sha256="c" * 64, assetlinks_sha256="d" * 64,
        caddy_tls={"source": "tailscale-issued-https",
          "certificate_ref": "tls/certificate.pem",
          "private_key_ref": "tls/private-key.pem",
          "directory_mode": "0700", "private_key_mode": "0600",
          "mount_mode": "read-only"},
        run_topology={"network_scope": "run-scoped-private-podman-network",
          "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
                    "published_ports": [443, 8443]},
          "backends": {"host_published_ports": []}})
    keycloakctl_cli.validate_run_intent_document(readiness)
    readiness.pop("helper_jar_sha256")
    with self.assertRaises(ValueError):
      keycloakctl_cli.validate_run_intent_document(readiness)

  def test_v6_schema_requires_all_run_scoped_caddy_bindings(self):
    document = v5_intent()
    document.update(schema_version=6,
        caddy_image_id=IMAGE_ID,
        caddyfile_sha256="c" * 64,
        assetlinks_sha256="d" * 64,
        caddy_tls={"source": "tailscale-issued-https",
          "certificate_ref": "tls/certificate.pem",
          "private_key_ref": "tls/private-key.pem",
          "directory_mode": "0700", "private_key_mode": "0600",
          "mount_mode": "read-only"},
        run_topology={"network_scope": "run-scoped-private-podman-network",
          "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
                    "published_ports": [443, 8443]},
          "backends": {"host_published_ports": []}})
    keycloakctl_cli.validate_run_intent_document(document)
    for mutate in (
        lambda value: value.pop("caddy_image_id"),
        lambda value: value.update(caddy_image_id="docker.io/library/caddy:2.11.9"),
        lambda value: value.update(caddyfile_sha256="invalid"),
        lambda value: value.update(assetlinks_sha256="invalid"),
        lambda value: value["caddy_tls"].update(private_key_ref="../outside.pem"),
        lambda value: value["caddy_tls"].update(mount_mode="read-write"),
        lambda value: value["run_topology"]["caddy"].update(host_ip="100.64.0.3"),
        lambda value: value["run_topology"]["caddy"].update(published_ports=[443]),
        lambda value: value["run_topology"]["backends"].update(host_published_ports=[8443]),
        lambda value: value["run_topology"].update(network_scope="public"),
    ):
      candidate = copy.deepcopy(document)
      mutate(candidate)
      with self.subTest(document=candidate), self.assertRaises(ValueError):
        keycloakctl_cli.validate_run_intent_document(candidate)

  def test_v8_readiness_intent_uses_8443_and_host_serve_dependency(self):
    document = v5_intent()
    document.update(schema_version=8, caddy_image_id=IMAGE_ID,
        caddyfile_sha256="c" * 64, assetlinks_sha256="d" * 64,
        caddy_tls={"source": "tailscale-issued-https",
          "certificate_ref": "tls/certificate.pem",
          "private_key_ref": "tls/private-key.pem",
          "directory_mode": "0700", "private_key_mode": "0600",
          "mount_mode": "read-only"},
        run_topology={"network_scope": "run-scoped-private-podman-network",
          "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
                    "published_ports": [8443]},
          "backends": {"host_published_ports": []}},
        assetlinks_dependency={"owner": "host-tailscale-serve",
          "mode": "persistent-read-only", "run_owned_caddy": "forbidden"})
    document.pop("helper_jar_sha256")
    keycloakctl_cli.validate_run_intent_document(document)

  def test_v7_readiness_intent_omits_helper_jar_digest_and_rejects_qualification(self):
    document = v5_intent()
    document.update(schema_version=7,
        caddy_image_id=IMAGE_ID,
        caddyfile_sha256="c" * 64,
        assetlinks_sha256="d" * 64,
        caddy_tls={"source": "tailscale-issued-https",
          "certificate_ref": "tls/certificate.pem",
          "private_key_ref": "tls/private-key.pem",
          "directory_mode": "0700", "private_key_mode": "0600",
          "mount_mode": "read-only"},
        run_topology={"network_scope": "run-scoped-private-podman-network",
          "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
                    "published_ports": [443, 8443]},
          "backends": {"host_published_ports": []}})
    document.pop("helper_jar_sha256")
    keycloakctl_cli.validate_run_intent_document(document)

    qualification = copy.deepcopy(document)
    qualification.update(profile="qualification", case_ids=[
        "LOGIN-01", "TLS-01", "TLS-02", "NEG-01", "NEG-02", "NEG-03",
        "NEG-04", "NEG-05", "NEG-06", "NEG-07"], remote_operations=[
            "preflight", "publish", "deploy", "configure", "integration-test",
            "verify-qualification"])
    with self.assertRaises(ValueError):
      keycloakctl_cli.validate_run_intent_document(qualification)
    candidate_with_helper = copy.deepcopy(document)
    candidate_with_helper["helper_jar_sha256"] = DIGEST
    with self.assertRaises(ValueError):
      keycloakctl_cli.validate_run_intent_document(candidate_with_helper)

  def test_v1_to_v5_wire_formats_remain_accepted(self):
    document = v5_intent()
    keycloakctl_cli.validate_run_intent_document(document)
    for version in range(1, 5):
      candidate = copy.deepcopy(document)
      candidate["schema_version"] = version
      candidate.pop("helper_jar_sha256")
      if version < 4:
        candidate.pop("remote_operations")
        candidate.pop("cleanup_operations")
      if version == 1:
        candidate["window"] = {"starts_at": "2026-01-01T00:00:00Z",
          "ends_at": "2026-01-02T00:00:00Z", "cleanup_grace": {
            "starts_at": "2026-01-02T00:00:00Z", "ends_at": "2026-01-03T00:00:00Z"}}
      elif version == 2:
        candidate["window"] = {"starts_at": "2026-01-01T00:00:00Z",
          "ends_at": "2026-01-02T00:00:00Z", "cleanup_grace": {
            "starts_at": "2026-01-02T00:00:00Z", "ends_at": "2026-01-03T00:00:00Z"}}
        candidate["planned_remote_operations"] = ["publish"]
      elif version == 3:
        candidate["planned_remote_operations"] = ["publish", "deploy"]
      keycloakctl_cli.validate_run_intent_document(candidate)

  def test_full_intent_input_guard_accepts_runtime_config_v1_v2_v3_v4(self):
    for version in (1, 2, 3, 4):
      config = {"version": version, "profile": "readiness", "engine": "podman"}
      keycloakctl_cli.validate_run_intent_inputs(
        config, "readiness", config_raw=keycloakctl_cli.canonical_json(config))
    unsupported = {"version": 5, "profile": "readiness", "engine": "podman"}
    with self.assertRaisesRegex(ValueError, "version invalid"):
      keycloakctl_cli.validate_run_intent_inputs(
        unsupported, "readiness", config_raw=keycloakctl_cli.canonical_json(unsupported))

  def test_runtime_config_v4_requires_explicit_host_serve_dependency(self):
    config = json.loads((ROOT / "config/keycloakctl/readiness.json").read_bytes())
    config["version"] = 4
    dependency = {"owner": "host-tailscale-serve",
                  "mode": "persistent-read-only", "run_owned_caddy": "forbidden"}
    config["remote"]["assetlinks_dependency"] = dependency

    keycloakctl_cli.validate_config(config, "readiness")
    with self.assertRaises(ValueError):
      keycloakctl_cli.validate_config(
          {**config, "remote": {key: value for key, value in config["remote"].items()
                                if key != "assetlinks_dependency"}}, "readiness")

  def test_v8_producer_binds_only_8443_and_keeps_assetlinks_host_owned(self):
    from scripts import issue74_caddyfile
    template = (ROOT / "config/keycloakctl/caddyfile.v8.template").read_bytes()
    baseline = {"schema_version": 4,
      "target": {"dns_name": "login.example.test", "ip_address": "100.64.0.2"},
      "route": {"public_origin": "https://login.example.test:8443",
        "rp_public_origin": "https://login.example.test:8443",
        "assetlinks_origin": "https://login.example.test"},
      "caddy_policy": {"image_reference": "docker.io/library/caddy:2.11.9",
        "image_digest": "sha256:" + "1" * 64,
        "template_sha256": sha256(template).hexdigest(),
        "network_scope": "run-scoped-private-podman-network",
        "host_binding": "target-tailscale-ip", "published_ports": [8443],
        "backend_host_ports": False,
        "tls": {"source": "tailscale-issued-https",
          "certificate_ref": "tls/certificate.pem",
          "private_key_ref": "tls/private-key.pem",
          "directory_mode": "0700", "private_key_mode": "0600",
          "mount_mode": "read-only"}}}
    with patch.object(keycloakctl_cli, "local_command", return_value=json.dumps([{
        "Id": IMAGE_ID, "RepoDigests": ["docker.io/library/caddy@sha256:" + "1" * 64]}])):
      resolved = keycloakctl_cli.resolve_run_intent_v6_bindings(
          baseline, {"schema_version": 4, "version": 4,
            "remote": {"assetlinks_sha256": "f" * 64,
              "assetlinks_dependency": {"owner": "host-tailscale-serve",
                "mode": "persistent-read-only", "run_owned_caddy": "forbidden"}}},
          {"schema_version": 8, "caddy_image_id": IMAGE_ID},
          template, sha256(template).hexdigest())
    self.assertEqual([8443], resolved["run_topology"]["caddy"]["published_ports"])
    self.assertEqual({"owner": "host-tailscale-serve", "mode": "persistent-read-only",
        "run_owned_caddy": "forbidden"}, resolved["assetlinks_dependency"])
    rendered = issue74_caddyfile.render_caddyfile_v8(
        template, sha256(template).hexdigest(), "login.example.test")
    self.assertEqual(sha256(rendered).hexdigest(), resolved["caddyfile_sha256"])

  def test_v6_producer_derives_rendered_caddyfile_and_seals_selected_plan_image(self):
    baseline = {
      "target": {"dns_name": "login.example.test", "ip_address": "100.64.0.2"},
      "route": {"public_origin": "https://login.example.test:8443",
        "rp_public_origin": "https://login.example.test:8443",
        "assetlinks_origin": "https://login.example.test"},
      "caddy_policy": {"image_reference": "docker.io/library/caddy:2.11.9",
        "image_digest": "sha256:" + "1" * 64,
        "template_sha256": sha256(b"https://{{HOSTNAME}}:8443\nhttps://{{HOSTNAME}}\n").hexdigest(), "network_scope": "run-scoped-private-podman-network",
        "host_binding": "target-tailscale-ip", "published_ports": [443, 8443],
        "backend_host_ports": False,
        "tls": {"source": "tailscale-issued-https",
          "certificate_ref": "tls/certificate.pem",
          "private_key_ref": "tls/private-key.pem",
          "directory_mode": "0700", "private_key_mode": "0600",
          "mount_mode": "read-only"}},
    }
    config = {"version": 3, "remote": {"assetlinks_sha256": "f" * 64}}
    plan = {"schema_version": 6, "caddy_image_id": IMAGE_ID}
    template = b"https://{{HOSTNAME}}:8443\nhttps://{{HOSTNAME}}\n"
    template_sha256 = sha256(template).hexdigest()
    with patch.object(keycloakctl_cli, "local_command", return_value=json.dumps([{
        "Id": IMAGE_ID, "RepoDigests": [
          "docker.io/library/caddy@sha256:" + "1" * 64]}])) as inspect:
      resolved = keycloakctl_cli.resolve_run_intent_v6_bindings(
        baseline, config, plan, template, template_sha256)
    inspect.assert_called_once_with("podman", ["image", "inspect", IMAGE_ID],
        max_output_bytes=1024 * 1024, timeout=20)
    rendered = b"https://login.example.test:8443\nhttps://login.example.test\n"
    self.assertEqual({"caddy_image_id": IMAGE_ID,
      "caddyfile_sha256": sha256(rendered).hexdigest(),
      "assetlinks_sha256": "f" * 64,
      "caddy_tls": {"source": "tailscale-issued-https",
        "certificate_ref": "tls/certificate.pem",
        "private_key_ref": "tls/private-key.pem",
        "directory_mode": "0700", "private_key_mode": "0600",
        "mount_mode": "read-only"},
      "run_topology": {"network_scope": "run-scoped-private-podman-network",
        "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
                  "published_ports": [443, 8443]},
        "backends": {"host_published_ports": []}}}, resolved)

    for mutate in (
        lambda value: value["route"].update(rp_public_origin="https://login.example.test:443"),
        lambda value: value["route"].update(assetlinks_origin="https://other.example.test"),
        lambda value: value["caddy_policy"].update(published_ports=[443]),
        lambda value: value["caddy_policy"].update(backend_host_ports=True),
        lambda value: value["target"].pop("ip_address"),
    ):
      candidate = copy.deepcopy(baseline)
      mutate(candidate)
      with self.subTest(baseline=candidate), self.assertRaises(keycloakctl_cli.Rejected):
        keycloakctl_cli.resolve_run_intent_v6_bindings(
          candidate, config, plan, template, template_sha256)

    for inspect_document in (
        [{"Id": "sha256:" + "e" * 64,
          "RepoDigests": ["docker.io/library/caddy@sha256:" + "1" * 64]}],
        [{"Id": IMAGE_ID,
          "RepoDigests": ["docker.io/library/caddy@sha256:" + "2" * 64]}],
        [{"Id": IMAGE_ID, "RepoDigests": []}],
        {"Id": IMAGE_ID,
         "RepoDigests": ["docker.io/library/caddy@sha256:" + "1" * 64]},
    ):
      with (self.subTest(inspect_document=inspect_document),
            patch.object(keycloakctl_cli, "local_command",
                return_value=json.dumps(inspect_document)),
            self.assertRaisesRegex(keycloakctl_cli.Rejected, "approved baseline digest")):
        keycloakctl_cli.verify_local_caddy_image_policy(IMAGE_ID, baseline["caddy_policy"])

  def test_attempt_journal_v2_binds_v6_caddy_resource_identity(self):
    from scripts import issue74_attempt_journal as journal_module

    intent = v5_intent()
    intent.update(schema_version=6, caddy_image_id=IMAGE_ID,
        caddyfile_sha256="c" * 64, assetlinks_sha256="d" * 64,
        caddy_tls={"source": "tailscale-issued-https",
          "certificate_ref": "tls/certificate.pem",
          "private_key_ref": "tls/private-key.pem",
          "directory_mode": "0700", "private_key_mode": "0600",
          "mount_mode": "read-only"},
        run_topology={"network_scope": "run-scoped-private-podman-network",
          "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
                    "published_ports": [443, 8443]},
          "backends": {"host_published_ports": []}})
    intent_raw = journal_module.canonical_journal(intent)
    plan = {"run_id": intent["run_id"],
            "intent_sha256": sha256(intent_raw).hexdigest(),
            "schema_version": 2,
            "resources": [{"role": "caddy", "resource_id": f"issue74-caddy-{intent['run_id']}",
              "owner_run_id": intent["run_id"], "image_id": IMAGE_ID, "state": "not_started"}],
            "run_topology": intent["run_topology"],
            "caddyfile_sha256": intent["caddyfile_sha256"],
            "assetlinks_sha256": intent["assetlinks_sha256"],
            "caddy_tls": intent["caddy_tls"]}
    journal = journal_module.new_journal(intent, plan, intent["run_id"], "deploy")
    self.assertEqual(2, journal["schema_version"])

    caddy = {"kind": "caddy-container", "owner_run_id": intent["run_id"],
      "locator": f"issue74-caddy-{intent['run_id']}", "resource_id": "container-caddy",
      "spec_sha256": "e" * 64, "state": "verified", "image_id": IMAGE_ID,
      "network_id": "network-run", "config_sha256": "c" * 64}
    journal["resources"].append(caddy)
    caddy_config = {"kind": "caddy-config", "owner_run_id": intent["run_id"],
      "locator": "Caddyfile", "resource_id": "caddyfile",
      "spec_sha256": "f" * 64, "config_sha256": intent["caddyfile_sha256"],
      "path": "$HOME/.local/state/keycloakctl/runs/" + intent["run_id"] + "/Caddyfile",
      "file_mode": 384, "directory_mode": 448, "state": "verified"}
    journal["resources"].append(caddy_config)
    for kind, source, destination in (
        ("caddy-tls-cert", intent["caddy_tls"]["certificate_ref"],
         "/run/keycloakctl/tls/certificate.pem"),
        ("caddy-tls-key", intent["caddy_tls"]["private_key_ref"],
         "/run/keycloakctl/tls/private-key.pem")):
      journal["resources"].append({"kind": "tls-material-mount",
        "owner_run_id": intent["run_id"], "locator": kind,
        "resource_id": kind, "mount_destination": destination,
        "spec_sha256": "b" * 64, "source_ref": source, "read_only": True,
        "file_mode": 384, "directory_mode": 448, "state": "verified"})
    self.assertTrue(journal_module.validate_journal(journal, intent["run_id"], intent_raw))

    bad_mount = copy.deepcopy(journal)
    next(item for item in bad_mount["resources"] if item["kind"] == "tls-material-mount"
         and item["locator"] == "caddy-tls-key")["source_ref"] = "tls/unbound-key.pem"
    with self.assertRaises(journal_module.JournalRejected):
      journal_module.validate_journal(bad_mount, intent["run_id"], intent_raw)

    for changed in ("host_ip", "network_scope", "backend_ports"):
      bad_intent = copy.deepcopy(intent)
      if changed == "host_ip":
        bad_intent["run_topology"]["caddy"]["host_ip"] = "100.64.0.3"
      elif changed == "network_scope":
        bad_intent["run_topology"]["network_scope"] = "public"
      else:
        bad_intent["run_topology"]["backends"]["host_published_ports"] = [8443]
      bad_raw = journal_module.canonical_journal(bad_intent)
      with self.subTest(intent_field=changed), self.assertRaises(journal_module.JournalRejected):
        journal_module.validate_journal(journal, intent["run_id"], bad_raw)

    for field, replacement in (("caddyfile_sha256", "a" * 64),
                               ("assetlinks_sha256", "a" * 64),
                               ("caddy_tls", {"source": "tailscale-issued-https",
                                 "certificate_ref": "tls/certificate.pem",
                                 "private_key_ref": "tls/other.pem",
                                 "directory_mode": "0700", "private_key_mode": "0600",
                                 "mount_mode": "read-only"}),
                               ("run_topology", {"network_scope": "public"})):
      candidate_plan = copy.deepcopy(plan)
      candidate_plan[field] = replacement
      with self.subTest(plan_field=field), self.assertRaises(journal_module.JournalRejected):
        journal_module.new_journal(intent, candidate_plan, intent["run_id"], "deploy")

    for field, value in (("image_id", "sha256:" + "f" * 64),
                         ("config_sha256", "a" * 64)):
      candidate = copy.deepcopy(journal)
      next(item for item in candidate["resources"] if item["kind"] == "caddy-container")[field] = value
      # The immutable intent binding, rather than the resource's self-assertion,
      # is authoritative for image and rendered configuration identity.
      with self.subTest(field=field), self.assertRaises(journal_module.JournalRejected):
        journal_module.validate_journal(candidate, intent["run_id"], intent_raw)

  def test_v7_run_plan_versions_caddy_binding_without_helper_jar(self):
    import jsonschema
    schema = json.loads((ROOT / "config/keycloakctl/issue74-local-run-plan.schema.json").read_bytes())
    validator = jsonschema.Draft202012Validator(schema)
    plan = {"document_type": "keycloakctl-local-run-plan", "schema_version": 7,
      "profile": "readiness", "scope": "local-only",
      "operations": ["local-preflight", "local-build", "local-test"],
      "remote_operations": [], "cleanup_operations": ["teardown"], "case_ids": [],
      "assigned_operators": {"principals": ["operator"], "scope_ref": "scope"},
      "caddy_image_id": IMAGE_ID}
    self.assertFalse(list(validator.iter_errors(plan)))
    for bad in (None, "docker.io/library/caddy:2.11.9", "sha256:abcd"):
      candidate = copy.deepcopy(plan)
      candidate["caddy_image_id"] = bad
      with self.subTest(caddy_image_id=bad):
        self.assertTrue(list(validator.iter_errors(candidate)))
    candidate = copy.deepcopy(plan)
    candidate["helper_jar_sha256"] = DIGEST
    self.assertTrue(list(validator.iter_errors(candidate)))
    legacy = copy.deepcopy(plan)
    legacy["schema_version"] = 6
    legacy["helper_jar_sha256"] = DIGEST
    self.assertFalse(list(validator.iter_errors(legacy)))
    legacy.pop("helper_jar_sha256")
    self.assertTrue(list(validator.iter_errors(legacy)))

  def test_public_run_plan_validator_produces_v7_seal_bindings(self):
    template = (ROOT / "config/keycloakctl/caddyfile.template").read_bytes()
    template_hash = sha256(template).hexdigest()
    baseline = {"baseline_id": "baseline-1", "revision": 1,
      "target": {"tailscale_node_id": "node-1", "dns_name": "login.example.test",
                 "ip_address": "100.64.0.2", "os_account": "runner"},
      "route": {"public_origin": "https://login.example.test:8443",
        "rp_public_origin": "https://login.example.test:8443",
        "assetlinks_origin": "https://login.example.test"},
      "caddy_policy": {"image_reference": "docker.io/library/caddy:2.11.9",
        "image_digest": "sha256:" + "1" * 64, "template_sha256": template_hash,
        "network_scope": "run-scoped-private-podman-network",
        "host_binding": "target-tailscale-ip", "published_ports": [443, 8443],
        "backend_host_ports": False,
        "tls": {"source": "tailscale-issued-https",
          "certificate_ref": "tls/certificate.pem",
          "private_key_ref": "tls/private-key.pem",
          "directory_mode": "0700", "private_key_mode": "0600",
          "mount_mode": "read-only"}}}
    config = {"version": 3, "profile": "readiness",
      "remote": {"assetlinks_sha256": "f" * 64}}
    plan = {"document_type": "keycloakctl-local-run-plan", "schema_version": 7,
      "profile": "readiness", "scope": "local-only",
      "operations": ["local-preflight", "local-build", "local-test"],
      "remote_operations": [], "cleanup_operations": ["teardown"], "case_ids": [],
      "assigned_operators": {"principals": ["operator"], "scope_ref": "scope"},
      "caddy_image_id": IMAGE_ID}
    baseline_raw = json.dumps(baseline).encode()
    projection_raw = b"{}"
    config_raw = json.dumps(config).encode()
    plan_raw = json.dumps(plan).encode()
    caddy_inspect = json.dumps([{"Id": IMAGE_ID, "RepoDigests": [
      "docker.io/library/caddy@sha256:" + "1" * 64]}])
    with (
        patch.object(keycloakctl_cli, "validate_artifact_bytes", return_value={
            "baseline_sha256": sha256(baseline_raw).hexdigest(),
            "projection_sha256": sha256(projection_raw).hexdigest()}),
        patch.object(keycloakctl_cli, "local_command", return_value=caddy_inspect),
    ):
      resolved = keycloakctl_cli.validate_run_plan_bytes(
          plan_raw, "readiness", baseline_raw, projection_raw, config_raw)
    self.assertEqual(IMAGE_ID, resolved["caddy_image_id"])
    self.assertEqual("f" * 64, resolved["assetlinks_sha256"])
    self.assertEqual("100.64.0.2", resolved["run_topology"]["caddy"]["host_ip"])
    self.assertEqual([443, 8443], resolved["run_topology"]["caddy"]["published_ports"])
    self.assertEqual([], resolved["run_topology"]["backends"]["host_published_ports"])
    self.assertEqual(sha256((template.replace(b"{{HOSTNAME}}", b"login.example.test"))).hexdigest(),
                     resolved["caddyfile_sha256"])

  def test_run_intent_sealer_writes_canonical_v7_without_helper_digest(self):
    temporary = tempfile.TemporaryDirectory(prefix="issue74-v6-seal-")
    self.addCleanup(temporary.cleanup)
    root = Path(temporary.name)
    (root / "config/keycloakctl").mkdir(parents=True)
    for name in ("issue74-run-intent.schema.json", "issue74-local-run-plan.schema.json"):
      shutil.copy2(ROOT / "config/keycloakctl" / name, root / "config/keycloakctl" / name)
    shutil.copy2(ROOT / "config/keycloakctl/caddyfile.template",
                 root / "config/keycloakctl/caddyfile.template")
    run_id = "1" * 32
    run_dir = root / "target/keycloakctl/runs" / run_id
    run_dir.mkdir(parents=True, mode=0o700)
    (root / ".keycloakctl/run-ids").mkdir(parents=True, mode=0o700)

    template = (ROOT / "config/keycloakctl/caddyfile.template").read_bytes()
    template_hash = sha256(template).hexdigest()
    baseline = {"baseline_id": "baseline-1", "revision": 1,
      "target": {"tailscale_node_id": "node-1", "dns_name": "login.example.test",
                 "ip_address": "100.64.0.2", "os_account": "runner"},
      "route": {"public_origin": "https://login.example.test:8443",
        "rp_public_origin": "https://login.example.test:8443",
        "assetlinks_origin": "https://login.example.test"},
      "caddy_policy": {"image_reference": "docker.io/library/caddy:2.11.9",
        "image_digest": "sha256:" + "1" * 64, "template_sha256": template_hash,
        "network_scope": "run-scoped-private-podman-network",
        "host_binding": "target-tailscale-ip", "published_ports": [443, 8443],
        "backend_host_ports": False,
        "tls": {"source": "tailscale-issued-https",
          "certificate_ref": "tls/certificate.pem",
          "private_key_ref": "tls/private-key.pem",
          "directory_mode": "0700", "private_key_mode": "0600",
          "mount_mode": "read-only"}}}
    baseline_raw = json.dumps(baseline).encode()
    projection_raw = b"{}"
    config_raw = json.dumps({"version": 3, "profile": "readiness",
      "remote": {"assetlinks_sha256": "f" * 64}}).encode()
    plan = {"document_type": "keycloakctl-local-run-plan", "schema_version": 7,
      "profile": "readiness", "scope": "local-only",
      "operations": ["local-preflight", "local-build", "local-test"],
      "remote_operations": [], "cleanup_operations": ["teardown"], "case_ids": [],
      "assigned_operators": {"principals": ["operator"], "scope_ref": "scope"},
      "caddy_image_id": IMAGE_ID}
    plan_raw = json.dumps(plan).encode()
    artifact_hashes = {"baseline_sha256": sha256(baseline_raw).hexdigest(),
      "projection_sha256": sha256(projection_raw).hexdigest()}
    source_paths = ("keycloakctl", "scripts/keycloakctl_cli.py",
                    "scripts/keycloakctl_source.py", "scripts/issue74_caddyfile.py")
    source_raw = keycloakctl_cli.canonical_json({"version": 1, "files": [
      {"path": path, "mode": 0o644, "sha256": DIGEST} for path in source_paths]})
    bundle = {"records": {"provider": {"image_id": IMAGE_ID},
                          "rp-fixture": {"image_id": IMAGE_ID}}, "receipt": {}}
    test_receipt = {"test_source_sha256": DIGEST}
    state = {"run_id": run_id, "profile": "readiness",
      "config_sha256": sha256(config_raw).hexdigest(), "baseline_raw": baseline_raw,
      "projection_raw": projection_raw, "config_raw": config_raw, "run_plan_raw": plan_raw}
    caddy_inspect = json.dumps([{"Id": IMAGE_ID, "RepoDigests": [
      "docker.io/library/caddy@sha256:" + "1" * 64]}])
    with (
        patch.object(keycloakctl_cli, "ROOT", root),
        patch.object(keycloakctl_cli, "validate_artifact_bytes", return_value=artifact_hashes),
        patch.object(keycloakctl_cli, "read_build_bundle", return_value=bundle),
        patch.object(keycloakctl_cli, "read_test_receipt", return_value=test_receipt),
        patch.object(keycloakctl_cli, "local_command", return_value=caddy_inspect),
        patch.object(keycloakctl_cli, "capture_source_manifest", return_value=source_raw),
    ):
      resolved = keycloakctl_cli.validate_run_plan_bytes(
          plan_raw, "readiness", baseline_raw, projection_raw, config_raw)
      artifact_hashes.update(resolved)
      keycloakctl_cli.seal_local_run_intent(state, source_raw, artifact_hashes)
      keycloakctl_cli.validate_persisted_full_intent(
          state, artifact_hashes, source_includes=source_paths)
      raw = (run_dir / "run-intent.json").read_bytes()
      intent = json.loads(raw)
      keycloakctl_cli.validate_run_intent_document(intent)
      self.assertNotIn("helper_jar_sha256", intent)
    self.assertEqual(7, intent["schema_version"])
    self.assertEqual(IMAGE_ID, intent["caddy_image_id"])
    self.assertEqual("f" * 64, intent["assetlinks_sha256"])
    self.assertEqual("100.64.0.2", intent["run_topology"]["caddy"]["host_ip"])
    self.assertEqual([443, 8443], intent["run_topology"]["caddy"]["published_ports"])
    self.assertEqual([], intent["run_topology"]["backends"]["host_published_ports"])
    self.assertEqual(0o600, run_dir.joinpath("run-intent.json").stat().st_mode & 0o777)


if __name__ == "__main__":
  unittest.main()
