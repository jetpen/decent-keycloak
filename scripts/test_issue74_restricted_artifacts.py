"""Offline tests for the explicit restricted Keycloak config reader."""

from copy import deepcopy
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
import io
import copy
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from scripts import issue74_restricted_artifacts as restricted
from scripts import issue74_caddyfile
from scripts import issue74_remote_adapter
from scripts import keycloakctl_cli


class CaddyfileRenderTests(unittest.TestCase):
  def test_template_renders_expected_private_routes_and_rejects_unbound_inputs(self):
    template = (Path(__file__).resolve().parents[1] / "config/keycloakctl/caddyfile.template").read_bytes()
    expected_hash = "afa178f866db0f58fc82f48218fbd5d55b8f9e828b9ec18c9245b20424ebe753"
    self.assertEqual(expected_hash, sha256(template).hexdigest())
    rendered = issue74_caddyfile.render_caddyfile(
        template, expected_hash, "ben-x260.tailca8b51.ts.net")
    self.assertEqual(rendered.count(b"https://ben-x260.tailca8b51.ts.net"), 2)
    self.assertIn(b"path /.well-known/assetlinks.json", rendered)
    self.assertIn(b"rewrite * /assetlinks.json", rendered)
    self.assertIn(b"root * /run/keycloakctl/assetlinks", rendered)
    self.assertIn(b"path /realms/*", rendered)
    self.assertIn(b"@private path /admin* /realms/master /realms/master/* /health* /metrics*", rendered)
    self.assertIn(b"path /rp/callback", rendered)
    self.assertNotIn(b"path /rp/*", rendered)
    self.assertIn(b"reverse_proxy keycloak:8080", rendered)
    self.assertIn(b"reverse_proxy rp:8081", rendered)
    self.assertEqual(rendered.count(b"respond 404"), 3)
    for bad_template, digest, hostname in (
        (template + b"# drift\\n", expected_hash, "ben-x260.tailca8b51.ts.net"),
        (template, "0" * 64, "ben-x260.tailca8b51.ts.net"),
        (template, expected_hash, "https://ben-x260.tailca8b51.ts.net"),
    ):
      with self.subTest(hostname=hostname, digest=digest), self.assertRaises(
          issue74_caddyfile.CaddyfileRejected):
        issue74_caddyfile.render_caddyfile(bad_template, digest, hostname)


ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "https://keycloak.example.net:8443"


def fixture_baseline(realm_ref="realm.json", client_ref="client.json"):
  cases = ["LOGIN-01", "TLS-01", "TLS-02", *(f"NEG-{number:02d}" for number in range(1, 8))]
  config = b'{"version":1,"profile":"readiness","engine":"podman"}'
  projection = {"document_type": "case-inventory-projection", "schema_version": 1,
      "canonicalization": "RFC8785-JCS-UTF8-no-BOM-no-trailing-newline",
      "source_issue": {"number": 66, "url": "https://github.com/jetpen/decent-keycloak/issues/66",
                       "source_snapshot": {"sha256": "a" * 64, "artifact_ref": "issue66"}},
      "case_ids": cases,
      "cases": {case_id: {"definition_projection": "definition", "expected_observations": ["observed"]}
                for case_id in cases}}
  projection_raw = json.dumps(projection, sort_keys=True, separators=(",", ":")).encode()
  return {"document_type": "environment-baseline", "schema_version": 3,
      "baseline_id": "offline-test", "revision": 1, "created_at": "2026-11-27T12:00:00Z",
      "supersedes": None,
      "runtime_config": {"sha256": sha256(config).hexdigest(), "artifact_ref": "runtime"},
      "case_inventory": {"sha256": sha256(projection_raw).hexdigest(), "artifact_ref": "cases", "case_ids": cases},
      "target": {"tailscale_node_id": "node-17", "dns_name": "keycloak.example.net", "os_account": "operator"},
      "access_policy": {"caller_principals": ["operator@example.net"],
          "ssh_acl_attestation": {"sha256": "2" * 64, "artifact_ref": "acl"}, "operator_scope_ref": "operators"},
      "route": {"route_id": "route-17", "configuration_sha256": "3" * 64,
          "public_origin": ORIGIN + "/", "rp_public_origin": ORIGIN,
          "assetlinks_origin": "https://keycloak.example.net",
          "assetlinks_path": "/.well-known/assetlinks.json",
          "service_path_allowlist": ["/realms/", "/rp/callback"],
          "forwarded_header_contract_sha256": "4" * 64, "owner_attestation_ref": "route"},
      "caddy_policy": {"image_reference": "docker.io/library/caddy:2.11.9",
          "image_digest": "sha256:" + "b" * 64,
          "template_ref": "caddyfile.template", "template_sha256": "c" * 64,
          "network_scope": "run-scoped-private-podman-network", "host_binding": "target-tailscale-ip",
          "published_ports": [443, 8443], "backend_host_ports": False,
          "tls": {"source": "tailscale-issued-https", "certificate_ref": "tls/certificate.pem",
              "private_key_ref": "tls/private-key.pem", "directory_mode": "0700",
              "private_key_mode": "0600", "mount_mode": "read-only"}},
      "software_constraints": {"keycloak_source_ref": "source/keycloak", "rp_fixture_source_ref": "source/rp",
          "realm_config": {"artifact_ref": realm_ref, "sha256": "5" * 64},
          "oidc_client_config": {"artifact_ref": client_ref, "sha256": "6" * 64}},
      "profiles": {name: {"readiness_state": "pending", "plan_ref": "plan", "plan_sha256": "7" * 64}
                   for name in ("readiness", "qualification")},
      "secret_roles": [{"role": "operator credential", "custodian": "owner"}],
      "clock_policy": {"source": "host-os-utc", "require_os_sync": True, "max_drift_seconds": 30},
      "retention_seconds": 86400,
      "resource_policy": {"fresh_disposable_identity": True,
          "teardown_policy": {"sha256": "9" * 64, "artifact_ref": "teardown"}},
      "owner_review_ref": "review"}


def good_configs():
  return (
      {"realm": "offline-test", "enabled": True},
      {"clientId": "offline-rp", "enabled": True, "protocol": "openid-connect",
       "publicClient": True, "standardFlowEnabled": True,
       "redirectUris": [ORIGIN + "/rp/callback"],
       "attributes": {"pkce.code.challenge.method": "S256"}},
  )


class RestrictedArtifactTests(unittest.TestCase):
  def setUp(self):
    self.temp = tempfile.TemporaryDirectory(prefix="issue74-restricted-")
    self.addCleanup(self.temp.cleanup)
    self.root = Path(self.temp.name)
    self.store = self.root / "store"
    self.store.mkdir(mode=0o700)
    self.store.chmod(0o700)
    self.baseline = fixture_baseline()
    self.realm, self.client = good_configs()
    self.realm_raw = json.dumps(self.realm, separators=(",", ":")).encode()
    self.client_raw = json.dumps(self.client, separators=(",", ":")).encode()
    self.baseline["software_constraints"]["realm_config"]["sha256"] = sha256(self.realm_raw).hexdigest()
    self.baseline["software_constraints"]["oidc_client_config"]["sha256"] = sha256(self.client_raw).hexdigest()
    self._write("realm.json", self.realm_raw)
    self._write("client.json", self.client_raw)
    self.env = patch.dict(os.environ, {"KEYCLOAKCTL_RESTRICTED_ARTIFACT_STORE": str(self.store)})
    self.env.start()
    self.addCleanup(self.env.stop)

  def _write(self, name, raw, mode=0o600):
    path = self.store / name
    path.write_bytes(raw)
    path.chmod(mode)
    return path

  def test_explicit_consumer_reads_and_validates_exact_two_hash_pinned_configs(self):
    result = restricted.load_restricted_configs(self.baseline)
    self.assertEqual(self.realm, result.realm)
    self.assertEqual(self.client, result.oidc_client)
    self.assertEqual(self.realm_raw, result.realm_bytes)
    self.assertEqual(self.client_raw, result.oidc_client_bytes)

  def test_configure_adapter_returns_exact_bytes_from_real_restricted_store(self):
    run_id = "a" * 32
    adapter = issue74_remote_adapter.TailscalePodmanAdapter(
        target={"tailscale_node_id": "node-123", "dns_name": "target.example.ts.net",
                "ip_address": "100.64.0.2", "os_account": "runner"},
        run_id=run_id, provider_image_id="sha256:" + "1" * 64,
        rp_fixture_image_id="sha256:" + "2" * 64,
        baseline_raw=keycloakctl_cli.canonical_json(self.baseline))
    for name, expected in (("realm-source", self.realm_raw), ("client-source", self.client_raw)):
      with self.subTest(name=name):
        self.assertEqual(expected, adapter.owner_artifact_bytes(name, self.root, run_id))
        self.assertEqual(sha256(expected).hexdigest(),
                         adapter.owner_artifact_sha256(name, self.root, run_id))

  def test_explicit_reader_rejects_non_v3_and_malformed_reference_pairs_before_store_access(self):
    cases = []
    for version in (1, 2):
      old = deepcopy(self.baseline)
      old["schema_version"] = version
      cases.append(old)
    wrong_type = deepcopy(self.baseline)
    wrong_type["document_type"] = "other"
    cases.append(wrong_type)
    extra_member = deepcopy(self.baseline)
    extra_member["software_constraints"]["realm_config"]["extra"] = "untrusted"
    cases.append(extra_member)
    wrong_digest = deepcopy(self.baseline)
    wrong_digest["software_constraints"]["realm_config"]["sha256"] = "not-a-digest"
    cases.append(wrong_digest)
    for candidate in cases:
      with self.subTest(baseline=candidate), patch.object(
          restricted, "_open_store", side_effect=AssertionError("opened store for invalid baseline")):
        with self.assertRaises(restricted.Rejected):
          restricted.load_restricted_configs(candidate)

  def test_explicit_reader_rejects_origin_split_before_store_access(self):
    candidate = deepcopy(self.baseline)
    candidate["route"]["rp_public_origin"] = "https://other.example.net"
    with patch.object(restricted, "_open_store", side_effect=AssertionError("opened store for split origin")):
      with self.assertRaises(restricted.Rejected):
        restricted.load_restricted_configs(candidate)

  def test_explicit_reader_rejects_unbound_route_or_caddy_policy_before_store_access(self):
    mutations = (
        lambda value: value["route"].pop("assetlinks_origin"),
        lambda value: value["route"].update(assetlinks_path="/.well-known/other.json"),
        lambda value: value["route"].update(assetlinks_origin="https://keycloak.example.net:443"),
        lambda value: value["route"].update(service_path_allowlist=["/realms/", "/admin/"]),
        lambda value: value.pop("caddy_policy"),
        lambda value: value["caddy_policy"].update(host_binding="0.0.0.0"),
        lambda value: value["caddy_policy"].update(published_ports=[443, 18080]),
        lambda value: value["caddy_policy"].update(backend_host_ports=True),
        lambda value: value["caddy_policy"].update(image_id="latest"),
        lambda value: value["caddy_policy"]["tls"].pop("private_key_ref"),
        lambda value: value["caddy_policy"].update(unrecognized_policy=True),
        lambda value: value["caddy_policy"]["tls"].update(mount_mode="read-write"),
    )
    for mutate in mutations:
      candidate = deepcopy(self.baseline)
      mutate(candidate)
      with self.subTest(candidate=candidate), patch.object(
          restricted, "_open_store", side_effect=AssertionError("opened store for invalid route policy")):
        with self.assertRaises(restricted.Rejected):
          restricted.load_restricted_configs(candidate)

  def test_v4_baseline_policy_is_8443_only_while_v3_remains_unchanged(self):
    baseline = fixture_baseline()
    candidate = copy.deepcopy(baseline)
    candidate.update(schema_version=4)
    candidate["caddy_policy"]["published_ports"] = [8443]
    restricted._validate_baseline_config_inputs(candidate)
    candidate["caddy_policy"]["published_ports"] = [443, 8443]
    with self.assertRaises(ValueError):
      restricted._validate_baseline_config_inputs(candidate)
    self.assertEqual([443, 8443], baseline["caddy_policy"]["published_ports"])

  def test_canonical_baseline_schema_is_v3_and_config_refs_are_closed_pairs(self):
    import jsonschema
    schema = json.loads((ROOT / "config/keycloakctl/issue74-artifact.schema.json").read_text())
    validator = jsonschema.Draft202012Validator(schema)
    self.assertFalse(list(validator.iter_errors(self.baseline)))
    for change in ("v1", "v2", "hash-only", "extra-field", "backend-host-port", "wrong-port", "writable-key"):
      bad = deepcopy(self.baseline)
      if change == "v1":
        bad["schema_version"] = 1
      elif change == "v2":
        bad["schema_version"] = 2
      elif change == "hash-only":
        bad["software_constraints"]["realm_config_sha256"] = "a" * 64
        bad["software_constraints"].pop("realm_config")
      elif change == "extra-field":
        bad["software_constraints"]["realm_config"]["extra"] = "x"
      elif change == "backend-host-port":
        bad["caddy_policy"]["backend_host_ports"] = True
      elif change == "wrong-port":
        bad["caddy_policy"]["published_ports"] = [443, 18080]
      else:
        bad["caddy_policy"]["tls"]["mount_mode"] = "read-write"
      self.assertTrue(list(validator.iter_errors(bad)), change)

  def test_references_reject_path_forms(self):
    for ref in ("/tmp/a.json", "../a.json", "nested/a.json", "nested\\a.json", "a.txt", ".json"):
      bad = deepcopy(self.baseline)
      bad["software_constraints"]["realm_config"]["artifact_ref"] = ref
      with self.subTest(ref=ref), self.assertRaises(restricted.Rejected):
        restricted.load_restricted_configs(bad)

  def test_store_and_files_require_exact_owner_modes_nofollow_and_regular_files(self):
    self.store.chmod(0o755)
    with self.assertRaises(restricted.Rejected):
      restricted.load_restricted_configs(self.baseline)
    self.store.chmod(0o700)
    (self.store / "realm.json").chmod(0o640)
    with self.assertRaises(restricted.Rejected):
      restricted.load_restricted_configs(self.baseline)
    (self.store / "realm.json").chmod(0o600)
    (self.store / "realm.json").rename(self.store / "saved")
    (self.store / "realm.json").symlink_to(self.store / "saved")
    with self.assertRaises(restricted.Rejected):
      restricted.load_restricted_configs(self.baseline)
    (self.store / "realm.json").unlink()
    self._write("realm.json", self.realm_raw)
    original_uid = os.getuid()
    with patch.object(restricted.os, "getuid", return_value=original_uid + 1):
      with self.assertRaises(restricted.Rejected):
        restricted.load_restricted_configs(self.baseline)
    real_fstat = os.fstat

    def wrong_file_owner(fd):
      info = real_fstat(fd)
      if stat.S_ISREG(info.st_mode):
        return SimpleNamespace(st_mode=info.st_mode, st_uid=info.st_uid + 1,
                               st_size=info.st_size, st_dev=info.st_dev, st_ino=info.st_ino)
      return info

    with patch.object(restricted.os, "fstat", side_effect=wrong_file_owner):
      with self.assertRaises(restricted.Rejected):
        restricted.load_restricted_configs(self.baseline)

  def test_leaf_reads_use_nofollow_nonblocking_descriptor_relative_open(self):
    real_open = os.open
    observed = []

    def recording_open(path, flags, mode=0o777, *, dir_fd=None):
      if dir_fd is not None:
        observed.append((path, flags, dir_fd))
        return real_open(path, flags, mode, dir_fd=dir_fd)
      return real_open(path, flags, mode)

    with patch.object(restricted.os, "open", side_effect=recording_open):
      restricted.load_restricted_configs(self.baseline)
    self.assertEqual({"realm.json", "client.json"}, {path for path, _flags, _fd in observed})
    self.assertEqual(2, len(observed))
    for _path, flags, _fd in observed:
      self.assertTrue(flags & os.O_NOFOLLOW)
      self.assertTrue(flags & os.O_NONBLOCK)

  def test_duplicate_invalid_json_oversize_and_hash_mismatch_reject(self):
    cases = [b'{"realm":"x","realm":"y","enabled":true}', b"not-json", b" " * (restricted.MAX_ARTIFACT_BYTES + 1)]
    for raw in cases:
      with self.subTest(raw=raw[:20]):
        self._write("realm.json", raw)
        with self.assertRaises(restricted.Rejected):
          restricted.load_restricted_configs(self.baseline)
    self._write("realm.json", self.realm_raw + b" ")
    with self.assertRaises(restricted.Rejected):
      restricted.load_restricted_configs(self.baseline)

  def test_deeply_nested_json_rejects_with_safe_error(self):
    raw = b"[" * 1000 + b"0" + b"]" * 1000
    self._write("realm.json", raw)
    self.baseline["software_constraints"]["realm_config"]["sha256"] = sha256(raw).hexdigest()
    with self.assertRaisesRegex(restricted.Rejected, "^restricted config artifacts are unavailable or invalid$"):
      restricted.load_restricted_configs(self.baseline)

  def test_missing_store_or_file_and_nonregular_entries_reject(self):
    (self.store / "realm.json").unlink()
    with self.assertRaises(restricted.Rejected):
      restricted.load_restricted_configs(self.baseline)
    self._write("realm.json", self.realm_raw)
    (self.store / "client.json").unlink()
    os.mkfifo(self.store / "client.json")
    with self.assertRaises(restricted.Rejected):
      restricted.load_restricted_configs(self.baseline)

  def test_rejects_unknown_secret_and_non_minimal_or_policy_mismatched_content(self):
    invalid = [
        ({**self.realm, "mystery": True}, self.client),
        ({**self.realm, "adminPassword": "secret"}, self.client),
        ({**self.realm, "enabled": False}, self.client),
        (self.realm, {**self.client, "secret": "secret"}),
        (self.realm, {**self.client, "publicClient": False}),
        (self.realm, {**self.client, "standardFlowEnabled": False}),
        (self.realm, {**self.client, "protocol": "saml"}),
        (self.realm, {**self.client, "attributes": {"pkce.code.challenge.method": "plain"}}),
        (self.realm, {**self.client, "redirectUris": ["https://elsewhere.invalid/rp/callback"]}),
        (self.realm, {**self.client, "redirectUris": [ORIGIN + "/other"]}),
        (self.realm, {**self.client, "redirectUris": [ORIGIN + "/rp/callback", ORIGIN + "/extra"]}),
    ]
    for realm, client in invalid:
      with self.subTest(realm=realm, client=client):
        realm_raw = json.dumps(realm, separators=(",", ":")).encode()
        client_raw = json.dumps(client, separators=(",", ":")).encode()
        self._write("realm.json", realm_raw)
        self._write("client.json", client_raw)
        self.baseline["software_constraints"]["realm_config"]["sha256"] = sha256(realm_raw).hexdigest()
        self.baseline["software_constraints"]["oidc_client_config"]["sha256"] = sha256(client_raw).hexdigest()
        with self.assertRaises(restricted.Rejected):
          restricted.load_restricted_configs(self.baseline)

  def test_public_structural_validate_does_not_open_separate_realm_client_artifact_store(self):
    projection_raw = (ROOT / "config/keycloakctl/issue66-case-projection.json").read_bytes()
    projection = json.loads(projection_raw)
    self.baseline["case_inventory"]["case_ids"] = projection["case_ids"]
    config_raw = json.dumps({"version": 3, "profile": "readiness", "engine": "podman",
        "remote": {"proxy_topology": "same-host", "public_origin": ORIGIN,
            "rp_public_origin": ORIGIN, "assetlinks_origin": "https://keycloak.example.net",
            "assetlinks_sha256": "d" * 64}}, sort_keys=True, separators=(",", ":")).encode()
    self.baseline["runtime_config"]["sha256"] = sha256(config_raw).hexdigest()
    self.baseline["case_inventory"]["sha256"] = sha256(projection_raw).hexdigest()
    baseline_raw = json.dumps(self.baseline, separators=(",", ":")).encode()
    data_home = self.root / "xdg-data"
    baseline_store = data_home / "keycloakctl/baselines"
    baseline_store.mkdir(parents=True)
    baseline_store.chmod(0o700)
    baseline_path = baseline_store / f"{sha256(baseline_raw).hexdigest()}.json"
    projection_path = self.root / "projection.json"
    config_path = self.root / "runtime.json"
    baseline_path.write_bytes(baseline_raw)
    baseline_path.chmod(0o600)
    projection_path.write_bytes(projection_raw)
    config_path.write_bytes(config_raw)
    with (patch.object(restricted, "_open_store", side_effect=AssertionError("unexpected separate realm/client artifact store read")),
          patch.dict(os.environ, {"XDG_DATA_HOME": str(data_home)}),
          redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors):
      result = keycloakctl_cli.main(["validate-artifacts", "--baseline", str(baseline_path),
          "--projection", str(projection_path), "--config", str(config_path)])
    self.assertEqual((0, "artifacts valid\n", ""), (result, output.getvalue(), errors.getvalue()))


if __name__ == "__main__":
  unittest.main()
