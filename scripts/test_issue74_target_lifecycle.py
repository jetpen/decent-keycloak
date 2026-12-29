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
from scripts import issue74_deployment_record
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
    self.images = {"sha256:" + "1" * 64, "sha256:" + "2" * 64, "sha256:" + "3" * 64}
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
    self.absence_inventory = {
        "run_private_directory_absent": False,
        "resources": {key: "unknown" for key in (
            "keycloak-container", "rp-container", "caddy-container", "network",
            "keycloak-data-volume", "podman-secret")}}
    self.owner_digest_mismatch = False
    self.absent_admins = set()
    self.admin_absence_verified = True
    self.admin_helper_credentials_available = True
    self.stuck_removal_kind: str | None = None
    self.bootstrap_result = None
    self.last_diagnostic = None
    self.helper_result = None
    from scripts import issue74_caddyfile
    template = (Path(keycloakctl_cli.__file__).resolve().parents[1] /
                "config/keycloakctl/caddyfile.template").read_bytes()
    self.caddyfile = issue74_caddyfile.render_caddyfile(
        template, hashlib.sha256(template).hexdigest(), "host.example")
    self.assetlinks = b'{"assetlinks":[]}\n'
    self.serve_status = keycloakctl_cli.canonical_json({"Web": {
      "host.example:443": {"Handlers": {
        "/.well-known/assetlinks.json": {"Text": "[]"}}}}})

  def read_tailscale_serve_status(self):
    self._event("read_tailscale_serve_status")
    return self.serve_status

  def generate_bootstrap_secret(self):
    return self.secret

  def write_ownership_record(self, record):
    self.ownership_record = copy.deepcopy(record)

  def read_ownership_record(self, run_id):
    return copy.deepcopy(self.ownership_record)

  def write_attempt_journal(self, journal, expected_digest=None):
    if self.private_dir_missing and self.attempt is not None:
      raise RuntimeError("journal directory has been removed")
    current_digest = (None if self.attempt is None else
                      hashlib.sha256(attempt_journal.canonical_journal(self.attempt)).hexdigest())
    if current_digest != expected_digest:
      raise RuntimeError("stale journal revision")
    self.attempt = copy.deepcopy(journal)
    self.private_dir_missing = False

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
    value = {"id": "network-exact", **copy.deepcopy(spec),
             "subnet_cidr": "10.89.0.0/24"}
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
    if value and self.mismatch == "keycloak-proxy-command" and value["role"] == "keycloak":
      value["command"] = ["start-dev", "--proxy-headers=forwarded", "--proxy-trusted-addresses=0.0.0.0/0"]
    if value and self.mismatch == "ports":
      value["ports"] = {"admin": 9000}
    if value and self.mismatch == "labels":
      value["labels"] = {"owner": "foreign"}
    if value and self.mismatch == "network":
      value["network_id"] = "wrong-network"
    return value

  def caddy_artifact_bytes(self, name, root, run_id):
    self._event("caddy_artifact_bytes", name)
    return {"caddyfile": self.caddyfile, "assetlinks": self.assetlinks}[name]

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
    filename = {"caddyfile": "Caddyfile", "assetlinks": "assetlinks.json"}.get(
        name, name + ".json")
    path = f"$HOME/.local/state/keycloakctl/runs/{RUN}/{filename}"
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
    self.server_resources[("podman-secret", lifecycle.bootstrap_secret_name(RUN))] = {
        "id": lifecycle.bootstrap_secret_name(RUN), "owner_run_id": RUN}
    self.server_resources[("temporary-admin-account",
                           "keycloakctl-bootstrap-admin-" + RUN)] = {
        "client_id": "keycloakctl-bootstrap-admin-" + RUN,
        "client_resource_id": "bootstrap-client-resource-id",
        "user_id": "bootstrap-user-resource-id", "owner_run_id": RUN}
    return copy.deepcopy(self.bootstrap_result) if self.bootstrap_result is not None else {
        "admin_id": "keycloakctl-bootstrap-admin-" + RUN,
        "secret_name": lifecycle.bootstrap_secret_name(RUN)}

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
    self._event("remove_bootstrap_secret", lifecycle.bootstrap_secret_name(RUN))
    self.server_resources.pop(("podman-secret", lifecycle.bootstrap_secret_name(RUN)), None)

  def read_teardown_absence_inventory(self, run_id):
    self._event("read_teardown_absence_inventory", run_id)
    return copy.deepcopy(getattr(self, "absence_inventory", {
        "run_private_directory_absent": True,
        "resources": {
            "caddy-container": "absent",
            "keycloak-container": "absent",
            "rp-container": "absent",
            "network": "absent",
            "keycloak-data-volume": "absent",
            "podman-secret": "absent"}}))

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
    storage_kind = "container" if kind in ("keycloak-container", "rp-container", "caddy-container") else kind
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
    storage_kind = "container" if kind in ("keycloak-container", "rp-container", "caddy-container") else kind
    if kind == "keycloak-data-volume":
      self.volumes.pop(resource_id, None)
      for key in list(self.server_resources):
        if key[0] in ("realm", "client", "verifier-principal",
                      "temporary-admin-account"):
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
    self.adapter = FakeAdapter()
    from scripts import issue74_caddyfile
    template = (Path(keycloakctl_cli.__file__).resolve().parents[1] /
                "config/keycloakctl/caddyfile.template").read_bytes()
    self.adapter.caddyfile = issue74_caddyfile.render_caddyfile(
        template, hashlib.sha256(template).hexdigest(), "host.example")
    config = json.loads(CONFIG)
    config["version"] = 3
    config["remote"].update({
      "target_ip": "100.64.0.2", "proxy_ip": "100.64.0.2",
      "proxy_topology": "same-host",
      "public_origin": "https://host.example:8443",
      "rp_public_origin": "https://host.example:8443",
      "assetlinks_origin": "https://host.example",
      "assetlinks_sha256": hashlib.sha256(self.adapter.assetlinks).hexdigest(),
      "route_attested": False})
    self.config_raw = json.dumps(config, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    self.intent["config_sha256"] = hashlib.sha256(self.config_raw).hexdigest()
    self.plan = issue74_deploy_plan.build_plan(
      RUN, lifecycle._canonical_intent(self.intent), self.config_raw)
    self.intent.update(schema_version=6,
      remote_operations=["preflight", "publish", "deploy", "configure", "verify-readiness"],
      cleanup_operations=["teardown"], helper_jar_sha256="9" * 64,
      caddy_image_id="sha256:" + "3" * 64,
      caddyfile_sha256=hashlib.sha256(self.adapter.caddyfile).hexdigest(),
      assetlinks_sha256=hashlib.sha256(self.adapter.assetlinks).hexdigest(),
      caddy_tls={"source": "tailscale-issued-https",
        "certificate_ref": "tls/host.crt", "private_key_ref": "tls/host.key",
        "directory_mode": "0700", "private_key_mode": "0600",
        "mount_mode": "read-only"},
      run_topology={"network_scope": "run-scoped-private-podman-network",
        "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
          "published_ports": [443, 8443]},
        "backends": {"host_published_ports": []}})
    self.intent_raw = lifecycle._canonical_intent(self.intent)
    self.plan.update(schema_version=2,
      caddyfile_sha256=self.intent["caddyfile_sha256"],
      assetlinks_sha256=self.intent["assetlinks_sha256"],
      caddy_tls=self.intent["caddy_tls"], run_topology=self.intent["run_topology"])
    self.plan["resources"].append({"role": "caddy", "resource_id": "issue74-caddy-" + RUN,
      "owner_run_id": RUN, "image_id": self.intent["caddy_image_id"], "state": "not_started"})
    self.plan["intent_sha256"] = hashlib.sha256(self.intent_raw).hexdigest()
    self.root = Path("/safe/fake-root")

  def test_teardown_plan_digest_matches_exact_canonical_intent_bytes(self):
    plan = copy.deepcopy(self.plan)
    intent_raw = keycloakctl_cli.canonical_json(self.intent)
    plan["intent_sha256"] = hashlib.sha256(intent_raw).hexdigest()
    lifecycle._validate_inputs(
        self.intent, plan, RUN, self.root, self.adapter, "teardown", intent_raw)
    with self.assertRaises(ValueError):
      lifecycle._validate_inputs(
          self.intent, plan, RUN, self.root, self.adapter, "teardown")
    with self.assertRaises(ValueError):
      lifecycle._validate_inputs(
          self.intent, plan, RUN, self.root, self.adapter, "teardown",
          intent_raw + b" ")

  def test_v5_intent_cannot_start_or_configure_resources_but_remains_teardown_eligible(self):
    intent = make_intent()
    intent_raw = lifecycle._canonical_intent(intent)
    plan = issue74_deploy_plan.build_plan(RUN, intent_raw, CONFIG)
    for operation in ("deploy", "configure"):
      with self.subTest(operation=operation), self.assertRaises(lifecycle.LifecycleRejected):
        if operation == "deploy":
          lifecycle.deploy(intent, plan, RUN, self.root, self.adapter)
        else:
          lifecycle.configure(intent, plan, RUN, self.root, self.adapter,
                              deployed={})
    self.assertEqual([], self.adapter.events)
    lifecycle._validate_inputs(intent, plan, RUN, self.root,
                               self.adapter, "teardown")

  def test_v6_lifecycle_inputs_accept_only_bound_private_caddy_topology(self):
    intent = copy.deepcopy(self.intent)
    intent.update(schema_version=6, caddy_image_id="sha256:" + "3" * 64,
      caddyfile_sha256="4" * 64, assetlinks_sha256="5" * 64,
      caddy_tls={"source": "tailscale-issued-https",
        "certificate_ref": "$HOME/.local/share/caddy/certs/host.crt",
        "private_key_ref": "$HOME/.local/share/caddy/certs/host.key",
        "directory_mode": "0700", "private_key_mode": "0600",
        "mount_mode": "read-only"},
      run_topology={"network_scope": "run-scoped-private-podman-network",
        "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
          "published_ports": [443, 8443]},
        "backends": {"host_published_ports": []}})
    plan = copy.deepcopy(self.plan)
    plan.update(schema_version=2, intent_sha256=hashlib.sha256(
      lifecycle._canonical_intent(intent)).hexdigest(),
      caddyfile_sha256=intent["caddyfile_sha256"],
      assetlinks_sha256=intent["assetlinks_sha256"],
      caddy_tls=intent["caddy_tls"], run_topology=intent["run_topology"])
    lifecycle._validate_inputs(intent, plan, RUN, self.root, self.adapter, "deploy")
    for field, bad_value in (("caddyfile_sha256", "0" * 64),
                             ("assetlinks_sha256", "0" * 64),
                             ("run_topology", {"backends": {"host_published_ports": [18080]}})):
      bad_plan = copy.deepcopy(plan)
      bad_plan[field] = bad_value
      with self.subTest(field=field), self.assertRaises(lifecycle.LifecycleRejected):
        lifecycle._validate_inputs(intent, bad_plan, RUN, self.root, self.adapter, "deploy")
    bad_plan = copy.deepcopy(plan)
    next(item for item in bad_plan["resources"] if item["role"] == "caddy")["image_id"] = "sha256:" + "f" * 64
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle._validate_inputs(intent, bad_plan, RUN, self.root, self.adapter, "deploy")

  def test_v6_journal_expected_specs_bind_private_backends_and_caddy_tls_mounts(self):
    intent = copy.deepcopy(self.intent)
    intent.update(schema_version=6, caddy_image_id="sha256:" + "3" * 64,
      caddyfile_sha256="4" * 64, assetlinks_sha256="5" * 64,
      caddy_tls={"source": "tailscale-issued-https",
        "certificate_ref": ".local/share/caddy/certs/host.crt",
        "private_key_ref": ".local/share/caddy/certs/host.key",
        "directory_mode": "0700", "private_key_mode": "0600",
        "mount_mode": "read-only"},
      run_topology={"network_scope": "run-scoped-private-podman-network",
        "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
          "published_ports": [443, 8443]},
        "backends": {"host_published_ports": []}})
    network_id = "network-v6"
    volume_id = f"issue74-keycloak-data-{RUN}"
    journal = {"resources": [
      {"kind": "network", "resource_id": network_id},
      {"kind": "keycloak-data-volume", "resource_id": volume_id},
    ]}
    labels = {"io.decent.lifecycle.run-id": RUN}
    for role, kind, image_id, port in (
        ("keycloak", "keycloak-container", intent["provider_image_id"], 8080),
        ("rp", "rp-container", intent["rp_fixture_image_id"], 8081)):
      backend_spec = {"role": role, "name": f"issue74-{role}-{RUN}",
          "labels": labels, "image_id": image_id, "network_id": network_id,
          "aliases": [role], "private_network": True,
          "host_address": None, "host_port": None, "container_port": port,
          "admin_host_port": None,
          "data_volume": volume_id if role == "keycloak" else None}
      if role == "keycloak":
        backend_spec["command"] = ["start-dev", "--proxy-headers=xforwarded",
                                   "--proxy-trusted-addresses=10.89.0.0/24"]
      entry = {"kind": kind, "locator": backend_spec["name"],
          "owner_run_id": RUN, "network_id": network_id,
          "image_id": image_id, "spec_sha256": hashlib.sha256(json.dumps(
            backend_spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}
      spec = lifecycle._journal_expected_spec(
          entry, journal, intent, RUN, network_subnet_cidr="10.89.0.0/24")
      self.assertEqual({"host_address": None, "host_port": None,
                        "container_port": port},
                       {key: spec[key] for key in ("host_address", "host_port", "container_port")})

    caddy_spec = {"role": "caddy", "name": f"issue74-caddy-{RUN}",
      "labels": labels, "image_id": intent["caddy_image_id"],
      "network_id": network_id, "aliases": ["caddy"], "private_network": True,
      "host_address": "100.64.0.2",
      "published_ports": [{"host_port": 443, "container_port": 443},
                           {"host_port": 8443, "container_port": 8443}],
      "mounts": [
        {"source": f"$HOME/.local/state/keycloakctl/runs/{RUN}/Caddyfile",
         "destination": "/etc/caddy/Caddyfile", "read_only": True},
        {"source": f"$HOME/.local/state/keycloakctl/runs/{RUN}/assetlinks.json",
         "destination": "/run/keycloakctl/assetlinks/assetlinks.json", "read_only": True},
        {"source": "$HOME/" + intent["caddy_tls"]["certificate_ref"],
         "destination": "/run/keycloakctl/tls/certificate.pem", "read_only": True},
        {"source": "$HOME/" + intent["caddy_tls"]["private_key_ref"],
         "destination": "/run/keycloakctl/tls/private-key.pem", "read_only": True}],
    }
    caddy_entry = {"kind": "caddy-container", "locator": caddy_spec["name"],
      "owner_run_id": RUN, "network_id": network_id,
      "image_id": intent["caddy_image_id"],
      "spec_sha256": hashlib.sha256(json.dumps(caddy_spec, sort_keys=True,
        separators=(",", ":")).encode()).hexdigest()}
    self.assertEqual(caddy_spec, lifecycle._journal_expected_spec(caddy_entry, journal, intent, RUN))
    caddy_config_spec = {"kind": "caddy-config", "locator": "Caddyfile",
      "resource_id": "caddyfile",
      "path": f"$HOME/.local/state/keycloakctl/runs/{RUN}/Caddyfile",
      "config_sha256": intent["caddyfile_sha256"],
      "file_mode": 0o600, "directory_mode": 0o700}
    caddy_config = {**caddy_config_spec, "owner_run_id": RUN,
      "spec_sha256": hashlib.sha256(json.dumps(caddy_config_spec, sort_keys=True,
        separators=(",", ":")).encode()).hexdigest()}
    self.assertIsNone(lifecycle._journal_expected_spec(
      caddy_config, journal, intent, RUN))
    for mount_kind, source_key, destination, locator in (
        ("certificate", "certificate_ref", "/run/keycloakctl/tls/certificate.pem", "caddy-tls-cert"),
        ("private-key", "private_key_ref", "/run/keycloakctl/tls/private-key.pem", "caddy-tls-key")):
      mount_spec = {"kind": "tls-material-mount", "locator": locator,
        "resource_id": locator, "mount_destination": destination,
        "source_ref": intent["caddy_tls"][source_key], "read_only": True,
        "file_mode": 0o600, "directory_mode": 0o700}
      mount = {**mount_spec, "owner_run_id": RUN,
        "spec_sha256": hashlib.sha256(json.dumps(mount_spec, sort_keys=True,
          separators=(",", ":")).encode()).hexdigest()}
      self.assertIsNone(lifecycle._journal_expected_spec(mount, journal, intent, RUN))
      altered = copy.deepcopy(mount)
      altered["source_ref"] = "tls/unbound.pem"
      with self.subTest(mount=mount_kind), self.assertRaises(ValueError):
        lifecycle._journal_expected_spec(altered, journal, intent, RUN)

  def test_v6_deploy_creates_private_backends_and_verified_caddy_only_ingress(self):
    intent = copy.deepcopy(self.intent)
    intent.update(schema_version=6, caddy_image_id="sha256:" + "3" * 64,
      caddyfile_sha256=hashlib.sha256(self.adapter.caddyfile).hexdigest(),
      assetlinks_sha256=hashlib.sha256(self.adapter.assetlinks).hexdigest(),
      caddy_tls={"source": "tailscale-issued-https",
        "certificate_ref": "tls/host.crt", "private_key_ref": "tls/host.key",
        "directory_mode": "0700", "private_key_mode": "0600",
        "mount_mode": "read-only"},
      run_topology={"network_scope": "run-scoped-private-podman-network",
        "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
          "published_ports": [443, 8443]},
        "backends": {"host_published_ports": []}})
    plan = copy.deepcopy(self.plan)
    plan.update(schema_version=2, intent_sha256=hashlib.sha256(
      lifecycle._canonical_intent(intent)).hexdigest(),
      caddyfile_sha256=intent["caddyfile_sha256"],
      assetlinks_sha256=intent["assetlinks_sha256"], caddy_tls=intent["caddy_tls"],
      run_topology=intent["run_topology"])

    deployed = lifecycle.deploy(intent, plan, RUN, self.root, self.adapter)

    backend_specs = [item for name, item in self.adapter.objects.items()
                     if name[0] == "container" and item["role"] in ("keycloak", "rp")]
    self.assertEqual(2, len(backend_specs))
    self.assertTrue(all(item["host_address"] is None and item["host_port"] is None
                        for item in backend_specs))
    keycloak = next(item for item in backend_specs if item["role"] == "keycloak")
    self.assertEqual(["start-dev", "--proxy-headers=xforwarded", "--proxy-trusted-addresses=10.89.0.0/24"], keycloak["command"])
    caddy = next(item for name, item in self.adapter.objects.items()
                 if name[0] == "container" and item["role"] == "caddy")
    self.assertEqual("100.64.0.2", caddy["host_address"])
    self.assertEqual([443, 8443], [binding["host_port"]
                                   for binding in caddy["published_ports"]])
    endpoints = [item for item in deployed["record"]["resources"]
                 if item["kind"] == "published-endpoint"]
    self.assertEqual({"assetlinks-endpoint": 443, "service-endpoint": 8443},
                     {item["resource_id"]: item["port"] for item in endpoints})
    self.assertTrue(all(item["container_id"] == caddy["id"] for item in endpoints))
    self.assertEqual("verified", next(item["state"] for item in deployed["journal"]["resources"]
                                       if item["kind"] == "caddy-container"))
    self.assertEqual("caddyfile", next(item["resource_id"]
                                       for item in deployed["journal"]["resources"]
                                       if item["kind"] == "caddy-config"))
    recovered = lifecycle.deployed_from_journal(
        intent, plan, RUN, lifecycle._canonical_intent(intent), self.adapter)
    self.assertEqual(3, recovered["record"]["schema_version"])
    self.assertEqual("container-caddy", next(item["resource_id"]
        for item in recovered["record"]["resources"]
        if item["kind"] == "caddy-container"))

  def test_v7_deploy_configure_and_teardown_keep_helper_digest_absent(self):
    intent = copy.deepcopy(self.intent)
    intent.update(schema_version=7, caddy_image_id="sha256:" + "3" * 64,
      caddyfile_sha256=hashlib.sha256(self.adapter.caddyfile).hexdigest(),
      assetlinks_sha256=hashlib.sha256(self.adapter.assetlinks).hexdigest(),
      caddy_tls={"source": "tailscale-issued-https",
        "certificate_ref": "tls/host.crt", "private_key_ref": "tls/host.key",
        "directory_mode": "0700", "private_key_mode": "0600",
        "mount_mode": "read-only"},
      run_topology={"network_scope": "run-scoped-private-podman-network",
        "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
          "published_ports": [443, 8443]},
        "backends": {"host_published_ports": []}})
    intent.pop("helper_jar_sha256")
    plan = copy.deepcopy(self.plan)
    plan.update(schema_version=2, intent_sha256=hashlib.sha256(
      lifecycle._canonical_intent(intent)).hexdigest(),
      caddyfile_sha256=intent["caddyfile_sha256"],
      assetlinks_sha256=intent["assetlinks_sha256"], caddy_tls=intent["caddy_tls"],
      run_topology=intent["run_topology"])

    deployed = lifecycle.deploy(intent, plan, RUN, self.root, self.adapter)
    self.assertEqual(4, deployed["record"]["schema_version"])
    self.assertNotIn("helper_jar_sha256", deployed["record"])
    recovered = lifecycle.deployed_from_journal(
      intent, plan, RUN, lifecycle._canonical_intent(intent), self.adapter)
    self.assertEqual(4, recovered["record"]["schema_version"])

    configured = lifecycle.configure(intent, plan, RUN, self.root, self.adapter, recovered)
    self.assertEqual(4, configured["record"]["schema_version"])
    self.assertNotIn("helper_jar_sha256", configured["record"])
    self.assertTrue(issue74_deployment_record.validate_record(
      configured["record"], RUN, lifecycle._canonical_intent(intent)))
    self.assertTrue(lifecycle.teardown_from_journal(
      intent, plan, RUN, self.root, self.adapter))

  def test_v8_deploy_and_journal_recovery_publish_only_8443_without_assetlinks(self):
    intent = copy.deepcopy(self.intent)
    intent.update(schema_version=8, caddy_image_id="sha256:" + "3" * 64,
      caddyfile_sha256=hashlib.sha256(self.adapter.caddyfile).hexdigest(),
      assetlinks_dependency={"owner": "host-tailscale-serve",
        "mode": "persistent-read-only", "run_owned_caddy": "forbidden"},
      caddy_tls={"source": "tailscale-issued-https",
        "certificate_ref": "tls/host.crt", "private_key_ref": "tls/host.key",
        "directory_mode": "0700", "private_key_mode": "0600",
        "mount_mode": "read-only"},
      run_topology={"network_scope": "run-scoped-private-podman-network",
        "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
          "published_ports": [8443]},
        "backends": {"host_published_ports": []}})
    intent.pop("helper_jar_sha256")
    plan = copy.deepcopy(self.plan)
    plan.update(schema_version=3, intent_sha256=hashlib.sha256(
      keycloakctl_cli.canonical_json(intent)).hexdigest(),
      caddyfile_sha256=intent["caddyfile_sha256"],
      assetlinks_dependency=intent["assetlinks_dependency"],
      caddy_tls=intent["caddy_tls"], run_topology=intent["run_topology"],
      resources=[{"role": "provider", "owner_run_id": RUN,
                  "image_id": intent["provider_image_id"]},
                 {"role": "rp-fixture", "owner_run_id": RUN,
                  "image_id": intent["rp_fixture_image_id"]},
                 {"role": "caddy", "owner_run_id": RUN,
                  "image_id": intent["caddy_image_id"]}])
    plan.pop("assetlinks_sha256", None)
    sealed_bytes = keycloakctl_cli.canonical_json(intent)
    self.assertEqual(lifecycle._canonical_intent(intent) + b"\n", sealed_bytes)
    deployed = lifecycle.deploy(intent, plan, RUN, self.root, self.adapter, intent_raw=sealed_bytes)
    record = deployed["record"]
    self.assertEqual(5, record["schema_version"])
    self.assertEqual({"service-endpoint": 8443}, {
      item["resource_id"]: item["port"] for item in record["resources"]
      if item["kind"] == "published-endpoint"})
    self.assertFalse(any(item["kind"] == "caddy-config" and item["resource_id"] == "assetlinks"
                         for item in record["resources"]))
    caddy = next(item for item in deployed["containers"] if item["role"] == "caddy")
    self.assertEqual([{"host_port": 8443, "container_port": 8443}], caddy["published_ports"])
    self.assertFalse(any("assetlinks" in mount["source"] or "assetlinks" in mount["destination"]
                         for mount in caddy["mounts"]))
    recovered = lifecycle.deployed_from_journal(
      intent, plan, RUN, sealed_bytes, self.adapter)
    self.assertEqual(5, recovered["record"]["schema_version"])
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.deployed_from_journal(intent, plan, RUN, sealed_bytes[:-1], self.adapter)
    configured = lifecycle.configure(intent, plan, RUN, self.root, self.adapter, recovered,
                                     intent_raw=sealed_bytes)
    self.assertEqual(5, configured["record"]["schema_version"])
    self.assertTrue(issue74_deployment_record.validate_record(
      configured["record"], RUN, sealed_bytes))
    self.assertEqual(1, sum(event[0] == "read_tailscale_serve_status"
                            for event in self.adapter.events))
    self.assertTrue(lifecycle.teardown_from_journal(
      intent, plan, RUN, self.root, self.adapter, intent_raw=sealed_bytes))
    self.assertEqual(2, sum(event[0] == "read_tailscale_serve_status"
                            for event in self.adapter.events))

  def test_v6_configure_persists_bound_record_and_teardown_recovers_from_journal(self):
    intent = copy.deepcopy(self.intent)
    intent.update(schema_version=6, caddy_image_id="sha256:" + "3" * 64,
      caddyfile_sha256=hashlib.sha256(self.adapter.caddyfile).hexdigest(),
      assetlinks_sha256=hashlib.sha256(self.adapter.assetlinks).hexdigest(),
      caddy_tls={"source": "tailscale-issued-https",
        "certificate_ref": "tls/host.crt", "private_key_ref": "tls/host.key",
        "directory_mode": "0700", "private_key_mode": "0600",
        "mount_mode": "read-only"},
      run_topology={"network_scope": "run-scoped-private-podman-network",
        "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
          "published_ports": [443, 8443]},
        "backends": {"host_published_ports": []}})
    plan = copy.deepcopy(self.plan)
    plan.update(schema_version=2, intent_sha256=hashlib.sha256(
      lifecycle._canonical_intent(intent)).hexdigest(),
      caddyfile_sha256=intent["caddyfile_sha256"],
      assetlinks_sha256=intent["assetlinks_sha256"], caddy_tls=intent["caddy_tls"],
      run_topology=intent["run_topology"])
    lifecycle.deploy(intent, plan, RUN, self.root, self.adapter)
    deployed = lifecycle.deployed_from_journal(
      intent, plan, RUN, lifecycle._canonical_intent(intent), self.adapter)

    configured = lifecycle.configure(intent, plan, RUN, self.root, self.adapter, deployed)

    record = configured["record"]
    self.assertTrue(issue74_deployment_record.validate_record(
      record, RUN, lifecycle._canonical_intent(intent)))
    self.assertEqual(record, self.adapter.ownership_record)
    self.assertEqual({"assetlinks-endpoint": 443, "service-endpoint": 8443}, {
      item["resource_id"]: item["port"] for item in record["resources"]
      if item["kind"] == "published-endpoint"})
    caddy_id = next(item["resource_id"] for item in record["resources"]
                    if item["kind"] == "caddy-container")
    self.assertTrue(all(item["container_id"] == caddy_id for item in record["resources"]
                        if item["kind"] == "published-endpoint"))

    self.assertTrue(lifecycle.teardown_from_journal(
      intent, plan, RUN, self.root, self.adapter))
    self.assertTrue(all(item["state"] == "absent" for item in self.adapter.attempt["resources"]))

  def test_v6_teardown_from_journal_removes_proxy_before_private_backends(self):
    intent = copy.deepcopy(self.intent)
    intent.update(schema_version=6, caddy_image_id="sha256:" + "3" * 64,
      caddyfile_sha256=hashlib.sha256(self.adapter.caddyfile).hexdigest(),
      assetlinks_sha256=hashlib.sha256(self.adapter.assetlinks).hexdigest(),
      caddy_tls={"source": "tailscale-issued-https",
        "certificate_ref": "tls/host.crt", "private_key_ref": "tls/host.key",
        "directory_mode": "0700", "private_key_mode": "0600",
        "mount_mode": "read-only"},
      run_topology={"network_scope": "run-scoped-private-podman-network",
        "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
          "published_ports": [443, 8443]},
        "backends": {"host_published_ports": []}})
    plan = copy.deepcopy(self.plan)
    plan.update(schema_version=2, intent_sha256=hashlib.sha256(
      lifecycle._canonical_intent(intent)).hexdigest(),
      caddyfile_sha256=intent["caddyfile_sha256"],
      assetlinks_sha256=intent["assetlinks_sha256"], caddy_tls=intent["caddy_tls"],
      run_topology=intent["run_topology"])
    lifecycle.deploy(intent, plan, RUN, self.root, self.adapter)
    self.adapter.events.clear()

    self.assertTrue(lifecycle.teardown_from_journal(intent, plan, RUN, self.root, self.adapter))

    removals = [event[2] for event in self.adapter.events if event[0] == "remove_exact_resource"]
    self.assertEqual("container-caddy", removals[0])
    self.assertLess(removals.index("container-caddy"), removals.index("container-keycloak"))
    self.assertLess(removals.index("container-caddy"), removals.index("container-rp"))
    self.assertTrue(self.adapter.private_dir_missing)
    self.assertEqual("complete", self.adapter.attempt["state"])
    self.assertTrue(all(item["state"] == "absent" for item in self.adapter.attempt["resources"]))

  def test_v6_deploy_rejects_caddy_artifact_mismatch_before_resource_creation(self):
    intent = copy.deepcopy(self.intent)
    intent.update(schema_version=6, caddy_image_id="sha256:" + "3" * 64,
      caddyfile_sha256="4" * 64, assetlinks_sha256="5" * 64,
      caddy_tls={"source": "tailscale-issued-https",
        "certificate_ref": "$HOME/.local/share/caddy/certs/host.crt",
        "private_key_ref": "$HOME/.local/share/caddy/certs/host.key",
        "directory_mode": "0700", "private_key_mode": "0600",
        "mount_mode": "read-only"},
      run_topology={"network_scope": "run-scoped-private-podman-network",
        "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
          "published_ports": [443, 8443]},
        "backends": {"host_published_ports": []}})
    plan = copy.deepcopy(self.plan)
    plan.update(schema_version=2, intent_sha256=hashlib.sha256(
      lifecycle._canonical_intent(intent)).hexdigest(),
      caddyfile_sha256=intent["caddyfile_sha256"],
      assetlinks_sha256=intent["assetlinks_sha256"],
      caddy_tls=intent["caddy_tls"], run_topology=intent["run_topology"])

    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.deploy(intent, plan, RUN, self.root, self.adapter)

    self.assertEqual(["engine_identity", "caddy_artifact_bytes", "caddy_artifact_bytes"],
                     [event[0] for event in self.adapter.events])
    self.assertIsNotNone(self.adapter.attempt)
    self.assertIsNone(self.adapter.ownership_record)
    self.assertFalse(any(event[0] in ("create_network", "create_volume", "create_container")
                         for event in self.adapter.events))

  def test_v6_unconfigured_configure_paths_stay_gated_and_teardown_needs_owned_state(self):
    intent = copy.deepcopy(self.intent)
    intent.update(schema_version=6, caddy_image_id="sha256:" + "3" * 64,
      caddyfile_sha256="4" * 64, assetlinks_sha256="5" * 64,
      caddy_tls={"source": "tailscale-issued-https",
        "certificate_ref": "$HOME/.local/share/caddy/certs/host.crt",
        "private_key_ref": "$HOME/.local/share/caddy/certs/host.key",
        "directory_mode": "0700", "private_key_mode": "0600",
        "mount_mode": "read-only"},
      run_topology={"network_scope": "run-scoped-private-podman-network",
        "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
          "published_ports": [443, 8443]},
        "backends": {"host_published_ports": []}})
    plan = copy.deepcopy(self.plan)
    plan.update(schema_version=2, intent_sha256=hashlib.sha256(
      lifecycle._canonical_intent(intent)).hexdigest(),
      caddyfile_sha256=intent["caddyfile_sha256"],
      assetlinks_sha256=intent["assetlinks_sha256"],
      caddy_tls=intent["caddy_tls"], run_topology=intent["run_topology"])

    operations = (
      ("configure", lambda: lifecycle.configure(
        intent, plan, RUN, self.root, self.adapter, deployed=None)),
      ("teardown", lambda: lifecycle.teardown_from_journal(
        intent, plan, RUN, self.root, self.adapter)),
      ("deployed-from-journal", lambda: lifecycle.deployed_from_journal(
        intent, plan, RUN, lifecycle._canonical_intent(intent), self.adapter)),
      ("teardown-from-journal", lambda: lifecycle.teardown_from_journal(
        intent, plan, RUN, self.root, self.adapter)),
    )
    for operation, invoke in operations:
      with self.subTest(operation=operation):
        self.adapter.events.clear()
        with self.assertRaises(lifecycle.LifecycleRejected):
          invoke()
        expected_events = ["engine_identity"] if operation == "configure" else (
            [] if operation == "deployed-from-journal" else
            ["engine_identity", "read_teardown_absence_inventory"])
        self.assertEqual(expected_events, [event[0] for event in self.adapter.events])
        self.assertIsNone(self.adapter.attempt)
        self.assertIsNone(self.adapter.ownership_record)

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
    self.assertEqual({443, 8443}, {item["port"] for item in result["record"]["resources"] if item["kind"] == "published-endpoint"})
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
    self.assertEqual(3, names.count("start_container"))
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
    self.assertIn(("podman-secret", lifecycle.bootstrap_secret_name(RUN)), self.adapter.server_resources)
    self.assertEqual("r-" + RUN,
        next(item["resource_id"] for item in configured["record"]["resources"]
             if item["kind"] == "realm"))
    self.assertEqual("client-server-actual",
        next(item["resource_id"] for item in configured["record"]["resources"]
             if item["kind"] == "client"))

  def test_v6_configure_rejects_keycloak_proxy_command_readback_mismatch_before_staging(self):
    adapter = FakeAdapter()
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)
    adapter.events.clear()
    adapter.mismatch = "keycloak-proxy-command"

    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.configure(self.intent, self.plan, RUN, self.root, adapter, deployed)

    event_names = [event[0] for event in adapter.events]
    self.assertIn("read_container", event_names)
    self.assertNotIn("stage_config", event_names)
    self.assertNotIn("run_admin_helper", event_names)

  def test_configure_rechecks_deploy_resources_before_staging(self):
    for mismatch in ("container-image", "network", "ports", "labels"):
      with self.subTest(mismatch=mismatch):
        adapter = FakeAdapter()
        deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)
        adapter.events.clear()
        adapter.mismatch = mismatch
        with self.assertRaises(lifecycle.LifecycleRejected):
          lifecycle.configure(self.intent, self.plan, RUN, self.root, adapter, deployed)
        self.assertFalse(any(event[0] == "stage_config" for event in adapter.events))

  def test_deploy_error_projects_only_the_fixed_bootstrap_diagnostic(self):
    adapter = FakeAdapter()
    adapter.failure = "bootstrap_admin"
    adapter.last_diagnostic = {"stage": "bootstrap-admin", "category": "command-exit",
                               "exit_code": 23}
    with self.assertRaises(lifecycle.LifecycleRejected) as error:
      lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)
    self.assertIn("sanitized bootstrap command exit code 23", str(error.exception))
    self.assertNotIn(adapter.secret, str(error.exception))

  def test_deploy_error_projects_keycloak_start_substep_and_exit_code(self):
    adapter = FakeAdapter()
    def fail_start(_resource_id):
      adapter.last_diagnostic = {"stage": "keycloak-container-start",
          "step": "podman-start", "category": "command-exit", "exit_code": 23}
      raise RuntimeError("synthetic adapter fault")

    with patch.object(adapter, "start_container", side_effect=fail_start), \
         self.assertRaises(lifecycle.LifecycleRejected) as error:
      lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)

    self.assertIn("sanitized deploy step keycloak-container-start podman-start command-exit exit code 23",
                  str(error.exception))
    self.assertNotIn("synthetic adapter fault", str(error.exception))
    self.assertNotIn(adapter.secret, str(error.exception))

  def test_deploy_error_projects_allowlisted_keycloak_exit_state(self):
    adapter = FakeAdapter()
    def fail_start(_resource_id):
      adapter.last_diagnostic = {"stage": "keycloak-container-start",
          "step": "post-start-state", "category": "container-exited",
          "exit_code": 17, "oom_killed": False, "state": "exited"}
      raise RuntimeError("synthetic adapter fault")

    with patch.object(adapter, "start_container", side_effect=fail_start), \
         self.assertRaises(lifecycle.LifecycleRejected) as error:
      lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)

    self.assertIn("post-start-state container-exited state exited exit code 17 oom-killed false",
                  str(error.exception))
    self.assertNotIn("synthetic adapter fault", str(error.exception))
    self.assertNotIn(adapter.secret, str(error.exception))

  def test_deploy_dispatch_keeps_bound_start_failure_evidence_after_teardown(self):
    from argparse import Namespace
    from tempfile import TemporaryDirectory

    adapter = self.adapter
    intent_raw = keycloakctl_cli.canonical_json(self.intent)
    plan = {**self.plan, "intent_sha256": hashlib.sha256(intent_raw).hexdigest()}
    def fail_start(cid):
      adapter.last_diagnostic = {"stage": "keycloak-container-start", "step": "post-start-state",
          "category": "container-exited", "state": "exited", "exit_code": 2, "oom_killed": False}
      adapter.last_start_evidence = {"run_id": RUN, "container_id": cid, "elapsed_ms": 30001,
          "ps": {"state": "exited", "exited": True, "exit_code": 2}, "inspect": None,
          "inspect_at_decision": False, "init_visible": None, "events": None, "log_signatures": None}
      raise RuntimeError("SECRET_START_OUTPUT")

    with TemporaryDirectory() as directory:
      root = Path(directory)
      run_dir = root.joinpath(*keycloakctl_cli.RUNS, RUN)
      run_dir.mkdir(parents=True, mode=0o700)
      with (patch.object(keycloakctl_cli, "ROOT", root),
            patch.object(keycloakctl_cli, "publish_target_and_intent",
                return_value=(self.intent, "unused", plan["intent_sha256"])),
            patch.object(keycloakctl_cli, "validate_plan_config_binding"),
            patch.object(keycloakctl_cli, "execute_deploy_plan", return_value=plan),
            patch.object(adapter, "start_container", side_effect=fail_start),
            self.assertRaisesRegex(keycloakctl_cli.Rejected, "post-start-state container-exited")):
        keycloakctl_cli.dispatch_issue74_target_operation("deploy", {"run_id": RUN}, {},
            Namespace(allow_live=True), adapter)
      receipt = run_dir / "startup-failure.json"
      self.assertTrue(receipt.is_file())
      raw = receipt.read_bytes()
      body = json.loads(raw)
      self.assertEqual(RUN, body["run_id"])
      self.assertEqual(plan["intent_sha256"], body["intent_sha256"])
      self.assertEqual(adapter.last_start_evidence, body["observations"])
      self.assertEqual(adapter.last_diagnostic, body["failure"])
      self.assertNotIn(b"SECRET", raw)
      self.assertEqual(0o600, receipt.stat().st_mode & 0o777)
      lifecycle.teardown_from_journal(self.intent, plan, RUN, root, adapter, intent_raw=intent_raw)
      self.assertEqual(raw, receipt.read_bytes())

  def test_deploy_attributes_rp_start_exit_after_keycloak_and_admin_readback(self):
    adapter = self.adapter
    original_start = adapter.start_container
    def fail_rp(cid):
      if adapter.objects[("container", cid)]["role"] != "rp":
        return original_start(cid)
      adapter.last_diagnostic = {"stage": "rp-container-start", "step": "podman-start",
                                 "category": "command-exit", "exit_code": 2}
      raise RuntimeError("SECRET_RP_ERROR")

    with patch.object(adapter, "start_container", side_effect=fail_rp), \
         self.assertRaisesRegex(lifecycle.LifecycleRejected, "rp-container-start podman-start command-exit exit code 2") as error:
      lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)
    self.assertNotIn("SECRET_RP_ERROR", str(error.exception))
    self.assertEqual("rp-container-start", error.exception.startup_failure["failure"]["stage"])
    self.assertTrue(any(e[0] == "read_temporary_admin_account" for e in adapter.events))

  def test_deploy_error_identifies_temporary_admin_readback_operation(self):
    adapter = FakeAdapter()

    def fail_read(_client_id):
      adapter.last_diagnostic = {"stage": "temporary-admin-account-readback",
          "step": "client-query", "category": "http-status", "status": 503}
      raise RuntimeError("synthetic secret-bearing adapter fault")

    with patch.object(adapter, "read_temporary_admin_account", side_effect=fail_read), \
         self.assertRaises(lifecycle.LifecycleRejected) as error:
      lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)

    self.assertIn(
        "sanitized deploy step temporary-admin-account-readback client-query http-status HTTP status 503",
        str(error.exception))
    self.assertNotIn(adapter.secret, str(error.exception))
    self.assertNotIn("synthetic secret-bearing adapter fault", str(error.exception))

  def test_deploy_error_projects_token_endpoint_statuses_without_secrets(self):
    adapter = FakeAdapter()

    def fail_read(_client_id):
      adapter.last_diagnostic = {"stage": "temporary-admin-account-readback",
          "step": "token-acquisition", "category": "credential-unavailable",
          "bootstrap_status": 401, "verifier_status": 503}
      raise RuntimeError("synthetic secret-bearing adapter fault")

    with patch.object(adapter, "read_temporary_admin_account", side_effect=fail_read), \
         self.assertRaises(lifecycle.LifecycleRejected) as error:
      lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)

    self.assertIn("token-acquisition credential-unavailable", str(error.exception))
    self.assertIn("bootstrap status 401", str(error.exception))
    self.assertIn("verifier status 503", str(error.exception))
    self.assertNotIn(adapter.secret, str(error.exception))
    self.assertNotIn("synthetic secret-bearing adapter fault", str(error.exception))

  def test_deploy_error_projects_fixed_remote_operation_category(self):
    for category in ("remote-operation-failed", "remote-helper-failed",
                     "remote-timeout", "invalid-response", "transport-failed"):
      with self.subTest(category=category):
        adapter = FakeAdapter()
        adapter.failure = "bootstrap_admin"
        adapter.last_diagnostic = {"stage": "bootstrap-admin", "category": category}

        with self.assertRaises(lifecycle.LifecycleRejected) as error:
          lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)

        self.assertIn(f"sanitized bootstrap category {category}",
                      str(error.exception))
        self.assertNotIn(adapter.secret, str(error.exception))

  def test_teardown_preserves_configs_and_secrets_until_resource_absence(self):
    adapter = FakeAdapter()
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)
    configured = lifecycle.configure(self.intent, self.plan, RUN, self.root, adapter, deployed)
    adapter.stuck_removal_kind = "network"
    before = len(adapter.events)
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.teardown_from_journal(self.intent, self.plan, RUN, self.root, adapter)
    teardown_events = adapter.events[before:]
    self.assertTrue(adapter.staged_configs)
    names = [event[0] for event in teardown_events]
    self.assertNotIn("remove_temporary_admin_account", names)
    self.assertIn("remove_bootstrap_secret", names)
    self.assertNotIn(("temporary-admin-account", "keycloakctl-bootstrap-admin-" + RUN),
                     adapter.server_resources)
    self.assertFalse(adapter.private_dir_missing)

  def test_teardown_defers_inaccessible_admin_until_owned_data_volume_is_removed(self):
    adapter = FakeAdapter()
    lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)
    for (kind, resource_id), value in adapter.objects.items():
      if kind == "container":
        value["running"] = False
    journal = adapter.read_attempt_journal(RUN)
    admin_entry = next(item for item in journal["resources"]
                       if item["kind"] == "temporary-admin-account")
    admin_entry["state"] = "creating"
    admin_entry.pop("resource_id", None)
    previous_digest = hashlib.sha256(attempt_journal.canonical_journal(
        adapter.read_attempt_journal(RUN))).hexdigest()
    adapter.write_attempt_journal(journal, expected_digest=previous_digest)

    with patch.object(adapter, "read_temporary_admin_account",
                      side_effect=RuntimeError("Keycloak is stopped")) as read_admin, \
         patch.object(adapter, "remove_temporary_admin_account",
                      side_effect=AssertionError("admin API must not be called")) as remove_admin:
      self.assertTrue(lifecycle.teardown_from_journal(
          self.intent, self.plan, RUN, self.root, adapter))

    read_admin.assert_not_called()
    remove_admin.assert_not_called()
    self.assertFalse(adapter.volumes)
    final_admin = next(item for item in adapter.attempt["resources"]
                       if item["kind"] == "temporary-admin-account")
    self.assertEqual("absent", final_admin["state"])
    removed_volume_at = next(index for index, event in enumerate(adapter.events)
                             if event[0] == "remove_exact_resource"
                             and event[1] == "keycloak-data-volume")
    volume_readbacks = [index for index, event in enumerate(adapter.events)
                        if event == ("read_exact_resource", "keycloak-data-volume",
                                     f"issue74-keycloak-data-{RUN}")]
    self.assertGreaterEqual(len(volume_readbacks), 2)
    self.assertLess(removed_volume_at, volume_readbacks[-1])

  def test_teardown_defers_admin_cleanup_to_volume_even_while_keycloak_is_running(self):
    adapter = FakeAdapter()
    lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)
    adapter.events.clear()

    self.assertTrue(lifecycle.teardown_from_journal(
        self.intent, self.plan, RUN, self.root, adapter))

    event_names = [event[0] for event in adapter.events]
    self.assertNotIn("read_temporary_admin_account", event_names)
    self.assertNotIn("remove_temporary_admin_account", event_names)
    volume_remove = next(index for index, event in enumerate(adapter.events)
                         if event[0] == "remove_exact_resource"
                         and event[1] == "keycloak-data-volume")
    volume_readback = max(index for index, event in enumerate(adapter.events)
                          if event[0] == "read_exact_resource"
                          and event[1] == "keycloak-data-volume")
    self.assertLess(volume_remove, volume_readback)
    admin_entry = next(item for item in adapter.attempt["resources"]
                       if item["kind"] == "temporary-admin-account")
    self.assertEqual("absent", admin_entry["state"])
    self.assertEqual("complete", adapter.attempt["state"])

  def test_teardown_defers_admin_cleanup_even_when_keycloak_is_running(self):
    adapter = FakeAdapter()
    lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)
    adapter.events.clear()

    with patch.object(adapter, "read_temporary_admin_account",
                      side_effect=AssertionError("admin API must not be called")) as read_admin, \
         patch.object(adapter, "remove_temporary_admin_account",
                      side_effect=AssertionError("admin API must not be called")) as remove_admin:
      self.assertTrue(lifecycle.teardown_from_journal(
          self.intent, self.plan, RUN, self.root, adapter))

    read_admin.assert_not_called()
    remove_admin.assert_not_called()
    self.assertFalse(adapter.volumes)
    admin_entry = next(item for item in adapter.attempt["resources"]
                       if item["kind"] == "temporary-admin-account")
    self.assertEqual("absent", admin_entry["state"])
    self.assertEqual("complete", adapter.attempt["state"])

  def test_teardown_resumes_after_both_admin_credentials_were_removed(self):
    adapter = FakeAdapter()
    lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)
    journal = adapter.read_attempt_journal(RUN)
    previous_digest = hashlib.sha256(attempt_journal.canonical_journal(journal)).hexdigest()
    journal["state"] = "tearing-down"
    admin = next(item for item in journal["resources"]
                 if item["kind"] == "temporary-admin-account")
    admin["state"] = "removing"
    adapter.write_attempt_journal(journal, expected_digest=previous_digest)
    adapter.events.clear()

    def fail_read(_client_id):
      adapter.last_diagnostic = {"stage": "temporary-admin-account-readback",
          "step": "token-acquisition", "category": "credential-unavailable",
          "bootstrap_status": 401, "verifier_status": 401}
      raise RuntimeError("credentials rejected")

    with patch.object(adapter, "read_temporary_admin_account", side_effect=fail_read), \
         patch.object(adapter, "remove_temporary_admin_account") as remove_admin:
      self.assertTrue(lifecycle.teardown_from_journal(
          self.intent, self.plan, RUN, self.root, adapter))
    remove_admin.assert_not_called()
    self.assertFalse(adapter.volumes)
    self.assertEqual("complete", adapter.attempt["state"])
    self.assertTrue(all(item["state"] == "absent"
                        for item in adapter.attempt["resources"]))
    kinds = [event[1] for event in adapter.events if event[0] == "remove_exact_resource"]
    self.assertLess(kinds.index("keycloak-container"), kinds.index("keycloak-data-volume"))

  def test_teardown_does_not_depend_on_admin_rest_status_for_account_cleanup(self):
    adapter = FakeAdapter()
    lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)
    with patch.object(adapter, "read_temporary_admin_account",
                      side_effect=RuntimeError("secret-bearing admin status error")) as read_admin, \
         patch.object(adapter, "remove_temporary_admin_account",
                      side_effect=RuntimeError("secret-bearing admin status error")) as remove_admin:
      self.assertTrue(lifecycle.teardown_from_journal(
          self.intent, self.plan, RUN, self.root, adapter))
    read_admin.assert_not_called()
    remove_admin.assert_not_called()
    self.assertEqual("complete", adapter.attempt["state"])

  def test_teardown_completion_write_failure_projects_fixed_diagnostic(self):
    adapter = FakeAdapter()
    lifecycle.deploy(self.intent, self.plan, RUN, self.root, adapter)
    original_write = adapter.write_attempt_journal

    def fail_completion(journal, expected_digest=None):
      if journal.get("state") == "complete":
        raise RuntimeError("secret-bearing completion write fault")
      return original_write(journal, expected_digest)

    with patch.object(adapter, "write_attempt_journal", side_effect=fail_completion):
      with self.assertRaises(lifecycle.LifecycleRejected) as error:
        lifecycle.teardown_from_journal(self.intent, self.plan, RUN, self.root, adapter)

    self.assertIn(
        "sanitized teardown step journal-completion-write journal journal-write-failed",
        str(error.exception))
    self.assertNotIn("secret-bearing completion write fault", str(error.exception))
    self.assertFalse(any(item["state"] != "absent" for item in adapter.attempt["resources"]))

  def test_configure_rejects_owner_bytes_that_mismatch_the_bound_hash(self):
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    self.adapter.events.clear()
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
    with self.assertRaises(lifecycle.LifecycleRejected) as error:
      lifecycle.configure(self.intent, self.plan, RUN, self.root, self.adapter, deployed)
    self.assertEqual({"version": 1, "run_id": RUN,
                      "intent_sha256": hashlib.sha256(self.intent_raw).hexdigest(),
                      "step": "admin-helper", "category": "operation-failed"},
                     error.exception.configure_failure)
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
    self.assertEqual(lifecycle.bootstrap_secret_name(RUN), secret_resource["resource_id"])
    self.assertEqual(lifecycle.bootstrap_secret_name(RUN), secret_resource["secret_name"])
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
          lifecycle.teardown_from_journal(self.intent, self.plan, RUN, self.root, adapter)
        self.assertFalse(any(e[0] == "remove_exact_resource" for e in adapter.events[before:]))

  def test_teardown_uses_helper_absence_proof_without_reauthentication(self):
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    configured = lifecycle.configure(self.intent, self.plan, RUN, self.root,
                                    self.adapter, deployed)
    self.assertTrue(lifecycle.teardown_from_journal(
        self.intent, self.plan, RUN, self.root, self.adapter))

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
    self.assertTrue(self.adapter.admin_helper_credentials_available)
    admin_entry = next(item for item in self.adapter.attempt["resources"]
                       if item["kind"] == "temporary-admin-account")
    self.assertNotEqual("absent", admin_entry["state"])
    self.adapter.failure = None
    self.assertTrue(lifecycle.teardown_from_journal(
        self.intent, self.plan, RUN, self.root, self.adapter))
    self.assertEqual("complete", self.adapter.attempt["state"])

  def test_teardown_order_and_exact_absent_continuation(self):
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    configured = lifecycle.configure(self.intent, self.plan, RUN, self.root, self.adapter, deployed)
    lifecycle.teardown_from_journal(self.intent, self.plan, RUN, self.root, self.adapter)
    removed = [e[1] for e in self.adapter.events if e[0] == "remove_exact_resource"]
    self.assertEqual(["caddy-container", "rp-container", "keycloak-container",
                      "keycloak-data-volume", "network"], removed)
    event_names = [event[0] for event in self.adapter.events]
    self.assertNotIn("remove_temporary_admin_account", event_names)
    self.assertLess(event_names.index("remove_bootstrap_secret"),
                    event_names.index("remove_exact_resource"))
    self.assertLess(event_names.index("remove_exact_resource"),
                    event_names.index("remove_derived_config"))
    self.assertEqual([], [event for event in self.adapter.events
                          if event[0] == "remove_exact_resource"
                          and event[1] in ("realm", "client", "verifier-principal")])
    before_retry = len(self.adapter.events)
    creates_before_retry = len([event for event in self.adapter.events if event[0].startswith("create_")])
    self.assertTrue(lifecycle.teardown_from_journal(
        self.intent, self.plan, RUN, self.root, self.adapter))
    retry_events = self.adapter.events[before_retry:]
    self.assertFalse(any(event[0] in ("remove_exact_resource", "remove_derived_config",
                                      "remove_private_directory") for event in retry_events))
    creates_after_retry = len([event for event in self.adapter.events if event[0].startswith("create_")])
    self.assertEqual(creates_before_retry, creates_after_retry)

  def test_teardown_requires_persisted_journal_and_preflights_caddy_config_bytes(self):
    deployed = lifecycle.deploy(self.intent, self.plan, RUN, self.root, self.adapter)
    lifecycle.configure(self.intent, self.plan, RUN, self.root, self.adapter, deployed)
    journal = copy.deepcopy(self.adapter.attempt)
    self.adapter.attempt = None
    before = len(self.adapter.events)
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.teardown_from_journal(self.intent, self.plan, RUN, self.root, self.adapter)
    self.assertFalse(any(event[0] == "remove_exact_resource"
                         for event in self.adapter.events[before:]))

    self.adapter.attempt = journal
    self.adapter.mismatch = "derived-config"
    before = len(self.adapter.events)
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.teardown_from_journal(self.intent, self.plan, RUN, self.root, self.adapter)
    self.assertFalse(any(event[0] in ("remove_exact_resource", "remove_derived_config")
                         for event in self.adapter.events[before:]))

  def test_teardown_result_is_durably_persisted_and_read_back(self):
    import tempfile

    resources = {key: "absent" for key in (
        "keycloak-container", "rp-container", "caddy-container", "network",
        "keycloak-data-volume", "podman-secret")}
    result = {"status": "verified-absent", "method": "read-only-inventory",
              "resources": resources}
    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      with patch.object(keycloakctl_cli, "ROOT", root):
        with keycloakctl_cli.open_directory(keycloakctl_cli.RUNS, create=True):
          pass
        with keycloakctl_cli.open_directory((*keycloakctl_cli.RUNS, RUN), create=True):
          pass
        receipt = keycloakctl_cli.persist_teardown_result(
            {"run_id": RUN}, "a" * 64, result)
        with keycloakctl_cli.open_directory((*keycloakctl_cli.RUNS, RUN)) as directory:
          raw = keycloakctl_cli.read_regular(
              "teardown-result.json", dir_fd=directory, expected_mode=0o600)
        self.assertEqual(keycloakctl_cli.canonical_json(receipt), raw)
        self.assertEqual(receipt, keycloakctl_cli.persist_teardown_result(
            {"run_id": RUN}, "a" * 64, result))
        with self.assertRaises(keycloakctl_cli.Rejected):
          keycloakctl_cli.persist_teardown_result(
              {"run_id": RUN}, "b" * 64, result)

  def test_missing_journal_teardown_requires_complete_read_only_absence_inventory(self):
    self.adapter.attempt = None
    self.adapter.private_dir_missing = True
    self.adapter.absence_inventory = {
        "run_private_directory_absent": True,
        "resources": {key: "absent" for key in (
            "keycloak-container", "rp-container", "caddy-container", "network",
            "keycloak-data-volume", "podman-secret")}}
    before = len(self.adapter.events)
    receipt = lifecycle.teardown_from_journal(
        self.intent, self.plan, RUN, self.root, self.adapter)
    self.assertEqual("verified-absent", receipt["status"])
    self.assertEqual("read-only-inventory", receipt["method"])
    self.assertEqual({key: "absent" for key in (
        "keycloak-container", "rp-container", "caddy-container", "network",
        "keycloak-data-volume", "podman-secret")}, receipt["resources"])
    recovery_events = self.adapter.events[before:]
    self.assertIn(("read_teardown_absence_inventory", RUN), recovery_events)
    self.assertFalse(any(event[0] in ("remove_exact_resource", "remove_derived_config",
                                      "remove_bootstrap_secret", "remove_private_directory")
                         for event in recovery_events))

    rejected_inventories = [
        {"run_private_directory_absent": False,
         "resources": {key: "absent" for key in (
             "keycloak-container", "rp-container", "caddy-container", "network",
             "keycloak-data-volume", "podman-secret")}},
        {"run_private_directory_absent": True,
         "resources": {"keycloak-container": "absent"}},
        {"run_private_directory_absent": True,
         "resources": {key: "absent" for key in (
             "keycloak-container", "rp-container", "caddy-container", "network",
             "keycloak-data-volume", "podman-secret")} | {"unexpected": "absent"}},
        {"run_private_directory_absent": True,
         "resources": {key: "unknown" for key in (
             "keycloak-container", "rp-container", "caddy-container", "network",
             "keycloak-data-volume", "podman-secret")}},
    ]
    for inventory in rejected_inventories:
      self.adapter.absence_inventory = inventory
      before = len(self.adapter.events)
      with self.subTest(inventory=inventory), self.assertRaises(lifecycle.LifecycleRejected):
        lifecycle.teardown_from_journal(
            self.intent, self.plan, RUN, self.root, self.adapter)
      recovery_events = self.adapter.events[before:]
      self.assertFalse(any(event[0] in ("remove_exact_resource", "remove_derived_config",
                                        "remove_bootstrap_secret", "remove_private_directory")
                           for event in recovery_events))

    self.adapter.absence_inventory = {
        "run_private_directory_absent": True,
        "resources": {
            "caddy-container": "absent",
            "keycloak-container": "present",
            "rp-container": "absent",
            "network": "absent",
            "keycloak-data-volume": "absent",
            "podman-secret": "absent"}}
    before = len(self.adapter.events)
    with self.assertRaises(lifecycle.LifecycleRejected):
      lifecycle.teardown_from_journal(
          self.intent, self.plan, RUN, self.root, self.adapter)
    recovery_events = self.adapter.events[before:]
    self.assertFalse(any(event[0] in ("remove_exact_resource", "remove_derived_config",
                                      "remove_bootstrap_secret", "remove_private_directory")
                         for event in recovery_events))

  def test_bootstrap_principal_must_match_run_before_container_start(self):
    self.adapter.bootstrap_result = {"admin_id": "foreign-admin",
                                     "secret_name": lifecycle.bootstrap_secret_name(RUN)}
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
    lifecycle.teardown_from_journal(self.intent, self.plan, RUN, self.root, adapter)
    teardown_events = adapter.events[before:]
    self.assertEqual(["caddy-container", "rp-container", "keycloak-container",
                      "keycloak-data-volume", "network"],
        [event[1] for event in teardown_events if event[0] == "remove_exact_resource"])

  def test_public_cli_uses_default_deploy_adapter_from_sealed_run_intent(self):
    import tempfile
    intent = copy.deepcopy(self.intent)
    state = {"run_id": RUN, "profile": "readiness"}
    config = json.loads(self.config_raw)
    adapter = object()
    args_config = self.config_raw
    output = __import__("io").StringIO()

    repo_root = Path(keycloakctl_cli.__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory() as temporary:
      assetlinks_path = Path(temporary) / "assetlinks.json"
      assetlinks_path.write_bytes(self.adapter.assetlinks)
      def checked_deploy_run(args):
        args.config_raw = args_config
        return state, config

      with (patch.object(keycloakctl_cli, "ROOT", repo_root),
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
            "--config", "unused.json", "--assetlinks", str(assetlinks_path),
            "--allow-live"])

    self.assertEqual(0, result)
    self.assertGreaterEqual(publish.call_count, 1)
    constructor.assert_called_once_with(
        target=intent["target"], run_id=RUN,
        provider_image_id=intent["provider_image_id"],
        rp_fixture_image_id=intent["rp_fixture_image_id"],
        bound_intent_sha256="a" * 64,
        baseline_raw=None, caddy_image_id=intent["caddy_image_id"],
        caddyfile_sha256=intent["caddyfile_sha256"],
        assetlinks_sha256=intent["assetlinks_sha256"],
        caddy_tls=intent["caddy_tls"],
        caddyfile_bytes=self.adapter.caddyfile,
        assetlinks_bytes=self.adapter.assetlinks,
        caddy_intent_version=6)
    deploy.assert_called_once_with(
        intent, self.plan, RUN, repo_root, adapter,
        intent_raw=keycloakctl_cli.canonical_json(intent))
    self.assertIn("deploy operation completed", output.getvalue())

  def test_public_cli_refuses_if_the_sealed_intent_changes_after_adapter_binding(self):
    import contextlib
    import io

    first = copy.deepcopy(self.intent)
    second = copy.deepcopy(self.intent)
    second["target"]["ip_address"] = "100.64.0.9"
    state = {"run_id": RUN, "profile": "readiness"}
    config = json.loads(self.config_raw)
    errors = io.StringIO()

    def checked_deploy_run(args):
      args.config_raw = self.config_raw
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
          patch.object(keycloakctl_cli, "TARGET_ADAPTER_FACTORY",
                       return_value=__import__("types").SimpleNamespace(
                           bound_intent_sha256="a" * 64)) as factory,
          contextlib.redirect_stderr(errors)):
      result = keycloakctl_cli.main(["deploy", "--run-id", RUN,
                                     "--config", "unused.json", "--allow-live"])

    self.assertEqual(2, result)
    self.assertIn("run-intent readback conflict", errors.getvalue())
    factory.assert_called_once()

  def test_public_cli_deploy_dispatches_through_fake_adapter_and_refuses_without_authorization(self):
    adapter = FakeAdapter()
    state = {"run_id": RUN, "profile": "readiness"}
    intent = copy.deepcopy(self.intent)
    output = __import__("io").StringIO()
    errors = __import__("io").StringIO()
    config = {"remote": {"target_dns_name": intent["target"]["dns_name"],
                         "target_user": intent["target"]["os_account"]}}
    def checked_deploy_run(args):
      args.config_raw = CONFIG
      return state, config

    deploy_plan = copy.deepcopy(self.plan)
    deploy_plan["intent_sha256"] = hashlib.sha256(
        keycloakctl_cli.canonical_json(intent)).hexdigest()
    with (patch.object(keycloakctl_cli, "ROOT", self.root),
          patch.object(keycloakctl_cli, "config_fields", return_value={"profile": {"enum": ["dev", "ci", "readiness", "qualification"]}}),
          patch.object(keycloakctl_cli, "authorize") as authorize,
          patch.object(keycloakctl_cli, "checked_run", side_effect=checked_deploy_run),
          patch.object(keycloakctl_cli, "publish_target_and_intent",
                       return_value=(intent, "runner@host.example", "a" * 64)),
          patch.object(keycloakctl_cli, "execute_deploy_plan", return_value=deploy_plan),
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
        adapter.attempt, RUN, keycloakctl_cli.canonical_json(intent)))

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

  def test_public_dispatch_v6_deploy_runs_the_caddy_only_lifecycle(self):
    from types import SimpleNamespace

    intent = copy.deepcopy(self.intent)
    intent.update(schema_version=6, caddy_image_id="sha256:" + "3" * 64,
      caddyfile_sha256=hashlib.sha256(self.adapter.caddyfile).hexdigest(),
      assetlinks_sha256=hashlib.sha256(self.adapter.assetlinks).hexdigest(),
      caddy_tls={"source": "tailscale-issued-https",
        "certificate_ref": "tls/host.crt", "private_key_ref": "tls/host.key",
        "directory_mode": "0700", "private_key_mode": "0600",
        "mount_mode": "read-only"},
      run_topology={"network_scope": "run-scoped-private-podman-network",
        "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
          "published_ports": [443, 8443]},
        "backends": {"host_published_ports": []}})
    intent_raw = keycloakctl_cli.canonical_json(intent)
    plan = copy.deepcopy(self.plan)
    plan.update(schema_version=2, intent_sha256=hashlib.sha256(intent_raw).hexdigest(),
      caddyfile_sha256=intent["caddyfile_sha256"],
      assetlinks_sha256=intent["assetlinks_sha256"], caddy_tls=intent["caddy_tls"],
      run_topology=intent["run_topology"])
    adapter = FakeAdapter()
    args = SimpleNamespace(allow_live=True, config_raw=CONFIG)
    state = {"run_id": RUN, "profile": "readiness"}
    config = json.loads(CONFIG)
    config.update(remote={"target_dns_name": intent["target"]["dns_name"],
      "target_user": intent["target"]["os_account"]})
    digest = hashlib.sha256(intent_raw).hexdigest()
    with (patch.object(keycloakctl_cli, "publish_target_and_intent",
                       return_value=(intent, "runner@host.example", digest)),
          patch.object(keycloakctl_cli, "execute_deploy_plan", return_value=plan)):
      result = keycloakctl_cli.dispatch_issue74_target_operation(
          "deploy", state, config, args, adapter)

    self.assertIn("caddy-container", [entry["kind"] for entry in result["record"]["resources"]])
    self.assertEqual([], [entry for entry in result["record"]["resources"]
                          if entry["kind"] == "published-endpoint"
                          and entry["container_id"] not in {
                              item["resource_id"] for item in result["record"]["resources"]
                              if item["kind"] == "caddy-container"}])
    self.assertEqual({"host_address": None, "host_port": None}, {
        key: next(item for item in result["containers"] if item["role"] == "keycloak")[key]
        for key in ("host_address", "host_port")})
    self.assertIn("create_container", [event[0] for event in adapter.events])

  def test_public_dispatch_v8_deploy_keeps_assetlinks_out_of_caddy(self):
    from types import SimpleNamespace
    intent = copy.deepcopy(self.intent)
    intent.update(schema_version=8, caddy_image_id="sha256:" + "3" * 64,
      caddyfile_sha256=hashlib.sha256(self.adapter.caddyfile).hexdigest(),
      assetlinks_dependency={"owner": "host-tailscale-serve",
        "mode": "persistent-read-only", "run_owned_caddy": "forbidden"},
      caddy_tls={"source": "tailscale-issued-https",
        "certificate_ref": "tls/host.crt", "private_key_ref": "tls/host.key",
        "directory_mode": "0700", "private_key_mode": "0600", "mount_mode": "read-only"},
      run_topology={"network_scope": "run-scoped-private-podman-network",
        "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
          "published_ports": [8443]}, "backends": {"host_published_ports": []}})
    intent.pop("helper_jar_sha256", None)
    intent_raw = keycloakctl_cli.canonical_json(intent)
    plan = copy.deepcopy(self.plan)
    plan.update(schema_version=3, intent_sha256=hashlib.sha256(intent_raw).hexdigest(),
      caddyfile_sha256=intent["caddyfile_sha256"], assetlinks_dependency=intent["assetlinks_dependency"],
      caddy_tls=intent["caddy_tls"], run_topology=intent["run_topology"],
      resources=[{"role": "provider", "owner_run_id": RUN, "image_id": intent["provider_image_id"]},
        {"role": "rp-fixture", "owner_run_id": RUN, "image_id": intent["rp_fixture_image_id"]},
        {"role": "caddy", "owner_run_id": RUN, "image_id": intent["caddy_image_id"]}])
    plan.pop("assetlinks_sha256", None)
    adapter = FakeAdapter()
    args = SimpleNamespace(allow_live=True, config_raw=CONFIG)
    state = {"run_id": RUN, "profile": "readiness"}
    config = json.loads(CONFIG)
    config.update(remote={"target_dns_name": intent["target"]["dns_name"],
      "target_user": intent["target"]["os_account"]})
    digest = hashlib.sha256(intent_raw).hexdigest()
    with (patch.object(keycloakctl_cli, "publish_target_and_intent",
                       return_value=(intent, "runner@host.example", digest)),
          patch.object(keycloakctl_cli, "execute_deploy_plan", return_value=plan)):
      result = keycloakctl_cli.dispatch_issue74_target_operation("deploy", state, config, args, adapter)
    self.assertEqual(5, result["record"]["schema_version"])
    self.assertEqual({"service-endpoint": 8443}, {
      item["resource_id"]: item["port"] for item in result["record"]["resources"]
      if item["kind"] == "published-endpoint"})
    caddy = next(item for item in result["containers"] if item["role"] == "caddy")
    self.assertEqual([{"host_port": 8443, "container_port": 8443}], caddy["published_ports"])
    self.assertFalse(any("assetlinks" in mount["source"] or "assetlinks" in mount["destination"]
                         for mount in caddy["mounts"]))

  def test_public_dispatch_v7_deploy_runs_the_caddy_only_lifecycle(self):
    from types import SimpleNamespace

    intent = copy.deepcopy(self.intent)
    intent.update(schema_version=7, caddy_image_id="sha256:" + "3" * 64,
      caddyfile_sha256=hashlib.sha256(self.adapter.caddyfile).hexdigest(),
      assetlinks_sha256=hashlib.sha256(self.adapter.assetlinks).hexdigest(),
      caddy_tls={"source": "tailscale-issued-https",
        "certificate_ref": "tls/host.crt", "private_key_ref": "tls/host.key",
        "directory_mode": "0700", "private_key_mode": "0600",
        "mount_mode": "read-only"},
      run_topology={"network_scope": "run-scoped-private-podman-network",
        "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
          "published_ports": [443, 8443]},
        "backends": {"host_published_ports": []}})
    intent.pop("helper_jar_sha256")
    intent_raw = keycloakctl_cli.canonical_json(intent)
    plan = copy.deepcopy(self.plan)
    plan.update(schema_version=2, intent_sha256=hashlib.sha256(intent_raw).hexdigest(),
      caddyfile_sha256=intent["caddyfile_sha256"],
      assetlinks_sha256=intent["assetlinks_sha256"], caddy_tls=intent["caddy_tls"],
      run_topology=intent["run_topology"])
    adapter = FakeAdapter()
    args = SimpleNamespace(allow_live=True, config_raw=CONFIG)
    state = {"run_id": RUN, "profile": "readiness"}
    config = json.loads(CONFIG)
    config.update(remote={"target_dns_name": intent["target"]["dns_name"],
      "target_user": intent["target"]["os_account"]})
    digest = hashlib.sha256(intent_raw).hexdigest()
    with (patch.object(keycloakctl_cli, "publish_target_and_intent",
                       return_value=(intent, "runner@host.example", digest)),
          patch.object(keycloakctl_cli, "execute_deploy_plan", return_value=plan)):
      result = keycloakctl_cli.dispatch_issue74_target_operation(
          "deploy", state, config, args, adapter)

    self.assertEqual(4, result["record"]["schema_version"])
    self.assertNotIn("helper_jar_sha256", result["record"])
    self.assertIn("caddy-container", [entry["kind"] for entry in result["record"]["resources"]])
    self.assertEqual({"host_address": None, "host_port": None}, {
        key: next(item for item in result["containers"] if item["role"] == "keycloak")[key]
        for key in ("host_address", "host_port")})
    self.assertIn("create_container", [event[0] for event in adapter.events])

  def test_public_dispatch_v6_teardown_uses_journal_and_requires_invocation_flag(self):
    import tempfile
    from types import SimpleNamespace

    intent = copy.deepcopy(self.intent)
    intent.update(schema_version=6, caddy_image_id="sha256:" + "3" * 64,
      caddyfile_sha256=hashlib.sha256(self.adapter.caddyfile).hexdigest(),
      assetlinks_sha256=hashlib.sha256(self.adapter.assetlinks).hexdigest(),
      caddy_tls={"source": "tailscale-issued-https",
        "certificate_ref": "tls/host.crt", "private_key_ref": "tls/host.key",
        "directory_mode": "0700", "private_key_mode": "0600",
        "mount_mode": "read-only"},
      run_topology={"network_scope": "run-scoped-private-podman-network",
        "caddy": {"host_ip": "100.64.0.2", "host_binding": "target-tailscale-ip",
          "published_ports": [443, 8443]},
        "backends": {"host_published_ports": []}})
    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      schema_dir = root / "config/keycloakctl"
      schema_dir.mkdir(parents=True)
      source_schema_dir = Path(keycloakctl_cli.__file__).resolve().parents[1] / "config/keycloakctl"
      for name in ("config.schema.json", "issue74-run-intent.schema.json",
                   "issue74-deploy-plan.schema.json",
                   "issue74-deployment-resources.schema.json",
                   "issue74-attempt-journal.schema.json"):
        (schema_dir / name).write_bytes((source_schema_dir / name).read_bytes())
      run_dir = root / "target/keycloakctl/runs" / RUN
      run_dir.mkdir(parents=True, mode=0o700)
      run_dir.chmod(0o700)
      intent_raw = lifecycle._canonical_intent(intent)
      (run_dir / "run-intent.json").write_bytes(intent_raw)
      (run_dir / "run-intent.json").chmod(0o600)
      plan = copy.deepcopy(self.plan)
      plan.update(schema_version=2, intent_sha256=hashlib.sha256(intent_raw).hexdigest(),
        caddyfile_sha256=intent["caddyfile_sha256"],
        assetlinks_sha256=intent["assetlinks_sha256"], caddy_tls=intent["caddy_tls"],
        run_topology=intent["run_topology"])
      lifecycle.deploy(intent, plan, RUN, root, self.adapter)
      self.adapter.events.clear()
      self.adapter.absence_inventory = {
          "run_private_directory_absent": True,
          "resources": {key: "absent" for key in (
              "keycloak-container", "rp-container", "caddy-container", "network",
              "keycloak-data-volume", "podman-secret")}}
      digest = hashlib.sha256(intent_raw).hexdigest()
      args = SimpleNamespace(allow_live=False, config_raw=CONFIG)
      with (patch.object(keycloakctl_cli, "ROOT", root),
            patch.object(keycloakctl_cli, "publish_target_and_intent",
                         return_value=(intent, "runner@host.example", digest)) as publish,
            patch.object(issue74_deploy_plan, "read_plan", return_value=plan)):
        with self.assertRaises(keycloakctl_cli.Rejected):
          keycloakctl_cli.dispatch_issue74_target_operation(
              "teardown", {"run_id": RUN}, {}, args, self.adapter)
        publish.assert_not_called()
        self.assertFalse(self.adapter.events)
        args.allow_live = True
        output = __import__("io").StringIO()
        errors = __import__("io").StringIO()
        config = json.loads(CONFIG)
        config["version"] = 3
        def checked_run(_args):
          _args.config_raw = CONFIG
          return {"run_id": RUN, "profile": "readiness"}, config
        with (patch.object(keycloakctl_cli, "authorize"),
              patch.object(keycloakctl_cli, "checked_run", side_effect=checked_run),
              patch.object(keycloakctl_cli, "TARGET_ADAPTER_FACTORY",
                           return_value=self.adapter),
              __import__("contextlib").redirect_stdout(output),
              __import__("contextlib").redirect_stderr(errors)):
          result = keycloakctl_cli.main(
              ["teardown", "--run-id", RUN, "--config", "unused.json", "--allow-live"])

    self.assertEqual(0, result, errors.getvalue())
    self.assertIn("teardown result: verified-absent; readback verified", output.getvalue())
    removed = [event[2] for event in self.adapter.events if event[0] == "remove_exact_resource"]
    self.assertLess(removed.index("container-caddy"), removed.index("container-keycloak"))
    self.assertEqual("complete", self.adapter.attempt["state"])

  def test_public_cli_configure_and_teardown_dispatch_through_fake_adapter(self):
    import contextlib
    import io
    import shutil
    import stat
    import tempfile

    adapter = FakeAdapter()
    state = {"run_id": RUN, "profile": "readiness"}
    intent = copy.deepcopy(self.intent)
    intent.update(baseline_sha256="a" * 64, projection_sha256="b" * 64)
    config = json.loads(self.config_raw)
    with tempfile.TemporaryDirectory() as directory:
      root = Path(directory)
      schema_directory = root / "config/keycloakctl"
      schema_directory.mkdir(parents=True)
      source_schema = Path(keycloakctl_cli.__file__).resolve().parents[1] / "config/keycloakctl/config.schema.json"
      shutil.copyfile(source_schema, schema_directory / "config.schema.json")
      intent_schema = schema_directory / "issue74-run-intent.schema.json"
      shutil.copyfile(source_schema.parent / "issue74-run-intent.schema.json", intent_schema)
      shutil.copyfile(source_schema.parent / "issue74-deploy-plan.schema.json",
                      schema_directory / "issue74-deploy-plan.schema.json")
      shutil.copyfile(source_schema.parent / "caddyfile.template",
                      schema_directory / "caddyfile.template")
      run_dir = root
      for part in ("target", "keycloakctl", "runs", RUN):
        run_dir = run_dir / part
        run_dir.mkdir(mode=0o700)
        run_dir.chmod(0o700)
      raw = lifecycle._canonical_intent(intent)
      intent_digest = hashlib.sha256(raw).hexdigest()
      intent_path = run_dir / "run-intent.json"
      intent_path.write_bytes(raw)
      intent_path.chmod(0o600)
      plan = issue74_deploy_plan.persist_plan(RUN, raw, self.config_raw, root=root)
      lifecycle.deploy(intent, plan, RUN, root, adapter)

      def checked_run(args):
        args.config_raw = self.config_raw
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
      assetlinks_path = root / "assetlinks.json"
      assetlinks_path.write_bytes(adapter.assetlinks)
      output = io.StringIO()
      errors = io.StringIO()
      target_adapter = patch("scripts.issue74_remote_adapter.TailscalePodmanAdapter",
                             return_value=adapter)
      common = (
          patch.object(keycloakctl_cli, "ROOT", root),
          patch.object(keycloakctl_cli, "authorize"),
          patch.object(keycloakctl_cli, "checked_run", side_effect=checked_run),
          patch.object(keycloakctl_cli, "publish_target_and_intent",
                       return_value=(intent, "runner@host.example", intent_digest)),
          patch.object(keycloakctl_cli, "validate_artifact_bytes", return_value={
              "baseline_sha256": "a" * 64, "projection_sha256": "b" * 64}),
          patch.object(keycloakctl_cli, "load_config_source",
                       return_value=(config, self.config_raw)),
          patch.object(keycloakctl_cli, "TARGET_ADAPTER_FACTORY", None),
      )
      with contextlib.ExitStack() as stack:
        target_adapter_mock = stack.enter_context(target_adapter)
        for mocked in common:
          stack.enter_context(mocked)
        stack.enter_context(contextlib.redirect_stdout(output))
        stack.enter_context(contextlib.redirect_stderr(errors))
        stack.enter_context(patch.dict("os.environ", {"XDG_DATA_HOME": str(data_home)}))
        adapter.failure = "run_admin_helper"
        configure_result = keycloakctl_cli.main(
            ["configure", "--run-id", RUN, "--config", "unused.json",
             "--baseline", str(baseline_path),
             "--projection", str(root / "projection.json"),
             "--assetlinks", str(assetlinks_path), "--allow-live"])
        failure_receipt_path = run_dir / "configure-failure.json"
        failure_receipt = json.loads(failure_receipt_path.read_bytes())
        self.assertEqual(0o600, stat.S_IMODE(failure_receipt_path.stat().st_mode))
        self.assertEqual({"version", "run_id", "intent_sha256", "step", "category"},
                         set(failure_receipt))
        self.assertEqual({"version": 1, "run_id": RUN,
                          "intent_sha256": hashlib.sha256(raw).hexdigest(),
                          "step": "admin-helper", "category": "operation-failed"},
                         failure_receipt)
        self.assertEqual(2, configure_result)
        adapter.failure = None
        adapter.absence_inventory = {
            "run_private_directory_absent": True,
            "resources": {key: "absent" for key in (
                "keycloak-container", "rp-container", "caddy-container", "network",
                "keycloak-data-volume", "podman-secret")}}
        teardown_result = keycloakctl_cli.main(
            ["teardown", "--run-id", RUN, "--config", "unused.json", "--allow-live"])

    self.assertEqual(2, configure_result)
    self.assertIn("configure failure evidence saved to configure-failure.json", errors.getvalue())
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
      self.assertEqual(intent_digest, call.kwargs["bound_intent_sha256"])
      self.assertEqual(baseline_raw if index == 0 else None,
                       call.kwargs["baseline_raw"])

  def test_public_cli_v6_configure_and_teardown_use_bound_caddy_adapter(self):
    import contextlib
    import io
    import shutil
    import tempfile
    from hashlib import sha256
    from scripts import issue74_caddyfile

    adapter = FakeAdapter()
    config = json.loads((Path(keycloakctl_cli.__file__).resolve().parents[1] /
                         "config/keycloakctl/readiness.json").read_bytes())
    intent = copy.deepcopy(self.intent)
    config["remote"]["target_dns_name"] = intent["target"]["dns_name"]
    config["remote"]["target_user"] = intent["target"]["os_account"]
    config["remote"]["target_ip"] = intent["target"]["ip_address"]
    config["remote"]["proxy_ip"] = intent["target"]["ip_address"]
    config["remote"]["public_origin"] = f"https://{intent['target']['dns_name']}:8443"
    config["remote"]["rp_public_origin"] = config["remote"]["public_origin"]
    config["remote"]["assetlinks_sha256"] = sha256(adapter.assetlinks).hexdigest()
    config_raw = keycloakctl_cli.canonical_json(config)
    template_raw = (Path(keycloakctl_cli.__file__).resolve().parents[1] /
                    "config/keycloakctl/caddyfile.template").read_bytes()
    adapter.caddyfile = issue74_caddyfile.render_caddyfile(
        template_raw, sha256(template_raw).hexdigest(), intent["target"]["dns_name"])
    intent.update(config_sha256=sha256(config_raw).hexdigest())
    intent.update(schema_version=6, baseline_sha256="a" * 64,
        projection_sha256="b" * 64, caddy_image_id="sha256:" + "3" * 64,
        caddyfile_sha256=sha256(adapter.caddyfile).hexdigest(),
        assetlinks_sha256=sha256(adapter.assetlinks).hexdigest(),
        caddy_tls={"source": "tailscale-issued-https",
          "certificate_ref": "tls/host.crt", "private_key_ref": "tls/host.key",
          "directory_mode": "0700", "private_key_mode": "0600",
          "mount_mode": "read-only"},
        run_topology={"network_scope": "run-scoped-private-podman-network",
          "caddy": {"host_ip": intent["target"]["ip_address"],
            "host_binding": "target-tailscale-ip", "published_ports": [443, 8443]},
          "backends": {"host_published_ports": []}})
    intent_raw = lifecycle._canonical_intent(intent)
    keycloakctl_cli.validate_run_intent_document(intent)
    plan = copy.deepcopy(self.plan)
    plan.update(schema_version=2, intent_sha256=sha256(intent_raw).hexdigest(),
        caddyfile_sha256=intent["caddyfile_sha256"],
        assetlinks_sha256=intent["assetlinks_sha256"], caddy_tls=intent["caddy_tls"],
        run_topology=intent["run_topology"])
    state = {"run_id": RUN, "profile": "readiness"}

    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      schema_directory = root / "config/keycloakctl"
      schema_directory.mkdir(parents=True)
      source_schema = Path(keycloakctl_cli.__file__).resolve().parents[1] / "config/keycloakctl"
      for name in ("config.schema.json", "issue74-run-intent.schema.json", "caddyfile.template"):
        shutil.copyfile(source_schema / name, schema_directory / name)
      run_dir = root / "target/keycloakctl/runs" / RUN
      run_dir.mkdir(parents=True, mode=0o700)
      run_dir.chmod(0o700)
      (run_dir / "run-intent.json").write_bytes(intent_raw)
      (run_dir / "run-intent.json").chmod(0o600)
      # The v6 plan producer/readback is covered separately; inject its exact
      # validated record here to exercise the executable public dispatch path.
      persisted_plan = plan
      lifecycle.deploy(intent, persisted_plan, RUN, root, adapter)
      assetlinks_path = root / "assetlinks.json"
      assetlinks_path.write_bytes(adapter.assetlinks)
      baseline_path = root / "baseline.json"
      baseline_path.write_bytes(b"baseline fixture")
      projection_path = root / "projection.json"
      projection_path.write_bytes(b"projection fixture")
      data_home = root / "xdg-data"
      baseline_store = data_home / "keycloakctl/baselines"
      baseline_store.mkdir(parents=True, mode=0o700)
      baseline_store.chmod(0o700)
      baseline_raw = b'{"fixture":"baseline"}'
      stored_baseline = baseline_store / f"{sha256(baseline_raw).hexdigest()}.json"
      stored_baseline.write_bytes(baseline_raw)
      stored_baseline.chmod(0o600)
      output, errors = io.StringIO(), io.StringIO()
      def checked_run(args):
        args.config_raw = config_raw
        return state, config
      with contextlib.ExitStack() as stack:
        stack.enter_context(patch.object(keycloakctl_cli, "ROOT", root))
        stack.enter_context(patch.object(keycloakctl_cli, "authorize"))
        stack.enter_context(patch.object(keycloakctl_cli, "checked_run", side_effect=checked_run))
        stack.enter_context(patch.object(keycloakctl_cli, "load_config_source",
            return_value=(config, config_raw)))
        stack.enter_context(patch.object(keycloakctl_cli, "publish_target_and_intent",
            return_value=(intent, "runner@host.example", sha256(intent_raw).hexdigest())))
        stack.enter_context(patch.object(issue74_deploy_plan, "read_plan",
            return_value=persisted_plan))
        stack.enter_context(patch.object(keycloakctl_cli, "read_restricted_baseline",
            return_value=baseline_raw))
        stack.enter_context(patch.object(keycloakctl_cli, "validate_artifact_bytes",
            return_value={"baseline_sha256": "a" * 64, "projection_sha256": "b" * 64}))
        stack.enter_context(patch.object(keycloakctl_cli, "TARGET_ADAPTER_FACTORY", None))
        adapter_factory = stack.enter_context(patch(
            "scripts.issue74_remote_adapter.TailscalePodmanAdapter", return_value=adapter))
        stack.enter_context(patch.dict("os.environ", {"XDG_DATA_HOME": str(data_home)}))
        stack.enter_context(contextlib.redirect_stdout(output))
        stack.enter_context(contextlib.redirect_stderr(errors))
        configure_result = keycloakctl_cli.main([
            "configure", "--run-id", RUN, "--config", str(root / "runtime.json"),
            "--assetlinks", str(assetlinks_path), "--baseline", str(stored_baseline),
            "--projection", str(projection_path), "--allow-live"])
        adapter.absence_inventory = {
            "run_private_directory_absent": True,
            "resources": {key: "absent" for key in (
                "keycloak-container", "rp-container", "caddy-container", "network",
                "keycloak-data-volume", "podman-secret")}}
        teardown_result = keycloakctl_cli.main([
            "teardown", "--run-id", RUN, "--config", str(root / "runtime.json"),
            "--allow-live"])
      self.assertEqual(0, configure_result, errors.getvalue())
      self.assertEqual(0, teardown_result, errors.getvalue())
      self.assertEqual(2, adapter_factory.call_count)
      for call in adapter_factory.call_args_list:
        self.assertEqual(intent["caddy_image_id"], call.kwargs["caddy_image_id"])
        self.assertEqual(intent["caddy_tls"], call.kwargs["caddy_tls"])
        self.assertEqual(intent["caddyfile_sha256"], call.kwargs["caddyfile_sha256"])
      self.assertIn("run_admin_helper", [event[0] for event in adapter.events])
      self.assertIn("remove_exact_resource", [event[0] for event in adapter.events])
      self.assertEqual("complete", adapter.attempt["state"])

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
    self.assertIn(("podman-secret", lifecycle.bootstrap_secret_name(RUN)), adapter.server_resources)
    self.assertEqual(4, len(adapter.staged_configs))

    adapter.failure = None
    self.assertTrue(lifecycle.teardown_from_journal(
        self.intent, self.plan, RUN, self.root, adapter))
    final = attempt_journal.load_journal(RUN, self.intent_raw, adapter)
    self.assertEqual("complete", final["state"])
    self.assertFalse(adapter.staged_configs)
    self.assertNotIn(("podman-secret", lifecycle.bootstrap_secret_name(RUN)), adapter.server_resources)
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


class HostServeReadbackTest(unittest.TestCase):
  def test_v8_lifecycle_rejects_serve_drift(self):
    class Adapter:
      def read_tailscale_serve_status(self):
        return keycloakctl_cli.canonical_json({"Web": {
          "host.example:443": {"Handlers": {
            "/other": {"Text": "[]"}}}}})

    intent = {"schema_version": 8, "target": {"dns_name": "host.example"}}
    with self.assertRaises(keycloakctl_cli.Rejected):
      lifecycle._verify_host_serve_dependency(intent, Adapter())

  def test_predecessor_lifecycle_does_not_require_serve_reader(self):
    lifecycle._verify_host_serve_dependency({"schema_version": 7}, object())


if __name__ == "__main__":
  unittest.main()
