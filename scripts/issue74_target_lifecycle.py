"""Run-scoped target lifecycle coordinator, driven through an adapter boundary."""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import re
from pathlib import Path

from scripts import issue74_attempt_journal
from scripts import issue74_deployment_record
from scripts import issue74_remote_adapter
from scripts import keycloakctl_bootstrap_secret

RUN_RE = re.compile(r"[0-9a-f]{32}\Z")
IMAGE_RE = re.compile(r"sha256:[0-9a-f]{64}\Z")
def bootstrap_secret_name(run_id: str) -> str:
  return keycloakctl_bootstrap_secret.secret_name(run_id)


class LifecycleRejected(ValueError):
  """Fixed, value-free refusal for an unresolved target lifecycle operation."""


def _derive_config(source: bytes, run_id: str, kind: str) -> bytes:
  """Derive an isolated Keycloak object identity and persist its run marker."""
  value = json.loads(source.decode("utf-8"))
  if type(value) is not dict or kind not in ("realm", "client"):
    raise ValueError
  if kind == "realm":
    if (set(value) != {"realm", "enabled"} or type(value.get("realm")) is not str
        or not value["realm"] or value.get("enabled") is not True):
      raise ValueError
    value["realm"] = f"r-{run_id}"
    value["attributes"] = {"io.decent.lifecycle.run-id": run_id}
  else:
    required = {"clientId", "enabled", "protocol", "publicClient",
                "standardFlowEnabled", "redirectUris", "attributes"}
    if (set(value) != required or type(value.get("clientId")) is not str
        or not value["clientId"] or value.get("enabled") is not True
        or value.get("protocol") != "openid-connect"
        or value.get("publicClient") is not True
        or value.get("standardFlowEnabled") is not True
        or type(value.get("attributes")) is not dict):
      raise ValueError
    value["clientId"] = f"c-{run_id}"
    value["attributes"] = {**value["attributes"],
        "io.decent.lifecycle.run-id": run_id}
  return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def _intent_bytes(intent, intent_raw=None):
  canonical = _canonical_intent(intent)
  if intent_raw is None:
    return canonical
  if type(intent_raw) is not bytes or intent_raw not in (canonical, canonical + b"\n"):
    raise ValueError
  return intent_raw


def _validate_inputs(intent, plan, run_id, root, adapter, operation, intent_raw=None):
  if adapter is None:
    raise ValueError
  if type(intent) is not dict or type(plan) is not dict or type(run_id) is not str or RUN_RE.fullmatch(run_id) is None:
    raise ValueError
  if type(intent.get("schema_version")) is not int or intent.get("schema_version") not in (5, 6, 7, 8):
    raise ValueError
  if intent.get("schema_version") in (6, 7):
    caddy_resources = [item for item in plan.get("resources", [])
                       if type(item) is dict and item.get("role") == "caddy"]
    if (plan.get("schema_version") != 2 or len(caddy_resources) != 1
        or caddy_resources[0].get("owner_run_id") != run_id
        or caddy_resources[0].get("image_id") != intent.get("caddy_image_id")
        or plan.get("caddyfile_sha256") != intent.get("caddyfile_sha256")
        or plan.get("assetlinks_sha256") != intent.get("assetlinks_sha256")
        or plan.get("caddy_tls") != intent.get("caddy_tls")
        or plan.get("run_topology") != intent.get("run_topology")
        or intent.get("run_topology", {}).get("backends", {}).get("host_published_ports") != []):
      raise LifecycleRejected("v6 plan does not match the sealed Caddy/private-topology intent")
  elif intent.get("schema_version") == 8:
    caddy_resources = [item for item in plan.get("resources", [])
                       if type(item) is dict and item.get("role") == "caddy"]
    if (plan.get("schema_version") != 3 or len(caddy_resources) != 1
        or caddy_resources[0].get("owner_run_id") != run_id
        or caddy_resources[0].get("image_id") != intent.get("caddy_image_id")
        or plan.get("caddyfile_sha256") != intent.get("caddyfile_sha256")
        or "assetlinks_sha256" in plan
        or plan.get("assetlinks_dependency") != intent.get("assetlinks_dependency")
        or plan.get("caddy_tls") != intent.get("caddy_tls")
        or plan.get("run_topology") != intent.get("run_topology")
        or intent.get("run_topology", {}).get("caddy", {}).get("published_ports") != [8443]
        or intent.get("run_topology", {}).get("backends", {}).get("host_published_ports") != []):
      raise LifecycleRejected("v8 plan does not match the sealed 8443-only topology")
  elif plan.get("schema_version") != 1:
    raise ValueError
  if intent.get("run_id") != run_id or plan.get("run_id") != run_id:
    raise ValueError
  if intent.get("scope") != "local-only" or intent.get("status") != "verified":
    raise ValueError
  if intent.get("profile") not in ("readiness", "qualification"):
    raise ValueError
  if operation == "teardown":
    if intent.get("cleanup_operations") != ["teardown"]:
      raise ValueError
  elif operation not in intent.get("remote_operations", []):
    raise ValueError
  if plan.get("intent_sha256") != hashlib.sha256(
      _intent_bytes(intent, intent_raw)).hexdigest():
    raise ValueError
  if not isinstance(root, (str, Path)):
    raise ValueError
  if not callable(getattr(adapter, "image_present", None)):
    raise ValueError
  if adapter.engine_identity() != "podman-rootless":
    raise ValueError


def _canonical_intent(intent):
  return json.dumps(intent, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _resource(kind, resource_id, run_id, **observed):
  entry = {"kind": kind, "resource_id": resource_id, "owner_run_id": run_id}
  entry.update(observed)
  return entry


def _v2_base(intent, plan, run_id):
  record = {
    "document_type": "keycloakctl-local-deployment-resources",
    "schema_version": 2,
    "run_id": run_id,
    "intent_sha256": plan["intent_sha256"],
    "config_sources": [],
    "derived_configs": [],
    "pre_create_locators": [],
    "resources": [],
  }
  if "helper_jar_sha256" in intent:
    record["helper_jar_sha256"] = intent["helper_jar_sha256"]
  return record


def _persist_record(record, run_id, intent_raw, adapter):
  """Delegate durable storage to the injected offline adapter and read it back."""
  writer = getattr(adapter, "write_ownership_record", None)
  reader = getattr(adapter, "read_ownership_record", None)
  if not callable(writer) or not callable(reader):
    raise ValueError
  writer(record)
  observed = reader(run_id)
  if observed != record or not issue74_deployment_record.validate_record(record, run_id, intent_raw):
    raise ValueError


def _network_subnet_cidr(network, resource_id, run_id):
  if (type(network) is not dict or set(network) != {
      "id", "name", "labels", "private", "subnet_cidr"}
      or network.get("id") != resource_id
      or network.get("name") != f"issue74-{run_id}"
      or network.get("labels") != {"io.decent.lifecycle.run-id": run_id}
      or network.get("private") is not True
      or type(network.get("subnet_cidr")) is not str):
    raise ValueError
  try:
    cidr = ipaddress.ip_network(network["subnet_cidr"], strict=True)
  except ValueError:
    raise ValueError from None
  if cidr.version != 4 or not cidr.is_private or cidr.prefixlen > 30:
    raise ValueError
  return str(cidr)


def _record_valid(record, run_id, intent_raw):
  return issue74_deployment_record.validate_record(record, run_id, intent_raw)


def _reject_unsupported_v6(intent, operation):
  version = intent.get("schema_version") if type(intent) is dict else None
  if version == 5 and operation != "teardown":
    raise LifecycleRejected("schema-v5 lifecycle intents permit teardown only")
  if version in (6, 7, 8) and operation not in ("deploy", "configure", "teardown"):
    raise LifecycleRejected("schema-v6/v7 lifecycle operation is not yet fully wired")


_DEPLOY_DIAGNOSTIC_STAGES = frozenset((
    "bootstrap-admin", "bootstrap-secret-readback", "keycloak-container-start",
    "temporary-admin-account-readback", "rp-container-start", "caddy-container-start"))


def _deploy_step(adapter, stage, operation):
  if stage != "bootstrap-admin":
    adapter.last_diagnostic = None
  try:
    return operation()
  except Exception:
    diagnostic = getattr(adapter, "last_diagnostic", None)
    if not (type(diagnostic) is dict and diagnostic.get("stage") == stage):
      adapter.last_diagnostic = {"stage": stage, "category": "operation-failed"}
    raise


def _deploy_step_invalid(adapter, stage):
  adapter.last_diagnostic = {"stage": stage, "category": "invalid-response"}
  raise ValueError


def deploy(intent, deploy_plan, run_id, root, adapter=None, intent_raw=None):
  """Create run-owned resources only for a fully supported lifecycle version."""
  active_start = None
  try:
    _reject_unsupported_v6(intent, "deploy")
    _validate_inputs(intent, deploy_plan, run_id, root, adapter, "deploy", intent_raw)
    assert adapter is not None
    raw = _intent_bytes(intent, intent_raw)
    journal = issue74_attempt_journal.new_journal(
        intent, deploy_plan, run_id, "deploy", intent_raw=raw)
    journal = issue74_attempt_journal.persist_journal(journal, run_id, raw, adapter)
    provider = intent["provider_image_id"]
    rp_image = intent["rp_fixture_image_id"]
    if IMAGE_RE.fullmatch(provider) is None or IMAGE_RE.fullmatch(rp_image) is None:
      raise ValueError
    image_ids = [provider, rp_image]
    if intent.get("schema_version") in (6, 7, 8):
      caddy_image = intent.get("caddy_image_id")
      if type(caddy_image) is not str or IMAGE_RE.fullmatch(caddy_image) is None:
        raise ValueError
      image_ids.append(caddy_image)
    is_v6 = intent.get("schema_version") in (6, 7, 8)
    is_v8 = intent.get("schema_version") == 8
    caddy_config_bytes = {}
    if is_v6:
      caddy_reader = getattr(adapter, "caddy_artifact_bytes", None)
      if not callable(caddy_reader):
        raise ValueError
      caddy_config_bytes = {"caddyfile": caddy_reader("caddyfile", root, run_id)}
      if not is_v8:
        caddy_config_bytes["assetlinks"] = caddy_reader("assetlinks", root, run_id)
      if any(type(data) is not bytes or len(data) > 16384
             or hashlib.sha256(data).hexdigest() != intent.get(name + "_sha256")
             for name, data in caddy_config_bytes.items()):
        raise ValueError
    # Check every immutable image before the first resource mutation.
    if not all(adapter.image_present(image_id) for image_id in image_ids):
      raise ValueError
    ip = intent["target"].get("ip_address")
    if type(ip) is not str or not ip:
      raise ValueError
    labels = {"io.decent.lifecycle.run-id": run_id}
    net_spec = {"name": f"issue74-{run_id}", "labels": labels, "private": True}
    network_entry = {"kind": "network", "owner_run_id": run_id,
                    "locator": f"issue74-{run_id}",
                    "spec_sha256": hashlib.sha256(
                        json.dumps(net_spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                    "state": "planned"}
    journal = issue74_attempt_journal.record_resource_progress(
        journal, raw, adapter, network_entry)
    journal = issue74_attempt_journal.record_resource_progress(
        journal, raw, adapter, network_entry, state="creating")
    network_id = adapter.create_network(net_spec)
    network = adapter.read_network(network_id)
    network_subnet_cidr = _network_subnet_cidr(network, network_id, run_id)
    expected_network = {"id": network_id, **net_spec,
                        "subnet_cidr": network_subnet_cidr}
    if type(network_id) is not str or not network_id or network != expected_network:
      raise ValueError
    network_entry = {**network_entry, "resource_id": network_id}
    journal = issue74_attempt_journal.record_resource_progress(
        journal, raw, adapter, network_entry, state="created")
    journal = issue74_attempt_journal.record_resource_progress(
        journal, raw, adapter, network_entry, state="verified")
    resources = [_resource("network", network_id, run_id)]
    volume_spec = {"name": f"issue74-keycloak-data-{run_id}",
                   "labels": labels, "private": True}
    volume_entry = {"kind": "keycloak-data-volume", "owner_run_id": run_id,
        "locator": volume_spec["name"], "spec_sha256": hashlib.sha256(
            json.dumps(volume_spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
        "state": "planned"}
    journal = issue74_attempt_journal.record_resource_progress(
        journal, raw, adapter, volume_entry)
    journal = issue74_attempt_journal.record_resource_progress(
        journal, raw, adapter, volume_entry, state="creating")
    volume_id = adapter.create_volume(volume_spec)
    expected_volume = {"name": volume_id, "labels": labels,
                       "owner_run_id": run_id, "private": True}
    if (type(volume_id) is not str or volume_id != volume_spec["name"]
        or adapter.read_volume(volume_id) != expected_volume):
      raise ValueError
    volume_entry = {**volume_entry, "resource_id": volume_id}
    journal = issue74_attempt_journal.record_resource_progress(
        journal, raw, adapter, volume_entry, state="created")
    journal = issue74_attempt_journal.record_resource_progress(
        journal, raw, adapter, volume_entry, state="verified")
    resources.append(_resource("keycloak-data-volume", volume_id, run_id))
    if is_v6:
      config_files = (("caddyfile", "Caddyfile"),) if is_v8 else (
          ("caddyfile", "Caddyfile"), ("assetlinks", "assetlinks.json"))
      for name, filename in config_files:
        path_name = f"$HOME/.local/state/keycloakctl/runs/{run_id}/{filename}"
        config_spec = {"kind": "caddy-config", "locator": filename,
            "resource_id": name, "path": path_name,
            "config_sha256": intent[name + "_sha256"],
            "file_mode": 0o600, "directory_mode": 0o700}
        config_entry = {**config_spec, "owner_run_id": run_id,
            "spec_sha256": hashlib.sha256(json.dumps(config_spec, sort_keys=True,
                separators=(",", ":")).encode()).hexdigest(), "state": "planned"}
        journal = issue74_attempt_journal.record_resource_progress(
            journal, raw, adapter, config_entry)
        journal = issue74_attempt_journal.record_resource_progress(
            journal, raw, adapter, config_entry, state="creating")
        staged = adapter.stage_config(name, caddy_config_bytes[name], 0o600, 0o700)
        expected_staged = {"path": path_name, "sha256": intent[name + "_sha256"],
                           "file_mode": 0o600, "directory_mode": 0o700}
        if staged != expected_staged or adapter.read_staged_config(path_name) != {
            "bytes": caddy_config_bytes[name], "mode": 0o600, "directory_mode": 0o700}:
          raise ValueError
        journal = issue74_attempt_journal.record_resource_progress(
            journal, raw, adapter,
            {**config_entry, "resource_id": name}, state="verified")
    containers = []
    for role, image_id, alias, host_port, internal_port in (
        ("keycloak", provider, "keycloak", 18080, 8080),
        ("rp", rp_image, "rp", 18081, 8081)):
      spec = {"role": role, "name": f"issue74-{role}-{run_id}", "labels": labels,
              "image_id": image_id, "network_id": network_id, "aliases": [alias],
              "private_network": True, "host_address": None if is_v6 else ip,
              "host_port": None if is_v6 else host_port,
              "container_port": internal_port, "admin_host_port": None,
              "data_volume": volume_id if role == "keycloak" else None}
      if is_v6 and role == "keycloak":
        spec["command"] = ["start-dev", "--proxy-headers=xforwarded",
                            f"--proxy-trusted-addresses={network_subnet_cidr}"]
      kind = "keycloak-container" if role == "keycloak" else "rp-container"
      journal_entry = {"kind": kind, "owner_run_id": run_id,
          "locator": spec["name"], "spec_sha256": hashlib.sha256(
              json.dumps(spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
          "image_id": image_id, "network_id": network_id, "state": "planned"}
      journal = issue74_attempt_journal.record_resource_progress(
          journal, raw, adapter, journal_entry)
      journal = issue74_attempt_journal.record_resource_progress(
          journal, raw, adapter, journal_entry, state="creating")
      resource_id = adapter.create_container(spec)
      if type(resource_id) is not str or not resource_id:
        raise ValueError
      observed = adapter.read_container(resource_id)
      expected = {**spec, "id": resource_id, "running": False}
      if observed != expected:
        raise ValueError
      journal_entry = {**journal_entry, "resource_id": resource_id}
      journal = issue74_attempt_journal.record_resource_progress(
          journal, raw, adapter, journal_entry, state="created")
      journal = issue74_attempt_journal.record_resource_progress(
          journal, raw, adapter, journal_entry, state="verified")
      containers.append(observed)
      resources.append(_resource(kind, resource_id, run_id, image_id=image_id,
                                 network_id=network_id, container_id=resource_id,
                                 **({"data_volume": volume_id} if role == "keycloak" else {})))
    if is_v6:
      caddy_spec = {"role": "caddy", "name": f"issue74-caddy-{run_id}",
          "labels": labels, "image_id": intent["caddy_image_id"],
          "network_id": network_id, "aliases": ["caddy"], "private_network": True,
          "host_address": intent["target"]["ip_address"],
          "published_ports": ([{"host_port": 8443, "container_port": 8443}] if is_v8 else
                              [{"host_port": 443, "container_port": 443},
                               {"host_port": 8443, "container_port": 8443}]),
          "mounts": ([
              {"source": f"$HOME/.local/state/keycloakctl/runs/{run_id}/Caddyfile",
               "destination": "/etc/caddy/Caddyfile", "read_only": True},
              {"source": "$HOME/" + intent["caddy_tls"]["certificate_ref"],
               "destination": "/run/keycloakctl/tls/certificate.pem", "read_only": True},
              {"source": "$HOME/" + intent["caddy_tls"]["private_key_ref"],
               "destination": "/run/keycloakctl/tls/private-key.pem", "read_only": True}] if is_v8 else [
              {"source": f"$HOME/.local/state/keycloakctl/runs/{run_id}/Caddyfile",
               "destination": "/etc/caddy/Caddyfile", "read_only": True},
              {"source": f"$HOME/.local/state/keycloakctl/runs/{run_id}/assetlinks.json",
               "destination": "/run/keycloakctl/assetlinks/assetlinks.json", "read_only": True},
              {"source": "$HOME/" + intent["caddy_tls"]["certificate_ref"],
               "destination": "/run/keycloakctl/tls/certificate.pem", "read_only": True},
              {"source": "$HOME/" + intent["caddy_tls"]["private_key_ref"],
               "destination": "/run/keycloakctl/tls/private-key.pem", "read_only": True}]),
      }
      caddy_entry = {"kind": "caddy-container", "owner_run_id": run_id,
          "locator": caddy_spec["name"], "spec_sha256": hashlib.sha256(json.dumps(
              caddy_spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
          "image_id": intent["caddy_image_id"], "network_id": network_id,
          "config_sha256": intent["caddyfile_sha256"], "state": "planned"}
      journal = issue74_attempt_journal.record_resource_progress(
          journal, raw, adapter, caddy_entry)
      journal = issue74_attempt_journal.record_resource_progress(
          journal, raw, adapter, caddy_entry, state="creating")
      caddy_id = adapter.create_container(caddy_spec)
      caddy_observed = adapter.read_container(caddy_id)
      if caddy_observed != {**caddy_spec, "id": caddy_id, "running": False}:
        raise ValueError
      caddy_entry = {**caddy_entry, "resource_id": caddy_id}
      journal = issue74_attempt_journal.record_resource_progress(
          journal, raw, adapter, caddy_entry, state="created")
      journal = issue74_attempt_journal.record_resource_progress(
          journal, raw, adapter, caddy_entry, state="verified")
      for destination, source_key, locator in (
          ("/run/keycloakctl/tls/certificate.pem", "certificate_ref", "caddy-tls-cert"),
          ("/run/keycloakctl/tls/private-key.pem", "private_key_ref", "caddy-tls-key")):
        mount_spec = {"kind": "tls-material-mount", "locator": locator,
            "resource_id": locator, "mount_destination": destination,
            "source_ref": intent["caddy_tls"][source_key], "read_only": True,
            "file_mode": 0o600, "directory_mode": 0o700}
        mount_entry = {**mount_spec, "owner_run_id": run_id,
            "spec_sha256": hashlib.sha256(json.dumps(mount_spec, sort_keys=True,
                separators=(",", ":")).encode()).hexdigest(), "state": "planned"}
        journal = issue74_attempt_journal.record_resource_progress(
            journal, raw, adapter, mount_entry)
        journal = issue74_attempt_journal.record_resource_progress(
            journal, raw, adapter, mount_entry, state="creating")
        journal = issue74_attempt_journal.record_resource_progress(
            journal, raw, adapter, mount_entry, state="verified")
    secret_name = bootstrap_secret_name(run_id)
    secret_spec = {"name": secret_name, "owner_run_id": run_id,
                   "purpose": "bootstrap-admin"}
    secret_entry = {"kind": "podman-secret", "owner_run_id": run_id,
        "locator": secret_name,
        "spec_sha256": hashlib.sha256(json.dumps(
            secret_spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
        "secret_name": secret_name, "state": "planned"}
    admin_client_id = "keycloakctl-bootstrap-admin-" + run_id
    admin_spec = {"client_id": admin_client_id, "purpose": "bootstrap-admin"}
    admin_entry = {"kind": "temporary-admin-account", "owner_run_id": run_id,
        "locator": admin_client_id,
        "spec_sha256": hashlib.sha256(json.dumps(
            admin_spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
        "state": "planned"}
    journal = issue74_attempt_journal.record_resource_progress(
        journal, raw, adapter, secret_entry)
    journal = issue74_attempt_journal.record_resource_progress(
        journal, raw, adapter, secret_entry, state="creating")
    journal = issue74_attempt_journal.record_resource_progress(
        journal, raw, adapter, admin_entry)
    journal = issue74_attempt_journal.record_resource_progress(
        journal, raw, adapter, admin_entry, state="creating")
    admin = _deploy_step(adapter, "bootstrap-admin",
                         lambda: adapter.bootstrap_admin(data_volume=volume_id))
    if (type(admin) is not dict or admin.get("admin_id") != admin_client_id
        or admin.get("secret_name") != secret_name):
      _deploy_step_invalid(adapter, "bootstrap-admin")
    secret_observed = _deploy_step(
        adapter, "bootstrap-secret-readback",
        lambda: adapter.read_bootstrap_secret(secret_name))
    if secret_observed != secret_spec:
      _deploy_step_invalid(adapter, "bootstrap-secret-readback")
    journal = issue74_attempt_journal.record_resource_progress(
        journal, raw, adapter, {**secret_entry, "resource_id": secret_name},
        state="verified")
    keycloak_id = next(item["resource_id"] for item in resources
                       if item["kind"] == "keycloak-container")
    adapter.last_start_evidence = None
    active_start = ("keycloak-container-start", keycloak_id)
    running_keycloak = _deploy_step(
        adapter, "keycloak-container-start",
        lambda: adapter.start_container(keycloak_id))
    if (type(running_keycloak) is not dict or running_keycloak.get("id") != keycloak_id
        or running_keycloak.get("running") is not True
        or running_keycloak.get("role") != "keycloak"):
      _deploy_step_invalid(adapter, "keycloak-container-start")
    active_start = None
    admin_observed = _deploy_step(
        adapter, "temporary-admin-account-readback",
        lambda: adapter.read_temporary_admin_account(admin_client_id))
    if (type(admin_observed) is not dict
        or admin_observed.get("client_id") != admin_client_id
        or type(admin_observed.get("client_resource_id")) is not str
        or not admin_observed["client_resource_id"]
        or type(admin_observed.get("user_id")) is not str
        or not admin_observed["user_id"]):
      _deploy_step_invalid(adapter, "temporary-admin-account-readback")
    journal = issue74_attempt_journal.record_resource_progress(
        journal, raw, adapter,
        {**admin_entry, "resource_id": admin_observed["user_id"]},
        state="verified")
    rp_id = next(item["resource_id"] for item in resources
                 if item["kind"] == "rp-container")
    adapter.last_start_evidence = None
    active_start = ("rp-container-start", rp_id)
    running_rp = _deploy_step(adapter, active_start[0], lambda: adapter.start_container(rp_id))
    if (type(running_rp) is not dict or running_rp.get("id") != rp_id
        or running_rp.get("running") is not True or running_rp.get("role") != "rp"):
      _deploy_step_invalid(adapter, active_start[0])
    active_start = None
    if is_v6:
      adapter.last_start_evidence = None
      active_start = ("caddy-container-start", caddy_id)
      running_caddy = _deploy_step(adapter, active_start[0], lambda: adapter.start_container(caddy_id))
      caddy_readback = _deploy_step(adapter, active_start[0], lambda: adapter.read_container(caddy_id))
      if (type(running_caddy) is not dict or running_caddy.get("id") != caddy_id
          or running_caddy.get("running") is not True or running_caddy.get("role") != "caddy"
          or caddy_readback != {**caddy_spec, "id": caddy_id, "running": True}):
        _deploy_step_invalid(adapter, active_start[0])
      active_start = None
      containers.append(caddy_readback)
    containers = [adapter.read_container(item["id"]) for item in containers]
    if any(item.get("running") is not True for item in containers):
      raise ValueError
    if not is_v6:
      resources.extend((_resource("published-endpoint", "public-keycloak", run_id,
                                  address=ip, port=18080),
                        _resource("published-endpoint", "public-rp", run_id,
                                  address=ip, port=18081)))
    record = _v2_base(intent, deploy_plan, run_id)
    if is_v6:
      record.update(schema_version=5 if is_v8 else 4 if intent["schema_version"] == 7 else 3,
          caddyfile_sha256=intent["caddyfile_sha256"],
          caddy_tls=intent["caddy_tls"],
          run_topology=intent["run_topology"])
      if not is_v8:
        record["assetlinks_sha256"] = intent["assetlinks_sha256"]
      else:
        record["assetlinks_dependency"] = intent["assetlinks_dependency"]
      record["resources"].append(
          {"kind": "caddy-config", "resource_id": "caddyfile", "owner_run_id": run_id,
              "path": f"$HOME/.local/state/keycloakctl/runs/{run_id}/Caddyfile",
              "sha256": intent["caddyfile_sha256"], "file_mode": 0o600, "directory_mode": 0o700})
      if not is_v8:
        record["resources"].append(
          {"kind": "caddy-config", "resource_id": "assetlinks", "owner_run_id": run_id,
              "path": f"$HOME/.local/state/keycloakctl/runs/{run_id}/assetlinks.json",
              "sha256": intent["assetlinks_sha256"], "file_mode": 0o600, "directory_mode": 0o700})
      record["resources"].append(_resource("caddy-container", caddy_id, run_id,
              image_id=intent["caddy_image_id"], network_id=network_id, container_id=caddy_id))
      if not is_v8:
        record["resources"].append(_resource("published-endpoint", "assetlinks-endpoint", run_id,
              address=intent["target"]["ip_address"], port=443, container_id=caddy_id))
      record["resources"].append(_resource("published-endpoint", "service-endpoint", run_id,
              address=intent["target"]["ip_address"], port=8443, container_id=caddy_id))
      for locator, source_key, path_name in (
          ("caddy-tls-cert", "certificate_ref", f"$HOME/.local/state/keycloakctl/runs/{run_id}/tls-cert.pem"),
          ("caddy-tls-key", "private_key_ref", f"$HOME/.local/state/keycloakctl/runs/{run_id}/tls-key.pem")):
        record["resources"].append(_resource("tls-material-mount", locator, run_id,
            source_ref=intent["caddy_tls"][source_key], path=path_name,
            read_only=True, file_mode=0o600, directory_mode=0o700))
    record["resources"].extend(resources)
    return {"network_id": network_id, "containers": containers,
            "record": record, "journal": journal,
            "intent_sha256": deploy_plan["intent_sha256"]}
    # V2 has no representation for a deploy-only partial ownership state. Keep
    # this exact readback in the returned coordinator state; do not invent a
    # second wire format or falsely validate it as a complete v2 record.
    return {"network_id": network_id, "containers": containers,
            "record": record, "journal": journal,
            "intent_sha256": deploy_plan["intent_sha256"]}
  except Exception:
    message = "target deploy unresolved; retain resources for authorized teardown"
    startup_failure = None
    diagnostic = getattr(adapter, "last_diagnostic", None)
    if (type(diagnostic) is dict
        and active_start is not None and diagnostic.get("stage") == active_start[0]
        and diagnostic.get("step") in {
            "container-validation", "pre-start-readback", "target-check-before-start",
            "podman-start", "target-check-after-start", "post-start-readback",
            "post-start-state", "start-request"}
        and diagnostic.get("category") in {
            "remote-helper-failed", "command-exit", "command-timeout",
            "command-start-failed", "not-running", "transport-failed",
            "invalid-response", "remote-operation-failed", "remote-timeout",
            "container-exited", "startup-deadline", "state-unavailable"}
        and ((diagnostic.get("category") == "command-exit"
              and type(diagnostic.get("exit_code")) is int
              and -255 <= diagnostic["exit_code"] <= 255
              and diagnostic["exit_code"] != 0
              and set(diagnostic) == {"stage", "step", "category", "exit_code"})
             or (diagnostic.get("category") == "container-exited"
                 and diagnostic.get("step") == "post-start-state"
                 and type(diagnostic.get("exit_code")) is int
                 and -255 <= diagnostic["exit_code"] <= 255
                 and type(diagnostic.get("oom_killed")) is bool
                 and diagnostic.get("state") in ("exited", "dead")
                 and set(diagnostic) == {"stage", "step", "category", "exit_code",
                                         "oom_killed", "state"})
             or (diagnostic.get("category") == "startup-deadline"
                 and diagnostic.get("step") == "post-start-state"
                 and diagnostic.get("state") in {
                     "created", "running", "paused", "restarting", "removing",
                     "initialized", "stopping", "stopped", "unknown", "exited", "dead"}
                 and set(diagnostic) == {"stage", "step", "category", "state"})
             or (diagnostic.get("category") != "command-exit"
                 and diagnostic.get("category") not in {
                     "container-exited", "startup-deadline"}
                 and set(diagnostic) == {"stage", "step", "category"}))):
      detail = f"{diagnostic['stage']} {diagnostic['step']} {diagnostic['category']}"
      if diagnostic["category"] == "command-exit":
        detail += f" exit code {diagnostic['exit_code']}"
      elif diagnostic["category"] == "container-exited":
        detail += (f" state {diagnostic['state']} exit code {diagnostic['exit_code']}"
                   f" oom-killed {str(diagnostic['oom_killed']).lower()}")
      elif diagnostic["category"] == "startup-deadline":
        detail += f" state {diagnostic['state']}"
      message += f"; sanitized deploy step {detail}"
      container_id = active_start[1]
      observations = getattr(adapter, "last_start_evidence", None)
      startup_failure = {"version": 1, "run_id": run_id,
          "intent_sha256": journal["intent_sha256"], "plan_sha256": journal["plan_sha256"],
          "container_id": container_id, "failure": dict(diagnostic),
          "observations": copy.deepcopy(observations) if
              issue74_remote_adapter.valid_start_evidence(observations, run_id, container_id) else None}
    elif (type(diagnostic) is dict
        and diagnostic.get("stage") == "bootstrap-admin"
        and diagnostic.get("category") == "command-exit"
        and type(diagnostic.get("exit_code")) is int
        and -255 <= diagnostic["exit_code"] <= 255
        and set(diagnostic) == {"stage", "category", "exit_code"}):
      message += f"; sanitized bootstrap command exit code {diagnostic['exit_code']}"
    elif (type(diagnostic) is dict
          and diagnostic.get("stage") == "temporary-admin-account-readback"
          and diagnostic.get("step") == "token-acquisition"
          and diagnostic.get("category") == "credential-unavailable"
          and set(diagnostic) == {"stage", "step", "category",
                                  "bootstrap_status", "verifier_status"}
          and type(diagnostic.get("bootstrap_status")) is int
          and 100 <= diagnostic["bootstrap_status"] <= 599
          and type(diagnostic.get("verifier_status")) is int
          and 100 <= diagnostic["verifier_status"] <= 599):
      message += ("; sanitized deploy step temporary-admin-account-readback "
                  "token-acquisition credential-unavailable "
                  f"bootstrap status {diagnostic['bootstrap_status']} "
                  f"verifier status {diagnostic['verifier_status']}")
    elif (type(diagnostic) is dict
          and diagnostic.get("stage") == "temporary-admin-account-readback"
          and diagnostic.get("step") in {
              "token-acquisition", "client-query", "service-account-user-query",
              "helper-execution", "response-validation"}
          and diagnostic.get("category") in {
              "credential-unavailable", "request-failed", "http-status",
              "response-too-large", "invalid-json", "invalid-response",
              "remote-timeout", "transport-failed", "remote-operation-failed"}
          and ((diagnostic.get("category") == "http-status"
                and set(diagnostic) == {"stage", "step", "category", "status"}
                and type(diagnostic.get("status")) is int
                and 100 <= diagnostic["status"] <= 599)
               or (diagnostic.get("category") != "http-status"
                   and set(diagnostic) == {"stage", "step", "category"}))):
      message += (f"; sanitized deploy step {diagnostic['stage']} "
                  f"{diagnostic['step']} {diagnostic['category']}")
      if diagnostic["category"] == "http-status":
        message += f" HTTP status {diagnostic['status']}"
    elif (type(diagnostic) is dict
          and diagnostic.get("stage") in _DEPLOY_DIAGNOSTIC_STAGES
          and diagnostic.get("stage") != "bootstrap-admin"
          and diagnostic.get("category") in ("operation-failed", "invalid-response")
          and set(diagnostic) == {"stage", "category"}):
      message += (f"; sanitized deploy step {diagnostic['stage']} "
                  f"{diagnostic['category']}")
    elif (type(diagnostic) is dict
          and diagnostic.get("stage") == "bootstrap-admin"
          and diagnostic.get("category") in (
              "command-timeout", "command-start-failed", "remote-operation-failed",
              "remote-helper-failed", "remote-timeout", "invalid-response",
              "transport-failed")
          and set(diagnostic) == {"stage", "category"}):
      message += f"; sanitized bootstrap category {diagnostic['category']}"
    error = LifecycleRejected(message)
    error.startup_failure = startup_failure
    raise error from None


def _verify_v6_deployed_state(intent, run_id, deployed, adapter, *, intent_raw=None):
  record = deployed["record"]
  raw = _intent_bytes(intent, intent_raw)
  expected_record_version = 5 if intent.get("schema_version") == 8 else 4 if intent.get("schema_version") == 7 else 3
  if (record.get("schema_version") != expected_record_version
      or record.get("run_id") != run_id
      or record.get("intent_sha256") != hashlib.sha256(raw).hexdigest()
      or (intent.get("schema_version") == 6
          and record.get("helper_jar_sha256") != intent.get("helper_jar_sha256"))
      or (intent.get("schema_version") == 7 and "helper_jar_sha256" in record)
      or record.get("caddyfile_sha256") != intent.get("caddyfile_sha256")
      or (intent.get("schema_version") != 8 and record.get("assetlinks_sha256") != intent.get("assetlinks_sha256"))
      or (intent.get("schema_version") == 8 and
          record.get("assetlinks_dependency") != intent.get("assetlinks_dependency"))
      or record.get("caddy_tls") != intent.get("caddy_tls")
      or record.get("run_topology") != intent.get("run_topology")):
    raise ValueError
  resources = record["resources"]
  by_kind = {kind: [item for item in resources if item.get("kind") == kind]
             for kind in ("network", "keycloak-data-volume", "keycloak-container",
                          "rp-container", "caddy-container", "caddy-config",
                          "published-endpoint")}
  if any(len(by_kind[kind]) != count for kind, count in {
      "network": 1, "keycloak-data-volume": 1, "keycloak-container": 1,
      "rp-container": 1, "caddy-container": 1,
      "caddy-config": 1 if intent.get("schema_version") == 8 else 2,
      "published-endpoint": 1 if intent.get("schema_version") == 8 else 2}.items()):
    raise ValueError
  network_id = by_kind["network"][0]["resource_id"]
  volume_id = by_kind["keycloak-data-volume"][0]["resource_id"]
  caddy_id = by_kind["caddy-container"][0]["resource_id"]
  if deployed.get("network_id") != network_id:
    raise ValueError
  network_readback = adapter.read_network(network_id)
  network_subnet_cidr = _network_subnet_cidr(network_readback, network_id, run_id)
  if network_readback != {"id": network_id,
      "name": f"issue74-{run_id}",
      "labels": {"io.decent.lifecycle.run-id": run_id}, "private": True,
      "subnet_cidr": network_subnet_cidr}:
    raise ValueError
  if adapter.read_volume(volume_id) != {"name": volume_id,
      "labels": {"io.decent.lifecycle.run-id": run_id},
      "owner_run_id": run_id, "private": True}:
    raise ValueError
  containers = []
  for role, kind, image_id, alias, port in (
      ("keycloak", "keycloak-container", intent["provider_image_id"], "keycloak", 8080),
      ("rp", "rp-container", intent["rp_fixture_image_id"], "rp", 8081)):
    entry = by_kind[kind][0]
    container_id = entry["resource_id"]
    expected = {"role": role, "name": f"issue74-{role}-{run_id}",
        "labels": {"io.decent.lifecycle.run-id": run_id}, "image_id": image_id,
        "network_id": network_id, "aliases": [alias], "private_network": True,
        "host_address": None, "host_port": None, "container_port": port,
        "admin_host_port": None,
        "data_volume": volume_id if role == "keycloak" else None,
        "id": container_id, "running": True}
    if role == "keycloak":
      expected["command"] = ["start-dev", "--proxy-headers=xforwarded",
                             f"--proxy-trusted-addresses={network_subnet_cidr}"]
    if (entry.get("container_id") != container_id
        or entry.get("network_id") != network_id or entry.get("image_id") != image_id
        or adapter.read_container(container_id) != expected):
      raise ValueError
    containers.append(expected)
  caddy_entry = by_kind["caddy-container"][0]
  caddy_id = caddy_entry["resource_id"]
  caddy_spec = _journal_expected_spec(
      next(item for item in deployed["journal"]["resources"]
           if item.get("kind") == "caddy-container"),
      deployed["journal"], intent, run_id)
  caddy_expected = {**caddy_spec, "id": caddy_id, "running": True}
  if (caddy_entry.get("container_id") != caddy_id
      or caddy_entry.get("network_id") != network_id
      or caddy_entry.get("image_id") != intent["caddy_image_id"]
      or adapter.read_container(caddy_id) != caddy_expected):
    raise ValueError
  config_files = (("caddyfile", "Caddyfile", intent["caddyfile_sha256"]),) if intent.get("schema_version") == 8 else (
      ("caddyfile", "Caddyfile", intent["caddyfile_sha256"]),
      ("assetlinks", "assetlinks.json", intent["assetlinks_sha256"]))
  for name, file_name, digest in config_files:
    path_name = f"$HOME/.local/state/keycloakctl/runs/{run_id}/{file_name}"
    entry = next(item for item in by_kind["caddy-config"]
                 if item.get("resource_id") == name)
    observed = adapter.read_staged_config(path_name)
    if (entry.get("path") != path_name or entry.get("sha256") != digest
        or observed is None or type(observed.get("bytes")) is not bytes
        or hashlib.sha256(observed["bytes"]).hexdigest() != digest
        or observed.get("mode") != 0o600 or observed.get("directory_mode") != 0o700):
      raise ValueError
  expected_endpoints = {"service-endpoint": 8443} if intent.get("schema_version") == 8 else {
      "assetlinks-endpoint": 443, "service-endpoint": 8443}
  if ({item["resource_id"]: item["port"] for item in by_kind["published-endpoint"]}
      != expected_endpoints
      or any(item.get("container_id") != caddy_id
             or item.get("address") != intent["target"]["ip_address"]
             for item in by_kind["published-endpoint"])):
    raise ValueError
  deployed["containers"] = containers + [caddy_expected]


def _verify_deployed_state(intent, run_id, deployed, adapter, *, intent_raw=None):
  if intent.get("schema_version") in (6, 7, 8):
    return _verify_v6_deployed_state(intent, run_id, deployed, adapter, intent_raw=intent_raw)
  record = deployed["record"]
  resources = record.get("resources")
  if type(resources) is not list or any(type(item) is not dict for item in resources):
    raise ValueError
  by_kind = {kind: [item for item in resources if item.get("kind") == kind]
             for kind in ("network", "keycloak-data-volume", "keycloak-container",
                          "rp-container", "published-endpoint")}
  if (len(resources) != 6 or len(by_kind["network"]) != 1
      or len(by_kind["keycloak-data-volume"]) != 1
      or len(by_kind["keycloak-container"]) != 1
      or len(by_kind["rp-container"]) != 1 or len(by_kind["published-endpoint"]) != 2
      or any(item.get("owner_run_id") != run_id for item in resources)):
    raise ValueError
  network_id = by_kind["network"][0].get("resource_id")
  if type(network_id) is not str or not network_id or deployed.get("network_id") != network_id:
    raise ValueError
  ip = intent["target"].get("ip_address")
  labels = {"io.decent.lifecycle.run-id": run_id}
  network_spec = {"name": f"issue74-{run_id}", "labels": labels, "private": True}
  network_readback = adapter.read_network(network_id)
  network_subnet_cidr = _network_subnet_cidr(network_readback, network_id, run_id)
  if network_readback != {"id": network_id, **network_spec,
                          "subnet_cidr": network_subnet_cidr}:
    raise ValueError
  volume_id = by_kind["keycloak-data-volume"][0].get("resource_id")
  expected_volume_name = f"issue74-keycloak-data-{run_id}"
  expected_volume = {"name": expected_volume_name, "labels": labels,
                     "owner_run_id": run_id, "private": True}
  if (volume_id != expected_volume_name or adapter.read_volume(volume_id) != expected_volume):
    raise ValueError
  expected_record_resources = [_resource("network", network_id, run_id),
                               _resource("keycloak-data-volume", volume_id, run_id)]
  expected_containers = []
  for role, kind, image_id, alias, host_port, internal_port in (
      ("keycloak", "keycloak-container", intent["provider_image_id"], "keycloak", 18080, 8080),
      ("rp", "rp-container", intent["rp_fixture_image_id"], "rp", 18081, 8081)):
    item = by_kind[kind][0]
    container_id = item.get("resource_id")
    if (type(container_id) is not str or not container_id
        or item.get("container_id") != container_id or item.get("image_id") != image_id
        or item.get("network_id") != network_id):
      raise ValueError
    spec = {"role": role, "name": f"issue74-{role}-{run_id}", "labels": labels,
            "image_id": image_id, "network_id": network_id, "aliases": [alias],
            "private_network": True, "host_address": ip, "host_port": host_port,
            "container_port": internal_port, "admin_host_port": None,
            "data_volume": volume_id if role == "keycloak" else None}
    expected = {**spec, "id": container_id, "running": True}
    if adapter.read_container(container_id) != expected:
      raise ValueError
    expected_containers.append(expected)
    expected_record_resources.append(_resource(kind, container_id, run_id,
        image_id=image_id, network_id=network_id, container_id=container_id,
        **({"data_volume": volume_id} if role == "keycloak" else {})))
  expected_record_resources.extend((
      _resource("published-endpoint", "public-keycloak", run_id, address=ip, port=18080),
      _resource("published-endpoint", "public-rp", run_id, address=ip, port=18081)))
  if resources != expected_record_resources or deployed.get("containers") != expected_containers:
    raise ValueError


def _deployed_v6_from_journal(intent, deploy_plan, run_id, raw, adapter):
  try:
    journal = issue74_attempt_journal.load_journal(run_id, raw, adapter)
    expected_plan_hash = hashlib.sha256(json.dumps(
        deploy_plan, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if (journal.get("plan_sha256") != expected_plan_hash
        or journal.get("operation") not in ("deploy", "configure")
        or journal.get("state") not in ("deploying", "configuring", "teardown-required")):
      raise ValueError
    required_counts = {"network": 1, "keycloak-data-volume": 1,
        "keycloak-container": 1, "rp-container": 1, "caddy-container": 1,
        "caddy-config": 1 if intent.get("schema_version") == 8 else 2,
        "tls-material-mount": 2,
        "podman-secret": 1, "temporary-admin-account": 1}
    by_kind = {kind: [item for item in journal["resources"]
                     if item.get("kind") == kind]
               for kind in required_counts}
    if any(len(by_kind[kind]) != count for kind, count in required_counts.items()):
      raise ValueError
    network_id = by_kind["network"][0]["resource_id"]
    network_readback = adapter.read_network(network_id)
    network_subnet_cidr = _network_subnet_cidr(network_readback, network_id, run_id)
    if network_readback != {"id": network_id, "name": f"issue74-{run_id}",
        "labels": {"io.decent.lifecycle.run-id": run_id}, "private": True,
        "subnet_cidr": network_subnet_cidr}:
      raise ValueError
    for entries in by_kind.values():
      for entry in entries:
        if entry.get("state") != "verified":
          raise ValueError
        spec = _journal_expected_spec(entry, journal, intent, run_id,
                                      network_subnet_cidr=network_subnet_cidr)
        observed = _read_journal_resource(adapter, entry, run_id, journal)
        _validate_journal_observation(entry, observed, spec, run_id)
        if observed is None:
          raise ValueError

    network_id = by_kind["network"][0]["resource_id"]
    volume_id = by_kind["keycloak-data-volume"][0]["resource_id"]
    resources = [_resource("network", network_id, run_id),
        _resource("keycloak-data-volume", volume_id, run_id)]
    containers = []
    for kind, image_id, role, alias, port in (
        ("keycloak-container", intent["provider_image_id"], "keycloak", "keycloak", 8080),
        ("rp-container", intent["rp_fixture_image_id"], "rp", "rp", 8081)):
      resource_id = by_kind[kind][0]["resource_id"]
      resources.append(_resource(kind, resource_id, run_id, image_id=image_id,
          network_id=network_id, container_id=resource_id,
          **({"data_volume": volume_id} if role == "keycloak" else {})))
      containers.append(adapter.read_container(resource_id))
    caddy_id = by_kind["caddy-container"][0]["resource_id"]
    resources.append({"kind": "caddy-config", "resource_id": "caddyfile", "owner_run_id": run_id,
        "path": f"$HOME/.local/state/keycloakctl/runs/{run_id}/Caddyfile",
        "sha256": intent["caddyfile_sha256"], "file_mode": 0o600, "directory_mode": 0o700})
    if intent.get("schema_version") != 8:
      resources.append({"kind": "caddy-config", "resource_id": "assetlinks", "owner_run_id": run_id,
          "path": f"$HOME/.local/state/keycloakctl/runs/{run_id}/assetlinks.json",
          "sha256": intent["assetlinks_sha256"], "file_mode": 0o600, "directory_mode": 0o700})
    resources.append(_resource("caddy-container", caddy_id, run_id,
        image_id=intent["caddy_image_id"], network_id=network_id, container_id=caddy_id))
    if intent.get("schema_version") != 8:
      resources.append(_resource("published-endpoint", "assetlinks-endpoint", run_id,
          address=intent["target"]["ip_address"], port=443, container_id=caddy_id))
    resources.append(_resource("published-endpoint", "service-endpoint", run_id,
        address=intent["target"]["ip_address"], port=8443, container_id=caddy_id))
    for locator, source_key, path_name in (
        ("caddy-tls-cert", "certificate_ref", f"$HOME/.local/state/keycloakctl/runs/{run_id}/tls-cert.pem"),
        ("caddy-tls-key", "private_key_ref", f"$HOME/.local/state/keycloakctl/runs/{run_id}/tls-key.pem")):
      resources.append(_resource("tls-material-mount", locator, run_id,
          source_ref=intent["caddy_tls"][source_key], path=path_name,
          read_only=True, file_mode=0o600, directory_mode=0o700))
    record = _v2_base(intent, deploy_plan, run_id)
    if intent.get("schema_version") == 8:
      record.update(schema_version=5, caddyfile_sha256=intent["caddyfile_sha256"],
          caddy_tls=intent["caddy_tls"], run_topology=intent["run_topology"],
          assetlinks_dependency=intent["assetlinks_dependency"])
    else:
      record.update(schema_version=4 if intent["schema_version"] == 7 else 3,
          caddyfile_sha256=intent["caddyfile_sha256"],
          assetlinks_sha256=intent["assetlinks_sha256"], caddy_tls=intent["caddy_tls"],
          run_topology=intent["run_topology"])
    record["resources"] = resources
    deployed = {"network_id": network_id, "containers": containers,
        "record": record, "journal": journal,
        "intent_sha256": deploy_plan["intent_sha256"]}
    _verify_v6_deployed_state(intent, run_id, deployed, adapter, intent_raw=raw)
    return deployed
  except Exception:
    raise LifecycleRejected("target deployed state unresolved; preserve journal and resources") from None


def deployed_from_journal(intent, deploy_plan, run_id, raw, adapter):
  if intent.get("schema_version") in (6, 7, 8):
    return _deployed_v6_from_journal(intent, deploy_plan, run_id, raw, adapter)
  _reject_unsupported_v6(intent, "configure")
  journal = issue74_attempt_journal.load_journal(run_id, raw, adapter)
  if journal["state"] not in ("deploying", "configuring", "teardown-required"):
    raise ValueError
  by_kind = {kind: [item for item in journal["resources"] if item["kind"] == kind]
             for kind in ("network", "keycloak-data-volume",
                          "keycloak-container", "rp-container")}
  if any(len(by_kind[kind]) != 1 or by_kind[kind][0]["state"] != "verified"
         or not by_kind[kind][0].get("resource_id")
         for kind in by_kind):
    raise ValueError
  network_id = by_kind["network"][0]["resource_id"]
  volume_id = by_kind["keycloak-data-volume"][0]["resource_id"]
  if adapter.read_volume(volume_id) != {"name": volume_id,
      "labels": {"io.decent.lifecycle.run-id": run_id},
      "owner_run_id": run_id, "private": True}:
    raise ValueError
  ip = intent["target"]["ip_address"]
  resources = [_resource("network", network_id, run_id),
               _resource("keycloak-data-volume", volume_id, run_id)]
  containers = []
  for role, kind, image_id, alias, host_port, internal_port in (
      ("keycloak", "keycloak-container", intent["provider_image_id"], "keycloak", 18080, 8080),
      ("rp", "rp-container", intent["rp_fixture_image_id"], "rp", 18081, 8081)):
    item = by_kind[kind][0]
    resource_id = item["resource_id"]
    spec = {"role": role, "name": f"issue74-{role}-{run_id}",
        "labels": {"io.decent.lifecycle.run-id": run_id}, "image_id": image_id,
        "network_id": network_id, "aliases": [alias], "private_network": True,
        "host_address": ip, "host_port": host_port, "container_port": internal_port,
        "admin_host_port": None,
        "data_volume": volume_id if role == "keycloak" else None}
    observed = adapter.read_container(resource_id)
    if observed != {**spec, "id": resource_id, "running": True}:
      raise ValueError
    containers.append(observed)
    resources.append(_resource(kind, resource_id, run_id, image_id=image_id,
                               network_id=network_id, container_id=resource_id,
                               **({"data_volume": volume_id} if role == "keycloak" else {})))
  resources.extend((_resource("published-endpoint", "public-keycloak", run_id,
                              address=ip, port=18080),
                    _resource("published-endpoint", "public-rp", run_id,
                              address=ip, port=18081)))
  deployed = {"network_id": network_id, "containers": containers,
              "record": _v2_base(intent, deploy_plan, run_id), "journal": journal,
              "intent_sha256": deploy_plan["intent_sha256"]}
  deployed["record"]["resources"] = resources
  _verify_deployed_state(intent, run_id, deployed, adapter)
  for kind in ("podman-secret", "temporary-admin-account"):
    matches = [item for item in journal["resources"] if item["kind"] == kind]
    if len(matches) != 1 or matches[0]["state"] != "verified" or not matches[0].get("resource_id"):
      raise ValueError
    entry = matches[0]
    spec = _journal_expected_spec(entry, journal, intent, run_id)
    observed = _read_journal_resource(adapter, entry, run_id)
    _validate_journal_observation(entry, observed, spec, run_id)
  return deployed


def _verify_host_serve_dependency(intent, adapter):
  if type(intent) is not dict or intent.get("schema_version") != 8:
    return
  target = intent.get("target")
  dns_name = target.get("dns_name") if type(target) is dict else None
  reader = getattr(adapter, "read_tailscale_serve_status", None)
  if type(dns_name) is not str or not callable(reader):
    raise ValueError
  raw = reader()
  from scripts import keycloakctl_cli
  keycloakctl_cli.validate_tailscale_serve_status(raw, dns_name)


def configure(intent, deploy_plan, run_id, root, adapter=None, deployed=None, intent_raw=None):
  """Stage derived configs from exact owner-baseline-bound artifact bytes.

  The adapter supplies each expected artifact digest from the verified owner
  baseline; this coordinator compares the returned bytes before staging them.
  """
  step = "input-validation"
  try:
    _reject_unsupported_v6(intent, "configure")
    _validate_inputs(intent, deploy_plan, run_id, root, adapter, "configure", intent_raw)
    assert adapter is not None
    if type(deployed) is not dict or type(deployed.get("record")) is not dict:
      raise ValueError
    raw = _intent_bytes(intent, intent_raw)
    record = json.loads(json.dumps(deployed["record"]))
    is_v6 = intent.get("schema_version") in (6, 7, 8)
    expected_record_version = 5 if intent.get("schema_version") == 8 else 4 if intent.get("schema_version") == 7 else 3 if is_v6 else 2
    required_kinds = {"network", "keycloak-container", "rp-container"}
    if is_v6:
      required_kinds |= {"caddy-container", "caddy-config", "tls-material-mount",
                         "published-endpoint"}
    else:
      required_kinds.add("published-endpoint")
    if (record.get("schema_version") != expected_record_version or record.get("run_id") != run_id
        or record.get("intent_sha256") != hashlib.sha256(raw).hexdigest()
        or (intent.get("schema_version") in (5, 6)
            and record.get("helper_jar_sha256") != intent.get("helper_jar_sha256"))
        or (intent.get("schema_version") == 7 and "helper_jar_sha256" in record)
        or not required_kinds <= {item.get("kind") for item in record.get("resources", [])}):
      raise ValueError
    step = "deployed-state-readback"
    _verify_deployed_state(intent, run_id, deployed, adapter, intent_raw=raw)
    step = "journal-readback"
    journal = issue74_attempt_journal.load_journal(run_id, raw, adapter)
    sources = {}
    derived = {}
    derived_bytes = {}
    for name, kind in (("realm-source", "realm-marker-config"),
                       ("client-source", "client-marker-config")):
      step = "realm-source-read" if name == "realm-source" else "client-source-read"
      # The digest comes from the owner-baseline binding, not from these bytes.
      source = adapter.owner_artifact_bytes(name, root, run_id)
      step = "realm-source-digest" if name == "realm-source" else "client-source-digest"
      expected_source_sha256 = adapter.owner_artifact_sha256(name, root, run_id)
      if (type(source) is not bytes or type(expected_source_sha256) is not str
          or re.fullmatch(r"[0-9a-f]{64}", expected_source_sha256) is None
          or hashlib.sha256(source).hexdigest() != expected_source_sha256):
        raise ValueError
      sources[name] = {"name": name, "sha256": expected_source_sha256}
      data = _derive_config(source, run_id, "realm" if name == "realm-source" else "client")
      path_name = f"$HOME/.local/state/keycloakctl/runs/{run_id}/{kind}.json"
      expected = {"path": path_name, "sha256": hashlib.sha256(data).hexdigest(),
                  "file_mode": 0o600, "directory_mode": 0o700}
      config_entry = {"kind": "derived-config", "owner_run_id": run_id,
          "locator": kind, "spec_sha256": expected["sha256"],
          "config_sha256": expected["sha256"],
          "source_sha256": sources[name]["sha256"], "path": path_name,
          "file_mode": 0o600, "directory_mode": 0o700, "state": "planned"}
      journal = issue74_attempt_journal.record_resource_progress(
          journal, raw, adapter, config_entry, journal_state="configuring")
      journal = issue74_attempt_journal.record_resource_progress(
          journal, raw, adapter, config_entry, state="creating")
      step = "realm-config-stage" if name == "realm-source" else "client-config-stage"
      staged = adapter.stage_config(kind, data, 0o600, 0o700)
      if staged != expected:
        raise ValueError
      step = "realm-config-readback" if name == "realm-source" else "client-config-readback"
      readback = adapter.read_staged_config(path_name)
      if readback != {"bytes": data, "mode": 0o600, "directory_mode": 0o700}:
        raise ValueError
      journal = issue74_attempt_journal.record_resource_progress(
          journal, raw, adapter,
          {**config_entry, "resource_id": kind}, state="verified")
      derived[kind] = {"kind": kind, "sha256": expected["sha256"],
                       "path": path_name, "file_mode": 0o600, "directory_mode": 0o700}
      derived_bytes[kind] = data
    step = "temporary-admin-account-readback"
    admin_id = "keycloakctl-bootstrap-admin-" + run_id
    admin_observed = adapter.read_temporary_admin_account(admin_id)
    if (type(admin_observed) is not dict
        or admin_observed.get("client_id") != admin_id
        or type(admin_observed.get("user_id")) is not str
        or not admin_observed["user_id"]):
      raise ValueError
    config_bytes = json.dumps({
        "realm": json.loads(derived_bytes["realm-marker-config"].decode("utf-8")),
        "client": json.loads(derived_bytes["client-marker-config"].decode("utf-8")),
      }, sort_keys=True, separators=(",", ":")).encode("utf-8")
    step = "admin-helper"
    helper_result = adapter.run_admin_helper(
        network_id=next(item["resource_id"] for item in record["resources"]
                        if item["kind"] == "network"), config_bytes=config_bytes)
    realm_name = f"r-{run_id}"
    client_name = f"c-{run_id}"
    if (type(helper_result) is not dict or helper_result.get("realm_id") != realm_name
        or type(helper_result.get("client_id")) is not str
        or not helper_result["client_id"]):
      raise ValueError
    locators = []
    server_resources = []
    for kind, src_name, config_kind, prefix in (
        ("realm", "realm-source", "realm-marker-config", "r"),
        ("client", "client-source", "client-marker-config", "c")):
      locator = {"kind": kind, "name": f"{prefix}-{run_id}", "marker": run_id,
                 "source_sha256": sources[src_name]["sha256"],
                 "config_sha256": derived[config_kind]["sha256"]}
      locators.append(locator)
      server_id = helper_result["realm_id"] if kind == "realm" else helper_result["client_id"]
      server_resources.append(_resource(kind, server_id, run_id))
    record["config_sources"] = list(sources.values())
    record["derived_configs"] = list(derived.values())
    record["pre_create_locators"] = locators
    record["resources"].extend(server_resources)
    record["resources"].append(_resource("temporary-admin-account",
        admin_observed["user_id"], run_id))
    record["resources"].append(_resource("verifier-principal",
        helper_result["verifier_client_id"], run_id,
        verifier_user_id=helper_result["verifier_user_id"]))
    secret_name = bootstrap_secret_name(run_id)
    record["resources"].append(_resource("podman-secret", secret_name, run_id,
                                         secret_name=secret_name))
    step = "deployment-record-persist"
    _persist_record(record, run_id, raw, adapter)
    step = "host-serve-readback"
    _verify_host_serve_dependency(intent, adapter)
    return {"record": record}
  except Exception:
    error = LifecycleRejected("target configure unresolved; retain resources for authorized teardown")
    error.configure_failure = {"version": 1, "run_id": run_id,
        "intent_sha256": deploy_plan.get("intent_sha256") if type(deploy_plan) is dict else None,
        "step": step, "category": "operation-failed"}
    raise error from None


def _journal_expected_spec(entry, journal, intent, run_id, *, network_subnet_cidr=None):
  kind = entry.get("kind")
  labels = {"io.decent.lifecycle.run-id": run_id}
  if kind == "network":
    spec = {"name": f"issue74-{run_id}", "labels": labels, "private": True}
  elif kind == "keycloak-data-volume":
    spec = {"name": f"issue74-keycloak-data-{run_id}",
            "labels": labels, "private": True}
  elif kind in ("keycloak-container", "rp-container", "caddy-container"):
    network = next((item for item in journal["resources"]
                    if item["kind"] == "network"), None)
    network_id = entry.get("network_id")
    if (type(network_id) is not str or not network_id or network is None
        or network.get("resource_id") != network_id):
      raise ValueError
    if kind in ("keycloak-container", "rp-container"):
      role = "keycloak" if kind == "keycloak-container" else "rp"
      volume = next((item for item in journal["resources"]
                     if item["kind"] == "keycloak-data-volume"), None)
      image_id = intent["provider_image_id"] if role == "keycloak" else intent["rp_fixture_image_id"]
      data_volume = volume.get("resource_id") if role == "keycloak" and volume else None
      if role == "keycloak" and (
          type(data_volume) is not str or volume.get("resource_id") != data_volume):
        raise ValueError
      private = intent.get("schema_version") in (6, 7, 8)
      spec = {"role": role, "name": f"issue74-{role}-{run_id}",
          "labels": labels, "image_id": image_id, "network_id": network_id,
          "aliases": [role], "private_network": True,
          "host_address": None if private else intent["target"]["ip_address"],
          "host_port": None if private else (18080 if role == "keycloak" else 18081),
          "container_port": 8080 if role == "keycloak" else 8081,
          "admin_host_port": None, "data_volume": data_volume}
      if private and role == "keycloak":
        if network_subnet_cidr is None:
          raise ValueError
        spec["command"] = ["start-dev", "--proxy-headers=xforwarded",
                            f"--proxy-trusted-addresses={network_subnet_cidr}"]
    else:
      tls = intent.get("caddy_tls")
      topology = intent.get("run_topology")
      target = intent.get("target")
      target_ip = target.get("ip_address") if type(target) is dict else None
      expected_ports = [8443] if intent.get("schema_version") == 8 else [443, 8443]
      if (intent.get("schema_version") not in (6, 7, 8) or type(tls) is not dict
          or topology != {"network_scope": "run-scoped-private-podman-network",
              "caddy": {"host_ip": target_ip, "host_binding": "target-tailscale-ip",
                        "published_ports": expected_ports},
              "backends": {"host_published_ports": []}}
          or type(target_ip) is not str
          or type(intent.get("caddy_image_id")) is not str
          or IMAGE_RE.fullmatch(intent["caddy_image_id"]) is None
          or type(intent.get("caddyfile_sha256")) is not str
          or re.fullmatch(r"[0-9a-f]{64}", intent["caddyfile_sha256"]) is None
          or (intent.get("schema_version") != 8 and
              (type(intent.get("assetlinks_sha256")) is not str or
               re.fullmatch(r"[0-9a-f]{64}", intent["assetlinks_sha256"]) is None))
          or set(tls) != {"source", "certificate_ref", "private_key_ref",
                          "directory_mode", "private_key_mode", "mount_mode"}
          or tls.get("source") != "tailscale-issued-https"
          or tls.get("directory_mode") != "0700"
          or tls.get("private_key_mode") != "0600"
          or tls.get("mount_mode") != "read-only"
          or any(type(tls.get(field)) is not str
                 or re.fullmatch(r"(?!/)(?!.*\\.\\.)(?!.*//)[A-Za-z0-9._/-]+",
                                 tls[field]) is None
                 or any(part in ("", ".", "..") for part in tls[field].split("/"))
                 for field in ("certificate_ref", "private_key_ref"))
          or tls["certificate_ref"] == tls["private_key_ref"]):
        raise ValueError
      spec = {"role": "caddy", "name": f"issue74-caddy-{run_id}",
          "labels": labels, "image_id": intent["caddy_image_id"],
          "network_id": network_id, "aliases": ["caddy"], "private_network": True,
          "host_address": target_ip,
          "published_ports": ([{"host_port": 8443, "container_port": 8443}] if intent.get("schema_version") == 8 else
                              [{"host_port": 443, "container_port": 443}, {"host_port": 8443, "container_port": 8443}]),
          "mounts": ([
              {"source": f"$HOME/.local/state/keycloakctl/runs/{run_id}/Caddyfile", "destination": "/etc/caddy/Caddyfile", "read_only": True},
              {"source": "$HOME/" + tls["certificate_ref"], "destination": "/run/keycloakctl/tls/certificate.pem", "read_only": True},
              {"source": "$HOME/" + tls["private_key_ref"], "destination": "/run/keycloakctl/tls/private-key.pem", "read_only": True}] if intent.get("schema_version") == 8 else [
              {"source": f"$HOME/.local/state/keycloakctl/runs/{run_id}/Caddyfile", "destination": "/etc/caddy/Caddyfile", "read_only": True},
              {"source": f"$HOME/.local/state/keycloakctl/runs/{run_id}/assetlinks.json", "destination": "/run/keycloakctl/assetlinks/assetlinks.json", "read_only": True},
              {"source": "$HOME/" + tls["certificate_ref"], "destination": "/run/keycloakctl/tls/certificate.pem", "read_only": True},
              {"source": "$HOME/" + tls["private_key_ref"], "destination": "/run/keycloakctl/tls/private-key.pem", "read_only": True}]),
      }
  elif kind == "podman-secret":
    secret_name = bootstrap_secret_name(run_id)
    spec = {"name": secret_name, "owner_run_id": run_id,
            "purpose": "bootstrap-admin"}
  elif kind == "temporary-admin-account":
    client_id = "keycloakctl-bootstrap-admin-" + run_id
    spec = {"client_id": client_id, "purpose": "bootstrap-admin"}
  elif kind == "caddy-config":
    config_name = entry.get("locator")
    config_bindings = {
        "Caddyfile": ("caddyfile", "Caddyfile"),
        "assetlinks.json": ("assetlinks", "assetlinks.json"),
    }
    binding = config_bindings.get(config_name)
    if binding is None:
      raise ValueError
    expected_path = f"$HOME/.local/state/keycloakctl/runs/{run_id}/{binding[1]}"
    config_spec = {"kind": "caddy-config", "locator": config_name,
        "resource_id": binding[0], "path": expected_path,
        "config_sha256": intent.get(binding[0] + "_sha256"),
        "file_mode": 0o600, "directory_mode": 0o700}
    if (intent.get("schema_version") not in (6, 7, 8)
        or any(entry.get(field) != value for field, value in config_spec.items())
        or hashlib.sha256(json.dumps(config_spec, sort_keys=True,
             separators=(",", ":")).encode()).hexdigest() != entry.get("spec_sha256")):
      raise ValueError
    return None
  elif kind == "tls-material-mount":
    tls = intent.get("caddy_tls")
    expected_mounts = {
        "/run/keycloakctl/tls/certificate.pem": ("certificate_ref", "caddy-tls-cert"),
        "/run/keycloakctl/tls/private-key.pem": ("private_key_ref", "caddy-tls-key"),
    }
    binding = expected_mounts.get(entry.get("mount_destination"))
    if intent.get("schema_version") not in (6, 7, 8) or type(tls) is not dict or binding is None:
      raise ValueError
    mount_spec = {"kind": "tls-material-mount", "locator": binding[1],
        "resource_id": binding[1], "mount_destination": entry.get("mount_destination"),
        "source_ref": tls.get(binding[0]), "read_only": True,
        "file_mode": 0o600, "directory_mode": 0o700}
    if (any(entry.get(field) != value for field, value in mount_spec.items())
        or hashlib.sha256(json.dumps(mount_spec, sort_keys=True,
             separators=(",", ":")).encode()).hexdigest() != entry.get("spec_sha256")):
      raise ValueError
    return None
  elif kind == "derived-config":
    expected_path = f"$HOME/.local/state/keycloakctl/runs/{run_id}/{entry.get('locator')}.json"
    if (entry.get("locator") not in ("realm-marker-config", "client-marker-config")
        or entry.get("path") != expected_path
        or entry.get("file_mode") != 0o600 or entry.get("directory_mode") != 0o700
        or entry.get("config_sha256") != entry.get("spec_sha256")
        or type(entry.get("source_sha256")) is not str
        or re.fullmatch(r"[0-9a-f]{64}", entry["source_sha256"]) is None):
      raise ValueError
    return None
  else:
    raise ValueError
  if entry.get("locator") != spec.get("name", spec.get("client_id")):
    raise ValueError
  digest = hashlib.sha256(json.dumps(
      spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
  if digest != entry.get("spec_sha256"):
    raise ValueError
  return spec


def _read_journal_resource(adapter, entry, run_id, journal=None):
  kind = entry["kind"]
  if kind in ("derived-config", "caddy-config"):
    observed = adapter.read_staged_config(entry["path"])
    if observed is None:
      return None
    if (type(observed) is not dict or type(observed.get("bytes")) is not bytes
        or hashlib.sha256(observed["bytes"]).hexdigest() != entry["config_sha256"]
        or observed.get("mode") != 0o600 or observed.get("directory_mode") != 0o700):
      raise ValueError
    return observed
  if kind == "tls-material-mount":
    if type(journal) is not dict:
      raise ValueError
    caddy_entries = [item for item in journal["resources"]
                     if item.get("kind") == "caddy-container"]
    if len(caddy_entries) != 1:
      raise ValueError
    caddy = caddy_entries[0]
    caddy_id = caddy.get("resource_id")
    if type(caddy_id) is not str or not caddy_id:
      return None
    observed = adapter.read_exact_resource("caddy-container", caddy_id)
    if observed is None:
      return None
    expected_mount = {"source": "$HOME/" + entry["source_ref"],
        "destination": entry["mount_destination"], "read_only": True}
    if type(observed) is not dict or expected_mount not in observed.get("mounts", []):
      raise ValueError
    return {"mounted": True}
  if kind == "podman-secret":
    return adapter.read_bootstrap_secret(entry["locator"])
  if kind == "temporary-admin-account":
    return adapter.read_temporary_admin_account(entry["locator"])
  resource_id = entry.get("resource_id")
  if resource_id is not None:
    return adapter.read_exact_resource(kind, resource_id)
  return adapter.read_resource_by_locator(kind, entry["locator"])


def _validate_journal_observation(entry, observed, spec, run_id):
  if observed is None:
    return None
  kind = entry["kind"]
  if kind in ("derived-config", "caddy-config"):
    return entry.get("resource_id") or entry["locator"]
  if kind == "tls-material-mount":
    if observed != {"mounted": True}:
      raise ValueError
    return entry.get("resource_id") or entry["locator"]
  if kind == "podman-secret":
    if observed != spec:
      raise ValueError
    return observed["name"]
  if kind == "temporary-admin-account":
    if (type(observed) is not dict
        or observed.get("client_id") != spec["client_id"]
        or type(observed.get("client_resource_id")) is not str
        or not observed["client_resource_id"]
        or type(observed.get("user_id")) is not str
        or not observed["user_id"]
        or entry.get("resource_id") not in (None, observed["user_id"])):
      raise ValueError
    return observed["user_id"]
  if kind == "network":
    if (type(observed) is not dict or observed.get("name") != spec["name"]
        or observed.get("labels") != spec["labels"]
        or observed.get("private") is not True
        or type(observed.get("id")) is not str or not observed["id"]):
      raise ValueError
    if entry.get("resource_id") not in (None, observed["id"]):
      raise ValueError
    return observed["id"]
  if kind == "keycloak-data-volume":
    if observed != {"name": spec["name"], "labels": spec["labels"],
                    "owner_run_id": run_id, "private": True}:
      raise ValueError
    if entry.get("resource_id") not in (None, observed["name"]):
      raise ValueError
    return observed["name"]
  if type(observed) is not dict or any(observed.get(key) != value for key, value in spec.items()):
    raise ValueError
  if type(observed.get("id")) is not str or not observed["id"] or type(observed.get("running")) is not bool:
    raise ValueError
  if entry.get("resource_id") not in (None, observed["id"]):
    raise ValueError
  return observed["id"]


def _teardown_step(adapter, step, resource_kind, operation, category="operation-failed"):
  try:
    return operation()
  except Exception:
    diagnostic = getattr(adapter, "last_diagnostic", None)
    failure = {"stage": "teardown", "step": step,
        "resource_kind": resource_kind, "category": category}
    if (resource_kind == "temporary-admin-account"
        and type(diagnostic) is dict
        and diagnostic.get("stage") == "temporary-admin-account-readback"
        and diagnostic.get("step") == "token-acquisition"
        and diagnostic.get("category") == "credential-unavailable"
        and set(diagnostic) == {"stage", "step", "category",
                                "bootstrap_status", "verifier_status"}
        and type(diagnostic.get("bootstrap_status")) is int
        and 100 <= diagnostic["bootstrap_status"] <= 599
        and type(diagnostic.get("verifier_status")) is int
        and 100 <= diagnostic["verifier_status"] <= 599):
      failure["bootstrap_status"] = diagnostic["bootstrap_status"]
      failure["verifier_status"] = diagnostic["verifier_status"]
    elif (resource_kind == "temporary-admin-account"
          and type(diagnostic) is dict
          and diagnostic.get("stage") == "temporary-admin-account-readback"
          and diagnostic.get("category") == "http-status"
          and set(diagnostic) == {"stage", "step", "category", "status"}
          and diagnostic.get("step") in {"token-acquisition", "client-query",
                                          "service-account-user-query"}
          and type(diagnostic.get("status")) is int
          and 100 <= diagnostic["status"] <= 599):
      failure["status"] = diagnostic["status"]
    adapter.last_diagnostic = failure
    raise


def _teardown_validation(adapter, step, resource_kind, operation):
  return _teardown_step(adapter, step, resource_kind, operation,
                        category="invalid-response")


def _teardown_reject(adapter, step, resource_kind, category):
  adapter.last_diagnostic = {"stage": "teardown", "step": step,
      "resource_kind": resource_kind, "category": category}
  raise ValueError


def _teardown_diagnostic_message(adapter):
  message = "target teardown unresolved; preserve remaining resources and evidence"
  diagnostic = getattr(adapter, "last_diagnostic", None)
  kinds = {"journal", "network", "keycloak-data-volume", "keycloak-container",
           "rp-container", "caddy-container", "caddy-config", "tls-material-mount",
           "podman-secret", "temporary-admin-account", "private-directory"}
  steps = {"journal-readback", "journal-validation", "network-readback",
           "resource-spec", "resource-readback", "resource-validation",
           "journal-transition-write", "journal-progress-write", "journal-completion-write",
           "resource-removal", "resource-absence-readback", "private-directory-remove",
           "private-directory-absence-readback"}
  categories = {"operation-failed", "invalid-response", "journal-write-failed",
                "absence-unverified"}
  if (type(diagnostic) is dict
      and set(diagnostic) == {"stage", "step", "resource_kind", "category",
                              "status"}
      and diagnostic.get("stage") == "teardown"
      and diagnostic.get("step") in steps
      and diagnostic.get("resource_kind") == "temporary-admin-account"
      and diagnostic.get("category") in categories
      and type(diagnostic.get("status")) is int
      and 100 <= diagnostic["status"] <= 599):
    message += (f"; sanitized teardown step {diagnostic['step']} "
                f"{diagnostic['resource_kind']} {diagnostic['category']} "
                f"HTTP status {diagnostic['status']}")
  elif (type(diagnostic) is dict
      and set(diagnostic) == {"stage", "step", "resource_kind", "category",
                              "bootstrap_status", "verifier_status"}
      and diagnostic.get("stage") == "teardown"
      and diagnostic.get("step") in steps
      and diagnostic.get("resource_kind") == "temporary-admin-account"
      and diagnostic.get("category") in categories
      and type(diagnostic.get("bootstrap_status")) is int
      and 100 <= diagnostic["bootstrap_status"] <= 599
      and type(diagnostic.get("verifier_status")) is int
      and 100 <= diagnostic["verifier_status"] <= 599):
    message += (f"; sanitized teardown step {diagnostic['step']} "
                f"{diagnostic['resource_kind']} {diagnostic['category']} "
                f"bootstrap status {diagnostic['bootstrap_status']} "
                f"verifier status {diagnostic['verifier_status']}")
  elif (type(diagnostic) is dict
      and set(diagnostic) == {"stage", "step", "resource_kind", "category"}
      and diagnostic.get("stage") == "teardown"
      and diagnostic.get("step") in steps
      and diagnostic.get("resource_kind") in kinds
      and diagnostic.get("category") in categories):
    message += (f"; sanitized teardown step {diagnostic['step']} "
                f"{diagnostic['resource_kind']} {diagnostic['category']}")
  return message


def teardown_from_journal(intent, deploy_plan, run_id, root, adapter=None, intent_raw=None):
  """Recover and tear down only exact resources proven by the durable journal."""
  try:
    if adapter is not None:
      adapter.last_diagnostic = None
    _reject_unsupported_v6(intent, "teardown")
    _validate_inputs(intent, deploy_plan, run_id, root, adapter, "teardown", intent_raw)
    assert adapter is not None
    raw = _intent_bytes(intent, intent_raw)
    journal_reader = getattr(adapter, "read_attempt_journal", None)
    if not callable(journal_reader):
      raise ValueError
    available_journal = _teardown_step(adapter, "journal-readback", "journal",
                                       lambda: journal_reader(run_id))
    if available_journal is None:
      inventory_reader = getattr(adapter, "read_teardown_absence_inventory", None)
      if not callable(inventory_reader):
        raise ValueError
      inventory = _teardown_step(adapter, "resource-readback", "journal",
          lambda: inventory_reader(run_id))
      def validate_absence_inventory():
        expected_resources = {"keycloak-container", "rp-container", "caddy-container",
                              "network", "keycloak-data-volume", "podman-secret"}
        if (type(inventory) is not dict
            or set(inventory) != {"run_private_directory_absent", "resources"}
            or inventory.get("run_private_directory_absent") is not True
            or type(inventory.get("resources")) is not dict
            or set(inventory["resources"]) != expected_resources
            or any(status != "absent" for status in inventory["resources"].values())):
          raise ValueError
        return {"status": "verified-absent",
                "method": "read-only-inventory",
                "resources": dict(inventory["resources"])}
      receipt = _teardown_validation(adapter, "resource-validation", "journal",
                                      validate_absence_inventory)
      _verify_host_serve_dependency(intent, adapter)
      return receipt
    journal = _teardown_step(adapter, "journal-readback", "journal",
        lambda: issue74_attempt_journal.load_journal(run_id, raw, adapter))
    def validate_journal_header():
      plan_digest = hashlib.sha256(json.dumps(
          deploy_plan, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
      if (journal.get("plan_sha256") != plan_digest
          or journal.get("operation") not in ("deploy", "configure")
          or journal.get("state") not in ("deploying", "configuring", "teardown-required",
                                           "tearing-down", "complete")):
        raise ValueError
      return list(journal["resources"])
    entries = _teardown_validation(adapter, "journal-validation", "journal",
                                   validate_journal_header)
    if journal["state"] == "complete":
      _teardown_validation(adapter, "journal-validation", "journal",
          lambda: None if all(entry.get("state") == "absent" for entry in entries)
          else (_ for _ in ()).throw(ValueError()))
      _verify_host_serve_dependency(intent, adapter)
      return True
    network_subnet_cidr = None
    network_entries = [item for item in entries if item.get("kind") == "network"]
    if len(network_entries) == 1 and network_entries[0].get("state") != "absent":
      network_id = network_entries[0].get("resource_id")
      if type(network_id) is str and network_id:
        network_readback = _teardown_step(adapter, "network-readback", "network",
            lambda: adapter.read_network(network_id))
        network_subnet_cidr = _teardown_validation(adapter, "resource-validation", "network",
            lambda: _network_subnet_cidr(network_readback, network_id, run_id))
    preflight = []
    for entry in entries:
      if entry.get("owner_run_id") != run_id:
        raise ValueError
      state = entry.get("state")
      if state not in ("planned", "creating", "uncertain", "created", "verified",
                       "removing", "absent"):
        raise ValueError
      if state == "absent":
        spec = {}
        observed = None
      else:
        kind = entry.get("kind")
        spec = _teardown_validation(adapter, "resource-spec", kind,
            lambda: _journal_expected_spec(entry, journal, intent, run_id,
                                           network_subnet_cidr=network_subnet_cidr))
        if kind == "temporary-admin-account":
          observed = {"deferred_read": True}
        else:
          observed = _teardown_step(adapter, "resource-readback", kind,
              lambda: _read_journal_resource(adapter, entry, run_id, journal))
      if state == "absent" and observed is not None:
        _teardown_reject(adapter, "resource-validation", entry["kind"], "invalid-response")
      resource_id = (None if observed == {"deferred_read": True} else
                     _teardown_validation(adapter, "resource-validation", entry["kind"],
                         lambda: _validate_journal_observation(entry, observed, spec, run_id)))
      preflight.append((entry, spec, resource_id, observed))

    admin_records = [item for item in preflight
                     if item[0]["kind"] == "temporary-admin-account"]
    if admin_records:
      if len(admin_records) != 1:
        raise ValueError
      admin_item = admin_records[0]
      if admin_item[3] == {"deferred_read": True}:
        keycloak_records = [item for item in preflight
                            if item[0]["kind"] == "keycloak-container"]
        volume_records = [item for item in preflight
                          if item[0]["kind"] == "keycloak-data-volume"]
        if len(keycloak_records) != 1 or len(volume_records) != 1:
          raise ValueError
        # Both service-account credentials are stored in the same owned Keycloak
        # data volume. Removing one account invalidates its token, so an Admin REST
        # readback cannot safely prove cleanup of both accounts. Defer the logical
        # account's absent state until the exact backing volume is removed/read back.
        admin_item = (admin_item[0], admin_item[1], None,
                      {"deferred_to_data_volume": True})
        preflight[preflight.index(admin_records[0])] = admin_item

    transitioning = copy.deepcopy(journal)
    transitioning["state"] = "tearing-down"
    journal = _teardown_step(adapter, "journal-transition-write", "journal",
        lambda: issue74_attempt_journal.persist_journal(
            transitioning, run_id, raw, adapter), category="journal-write-failed")
    order = {"temporary-admin-account": 0, "podman-secret": 1,
             "caddy-container": 2, "caddy-config": 3, "tls-material-mount": 4,
             "rp-container": 5, "keycloak-container": 6,
             "keycloak-data-volume": 7, "network": 8, "derived-config": 9}
    for entry, spec, resource_id, observed in sorted(
        preflight, key=lambda item: (
            8 if (item[0]["kind"] == "temporary-admin-account"
                  and item[3] == {"deferred_to_data_volume": True})
            else order[item[0]["kind"]])):
      current = next(item for item in journal["resources"]
                     if (item["kind"], item.get("locator") or item.get("resource_id"))
                     == (entry["kind"], entry.get("locator") or entry.get("resource_id")))
      if observed is None:
        if current["state"] != "absent":
          journal = _teardown_step(adapter, "journal-progress-write", current["kind"],
              lambda: issue74_attempt_journal.record_resource_progress(
                  journal, raw, adapter, current, state="absent"),
              category="journal-write-failed")
        continue
      if observed == {"deferred_to_data_volume": True}:
        volume_entries = [item for item in journal["resources"]
                          if item["kind"] == "keycloak-data-volume"]
        if len(volume_entries) != 1:
          _teardown_reject(adapter, "resource-validation", "temporary-admin-account",
                           "invalid-response")
        volume_id = volume_entries[0].get("resource_id") or volume_entries[0].get("locator")
        volume_observed = _teardown_step(adapter, "resource-readback", "keycloak-data-volume",
            lambda: adapter.read_exact_resource("keycloak-data-volume", volume_id))
        if volume_observed is not None:
          _teardown_reject(adapter, "resource-validation", "temporary-admin-account",
                           "invalid-response")
        journal = _teardown_step(adapter, "journal-progress-write", "temporary-admin-account",
            lambda: issue74_attempt_journal.record_resource_progress(
                journal, raw, adapter, current, state="absent"),
            category="journal-write-failed")
        continue
      if resource_id is None:
        _teardown_reject(adapter, "resource-validation", current["kind"], "invalid-response")
      kind = current["kind"]
      removing = {**current, "resource_id": resource_id}
      journal = _teardown_step(adapter, "journal-progress-write", kind,
          lambda: issue74_attempt_journal.record_resource_progress(
              journal, raw, adapter, removing, state="removing"),
          category="journal-write-failed")
      if kind in ("derived-config", "caddy-config"):
        _teardown_step(adapter, "resource-removal", kind,
            lambda: adapter.remove_derived_config(current["path"], current["config_sha256"]))
        absent = _teardown_step(adapter, "resource-absence-readback", kind,
            lambda: adapter.derived_config_absent(current["path"]))
      elif kind == "tls-material-mount":
        absent = _teardown_step(adapter, "resource-absence-readback", kind,
            lambda: _read_journal_resource(adapter, current, run_id, journal) is None)
      elif kind == "podman-secret":
        _teardown_step(adapter, "resource-removal", kind, adapter.remove_bootstrap_secret)
        absent = _teardown_step(adapter, "resource-absence-readback", kind,
            lambda: adapter.read_bootstrap_secret(current["locator"]) is None)
      elif kind == "temporary-admin-account":
        absence = _teardown_step(adapter, "resource-removal", kind,
            lambda: adapter.remove_temporary_admin_account(current["locator"], resource_id))
        absent = absence == {"admin_absent": True, "realm_absent": True,
                             "verifier_absent": True}
      else:
        _teardown_step(adapter, "resource-removal", kind,
            lambda: adapter.remove_exact_resource(kind, resource_id))
        absent = _teardown_step(adapter, "resource-absence-readback", kind,
            lambda: adapter.read_exact_resource(kind, resource_id) is None)
      if absent is not True:
        _teardown_reject(adapter, "resource-absence-readback", kind, "absence-unverified")
      journal = _teardown_step(adapter, "journal-progress-write", kind,
          lambda: issue74_attempt_journal.record_resource_progress(
              journal, raw, adapter, removing, state="absent"),
          category="journal-write-failed")

    completed = copy.deepcopy(journal)
    completed["state"] = "complete"
    journal = _teardown_step(adapter, "journal-completion-write", "journal",
        lambda: issue74_attempt_journal.persist_journal(completed, run_id, raw, adapter),
        category="journal-write-failed")
    def validate_completed_journal():
      if any(item["state"] != "absent" for item in journal["resources"]):
        raise ValueError
    _teardown_validation(adapter, "journal-validation", "journal",
                         validate_completed_journal)
    directory_absent = _teardown_step(adapter, "private-directory-absence-readback",
        "private-directory", lambda: adapter.private_directory_absent(run_id, root))
    if directory_absent is not True:
      _teardown_step(adapter, "private-directory-remove", "private-directory",
          lambda: adapter.remove_private_directory(run_id, root))
    if _teardown_step(adapter, "private-directory-absence-readback", "private-directory",
        lambda: adapter.private_directory_absent(run_id, root)) is not True:
      _teardown_reject(adapter, "private-directory-absence-readback", "private-directory",
                       "absence-unverified")
    _verify_host_serve_dependency(intent, adapter)
    return True
  except Exception:
    raise LifecycleRejected(_teardown_diagnostic_message(adapter)) from None


def teardown(intent, deploy_plan, run_id, root, adapter=None, record=None, intent_raw=None):
  """Preflight every recorded exact resource before any ordered deletion."""
  try:
    _reject_unsupported_v6(intent, "teardown")
    _validate_inputs(intent, deploy_plan, run_id, root, adapter, "teardown", intent_raw)
    assert adapter is not None
    raw = _intent_bytes(intent, intent_raw)
    if type(record) is not dict or not _record_valid(record, run_id, raw) or record["schema_version"] != 2:
      raise ValueError
    reader = getattr(adapter, "read_ownership_record", None)
    if not callable(reader) or reader(run_id) != record:
      raise ValueError
    journal_reader = getattr(adapter, "read_attempt_journal", None)
    if callable(journal_reader) and journal_reader(run_id) is not None:
      return teardown_from_journal(intent, deploy_plan, run_id, root, adapter)
    resources = record["resources"]
    managed_kinds = {"network", "keycloak-data-volume", "keycloak-container", "rp-container"}
    present = {}
    for item in resources:
      if item["kind"] not in managed_kinds:
        continue
      actual = adapter.read_exact_resource(item["kind"], item["resource_id"])
      if actual is None:
        present[(item["kind"], item["resource_id"])] = False
        continue
      actual_id = (actual.get("name") if item["kind"] == "keycloak-data-volume"
                   else actual.get("id", actual.get("resource_id")))
      if type(actual) is not dict or actual_id != item["resource_id"]:
        raise ValueError
      observed_labels = actual.get("labels")
      actual_owner = actual.get("owner_run_id")
      if actual_owner is None and type(observed_labels) is dict:
        actual_owner = observed_labels.get("io.decent.lifecycle.run-id")
      if actual_owner != run_id:
        raise ValueError
      if item.get("image_id") is not None and actual.get("image_id") != item["image_id"]:
        raise ValueError
      if item.get("network_id") is not None and actual.get("network_id") != item["network_id"]:
        raise ValueError
      if item["kind"] == "network":
        if actual != {"id": item["resource_id"], "name": f"issue74-{run_id}",
                      "labels": {"io.decent.lifecycle.run-id": run_id}, "private": True}:
          raise ValueError
      elif item["kind"] == "keycloak-data-volume":
        if actual != {"name": item["resource_id"],
                      "labels": {"io.decent.lifecycle.run-id": run_id},
                      "owner_run_id": run_id, "private": True}:
          raise ValueError
      else:
        role = "keycloak" if item["kind"] == "keycloak-container" else "rp"
        port, internal = (18080, 8080) if role == "keycloak" else (18081, 8081)
        expected_container = {"id": item["resource_id"], "role": role,
            "name": f"issue74-{role}-{run_id}",
            "labels": {"io.decent.lifecycle.run-id": run_id},
            "image_id": item["image_id"], "network_id": item["network_id"],
            "aliases": [role], "private_network": True,
            "host_address": intent["target"]["ip_address"], "host_port": port,
            "container_port": internal, "admin_host_port": None,
            "data_volume": item.get("data_volume")}
        if (type(actual.get("running")) is not bool
            or any(actual.get(key) != value for key, value in expected_container.items())):
          raise ValueError
      present[(item["kind"], item["resource_id"])] = True
    configs_present = {}
    for config in record["derived_configs"]:
      observed = adapter.read_staged_config(config["path"])
      if observed is None:
        configs_present[config["path"]] = False
      elif (type(observed) is not dict or type(observed.get("bytes")) is not bytes
            or hashlib.sha256(observed["bytes"]).hexdigest() != config["sha256"]
            or observed.get("mode") != config["file_mode"]
            or observed.get("directory_mode") != config["directory_mode"]):
        raise ValueError
      else:
        configs_present[config["path"]] = True
    admin_client_id = "keycloakctl-bootstrap-admin-" + run_id
    admin_item = next(item for item in resources if item["kind"] == "temporary-admin-account")
    admin_observed = adapter.read_temporary_admin_account(admin_client_id)
    if (admin_observed is not None
        and (type(admin_observed) is not dict
             or admin_observed.get("user_id") != admin_item["resource_id"])):
      raise ValueError
    secret_item = next(item for item in resources if item["kind"] == "podman-secret")
    secret_name = bootstrap_secret_name(run_id)
    secret_observed = adapter.read_bootstrap_secret(secret_name)
    if secret_observed not in (None, {"name": secret_name, "owner_run_id": run_id,
                                      "purpose": "bootstrap-admin"}):
      raise ValueError
    directory_absent = adapter.private_directory_absent(run_id, root)
    if type(directory_absent) is not bool:
      raise ValueError
    if directory_absent and any(configs_present.values()):
      raise ValueError
    # The run-private database volume is the deletion unit for Keycloak data;
    # realms, clients, and verifier state are never individually mutated here.
    if admin_observed is not None:
      absence = adapter.remove_temporary_admin_account(admin_client_id, admin_item["resource_id"])
      if absence != {"admin_absent": True, "realm_absent": True,
                     "verifier_absent": True}:
        raise ValueError
    if secret_observed is not None:
      adapter.remove_bootstrap_secret()
      if adapter.read_bootstrap_secret(secret_name) is not None:
        raise ValueError
    order = {"rp-container": 0, "keycloak-container": 1,
             "keycloak-data-volume": 2, "network": 3}
    resources_ordered = sorted((item for item in resources if item["kind"] in order),
                               key=lambda item: order[item["kind"]])
    for item in resources_ordered:
      key = (item["kind"], item["resource_id"])
      if not present[key]:
        continue
      adapter.remove_exact_resource(item["kind"], item["resource_id"])
      if adapter.read_exact_resource(item["kind"], item["resource_id"]) is not None:
        raise ValueError
    for config in record["derived_configs"]:
      if not configs_present[config["path"]]:
        continue
      adapter.remove_derived_config(config["path"], config["sha256"])
      if adapter.derived_config_absent(config["path"]) is not True:
        raise ValueError
    for item in resources:
      if item["kind"] in managed_kinds and adapter.read_exact_resource(
          item["kind"], item["resource_id"]) is not None:
        raise ValueError
    if not directory_absent:
      adapter.remove_private_directory(run_id, root)
    if adapter.private_directory_absent(run_id, root) is not True:
      raise ValueError
    return True
  except Exception:
    raise LifecycleRejected("target teardown unresolved; preserve remaining resources and evidence") from None
