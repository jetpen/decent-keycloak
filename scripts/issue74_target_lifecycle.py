"""Run-scoped target lifecycle coordinator, driven through an adapter boundary."""
from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path

from scripts import issue74_attempt_journal
from scripts import issue74_deployment_record

RUN_RE = re.compile(r"[0-9a-f]{32}\Z")
IMAGE_RE = re.compile(r"sha256:[0-9a-f]{64}\Z")
SECRET_NAME = "issue74-bootstrap-admin"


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


def _validate_inputs(intent, plan, run_id, root, adapter, operation):
  if adapter is None:
    raise ValueError
  if type(intent) is not dict or type(plan) is not dict or type(run_id) is not str or RUN_RE.fullmatch(run_id) is None:
    raise ValueError
  if intent.get("schema_version") != 5 or type(intent.get("schema_version")) is not int:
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
  if plan.get("intent_sha256") != hashlib.sha256(_canonical_intent(intent)).hexdigest():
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
  return {
    "document_type": "keycloakctl-local-deployment-resources",
    "schema_version": 2,
    "run_id": run_id,
    "intent_sha256": plan["intent_sha256"],
    "helper_jar_sha256": intent["helper_jar_sha256"],
    "config_sources": [],
    "derived_configs": [],
    "pre_create_locators": [],
    "resources": [],
  }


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


def _record_valid(record, run_id, intent_raw):
  return issue74_deployment_record.validate_record(record, run_id, intent_raw)


def deploy(intent, deploy_plan, run_id, root, adapter=None):
  """Create and verify only the run-private network and two exact containers."""
  try:
    _validate_inputs(intent, deploy_plan, run_id, root, adapter, "deploy")
    assert adapter is not None
    raw = _canonical_intent(intent)
    journal = issue74_attempt_journal.new_journal(intent, deploy_plan, run_id, "deploy")
    journal = issue74_attempt_journal.persist_journal(journal, run_id, raw, adapter)
    provider = intent["provider_image_id"]
    rp_image = intent["rp_fixture_image_id"]
    if IMAGE_RE.fullmatch(provider) is None or IMAGE_RE.fullmatch(rp_image) is None:
      raise ValueError
    # Presence checks are deliberately read-only: this coordinator never pulls.
    if not adapter.image_present(provider) or not adapter.image_present(rp_image):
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
    expected_network = {"id": network_id, **net_spec}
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
    containers = []
    for role, image_id, alias, host_port, internal_port in (
        ("keycloak", provider, "keycloak", 18080, 8080),
        ("rp", rp_image, "rp", 18081, 8081)):
      spec = {"role": role, "name": f"issue74-{role}-{run_id}", "labels": labels,
              "image_id": image_id, "network_id": network_id, "aliases": [alias],
              "private_network": True, "host_address": ip, "host_port": host_port,
              "container_port": internal_port, "admin_host_port": None,
              "data_volume": volume_id if role == "keycloak" else None}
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
    secret_spec = {"name": SECRET_NAME, "owner_run_id": run_id,
                   "purpose": "bootstrap-admin"}
    secret_entry = {"kind": "podman-secret", "owner_run_id": run_id,
        "locator": SECRET_NAME,
        "spec_sha256": hashlib.sha256(json.dumps(
            secret_spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
        "secret_name": SECRET_NAME, "state": "planned"}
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
    admin = adapter.bootstrap_admin(data_volume=volume_id)
    if (type(admin) is not dict or admin.get("admin_id") != admin_client_id
        or admin.get("secret_name") != SECRET_NAME):
      raise ValueError
    secret_observed = adapter.read_bootstrap_secret(SECRET_NAME)
    if secret_observed != secret_spec:
      raise ValueError
    journal = issue74_attempt_journal.record_resource_progress(
        journal, raw, adapter, {**secret_entry, "resource_id": SECRET_NAME},
        state="verified")
    keycloak_id = next(item["resource_id"] for item in resources
                       if item["kind"] == "keycloak-container")
    running_keycloak = adapter.start_container(keycloak_id)
    if (type(running_keycloak) is not dict or running_keycloak.get("id") != keycloak_id
        or running_keycloak.get("running") is not True
        or running_keycloak.get("role") != "keycloak"):
      raise ValueError
    admin_observed = adapter.read_temporary_admin_account(admin_client_id)
    if (type(admin_observed) is not dict
        or admin_observed.get("client_id") != admin_client_id
        or type(admin_observed.get("client_resource_id")) is not str
        or not admin_observed["client_resource_id"]
        or type(admin_observed.get("user_id")) is not str
        or not admin_observed["user_id"]):
      raise ValueError
    journal = issue74_attempt_journal.record_resource_progress(
        journal, raw, adapter,
        {**admin_entry, "resource_id": admin_observed["user_id"]},
        state="verified")
    rp_id = next(item["resource_id"] for item in resources
                 if item["kind"] == "rp-container")
    running_rp = adapter.start_container(rp_id)
    if (type(running_rp) is not dict or running_rp.get("id") != rp_id
        or running_rp.get("running") is not True or running_rp.get("role") != "rp"):
      raise ValueError
    containers = [adapter.read_container(item["id"]) for item in containers]
    if any(item.get("running") is not True for item in containers):
      raise ValueError
    resources.extend((_resource("published-endpoint", "public-keycloak", run_id,
                                address=ip, port=18080),
                      _resource("published-endpoint", "public-rp", run_id,
                                address=ip, port=18081)))
    record = _v2_base(intent, deploy_plan, run_id)
    record["resources"] = resources
    # V2 has no representation for a deploy-only partial ownership state. Keep
    # this exact readback in the returned coordinator state; do not invent a
    # second wire format or falsely validate it as a complete v2 record.
    return {"network_id": network_id, "containers": containers,
            "record": record, "journal": journal,
            "intent_sha256": deploy_plan["intent_sha256"]}
  except Exception:
    raise LifecycleRejected("target deploy unresolved; retain resources for authorized teardown") from None


def _verify_deployed_state(intent, run_id, deployed, adapter):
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
  if adapter.read_network(network_id) != {"id": network_id, **network_spec}:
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


def deployed_from_journal(intent, deploy_plan, run_id, raw, adapter):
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


def configure(intent, deploy_plan, run_id, root, adapter=None, deployed=None):
  """Stage derived configs from exact owner-baseline-bound artifact bytes.

  The adapter supplies each expected artifact digest from the verified owner
  baseline; this coordinator compares the returned bytes before staging them.
  """
  try:
    _validate_inputs(intent, deploy_plan, run_id, root, adapter, "configure")
    assert adapter is not None
    if type(deployed) is not dict or type(deployed.get("record")) is not dict:
      raise ValueError
    raw = _canonical_intent(intent)
    record = json.loads(json.dumps(deployed["record"]))
    if (record.get("schema_version") != 2 or record.get("run_id") != run_id
        or record.get("intent_sha256") != hashlib.sha256(raw).hexdigest()
        or record.get("helper_jar_sha256") != intent.get("helper_jar_sha256")
        or {item.get("kind") for item in record.get("resources", [])}
           < {"network", "keycloak-container", "rp-container", "published-endpoint"}):
      raise ValueError
    _verify_deployed_state(intent, run_id, deployed, adapter)
    journal = issue74_attempt_journal.load_journal(run_id, raw, adapter)
    sources = {}
    derived = {}
    derived_bytes = {}
    for name, kind in (("realm-source", "realm-marker-config"),
                       ("client-source", "client-marker-config")):
      # The digest comes from the owner-baseline binding, not from these bytes.
      source = adapter.owner_artifact_bytes(name, root, run_id)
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
      staged = adapter.stage_config(kind, data, 0o600, 0o700)
      if staged != expected:
        raise ValueError
      readback = adapter.read_staged_config(path_name)
      if readback != {"bytes": data, "mode": 0o600, "directory_mode": 0o700}:
        raise ValueError
      journal = issue74_attempt_journal.record_resource_progress(
          journal, raw, adapter,
          {**config_entry, "resource_id": kind}, state="verified")
      derived[kind] = {"kind": kind, "sha256": expected["sha256"],
                       "path": path_name, "file_mode": 0o600, "directory_mode": 0o700}
      derived_bytes[kind] = data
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
    record["resources"].append(_resource("podman-secret", SECRET_NAME, run_id,
                                         secret_name=SECRET_NAME))
    _persist_record(record, run_id, raw, adapter)
    return {"record": record}
  except Exception:
    raise LifecycleRejected("target configure unresolved; retain resources for authorized teardown") from None


def _journal_expected_spec(entry, journal, intent, run_id):
  kind = entry.get("kind")
  labels = {"io.decent.lifecycle.run-id": run_id}
  if kind == "network":
    spec = {"name": f"issue74-{run_id}", "labels": labels, "private": True}
  elif kind == "keycloak-data-volume":
    spec = {"name": f"issue74-keycloak-data-{run_id}",
            "labels": labels, "private": True}
  elif kind in ("keycloak-container", "rp-container"):
    role = "keycloak" if kind == "keycloak-container" else "rp"
    network = next((item for item in journal["resources"]
                    if item["kind"] == "network"), None)
    volume = next((item for item in journal["resources"]
                   if item["kind"] == "keycloak-data-volume"), None)
    network_id = entry.get("network_id")
    if (type(network_id) is not str or not network_id or network is None
        or network.get("resource_id") != network_id):
      raise ValueError
    image_id = intent["provider_image_id"] if role == "keycloak" else intent["rp_fixture_image_id"]
    data_volume = volume.get("resource_id") if role == "keycloak" and volume else None
    if role == "keycloak" and (
        type(data_volume) is not str or volume.get("resource_id") != data_volume):
      raise ValueError
    spec = {"role": role, "name": f"issue74-{role}-{run_id}",
        "labels": labels, "image_id": image_id, "network_id": network_id,
        "aliases": [role], "private_network": True,
        "host_address": intent["target"]["ip_address"],
        "host_port": 18080 if role == "keycloak" else 18081,
        "container_port": 8080 if role == "keycloak" else 8081,
        "admin_host_port": None, "data_volume": data_volume}
  elif kind == "podman-secret":
    spec = {"name": SECRET_NAME, "owner_run_id": run_id,
            "purpose": "bootstrap-admin"}
  elif kind == "temporary-admin-account":
    client_id = "keycloakctl-bootstrap-admin-" + run_id
    spec = {"client_id": client_id, "purpose": "bootstrap-admin"}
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


def _read_journal_resource(adapter, entry, run_id):
  kind = entry["kind"]
  if kind == "derived-config":
    observed = adapter.read_staged_config(entry["path"])
    if observed is None:
      return None
    if (type(observed) is not dict or type(observed.get("bytes")) is not bytes
        or hashlib.sha256(observed["bytes"]).hexdigest() != entry["config_sha256"]
        or observed.get("mode") != 0o600 or observed.get("directory_mode") != 0o700):
      raise ValueError
    return observed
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
  if kind == "derived-config":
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


def teardown_from_journal(intent, deploy_plan, run_id, root, adapter=None):
  """Recover and tear down only exact resources proven by the durable journal."""
  try:
    _validate_inputs(intent, deploy_plan, run_id, root, adapter, "teardown")
    raw = _canonical_intent(intent)
    journal = issue74_attempt_journal.load_journal(run_id, raw, adapter)
    plan_digest = hashlib.sha256(json.dumps(
        deploy_plan, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if (journal.get("plan_sha256") != plan_digest
        or journal.get("operation") not in ("deploy", "configure")
        or journal.get("state") not in ("deploying", "configuring", "teardown-required",
                                         "tearing-down", "complete")):
      raise ValueError
    entries = list(journal["resources"])
    if journal["state"] == "complete":
      if any(entry.get("state") != "absent" for entry in entries):
        raise ValueError
      return True
    preflight = []
    for entry in entries:
      if entry.get("owner_run_id") != run_id:
        raise ValueError
      state = entry.get("state")
      if state not in ("planned", "creating", "uncertain", "created", "verified",
                       "removing", "absent"):
        raise ValueError
      spec = _journal_expected_spec(entry, journal, intent, run_id)
      if journal["state"] == "complete" and state != "absent":
        raise ValueError
      if state == "absent" and entry["kind"] == "temporary-admin-account":
        observed = None
      else:
        observed = _read_journal_resource(adapter, entry, run_id)
      if state == "absent" and observed is not None:
        raise ValueError
      resource_id = _validate_journal_observation(entry, observed, spec, run_id)
      preflight.append((entry, spec, resource_id, observed))

    transitioning = copy.deepcopy(journal)
    transitioning["state"] = "tearing-down"
    journal = issue74_attempt_journal.persist_journal(
        transitioning, run_id, raw, adapter)
    order = {"temporary-admin-account": 0, "podman-secret": 1,
             "rp-container": 2, "keycloak-container": 3,
             "keycloak-data-volume": 4, "network": 5, "derived-config": 6}
    for entry, spec, resource_id, observed in sorted(
        preflight, key=lambda item: order[item[0]["kind"]]):
      current = next(item for item in journal["resources"]
                     if (item["kind"], item.get("locator") or item.get("resource_id"))
                     == (entry["kind"], entry.get("locator") or entry.get("resource_id")))
      if observed is None:
        if current["state"] != "absent":
          journal = issue74_attempt_journal.record_resource_progress(
              journal, raw, adapter, current, state="absent")
        continue
      if resource_id is None:
        raise ValueError
      removing = {**current, "resource_id": resource_id}
      journal = issue74_attempt_journal.record_resource_progress(
          journal, raw, adapter, removing, state="removing")
      kind = current["kind"]
      if kind == "derived-config":
        adapter.remove_derived_config(current["path"], current["config_sha256"])
        absent = adapter.derived_config_absent(current["path"])
      elif kind == "podman-secret":
        adapter.remove_bootstrap_secret()
        absent = adapter.read_bootstrap_secret(current["locator"]) is None
      elif kind == "temporary-admin-account":
        absence = adapter.remove_temporary_admin_account(current["locator"], resource_id)
        absent = absence == {"admin_absent": True, "realm_absent": True,
                             "verifier_absent": True}
      else:
        adapter.remove_exact_resource(kind, resource_id)
        absent = adapter.read_exact_resource(kind, resource_id) is None
      if absent is not True:
        raise ValueError
      journal = issue74_attempt_journal.record_resource_progress(
          journal, raw, adapter, removing, state="absent")

    if adapter.private_directory_absent(run_id, root) is not True:
      adapter.remove_private_directory(run_id, root)
    if adapter.private_directory_absent(run_id, root) is not True:
      raise ValueError
    completed = copy.deepcopy(journal)
    completed["state"] = "complete"
    journal = issue74_attempt_journal.persist_journal(completed, run_id, raw, adapter)
    if any(item["state"] != "absent" for item in journal["resources"]):
      raise ValueError
    return True
  except Exception:
    raise LifecycleRejected("target teardown unresolved; preserve remaining resources and evidence") from None


def teardown(intent, deploy_plan, run_id, root, adapter=None, record=None):
  """Preflight every recorded exact resource before any ordered deletion."""
  try:
    _validate_inputs(intent, deploy_plan, run_id, root, adapter, "teardown")
    assert adapter is not None
    raw = _canonical_intent(intent)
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
    secret_observed = adapter.read_bootstrap_secret(SECRET_NAME)
    if secret_observed not in (None, {"name": SECRET_NAME, "owner_run_id": run_id,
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
      if adapter.read_bootstrap_secret(SECRET_NAME) is not None:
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
