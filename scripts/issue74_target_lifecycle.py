"""Offline target lifecycle coordinator; no production/live adapter exists."""
from __future__ import annotations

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


def _derive_config(source: bytes, run_id: str) -> bytes:
  """Add the ownership marker to a derived JSON document, never the source."""
  value = json.loads(source.decode("utf-8"))
  if type(value) is not dict:
    raise ValueError
  value["io.decent.lifecycle.run-id"] = run_id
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
    containers = []
    for role, image_id, alias, host_port, internal_port in (
        ("keycloak", provider, "keycloak", 18080, 8080),
        ("rp", rp_image, "rp", 18081, 8081)):
      spec = {"role": role, "name": f"issue74-{role}-{run_id}", "labels": labels,
              "image_id": image_id, "network_id": network_id, "aliases": [alias],
              "private_network": True, "host_address": ip, "host_port": host_port,
              "container_port": internal_port, "admin_host_port": None}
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
      expected = {**spec, "id": resource_id}
      if observed != expected:
        raise ValueError
      journal_entry = {**journal_entry, "resource_id": resource_id}
      journal = issue74_attempt_journal.record_resource_progress(
          journal, raw, adapter, journal_entry, state="created")
      journal = issue74_attempt_journal.record_resource_progress(
          journal, raw, adapter, journal_entry, state="verified")
      containers.append(observed)
      resources.append(_resource(kind, resource_id, run_id, image_id=image_id,
                                 network_id=network_id, container_id=resource_id))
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
             for kind in ("network", "keycloak-container", "rp-container",
                          "published-endpoint")}
  if (len(resources) != 5 or len(by_kind["network"]) != 1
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
  expected_record_resources = [_resource("network", network_id, run_id)]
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
            "container_port": internal_port, "admin_host_port": None}
    expected = {**spec, "id": container_id}
    if adapter.read_container(container_id) != expected:
      raise ValueError
    expected_containers.append(expected)
    expected_record_resources.append(_resource(kind, container_id, run_id,
        image_id=image_id, network_id=network_id, container_id=container_id))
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
             for kind in ("network", "keycloak-container", "rp-container")}
  if any(len(by_kind[kind]) != 1 or by_kind[kind][0]["state"] != "verified"
         or not by_kind[kind][0].get("resource_id")
         for kind in by_kind):
    raise ValueError
  network_id = by_kind["network"][0]["resource_id"]
  ip = intent["target"]["ip_address"]
  resources = [_resource("network", network_id, run_id)]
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
        "admin_host_port": None}
    observed = adapter.read_container(resource_id)
    if observed != {**spec, "id": resource_id}:
      raise ValueError
    containers.append(observed)
    resources.append(_resource(kind, resource_id, run_id, image_id=image_id,
                               network_id=network_id, container_id=resource_id))
  resources.extend((_resource("published-endpoint", "public-keycloak", run_id,
                              address=ip, port=18080),
                    _resource("published-endpoint", "public-rp", run_id,
                              address=ip, port=18081)))
  deployed = {"network_id": network_id, "containers": containers,
              "record": _v2_base(intent, deploy_plan, run_id), "journal": journal,
              "intent_sha256": deploy_plan["intent_sha256"]}
  deployed["record"]["resources"] = resources
  _verify_deployed_state(intent, run_id, deployed, adapter)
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
    sources = {}
    derived = {}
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
      data = _derive_config(source, run_id)
      path_name = f"$HOME/.local/state/keycloakctl/runs/{run_id}/{kind}.json"
      expected = {"path": path_name, "sha256": hashlib.sha256(data).hexdigest(),
                  "file_mode": 0o600, "directory_mode": 0o700}
      staged = adapter.stage_config(kind, data, 0o600, 0o700)
      if staged != expected:
        raise ValueError
      readback = adapter.read_staged_config(path_name)
      if readback != {"bytes": data, "mode": 0o600, "directory_mode": 0o700}:
        raise ValueError
      derived[kind] = {"kind": kind, "sha256": expected["sha256"],
                       "path": path_name, "file_mode": 0o600, "directory_mode": 0o700}
    secret = adapter.generate_bootstrap_secret()
    if type(secret) is not str or not secret:
      raise ValueError
    secret_result = adapter.create_secret(SECRET_NAME, secret)
    if secret_result != {"name": SECRET_NAME, "owner_run_id": run_id}:
      raise ValueError
    secret_path = f"$HOME/.local/state/keycloakctl/runs/{run_id}/bootstrap-admin.secret"
    secret_file = adapter.stage_secret_file(secret_path, secret, 0o600, 0o700)
    if secret_file != {"path": secret_path, "file_mode": 0o600, "directory_mode": 0o700}:
      raise ValueError
    admin = adapter.bootstrap_admin(SECRET_NAME, root, run_id)
    if (type(admin) is not dict or type(admin.get("admin_id")) is not str
        or not admin["admin_id"] or admin.get("secret_name") != SECRET_NAME):
      raise ValueError
    admin_readback = adapter.read_exact_resource("temporary-admin-account", admin["admin_id"])
    if (type(admin_readback) is not dict
        or admin_readback.get("id", admin_readback.get("resource_id")) != admin["admin_id"]
        or admin_readback.get("owner_run_id") != run_id):
      raise ValueError
    locators = []
    server_resources = []
    for kind, src_name, config_kind, prefix in (
        ("realm", "realm-source", "realm-marker-config", "r"),
        ("client", "client-source", "client-marker-config", "c")):
      locator = {"kind": kind, "name": f"{prefix}-{run_id}", "marker": run_id,
                 "source_sha256": sources[src_name]["sha256"],
                 "config_sha256": derived[config_kind]["sha256"]}
      adapter.write_pre_create_locator(locator)
      if adapter.read_pre_create_locator(kind) != locator:
        raise ValueError
      server_id = adapter.create_server_resource(kind, locator, derived[config_kind]["path"], SECRET_NAME)
      # If create outcome or identifier readback is uncertain, don't repeat it.
      observed = adapter.read_server_resource(kind, locator)
      if (type(server_id) is not str or not server_id or type(observed) is not dict
          or observed.get("id") != server_id or server_id == locator["name"]
          or observed.get("name") != locator["name"] or observed.get("marker") != run_id
          or observed.get("config_sha256") != locator["config_sha256"]):
        raise ValueError
      locators.append(locator)
      server_resources.append(_resource(kind, server_id, run_id))
    record["config_sources"] = list(sources.values())
    record["derived_configs"] = list(derived.values())
    record["pre_create_locators"] = locators
    record["resources"].extend(server_resources)
    record["resources"].append(_resource("temporary-admin-account", admin["admin_id"], run_id))
    record["resources"].append(_resource("podman-secret", SECRET_NAME, run_id,
                                         secret_name=SECRET_NAME))
    secret_path = f"$HOME/.local/state/keycloakctl/runs/{run_id}/bootstrap-admin.secret"
    record["resources"].append(_resource("temporary-secret-file", secret_path, run_id,
                                         path=secret_path, file_mode=0o600, directory_mode=0o700))
    _persist_record(record, run_id, raw, adapter)
    return {"record": record}
  except Exception:
    raise LifecycleRejected("target configure unresolved; retain resources for authorized teardown") from None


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
    resources = record["resources"]
    present = {}
    for item in resources:
      actual = adapter.read_exact_resource(item["kind"], item["resource_id"])
      if actual is None:
        present[(item["kind"], item["resource_id"])] = False
        continue
      if type(actual) is not dict or actual.get("id", actual.get("resource_id")) != item["resource_id"]:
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
      elif item["kind"] in ("keycloak-container", "rp-container"):
        role = "keycloak" if item["kind"] == "keycloak-container" else "rp"
        port, internal = (18080, 8080) if role == "keycloak" else (18081, 8081)
        expected_container = {"id": item["resource_id"], "role": role,
            "name": f"issue74-{role}-{run_id}",
            "labels": {"io.decent.lifecycle.run-id": run_id},
            "image_id": item["image_id"], "network_id": item["network_id"],
            "aliases": [role], "private_network": True,
            "host_address": intent["target"]["ip_address"], "host_port": port,
            "container_port": internal, "admin_host_port": None}
        if actual != expected_container:
          raise ValueError
      elif item["kind"] in ("realm", "client"):
        locator = next((entry for entry in record["pre_create_locators"]
                        if entry["kind"] == item["kind"]), None)
        if (locator is None or actual.get("name") != locator["name"]
            or actual.get("marker") != run_id
            or actual.get("config_sha256") != locator["config_sha256"]):
          raise ValueError
      elif item["kind"] == "podman-secret":
        if item.get("secret_name") != SECRET_NAME or item["resource_id"] != SECRET_NAME:
          raise ValueError
      elif item["kind"] == "temporary-secret-file":
        if (actual.get("path") != item.get("path")
            or actual.get("file_mode") != item.get("file_mode")
            or actual.get("directory_mode") != item.get("directory_mode")):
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
    directory_absent = adapter.private_directory_absent(run_id, root)
    if type(directory_absent) is not bool:
      raise ValueError
    if directory_absent and (any(configs_present.values())
        or any(item["kind"] == "temporary-secret-file"
               and present[(item["kind"], item["resource_id"])] for item in resources)):
      raise ValueError
    # Remove remote resources first; preserve staged files and credentials until
    # exact absence of every realm/client/account/container/network is read back.
    order = {"realm": 0, "client": 1, "temporary-admin-account": 2,
             "rp-container": 3, "keycloak-container": 4, "network": 5}
    resources_ordered = sorted((item for item in resources if item["kind"] in order),
                               key=lambda item: order[item["kind"]])
    for item in resources_ordered:
      key = (item["kind"], item["resource_id"])
      if not present[key]:
        continue
      if item["kind"] == "temporary-admin-account":
        adapter.remove_exact_resource(item["kind"], item["resource_id"])
        if adapter.admin_absent(item["resource_id"]) is not True:
          raise ValueError
      else:
        adapter.remove_exact_resource(item["kind"], item["resource_id"])
    for item in resources:
      if item["kind"] in ("podman-secret", "temporary-secret-file"):
        continue
      if adapter.read_exact_resource(item["kind"], item["resource_id"]) is not None:
        raise ValueError
    for config in record["derived_configs"]:
      if not configs_present[config["path"]]:
        continue
      adapter.remove_derived_config(config["path"], config["sha256"])
      if adapter.derived_config_absent(config["path"]) is not True:
        raise ValueError
    for kind in ("podman-secret", "temporary-secret-file"):
      for item in resources:
        if item["kind"] == kind and present[(kind, item["resource_id"])]:
          adapter.remove_exact_resource(kind, item["resource_id"])
    for item in resources:
      if adapter.read_exact_resource(item["kind"], item["resource_id"]) is not None:
        raise ValueError
    if not directory_absent:
      adapter.remove_private_directory(run_id, root)
    if adapter.private_directory_absent(run_id, root) is not True:
      raise ValueError
    return True
  except Exception:
    raise LifecycleRejected("target teardown unresolved; preserve remaining resources and evidence") from None
