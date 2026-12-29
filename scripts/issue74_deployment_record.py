"""Local-only ownership/readback contract; no remote adapters or CLI path."""
from __future__ import annotations

import json
import re
from collections import Counter
from hashlib import sha256
from pathlib import Path

from scripts import keycloakctl_bootstrap_secret

SCHEMA_PATH = Path(__file__).resolve().parents[1] / "config/keycloakctl/issue74-deployment-resources.schema.json"
RUN_RE = re.compile(r"[0-9a-f]{32}\Z")


class RecordRejected(ValueError):
  """Fixed failure for invalid/unresolved local ownership assertions."""


def record_schema() -> dict:
  return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _intent_binding(intent_raw: bytes, run_id: str) -> str:
  if type(intent_raw) is not bytes or len(intent_raw) > 65536:
    raise ValueError

  def unique_members(pairs):
    result = {}
    for key, value in pairs:
      if key in result:
        raise ValueError
      result[key] = value
    return result

  intent = json.loads(
    intent_raw.decode("utf-8"),
    object_pairs_hook=unique_members,
    parse_constant=lambda _value: (_ for _ in ()).throw(ValueError()),
    parse_float=lambda _value: (_ for _ in ()).throw(ValueError()),
  )
  if type(intent) is not dict or intent.get("run_id") != run_id:
    raise ValueError
  return sha256(intent_raw).hexdigest()


def validate_record(record: object, run_id: str, intent_raw: bytes) -> bool:
  try:
    import jsonschema
    schema = record_schema()
    jsonschema.Draft202012Validator.check_schema(schema)
    if list(jsonschema.Draft202012Validator(schema).iter_errors(record)):
      raise ValueError
    intent_sha256 = _intent_binding(intent_raw, run_id)
    if (
      type(record) is not dict
      or record["run_id"] != run_id
      or record["intent_sha256"] != intent_sha256
      or RUN_RE.fullmatch(run_id) is None
    ):
      raise ValueError
    identifiers = set()
    for resource in record["resources"]:
      if resource["owner_run_id"] != run_id:
        raise ValueError
      identifier = resource["resource_id"]
      if identifier in identifiers:
        raise ValueError
      identifiers.add(identifier)
    if record["schema_version"] in (2, 3, 4, 5):
      intent = json.loads(intent_raw.decode("utf-8"))
      if type(intent) is not dict:
        raise ValueError
      from scripts import keycloakctl_cli
      keycloakctl_cli.validate_run_intent_document(intent)
      expected_intent_version = {2: 5, 3: 6, 4: 7, 5: 8}[record["schema_version"]]
      if (type(intent.get("schema_version")) is not int
          or intent["schema_version"] != expected_intent_version
          or (record["schema_version"] in (2, 3)
              and intent.get("helper_jar_sha256") != record.get("helper_jar_sha256"))
          or (record["schema_version"] in (4, 5)
              and "helper_jar_sha256" in intent)):
        raise ValueError
      sources = {entry["name"]: entry["sha256"] for entry in record["config_sources"]}
      derived = {entry["kind"]: entry for entry in record["derived_configs"]}
      locators = {entry["kind"]: entry for entry in record["pre_create_locators"]}
      expected_derived_paths = {
          "realm-marker-config": f"$HOME/.local/state/keycloakctl/runs/{run_id}/realm-marker-config.json",
          "client-marker-config": f"$HOME/.local/state/keycloakctl/runs/{run_id}/client-marker-config.json",
      }
      if (set(sources) != {"realm-source", "client-source"}
          or set(derived) != {"realm-marker-config", "client-marker-config"}
          or set(locators) != {"realm", "client"}
          or any(derived[kind].get("path") != path
                 or derived[kind].get("file_mode") != 0o600
                 or derived[kind].get("directory_mode") != 0o700
                 for kind, path in expected_derived_paths.items())
          or locators["realm"]["marker"] != run_id
          or locators["client"]["marker"] != run_id
          or locators["realm"]["source_sha256"] != sources["realm-source"]
          or locators["client"]["source_sha256"] != sources["client-source"]
          or locators["realm"]["config_sha256"] != derived["realm-marker-config"]["sha256"]
          or locators["client"]["config_sha256"] != derived["client-marker-config"]["sha256"]):
        raise ValueError
      resources = record["resources"]
      networks = [item for item in resources if item["kind"] == "network"]
      volumes = [item for item in resources if item["kind"] == "keycloak-data-volume"]
      containers = {item["kind"]: item for item in resources
                    if item["kind"] in ("keycloak-container", "rp-container")}
      realms = [item for item in resources if item["kind"] == "realm"]
      clients = [item for item in resources if item["kind"] == "client"]
      admin_accounts = [item for item in resources if item["kind"] == "temporary-admin-account"]
      verifiers = [item for item in resources if item["kind"] == "verifier-principal"]
      endpoints = [item for item in resources if item["kind"] == "published-endpoint"]
      podman_secrets = [item for item in resources if item["kind"] == "podman-secret"]
      expected_roles = Counter({
          "network": 1, "keycloak-data-volume": 1,
          "keycloak-container": 1, "rp-container": 1,
          "realm": 1, "client": 1, "temporary-admin-account": 1,
          "verifier-principal": 1, "published-endpoint": 2, "podman-secret": 1})
      if record["schema_version"] == 5:
        expected_roles["published-endpoint"] = 1
      if record["schema_version"] in (3, 4):
        expected_roles.update({"caddy-container": 1, "caddy-config": 2,
                               "tls-material-mount": 2})
      elif record["schema_version"] == 5:
        expected_roles.update({"caddy-container": 1, "caddy-config": 1,
                               "tls-material-mount": 2})
      target = intent.get("target")
      expected_endpoints = {"public-keycloak": 18080, "public-rp": 18081}
      if record["schema_version"] in (3, 4):
        expected_endpoints = {"assetlinks-endpoint": 443, "service-endpoint": 8443}
      elif record["schema_version"] == 5:
        expected_endpoints = {"service-endpoint": 8443}
      common_invalid = (
          type(target) is not dict or type(target.get("ip_address")) is not str
          or Counter(item["kind"] for item in resources) != expected_roles
          or len(networks) != 1
          or len(volumes) != 1
          or set(volumes[0]) != {"kind", "resource_id", "owner_run_id"}
          or volumes[0]["resource_id"] != f"issue74-keycloak-data-{run_id}"
          or set(containers) != {"keycloak-container", "rp-container"}
          or containers["keycloak-container"].get("data_volume") != volumes[0]["resource_id"]
          or "data_volume" in containers["rp-container"]
          or any(item.get("resource_id") != item.get("container_id")
                 or item.get("network_id") != networks[0]["resource_id"]
                 or item.get("image_id") != (intent["provider_image_id"] if role == "keycloak-container"
                                               else intent["rp_fixture_image_id"])
                 for role, item in containers.items())
          or len(realms) != 1 or len(clients) != 1 or len(admin_accounts) != 1
          or len(verifiers) != 1
          or realms[0]["resource_id"] != locators["realm"]["name"]
          or clients[0]["resource_id"] == locators["client"]["name"]
          or not admin_accounts[0]["resource_id"]
          or type(verifiers[0].get("verifier_user_id")) is not str
          or not verifiers[0]["verifier_user_id"]
          or {item["resource_id"]: item.get("port") for item in endpoints} != expected_endpoints
          or any(item.get("address") != target["ip_address"] for item in endpoints)
          or len(podman_secrets) != 1
          or podman_secrets[0].get("secret_name") != keycloakctl_bootstrap_secret.secret_name(run_id)
          or podman_secrets[0]["resource_id"] != keycloakctl_bootstrap_secret.secret_name(run_id))
      if common_invalid:
        raise ValueError
      if record["schema_version"] in (3, 4, 5):
        topology = intent["run_topology"]
        caddy_containers = [item for item in resources if item["kind"] == "caddy-container"]
        caddy_configs = [item for item in resources if item["kind"] == "caddy-config"]
        tls_mounts = [item for item in resources if item["kind"] == "tls-material-mount"]
        base_path = f"$HOME/.local/state/keycloakctl/runs/{run_id}"
        expected_mounts = {
            "caddy-tls-cert": base_path + "/tls-cert.pem",
            "caddy-tls-key": base_path + "/tls-key.pem",
        }
        expected_configs = {
            "caddyfile": (base_path + "/Caddyfile", intent.get("caddyfile_sha256")),
        }
        if record["schema_version"] in (3, 4):
          expected_configs["assetlinks"] = (base_path + "/assetlinks.json", intent.get("assetlinks_sha256"))
        actual_configs = {item.get("resource_id"): item for item in caddy_configs}
        expected_tls_sources = {
            "caddy-tls-cert": intent["caddy_tls"]["certificate_ref"],
            "caddy-tls-key": intent["caddy_tls"]["private_key_ref"],
        }
        if (record.get("caddyfile_sha256") != intent.get("caddyfile_sha256")
            or (record["schema_version"] != 5 and
                record.get("assetlinks_sha256") != intent.get("assetlinks_sha256"))
            or (record["schema_version"] == 5 and
                record.get("assetlinks_dependency") != intent.get("assetlinks_dependency"))
            or record.get("caddy_tls") != intent.get("caddy_tls")
            or record.get("run_topology") != topology
            or topology.get("caddy", {}).get("host_ip") != target["ip_address"]
            or len(caddy_containers) != 1
            or caddy_containers[0].get("resource_id") != caddy_containers[0].get("container_id")
            or caddy_containers[0].get("network_id") != networks[0]["resource_id"]
            or caddy_containers[0].get("image_id") != intent.get("caddy_image_id")
            or any(item.get("container_id") != caddy_containers[0].get("container_id")
                   for item in endpoints)
            or set(actual_configs) != set(expected_configs)
            or any(actual_configs[name].get("path") != path
                   or actual_configs[name].get("sha256") != digest
                   or actual_configs[name].get("file_mode") != 0o600
                   or actual_configs[name].get("directory_mode") != 0o700
                   for name, (path, digest) in expected_configs.items())
            or {item.get("resource_id"): item.get("path") for item in tls_mounts} != expected_mounts
            or {item.get("resource_id"): item.get("source_ref") for item in tls_mounts}
               != expected_tls_sources
            or any(item.get("read_only") is not True
                   or item.get("file_mode") != 0o600
                   or item.get("directory_mode") != 0o700 for item in tls_mounts)):
          raise ValueError
    return True
  except Exception:
    raise RecordRejected("deployment resource record rejected") from None


def _validated_resources(record: dict, run_id: str, intent_raw: bytes) -> list[dict]:
  validate_record(record, run_id, intent_raw)
  return record["resources"]


def teardown_targets(record: dict, run_id: str, intent_raw: bytes, adapter) -> list[tuple[str, str]]:
  """Return present exact-run-owned IDs after preflighting every recorded ID."""
  resources = _validated_resources(record, run_id, intent_raw)
  if record["schema_version"] == 2:
    raise RecordRejected("schema-v2 teardown requires the remote lifecycle adapter")
  targets = []
  try:
    for item in resources:
      owner = adapter.read_owner(item["kind"], item["resource_id"])
      if owner is None:
        continue
      if owner != run_id:
        raise ValueError
      targets.append((item["kind"], item["resource_id"]))
  except Exception:
    raise RecordRejected("deployment resource readback rejected") from None
  return targets


def verify_absent(record: dict, run_id: str, intent_raw: bytes, adapter) -> bool:
  """Verify every declared exact ID is absent; never inspect by wildcard."""
  resources = _validated_resources(record, run_id, intent_raw)
  if record["schema_version"] == 2:
    raise RecordRejected("schema-v2 teardown requires the remote lifecycle adapter")
  try:
    if any(adapter.read_owner(item["kind"], item["resource_id"]) is not None for item in resources):
      raise ValueError
  except Exception:
    raise RecordRejected("deployment resource absence not verified") from None
  return True


def teardown_owned(record: dict, run_id: str, intent_raw: bytes, adapter) -> bool:
  """Fake-adapter-compatible coordinator. This contract is not live evidence."""
  targets = teardown_targets(record, run_id, intent_raw, adapter)
  try:
    for kind, resource_id in targets:
      adapter.remove(kind, resource_id)
  except Exception:
    raise RecordRejected("deployment resource removal unresolved") from None
  return verify_absent(record, run_id, intent_raw, adapter)
