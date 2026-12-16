"""Hermetic public-surface tests for the Tailscale SSH target adapter."""
from __future__ import annotations

from hashlib import sha256
import io
import json
import os
import shlex
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import issue74_admin_rest
from scripts import issue74_remote_adapter as remote

RUN = "a" * 32
TARGET = {
  "tailscale_node_id": "node-123",
  "dns_name": "target.example.ts.net",
  "os_account": "runner",
  "ip_address": "100.64.0.2",
}
PROVIDER = "sha256:" + "1" * 64
RP = "sha256:" + "2" * 64
LABELS = {"io.decent.lifecycle.run-id": RUN}
TLS = {"source": "tailscale-issued-https",
       "certificate_ref": ".local/share/tailscale/certs/host.crt",
       "private_key_ref": ".local/share/tailscale/certs/host.key",
       "directory_mode": "0700", "private_key_mode": "0600",
       "mount_mode": "read-only"}
_AUTO = object()


class AdminRestHelperBehaviorTest(unittest.TestCase):
  def test_configure_reads_back_verifier_roles_before_realm_write(self):
    import contextlib
    import urllib.parse
    from unittest.mock import patch

    calls = []
    created_realm = False
    role_values = {"view-clients": {"id": "role-clients", "name": "view-clients"},
                   "view-users": {"id": "role-users", "name": "view-users"}}
    verifier_client = "keycloakctl-verifier-" + RUN
    realm_name = "r-" + RUN
    app_client = "c-" + RUN

    class Response:
      def __init__(self, status, value=None, headers=None):
        self.status = status
        self.headers = headers or {}
        self.raw = b"" if value is None else json.dumps(value).encode()
      def __enter__(self): return self
      def __exit__(self, *_args): return False
      def read(self, _limit): return self.raw

    def urlopen(request, timeout):
      nonlocal created_realm
      self.assertEqual(4, timeout)
      path = urllib.parse.urlsplit(request.full_url).path
      query = urllib.parse.parse_qs(urllib.parse.urlsplit(request.full_url).query)
      method = request.get_method()
      raw_body = request.data
      if raw_body:
        try:
          body = json.loads(raw_body)
        except json.JSONDecodeError:
          body = urllib.parse.parse_qs(raw_body.decode())
      else:
        body = None
      calls.append((method, path, query, body))
      if path == "/realms/master/protocol/openid-connect/token":
        return Response(200, {"access_token": "bootstrap-token"})
      if path == "/admin/realms/master/clients" and method == "GET":
        if query.get("clientId") == [verifier_client]:
          return Response(200, [])
        if query.get("clientId") == ["realm-management"]:
          return Response(200, [{"id": "management-id"}])
      if path == "/admin/realms/master/clients" and method == "POST":
        return Response(201, headers={"Location": "/admin/realms/master/clients/verifier-id"})
      if path == "/admin/realms/master/clients/verifier-id/service-account-user":
        return Response(200, {"id": "verifier-user"})
      for role_name, value in role_values.items():
        if path == "/admin/realms/master/clients/management-id/roles/" + role_name:
          return Response(200, value)
      mapping_path = "/admin/realms/master/users/verifier-user/role-mappings/clients/management-id"
      if path == mapping_path and method == "POST":
        return Response(204)
      if path == mapping_path and method == "GET":
        return Response(200, list(role_values.values()))
      if path == "/admin/realms/" + realm_name and method == "GET":
        if not created_realm:
          return Response(404)
        return Response(200, {"realm": realm_name, "enabled": True,
          "attributes": {"io.decent.lifecycle.run-id": RUN}})
      if path == "/admin/realms" and method == "POST":
        created_realm = True
        return Response(201, headers={"Location": "/admin/realms/" + realm_name})
      if path == "/admin/realms/" + realm_name + "/clients" and method == "GET":
        return Response(200, [])
      if path == "/admin/realms/" + realm_name + "/clients" and method == "POST":
        return Response(201, headers={"Location": "/admin/realms/" + realm_name + "/clients/app-id"})
      if path == "/admin/realms/" + realm_name + "/clients/app-id":
        return Response(200, {**client, "id": "app-id"})
      self.fail(f"unexpected Admin REST request: {method} {path} {query}")

    realm = {"realm": realm_name, "enabled": True,
      "attributes": {"io.decent.lifecycle.run-id": RUN}}
    client = {"clientId": app_client, "publicClient": True,
      "standardFlowEnabled": True,
      "attributes": {"io.decent.lifecycle.run-id": RUN}}
    config = json.dumps({"realm": realm, "client": client}).encode()
    fake_stdin = io.TextIOWrapper(io.BytesIO(config), encoding="utf-8")
    output = io.StringIO()

    with (patch("urllib.request.urlopen", side_effect=urlopen),
          patch("builtins.open", return_value=io.BytesIO(b"bootstrap-secret")),
          patch("sys.stdin", fake_stdin),
          patch("sys.argv", ["issue74_admin_rest.py", RUN]),
          contextlib.redirect_stdout(output)):
      exec(compile(issue74_admin_rest.ADMIN_REST_HELPER,
                   "<issue74-admin-rest-helper>", "exec"), {"__name__": "__main__"})

    mapping_path = "/admin/realms/master/users/verifier-user/role-mappings/clients/management-id"
    write_index = calls.index(("POST", mapping_path, {}, [role_values["view-clients"],
                                                            role_values["view-users"]]))
    self.assertEqual(("GET", mapping_path, {}, None), calls[write_index + 1])
    self.assertEqual("app-id", json.loads(output.getvalue())["client_id"])

  def test_readiness_action_keeps_generated_credentials_in_helper_memory(self):
    import contextlib
    import types
    import urllib.parse

    calls = []
    login_credentials = []
    realm_name = "r-" + RUN
    origin = "https://readiness.example"
    issuer = origin + "/keycloak/realms/" + realm_name
    client_id = "c-" + RUN
    config = json.dumps({"action": "readiness-login", "public_origin": origin,
        "issuer": issuer, "client_id": client_id}, separators=(",", ":")).encode()

    class Response:
      def __init__(self, status, value=None, headers=None):
        self.status = status
        self.headers = headers or {}
        self.raw = b"" if value is None else json.dumps(value).encode()
      def __enter__(self): return self
      def __exit__(self, *_args): return False
      def read(self, _limit): return self.raw

    def urlopen(request, timeout):
      self.assertEqual(4, timeout)
      path = urllib.parse.urlsplit(request.full_url).path
      method = request.get_method()
      if request.data:
        try:
          body = json.loads(request.data)
        except json.JSONDecodeError:
          body = urllib.parse.parse_qs(request.data.decode())
      else:
        body = None
      calls.append((method, path, body))
      if path == "/realms/master/protocol/openid-connect/token":
        return Response(200, {"access_token": "bootstrap-token"})
      if path == "/admin/realms/" + realm_name and method == "GET":
        return Response(200, {"realm": realm_name,
            "attributes": {"io.decent.lifecycle.run-id": RUN}})
      if path == "/admin/realms/" + realm_name + "/users" and method == "POST":
        return Response(201, headers={"Location": "/admin/realms/" + realm_name + "/users/user-id"})
      if path == "/admin/realms/" + realm_name + "/users/user-id/reset-password" and method == "PUT":
        return Response(204)
      self.fail(f"unexpected readiness Admin REST request: {method} {path}")

    fake_module = types.ModuleType("issue74_readiness")
    def fake_login(actual_origin, actual_issuer, actual_client, username, password):
      login_credentials.append((username, password))
      self.assertEqual((origin, issuer, client_id),
                       (actual_origin, actual_issuer, actual_client))
      self.assertTrue(username.startswith("issue74-"))
      self.assertGreaterEqual(len(password), 60)
      return {"status": "authenticated"}
    fake_module.run_login = fake_login
    output = io.StringIO()
    helper_argv = ["issue74_admin_rest.py", RUN]
    with (patch("urllib.request.urlopen", side_effect=urlopen),
          patch("builtins.open", return_value=io.BytesIO(b"bootstrap-secret")),
          patch("sys.stdin", io.TextIOWrapper(io.BytesIO(config), encoding="utf-8")),
          patch("sys.argv", helper_argv),
          patch.dict("sys.modules", {"issue74_readiness": fake_module}),
          contextlib.redirect_stdout(output)):
      with self.assertRaises(SystemExit) as exit_code:
        exec(compile(issue74_admin_rest.ADMIN_REST_HELPER,
                     "<issue74-admin-rest-helper>", "exec"), {"__name__": "__main__"})
      self.assertEqual(0, exit_code.exception.code)

    self.assertEqual('{"status":"authenticated"}\n', output.getvalue())
    self.assertEqual(1, len(login_credentials))
    self.assertGreaterEqual(len(calls), 4)
    self.assertTrue(all(path == "/realms/master/protocol/openid-connect/token"
                        for _method, path, _body in calls[:-3]))
    self.assertEqual([("GET", "/admin/realms/" + realm_name),
        ("POST", "/admin/realms/" + realm_name + "/users"),
        ("PUT", "/admin/realms/" + realm_name + "/users/user-id/reset-password")],
        [(method, path) for method, path, _body in calls[-3:]])
    self.assertTrue(calls[0][2].get("grant_type") == ["client_credentials"])
    self.assertTrue(calls[-2][2].get("username") == login_credentials[0][0])
    self.assertTrue(calls[-1][2].get("value") == login_credentials[0][1],
                    "credential was not delivered to the reset-password endpoint")
    self.assertEqual({"type": "password", "temporary": False},
                     {key: value for key, value in calls[-1][2].items() if key != "value"})
    username, password = login_credentials[0]
    self.assertNotIn(username, output.getvalue())
    self.assertNotIn(password, output.getvalue())
    self.assertNotIn(password, config.decode())
    self.assertNotIn(password, helper_argv)
    self.assertNotIn(origin, output.getvalue())
    self.assertNotIn(issuer, output.getvalue())
    self.assertNotIn("bootstrap-token", output.getvalue())


class FakeProcess:
  """Subprocess boundary fake with real, bounded-drainable pipe descriptors."""
  _next_pid = 400000

  def __init__(self, argv, *, request_result, **kwargs):
    self.argv = argv
    self.kwargs = kwargs
    self.returncode = 0
    self.killed = False
    out_r, out_w = os.pipe()
    err_r, err_w = os.pipe()
    os.write(out_w, request_result.get("stdout", b""))
    os.write(err_w, request_result.get("stderr", b""))
    os.close(out_w)
    os.close(err_w)
    self.stdout = os.fdopen(out_r, "rb", buffering=0)
    self.stderr = os.fdopen(err_r, "rb", buffering=0)
    self.pid = FakeProcess._next_pid
    FakeProcess._next_pid += 1

  def poll(self):
    return self.returncode

  def wait(self, timeout=None):
    return self.returncode

  def kill(self):
    self.killed = True
    self.returncode = -9


class AdapterTest(unittest.TestCase):
  def setUp(self):
    self.adapter = remote.TailscalePodmanAdapter(
      target=TARGET, run_id=RUN, provider_image_id=PROVIDER,
      rp_fixture_image_id=RP, timeout=3, output_limit=4096)
    self.processes = []
    self.adapter.network_id = "net-1"
    self.adapter.data_volume_id = f"issue74-keycloak-data-{RUN}"

  def invoke(self, method, resource_id=None, spec=None, response=_AUTO,
               returncode=0, stderr=b""):
    body = self.expected(method, resource_id, spec) if response is _AUTO else response
    payload = json.dumps(body, separators=(",", ":")).encode()
    def popen(argv, **kwargs):
      proc = FakeProcess(argv, request_result={
        "stdout": payload, "stderr": stderr})
      proc.returncode = returncode
      self.processes.append(proc)
      return proc
    with patch.object(remote.subprocess, "Popen", side_effect=popen):
      if method == "image_present":
        return self.adapter.image_present(resource_id)
      if method == "engine_identity":
        return self.adapter.engine_identity()
      if method == "create_network":
        return self.adapter.create_network(spec)
      if method == "read_network":
        return self.adapter.read_network(resource_id)
      if method == "create_container":
        return self.adapter.create_container(spec)
      if method == "read_container":
        return self.adapter.read_container(resource_id)
      if method == "read_exact_resource":
        return self.adapter.read_exact_resource(*resource_id)
      if method == "remove_exact_resource":
        return self.adapter.remove_exact_resource(*resource_id)
      raise AssertionError(method)

  def expected(self, method, resource_id, spec):
    if method == "engine_identity":
      return {"identity": "podman-rootless"}
    if method == "image_present":
      return {"present": True}
    if method == "create_network":
      return {"id": "net-1"}
    if method == "read_network":
      return {"id": resource_id, "name": f"issue74-{RUN}",
          "labels": LABELS, "private": True}
    if method == "create_container":
      return {"id": "ctr-" + spec["role"]}
    if method == "read_container":
      return {"id": resource_id, **self.container_spec(resource_id), "running": False}
    if method == "read_exact_resource":
      kind, rid = resource_id
      if kind == "network":
        return {"id": rid, "name": f"issue74-{RUN}",
            "labels": LABELS, "private": True}
      if kind in ("keycloak-container", "rp-container"):
        return {"id": rid, **self.container_spec(rid), "running": False}
      return None
    return {"removed": True}

  def container_spec(self, container_id):
    role = "keycloak" if container_id.endswith("keycloak") else "rp"
    image = PROVIDER if role == "keycloak" else RP
    port, inner = (18080, 8080) if role == "keycloak" else (18081, 8081)
    return {"role": role, "name": f"issue74-{role}-{RUN}",
        "labels": LABELS, "image_id": image, "network_id": "net-1",
        "aliases": [role], "private_network": True,
        "host_address": TARGET["ip_address"], "host_port": port,
        "container_port": inner, "admin_host_port": None,
        "data_volume": f"issue74-keycloak-data-{RUN}" if role == "keycloak" else None}

  def network_spec(self):
    return {"name": f"issue74-{RUN}", "labels": LABELS, "private": True}

  def container(self, role):
    image, alias, host, inner = ((PROVIDER, "keycloak", 18080, 8080)
                                     if role == "keycloak" else
                                     (RP, "rp", 18081, 8081))
    return {"role": role, "name": f"issue74-{role}-{RUN}",
        "labels": LABELS, "image_id": image, "network_id": "net-1",
        "aliases": [alias], "private_network": True,
        "host_address": TARGET["ip_address"], "host_port": host,
        "container_port": inner, "admin_host_port": None,
        "data_volume": f"issue74-keycloak-data-{RUN}" if role == "keycloak" else None}

  def test_readiness_login_helper_accepts_only_fixed_sanitized_result(self):
    calls = []
    self.adapter._run_admin_action = lambda payload: calls.append(payload) or {"status": "authenticated"}
    self.assertEqual({"status": "authenticated"}, self.adapter.run_readiness_login(
        public_origin="https://readiness.example", issuer="https://readiness.example/keycloak/realms/r-" + RUN,
        client_id="c-" + RUN))
    self.assertEqual({"action": "readiness-login", "public_origin": "https://readiness.example",
        "issuer": "https://readiness.example/keycloak/realms/r-" + RUN,
        "client_id": "c-" + RUN}, calls[0])
    self.adapter._run_admin_action = lambda payload: {"status": "failed", "username": "secret"}
    with self.assertRaises(remote.RemoteOperationRejected):
      self.adapter.run_readiness_login(public_origin="https://readiness.example",
          issuer="https://readiness.example/keycloak/realms/r-" + RUN, client_id="c-" + RUN)

  def test_admin_rest_helper_is_one_shot_private_and_never_embeds_a_secret(self):
    argv = issue74_admin_rest.admin_rest_argv(
        network_id="network-exact", image_id=RP,
        secret_name="issue74-bootstrap-admin", run_id=RUN)
    self.assertIn("--rm", argv)
    self.assertIn("--interactive", argv)
    self.assertEqual("network-exact", argv[argv.index("--network") + 1])
    self.assertEqual(RP, argv[argv.index("--entrypoint") + 2])
    self.assertEqual("python3", argv[argv.index("--entrypoint") + 1])
    self.assertIn("view-clients", argv[-2])
    self.assertIn("view-users", argv[-2])
    self.assertIn("urllib.request.urlopen", argv[-2])
    self.assertIn("expected_status=404", argv[-2])
    self.assertNotIn("secret-value", repr(argv))
    compile(argv[-2], "<admin-rest-helper>", "exec")

  def test_admin_rest_helper_rejects_unbound_resources_before_command_construction(self):
    for changes in ({"network_id": "--network"},
                    {"image_id": "latest"},
                    {"run_id": "../" + RUN},
                    {"secret_name": "other-secret"}):
      args = {"network_id": "network-exact", "image_id": RP,
              "secret_name": "issue74-bootstrap-admin", "run_id": RUN}
      args.update(changes)
      with self.subTest(changes=changes), self.assertRaises(ValueError):
        issue74_admin_rest.admin_rest_argv(**args)

  def test_caddy_tls_references_reject_dot_and_directory_components_before_transport(self):
    caddy_image = "sha256:" + "3" * 64
    for field, value in (("certificate_ref", "./cert.pem"),
                         ("private_key_ref", "certs/key.pem/")):
      tls = dict(TLS, **{field: value})
      with self.subTest(field=field, value=value), self.assertRaises(remote.RemoteOperationRejected):
        remote.TailscalePodmanAdapter(target=TARGET, run_id=RUN,
          provider_image_id=PROVIDER, rp_fixture_image_id=RP,
          bound_intent_sha256="a" * 64, caddy_image_id=caddy_image,
          caddyfile_sha256="4" * 64, assetlinks_sha256="5" * 64,
          caddy_tls=tls, timeout=5)

  def test_v6_adapter_accepts_only_unpublished_backend_container_specs(self):
    adapter = remote.TailscalePodmanAdapter(
        target=TARGET, run_id=RUN, provider_image_id=PROVIDER,
        rp_fixture_image_id=RP, bound_intent_sha256="a" * 64,
        caddy_image_id="sha256:" + "3" * 64,
        caddyfile_sha256="4" * 64, assetlinks_sha256="5" * 64,
        caddy_tls=TLS)
    adapter.network_id = "net-1"
    adapter.data_volume_id = f"issue74-keycloak-data-{RUN}"
    for role, inner in (("keycloak", 8080), ("rp", 8081)):
      spec = {"role": role, "name": f"issue74-{role}-{RUN}",
          "labels": LABELS, "image_id": PROVIDER if role == "keycloak" else RP,
          "network_id": "net-1",          "aliases": [role], "private_network": True,
          "host_address": None, "host_port": None, "container_port": inner,
          "admin_host_port": None,
          "data_volume": adapter.data_volume_id if role == "keycloak" else None}
      if role == "keycloak":
        spec["command"] = ["start-dev", "--proxy-headers=xforwarded", "--proxy-trusted-addresses=caddy"]
      adapter._validate_container_spec(spec)
      bad = dict(spec, host_address=TARGET["ip_address"], host_port=18080 if role == "keycloak" else 18081)
      with self.subTest(role=role), self.assertRaises(remote.RemoteOperationRejected):
        adapter._validate_container_spec(bad)

  def test_caddy_container_is_owned_by_run_and_can_be_exactly_read_and_removed(self):
    caddy_image = "sha256:" + "3" * 64
    adapter = remote.TailscalePodmanAdapter(
      target=TARGET, run_id=RUN, provider_image_id=PROVIDER,
      rp_fixture_image_id=RP, bound_intent_sha256="a" * 64,
      caddy_image_id=caddy_image, caddyfile_sha256="4" * 64,
      assetlinks_sha256="5" * 64, caddy_tls=TLS)
    adapter.network_id = "net-1"
    observed = {"id": "ctr-caddy", "role": "caddy",
      "name": f"issue74-caddy-{RUN}", "labels": LABELS,
      "image_id": caddy_image, "network_id": "net-1",
      "aliases": ["caddy"], "private_network": True,
      "host_address": TARGET["ip_address"],
      "published_ports": [{"host_port": 443, "container_port": 443},
        {"host_port": 8443, "container_port": 8443}],
      "mounts": [
        {"source": f"$HOME/.local/state/keycloakctl/runs/{RUN}/Caddyfile",
         "destination": "/etc/caddy/Caddyfile", "read_only": True},
        {"source": f"$HOME/.local/state/keycloakctl/runs/{RUN}/assetlinks.json",
         "destination": "/run/keycloakctl/assetlinks/assetlinks.json", "read_only": True},
        {"source": "$HOME/" + TLS["certificate_ref"],
         "destination": "/run/keycloakctl/tls/certificate.pem", "read_only": True},
        {"source": "$HOME/" + TLS["private_key_ref"],
         "destination": "/run/keycloakctl/tls/private-key.pem", "read_only": True}],
      "running": False}
    calls = []
    removed = False
    def request(op, args):
      nonlocal removed
      calls.append((op, args))
      if op == "read_exact_resource":
        return None if removed else observed
      if op == "remove_exact_resource":
        removed = True
        return {"removed": True}
      raise AssertionError(op)
    with patch.object(adapter, "_request", side_effect=request):
      self.assertEqual(observed, adapter.read_exact_resource("caddy-container", "ctr-caddy"))
      self.assertIsNone(adapter.remove_exact_resource("caddy-container", "ctr-caddy"))
    self.assertEqual(["read_exact_resource", "remove_exact_resource", "read_exact_resource"],
      [op for op, _args in calls])
    self.assertEqual("caddy-container", calls[0][1]["kind"])
    self.assertEqual("ctr-caddy", calls[0][1]["id"])

  def test_create_readback_and_remove_use_only_exact_run_resources(self):
    self.assertEqual("podman-rootless", self.invoke("engine_identity"))
    net_spec = self.network_spec()
    self.assertEqual("net-1", self.invoke("create_network", spec=net_spec))
    self.assertEqual({"id": "net-1", **net_spec},
                         self.invoke("read_network", resource_id="net-1"))
    for role in ("keycloak", "rp"):
      spec = self.container(role)
      cid = "ctr-" + role
      self.assertEqual(cid, self.invoke("create_container", spec=spec))
      self.assertEqual({"id": cid, **spec, "running": False},
                       self.invoke("read_container", resource_id=cid))
    self.assertEqual({"id": "net-1", **net_spec},
                         self.invoke("read_exact_resource", ("network", "net-1")))
    self.assertIsNone(self.invoke("read_exact_resource", ("network", "other"), response=None))
    self.assertIsNone(self.invoke("remove_exact_resource", ("network", "net-1")))

  def test_owner_artifact_access_uses_only_baseline_bound_store_bytes(self):
    realm = b'{"realm":"realm"}'
    client = b'{"client":"client"}'
    baseline = {"software_constraints": {
        "realm_config": {"sha256": sha256(realm).hexdigest()},
        "oidc_client_config": {"sha256": sha256(client).hexdigest()},
    }}
    adapter = remote.TailscalePodmanAdapter(
        target=TARGET, run_id=RUN, provider_image_id=PROVIDER,
        rp_fixture_image_id=RP,
        baseline_raw=json.dumps(baseline, separators=(",", ":")).encode())
    class Loaded:
      realm_raw = realm
      client_raw = client
    with patch("scripts.issue74_restricted_artifacts.load_restricted_configs",
               return_value=Loaded()) as load:
      self.assertEqual(realm, adapter.owner_artifact_bytes("realm-source", Path("."), RUN))
      self.assertEqual(sha256(realm).hexdigest(),
                       adapter.owner_artifact_sha256("realm-source", Path("."), RUN))
      self.assertEqual(client, adapter.owner_artifact_bytes("client-source", Path("."), RUN))
      self.assertEqual(sha256(client).hexdigest(),
                       adapter.owner_artifact_sha256("client-source", Path("."), RUN))
      self.assertEqual(1, load.call_count)
    for name, run_id in (("other", RUN), ("realm-source", "b" * 32)):
      with self.subTest(name=name, run_id=run_id), self.assertRaises(
          remote.RemoteOperationRejected):
        adapter.owner_artifact_bytes(name, Path("."), run_id)

  def test_config_adapter_rejects_invalid_inputs_before_ssh(self):
    with patch.object(remote.subprocess, "Popen") as popen:
      for kind, data, mode, directory_mode in (
          ("unexpected", b"{}", 0o600, 0o700),
          ("realm-marker-config", b"x" * (remote.MAX_REMOTE_CONFIG_BYTES + 1), 0o600, 0o700),
          ("realm-marker-config", b"{}", 0o644, 0o700),
          ("realm-marker-config", b"{}", 0o600, 0o755),
      ):
        with self.subTest(kind=kind, length=len(data)), self.assertRaises(
            remote.RemoteOperationRejected):
          self.adapter.stage_config(kind, data, mode, directory_mode)
      for path in ("../escape", f"$HOME/.local/state/keycloakctl/runs/{RUN}/other.json"):
        with self.subTest(path=path), self.assertRaises(remote.RemoteOperationRejected):
          self.adapter.read_staged_config(path)
    popen.assert_not_called()

  def test_target_identity_failure_blocks_mutations_and_has_fixed_error(self):
    with self.assertRaises(remote.RemoteOperationRejected) as caught:
      self.invoke("create_network", spec=self.network_spec(),
            response={"error": "identity mismatch"}, returncode=70,
            stderr=b"PRIVATE-IDENTITY-DETAIL")
    self.assertEqual("remote operation failed", str(caught.exception))
    self.assertNotIn("PRIVATE-IDENTITY-DETAIL", repr(caught.exception))
    argv = self.processes[-1].argv
    self.assertEqual("tailscale", argv[0])
    self.assertEqual("runner@target.example.ts.net", argv[2])
    request_command = argv[3]
    for sealed_value in ("node-123", "target.example.ts.net", "100.64.0.2"):
      self.assertIn(sealed_value, request_command)

  def test_image_labels_ports_and_ownership_mismatches_are_rejected(self):
    bad_network = {"id": "net-1", "name": "other", "labels": LABELS,
                       "private": True}
    with self.assertRaises(remote.RemoteOperationRejected):
      self.invoke("read_network", resource_id="net-1", response=bad_network)
    for changed in ({"labels": {"foreign": "yes"}},
            {"image_id": "sha256:" + "f" * 64},
            {"host_port": 19000}, {"network_id": "foreign"}):
      value = {"id": "ctr-keycloak", **self.container("keycloak"), **changed}
      with self.subTest(changed=changed), self.assertRaises(remote.RemoteOperationRejected):
        self.invoke("read_container", resource_id="ctr-keycloak", response=value)

  def test_target_identity_is_sealed_and_checked_before_mutation_dispatch(self):
    source_target = dict(TARGET)
    adapter = remote.TailscalePodmanAdapter(
      target=source_target, run_id=RUN, provider_image_id=PROVIDER,
      rp_fixture_image_id=RP)
    source_target["tailscale_node_id"] = "changed-after-bind"
    helper = remote._REMOTE_HELPER
    compile(helper, "remote-helper", "exec")
    for check in ("self_status.get(\"ID\") != t[\"tailscale_node_id\"]",
                      "t[\"ip_address\"] not in ips"):
      self.assertIn(check, helper)
    self.assertLess(helper.index("if (type(self_status"), helper.index("if op==\"image_present\""))
    with patch.object(remote.subprocess, "Popen") as popen:
      popen.side_effect = lambda argv, **kwargs: FakeProcess(
        argv, request_result={"stdout": b'{"present":true}'})
      adapter.image_present(PROVIDER)
    request = self.processes[-1].argv if self.processes else popen.call_args.args[0]
    self.assertIn("node-123", request[-1])
    self.assertNotIn("changed-after-bind", request[-1])

  def test_remote_helper_uses_run_scope_and_never_pulls_or_removes_images(self):
    helper = remote._REMOTE_HELPER
    self.assertIn("--pull=never", helper)
    self.assertIn("io.decent.lifecycle.run-id", helper)
    self.assertNotIn("podman pull", helper)
    self.assertNotIn("podman image rm", helper)

  def test_invalid_input_is_rejected_before_any_ssh_invocation(self):
    with patch.object(remote.subprocess, "Popen") as popen:
      for invalid_target in (
          {key: value for key, value in TARGET.items() if key != "tailscale_node_id"},
          {**TARGET, "dns_name": "Wrong.Example"},
          {**TARGET, "ip_address": "not-an-ip"},
      ):
        with self.subTest(target=invalid_target), self.assertRaises(
            remote.RemoteOperationRejected):
          remote.TailscalePodmanAdapter(
              target=invalid_target, run_id=RUN,
              provider_image_id=PROVIDER, rp_fixture_image_id=RP)
      with self.assertRaises(remote.RemoteOperationRejected):
        self.adapter.create_network({"name": "not-run-scoped"})
      with self.assertRaises(remote.RemoteOperationRejected):
        self.adapter.create_container({"role": "keycloak", "image_id": "latest"})
      with self.assertRaises(remote.RemoteOperationRejected):
        self.adapter.remove_exact_resource("image", PROVIDER)
    popen.assert_not_called()

  def test_process_output_and_timeout_are_bounded_and_diagnostics_fixed(self):
    with patch.object(remote.subprocess, "Popen") as popen:
      popen.side_effect = OSError("PRIVATE-SSH-DETAIL")
      with self.assertRaises(remote.RemoteOperationRejected) as caught:
        self.adapter.image_present(PROVIDER)
    self.assertEqual("remote operation failed", str(caught.exception))
    self.assertNotIn("PRIVATE-SSH-DETAIL", repr(caught.exception))

    oversized = b"x" * (self.adapter.output_limit + 1)
    with patch.object(remote.subprocess, "Popen", side_effect=lambda argv, **kw:
                          FakeProcess(argv, request_result={"stdout": oversized})):
      with self.assertRaises(remote.RemoteOperationRejected):
        self.adapter.image_present(PROVIDER)

    adapter = remote.TailscalePodmanAdapter(
      target=TARGET, run_id=RUN, provider_image_id=PROVIDER,
      rp_fixture_image_id=RP, timeout=0.02, output_limit=4096)
    class HangingProcess:
      pid = 450000
      returncode = None
      def __init__(self):
        out_r, self.out_w = os.pipe()
        err_r, self.err_w = os.pipe()
        self.stdout = os.fdopen(out_r, "rb", buffering=0)
        self.stderr = os.fdopen(err_r, "rb", buffering=0)
        self.killed = False
      def poll(self):
        return self.returncode
      def wait(self, timeout=None):
        if self.returncode is None:
          raise TimeoutError
        return self.returncode
      def kill(self):
        self.killed = True
        self.returncode = -9
        os.close(self.out_w)
        os.close(self.err_w)
    hanging = HangingProcess()
    with (patch.object(remote.subprocess, "Popen", return_value=hanging),
              patch.object(remote.os, "killpg", side_effect=ProcessLookupError)):
      with self.assertRaises(remote.RemoteOperationRejected) as timeout_error:
        adapter.image_present(PROVIDER)
    self.assertEqual("remote operation failed", str(timeout_error.exception))
    self.assertTrue(hanging.killed)


class RemoteHelperProcessTest(unittest.TestCase):
  def setUp(self):
    self.temp = tempfile.TemporaryDirectory()
    self.addCleanup(self.temp.cleanup)
    self.root = Path(self.temp.name)
    self.bin = self.root / "bin"
    self.bin.mkdir()
    self.events = self.root / "events.jsonl"
    self.state = self.root / "state.json"
    self.state.write_text(json.dumps({"run_id": RUN, "networks": {},
        "containers": {}, "volumes": {}, "secrets": {}}))
    self._executable("tailscale", r'''#!/usr/bin/env python3
import json, os, shlex, subprocess, sys
with open(os.environ["FAKE_EVENTS"], "a") as f:
  f.write(json.dumps(["tailscale", *sys.argv[1:]]) + chr(10))
if sys.argv[1:] == ["status", "--json"]:
  mismatch = os.environ.get("FAKE_IDENTITY_MISMATCH") == "1"
  print(json.dumps({"Self": {"ID": "wrong" if mismatch else "node-123",
    "DNSName": "wrong.example.ts.net" if mismatch else "target.example.ts.net.",
    "TailscaleIPs": ["100.64.0.2"]}}))
elif len(sys.argv) == 4 and sys.argv[1] == "ssh":
  payload = sys.stdin.buffer.read()
  result = subprocess.run([os.environ["FAKE_PYTHON"], *shlex.split(sys.argv[3])[1:]],
    env=os.environ.copy(), input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
  sys.stdout.buffer.write(result.stdout)
  sys.stderr.buffer.write(result.stderr)
  raise SystemExit(result.returncode)
else:
  raise SystemExit(2)
''')
    self._executable("podman", r'''#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_EVENTS"], "a") as f:
  f.write(json.dumps(["podman", *args]) + chr(10))
p = os.environ["FAKE_STATE"]
s = json.load(open(p))
def save():
  json.dump(s, open(p, "w"))
def labels(args):
  result = {}
  for i, value in enumerate(args[:-1]):
    if value == "--label":
      key, val = args[i+1].split("=", 1); result[key] = val
  return result
if args[:2] == ["info", "--format"]:
  print(json.dumps({"host": {"security": {"rootless": True}}}))
elif args[:2] == ["image", "exists"]:
  raise SystemExit(0)
elif args[:2] == ["image", "inspect"]:
  image_id = args[-1]
  if os.environ.get("FAKE_IMAGE_ID_MISMATCH") == "1":
    image_id = "sha256:" + "f" * 64
  print(json.dumps([{"Id": image_id}]))
elif args[:2] == ["secret", "exists"]:
  raise SystemExit(0 if args[2] in s["secrets"] else 1)
elif args[:2] == ["secret", "create"]:
  name = args[-2]
  secret = sys.stdin.buffer.read()
  if not secret:
    raise SystemExit(2)
  s["secrets"][name] = {"Spec": {"Name": name, "Labels": labels(args)}}
  save()
elif args[:2] == ["secret", "inspect"]:
  print(json.dumps([s["secrets"][args[2]]]))
elif args[:2] == ["secret", "rm"]:
  del s["secrets"][args[2]]; save()
elif args[0] == "run":
  if "--network" not in args:
    raise SystemExit(2)
  network = args[args.index("--network") + 1]
  if network == "none":
    raise SystemExit(0)
  if network != "net-1" or "--entrypoint" not in args:
    raise SystemExit(2)
  config = json.loads(sys.stdin.buffer.read())
  client_id = "keycloakctl-bootstrap-admin-" + s.get("run_id", "a" * 32)
  if config != {"action": "inspect", "client_id": client_id}:
    raise SystemExit(2)
  print(json.dumps({"client_id": client_id,
    "client_resource_id": "client-resource-1", "user_id": "user-resource-1"}))
elif args[:2] == ["volume", "create"]:
  name = args[-1]
  s["volumes"][name] = {"Name": name, "Labels": labels(args),
    "Mountpoint": "/fake/volumes/" + name}
  save(); print(name)
elif args[:2] == ["volume", "inspect"]:
  print(json.dumps([s["volumes"][args[2]]]))
elif args[:2] == ["volume", "exists"]:
  raise SystemExit(0 if args[2] in s["volumes"] else 1)
elif args[:2] == ["volume", "rm"]:
  del s["volumes"][args[2]]; save()
elif args[:2] == ["network", "create"]:
  s["networks"]["net-1"] = {"id": "net-1", "name": args[-1],
    "Labels": labels(args), "internal": True}
  save(); print("net-1")
elif args[:2] == ["network", "inspect"]:
  value = s["networks"].get(args[2])
  if value is None:
    value = next((item for item in s["networks"].values() if item.get("name") == args[2]), None)
  if value is None: raise SystemExit(1)
  print(json.dumps([value]))
elif args[:2] == ["network", "exists"]:
  exists = args[2] in s["networks"] or any(v.get("name") == args[2] for v in s["networks"].values())
  raise SystemExit(0 if exists else 1)
elif args[:2] == ["network", "rm"]:
  del s["networks"][args[2]]; save()
elif args[0] == "create":
  role = labels(args)["io.decent.lifecycle.role"]
  network_id = args[args.index("--network") + 1]
  alias = args[args.index("--network-alias") + 1]
  if "-p" in args:
    bindings = {}
    index = 0
    while index < len(args):
      if args[index] == "-p":
        host, host_port, container_port = args[index + 1].rsplit(":", 2)
        if host.startswith("["): host = host[1:-1]
        host_port, container_port = int(host_port), int(container_port)
        bindings.setdefault(str(container_port)+"/tcp", []).append(
          {"HostIp": host, "HostPort": str(host_port)})
        index += 2
      else:
        index += 1
    container_port = None
  else:
    bindings = {}
    container_port = None
  cid = "ctr-" + role
  mounts = []
  index = 0
  while index < len(args):
    if args[index] == "--volume":
      source, destination, mode = args[index + 1].split(":", 2)
      if mode == "ro":
        mounts.append({"Type": "bind", "Source": source,
          "Destination": destination, "RW": False})
      else:
        mounts.append({"Type": "volume", "Name": source,
          "Destination": destination, "RW": True})
      index += 2
    else:
      index += 1
  image_index = next(i for i, value in enumerate(args) if value.startswith("sha256:"))
  s["containers"][cid] = {"Id": cid, "Image": args[image_index],
    "Config": {"Labels": labels(args), "Cmd": args[image_index+1:]}, "Mounts": mounts,
    "State": {"Running": False},
    "HostConfig": {"PortBindings": bindings},
    "NetworkSettings": {"Networks": {"network": {"NetworkID": network_id,
      "Aliases": [alias]}}}}
  save(); print(cid)
elif args[0] == "inspect":
  value = s["containers"].get(args[1])
  if value is None:
    value = next((item for item in s["containers"].values()
      if item.get("Config", {}).get("Labels", {}).get("io.decent.lifecycle.name") == args[1]), None)
  if value is None: raise SystemExit(1)
  if os.environ.get("FAKE_READBACK_MISMATCH") == "1":
    value = json.loads(json.dumps(value)); value["Image"] = "sha256:" + "f"*64
  print(json.dumps([value]))
elif args[:2] == ["container", "exists"]:
  exists = args[2] in s["containers"] or any(
    item.get("Config", {}).get("Labels", {}).get("io.decent.lifecycle.name") == args[2]
    for item in s["containers"].values())
  raise SystemExit(0 if exists else 1)
elif args[0] == "start":
  s["started"] = s.get("started", []) + [args[1]]
  s["containers"][args[1]]["State"]["Running"] = True
  save(); print(args[1])
elif args[0] == "rm":
  s["removed"] = s.get("removed", []) + [args[-1]]
  s["containers"].pop(args[-1], None); save()
else:
  raise SystemExit(2)
''')
    self.env = {**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}",
      "FAKE_EVENTS": str(self.events), "FAKE_STATE": str(self.state),
      "FAKE_PYTHON": sys.executable}
    self.adapter = remote.TailscalePodmanAdapter(target=TARGET, run_id=RUN,
      provider_image_id=PROVIDER, rp_fixture_image_id=RP, timeout=5)

  def _executable(self, name, source):
    path = self.bin / name
    source = textwrap.dedent(source)
    shebang = "#!/usr/bin/env python3\n"
    if not source.startswith(shebang):
      raise ValueError("fake executable requires the expected Python shebang")
    source = "#!" + sys.executable + "\n" + source[len(shebang):]
    path.write_text(source)
    path.chmod(0o755)

  def _state(self):
    return json.loads(self.state.read_text())

  def _events(self):
    return [json.loads(line) for line in self.events.read_text().splitlines()]

  def _create_network(self):
    self.adapter.create_network({"name": f"issue74-{RUN}",
      "labels": LABELS, "private": True})
    self.adapter.create_volume({"name": f"issue74-keycloak-data-{RUN}",
      "labels": LABELS, "private": True})

  def _container_spec(self):
    return {"role": "keycloak", "name": f"issue74-keycloak-{RUN}",
      "labels": LABELS, "image_id": PROVIDER, "network_id": "net-1",
      "aliases": ["keycloak"], "private_network": True,
      "host_address": TARGET["ip_address"], "host_port": 18080,
      "container_port": 8080, "admin_host_port": None,
      "data_volume": f"issue74-keycloak-data-{RUN}"}

  def test_temporary_admin_removal_returns_exact_absence_readback(self):
    proof = {"admin_absent": True, "realm_absent": True, "verifier_absent": True}
    with patch.object(self.adapter, "_run_admin_action", return_value=proof):
      result = self.adapter.remove_temporary_admin_account(
          "keycloakctl-bootstrap-admin-" + RUN, "admin-user-id")
    self.assertEqual(proof, result)

  def test_v6_caddy_artifact_reader_returns_exact_hash_bound_bytes(self):
    caddyfile = b"site.example { respond / 403 }\\n"
    assetlinks = b"{\\\"assetlinks\\\":[]}\\n"
    adapter = remote.TailscalePodmanAdapter(target=TARGET, run_id=RUN,
      provider_image_id=PROVIDER, rp_fixture_image_id=RP,
      bound_intent_sha256="a" * 64, caddy_image_id="sha256:" + "3" * 64,
      caddyfile_sha256=sha256(caddyfile).hexdigest(),
      assetlinks_sha256=sha256(assetlinks).hexdigest(), caddy_tls=TLS,
      caddyfile_bytes=caddyfile, assetlinks_bytes=assetlinks)
    self.assertEqual(caddyfile, adapter.caddy_artifact_bytes("caddyfile", None, RUN))
    self.assertEqual(assetlinks, adapter.caddy_artifact_bytes("assetlinks", None, RUN))
    with self.assertRaises(remote.RemoteOperationRejected):
      adapter.caddy_artifact_bytes("realm-marker-config", None, RUN)
    with self.assertRaises(remote.RemoteOperationRejected):
      adapter.caddy_artifact_bytes("caddyfile", None, "b" * 32)

  def test_v6_remote_helper_creates_backends_with_no_published_host_ports(self):
    adapter = remote.TailscalePodmanAdapter(target=TARGET, run_id=RUN,
      provider_image_id=PROVIDER, rp_fixture_image_id=RP,
      bound_intent_sha256="a" * 64, caddy_image_id="sha256:" + "3" * 64,
      caddyfile_sha256="4" * 64, assetlinks_sha256="5" * 64, caddy_tls=TLS, timeout=5)
    with patch.dict(os.environ, self.env, clear=True):
      adapter.create_network({"name": f"issue74-{RUN}",
        "labels": LABELS, "private": True})
      volume = f"issue74-keycloak-data-{RUN}"
      adapter.create_volume({"name": volume, "labels": LABELS, "private": True})
      spec = {"role": "keycloak", "name": f"issue74-keycloak-{RUN}",
        "labels": LABELS, "image_id": PROVIDER, "network_id": "net-1",
        "aliases": ["keycloak"], "private_network": True,
        "host_address": None, "host_port": None, "container_port": 8080,
        "admin_host_port": None, "data_volume": volume,
        "command": ["start-dev", "--proxy-headers=xforwarded", "--proxy-trusted-addresses=caddy"]}
      cid = adapter.create_container(spec)
      self.assertEqual({"id": cid, **spec, "running": False}, adapter.read_container(cid))
    commands = [event[1:] for event in self._events() if event[0] == "podman"]
    create = next(command for command in commands if command[:1] == ["create"])
    self.assertNotIn("-p", create)
    self.assertEqual({}, self._state()["containers"][cid]["HostConfig"]["PortBindings"])

  def test_v6_caddy_container_binds_exact_ingress_and_readonly_tls_sources(self):
    from scripts import issue74_remote_adapter as remote_adapter

    tls = {"source": "tailscale-issued-https",
      "certificate_ref": ".local/share/tailscale/certs/host.crt",
      "private_key_ref": ".local/share/tailscale/certs/host.key",
      "directory_mode": "0700", "private_key_mode": "0600",
      "mount_mode": "read-only"}
    caddy_image = "sha256:" + "3" * 64
    adapter = remote_adapter.TailscalePodmanAdapter(target=TARGET, run_id=RUN,
      provider_image_id=PROVIDER, rp_fixture_image_id=RP,
      bound_intent_sha256="5" * 64, caddy_image_id=caddy_image,
      caddyfile_sha256="6" * 64, assetlinks_sha256="7" * 64,
      caddy_tls=tls, timeout=5)
    spec = {"role": "caddy", "name": f"issue74-caddy-{RUN}",
      "labels": LABELS, "image_id": caddy_image, "network_id": "net-1",
      "aliases": ["caddy"], "private_network": True,
      "host_address": TARGET["ip_address"],
      "published_ports": [{"host_port": 443, "container_port": 443},
        {"host_port": 8443, "container_port": 8443}],
      "mounts": [
        {"source": f"$HOME/.local/state/keycloakctl/runs/{RUN}/Caddyfile",
         "destination": "/etc/caddy/Caddyfile", "read_only": True},
        {"source": f"$HOME/.local/state/keycloakctl/runs/{RUN}/assetlinks.json",
         "destination": "/run/keycloakctl/assetlinks/assetlinks.json", "read_only": True},
        {"source": "$HOME/.local/share/tailscale/certs/host.crt",
         "destination": "/run/keycloakctl/tls/certificate.pem", "read_only": True},
        {"source": "$HOME/.local/share/tailscale/certs/host.key",
         "destination": "/run/keycloakctl/tls/private-key.pem", "read_only": True}],
    }
    adapter._validate_container_spec(spec)
    altered = json.loads(json.dumps(spec))
    altered["mounts"][3]["source"] = "$HOME/.local/share/tailscale/certs/other.key"
    with self.assertRaises(remote_adapter.RemoteOperationRejected):
      adapter._validate_container_spec(altered)
    with self.assertRaises(remote_adapter.RemoteOperationRejected):
      remote_adapter.TailscalePodmanAdapter(target=TARGET, run_id=RUN,
        provider_image_id=PROVIDER, rp_fixture_image_id=RP,
        bound_intent_sha256="5" * 64, caddy_image_id=caddy_image,
        caddyfile_sha256="6" * 64, assetlinks_sha256="7" * 64, timeout=5)

  def test_v6_caddy_container_binds_only_exact_tailscale_ingress_ports(self):
    caddy_image = "sha256:" + "3" * 64
    caddyfile = b"{\n  # sealed test Caddyfile\n}\n"
    assetlinks = b"[]\n"
    caddyfile_sha256 = sha256(caddyfile).hexdigest()
    assetlinks_sha256 = sha256(assetlinks).hexdigest()
    adapter = remote.TailscalePodmanAdapter(target=TARGET, run_id=RUN,
      provider_image_id=PROVIDER, rp_fixture_image_id=RP,
      bound_intent_sha256="a" * 64, caddy_image_id=caddy_image,
      caddyfile_sha256=caddyfile_sha256, assetlinks_sha256=assetlinks_sha256,
      caddy_tls=TLS, timeout=5)
    tls_home = self.root / "remote-home-caddy"
    tls_dir = tls_home / Path(TLS["certificate_ref"]).parent
    tls_dir.mkdir(parents=True, mode=0o700)
    tls_dir.chmod(0o700)
    (tls_dir / Path(TLS["certificate_ref"]).name).write_bytes(b"certificate test bytes")
    private_key_path = tls_dir / Path(TLS["private_key_ref"]).name
    private_key_path.write_bytes(b"private key test bytes")
    private_key_path.chmod(0o600)
    test_env = {**self.env, "HOME": str(tls_home)}
    with patch.dict(os.environ, test_env, clear=True):
      adapter.create_network({"name": f"issue74-{RUN}",
        "labels": LABELS, "private": True})
      caddyfile_record = adapter.stage_config("caddyfile", caddyfile, 0o600, 0o700)
      assetlinks_record = adapter.stage_config("assetlinks", assetlinks, 0o600, 0o700)
      caddyfile_path = caddyfile_record["path"]
      assetlinks_path = assetlinks_record["path"]
    spec = {"role": "caddy", "name": f"issue74-caddy-{RUN}",
      "labels": LABELS, "image_id": caddy_image, "network_id": "net-1",
      "aliases": ["caddy"], "private_network": True,
      "host_address": TARGET["ip_address"],
      "published_ports": [
        {"host_port": 443, "container_port": 443},
        {"host_port": 8443, "container_port": 8443}],
      "mounts": [
        {"source": caddyfile_path, "destination": "/etc/caddy/Caddyfile", "read_only": True},
        {"source": assetlinks_path, "destination": "/run/keycloakctl/assetlinks/assetlinks.json", "read_only": True},
        {"source": "$HOME/" + TLS["certificate_ref"],
         "destination": "/run/keycloakctl/tls/certificate.pem", "read_only": True},
        {"source": "$HOME/" + TLS["private_key_ref"],
         "destination": "/run/keycloakctl/tls/private-key.pem", "read_only": True}],
    }
    with patch.dict(os.environ, test_env, clear=True):
      cid = adapter.create_container(spec)
      self.assertEqual({"id": cid, **spec, "running": False},
                       adapter.read_container(cid))
    state = self._state()
    self.assertEqual({
      "443/tcp": [{"HostIp": TARGET["ip_address"], "HostPort": "443"}],
      "8443/tcp": [{"HostIp": TARGET["ip_address"], "HostPort": "8443"}],
    }, state["containers"][cid]["HostConfig"]["PortBindings"])
    commands = [event[1:] for event in self._events() if event[0] == "podman"]
    create = next(command for command in commands if command[:1] == ["create"])
    self.assertEqual(["-p", "100.64.0.2:443:443"], create[create.index("-p"):create.index("-p") + 2])
    self.assertIn("100.64.0.2:8443:8443", create)
    mounts = self._state()["containers"][cid]["Mounts"]
    self.assertEqual(4, len(mounts))
    self.assertEqual([
      str(tls_home / ".local/state/keycloakctl/runs" / RUN / "Caddyfile"),
      str(tls_home / ".local/state/keycloakctl/runs" / RUN / "assetlinks.json"),
      str(tls_home / TLS["certificate_ref"]),
      str(tls_home / TLS["private_key_ref"])], [mount["Source"] for mount in mounts])
    self.assertTrue(all(mount["RW"] is False for mount in mounts))
    self.assertIn(str(tls_home / TLS["certificate_ref"]) + ":/run/keycloakctl/tls/certificate.pem:ro", create)
    self.assertIn(str(tls_home / TLS["private_key_ref"]) + ":/run/keycloakctl/tls/private-key.pem:ro", create)

  def test_caddy_tls_private_key_mode_mismatch_blocks_container_mutation(self):
    caddy_image = "sha256:" + "3" * 64
    caddyfile = b"sealed caddyfile"
    assetlinks = b"[]"
    adapter = remote.TailscalePodmanAdapter(target=TARGET, run_id=RUN,
      provider_image_id=PROVIDER, rp_fixture_image_id=RP,
      bound_intent_sha256="a" * 64, caddy_image_id=caddy_image,
      caddyfile_sha256=sha256(caddyfile).hexdigest(),
      assetlinks_sha256=sha256(assetlinks).hexdigest(), caddy_tls=TLS, timeout=5)
    home = self.root / "remote-home-bad-key-mode"
    tls_dir = home / Path(TLS["certificate_ref"]).parent
    tls_dir.mkdir(parents=True, mode=0o700)
    tls_dir.chmod(0o700)
    (tls_dir / Path(TLS["certificate_ref"]).name).write_bytes(b"certificate")
    key = tls_dir / Path(TLS["private_key_ref"]).name
    key.write_bytes(b"private key")
    key.chmod(0o644)
    test_env = {**self.env, "HOME": str(home)}
    with patch.dict(os.environ, test_env, clear=True):
      adapter.create_network({"name": f"issue74-{RUN}", "labels": LABELS, "private": True})
      caddyfile_record = adapter.stage_config("caddyfile", caddyfile, 0o600, 0o700)
      assetlinks_record = adapter.stage_config("assetlinks", assetlinks, 0o600, 0o700)
      spec = {"role": "caddy", "name": f"issue74-caddy-{RUN}",
        "labels": LABELS, "image_id": caddy_image, "network_id": "net-1",
        "aliases": ["caddy"], "private_network": True,
        "host_address": TARGET["ip_address"],
        "published_ports": [{"host_port": 443, "container_port": 443},
          {"host_port": 8443, "container_port": 8443}],
        "mounts": [
          {"source": caddyfile_record["path"], "destination": "/etc/caddy/Caddyfile", "read_only": True},
          {"source": assetlinks_record["path"], "destination": "/run/keycloakctl/assetlinks/assetlinks.json", "read_only": True},
          {"source": "$HOME/" + TLS["certificate_ref"], "destination": "/run/keycloakctl/tls/certificate.pem", "read_only": True},
          {"source": "$HOME/" + TLS["private_key_ref"], "destination": "/run/keycloakctl/tls/private-key.pem", "read_only": True}]}
      with self.assertRaises(remote.RemoteOperationRejected):
        adapter.create_container(spec)
    commands = [event[1:] for event in self._events() if event[0] == "podman"]
    self.assertFalse(any(command[:1] == ["create"] for command in commands))
    self.assertEqual({}, self._state()["containers"])

  def test_caddy_tls_symlink_source_blocks_container_mutation(self):
    caddy_image = "sha256:" + "3" * 64
    caddyfile = b"sealed caddyfile"
    assetlinks = b"[]"
    adapter = remote.TailscalePodmanAdapter(target=TARGET, run_id=RUN,
      provider_image_id=PROVIDER, rp_fixture_image_id=RP,
      bound_intent_sha256="a" * 64, caddy_image_id=caddy_image,
      caddyfile_sha256=sha256(caddyfile).hexdigest(),
      assetlinks_sha256=sha256(assetlinks).hexdigest(), caddy_tls=TLS, timeout=5)
    home = self.root / "remote-home-symlink-tls"
    tls_dir = home / Path(TLS["certificate_ref"]).parent
    tls_dir.mkdir(parents=True, mode=0o700)
    tls_dir.chmod(0o700)
    certificate = tls_dir / Path(TLS["certificate_ref"]).name
    certificate.write_bytes(b"certificate")
    certificate.chmod(0o600)
    outside_key = self.root / "outside-private-key"
    outside_key.write_bytes(b"private key")
    outside_key.chmod(0o600)
    key = tls_dir / Path(TLS["private_key_ref"]).name
    key.symlink_to(outside_key)
    with patch.dict(os.environ, {**self.env, "HOME": str(home)}, clear=True):
      adapter.create_network({"name": f"issue74-{RUN}", "labels": LABELS, "private": True})
      caddyfile_record = adapter.stage_config("caddyfile", caddyfile, 0o600, 0o700)
      assetlinks_record = adapter.stage_config("assetlinks", assetlinks, 0o600, 0o700)
      spec = {"role": "caddy", "name": f"issue74-caddy-{RUN}",
        "labels": LABELS, "image_id": caddy_image, "network_id": "net-1",
        "aliases": ["caddy"], "private_network": True,
        "host_address": TARGET["ip_address"],
        "published_ports": [{"host_port": 443, "container_port": 443},
          {"host_port": 8443, "container_port": 8443}],
        "mounts": [
          {"source": caddyfile_record["path"], "destination": "/etc/caddy/Caddyfile", "read_only": True},
          {"source": assetlinks_record["path"], "destination": "/run/keycloakctl/assetlinks/assetlinks.json", "read_only": True},
          {"source": "$HOME/" + TLS["certificate_ref"], "destination": "/run/keycloakctl/tls/certificate.pem", "read_only": True},
          {"source": "$HOME/" + TLS["private_key_ref"], "destination": "/run/keycloakctl/tls/private-key.pem", "read_only": True}]}
      with self.assertRaises(remote.RemoteOperationRejected):
        adapter.create_container(spec)
    commands = [event[1:] for event in self._events() if event[0] == "podman"]
    self.assertFalse(any(command[:1] == ["create"] for command in commands))
    self.assertEqual({}, self._state()["containers"])
    self.assertEqual(b"private key", outside_key.read_bytes())

  def test_actual_remote_helper_create_readback_remove_and_command_argv(self):
    with patch.dict(os.environ, self.env, clear=True):
      self._create_network()
      cid = self.adapter.create_container(self._container_spec())
      observed = self.adapter.read_container(cid)
      self.assertEqual({"id": cid, **self._container_spec(), "running": False}, observed)
      self.adapter.remove_exact_resource("keycloak-container", cid)
    events = self._events()
    starts = [i for i, event in enumerate(events) if event[:2] == ["podman", "start"]]
    inspects = [i for i, event in enumerate(events) if event[:2] == ["podman", "inspect"]]
    self.assertFalse(starts)
    self.assertTrue(inspects)
    self.assertEqual({}, self._state()["containers"])
    self.assertEqual([cid], self._state()["removed"])
    commands = [event[1:] for event in events if event[0] == "podman"]
    create_index = next(i for i, command in enumerate(commands) if command[:1] == ["create"])
    postcreate_inspects = [command for command in commands[create_index + 1:]
      if command[:1] == ["inspect"] or command[:2] == ["network", "inspect"]]
    self.assertIn(["inspect", cid], postcreate_inspects)
    self.assertIn(["network", "inspect", "net-1"], postcreate_inspects)
    expected_create = ["create", "--pull=never", "--name",
      f"issue74-keycloak-{RUN}", "--network", "net-1", "--network-alias",
      "keycloak", "--label", f"io.decent.lifecycle.run-id={RUN}", "--label",
      "io.decent.lifecycle.role=keycloak", "--label",
      f"io.decent.lifecycle.name=issue74-keycloak-{RUN}", "-p",
      "100.64.0.2:18080:8080", "--volume",
      f"issue74-keycloak-data-{RUN}:/opt/keycloak/data:Z,U", PROVIDER]
    self.assertEqual(expected_create, commands[create_index])
    ssh = next(event for event in events if event[0] == "tailscale" and event[1] == "ssh")
    self.assertEqual("runner@target.example.ts.net", ssh[2])
    self.assertEqual("python3", shlex.split(ssh[3])[0])
    self.assertIn("create", [event[1] for event in events if event[0] == "podman"])

  def test_actual_remote_helper_resolves_resources_by_exact_run_locator(self):
    with patch.dict(os.environ, self.env, clear=True):
      self._create_network()
      cid = self.adapter.create_container(self._container_spec())
      network = self.adapter.read_resource_by_locator("network", f"issue74-{RUN}")
      volume = self.adapter.read_resource_by_locator(
          "keycloak-data-volume", f"issue74-keycloak-data-{RUN}")
      container = self.adapter.read_resource_by_locator(
          "keycloak-container", f"issue74-keycloak-{RUN}")
      self.assertEqual("net-1", network["id"])
      self.assertEqual(f"issue74-keycloak-data-{RUN}", volume["name"])
      self.assertEqual(cid, container["id"])
      self.adapter.remove_exact_resource("keycloak-container", cid)
      self.assertIsNone(self.adapter.read_resource_by_locator(
          "keycloak-container", f"issue74-keycloak-{RUN}"))

  def test_remote_create_container_leaves_container_stopped(self):
    with patch.dict(os.environ, self.env, clear=True):
      self._create_network()
      cid = self.adapter.create_container(self._container_spec())
      observed = self.adapter.read_container(cid)
    self.assertIs(observed["running"], False)
    commands = [event[1:] for event in self._events() if event[0] == "podman"]
    self.assertFalse(any(command[:1] == ["start"] for command in commands))
    self.assertEqual([], self._state().get("started", []))

  def test_remote_start_requires_exact_readback(self):
    with patch.dict(os.environ, self.env, clear=True):
      self._create_network()
      cid = self.adapter.create_container(self._container_spec())
      started = self.adapter.start_container(cid)
    self.assertIs(started["running"], True)
    self.assertEqual([cid], self._state()["started"])

  def test_keycloak_container_requires_owned_database_volume_before_create(self):
    with patch.dict(os.environ, self.env, clear=True):
      self.adapter.create_network({"name": f"issue74-{RUN}",
        "labels": LABELS, "private": True})
      with self.assertRaises(remote.RemoteOperationRejected):
        self.adapter.create_container(self._container_spec())
    commands = [event[1:] for event in self._events() if event[0] == "podman"]
    self.assertFalse(any(command[:1] == ["create"] for command in commands))

  def test_run_scoped_keycloak_volume_create_readback_and_removal(self):
    spec = {"name": f"issue74-keycloak-data-{RUN}", "labels": LABELS,
            "private": True}
    with patch.dict(os.environ, self.env, clear=True):
      self.assertEqual(spec["name"], self.adapter.create_volume(spec))
      observed = self.adapter.read_volume(spec["name"])
      self.adapter.remove_volume(spec["name"])
    self.assertEqual({"name": spec["name"], "labels": LABELS,
                      "owner_run_id": RUN, "private": True}, observed)
    self.assertNotIn(spec["name"], self._state()["volumes"])

  def test_existing_volume_name_is_a_collision_and_is_not_reused_or_overwritten(self):
    name = f"issue74-keycloak-data-{RUN}"
    state = self._state()
    foreign = {"Name": name, "Labels": {"io.decent.lifecycle.run-id": "b" * 32},
               "Mountpoint": "/fake/volumes/foreign-data"}
    state["volumes"][name] = foreign
    self.state.write_text(json.dumps(state))
    before = self._state()
    with patch.dict(os.environ, self.env, clear=True):
      with self.assertRaises(remote.RemoteOperationRejected):
        self.adapter.create_volume({"name": name, "labels": LABELS, "private": True})
    self.assertEqual(before, self._state())
    commands = [event[1:] for event in self._events() if event[0] == "podman"]
    self.assertFalse(any(command[:2] == ["volume", "create"] for command in commands))

  def test_exact_resource_volume_readback_and_removal_verify_absence(self):
    name = f"issue74-keycloak-data-{RUN}"
    with patch.dict(os.environ, self.env, clear=True):
      self.adapter.create_volume({"name": name, "labels": LABELS, "private": True})
      self.assertEqual({"name": name, "labels": LABELS,
                        "owner_run_id": RUN, "private": True},
                       self.adapter.read_exact_resource("keycloak-data-volume", name))
      self.adapter.remove_exact_resource("keycloak-data-volume", name)
      self.assertIsNone(self.adapter.read_exact_resource("keycloak-data-volume", name))
    self.assertNotIn(name, self._state()["volumes"])

  def test_bootstrap_admin_script_uses_real_shell_line_terminators(self):
    volume = f"issue74-keycloak-data-{RUN}"
    with patch.dict(os.environ, self.env, clear=True):
      self.adapter.create_volume({"name": volume, "labels": LABELS, "private": True})
      self.adapter.bootstrap_admin(data_volume=volume)

    commands = [event[1:] for event in self._events() if event[0] == "podman"]
    helper_run = next(command for command in commands
                      if command[:1] == ["run"]
                      and command[command.index("--network") + 1] == "none")
    script = helper_run[helper_run.index("-c") + 1]
    self.assertIn("\n", script)
    self.assertNotIn("\\n", script)
    self.assertEqual("set -eu", script.splitlines()[0])
    self.assertIn("exec /opt/keycloak/bin/kc.sh bootstrap-admin service", script)

  def test_public_cli_rejects_v5_deploy_before_production_adapter_or_remote_tools(self):
    import contextlib
    import io
    from hashlib import sha256
    from scripts import keycloakctl_cli
    from scripts.test_issue74_deploy_plan import CONFIG as DEPLOY_CONFIG
    from scripts.test_issue74_target_lifecycle import make_intent

    intent = make_intent()
    intent["target"].update(TARGET)
    intent_raw = json.dumps(intent, sort_keys=True, separators=(",", ":")).encode()
    config = {"profile": "readiness", "remote": {
        "target_dns_name": TARGET["dns_name"],
        "target_user": TARGET["os_account"]}}
    state = {"run_id": RUN, "profile": "readiness"}
    plan = {"schema_version": 1, "run_id": RUN,
            "intent_sha256": sha256(intent_raw).hexdigest()}
    run_dir = self.root / "target/keycloakctl/runs" / RUN
    run_dir.mkdir(parents=True, mode=0o700)
    run_dir.chmod(0o700)
    (run_dir / "manifest.json").write_bytes(b"{}")
    (run_dir / "manifest.json").chmod(0o600)
    output = io.StringIO()
    errors = io.StringIO()

    def checked_run(args):
      args.config_raw = DEPLOY_CONFIG
      return state, config

    with (patch.dict(os.environ, self.env, clear=True),
          patch.object(keycloakctl_cli, "ROOT", self.root),
          patch.object(keycloakctl_cli, "config_fields", return_value={
              "profile": {"enum": ["dev", "ci", "readiness", "qualification"]}}),
          patch.object(keycloakctl_cli, "authorize"),
          patch.object(keycloakctl_cli, "guard_phase"),
          patch.object(keycloakctl_cli, "checked_run", side_effect=checked_run),
          patch.object(keycloakctl_cli, "publish_target_and_intent",
                       return_value=(intent, "runner@host.example", "a" * 64)),
          patch.object(keycloakctl_cli, "execute_deploy_plan", return_value=plan),
          patch.object(keycloakctl_cli, "TARGET_ADAPTER_FACTORY", None),
          contextlib.redirect_stdout(output),
          contextlib.redirect_stderr(errors)):
      result = keycloakctl_cli.main(["deploy", "--run-id", RUN,
                                     "--config", "unused.json", "--allow-live"])

    self.assertEqual(2, result)
    self.assertIn("deploy requires a schema-v6 run-intent", errors.getvalue())
    self.assertEqual("", output.getvalue())
    self.assertFalse(self.events.exists())
    self.assertEqual({"containers": {}, "networks": {}, "run_id": RUN,
                      "secrets": {}, "volumes": {}}, self._state())

  def test_v6_caddy_artifacts_stage_by_exact_hash_and_read_back_private_bytes(self):
    from hashlib import sha256
    caddyfile = b"https://example.ts.net:443 {\n  respond 404\n}\n"
    assetlinks = b'{"relation":["delegate_permission/common.handle_all_urls"]}'
    caddy_hash = sha256(caddyfile).hexdigest()
    assetlinks_hash = sha256(assetlinks).hexdigest()
    caddy_image = "sha256:" + "3" * 64
    unbound = remote.TailscalePodmanAdapter(target=TARGET, run_id=RUN,
      provider_image_id=PROVIDER, rp_fixture_image_id=RP, timeout=5)
    with self.assertRaises(remote.RemoteOperationRejected):
      unbound.stage_config("caddyfile", caddyfile, 0o600, 0o700)
    with self.assertRaises(remote.RemoteOperationRejected):
      remote.TailscalePodmanAdapter(target=TARGET, run_id=RUN,
        provider_image_id=PROVIDER, rp_fixture_image_id=RP,
        caddy_image_id=caddy_image, caddyfile_sha256=caddy_hash,
        assetlinks_sha256=assetlinks_hash, timeout=5)
    intent_hash = "5" * 64
    adapter = remote.TailscalePodmanAdapter(target=TARGET, run_id=RUN,
      provider_image_id=PROVIDER, rp_fixture_image_id=RP,
      bound_intent_sha256=intent_hash,
      caddy_image_id=caddy_image, caddyfile_sha256=caddy_hash,
      assetlinks_sha256=assetlinks_hash, caddy_tls=TLS, timeout=5)
    home = self.root / "remote-home-v6"
    home.mkdir(mode=0o700)
    with patch.dict(os.environ, {**self.env, "HOME": str(home)}, clear=True):
      self.assertTrue(adapter.image_present(caddy_image))
      before_unbound = len([event for event in self._events()
                            if event[:2] == ["tailscale", "ssh"]])
      with self.assertRaises(remote.RemoteOperationRejected):
        adapter.image_present("sha256:" + "4" * 64)
      self.assertEqual(before_unbound, len([event for event in self._events()
                                           if event[:2] == ["tailscale", "ssh"]]))
      caddy_path = adapter.stage_config("caddyfile", caddyfile, 0o600, 0o700)
      links_path = adapter.stage_config("assetlinks", assetlinks, 0o600, 0o700)
      self.assertEqual({"bytes": caddyfile, "mode": 0o600, "directory_mode": 0o700},
                       adapter.read_staged_config(caddy_path["path"]))
      self.assertEqual({"bytes": assetlinks, "mode": 0o600, "directory_mode": 0o700},
                       adapter.read_staged_config(links_path["path"]))
      with self.assertRaises(remote.RemoteOperationRejected):
        adapter.stage_config("caddyfile", assetlinks, 0o600, 0o700)
    self.assertEqual(caddyfile, (home / ".local/state/keycloakctl/runs" / RUN / "Caddyfile").read_bytes())
    self.assertEqual(assetlinks, (home / ".local/state/keycloakctl/runs" / RUN / "assetlinks.json").read_bytes())
    events = [event for event in self._events() if event[:2] == ["tailscale", "ssh"]]
    self.assertEqual(5, len(events))
    self.assertTrue(all(caddyfile.decode() not in json.dumps(event) for event in events))
    self.assertTrue(all(assetlinks.decode() not in json.dumps(event) for event in events))
    self.assertTrue(any(caddy_image in json.dumps(event) for event in events))

  def test_image_present_requires_exact_inspected_immutable_id(self):
    caddy_image = "sha256:" + "3" * 64
    adapter = remote.TailscalePodmanAdapter(target=TARGET, run_id=RUN,
      provider_image_id=PROVIDER, rp_fixture_image_id=RP,
      bound_intent_sha256="a" * 64, caddy_image_id=caddy_image,
      caddyfile_sha256="4" * 64, assetlinks_sha256="5" * 64, caddy_tls=TLS, timeout=5)
    with patch.dict(os.environ, self.env, clear=True):
      self.assertTrue(adapter.image_present(caddy_image))
    commands = [event[1:] for event in self._events() if event[0] == "podman"]
    self.assertTrue(any(command[:2] == ["image", "inspect"] for command in commands))

    before = len(self._events())
    with patch.dict(os.environ, {**self.env, "FAKE_IMAGE_ID_MISMATCH": "1"}, clear=True):
      with self.assertRaises(remote.RemoteOperationRejected):
        adapter.image_present(caddy_image)
    after = self._events()[before:]
    self.assertTrue(any(event[:3] == ["podman", "image", "inspect"] for event in after))

  def test_actual_remote_helper_stages_and_reads_private_config_through_stdin(self):
    data = b'{"realm":"issue74-' + RUN.encode("ascii") + b'","enabled":true}'
    home = self.root / "remote-home"
    home.mkdir(mode=0o700)
    path = f"$HOME/.local/state/keycloakctl/runs/{RUN}/realm-marker-config.json"
    with patch.dict(os.environ, {**self.env, "HOME": str(home)}, clear=True):
      staged = self.adapter.stage_config("realm-marker-config", data, 0o600, 0o700)
      observed = self.adapter.read_staged_config(path)

    self.assertEqual({"path": path, "sha256": sha256(data).hexdigest(),
                      "file_mode": 0o600, "directory_mode": 0o700}, staged)
    self.assertEqual({"bytes": data, "mode": 0o600, "directory_mode": 0o700}, observed)
    target = home / ".local/state/keycloakctl/runs" / RUN / "realm-marker-config.json"
    self.assertEqual(data, target.read_bytes())
    self.assertEqual(0o600, target.stat().st_mode & 0o777)
    self.assertEqual(0o700, target.parent.stat().st_mode & 0o777)
    ssh = [event for event in self._events() if event[:2] == ["tailscale", "ssh"]]
    self.assertEqual(2, len(ssh))
    self.assertTrue(all(data.decode("ascii") not in json.dumps(event) for event in ssh))

  def test_actual_remote_helper_removes_verified_configs_and_private_run_directory(self):
    data = b'{"realm":"issue74-' + RUN.encode("ascii") + b'","enabled":true}'
    home = self.root / "remote-home-cleanup"
    home.mkdir(mode=0o700)
    path = f"$HOME/.local/state/keycloakctl/runs/{RUN}/realm-marker-config.json"
    with patch.dict(os.environ, {**self.env, "HOME": str(home)}, clear=True):
      self.adapter.stage_config("realm-marker-config", data, 0o600, 0o700)
      self.assertFalse(self.adapter.private_directory_absent(RUN, self.root))
      with self.assertRaises(remote.RemoteOperationRejected):
        self.adapter.remove_derived_config(path, "0" * 64)
      self.assertFalse(self.adapter.derived_config_absent(path))
      self.adapter.remove_derived_config(path, sha256(data).hexdigest())
      self.assertTrue(self.adapter.derived_config_absent(path))
      self.assertFalse(self.adapter.private_directory_absent(RUN, self.root))
      self.adapter.remove_private_directory(RUN, self.root)
      self.assertTrue(self.adapter.private_directory_absent(RUN, self.root))
    run_dir = home / ".local/state/keycloakctl/runs" / RUN
    self.assertFalse(run_dir.exists())
    self.assertFalse(run_dir.is_symlink())

  def test_actual_remote_helper_staging_is_write_once_and_rejects_symlink_parents(self):
    data = b'{"realm":"issue74-' + RUN.encode("ascii") + b'","enabled":true}'
    changed = b'{"realm":"foreign","enabled":true}'
    home = self.root / "remote-home"
    home.mkdir(mode=0o700)
    path = f"$HOME/.local/state/keycloakctl/runs/{RUN}/realm-marker-config.json"
    with patch.dict(os.environ, {**self.env, "HOME": str(home)}, clear=True):
      self.adapter.stage_config("realm-marker-config", data, 0o600, 0o700)
      with self.assertRaises(remote.RemoteOperationRejected):
        self.adapter.stage_config("realm-marker-config", changed, 0o600, 0o700)
    target = home / ".local/state/keycloakctl/runs" / RUN / "realm-marker-config.json"
    self.assertEqual(data, target.read_bytes())
    for mode in (0o644, 0o4600):
      target.chmod(mode)
      with patch.dict(os.environ, {**self.env, "HOME": str(home)}, clear=True):
        with self.assertRaises(remote.RemoteOperationRejected):
          self.adapter.read_staged_config(path)
    target.chmod(0o600)
    target.parent.chmod(0o1700)
    with patch.dict(os.environ, {**self.env, "HOME": str(home)}, clear=True):
      with self.assertRaises(remote.RemoteOperationRejected):
        self.adapter.read_staged_config(path)

    hostile_home = self.root / "hostile-home"
    hostile_home.mkdir(mode=0o700)
    outside = self.root / "outside"
    outside.mkdir(mode=0o700)
    (hostile_home / ".local").symlink_to(outside, target_is_directory=True)
    with patch.dict(os.environ, {**self.env, "HOME": str(hostile_home)}, clear=True):
      with self.assertRaises(remote.RemoteOperationRejected):
        self.adapter.stage_config("client-marker-config", data, 0o600, 0o700)
    self.assertEqual([], list(outside.iterdir()))

  def test_actual_helper_target_identity_mismatch_short_circuits_podman(self):
    env = {**self.env, "FAKE_IDENTITY_MISMATCH": "1"}
    with patch.dict(os.environ, env, clear=True):
      with self.assertRaises(remote.RemoteOperationRejected):
        self._create_network()
    self.assertEqual([], [event for event in self._events() if event[0] == "podman"])
    self.assertEqual({}, self._state()["networks"])

  def test_actual_helper_readback_mismatch_never_starts_created_container(self):
    env = {**self.env, "FAKE_READBACK_MISMATCH": "1"}
    with patch.dict(os.environ, env, clear=True):
      self._create_network()
      with self.assertRaises(remote.RemoteOperationRejected):
        self.adapter.create_container(self._container_spec())
    events = self._events()
    self.assertTrue(any(event[0] == "podman" and event[1] == "inspect"
      for event in events))
    self.assertFalse(any(event[:2] == ["podman", "start"] for event in events))
    self.assertEqual([], self._state().get("started", []))
    self.assertIn("ctr-keycloak", self._state()["containers"])


if __name__ == "__main__":
  unittest.main()