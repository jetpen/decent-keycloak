"""Hermetic public-surface tests for the Tailscale SSH target adapter."""
from __future__ import annotations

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
_AUTO = object()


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
      return {"id": resource_id, **self.container_spec(resource_id)}
    if method == "read_exact_resource":
      kind, rid = resource_id
      if kind == "network":
        return {"id": rid, "name": f"issue74-{RUN}",
            "labels": LABELS, "private": True}
      if kind in ("keycloak-container", "rp-container"):
        return {"id": rid, **self.container_spec(rid)}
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
        "container_port": inner, "admin_host_port": None}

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
        "container_port": inner, "admin_host_port": None}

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
      self.assertEqual({"id": cid, **spec},
                             self.invoke("read_container", resource_id=cid))
    self.assertEqual({"id": "net-1", **net_spec},
                         self.invoke("read_exact_resource", ("network", "net-1")))
    self.assertIsNone(self.invoke("read_exact_resource", ("network", "other"), response=None))
    self.assertIsNone(self.invoke("remove_exact_resource", ("network", "net-1")))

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
    self.state.write_text(json.dumps({"networks": {}, "containers": {}}))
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
  result = subprocess.run([os.environ["FAKE_PYTHON"], *shlex.split(sys.argv[3])[1:]],
    env=os.environ.copy(), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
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
elif args[:2] == ["network", "create"]:
  s["networks"]["net-1"] = {"id": "net-1", "name": args[-1],
    "Labels": labels(args), "internal": True}
  save(); print("net-1")
elif args[:2] == ["network", "inspect"]:
  print(json.dumps([s["networks"][args[2]]]))
elif args[:2] == ["network", "exists"]:
  raise SystemExit(0 if args[2] in s["networks"] else 1)
elif args[:2] == ["network", "rm"]:
  del s["networks"][args[2]]; save()
elif args[0] == "create":
  role = labels(args)["io.decent.lifecycle.role"]
  network_id = args[args.index("--network") + 1]
  alias = args[args.index("--network-alias") + 1]
  host, host_port, container_port = args[args.index("-p") + 1].rsplit(":", 2)
  if host.startswith("["): host = host[1:-1]
  host_port, container_port = int(host_port), int(container_port)
  cid = "ctr-" + role
  s["containers"][cid] = {"Id": cid, "Image": args[-1],
    "Config": {"Labels": labels(args)},
    "HostConfig": {"PortBindings": {str(container_port)+"/tcp":
      [{"HostIp": host, "HostPort": str(host_port)}]}},
    "NetworkSettings": {"Networks": {"network": {"NetworkID": network_id,
      "Aliases": [alias]}}}}
  save(); print(cid)
elif args[0] == "inspect":
  value = s["containers"][args[1]]
  if os.environ.get("FAKE_READBACK_MISMATCH") == "1":
    value = json.loads(json.dumps(value)); value["Image"] = "sha256:" + "f"*64
  print(json.dumps([value]))
elif args[:2] == ["container", "exists"]:
  raise SystemExit(0 if args[2] in s["containers"] else 1)
elif args[0] == "start":
  s["started"] = s.get("started", []) + [args[1]]; save(); print(args[1])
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
    path.write_text(textwrap.dedent(source))
    path.chmod(0o755)

  def _state(self):
    return json.loads(self.state.read_text())

  def _events(self):
    return [json.loads(line) for line in self.events.read_text().splitlines()]

  def _create_network(self):
    self.adapter.create_network({"name": f"issue74-{RUN}",
      "labels": LABELS, "private": True})

  def _container_spec(self):
    return {"role": "keycloak", "name": f"issue74-keycloak-{RUN}",
      "labels": LABELS, "image_id": PROVIDER, "network_id": "net-1",
      "aliases": ["keycloak"], "private_network": True,
      "host_address": TARGET["ip_address"], "host_port": 18080,
      "container_port": 8080, "admin_host_port": None}

  def test_actual_remote_helper_create_readback_remove_and_command_argv(self):
    with patch.dict(os.environ, self.env, clear=True):
      self._create_network()
      cid = self.adapter.create_container(self._container_spec())
      observed = self.adapter.read_container(cid)
      self.assertEqual({"id": cid, **self._container_spec()}, observed)
      self.adapter.remove_exact_resource("keycloak-container", cid)
    events = self._events()
    starts = [i for i, event in enumerate(events) if event[:2] == ["podman", "start"]]
    inspects = [i for i, event in enumerate(events) if event[:2] == ["podman", "inspect"]]
    self.assertTrue(starts)
    self.assertTrue(any(index < starts[0] for index in inspects))
    self.assertEqual({}, self._state()["containers"])
    self.assertEqual([cid], self._state()["removed"])
    commands = [event[1:] for event in events if event[0] == "podman"]
    start_index = next(i for i, command in enumerate(commands) if command[:1] == ["start"])
    prestart_inspects = [command for command in commands[:start_index]
      if command[:1] == ["inspect"] or command[:2] == ["network", "inspect"]]
    self.assertIn(["inspect", cid], prestart_inspects)
    self.assertIn(["network", "inspect", "net-1"], prestart_inspects)
    self.assertLess(commands.index(["create", "--pull=never", "--name",
      f"issue74-keycloak-{RUN}", "--network", "net-1", "--network-alias",
      "keycloak", "--label", f"io.decent.lifecycle.run-id={RUN}", "--label",
      "io.decent.lifecycle.role=keycloak", "--label",
      f"io.decent.lifecycle.name=issue74-keycloak-{RUN}", "-p",
      "100.64.0.2:18080:8080", PROVIDER]), start_index)
    ssh = next(event for event in events if event[0] == "tailscale" and event[1] == "ssh")
    self.assertEqual("runner@target.example.ts.net", ssh[2])
    self.assertEqual("python3", shlex.split(ssh[3])[0])
    self.assertIn("create", [event[1] for event in events if event[0] == "podman"])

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