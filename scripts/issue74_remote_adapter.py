"""Tailscale-SSH adapter for Issue #74's rootless Podman deploy slice."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import selectors
import shlex
import signal
import subprocess
import time
from copy import deepcopy

RUN_RE = re.compile(r"[0-9a-f]{32}\Z")
IMAGE_RE = re.compile(r"sha256:[0-9a-f]{64}\Z")
LABEL = "io.decent.lifecycle.run-id"
DEFAULT_TIMEOUT = 30.0
DEFAULT_OUTPUT_LIMIT = 65536


class RemoteOperationRejected(RuntimeError):
  """Fixed, value-free failure at the remote adapter boundary."""


# Executed only on the selected peer. Each invocation verifies the peer's own
# Tailscale identity immediately before any Podman mutation.
_REMOTE_HELPER = r'''import ipaddress,json,os,selectors,signal,subprocess,sys,time
p=json.loads(sys.argv[1]); t=p["target"]

def run(argv, check=True):
  proc=subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True)
  sel=None; out=bytearray(); deadline=time.monotonic()+20
  try:
    sel=selectors.DefaultSelector()
    os.set_blocking(proc.stdout.fileno(),False); sel.register(proc.stdout,selectors.EVENT_READ)
    while sel.get_map():
      left=deadline-time.monotonic()
      if left<=0: raise TimeoutError()
      for key,_ in sel.select(left):
        chunk=os.read(key.fd,min(8192,65537-len(out)))
        if not chunk: sel.unregister(key.fileobj); key.fileobj.close(); continue
        out.extend(chunk)
        if len(out)>65536: raise OverflowError()
    rc=proc.wait(timeout=max(0.01,deadline-time.monotonic()))
    if check and rc: raise RuntimeError()
    return bytes(out)
  except Exception:
    try: os.killpg(proc.pid,signal.SIGKILL)
    except Exception:
      try: proc.kill()
      except Exception: pass
    try: proc.wait(timeout=1)
    except Exception: pass
    raise
  finally:
    if sel is not None: sel.close()
    if proc.stdout: proc.stdout.close()

def verify_target():
  status=json.loads(run(["tailscale","status","--json"]))
  self_status=status.get("Self")
  ips=self_status.get("TailscaleIPs") if type(self_status) is dict else None
  if (type(self_status) is not dict or self_status.get("ID") != t["tailscale_node_id"]
      or (self_status.get("DNSName", "").rstrip(".").lower()
          != t["dns_name"].rstrip(".").lower()) or type(ips) is not list
      or t["ip_address"] not in ips): raise RuntimeError()
  info=json.loads(run(["podman","info","--format","json"]))
  security=(info.get("host") or {}).get("security") or {}
  if os.geteuid()==0 or security.get("rootless") is not True: raise RuntimeError()

verify_target()
a=p["args"]; op=p["op"]; runid=p["run_id"]; label="io.decent.lifecycle.run-id"
def emit(v): print(json.dumps(v,separators=(",",":")))
def validate_network(nid):
  values=json.loads(run(["podman","network","inspect",nid])); n=values[0]
  if (n.get("id")!=nid or n.get("name")!="issue74-"+runid
      or (n.get("Labels") or {}).get(label)!=runid or n.get("internal") is not True): raise RuntimeError()
  return n

def validate_container(cid,role):
  values=json.loads(run(["podman","inspect",cid])); v=values[0]; cfg=v.get("Config") or {}; hc=v.get("HostConfig") or {}
  labels=cfg.get("Labels") or {}; ports=hc.get("PortBindings") or {}
  host,inner=(18080,8080) if role=="keycloak" else (18081,8081)
  if (v.get("Id")!=cid or labels.get(label)!=runid
      or labels.get("io.decent.lifecycle.role")!=role
      or labels.get("io.decent.lifecycle.name")!="issue74-"+role+"-"+runid
      or v.get("Image")!=p["images"][role]): raise RuntimeError()
  found=[]
  for cp, binds in ports.items():
    for b in binds or []: found.append((int(cp.split("/")[0]),int(b.get("HostPort")),b.get("HostIp")))
  if found != [(inner,host,t["ip_address"])]: raise RuntimeError()
  networks=(v.get("NetworkSettings") or {}).get("Networks") or {}
  if len(networks)!=1: raise RuntimeError()
  network=next(iter(networks.values()))
  if network.get("Aliases") != [role]: raise RuntimeError()
  validate_network(network.get("NetworkID"))

def inspect(kind,rid):
  if kind=="network":
    n=json.loads(run(["podman","network","inspect",rid]))[0]
    return {"id":n.get("id"),"name":n.get("name"),"labels":n.get("Labels") or {},"private":n.get("internal") is True}
  v=json.loads(run(["podman","inspect",rid]))[0]; cfg=v.get("Config") or {}; hc=v.get("HostConfig") or {}; ns=(v.get("NetworkSettings") or {}).get("Networks") or {}
  aliases=[]; netid=None
  for entry in ns.values(): aliases=entry.get("Aliases") or []; netid=entry.get("NetworkID") or netid
  bindings=hc.get("PortBindings") or {}; hp=cp=ha=None
  for key, binds in bindings.items():
    if binds: cp=int(key.split("/")[0]); hp=int(binds[0].get("HostPort")); ha=binds[0].get("HostIp")
  labels=cfg.get("Labels") or {}
  return {"id":v.get("Id"),"name":labels.get("io.decent.lifecycle.name"),"labels":{label:labels.get(label)},
    "image_id":v.get("Image"),"network_id":netid,"aliases":aliases,"private_network":bool(netid),
    "host_address":ha,"host_port":hp,"container_port":cp,"admin_host_port":None,
    "role":labels.get("io.decent.lifecycle.role")}
if op=="engine_identity": emit({"identity":"podman-rootless"})
elif op=="image_present":
  r=subprocess.run(["podman","image","exists",a["image_id"]],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20,check=False); emit({"present":r.returncode==0})
elif op=="create_network":
  s=a["spec"]; verify_target(); netid=run(["podman","network","create","--internal","--label",label+"="+runid,s["name"]]).decode().strip()
  if not netid: raise RuntimeError()
  emit({"id":netid})
elif op=="read_network": emit(inspect("network",a["id"]))
elif op=="create_container":
  s=a["spec"]; role=s["role"]; name=s["name"]
  validate_network(s["network_id"])
  hostarg=("["+s["host_address"]+"]" if ":" in s["host_address"] else s["host_address"])
  cmd=["podman","create","--pull=never","--name",name,"--network",s["network_id"],
    "--network-alias",s["aliases"][0],"--label",label+"="+runid,
    "--label","io.decent.lifecycle.role="+role,"--label","io.decent.lifecycle.name="+name,
    "-p",hostarg+":"+str(s["host_port"])+":"+str(s["container_port"]),s["image_id"]]
  verify_target(); out=run(cmd).decode().strip()
  if not out: raise RuntimeError()
  verify_target(); validate_container(out,role); verify_target()
  run(["podman","start",out]); emit({"id":out})
elif op=="read_container": emit(inspect("container",a["id"]))
elif op=="read_exact_resource":
  kind=a["kind"]; rid=a["id"]
  if kind=="network": check=["podman","network","exists",rid]
  elif kind in ("keycloak-container","rp-container"): check=["podman","container","exists",rid]
  else: raise RuntimeError()
  exists=subprocess.run(check,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20,check=False).returncode
  if exists==1: emit(None)
  elif exists==0: emit(inspect(kind,rid))
  else: raise RuntimeError()
elif op=="remove_exact_resource":
  kind=a["kind"]; rid=a["id"]
  if kind=="network":
    validate_network(rid); verify_target(); run(["podman","network","rm",rid])
  elif kind in ("keycloak-container","rp-container"):
    role="keycloak" if kind=="keycloak-container" else "rp"
    validate_container(rid,role); verify_target(); run(["podman","rm","--force",rid])
  else: raise RuntimeError()
  emit({"removed":True})
else: raise RuntimeError()
'''


def _identity(value):
  if type(value) is not dict:
    raise ValueError
  target = deepcopy(value)
  required = ("tailscale_node_id", "dns_name", "os_account", "ip_address")
  if any(type(target.get(key)) is not str or not target[key] for key in required):
    raise ValueError
  if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}", target["os_account"]):
    raise ValueError
  if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", target["dns_name"]):
    raise ValueError
  ipaddress.ip_address(target["ip_address"])
  return target


def _read_bounded(proc, timeout, limit):
  selector = None
  buffers = {"stdout": bytearray(), "stderr": bytearray()}
  try:
    selector = selectors.DefaultSelector()
    for name, stream in (("stdout", proc.stdout), ("stderr", proc.stderr)):
      os.set_blocking(stream.fileno(), False)
      selector.register(stream, selectors.EVENT_READ, name)
    deadline = time.monotonic() + timeout
    while selector.get_map():
      remaining = deadline - time.monotonic()
      if remaining <= 0:
        raise TimeoutError
      for key, _ in selector.select(remaining):
        chunk = os.read(key.fd, min(8192, limit + 1 - len(buffers[key.data])))
        if not chunk:
          selector.unregister(key.fileobj)
          key.fileobj.close()
          continue
        buffers[key.data].extend(chunk)
        if len(buffers[key.data]) > limit:
          raise OverflowError
    if proc.wait(timeout=max(0.01, deadline-time.monotonic())) != 0:
      raise RuntimeError
    return bytes(buffers["stdout"]), bytes(buffers["stderr"])
  except Exception:
    if os.name == "posix":
      try:
        os.killpg(proc.pid, signal.SIGKILL)
      except Exception:
        try:
          proc.kill()
        except Exception:
          pass
    else:
      try:
        proc.kill()
      except Exception:
        pass
    try:
      proc.wait(timeout=1)
    except Exception:
      pass
    raise
  finally:
    if selector is not None:
      selector.close()
    for stream in (proc.stdout, proc.stderr):
      try:
        stream.close()
      except Exception:
        pass


class TailscalePodmanAdapter:
  """Implements deploy/readback/removal methods of the lifecycle coordinator."""
  def __init__(self, *, target, run_id, provider_image_id, rp_fixture_image_id,
                 timeout=DEFAULT_TIMEOUT, output_limit=DEFAULT_OUTPUT_LIMIT,
                 tailscale_binary="tailscale"):
    try:
      self.target = _identity(target)
      if type(run_id) is not str or RUN_RE.fullmatch(run_id) is None:
        raise ValueError
      if any(type(x) is not str or IMAGE_RE.fullmatch(x) is None
                   for x in (provider_image_id, rp_fixture_image_id)):
        raise ValueError
      if type(timeout) not in (int, float) or timeout <= 0 or timeout > 300:
        raise ValueError
      if type(output_limit) is not int or output_limit < 1024 or output_limit > 1048576:
        raise ValueError
      self.run_id = run_id
      self.images = {"keycloak": provider_image_id, "rp": rp_fixture_image_id}
      self.timeout = float(timeout)
      self.output_limit = output_limit
      if type(tailscale_binary) is not str or tailscale_binary != "tailscale":
        raise ValueError
      self.tailscale_binary = tailscale_binary
      self.last_error = None
      self.network_id = None
    except Exception:
      raise RemoteOperationRejected("remote operation failed") from None

  def engine_identity(self):
    result = self._request("engine_identity", {})
    if result != {"identity": "podman-rootless"}:
      self._reject()
    return "podman-rootless"

  def _request(self, operation, args):
    try:
      payload = json.dumps({"op": operation, "run_id": self.run_id,
        "target": self.target, "images": self.images, "args": args}, sort_keys=True,
        separators=(",", ":"), ensure_ascii=True)
      remote_command = "python3 -c " + shlex.quote(_REMOTE_HELPER) + " " + shlex.quote(payload)
      argv = [self.tailscale_binary, "ssh",
          f"{self.target['os_account']}@{self.target['dns_name']}", remote_command]
      proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, close_fds=True, start_new_session=(os.name == "posix"))
      stdout, _stderr = _read_bounded(proc, self.timeout, self.output_limit)
      result = json.loads(stdout.decode("utf-8"))
      if type(result) is not dict and result is not None:
        raise ValueError
      return result
    except Exception as exc:
      self.last_error = type(exc).__name__
      raise RemoteOperationRejected("remote operation failed") from None

  def image_present(self, image_id):
    if type(image_id) is not str or IMAGE_RE.fullmatch(image_id) is None:
      self._reject()
    result = self._request("image_present", {"image_id": image_id})
    if type(result) is not dict or type(result.get("present")) is not bool:
      self._reject()
    return result["present"]

  def create_network(self, spec):
    if spec != {"name": f"issue74-{self.run_id}", "labels": {LABEL: self.run_id}, "private": True}:
      self._reject()
    result = self._request("create_network", {"spec": spec})
    if type(result) is not dict or type(result.get("id")) is not str or not result["id"]:
      self._reject()
    self.network_id = result["id"]
    return result["id"]

  def read_network(self, resource_id):
    if type(resource_id) is not str or not resource_id:
      self._reject()
    result = self._request("read_network", {"id": resource_id})
    expected = {"id": resource_id, "name": f"issue74-{self.run_id}",
          "labels": {LABEL: self.run_id}, "private": True}
    if result != expected:
      self._reject()
    return result

  def create_container(self, spec):
    self._validate_container_spec(spec)
    result = self._request("create_container", {"spec": spec})
    if type(result) is not dict or type(result.get("id")) is not str or not result["id"]:
      self._reject()
    return result["id"]

  def read_container(self, resource_id):
    if type(resource_id) is not str or not resource_id:
      self._reject()
    result = self._request("read_container", {"id": resource_id})
    if type(result) is not dict:
      self._reject()
    self._validate_observed_container(result)
    return result

  def read_exact_resource(self, kind, resource_id):
    if kind not in ("network", "keycloak-container", "rp-container"):
      self._reject()
    if type(resource_id) is not str or not resource_id:
      self._reject()
    result = self._request("read_exact_resource", {"kind": kind, "id": resource_id})
    if result is None:
      return None
    if kind == "network":
      if (type(result) is not dict or result.get("id") != resource_id
        or result.get("name") != f"issue74-{self.run_id}"
        or result.get("labels") != {LABEL: self.run_id}
        or result.get("private") is not True):
        self._reject()
    else:
      if type(result) is not dict:
        self._reject()
      self._validate_observed_container(result)
    return result

  def remove_exact_resource(self, kind, resource_id):
    if kind == "network":
      if type(resource_id) is not str or not resource_id:
        self._reject()
    elif kind in ("keycloak-container", "rp-container"):
      if type(resource_id) is not str or not resource_id:
        self._reject()
    else:
      self._reject()
    result = self._request("remove_exact_resource", {"kind": kind, "id": resource_id})
    if result != {"removed": True}:
      self._reject()
    return None

  def _validate_container_spec(self, spec):
    if type(spec) is not dict or spec.get("role") not in ("keycloak", "rp"):
      self._reject()
    role = spec["role"]
    port, inner = (18080, 8080) if role == "keycloak" else (18081, 8081)
    expected = {"role": role, "name": f"issue74-{role}-{self.run_id}",
      "labels": {LABEL: self.run_id}, "image_id": self.images[role],
      "aliases": [role], "private_network": True,
      "host_address": self.target["ip_address"],
      "host_port": port, "container_port": inner, "admin_host_port": None}
    if type(spec.get("network_id")) is not str or not spec["network_id"]:
      self._reject()
    if self.network_id is not None and spec["network_id"] != self.network_id:
      self._reject()
    if any(spec.get(key) != value for key, value in expected.items()):
      self._reject()

  def _validate_observed_container(self, observed):
    if type(observed) is not dict or observed.get("role") not in ("keycloak", "rp"):
      self._reject()
    role = observed["role"]
    spec = {"role": role, "name": f"issue74-{role}-{self.run_id}",
      "labels": {LABEL: self.run_id}, "image_id": self.images[role],
      "aliases": [role], "private_network": True,
      "host_address": self.target["ip_address"],
      "host_port": 18080 if role == "keycloak" else 18081,
      "container_port": 8080 if role == "keycloak" else 8081,
      "admin_host_port": None}
    network_id = observed.get("network_id")
    if (type(network_id) is not str or not network_id
      or (self.network_id is not None and network_id != self.network_id)
      or any(observed.get(key) != value for key, value in spec.items())):
      self._reject()

  @staticmethod
  def _reject():
    raise RemoteOperationRejected("remote operation failed")