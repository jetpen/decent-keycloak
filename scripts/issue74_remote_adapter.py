"""Tailscale-SSH adapter for Issue #74's rootless Podman deploy slice."""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import selectors
import shlex
import signal
import stat
import subprocess
import time
from copy import deepcopy

from scripts import keycloakctl_bootstrap_secret

RUN_RE = re.compile(r"[0-9a-f]{32}\Z")
IMAGE_RE = re.compile(r"sha256:[0-9a-f]{64}\Z")
LABEL = "io.decent.lifecycle.run-id"
DEFAULT_TIMEOUT = 30.0
# Admin helper RPCs allow 120 seconds remotely, plus target checks and readback.
ADMIN_HELPER_RPC_TIMEOUT = 180.0
START_CONTAINER_RPC_TIMEOUT = 60.0
DEFAULT_OUTPUT_LIMIT = 65536
MAX_REMOTE_CONFIG_BYTES = 16384
MAX_REMOTE_PROGRAM_CHARS = 32768
CONFIG_NAMES = {
  "realm-marker-config": "realm-marker-config.json",
  "client-marker-config": "client-marker-config.json",
  "caddyfile": "Caddyfile",
  "assetlinks": "assetlinks.json",
}
CONFIG_KINDS = set(CONFIG_NAMES)
CADDY_TLS_DESTINATIONS = {
  "certificate_ref": "/run/keycloakctl/tls/certificate.pem",
  "private_key_ref": "/run/keycloakctl/tls/private-key.pem",
}


class RemoteOperationRejected(RuntimeError):
  """Fixed, value-free failure at the remote adapter boundary."""


def valid_start_evidence(value, run_id, container_id):
  """Validate the bounded failure snapshot, not arbitrary Podman output."""
  def code(rc):
    return type(rc) is int and -255 <= rc <= 255

  if (type(value) is not dict or set(value) != {"run_id", "container_id", "elapsed_ms",
        "ps", "inspect", "inspect_at_decision", "init_visible", "events", "log_signatures"}
      or value["run_id"] != run_id or value["container_id"] != container_id
      or type(value["elapsed_ms"]) is not int or not 0 <= value["elapsed_ms"] <= 300000
      or type(value["inspect_at_decision"]) is not bool
      or (value["init_visible"] is not None and type(value["init_visible"]) is not bool)):
    return False
  states = ("created", "running", "paused", "restarting", "exited", "dead", "removing")
  ps = value["ps"]
  if ps is not None and (type(ps) is not dict or set(ps) != {"state", "exited", "exit_code"}
      or ps["state"] not in states + ("initialized", "stopping", "stopped", "unknown")
      or type(ps["exited"]) is not bool or not code(ps["exit_code"])):
    return False
  observed = value["inspect"]
  if observed is not None and (type(observed) is not dict
      or set(observed) != {"state", "running", "exit_code", "oom_killed"}
      or observed["state"] not in states or type(observed["running"]) is not bool
      or not code(observed["exit_code"]) or type(observed["oom_killed"]) is not bool):
    return False
  if observed is None and (value["inspect_at_decision"] or
      any(value[k] is not None for k in ("events", "log_signatures", "init_visible"))):
    return False
  events = value["events"]
  if events is not None and (type(events) is not list or len(events) > 16 or any(
      type(e) is not dict or set(e) != {"status", "exit_code"}
      or e["status"] not in ("start", "stop", "died", "restart", "exited", "kill", "cleanup")
      or (e["exit_code"] is not None and (not code(e["exit_code"])
          or e["status"] not in ("died", "exited"))) for e in events)):
    return False
  logs = value["log_signatures"]
  return logs is None or (type(logs) is list and len(logs) <= 7 and all(
      x in ("listener-ready", "server-start-failed", "invalid-option", "address-in-use",
            "permission-denied", "java-memory-error", "jvm-fatal-error") for x in logs)
      and len(set(logs)) == len(logs))


# Executed only on the selected peer. Each invocation verifies the peer's own
# Tailscale identity immediately before any Podman mutation.
_REMOTE_HELPER = r'''import base64,ipaddress,json,os,re,secrets,selectors,signal,stat,subprocess,sys,time
p=json.loads(sys.argv[1]); t=p["target"]

def run(argv, check=True, *, timeout=20, merge_stderr=False):
  proc=subprocess.Popen(argv,stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT if merge_stderr else subprocess.DEVNULL,start_new_session=True)
  sel=None; out=bytearray(); deadline=time.monotonic()+timeout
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

def run_status(argv, timeout=120):
  proc=None
  try:
    proc=subprocess.Popen(argv,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
      start_new_session=True)
    rc=proc.wait(timeout=timeout)
    return None if rc==0 else {"category":"command-exit","exit_code":rc}
  except subprocess.TimeoutExpired:
    if proc is not None:
      try: os.killpg(proc.pid,signal.SIGKILL)
      except Exception:
        try: proc.kill()
        except Exception: pass
      try: proc.wait(timeout=1)
      except Exception: pass
    return {"category":"command-timeout"}
  except Exception:
    return {"category":"command-start-failed"}

def run_input(argv,data):
  if type(data) is not bytes or len(data)>32768: raise RuntimeError()
  proc=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True)
  try:
    proc.stdin.write(data); proc.stdin.close()
    out=bytearray(); deadline=time.monotonic()+120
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
    sel.close()
    if proc.wait(timeout=max(.01,deadline-time.monotonic()))!=0: raise RuntimeError()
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
    try: proc.stdin.close()
    except Exception: pass
    try: proc.stdout.close()
    except Exception: pass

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

a=p["args"]; op=p["op"]; runid=p["run_id"]; label="io.decent.lifecycle.run-id"
try:
  verify_target()
except Exception:
  if op=="start_container" and a.get("role") in ("keycloak","rp","caddy"):
    print(json.dumps({"start_failure":{"stage":a["role"]+"-container-start",
      "step":"target-check-before-start","category":"remote-helper-failed"}},
      separators=(",",":")))
    raise SystemExit(0)
  raise

def emit(v): print(json.dumps(v,separators=(",",":")))
def digest_value(value):
  if type(value) is not str: return None
  value=value.removeprefix("sha256:")
  return value if re.fullmatch(r"[0-9a-f]{64}",value) else None

def validate_image(actual,expected):
  expected_digest=digest_value(expected)
  actual_digest=digest_value(actual)
  if expected_digest is None or actual_digest is None: raise RuntimeError()
  values=json.loads(run(["podman","image","inspect",expected]))
  if type(values) is not list or len(values)!=1 or type(values[0]) is not dict: raise RuntimeError()
  image=values[0]; config_digest=digest_value(image.get("Id"))
  repo_digests=image.get("RepoDigests") or []
  if type(repo_digests) is not list or any(type(item) is not str for item in repo_digests): raise RuntimeError()
  repo_digest_values=[digest_value(item.rsplit("@",1)[-1]) for item in repo_digests]
  if repo_digests and expected_digest not in repo_digest_values and expected_digest!=config_digest: raise RuntimeError()
  if actual_digest not in (expected_digest,config_digest): raise RuntimeError()

def validate_network(nid):
  if type(nid) is not str or not nid: raise RuntimeError()
  values=json.loads(run(["podman","network","inspect",nid])); n=values[0]
  network_id=digest_value(n.get("id"))
  labels=n.get("Labels") or n.get("labels") or {}
  if (network_id is None or n.get("name")!="issue74-"+runid
      or labels.get(label)!=runid
      or n.get("internal") is not True
      or (p.get("network_id") is not None and network_id!=p["network_id"])): raise RuntimeError()
  n=dict(n); n["id"]=network_id
  return n

def network_subnet_cidr(n):
  subnets=n.get("subnets")
  if type(subnets) is not list or len(subnets)!=1 or type(subnets[0]) is not dict:
    raise RuntimeError()
  raw=subnets[0].get("subnet")
  if type(raw) is not str: raise RuntimeError()
  try: cidr=ipaddress.ip_network(raw,strict=True)
  except ValueError: raise RuntimeError() from None
  if cidr.version!=4 or not cidr.is_private or cidr.prefixlen>30: raise RuntimeError()
  return str(cidr)

def rp_serve_spec(network):
  subnet=ipaddress.ip_network(network_subnet_cidr(network))
  private=(ipaddress.ip_network(x) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))
  gateway=ipaddress.ip_address(network["subnets"][0]["gateway"])
  if (subnet.prefixlen>29 or not any(subnet.subnet_of(x) for x in private)
      or not subnet.network_address<gateway<subnet.broadcast_address): raise RuntimeError()
  address=subnet.broadcast_address-1
  if address==gateway: address-=1
  host=t["dns_name"].removesuffix(".")
  if re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+",host) is None: raise RuntimeError()
  origin="https://"+host+":8443"
  return str(address),["--serve","--issuer",origin+"/realms/r-"+runid,
    "--client-id","c-"+runid,"--public-origin",origin,"--route-prefix","/rp",
    "--bind-mode","container-private-ip-v2","--container-ip",str(address),"--port","8081"]

def validate_volume(name):
  values=json.loads(run(["podman","volume","inspect",name])); v=values[0]
  if (name!="issue74-keycloak-data-"+runid or v.get("Name")!=name
      or (v.get("Labels") or {}).get(label)!=runid): raise RuntimeError()
  return v

def verify_tls_source(reference, directory_mode, file_mode=None):
  if (type(reference) is not str or not reference or reference.startswith("/")
      or any(part in ("", ".", "..") for part in reference.split("/"))
      or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-/" for ch in reference)):
    raise RuntimeError()
  home=os.environ.get("HOME")
  if type(home) is not str or not os.path.isabs(home): raise RuntimeError()
  fd=os.open(home,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
  try:
    if os.fstat(fd).st_uid!=os.geteuid(): raise RuntimeError()
    parts=reference.split("/")
    for part in parts[:-1]:
      child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
      if os.fstat(child).st_uid!=os.geteuid():
        os.close(child); raise RuntimeError()
      os.close(fd); fd=child
    directory=os.fstat(fd)
    if stat.S_IMODE(directory.st_mode)!=int(directory_mode,8): raise RuntimeError()
    file_fd=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
    try:
      info=os.fstat(file_fd)
      if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid()
          or (file_mode is not None and stat.S_IMODE(info.st_mode)!=int(file_mode,8))):
        raise RuntimeError()
    finally: os.close(file_fd)
  finally: os.close(fd)

def validate_container(cid,role,*,verify_rp_serve=False):
  values=json.loads(run(["podman","inspect",cid])); v=values[0]; cfg=v.get("Config") or {}; hc=v.get("HostConfig") or {}
  labels=cfg.get("Labels") or {}; ports=hc.get("PortBindings") or {}
  expected_volume="issue74-keycloak-data-"+runid if role=="keycloak" else None
  mounts=v.get("Mounts") or []
  if role=="keycloak":
    if (len(mounts)!=1 or mounts[0].get("Type")!="volume"
        or mounts[0].get("Name")!=expected_volume
        or mounts[0].get("Destination")!="/opt/keycloak/data"
        or mounts[0].get("RW") is not True): raise RuntimeError()
    validate_volume(expected_volume)
  elif role=="caddy":
    tls=p.get("caddy_tls") or {}
    v8=p.get("caddy_schema_version")==8
    expected_mounts={
      "/etc/caddy/Caddyfile": ("config", "Caddyfile", "caddyfile"),
      "/run/keycloakctl/tls/certificate.pem": ("tls", tls.get("certificate_ref"), None),
      "/run/keycloakctl/tls/private-key.pem": ("tls", tls.get("private_key_ref"), None)}
    if not v8:
      expected_mounts["/run/keycloakctl/assetlinks/assetlinks.json"]=(
        "config", "assetlinks.json", "assetlinks")
    if len(mounts)!=len(expected_mounts): raise RuntimeError()
    seen=set()
    for mount in mounts:
      destination=mount.get("Destination")
      expected=expected_mounts.get(destination)
      if (expected is None or destination in seen or mount.get("Type")!="bind"
          or mount.get("RW") is not False):
        raise RuntimeError()
      seen.add(destination)
      source_kind,source_value,config_kind=expected
      if source_kind=="config":
        expected_source=os.path.join(os.environ["HOME"],".local","state",
          "keycloakctl","runs",runid,source_value)
        if (mount.get("Source")!=expected_source
            or read_config(config_kind).get("sha256")!=p["config_hashes"].get(config_kind)):
          raise RuntimeError()
      elif (type(source_value) is not str
            or mount.get("Source")!=os.path.join(os.environ["HOME"],*source_value.split("/"))):
        raise RuntimeError()
    if seen!=set(expected_mounts): raise RuntimeError()
  elif mounts: raise RuntimeError()
  if (v.get("Id")!=cid or labels.get(label)!=runid
      or labels.get("io.decent.lifecycle.role")!=role
      or labels.get("io.decent.lifecycle.name")!="issue74-"+role+"-"+runid): raise RuntimeError()
  validate_image(v.get("Image"),p["images"][role])
  found=[]
  for cp, binds in ports.items():
    for b in binds or []: found.append((int(cp.split("/")[0]),int(b.get("HostPort")),b.get("HostIp")))
  if role=="caddy":
    expected_bindings=[(8443,8443,t["ip_address"])] if p.get("caddy_schema_version")==8 else [(443,443,t["ip_address"]),(8443,8443,t["ip_address"])]
  else:
    host,inner=(18080,8080) if role=="keycloak" else (18081,8081)
    expected_bindings=[] if p.get("private_backends") is True else [(inner,host,t["ip_address"])]
  if found != expected_bindings: raise RuntimeError()
  networks=(v.get("NetworkSettings") or {}).get("Networks") or {}
  if len(networks)!=1: raise RuntimeError()
  network=next(iter(networks.values()))
  if type(network.get("Aliases")) is not list or role not in network["Aliases"]: raise RuntimeError()
  attachment=network
  network=validate_network(attachment.get("NetworkID"))
  if role=="keycloak" and p.get("private_backends") is True:
    expected_command=["start-dev","--proxy-headers=xforwarded",
      "--proxy-trusted-addresses="+network_subnet_cidr(network)]
    if cfg.get("Cmd")!=expected_command: raise RuntimeError()
  if verify_rp_serve and role=="rp" and p.get("caddy_schema_version")==8:
    address,command=rp_serve_spec(network)
    if (cfg.get("Cmd")!=command or ((v.get("State") or {}).get("Running") is True
        and attachment.get("IPAddress")!=address)): raise RuntimeError()


def inspect(kind,rid):
  if kind=="network":
    n=validate_network(rid)
    return {"id":n.get("id"),"name":n.get("name"),
      "labels":n.get("Labels") or n.get("labels") or {},
      "private":n.get("internal") is True,"subnet_cidr":network_subnet_cidr(n)}
  if kind=="volume":
    v=validate_volume(rid)
    return {"name":v.get("Name"),"labels":v.get("Labels") or {},
      "owner_run_id":(v.get("Labels") or {}).get(label),"private":True}
  v=json.loads(run(["podman","inspect",rid]))[0]; cfg=v.get("Config") or {}; hc=v.get("HostConfig") or {}; ns=(v.get("NetworkSettings") or {}).get("Networks") or {}
  aliases=[]; netid=None
  for entry in ns.values():
    aliases=entry.get("Aliases") or []
    network=validate_network(entry.get("NetworkID"))
    netid=network.get("id")
  bindings=hc.get("PortBindings") or {}; hp=cp=ha=None
  for key, binds in bindings.items():
    if binds: cp=int(key.split("/")[0]); hp=int(binds[0].get("HostPort")); ha=binds[0].get("HostIp")
  labels=cfg.get("Labels") or {}; role=labels.get("io.decent.lifecycle.role")
  if role not in ("keycloak","rp","caddy") or role not in aliases: raise RuntimeError()
  aliases=[role]
  state=(v.get("State") or {}).get("Running")
  if type(state) is not bool: raise RuntimeError()
  if role=="caddy":
    published_ports=[]
    for key,binds in bindings.items():
      for bind in binds or []:
        published_ports.append({"host_port":int(bind.get("HostPort")),
          "container_port":int(key.split("/")[0])})
    return {"id":v.get("Id"),"name":labels.get("io.decent.lifecycle.name"),
      "labels":{label:labels.get(label)},"image_id":p["images"]["caddy"],
      "network_id":netid,"aliases":aliases,"private_network":bool(netid),
      "host_address":t["ip_address"],"published_ports":published_ports,
      "mounts":([{"source":"$HOME/.local/state/keycloakctl/runs/"+runid+"/Caddyfile",
        "destination":"/etc/caddy/Caddyfile","read_only":True}]
        + ([] if p.get("caddy_schema_version")==8 else [{"source":"$HOME/.local/state/keycloakctl/runs/"+runid+"/assetlinks.json",
        "destination":"/run/keycloakctl/assetlinks/assetlinks.json","read_only":True}])
        + [{"source":"$HOME/"+p["caddy_tls"]["certificate_ref"],
        "destination":"/run/keycloakctl/tls/certificate.pem","read_only":True},
        {"source":"$HOME/"+p["caddy_tls"]["private_key_ref"],
        "destination":"/run/keycloakctl/tls/private-key.pem","read_only":True}]),
      "role":"caddy","running":state}
  if p.get("private_backends") is True:
    cp=8080 if labels.get("io.decent.lifecycle.role")=="keycloak" else 8081
  result={"id":v.get("Id"),"name":labels.get("io.decent.lifecycle.name"),"labels":{label:labels.get(label)},
    "image_id":p["images"][role],"network_id":netid,"aliases":aliases,"private_network":bool(netid),
    "host_address":ha,"host_port":hp,"container_port":cp,"admin_host_port":None,
    "data_volume":("issue74-keycloak-data-"+runid if labels.get("io.decent.lifecycle.role")=="keycloak" else None),
    "role":labels.get("io.decent.lifecycle.role"),"running":state}
  if labels.get("io.decent.lifecycle.role")=="keycloak" and p.get("private_backends") is True:
    result["command"]=cfg.get("Cmd")
  return result
def private_run_dir(create):
  home=os.environ.get("HOME")
  if type(home) is not str or not os.path.isabs(home): raise RuntimeError()
  fd=os.open(home,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
  try:
    info=os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid(): raise RuntimeError()
    for name in (".local","state","keycloakctl","runs",runid):
      if create:
        try:
          os.mkdir(name,0o700,dir_fd=fd)
          os.chmod(name,0o700,dir_fd=fd,follow_symlinks=False)
          os.fsync(fd)
        except FileExistsError: pass
      child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
      child_info=os.fstat(child)
      if (not stat.S_ISDIR(child_info.st_mode) or child_info.st_uid!=os.geteuid()
          or (name==runid and stat.S_IMODE(child_info.st_mode)!=0o700)
          or (name!=runid and stat.S_IMODE(child_info.st_mode)&0o022)):
        os.close(child); raise RuntimeError()
      os.close(fd); fd=child
    return fd
  except Exception:
    os.close(fd); raise

def existing_private_directory():
  home=os.environ.get("HOME")
  if type(home) is not str or not os.path.isabs(home): raise RuntimeError()
  fd=os.open(home,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
  try:
    info=os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid(): raise RuntimeError()
    for name in (".local","state","keycloakctl","runs"):
      try: child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
      except FileNotFoundError:
        os.close(fd); return None,None
      child_info=os.fstat(child)
      if (not stat.S_ISDIR(child_info.st_mode) or child_info.st_uid!=os.geteuid()
          or stat.S_IMODE(child_info.st_mode)&0o022):
        os.close(child); raise RuntimeError()
      os.close(fd); fd=child
    parent=fd
    try: child=os.open(runid,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
    except FileNotFoundError:
      os.close(parent); return None,None
    child_info=os.fstat(child)
    if (not stat.S_ISDIR(child_info.st_mode) or child_info.st_uid!=os.geteuid()
        or stat.S_IMODE(child_info.st_mode)!=0o700):
      os.close(child); os.close(parent); raise RuntimeError()
    return parent,child
  except Exception:
    try: os.close(fd)
    except OSError: pass
    raise

def config_name(kind):
  names={"realm-marker-config":"realm-marker-config.json",
    "client-marker-config":"client-marker-config.json",
    "caddyfile":"Caddyfile","assetlinks":"assetlinks.json"}
  if kind not in names: raise RuntimeError()
  return names[kind]

def read_config(kind):
  name=config_name(kind); directory=private_run_dir(False)
  try:
    directory_mode=stat.S_IMODE(os.fstat(directory).st_mode)
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
    try:
      info=os.fstat(fd)
      if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid()
          or stat.S_IMODE(info.st_mode)!=0o600 or info.st_size>16384): raise RuntimeError()
      chunks=[]; total=0
      while total<=16384:
        part=os.read(fd,min(8192,16385-total))
        if not part: break
        chunks.append(part); total+=len(part)
      data=b"".join(chunks)
      if total>16384: raise RuntimeError()
    finally: os.close(fd)
    return {"bytes_b64":__import__("base64").b64encode(data).decode("ascii"),
      "sha256":__import__("hashlib").sha256(data).hexdigest(),
      "mode":info.st_mode&0o777,"directory_mode":directory_mode}
  finally: os.close(directory)

if op=="stage_config":
  kind=a["kind"]; name=config_name(kind); limit=16384
  if type(a.get("sha256")) is not str or len(a["sha256"])!=64: raise RuntimeError()
  data=sys.stdin.buffer.read(limit+1)
  if len(data)>limit or __import__("hashlib").sha256(data).hexdigest()!=a["sha256"]: raise RuntimeError()
  verify_target(); directory=private_run_dir(True)
  try:
    try:
      fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=directory)
      try:
        view=memoryview(data)
        while view:
          written=os.write(fd,view)
          if written<=0: raise RuntimeError()
          view=view[written:]
        os.fsync(fd)
        info=os.fstat(fd)
        if info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o600: raise RuntimeError()
      finally: os.close(fd)
      os.fsync(directory)
    except FileExistsError:
      existing=read_config(kind)
      if (__import__("base64").b64decode(existing["bytes_b64"])!=data
          or existing["sha256"]!=a["sha256"]): raise RuntimeError()
  finally: os.close(directory)
  emit({"path":"$HOME/.local/state/keycloakctl/runs/"+runid+"/"+name,
    "sha256":a["sha256"],"file_mode":0o600,"directory_mode":0o700})
elif op=="read_staged_config":
  kind=a["kind"]
  try: value=read_config(kind)
  except FileNotFoundError: emit(None)
  else:
    value["path"]="$HOME/.local/state/keycloakctl/runs/"+runid+"/"+config_name(kind)
    emit(value)
elif op=="remove_derived_config":
  kind=a["kind"]; expected=a["sha256"]
  parent,directory=existing_private_directory()
  if directory is None: emit({"removed":True})
  else:
    try:
      value=read_config(kind); data=__import__("base64").b64decode(value["bytes_b64"],validate=True)
      if __import__("hashlib").sha256(data).hexdigest()!=expected: raise RuntimeError()
      verify_target(); os.unlink(config_name(kind),dir_fd=directory); os.fsync(directory)
      try: os.stat(config_name(kind),dir_fd=directory,follow_symlinks=False)
      except FileNotFoundError: pass
      else: raise RuntimeError()
      emit({"removed":True})
    finally: os.close(directory); os.close(parent)
elif op=="derived_config_absent":
  kind=a["kind"]; parent,directory=existing_private_directory()
  if directory is None: emit({"absent":True})
  else:
    try:
      try: read_config(kind)
      except FileNotFoundError: emit({"absent":True})
      else: emit({"absent":False})
    finally: os.close(directory); os.close(parent)
elif op=="private_directory_absent":
  parent,directory=existing_private_directory()
  if directory is None: emit({"absent":True})
  else:
    try:
      if os.listdir(directory): emit({"absent":False})
      else: emit({"absent":False})
    finally: os.close(directory); os.close(parent)
elif op=="read_tailscale_serve_status":
  if a!={}: raise RuntimeError()
  verify_target()
  status=json.loads(run(["tailscale","serve","status","--json"]))
  verify_target()
  if type(status) is not dict: raise RuntimeError()
  emit(status)
elif op=="read_teardown_absence_inventory":
  names={"keycloak-container":"issue74-keycloak-"+runid,
    "rp-container":"issue74-rp-"+runid,
    "caddy-container":"issue74-caddy-"+runid,
    "network":"issue74-"+runid,
    "keycloak-data-volume":"issue74-keycloak-data-"+runid,
    "podman-secret":"decent-keycloak-bootstrap-"+runid}
  statuses={}
  checks={"keycloak-container":["podman","container","exists"],
    "rp-container":["podman","container","exists"],
    "caddy-container":["podman","container","exists"],
    "network":["podman","network","exists"],
    "keycloak-data-volume":["podman","volume","exists"],
    "podman-secret":["podman","secret","exists"]}
  for kind,name in names.items():
    result=subprocess.run(checks[kind]+[name],stdout=subprocess.DEVNULL,
      stderr=subprocess.DEVNULL,timeout=20,check=False)
    if result.returncode==1: statuses[kind]="absent"
    elif result.returncode==0: statuses[kind]="present"
    else: raise RuntimeError()
  parent,directory=existing_private_directory()
  if directory is None: directory_absent=True
  else:
    os.close(directory); os.close(parent); directory_absent=False
  emit({"run_private_directory_absent":directory_absent,"resources":statuses})
elif op=="remove_private_directory":
  parent,directory=existing_private_directory()
  if directory is None: emit({"removed":True})
  else:
    try:
      if os.listdir(directory): raise RuntimeError()
      os.close(directory); directory=None
      verify_target(); os.rmdir(runid,dir_fd=parent); os.fsync(parent)
      try: extra=os.open(runid,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
      except FileNotFoundError: pass
      else: os.close(extra); raise RuntimeError()
      emit({"removed":True})
    finally:
      if directory is not None: os.close(directory)
      os.close(parent)
elif op=="engine_identity": emit({"identity":"podman-rootless"})
elif op=="image_present":
  image_id=a["image_id"]
  exists=subprocess.run(["podman","image","exists",image_id],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20,check=False)
  if exists.returncode==1: emit({"present":False})
  elif exists.returncode!=0: raise RuntimeError()
  else:
    inspected=json.loads(run(["podman","image","inspect",image_id]))
    observed_id=(inspected[0].get("Id") or inspected[0].get("ID")) if type(inspected) is list and len(inspected)==1 else None
    expected_id=image_id.removeprefix("sha256:")
    if (type(observed_id) is not str
        or observed_id.removeprefix("sha256:")!=expected_id
        or len(expected_id)!=64
        or any(c not in "0123456789abcdef" for c in expected_id)):
      raise RuntimeError()
    emit({"present":True})
elif op=="create_volume":
  s=a["spec"]
  if s!={"name":"issue74-keycloak-data-"+runid,"labels":{label:runid},"private":True}: raise RuntimeError()
  verify_target()
  exists=subprocess.run(["podman","volume","exists",s["name"]],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20,check=False)
  if exists.returncode!=1: raise RuntimeError()
  name=run(["podman","volume","create","--label",label+"="+runid,s["name"]]).decode().strip()
  if name!=s["name"]: raise RuntimeError()
  verify_target(); validate_volume(name); verify_target()
  emit({"name":name})
elif op=="read_volume":
  name=a["name"]
  if name!="issue74-keycloak-data-"+runid: raise RuntimeError()
  exists=subprocess.run(["podman","volume","exists",name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20,check=False)
  if exists.returncode==1: emit(None)
  elif exists.returncode==0: emit(inspect("volume",name))
  else: raise RuntimeError()
elif op=="remove_volume":
  name=a["name"]; validate_volume(name); verify_target(); run(["podman","volume","rm",name])
  exists=subprocess.run(["podman","volume","exists",name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20,check=False)
  if exists.returncode!=1: raise RuntimeError()
  emit({"removed":True})
elif op=="create_network":
  s=a["spec"]; verify_target(); run(["podman","network","create","--internal","--label",label+"="+runid,s["name"]])
  # Podman create prints the network name (and older versions may print a
  # path), not a stable ID. Trust only the exact run-scoped inspect readback.
  values=json.loads(run(["podman","network","inspect",s["name"]]))
  if type(values) is not list or len(values)!=1: raise RuntimeError()
  observed_id=values[0].get("id")
  if (type(observed_id) is not str
      or re.fullmatch(r"[0-9a-f]{64}",observed_id) is None
      or values[0].get("name")!=s["name"]
      or values[0].get("internal") is not True
      or (values[0].get("Labels") or values[0].get("labels") or {}).get(label)!=runid):
    raise RuntimeError()
  validate_network(observed_id); verify_target()
  emit({"id":observed_id})
elif op=="read_network": emit(inspect("network",a["id"]))
elif op=="create_container":
  s=a["spec"]; role=s["role"]; name=s["name"]
  network=validate_network(s["network_id"])
  expected_volume="issue74-keycloak-data-"+runid if role=="keycloak" else None
  if s.get("data_volume")!=expected_volume: raise RuntimeError()
  if expected_volume is not None: validate_volume(expected_volume)
  cmd=["podman","create","--pull=never","--name",name,"--network",s["network_id"],
    "--network-alias",s["aliases"][0],"--label",label+"="+runid,
    "--label","io.decent.lifecycle.role="+role,"--label","io.decent.lifecycle.name="+name]
  if role=="caddy":
    tls=p.get("caddy_tls") or {}
    v8=p.get("caddy_schema_version")==8
    expected_ports=[{"host_port":8443,"container_port":8443}] if v8 else [
      {"host_port":443,"container_port":443},{"host_port":8443,"container_port":8443}]
    expected_mounts=[
      {"source":"$HOME/.local/state/keycloakctl/runs/"+runid+"/Caddyfile",
       "destination":"/etc/caddy/Caddyfile","read_only":True}]
    if not v8: expected_mounts.append({"source":"$HOME/.local/state/keycloakctl/runs/"+runid+"/assetlinks.json",
       "destination":"/run/keycloakctl/assetlinks/assetlinks.json","read_only":True})
    expected_mounts += [
      {"source":"$HOME/"+p["caddy_tls"]["certificate_ref"],
       "destination":"/run/keycloakctl/tls/certificate.pem","read_only":True},
      {"source":"$HOME/"+p["caddy_tls"]["private_key_ref"],
       "destination":"/run/keycloakctl/tls/private-key.pem","read_only":True}]
    if (p.get("private_backends") is not True or s.get("host_address")!=t["ip_address"]
        or s.get("published_ports")!=expected_ports or s.get("mounts")!=expected_mounts): raise RuntimeError()
    config_kinds=(("caddyfile","Caddyfile"),) if v8 else (("caddyfile","Caddyfile"),("assetlinks","assetlinks.json"))
    for kind,filename in config_kinds:
      if read_config(kind).get("sha256")!=p["config_hashes"].get(kind): raise RuntimeError()
    if (set(tls)!={"source","certificate_ref","private_key_ref","directory_mode",
        "private_key_mode","mount_mode"} or tls.get("source")!="tailscale-issued-https"
        or tls.get("mount_mode")!="read-only" or tls.get("directory_mode")!="0700"
        or tls.get("private_key_mode")!="0600"
        or tls.get("certificate_ref")==tls.get("private_key_ref")):
      raise RuntimeError()
    verify_tls_source(tls["certificate_ref"],tls["directory_mode"])
    verify_tls_source(tls["private_key_ref"],tls["directory_mode"],tls["private_key_mode"])
    for port in ((8443,) if v8 else (443,8443)): cmd.extend(["-p",s["host_address"]+":"+str(port)+":"+str(port)])
    for mount in s["mounts"]:
      if mount["destination"]=="/etc/caddy/Caddyfile":
        source=os.path.join(os.environ["HOME"],".local","state","keycloakctl","runs",runid,"Caddyfile")
      elif mount["destination"]=="/run/keycloakctl/assetlinks/assetlinks.json":
        source=os.path.join(os.environ["HOME"],".local","state","keycloakctl","runs",runid,"assetlinks.json")
      else:
        suffix="certificate_ref" if mount["destination"]=="/run/keycloakctl/tls/certificate.pem" else "private_key_ref"
        source=os.path.join(os.environ["HOME"],*p["caddy_tls"][suffix].split("/"))
      cmd.extend(["--volume",source+":"+mount["destination"]+":ro"])
  elif s.get("host_port") is not None:
    if type(s.get("host_address")) is not str or not s["host_address"]: raise RuntimeError()
    hostarg=("["+s["host_address"]+"]" if ":" in s["host_address"] else s["host_address"])
    cmd.extend(["-p",hostarg+":"+str(s["host_port"])+":"+str(s["container_port"])])
  elif p.get("private_backends") is not True or s.get("host_address") is not None:
    raise RuntimeError()
  cmd.append(s["image_id"])
  if expected_volume is not None:
    cmd[-1:-1]=["--volume",expected_volume+":/opt/keycloak/data:Z,U"]
  if role=="keycloak" and p.get("private_backends") is True:
    expected_command=["start-dev","--proxy-headers=xforwarded",
      "--proxy-trusted-addresses="+network_subnet_cidr(validate_network(s["network_id"]))]
    if s.get("command")!=expected_command: raise RuntimeError()
    cmd.extend(expected_command)
  elif "command" in s:
    raise RuntimeError()
  if role=="rp" and p.get("caddy_schema_version")==8:
    address,command=rp_serve_spec(network)
    cmd[-1:-1]=["--ip",address]
    cmd.extend(command)
  verify_target(); out=run(cmd).decode().strip()
  if not out: raise RuntimeError()
  verify_target(); validate_container(out,role,verify_rp_serve=True); verify_target()
  emit({"id":out})
elif op=="read_container": emit(inspect("container",a["id"]))
elif op=="bootstrap_admin":
  name=a["secret_name"]; volume="issue74-keycloak-data-"+runid
  if name!="decent-keycloak-bootstrap-"+runid: raise RuntimeError()
  validate_volume(volume)
  exists=subprocess.run(["podman","secret","exists",name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20,check=False)
  if exists.returncode!=1: raise RuntimeError()
  secret=secrets.token_urlsafe(36).encode("ascii")
  if not secret or b"\\n" in secret or b"\\r" in secret: raise RuntimeError()
  run_input(["podman","secret","create","--label",label+"="+runid,
    "--label","io.decent.lifecycle.purpose=bootstrap-admin",name,"-"],secret)
  inspected=json.loads(run(["podman","secret","inspect",name]))
  if (type(inspected) is not list or len(inspected)!=1
      or (inspected[0].get("Spec") or {}).get("Name")!=name
      or (inspected[0].get("Spec") or {}).get("Labels")!={label:runid,
        "io.decent.lifecycle.purpose":"bootstrap-admin"}): raise RuntimeError()
  client_id="keycloakctl-bootstrap-admin-"+runid
  secret_path="/run/secrets/"+name
  script="\n".join((
    "set -eu",
    "exec 3<"+repr(secret_path),
    'IFS= read -r KEYCLOAKCTL_BOOTSTRAP_ADMIN_SECRET <&3 || [ -n "$KEYCLOAKCTL_BOOTSTRAP_ADMIN_SECRET" ]',
    '[ -n "$KEYCLOAKCTL_BOOTSTRAP_ADMIN_SECRET" ]',
    "if IFS= read -r extra <&3; then exit 2; fi",
    "exec 3<&-",
    "export KEYCLOAKCTL_BOOTSTRAP_ADMIN_SECRET",
    "exec /opt/keycloak/bin/kc.sh bootstrap-admin service --optimized --client-id "+client_id
      +" --client-secret:env=KEYCLOAKCTL_BOOTSTRAP_ADMIN_SECRET --no-prompt",
  ))+"\n"

  cmd=["podman","run","--pull=never","--rm","--network","none","--volume",
    volume+":/opt/keycloak/data:Z,U","--secret",
    name+",target="+secret_path+",type=mount,uid=1000,gid=0,mode=0400",
    "--entrypoint","/bin/bash",p["images"]["keycloak"],"-c",script]
  verify_target(); failure=run_status(cmd); verify_target()
  if failure is not None:
    emit({"bootstrap_failure":{"stage":"bootstrap-admin",**failure}})
    raise SystemExit(0)
  emit({"admin_id":client_id,"secret_name":name,"owner_run_id":runid})
elif op=="admin_rest":
  nid=a["network_id"]; image=a["image_id"]; name=a["secret_name"]
  validate_network(nid)
  if image!=p["images"]["rp"] or name!="decent-keycloak-bootstrap-"+runid: raise RuntimeError()
  inspected=json.loads(run(["podman","secret","inspect",name]))
  if (type(inspected) is not list or len(inspected)!=1
      or (inspected[0].get("Spec") or {}).get("Name")!=name
      or (inspected[0].get("Spec") or {}).get("Labels")!={label:runid,
        "io.decent.lifecycle.purpose":"bootstrap-admin"}): raise RuntimeError()
  program=a["program"]
  if type(program) is not str or len(program)>32768: raise RuntimeError()
  data=sys.stdin.buffer.read(32769)
  if len(data)>32768: raise RuntimeError()
  cmd=["podman","run","--pull=never","--rm","--interactive","--network",nid,
    "--secret",name+",target=/run/secrets/"+name+",type=mount,uid=1000,gid=0,mode=0400",
    "--entrypoint","python3",image,"-c",program,runid]
  result=json.loads(run_input(cmd,data).decode("utf-8"))
  if type(result) is not dict: raise RuntimeError()
  emit(result)
elif op=="start_container":
  cid=a["id"]; role=a["role"]
  if role not in ("keycloak","rp","caddy"): raise RuntimeError()
  start_wall=None; start_clock=None; ps_state=None; inspect_state=None
  def capture_start_failure():
    end_wall=time.time()
    evidence={"run_id":runid,"container_id":cid,"ps":ps_state,"inspect":inspect_state,
      "inspect_at_decision":inspect_state is not None,
      "elapsed_ms":min(300000,int((time.monotonic()-start_clock)*1000)),
      "init_visible":None,"events":None,"log_signatures":None}
    if inspect_state is None:
      try: evidence["inspect"]=startup_state(timeout=2)
      except Exception: return evidence
    try:
      rows=run(["podman","top",cid,"pid"],timeout=2).decode("ascii").split()
      if rows and rows[0]=="PID" and all(re.fullmatch(r"[1-9][0-9]*",row) for row in rows[1:]):
        evidence["init_visible"]="1" in rows[1:]
    except Exception: pass
    try:
      raw=run(["podman","events","--stream=false","--no-trunc","--filter","container="+cid,
        "--since",str(start_wall),"--until",str(end_wall),"--format","json"],timeout=2)
      events=[]
      for line in raw.splitlines():
        event=json.loads(line)
        if event.get("ID")!=cid or event.get("Type")!="container": continue
        status=event.get("Status")
        if status not in ("start","stop","died","restart","exited","kill","cleanup"): continue
        rc=event.get("ContainerExitCode") if status in ("died","exited") else None
        events.append({"status":status,"exit_code":rc if type(rc) is int and -255<=rc<=255 else None})
      evidence["events"]=events[-16:]
    except Exception: pass
    try:
      text=run(["podman","logs","--tail","80",cid],timeout=2,merge_stderr=True).lower()
      evidence["log_signatures"]=[name for name,markers in (
        ("listener-ready",(b"listening on:",)),
        ("server-start-failed",(b"failed to start server",b"failed to start quarkus")),
        ("invalid-option",(b"unknown option",b"unrecognized option",b"not a valid ip address")),
        ("address-in-use",(b"address already in use",)),
        ("permission-denied",(b"permission denied",b"accessdeniedexception")),
        ("java-memory-error",(b"outofmemoryerror",b"java heap space")),
        ("jvm-fatal-error",(b"a fatal error has been detected by the java runtime",)),
      ) if any(marker in text for marker in markers)]
    except Exception: pass
    return evidence
  def start_failure(step,category,exit_code=None,oom_killed=None,state=None):
    value={"stage":role+"-container-start","step":step,"category":category}
    if exit_code is not None: value["exit_code"]=exit_code
    if oom_killed is not None: value["oom_killed"]=oom_killed
    if state is not None: value["state"]=state
    result={"start_failure":value}
    if start_wall is not None and step in ("podman-start","post-start-state","post-start-readback"):
      result["evidence"]=capture_start_failure()
    emit(result)
    raise SystemExit(0)
  def startup_state(timeout=20):
    values=json.loads(run(["podman","inspect",cid],timeout=timeout))
    if type(values) is not list or len(values)!=1 or type(values[0]) is not dict:
      raise RuntimeError()
    value=values[0]; labels=(value.get("Config") or {}).get("Labels") or {}
    if (value.get("Id")!=cid or labels.get(label)!=runid
        or labels.get("io.decent.lifecycle.role")!=role
        or labels.get("io.decent.lifecycle.name")!="issue74-"+role+"-"+runid): raise RuntimeError()
    state=value.get("State")
    if type(state) is not dict: raise RuntimeError()
    status=state.get("Status"); running=state.get("Running")
    rc=state.get("ExitCode"); oom=state.get("OOMKilled")
    if (status not in ("created","running","paused","restarting","exited","dead","removing")
        or type(running) is not bool or type(oom) is not bool or type(rc) is not int or not -255<=rc<=255):
      raise RuntimeError()
    return {"state":status,"running":running,"exit_code":rc,"oom_killed":oom}
  try: validate_container(cid,role,verify_rp_serve=True)
  except Exception: start_failure("container-validation","remote-helper-failed")
  try: current=inspect("container",cid)
  except Exception: start_failure("pre-start-readback","remote-helper-failed")
  if current["running"] is not True:
    try: verify_target()
    except Exception: start_failure("target-check-before-start","remote-helper-failed")
    start_wall=time.time(); start_clock=time.monotonic()
    failure=run_status(["podman","start",cid])
    if failure is not None:
      start_failure("podman-start",failure["category"],failure.get("exit_code"))
    try: verify_target()
    except Exception: start_failure("target-check-after-start","remote-helper-failed")
  deadline=time.monotonic()+30
  while True:
    try:
      synced=run(["podman","ps","--all","--sync","--no-trunc","--filter","id="+cid,
        "--format","{{.ID}}|{{.State}}|{{.Exited}}|{{.ExitCode}}"]).decode("utf-8").strip().split("|")
      if (len(synced)!=4 or synced[0]!=cid
          or synced[1] not in ("created","initialized","running","paused","restarting",
            "exited","dead","removing","stopping","stopped","unknown")
          or synced[2] not in ("true","false")):
        start_failure("post-start-state","state-unavailable")
      ps_exit_code=int(synced[3])
      if not -255<=ps_exit_code<=255: start_failure("post-start-state","state-unavailable")
      ps_state={"state":synced[1],"exited":synced[2]=="true","exit_code":ps_exit_code}
    except Exception: start_failure("post-start-state","state-unavailable")
    if synced[1]=="running" and synced[2]=="false": break
    if time.monotonic()>=deadline:
      if synced[1] in ("exited","dead") and synced[2]=="true":
        try: inspect_state=startup_state()
        except Exception: start_failure("post-start-state","state-unavailable")
        if inspect_state["state"] not in ("exited","dead") or inspect_state["exit_code"]!=ps_exit_code:
          start_failure("post-start-state","state-unavailable")
        start_failure("post-start-state","container-exited",inspect_state["exit_code"],
          inspect_state["oom_killed"],inspect_state["state"])
      start_failure("post-start-state","startup-deadline",state=synced[1])
    time.sleep(1)
  if role=="rp" and p.get("caddy_schema_version")==8:
    try: validate_container(cid,role,verify_rp_serve=True)
    except Exception: start_failure("post-start-readback","remote-helper-failed")
  emit({"id":cid,"running":True})
elif op=="read_bootstrap_secret":
  name=a["name"]
  if name!="decent-keycloak-bootstrap-"+runid: raise RuntimeError()
  exists=subprocess.run(["podman","secret","exists",name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20,check=False)
  if exists.returncode==1: emit(None)
  elif exists.returncode!=0: raise RuntimeError()
  else:
    inspected=json.loads(run(["podman","secret","inspect",name]))
    if (type(inspected) is not list or len(inspected)!=1
        or (inspected[0].get("Spec") or {}).get("Name")!=name
        or (inspected[0].get("Spec") or {}).get("Labels")!={label:runid,
          "io.decent.lifecycle.purpose":"bootstrap-admin"}): raise RuntimeError()
    emit({"name":name,"owner_run_id":runid,"purpose":"bootstrap-admin"})
elif op=="remove_bootstrap_secret":
  name=a["name"]
  if name!="decent-keycloak-bootstrap-"+runid: raise RuntimeError()
  inspected=json.loads(run(["podman","secret","inspect",name]))
  if (type(inspected) is not list or len(inspected)!=1
      or (inspected[0].get("Spec") or {}).get("Name")!=name
      or (inspected[0].get("Spec") or {}).get("Labels")!={label:runid,
        "io.decent.lifecycle.purpose":"bootstrap-admin"}): raise RuntimeError()
  verify_target(); run(["podman","secret","rm",name]); verify_target()
  exists=subprocess.run(["podman","secret","exists",name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20,check=False)
  if exists.returncode!=1: raise RuntimeError()
  emit({"removed":True})
elif op=="read_resource_by_locator":
  kind=a["kind"]; locator=a["locator"]
  expected={"network":"issue74-"+runid,
    "keycloak-data-volume":"issue74-keycloak-data-"+runid,
    "keycloak-container":"issue74-keycloak-"+runid,
    "rp-container":"issue74-rp-"+runid,
    "caddy-container":"issue74-caddy-"+runid}
  if kind not in expected or locator!=expected[kind]: raise RuntimeError()
  if kind=="network": check=["podman","network","exists",locator]
  elif kind=="keycloak-data-volume": check=["podman","volume","exists",locator]
  else: check=["podman","container","exists",locator]
  exists=subprocess.run(check,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20,check=False).returncode
  if exists==1: emit(None)
  elif exists!=0: raise RuntimeError()
  elif kind=="network":
    n=json.loads(run(["podman","network","inspect",locator]))[0]
    nid=n.get("id")
    if n.get("name")!=locator or type(nid) is not str or not nid: raise RuntimeError()
    n=validate_network(nid); emit({"id":nid,"name":n.get("name"),
      "labels":n.get("Labels") or n.get("labels") or {},"private":n.get("internal") is True})
  elif kind=="keycloak-data-volume":
    v=validate_volume(locator); emit({"name":v.get("Name"),"labels":v.get("Labels") or {},
      "owner_run_id":(v.get("Labels") or {}).get(label),"private":True})
  else:
    v=json.loads(run(["podman","inspect",locator]))[0]
    role={"keycloak-container":"keycloak","rp-container":"rp",
      "caddy-container":"caddy"}[kind]
    validate_container(v.get("Id"),role); emit(inspect("container",v.get("Id")))
elif op=="read_exact_resource":
  kind=a["kind"]; rid=a["id"]
  if kind=="network": check=["podman","network","exists",rid]
  elif kind=="keycloak-data-volume": check=["podman","volume","exists",rid]
  elif kind in ("keycloak-container","rp-container","caddy-container"): check=["podman","container","exists",rid]
  else: raise RuntimeError()
  exists=subprocess.run(check,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20,check=False).returncode
  if exists==1: emit(None)
  elif exists==0:
    inspect_kind="network" if kind=="network" else "volume" if kind=="keycloak-data-volume" else "container"
    emit(inspect(inspect_kind,rid))
  else: raise RuntimeError()
elif op=="remove_exact_resource":
  kind=a["kind"]; rid=a["id"]
  if kind=="network":
    validate_network(rid); verify_target(); run(["podman","network","rm",rid])
  elif kind=="keycloak-data-volume":
    validate_volume(rid); verify_target(); run(["podman","volume","rm",rid])
    exists=subprocess.run(["podman","volume","exists",rid],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20,check=False)
    if exists.returncode!=1: raise RuntimeError()
  elif kind in ("keycloak-container","rp-container","caddy-container"):
    role={"keycloak-container":"keycloak","rp-container":"rp",
      "caddy-container":"caddy"}[kind]
    validate_container(rid,role); verify_target(); run(["podman","rm","--force",rid]); verify_target()
    exists=subprocess.run(["podman","container","exists",rid],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20,check=False)
    if exists.returncode!=1: raise RuntimeError()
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
                 tailscale_binary="tailscale", bound_intent_sha256=None,
                 baseline_raw=None, caddy_image_id=None,
                 caddyfile_sha256=None, assetlinks_sha256=None,
                 caddy_tls=None, caddyfile_bytes=None, assetlinks_bytes=None,
                 caddy_intent_version=7):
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
      if (bound_intent_sha256 is not None
          and (type(bound_intent_sha256) is not str
               or re.fullmatch(r"[0-9a-f]{64}", bound_intent_sha256) is None)):
        raise ValueError
      if type(caddy_intent_version) is not int or caddy_intent_version not in (6, 7, 8):
        raise ValueError
      v8 = caddy_intent_version == 8
      caddy_bindings = (caddy_image_id, caddyfile_sha256) if v8 else (
          caddy_image_id, caddyfile_sha256, assetlinks_sha256)
      if (any(value is None for value in caddy_bindings) and not all(
          value is None for value in caddy_bindings)):
        raise ValueError
      if v8 and (assetlinks_sha256 is not None or assetlinks_bytes is not None):
        raise ValueError
      if caddy_image_id is not None and bound_intent_sha256 is None:
        raise ValueError
      if caddy_image_id is not None and (
          type(caddy_image_id) is not str or IMAGE_RE.fullmatch(caddy_image_id) is None):
        raise ValueError
      for digest in (caddyfile_sha256, assetlinks_sha256):
        if digest is not None and (type(digest) is not str
            or re.fullmatch(r"[0-9a-f]{64}", digest) is None):
          raise ValueError
      if caddy_image_id is None:
        if caddy_tls is not None:
          raise ValueError
      elif (type(caddy_tls) is not dict
            or set(caddy_tls) != {"source", "certificate_ref", "private_key_ref",
                                  "directory_mode", "private_key_mode", "mount_mode"}
            or caddy_tls.get("source") != "tailscale-issued-https"
            or caddy_tls.get("directory_mode") != "0700"
            or caddy_tls.get("private_key_mode") != "0600"
            or caddy_tls.get("mount_mode") != "read-only"
            or any(type(caddy_tls.get(field)) is not str
                   or re.fullmatch(r"(?!/)(?!.*\\.\\.)(?!.*//)[A-Za-z0-9._/-]+",
                                   caddy_tls[field]) is None
                   or any(part in ("", ".", "..")
                          for part in caddy_tls[field].split("/"))
                   for field in ("certificate_ref", "private_key_ref"))
            or caddy_tls["certificate_ref"] == caddy_tls["private_key_ref"]):
        raise ValueError
      self.run_id = run_id
      self._caddy_intent_version = caddy_intent_version
      self.bound_intent_sha256 = bound_intent_sha256
      self._config_hashes = {"caddyfile": caddyfile_sha256,
                             "assetlinks": assetlinks_sha256}
      self._caddy_artifacts = {
          "caddyfile": caddyfile_bytes,
          "assetlinks": assetlinks_bytes,
      }
      self.caddy_image_id = caddy_image_id
      self._caddy_tls = dict(caddy_tls) if caddy_tls is not None else None
      if baseline_raw is not None:
        if type(baseline_raw) is not bytes or len(baseline_raw) > 65536:
          raise ValueError
        from scripts import keycloakctl_cli
        baseline = keycloakctl_cli.parse_json(baseline_raw)
        constraints = baseline.get("software_constraints") if type(baseline) is dict else None
        if type(constraints) is not dict:
          raise ValueError
        for field in ("realm_config", "oidc_client_config"):
          binding = constraints.get(field)
          if (type(binding) is not dict
              or type(binding.get("sha256")) is not str
              or re.fullmatch(r"[0-9a-f]{64}", binding["sha256"]) is None):
            raise ValueError
        self._baseline = baseline
      else:
        self._baseline = None
      self._baseline_raw = baseline_raw
      self._owner_configs = None
      self.images = {"keycloak": provider_image_id, "rp": rp_fixture_image_id}
      if caddy_image_id is not None:
        self.images["caddy"] = caddy_image_id
      self.timeout = float(timeout)
      self.output_limit = output_limit
      if type(tailscale_binary) is not str or tailscale_binary != "tailscale":
        raise ValueError
      self.tailscale_binary = tailscale_binary
      self.last_error = None
      self.last_diagnostic = None
      self.network_id = None
      self.network_subnet_cidr = None
      self.data_volume_id = None
    except Exception:
      raise RemoteOperationRejected("remote operation failed") from None

  def _read_attempt_journal_at(self, directory):
    from scripts import keycloakctl_cli
    try:
      fd = os.open("attempt-journal.json",
                   os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                   dir_fd=directory)
    except FileNotFoundError:
      return None
    with os.fdopen(fd, "rb", buffering=0) as stream:
      info = os.fstat(stream.fileno())
      if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
          or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 65536):
        raise RuntimeError
      raw = bytearray()
      while len(raw) <= 65536:
        chunk = stream.read(min(8192, 65537 - len(raw)))
        if not chunk:
          break
        raw.extend(chunk)
      if len(raw) > 65536:
        raise RuntimeError
    value = keycloakctl_cli.parse_json(bytes(raw))
    if type(value) is not dict:
      raise RuntimeError
    return value

  @staticmethod
  def _validate_journal_directory(directory):
    info = os.fstat(directory)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
        or stat.S_IMODE(info.st_mode) & 0o077):
      raise RuntimeError

  def read_attempt_journal(self, run_id):
    if run_id != self.run_id:
      raise RuntimeError
    from scripts import keycloakctl_cli
    try:
      directory_context = keycloakctl_cli.open_directory((*keycloakctl_cli.RUNS, run_id))
      with directory_context as directory:
        self._validate_journal_directory(directory)
        return self._read_attempt_journal_at(directory)
    except FileNotFoundError:
      return None

  def read_tailscale_serve_status(self):
    result = self._request("read_tailscale_serve_status", {})
    if type(result) is not dict:
      self._reject()
    from scripts import keycloakctl_cli
    try:
      return keycloakctl_cli.canonical_json(result)
    except Exception:
      self._reject()

  def read_teardown_absence_inventory(self, run_id):
    if run_id != self.run_id:
      self._reject()
    result = self._request("read_teardown_absence_inventory", {})
    expected = {"keycloak-container", "rp-container", "caddy-container",
                "network", "keycloak-data-volume", "podman-secret"}
    if (type(result) is not dict
        or set(result) != {"run_private_directory_absent", "resources"}
        or type(result["run_private_directory_absent"]) is not bool
        or type(result["resources"]) is not dict
        or set(result["resources"]) != expected
        or any(type(value) is not str or value not in ("absent", "present")
               for value in result["resources"].values())):
      self._reject()
    return result

  def _read_ownership_record_at(self, directory):
    from scripts import keycloakctl_cli
    try:
      fd = os.open("deployment-resources.json",
                   os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                   dir_fd=directory)
    except FileNotFoundError:
      return None
    with os.fdopen(fd, "rb", buffering=0) as stream:
      info = os.fstat(stream.fileno())
      if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
          or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 65536):
        raise RuntimeError
      raw = bytearray()
      while len(raw) <= 65536:
        chunk = stream.read(min(8192, 65537 - len(raw)))
        if not chunk:
          break
        raw.extend(chunk)
      if len(raw) > 65536:
        raise RuntimeError
    value = keycloakctl_cli.parse_json(bytes(raw))
    if type(value) is not dict:
      raise RuntimeError
    return value

  def read_ownership_record(self, run_id):
    if run_id != self.run_id:
      raise RuntimeError
    from scripts import keycloakctl_cli
    with keycloakctl_cli.open_directory((*keycloakctl_cli.RUNS, run_id)) as directory:
      self._validate_journal_directory(directory)
      return self._read_ownership_record_at(directory)

  def write_ownership_record(self, record):
    if type(record) is not dict or record.get("run_id") != self.run_id:
      raise RuntimeError
    import fcntl
    from scripts import issue74_deployment_record, keycloakctl_cli
    with keycloakctl_cli.open_directory((*keycloakctl_cli.RUNS, self.run_id)) as directory:
      self._validate_journal_directory(directory)
      manifest_fd = os.open("manifest.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                            dir_fd=directory)
      try:
        info = os.fstat(manifest_fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600):
          raise RuntimeError
        fcntl.flock(manifest_fd, fcntl.LOCK_EX)
        intent_raw = keycloakctl_cli.read_regular(
            "run-intent.json", dir_fd=directory, max_bytes=65536, expected_mode=0o600)
        issue74_deployment_record.validate_record(record, self.run_id, intent_raw)
        previous = self._read_ownership_record_at(directory)
        if previous is not None:
          if previous != record:
            raise RuntimeError
          return
        raw = keycloakctl_cli.canonical_json(record)
        keycloakctl_cli.replace_regular_atomic(directory, "deployment-resources.json", raw)
        observed = self._read_ownership_record_at(directory)
        if observed != record:
          raise RuntimeError
      finally:
        os.close(manifest_fd)

  def write_attempt_journal(self, journal, expected_digest=None):
    if (type(journal) is not dict or journal.get("run_id") != self.run_id
        or (expected_digest is not None
            and (type(expected_digest) is not str
                 or re.fullmatch(r"[0-9a-f]{64}", expected_digest) is None))):
      raise RuntimeError
    import fcntl
    from hashlib import sha256
    from scripts import issue74_attempt_journal, keycloakctl_cli
    with keycloakctl_cli.open_directory((*keycloakctl_cli.RUNS, self.run_id)) as directory:
      self._validate_journal_directory(directory)
      lock_fd = os.open("manifest.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                        dir_fd=directory)
      try:
        info = os.fstat(lock_fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600):
          raise RuntimeError
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        previous = self._read_attempt_journal_at(directory)
        observed_digest = (None if previous is None else
            sha256(issue74_attempt_journal.canonical_journal(previous)).hexdigest())
        if observed_digest != expected_digest:
          raise RuntimeError
        raw = issue74_attempt_journal.canonical_journal(journal)
        keycloakctl_cli.replace_regular_atomic(directory, "attempt-journal.json", raw)
        observed = keycloakctl_cli.read_regular(
            "attempt-journal.json", dir_fd=directory, max_bytes=65536,
            expected_mode=0o600)
        if observed != raw or keycloakctl_cli.parse_json(observed) != journal:
          raise RuntimeError
      finally:
        os.close(lock_fd)

  def engine_identity(self):
    result = self._request("engine_identity", {})
    if result != {"identity": "podman-rootless"}:
      self._reject()
    return "podman-rootless"

  def _request(self, operation, args, *, stdin_payload=None):
    proc = None
    self.last_error = None
    try:
      if stdin_payload is not None and (
          type(stdin_payload) is not bytes or len(stdin_payload) > MAX_REMOTE_CONFIG_BYTES):
        raise ValueError
      payload = json.dumps({"op": operation, "run_id": self.run_id,
        "target": self.target, "images": self.images,
        "network_id": self.network_id,
        "private_backends": self.caddy_image_id is not None,
        "caddy_schema_version": self._caddy_intent_version,
        "config_hashes": self._config_hashes, "caddy_tls": self._caddy_tls,
        "args": args}, sort_keys=True,
        separators=(",", ":"), ensure_ascii=True)
      remote_command = "python3 -c " + shlex.quote(_REMOTE_HELPER) + " " + shlex.quote(payload)
      argv = [self.tailscale_binary, "ssh",
          f"{self.target['os_account']}@{self.target['dns_name']}", remote_command]
      proc = subprocess.Popen(argv,
        stdin=subprocess.PIPE if stdin_payload is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True,
        start_new_session=(os.name == "posix"))
      if stdin_payload is not None:
        if proc.stdin is None:
          raise BrokenPipeError
        proc.stdin.write(stdin_payload)
        proc.stdin.close()
      operation_timeout = (
          max(self.timeout, ADMIN_HELPER_RPC_TIMEOUT)
          if operation in ("bootstrap_admin", "admin_rest")
          else max(self.timeout, START_CONTAINER_RPC_TIMEOUT)
          if operation == "start_container"
          else self.timeout)
      stdout, _stderr = _read_bounded(proc, operation_timeout, self.output_limit)
      result = json.loads(stdout.decode("utf-8"))
      if type(result) is not dict and result is not None:
        raise ValueError
      return result
    except Exception as exc:
      if proc is not None and proc.poll() is None:
        if os.name == "posix":
          try:
            os.killpg(proc.pid, signal.SIGKILL)
          except Exception:
            pass
        try:
          proc.kill()
        except Exception:
          pass
        try:
          proc.wait(timeout=1)
        except Exception:
          pass
      self.last_error = type(exc).__name__
      raise RemoteOperationRejected("remote operation failed") from None

  def stage_config(self, kind, data, mode, directory_mode):
    try:
      if (kind not in CONFIG_KINDS or type(data) is not bytes
          or len(data) > MAX_REMOTE_CONFIG_BYTES or mode != 0o600
          or directory_mode != 0o700):
        self._reject()
      digest = hashlib.sha256(data).hexdigest()
      expected_digest = self._config_hashes.get(kind)
      if kind in self._config_hashes and (
          expected_digest is None or digest != expected_digest):
        self._reject()
      name = CONFIG_NAMES[kind]
      expected = {"path": f"$HOME/.local/state/keycloakctl/runs/{self.run_id}/{name}",
          "sha256": digest, "file_mode": 0o600, "directory_mode": 0o700}
      result = self._request("stage_config", {"kind": kind, "sha256": digest},
                             stdin_payload=data)
      if result != expected:
        self._reject()
      return expected
    except RemoteOperationRejected:
      raise
    except Exception:
      self._reject()

  def read_staged_config(self, path):
    try:
      prefix = f"$HOME/.local/state/keycloakctl/runs/{self.run_id}/"
      if type(path) is not str or not path.startswith(prefix):
        self._reject()
      name = path[len(prefix):]
      if name not in CONFIG_NAMES.values():
        self._reject()
      kind = next(kind for kind, config_path in CONFIG_NAMES.items()
                  if config_path == name)
      if kind in self._config_hashes and self._config_hashes[kind] is None:
        self._reject()
      result = self._request("read_staged_config", {"kind": kind})
      if result is None:
        return None
      if (type(result) is not dict or set(result) !=
          {"bytes_b64", "sha256", "mode", "directory_mode", "path"}
          or result.get("path") != path or result.get("mode") != 0o600
          or result.get("directory_mode") != 0o700
          or type(result.get("bytes_b64")) is not str
          or type(result.get("sha256")) is not str):
        self._reject()
      data = base64.b64decode(result["bytes_b64"], validate=True)
      if (len(data) > MAX_REMOTE_CONFIG_BYTES
          or hashlib.sha256(data).hexdigest() != result["sha256"]):
        self._reject()
      expected_digest = self._config_hashes.get(kind)
      if expected_digest is not None and result["sha256"] != expected_digest:
        self._reject()
      return {"bytes": data, "mode": 0o600, "directory_mode": 0o700}
    except RemoteOperationRejected:
      raise
    except Exception:
      self._reject()

  def owner_artifact_sha256(self, name, root, run_id):
    try:
      if (run_id != self.run_id or self._baseline is None
          or name not in ("realm-source", "client-source")):
        self._reject()
      field = "realm_config" if name == "realm-source" else "oidc_client_config"
      return self._baseline["software_constraints"][field]["sha256"]
    except RemoteOperationRejected:
      raise
    except Exception:
      self._reject()

  def owner_artifact_bytes(self, name, root, run_id):
    try:
      if (run_id != self.run_id or self._baseline is None
          or name not in ("realm-source", "client-source")):
        self._reject()
      if self._owner_configs is None:
        from scripts import issue74_restricted_artifacts
        self._owner_configs = issue74_restricted_artifacts.load_restricted_configs(
            self._baseline)
      configs = self._owner_configs
      value = configs.realm_bytes if name == "realm-source" else configs.oidc_client_bytes
      if type(value) is not bytes or len(value) > MAX_REMOTE_CONFIG_BYTES:
        self._reject()
      return value
    except RemoteOperationRejected:
      raise
    except Exception:
      self._reject()

  def _config_kind_from_path(self, path):
    prefix = f"$HOME/.local/state/keycloakctl/runs/{self.run_id}/"
    if type(path) is not str or not path.startswith(prefix):
      self._reject()
    name = path[len(prefix):]
    if name not in CONFIG_NAMES.values():
      self._reject()
    kind = next(kind for kind, config_path in CONFIG_NAMES.items()
                if config_path == name)
    if kind in self._config_hashes and self._config_hashes[kind] is None:
      self._reject()
    return kind

  def remove_derived_config(self, path, expected_sha256):
    try:
      kind = self._config_kind_from_path(path)
      if (type(expected_sha256) is not str
          or re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is None):
        self._reject()
      result = self._request("remove_derived_config", {
          "kind": kind, "sha256": expected_sha256})
      if result != {"removed": True} or self.derived_config_absent(path) is not True:
        self._reject()
      return None
    except RemoteOperationRejected:
      raise
    except Exception:
      self._reject()

  def derived_config_absent(self, path):
    try:
      kind = self._config_kind_from_path(path)
      result = self._request("derived_config_absent", {"kind": kind})
      if type(result) is not dict or type(result.get("absent")) is not bool:
        self._reject()
      return result["absent"]
    except RemoteOperationRejected:
      raise
    except Exception:
      self._reject()

  def private_directory_absent(self, run_id, root):
    if run_id != self.run_id:
      self._reject()
    result = self._request("private_directory_absent", {})
    if type(result) is not dict or type(result.get("absent")) is not bool:
      self._reject()
    return result["absent"]

  def remove_private_directory(self, run_id, root):
    if run_id != self.run_id:
      self._reject()
    result = self._request("remove_private_directory", {})
    if result != {"removed": True} or self.private_directory_absent(run_id, root) is not True:
      self._reject()
    return None

  def caddy_artifact_bytes(self, name, root, run_id):
    """Return exact caller-supplied Caddy bytes only when intent-bound by digest."""
    try:
      if (run_id != self.run_id or name not in ("caddyfile", "assetlinks")
          or self.caddy_image_id is None
          or (self._caddy_intent_version == 8 and name != "caddyfile")):
        self._reject()
      data = self._caddy_artifacts.get(name)
      expected = self._config_hashes.get(name)
      if (type(data) is not bytes or len(data) > MAX_REMOTE_CONFIG_BYTES
          or type(expected) is not str
          or re.fullmatch(r"[0-9a-f]{64}", expected) is None
          or hashlib.sha256(data).hexdigest() != expected):
        self._reject()
      return data
    except RemoteOperationRejected:
      raise
    except Exception:
      self._reject()

  def image_present(self, image_id):
    if (type(image_id) is not str or IMAGE_RE.fullmatch(image_id) is None
        or image_id not in self.images.values()):
      self._reject()
    result = self._request("image_present", {"image_id": image_id})
    if type(result) is not dict or type(result.get("present")) is not bool:
      self._reject()
    return result["present"]

  def create_volume(self, spec):
    expected = {"name": f"issue74-keycloak-data-{self.run_id}",
                "labels": {LABEL: self.run_id}, "private": True}
    if spec != expected:
      self._reject()
    result = self._request("create_volume", {"spec": spec})
    if result != {"name": expected["name"]}:
      self._reject()
    observed = self.read_volume(expected["name"])
    if observed != {"name": expected["name"], "labels": expected["labels"],
                    "owner_run_id": self.run_id, "private": True}:
      self._reject()
    self.data_volume_id = expected["name"]
    return expected["name"]

  def read_volume(self, name):
    if type(name) is not str or name != f"issue74-keycloak-data-{self.run_id}":
      self._reject()
    result = self._request("read_volume", {"name": name})
    if result is None:
      return None
    expected = {"name": name, "labels": {LABEL: self.run_id},
                "owner_run_id": self.run_id, "private": True}
    if result != expected:
      self._reject()
    self.data_volume_id = name
    return result

  def remove_volume(self, name):
    if type(name) is not str or name != f"issue74-keycloak-data-{self.run_id}":
      self._reject()
    if self.read_volume(name) is None:
      return None
    result = self._request("remove_volume", {"name": name})
    if result != {"removed": True} or self.read_volume(name) is not None:
      self._reject()
    self.data_volume_id = None
    return None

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
    if (type(result) is not dict or any(result.get(key) != value
        for key, value in expected.items()) or type(result.get("subnet_cidr")) is not str
        or set(result) != set(expected) | {"subnet_cidr"}):
      self._reject()
    try:
      subnet = ipaddress.ip_network(result["subnet_cidr"], strict=True)
    except ValueError:
      self._reject()
    if subnet.version != 4 or not subnet.is_private or subnet.prefixlen > 30:
      self._reject()
    self.network_subnet_cidr = str(subnet)
    return {**expected, "subnet_cidr": self.network_subnet_cidr}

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

  def bootstrap_admin(self, *, data_volume):
    expected = f"issue74-keycloak-data-{self.run_id}"
    if type(data_volume) is not str or data_volume != expected:
      self._reject()
    self.last_diagnostic = None
    self.last_error = None
    try:
      secret_name = keycloakctl_bootstrap_secret.secret_name(self.run_id)
      result = self._request("bootstrap_admin", {"secret_name": secret_name})
    except Exception:
      categories = {
        "RuntimeError": "remote-helper-failed",
        "TimeoutError": "remote-timeout", "TimeoutExpired": "remote-timeout",
        "JSONDecodeError": "invalid-response", "UnicodeDecodeError": "invalid-response",
        "ValueError": "invalid-response", "OSError": "transport-failed",
        "BrokenPipeError": "transport-failed"}
      self.last_diagnostic = {"stage": "bootstrap-admin",
          "category": categories.get(self.last_error, "remote-operation-failed")}
      raise RemoteOperationRejected("remote operation failed") from None
    if type(result) is dict and type(result.get("bootstrap_failure")) is dict:
      failure = result["bootstrap_failure"]
      if (failure.get("stage") != "bootstrap-admin"
          or failure.get("category") not in ("command-exit", "command-timeout",
                                              "command-start-failed")
          or (failure["category"] == "command-exit"
              and (type(failure.get("exit_code")) is not int
                   or failure["exit_code"] == 0
                   or not -255 <= failure["exit_code"] <= 255))
          or (failure["category"] != "command-exit"
              and set(failure) != {"stage", "category"})
          or (failure["category"] == "command-exit"
              and set(failure) != {"stage", "category", "exit_code"})):
        self._reject()
      self.last_diagnostic = dict(failure)
      self._reject()
    if result != {"admin_id": "keycloakctl-bootstrap-admin-" + self.run_id,
                  "secret_name": keycloakctl_bootstrap_secret.secret_name(self.run_id),
                  "owner_run_id": self.run_id}:
      self._reject()
    return {"admin_id": result["admin_id"], "secret_name": result["secret_name"]}

  def run_admin_helper(self, *, network_id, config_bytes):
    from scripts import issue74_admin_rest
    if (type(network_id) is not str or network_id != self.network_id
        or type(config_bytes) is not bytes or len(config_bytes) > 32768):
      self._reject()
    args = {"network_id": network_id, "image_id": self.images["rp"],
            "secret_name": keycloakctl_bootstrap_secret.secret_name(self.run_id),
            "program": issue74_admin_rest.ADMIN_REST_HELPER}
    result = self._request("admin_rest", args, stdin_payload=config_bytes)
    expected = {"realm_id": "r-" + self.run_id}
    if (type(result) is not dict or result.get("realm_id") != expected["realm_id"]
        or type(result.get("client_id")) is not str or not result["client_id"]
        or type(result.get("verifier_client_id")) is not str
        or not result["verifier_client_id"]
        or type(result.get("verifier_user_id")) is not str
        or not result["verifier_user_id"]):
      self._reject()
    return result

  def run_readiness_login(self, *, public_origin, issuer, client_id):
    from scripts import issue74_admin_rest
    if (type(public_origin) is not str or type(issuer) is not str
        or type(client_id) is not str or not public_origin or not issuer or not client_id):
      self._reject()
    self.last_diagnostic = None
    try:
      result = self._run_admin_action({"action": "readiness-login",
          "public_origin": public_origin, "issuer": issuer, "client_id": client_id})
    except Exception:
      error_category = {
          "TimeoutError": "remote-timeout", "TimeoutExpired": "remote-timeout",
          "OSError": "transport-failed", "BrokenPipeError": "transport-failed",
          "JSONDecodeError": "invalid-response", "UnicodeDecodeError": "invalid-response",
          "ValueError": "invalid-response",
      }.get(self.last_error, "helper-execution-failed")
      self.last_diagnostic = {"stage": "readiness-login", "step": "helper-execution",
                              "category": error_category}
      raise RemoteOperationRejected("remote operation failed") from None
    if type(result) is dict and set(result) == {"readiness_login_failure"}:
      failure = result["readiness_login_failure"]
      diagnostic = issue74_admin_rest.validate_readiness_login_failure(failure)
      if diagnostic is None:
        self.last_diagnostic = {"stage": "readiness-login", "step": "helper-execution",
                                "category": "invalid-response"}
      else:
        self.last_diagnostic = diagnostic
      raise RemoteOperationRejected("remote operation failed") from None
    if result != {"status": "authenticated"}:
      self.last_diagnostic = {"stage": "readiness-login", "step": "result-validation",
                              "category": "invalid-response"}
      self._reject()
    return result

  def _run_admin_action(self, payload):
    from scripts import issue74_admin_rest
    if self.network_id is None:
      self._reject()
    config_bytes = json.dumps(payload, sort_keys=True,
                              separators=(",", ":")).encode("utf-8")
    result = self._request("admin_rest", {
        "network_id": self.network_id, "image_id": self.images["rp"],
        "secret_name": keycloakctl_bootstrap_secret.secret_name(self.run_id),
        "program": issue74_admin_rest.ADMIN_REST_HELPER},
        stdin_payload=config_bytes)
    return result

  def read_temporary_admin_account(self, client_id):
    expected = "keycloakctl-bootstrap-admin-" + self.run_id
    stage = "temporary-admin-account-readback"
    steps = {"token-acquisition", "client-query", "service-account-user-query",
             "helper-execution"}
    categories = {"credential-unavailable", "request-failed", "http-status",
                  "response-too-large", "invalid-json", "invalid-response",
                  "remote-timeout", "transport-failed", "remote-operation-failed"}
    if client_id != expected:
      self._reject()
    self.last_diagnostic = None
    self.last_error = None
    try:
      result = self._run_admin_action({"action": "inspect", "client_id": client_id})
    except Exception:
      category = {"TimeoutError": "remote-timeout", "TimeoutExpired": "remote-timeout",
          "OSError": "transport-failed", "BrokenPipeError": "transport-failed",
          "JSONDecodeError": "invalid-response", "UnicodeDecodeError": "invalid-response",
          "ValueError": "invalid-response"}.get(self.last_error, "remote-operation-failed")
      self.last_diagnostic = {"stage": stage, "step": "helper-execution",
                              "category": category}
      raise RemoteOperationRejected("remote operation failed") from None
    if type(result) is dict and set(result) == {"admin_failure"}:
      failure = result["admin_failure"]
      failure_category = failure.get("category") if type(failure) is dict else None
      allowed_failure_keys = {"stage", "step", "category"}
      if failure_category == "http-status":
        allowed_failure_keys.add("status")
      elif failure_category == "credential-unavailable":
        allowed_failure_keys.update({"bootstrap_status", "verifier_status"})
      valid_statuses = all(
          type(failure.get(key)) is int and 100 <= failure[key] <= 599
          for key in ("bootstrap_status", "verifier_status")
          if key in failure) if type(failure) is dict else False
      if (type(failure) is not dict
          or failure.get("stage") != stage
          or failure.get("step") not in steps - {"helper-execution"}
          or failure_category not in categories - {
              "remote-timeout", "transport-failed", "remote-operation-failed"}
          or set(failure) - allowed_failure_keys
          or (failure_category == "http-status"
              and (set(failure) != {"stage", "step", "category", "status"}
                   or type(failure.get("status")) is not int
                   or not 100 <= failure["status"] <= 599))
          or (failure_category == "credential-unavailable"
              and (set(failure) != {"stage", "step", "category",
                                   "bootstrap_status", "verifier_status"}
                   or not valid_statuses))
          or (failure_category not in ("http-status", "credential-unavailable")
              and set(failure) != {"stage", "step", "category"})):
        self.last_diagnostic = {"stage": stage, "step": "helper-execution",
                                "category": "invalid-response"}
        self._reject()
      self.last_diagnostic = dict(failure)
      raise RemoteOperationRejected("remote operation failed") from None
    if result is None:
      return None
    if (type(result) is not dict or result.get("client_id") != client_id
        or type(result.get("client_resource_id")) is not str
        or not result["client_resource_id"]
        or type(result.get("user_id")) is not str or not result["user_id"]):
      self.last_diagnostic = {"stage": stage, "step": "response-validation",
                              "category": "invalid-response"}
      self._reject()
    return result

  def remove_temporary_admin_account(self, client_id, user_id):
    expected = "keycloakctl-bootstrap-admin-" + self.run_id
    stage = "temporary-admin-account-readback"
    if (client_id != expected or type(user_id) is not str or not user_id):
      self._reject()
    self.last_diagnostic = None
    self.last_error = None
    try:
      result = self._run_admin_action({"action": "teardown", "client_id": client_id,
                                       "user_id": user_id})
    except Exception:
      category = {"TimeoutError": "remote-timeout", "TimeoutExpired": "remote-timeout",
          "OSError": "transport-failed", "BrokenPipeError": "transport-failed",
          "JSONDecodeError": "invalid-response", "UnicodeDecodeError": "invalid-response",
          "ValueError": "invalid-response"}.get(self.last_error, "remote-operation-failed")
      self.last_diagnostic = {"stage": stage, "step": "helper-execution",
                              "category": category}
      raise RemoteOperationRejected("remote operation failed") from None
    if type(result) is dict and set(result) == {"admin_failure"}:
      failure = result["admin_failure"]
      failure_category = failure.get("category") if type(failure) is dict else None
      steps = {"token-acquisition", "client-query", "service-account-user-query"}
      if failure_category == "http-status":
        valid = (type(failure) is dict
            and set(failure) == {"stage", "step", "category", "status"}
            and type(failure.get("status")) is int
            and 100 <= failure["status"] <= 599)
      elif failure_category == "credential-unavailable":
        valid = (type(failure) is dict
            and set(failure) == {"stage", "step", "category",
                                 "bootstrap_status", "verifier_status"}
            and type(failure.get("bootstrap_status")) is int
            and 100 <= failure["bootstrap_status"] <= 599
            and type(failure.get("verifier_status")) is int
            and 100 <= failure["verifier_status"] <= 599)
      else:
        valid = (type(failure) is dict
            and set(failure) == {"stage", "step", "category"}
            and failure_category in {"request-failed", "response-too-large",
                "invalid-json", "invalid-response", "remote-timeout",
                "transport-failed", "remote-operation-failed"})
      if (not valid or failure.get("stage") != stage
          or failure.get("step") not in steps):
        self.last_diagnostic = {"stage": stage, "step": "helper-execution",
                                "category": "invalid-response"}
        self._reject()
      self.last_diagnostic = dict(failure)
      raise RemoteOperationRejected("remote operation failed") from None
    if result != {"admin_absent": True, "realm_absent": True,
                 "verifier_absent": True}:
      self.last_diagnostic = {"stage": stage, "step": "response-validation",
                              "category": "invalid-response"}
      self._reject()
    return result

  def read_bootstrap_secret(self, name):
    if name != keycloakctl_bootstrap_secret.secret_name(self.run_id):
      self._reject()
    result = self._request("read_bootstrap_secret", {"name": name})
    if result is None:
      return None
    expected = {"name": name, "owner_run_id": self.run_id,
                "purpose": "bootstrap-admin"}
    if result != expected:
      self._reject()
    return result

  def remove_bootstrap_secret(self):
    result = self._request("remove_bootstrap_secret", {
        "name": keycloakctl_bootstrap_secret.secret_name(self.run_id)})
    if result != {"removed": True}:
      self._reject()
    return None

  def start_container(self, resource_id):
    self.last_start_evidence = None
    if type(resource_id) is not str or not resource_id:
      self._reject()
    stage = "keycloak-container-start"
    steps = {"container-validation", "pre-start-readback", "target-check-before-start",
             "podman-start", "target-check-after-start", "post-start-readback",
             "post-start-state", "start-request"}
    categories = {"remote-helper-failed", "command-exit", "command-timeout",
                  "command-start-failed", "not-running", "transport-failed",
                  "invalid-response", "remote-operation-failed", "container-exited",
                  "startup-deadline", "state-unavailable"}
    self.last_diagnostic = None
    self.last_error = None
    try:
      current = self.read_container(resource_id)
    except Exception:
      category = {"TimeoutError": "remote-timeout", "TimeoutExpired": "remote-timeout",
          "OSError": "transport-failed", "BrokenPipeError": "transport-failed",
          "JSONDecodeError": "invalid-response", "UnicodeDecodeError": "invalid-response",
          "ValueError": "invalid-response"}.get(self.last_error, "remote-operation-failed")
      self.last_diagnostic = {"stage": stage, "step": "pre-start-readback",
                              "category": category}
      raise RemoteOperationRejected("remote operation failed") from None
    if current["running"] is True:
      return current
    stage = current["role"] + "-container-start"
    try:
      result = self._request("start_container", {
          "id": resource_id, "role": current["role"]})
    except Exception:
      category = {"TimeoutError": "remote-timeout", "TimeoutExpired": "remote-timeout",
          "OSError": "transport-failed", "BrokenPipeError": "transport-failed",
          "JSONDecodeError": "invalid-response", "UnicodeDecodeError": "invalid-response",
          "ValueError": "invalid-response"}.get(self.last_error, "remote-operation-failed")
      self.last_diagnostic = {"stage": stage, "step": "start-request", "category": category}
      raise RemoteOperationRejected("remote operation failed") from None
    if type(result) is dict and set(result) in ({"start_failure"}, {"start_failure", "evidence"}):
      failure = result["start_failure"]
      if (type(failure) is not dict or failure.get("stage") != stage
          or failure.get("step") not in steps - {"start-request"}
          or failure.get("category") not in categories - {"transport-failed", "invalid-response",
              "remote-operation-failed"}
          or (failure.get("category") == "command-exit"
              and (type(failure.get("exit_code")) is not int
                   or not -255 <= failure["exit_code"] <= 255
                   or failure["exit_code"] == 0))
          or (failure.get("category") == "container-exited"
              and (failure.get("step") != "post-start-state"
                   or type(failure.get("exit_code")) is not int
                   or not -255 <= failure["exit_code"] <= 255
                   or type(failure.get("oom_killed")) is not bool
                   or failure.get("state") not in ("exited", "dead")
                   or set(failure) != {"stage", "step", "category", "exit_code",
                                       "oom_killed", "state"}))
          or (failure.get("category") == "startup-deadline"
              and (failure.get("step") != "post-start-state"
                   or failure.get("state") not in {
                       "created", "running", "paused", "restarting", "removing",
                       "initialized", "stopping", "stopped", "unknown", "exited", "dead"}
                   or set(failure) != {"stage", "step", "category", "state"}))
          or (failure.get("category") == "state-unavailable"
              and (failure.get("step") != "post-start-state"
                   or set(failure) != {"stage", "step", "category"}))
          or (failure.get("category") != "command-exit" and set(failure) !=
              {"stage", "step", "category"}
              and failure.get("category") not in {"container-exited", "startup-deadline"})
          or (failure.get("category") == "command-exit" and set(failure) !=
              {"stage", "step", "category", "exit_code"})):
        self._reject()
      if "evidence" in result:
        if (failure["step"] not in ("podman-start", "post-start-state", "post-start-readback")
            or not valid_start_evidence(result["evidence"], self.run_id, resource_id)):
          self.last_diagnostic = {"stage": stage, "step": "start-request", "category": "invalid-response"}
          self._reject()
        self.last_start_evidence = deepcopy(result["evidence"])
      self.last_diagnostic = dict(failure)
      raise RemoteOperationRejected("remote operation failed") from None
    if result != {"id": resource_id, "running": True}:
      self.last_diagnostic = {"stage": stage, "step": "post-start-readback",
                              "category": "invalid-response"}
      self._reject()
    try:
      observed = self.read_container(resource_id)
    except Exception:
      self.last_diagnostic = {"stage": stage, "step": "post-start-readback",
                              "category": "remote-operation-failed"}
      raise RemoteOperationRejected("remote operation failed") from None
    if observed.get("running") is not True:
      self.last_diagnostic = {"stage": stage, "step": "post-start-state", "category": "not-running"}
      self._reject()
    return observed

  def read_resource_by_locator(self, kind, locator):
    expected = {
        "network": f"issue74-{self.run_id}",
        "keycloak-data-volume": f"issue74-keycloak-data-{self.run_id}",
        "keycloak-container": f"issue74-keycloak-{self.run_id}",
        "rp-container": f"issue74-rp-{self.run_id}",
        "caddy-container": f"issue74-caddy-{self.run_id}",
    }
    if kind not in expected or locator != expected[kind]:
      self._reject()
    result = self._request("read_resource_by_locator", {
        "kind": kind, "locator": locator})
    if result is None:
      return None
    if kind == "network":
      if (type(result) is not dict or type(result.get("id")) is not str
          or not result["id"] or result.get("name") != locator
          or result.get("labels") != {LABEL: self.run_id}
          or result.get("private") is not True):
        self._reject()
      self.network_id = result["id"]
    elif kind == "keycloak-data-volume":
      if result != {"name": locator, "labels": {LABEL: self.run_id},
                    "owner_run_id": self.run_id, "private": True}:
        self._reject()
      self.data_volume_id = locator
    else:
      if (type(result) is not dict or result.get("name") != locator):
        self._reject()
      self._validate_observed_container(result)
    return result

  def read_exact_resource(self, kind, resource_id):
    if kind not in ("network", "keycloak-data-volume", "keycloak-container", "rp-container", "caddy-container"):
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
      self.network_id = resource_id
    elif kind == "keycloak-data-volume":
      if result != {"name": resource_id, "labels": {LABEL: self.run_id},
                     "owner_run_id": self.run_id, "private": True}:
        self._reject()
      self.data_volume_id = resource_id
    else:
      if type(result) is not dict:
        self._reject()
      self._validate_observed_container(result)
    return result

  def remove_exact_resource(self, kind, resource_id):
    if kind in ("network", "keycloak-data-volume", "keycloak-container", "rp-container", "caddy-container"):
      if type(resource_id) is not str or not resource_id:
        self._reject()
    else:
      self._reject()
    result = self._request("remove_exact_resource", {"kind": kind, "id": resource_id})
    if result != {"removed": True}:
      self._reject()
    if kind == "caddy-container" and self.read_exact_resource(kind, resource_id) is not None:
      self._reject()
    return None

  def _validate_container_spec(self, spec):
    if type(spec) is not dict or spec.get("role") not in ("keycloak", "rp", "caddy"):
      self._reject()
    role = spec["role"]
    if role == "caddy":
      expected = {"role": "caddy", "name": f"issue74-caddy-{self.run_id}",
        "labels": {LABEL: self.run_id}, "image_id": self.caddy_image_id,
        "aliases": ["caddy"], "private_network": True,
        "host_address": self.target["ip_address"],
        "published_ports": ([{"host_port": 8443, "container_port": 8443}] if self._caddy_intent_version == 8 else
          [{"host_port": 443, "container_port": 443}, {"host_port": 8443, "container_port": 8443}]),
        "mounts": ([
          {"source": f"$HOME/.local/state/keycloakctl/runs/{self.run_id}/Caddyfile",
           "destination": "/etc/caddy/Caddyfile", "read_only": True},
          {"source": "$HOME/" + self._caddy_tls["certificate_ref"],
           "destination": CADDY_TLS_DESTINATIONS["certificate_ref"], "read_only": True},
          {"source": "$HOME/" + self._caddy_tls["private_key_ref"],
           "destination": CADDY_TLS_DESTINATIONS["private_key_ref"], "read_only": True}] if self._caddy_intent_version == 8 else [
          {"source": f"$HOME/.local/state/keycloakctl/runs/{self.run_id}/Caddyfile",
           "destination": "/etc/caddy/Caddyfile", "read_only": True},
          {"source": f"$HOME/.local/state/keycloakctl/runs/{self.run_id}/assetlinks.json",
           "destination": "/run/keycloakctl/assetlinks/assetlinks.json", "read_only": True},
          {"source": "$HOME/" + self._caddy_tls["certificate_ref"],
           "destination": CADDY_TLS_DESTINATIONS["certificate_ref"], "read_only": True},
          {"source": "$HOME/" + self._caddy_tls["private_key_ref"],
           "destination": CADDY_TLS_DESTINATIONS["private_key_ref"], "read_only": True}])}
      if (self.caddy_image_id is None or any(spec.get(key) != value
          for key, value in expected.items()) or type(spec.get("network_id")) is not str
          or not spec["network_id"] or (self.network_id is not None
          and spec["network_id"] != self.network_id)):
        self._reject()
      return
    if role == "keycloak" and self.data_volume_id is None:
      self._reject()
    port, inner = (18080, 8080) if role == "keycloak" else (18081, 8081)
    expected = {"role": role, "name": f"issue74-{role}-{self.run_id}",
      "labels": {LABEL: self.run_id}, "image_id": self.images[role],
      "aliases": [role], "private_network": True,
      "host_address": None if self.caddy_image_id is not None else self.target["ip_address"],
      "host_port": None if self.caddy_image_id is not None else port,
      "container_port": inner, "admin_host_port": None,
      "data_volume": self.data_volume_id if role == "keycloak" else None}
    if role == "keycloak" and self.caddy_image_id is not None:
      if self.network_subnet_cidr is None:
        self._reject()
      expected["command"] = ["start-dev", "--proxy-headers=xforwarded",
          f"--proxy-trusted-addresses={self.network_subnet_cidr}"]
    if type(spec.get("network_id")) is not str or not spec["network_id"]:
      self._reject()
    if self.network_id is not None and spec["network_id"] != self.network_id:
      self._reject()
    if any(spec.get(key) != value for key, value in expected.items()):
      self._reject()

  def _validate_observed_container(self, observed):
    if type(observed) is not dict or observed.get("role") not in ("keycloak", "rp", "caddy"):
      self._reject()
    role = observed["role"]
    if role == "caddy":
      expected = {"name": f"issue74-caddy-{self.run_id}",
        "labels": {LABEL: self.run_id}, "image_id": self.caddy_image_id,
        "aliases": ["caddy"], "private_network": True,
        "host_address": self.target["ip_address"],
        "published_ports": ([{"host_port": 8443, "container_port": 8443}] if self._caddy_intent_version == 8 else
          [{"host_port": 443, "container_port": 443}, {"host_port": 8443, "container_port": 8443}]),
        "mounts": ([
          {"source": f"$HOME/.local/state/keycloakctl/runs/{self.run_id}/Caddyfile",
           "destination": "/etc/caddy/Caddyfile", "read_only": True},
          {"source": "$HOME/" + self._caddy_tls["certificate_ref"],
           "destination": CADDY_TLS_DESTINATIONS["certificate_ref"], "read_only": True},
          {"source": "$HOME/" + self._caddy_tls["private_key_ref"],
           "destination": CADDY_TLS_DESTINATIONS["private_key_ref"], "read_only": True}] if self._caddy_intent_version == 8 else [
          {"source": f"$HOME/.local/state/keycloakctl/runs/{self.run_id}/Caddyfile",
           "destination": "/etc/caddy/Caddyfile", "read_only": True},
          {"source": f"$HOME/.local/state/keycloakctl/runs/{self.run_id}/assetlinks.json",
           "destination": "/run/keycloakctl/assetlinks/assetlinks.json", "read_only": True},
          {"source": "$HOME/" + self._caddy_tls["certificate_ref"],
           "destination": CADDY_TLS_DESTINATIONS["certificate_ref"], "read_only": True},
          {"source": "$HOME/" + self._caddy_tls["private_key_ref"],
           "destination": CADDY_TLS_DESTINATIONS["private_key_ref"], "read_only": True}])}
      network_id = observed.get("network_id")
      if (self.caddy_image_id is None or type(observed.get("running")) is not bool
          or type(network_id) is not str or not network_id
          or (self.network_id is not None and network_id != self.network_id)
          or any(observed.get(key) != value for key, value in expected.items())):
        self._reject()
      return
    spec = {"role": role, "name": f"issue74-{role}-{self.run_id}",
      "labels": {LABEL: self.run_id}, "image_id": self.images[role],
      "aliases": [role], "private_network": True,
      "host_address": None if self.caddy_image_id is not None else self.target["ip_address"],
      "host_port": None if self.caddy_image_id is not None else (18080 if role == "keycloak" else 18081),
      "container_port": 8080 if role == "keycloak" else 8081,
      "admin_host_port": None,
      "data_volume": self.data_volume_id if role == "keycloak" else None}
    if role == "keycloak" and self.caddy_image_id is not None:
      if self.network_subnet_cidr is None:
        self._reject()
      spec["command"] = ["start-dev", "--proxy-headers=xforwarded",
          f"--proxy-trusted-addresses={self.network_subnet_cidr}"]
    network_id = observed.get("network_id")
    if (type(observed.get("running")) is not bool
      or type(network_id) is not str or not network_id
      or (self.network_id is not None and network_id != self.network_id)
      or any(observed.get(key) != value for key, value in spec.items())):
      self._reject()

  @staticmethod
  def _reject():
    raise RemoteOperationRejected("remote operation failed")