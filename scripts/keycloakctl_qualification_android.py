"""Read-only, local Android App Links checkpoint for integrated qualification.

Run from a separately authorized device observer, never the server-side CLI.
This does not start an emulator, install an APK, trigger domain verification,
change user selection, or assert a browser-to-Wallet handoff.
"""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import re
import shlex
import socket
import struct
from time import monotonic

from scripts.keycloakctl_evidence import HEX_PATTERN, RUN_ID_PATTERN
from scripts.keycloakctl_qualification_policy import _projection

_SERIAL = re.compile(r"emulator-[0-9]{4,5}\Z")
_AVD = re.compile(r"[A-Za-z0-9_.-]{1,80}\Z")
_PACKAGE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+\Z")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST = re.compile(rf"{_LABEL}(?:\.{_LABEL})+\Z")
_INSTALL = re.compile(r"package:(/data/app/(?:[A-Za-z0-9_.~=-]+/)+base\.apk)\Z")
_CAP = 32768
_LOCAL_ADB = ("127.0.0.1", 5037)


@dataclass(frozen=True)
class DevicePin:
  serial: str
  avd: str
  api: int
  abi: str
  fingerprint: str


@dataclass(frozen=True)
class AppLinkReadback:
  run_id: str
  intent_sha256: str
  projection_sha256: str
  apk_sha256: str
  state: str


class AndroidSourceRejected(ValueError):
  """Invalid observer inputs, with no raw Android output."""


def _matches(pattern, value):
  return type(value) is str and pattern.fullmatch(value) is not None


def _domain_state(text, package, host):
  lines = [line for line in text.splitlines() if line.strip()]
  if not lines or lines[0].strip() != package + ":" or any("\t" in line for line in lines):
    return "blocked"
  def indent(line):
    return len(line) - len(line.lstrip())

  children = lines[1:]
  if not children or any(indent(line) <= indent(lines[0]) for line in children):
    return "blocked"
  sections = [index for index, line in enumerate(children) if line.strip() == "Domain verification state:"]
  child_indent = min(map(indent, children))
  if len(sections) != 1 or indent(children[sections[0]]) != child_indent:
    return "blocked"
  section = []
  for line in children[sections[0] + 1:]:
    if indent(line) <= child_indent:
      break
    section.append(line)
  if not section:
    return "blocked"
  row_indent = min(map(indent, section))
  values = []
  for line in section:
    name, separator, value = line.strip().partition(":")
    if name == host and separator:
      if indent(line) != row_indent:
        return "blocked"
      values.append(value.strip())
  if len(values) != 1:
    return "blocked"
  value = values[0]
  if value == "verified":
    return "verified"
  if value in {"none", "approved", "denied", "migrated", "restored", "legacy_failure", "system_configured"}:
    return "not-verified"
  if re.fullmatch(r"[0-9]{4,10}", value) and int(value) >= 1024:
    return "verifier-error"
  return "blocked"


def _shell(serial, args):
  """Read ADB shell-v2 frames without spawning or restarting an ADB server."""
  deadline = monotonic() + 10
  with socket.create_connection(_LOCAL_ADB, timeout=10) as sock:
    def remaining():
      seconds = deadline - monotonic()
      if seconds <= 0:
        raise TimeoutError
      sock.settimeout(seconds)

    def read(size):
      data = bytearray()
      while len(data) < size:
        remaining()
        chunk = sock.recv(size - len(data))
        if not chunk:
          raise ValueError
        data.extend(chunk)
      return bytes(data)

    def request(service):
      raw = service.encode("ascii")
      remaining()
      sock.sendall(f"{len(raw):04x}".encode("ascii") + raw)
      if read(4) != b"OKAY":
        raise ValueError

    request(f"host:transport:{serial}")
    request("shell,v2,raw:" + shlex.join(args))
    output = bytearray()
    remaining_bytes = _CAP
    while remaining_bytes >= 5:
      stream, size = struct.unpack("<BI", read(5))
      remaining_bytes -= 5
      if size > remaining_bytes or stream not in (1, 2, 3):
        raise ValueError
      remaining_bytes -= size
      payload = read(size)
      if stream == 3:
        if payload != b"\0":
          raise ValueError
        return output.decode("utf-8").strip()
      if stream == 1:
        output.extend(payload)
    raise ValueError


def read_app_link_state(*, device: DevicePin, run_id: str, intent_sha256: str,
                        projection_raw: bytes, root: Path, package: str, apk_sha256: str,
                        host: str) -> AppLinkReadback:
  """Bind OS verifier state to an exact already-installed monolithic APK.

  The caller must supply pins from verified run/device/artifact inputs and must
  have separate device authorization. Private paths, device output, and user
  selection are not retained; only the OS verification state is projected.
  """
  if (type(device) is not DevicePin or not _matches(_SERIAL, device.serial)
      or not _matches(_AVD, device.avd) or type(device.api) is not int or not 31 <= device.api <= 99
      or device.abi not in ("x86_64", "arm64-v8a") or type(device.fingerprint) is not str
      or not re.fullmatch(r"[!-~]{1,256}", device.fingerprint)
      or not _matches(RUN_ID_PATTERN, run_id) or not _matches(HEX_PATTERN, intent_sha256)
      or not _matches(HEX_PATTERN, apk_sha256) or not _matches(_PACKAGE, package)
      or len(package) > 255 or not _matches(_HOST, host) or len(host) > 253
      or not host.endswith(".ts.net")):
    raise AndroidSourceRejected("Android observer binding rejected")
  try:
    _, cases = _projection(projection_raw, root)
    if "android_app_link_works" not in cases["LOGIN-01"]:
      raise ValueError
  except (OSError, TypeError, ValueError, KeyError):
    raise AndroidSourceRejected("Android observer projection rejected") from None
  projection_sha256 = sha256(projection_raw).hexdigest()

  def result(state):
    return AppLinkReadback(run_id, intent_sha256, projection_sha256, apk_sha256, state)

  def query(*args):
    return _shell(device.serial, args)

  def install_path():
    match = _INSTALL.fullmatch(query("pm", "path", package))
    if match is None or any(part in (".", "..") for part in match[1].split("/")):
      raise ValueError
    return match[1]

  def hash_matches(path):
    return query("sha256sum", path) == f"{apk_sha256}  {path}"

  try:
    if (query("getprop", "ro.boot.qemu.avd_name") != device.avd
        or query("getprop", "sys.boot_completed") != "1"
        or query("getprop", "dev.bootcomplete") != "1"
        or query("getprop", "ro.build.version.sdk") != str(device.api)
        or query("getprop", "ro.product.cpu.abi") != device.abi
        or query("getprop", "ro.build.fingerprint") != device.fingerprint):
      return result("blocked")
    path = install_path()
    if not hash_matches(path):
      return result("blocked")
    state = _domain_state(query("pm", "get-app-links", package), package, host)
    if (path != install_path() or not hash_matches(path)
        or query("getprop", "ro.boot.qemu.avd_name") != device.avd
        or query("getprop", "ro.build.fingerprint") != device.fingerprint):
      return result("blocked")
    return result(state)
  except (OSError, ValueError):
    return result("blocked")
