"""Restricted, content-addressed reader for #73 environment baselines."""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
import os
from pathlib import Path
import re
import stat


MAX_BASELINE_BYTES = 65536


class RestrictedBaselineError(ValueError):
  """Raised when a selected baseline is outside the private store contract."""


def baseline_store_path(environ: Mapping[str, str] | None = None) -> Path:
  """Return the standard XDG baseline root; ignore non-absolute overrides."""
  environment: Mapping[str, str] = os.environ if environ is None else environ
  configured = environment.get("XDG_DATA_HOME")
  if configured and Path(configured).is_absolute():
    data_home = Path(configured)
  else:
    data_home = Path(environment.get("HOME", str(Path.home()))) / ".local/share"
  return data_home / "keycloakctl/baselines"


def _open_directory(path: Path) -> int:
  """Open an absolute directory path componentwise without following links."""
  if not path.is_absolute():
    raise RestrictedBaselineError
  flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
  current = os.open("/", flags)
  try:
    for component in path.parts[1:]:
      next_fd = os.open(component, flags, dir_fd=current)
      os.close(current)
      current = next_fd
    return current
  except Exception:
    os.close(current)
    raise


def read_baseline(path: str | Path, *, environ: Mapping[str, str] | None = None,
                  max_bytes: int = MAX_BASELINE_BYTES) -> bytes:
  """Read only a mode-0600 baseline in the user-owned mode-0700 XDG store."""
  directory_fd = None
  try:
    store = baseline_store_path(environ)
    selected = Path(path)
    if not selected.is_absolute() or selected.parent != store:
      raise RestrictedBaselineError
    match = re.fullmatch(r"([0-9a-f]{64})\.json", selected.name)
    if match is None:
      raise RestrictedBaselineError
    directory_fd = _open_directory(store)
    directory = os.fstat(directory_fd)
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.getuid()
        or stat.S_IMODE(directory.st_mode) != 0o700):
      raise RestrictedBaselineError
    fd = os.open(selected.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                 dir_fd=directory_fd)
    with os.fdopen(fd, "rb", buffering=0) as source:
      info = os.fstat(source.fileno())
      if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
          or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > max_bytes):
        raise RestrictedBaselineError
      raw = bytearray()
      while len(raw) <= max_bytes:
        chunk = source.read(max_bytes + 1 - len(raw))
        if not chunk:
          data = bytes(raw)
          if hashlib.sha256(data).hexdigest() != match.group(1):
            raise RestrictedBaselineError
          return data
        raw.extend(chunk)
      raise RestrictedBaselineError
  except RestrictedBaselineError:
    raise
  except Exception:
    raise RestrictedBaselineError from None
  finally:
    if directory_fd is not None:
      os.close(directory_fd)
