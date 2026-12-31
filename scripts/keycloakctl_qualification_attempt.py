"""Internal #66 case progress, not authorization or qualification evidence.

A future authorized dispatcher must supply a validated, sealed qualification
context and its private run directory. The injected driver is an offline test
seam; this module does not select or authenticate sources or control Android.
"""
from contextlib import contextmanager
from hashlib import sha256
import os
from pathlib import Path
import stat
from uuid import uuid4

from scripts import keycloakctl_cli as state
from scripts.keycloakctl_evidence import HEX_PATTERN, RUN_ID_PATTERN
from scripts.keycloakctl_qualification_policy import _projection

_CLAIM = "integrated-attempt.json"
_TERMINAL = ("completed", "blocked")


class AttemptRejected(ValueError):
  """Fixed, value-free error at the local attempt boundary."""


def _binding(run_id, intent_sha256, projection_raw, root):
  if (type(run_id) is not str or RUN_ID_PATTERN.fullmatch(run_id) is None
      or type(intent_sha256) is not str or HEX_PATTERN.fullmatch(intent_sha256) is None):
    raise AttemptRejected("qualification attempt binding rejected")
  try:
    ids, _ = _projection(projection_raw, root)
  except (OSError, TypeError, ValueError):
    raise AttemptRejected("qualification attempt projection rejected") from None
  return ids, {"schema_version": 1, "run_id": run_id, "intent_sha256": intent_sha256,
               "projection_sha256": sha256(projection_raw).hexdigest()}


@contextmanager
def _open(directory):
  try:
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
  except OSError:
    raise AttemptRejected("qualification attempt directory rejected") from None
  try:
    info = os.fstat(fd)
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
      raise AttemptRejected("qualification attempt directory rejected")
    yield fd
  finally:
    os.close(fd)


def _bytes(binding, case_id, phase):
  return state.canonical_json({**binding, "case_id": case_id, "phase": phase})


def _read(fd, name):
  try:
    return state.read_regular(name, dir_fd=fd, expected_mode=0o600, max_bytes=4096)
  except FileNotFoundError:
    return None
  except (OSError, ValueError, state.Rejected):
    raise AttemptRejected("qualification attempt readback rejected") from None


def _write(fd, name, raw):
  temporary = f".integrated-attempt-{uuid4().hex}.tmp"
  cleanup = True
  try:
    try:
      try:
        state.write_exclusive(fd, temporary, raw)
      except FileExistsError:
        cleanup = False
        raise
      os.link(temporary, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
      os.fsync(fd)
      if _read(fd, name) != raw:
        raise AttemptRejected("qualification attempt readback rejected")
    finally:
      if cleanup:
        try:
          os.unlink(temporary, dir_fd=fd)
        except FileNotFoundError:
          pass
  except OSError:
    raise AttemptRejected("qualification attempt write refused") from None


def _name(case_id, step):
  return f"integrated-attempt-{case_id}-{step}.json"


def _progress(fd, ids, binding):
  # Observe later cases first and each end before its start. Writers publish
  # in the opposite order, so a visible marker's predecessors must be visible
  # by the time this scan reads them. The claim is the first published marker.
  markers = {}
  for case_id in reversed(ids):
    end = _read(fd, _name(case_id, "end"))
    start = _read(fd, _name(case_id, "start"))
    markers[case_id] = (start, end)
  claim = _read(fd, _CLAIM)
  if claim is not None and claim != _bytes(binding, None, "claimed"):
    raise AttemptRejected("qualification attempt readback rejected")
  progress = []
  may_start = claim is not None
  for case_id in ids:
    start, end = markers[case_id]
    if start is None and end is None:
      status = "not_run"
    elif may_start and start == _bytes(binding, case_id, "started"):
      if end is None:
        status = "unresolved"
      else:
        status = next((s for s in _TERMINAL if end == _bytes(binding, case_id, s)), None)
        if status is None:
          raise AttemptRejected("qualification attempt readback rejected")
    else:
      raise AttemptRejected("qualification attempt readback rejected")
    progress.append((case_id, status))
    may_start = status == "completed"
  return tuple(progress)


def read_progress(directory: Path, *, run_id: str, intent_sha256: str,
                  projection_raw: bytes, root: Path):
  """Interpret partial or complete progress without ever resuming an attempt."""
  ids, binding = _binding(run_id, intent_sha256, projection_raw, root)
  with _open(directory) as fd:
    return _progress(fd, ids, binding)


def execute(directory: Path, driver, *, run_id: str, intent_sha256: str,
            projection_raw: bytes, root: Path):
  """Claim once, run in projection order, and stop at the first unresolved case.

  `completed` means that the driver returned, not that the case passed.
  Exceptions leave the last started case unresolved and the claim consumed.
  """
  ids, binding = _binding(run_id, intent_sha256, projection_raw, root)
  with _open(directory) as fd:
    _progress(fd, ids, binding)
    _write(fd, _CLAIM, _bytes(binding, None, "claimed"))
    for case_id in ids:
      _write(fd, _name(case_id, "start"), _bytes(binding, case_id, "started"))
      status = driver(case_id)
      if type(status) is not str or status not in _TERMINAL:
        raise AttemptRejected("qualification case did not return a progress status")
      _write(fd, _name(case_id, "end"), _bytes(binding, case_id, status))
      if status == "blocked":
        break
    return _progress(fd, ids, binding)
