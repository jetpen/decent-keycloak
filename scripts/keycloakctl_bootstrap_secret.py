"""Run-scoped bootstrap credential handoff for the isolated target helper."""

from __future__ import annotations

import json
import re
import subprocess

SECRET_ENV = "KEYCLOAKCTL_BOOTSTRAP_ADMIN_SECRET"
PINNED_KEYCLOAK_IMAGE = (
    "quay.io/keycloak/keycloak@sha256:"
    "d79bc4bf1c54e802735ef91926b5c003de1fbb50b1a93382611972277219c9ad")
SECRET_ROOT = "/run/secrets"
LABEL_RUN = "io.decent.lifecycle.run-id"
LABEL_PURPOSE = "io.decent.lifecycle.purpose"


class HandoffError(RuntimeError):
  """Fixed-category failure; never includes the credential or adapter output."""


def secret_name(run_id: str) -> str:
  if not isinstance(run_id, str) or re.fullmatch(r"[0-9a-f]{32}", run_id) is None:
    raise HandoffError("invalid_run_id")
  return "decent-keycloak-bootstrap-" + run_id


def _validate_image(image: str) -> None:
  if image != PINNED_KEYCLOAK_IMAGE:
    raise HandoffError("pinned_keycloak_image_required")


def _owned(record, name: str, run_id: str) -> bool:
  if not isinstance(record, dict):
    return False
  labels = record.get("labels")
  if labels is None:
    labels = record.get("Labels")
  return (record.get("name", record.get("Name")) == name
      and isinstance(labels, dict)
      and labels.get(LABEL_RUN) == run_id
      and labels.get(LABEL_PURPOSE) == "bootstrap-admin")


def bootstrap_helper_script(name: str) -> str:
  """Build the helper payload; its text contains no credential data."""
  path = SECRET_ROOT + "/" + name
  return (
      "import os, pathlib, sys\n"
      f"secret = pathlib.Path({path!r}).read_text(encoding='utf-8')\n"
      "if not secret or '\\n' in secret or '\\r' in secret: sys.exit(2)\n"
      "env = dict(os.environ)\n"
      f"env[{SECRET_ENV!r}] = secret\n"
      "os.execve('/opt/keycloak/bin/kc.sh', [\n"
      "  '/opt/keycloak/bin/kc.sh', 'bootstrap-admin', 'service',\n"
      "  '--client-id', 'keycloakctl-bootstrap-admin',\n"
      f"  '--client-secret:env={SECRET_ENV}', '--no-prompt'], env)\n"
  )


def bootstrap_helper_argv(*, image: str, name: str) -> list[str]:
  _validate_image(image)
  if not isinstance(name, str) or re.fullmatch(r"decent-keycloak-bootstrap-[0-9a-f]{32}", name) is None:
    raise HandoffError("invalid_secret_name")
  mount = SECRET_ROOT + "/" + name
  return ["podman", "run", "--rm", "--secret",
      f"{name},target={mount},uid=1000,gid=0,mode=0400",
      "--entrypoint", "python3", image, "-c", bootstrap_helper_script(name)]


class TargetPodmanAdapter:
  """Small target-side adapter; callers must instantiate only on the target."""

  def __init__(self, *, run=subprocess.run):
    self._run = run

  def inspect_secret(self, name: str):
    result = self._run(["podman", "secret", "inspect", "--format", "json", name],
        capture_output=True, text=True, check=False)
    if result.returncode and "no such secret" in result.stderr.lower():
      return None
    if result.returncode:
      raise HandoffError("secret_inspection_failed")
    try:
      records = json.loads(result.stdout)
      if not isinstance(records, list) or len(records) != 1:
        raise ValueError
      record = records[0]
      spec = record.get("Spec", {})
      return {"name": spec.get("Name", record.get("Name")),
          "labels": spec.get("Labels", record.get("Labels", {}))}
    except (ValueError, TypeError, json.JSONDecodeError):
      raise HandoffError("secret_inspection_invalid") from None

  def create_secret(self, name: str, *, stdin: bytes, labels: dict[str, str]) -> int:
    command = ["podman", "secret", "create"]
    for key, value in sorted(labels.items()):
      command.extend(["--label", f"{key}={value}"])
    command.extend([name, "-"])
    result = self._run(command, input=stdin, capture_output=True, check=False)
    return result.returncode

  def run_bootstrap_helper(self, *, argv: list[str]) -> int:
    result = self._run(argv, capture_output=True, check=False)
    return result.returncode

  def remove_secret(self, name: str) -> int:
    result = self._run(["podman", "secret", "rm", name], capture_output=True,
        check=False)
    return result.returncode


def bootstrap_admin(target, *, run_id: str, image: str, secret_value: str) -> dict:
  """Create, consume, then remove only a freshly owned run-scoped secret.

  Secret bytes are sent only through the target adapter's stdin argument.
  Failure before verified success deliberately retains the secret for explicit,
  ownership-checked recovery.
  """
  name = secret_name(run_id)
  _validate_image(image)
  if not isinstance(secret_value, str) or not secret_value or "\n" in secret_value or "\r" in secret_value:
    raise HandoffError("invalid_bootstrap_secret")
  labels = {LABEL_RUN: run_id, LABEL_PURPOSE: "bootstrap-admin"}
  try:
    if target.inspect_secret(name) is not None:
      raise HandoffError("secret_name_conflict")
    created = target.create_secret(name, stdin=secret_value.encode("utf-8"), labels=labels)
    if created != 0:
      raise HandoffError("secret_create_failed")
    created_record = target.inspect_secret(name)
    if not _owned(created_record, name, run_id):
      raise HandoffError("secret_readback_failed")
    status = target.run_bootstrap_helper(argv=bootstrap_helper_argv(image=image, name=name))
    if status != 0:
      raise HandoffError("bootstrap_helper_failed")
    current = target.inspect_secret(name)
    if not _owned(current, name, run_id):
      raise HandoffError("secret_cleanup_ownership_mismatch")
    removed = target.remove_secret(name)
    if removed != 0:
      raise HandoffError("secret_cleanup_failed")
    if target.inspect_secret(name) is not None:
      raise HandoffError("secret_cleanup_readback_failed")
    return {"ok": True, "secret_removed": True}
  except HandoffError:
    raise
  except Exception:
    raise HandoffError("bootstrap_handoff_unavailable") from None
