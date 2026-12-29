"""Run-scoped bootstrap credential handoff for the isolated target helper."""

from __future__ import annotations

import json
import re
import secrets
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


def bootstrap_client_id(run_id: str) -> str:
  secret_name(run_id)
  return "keycloakctl-bootstrap-admin-" + run_id


def _validate_image(image: str) -> None:
  if image != PINNED_KEYCLOAK_IMAGE:
    raise HandoffError("pinned_keycloak_image_required")


def _owned(record, name: str, run_id: str) -> bool:
  return (isinstance(record, dict)
      and record.get("name") == name
      and record.get("labels") == {
          LABEL_RUN: run_id, LABEL_PURPOSE: "bootstrap-admin"})


def bootstrap_helper_script(name: str, run_id: str) -> str:
  """Build the bash payload; it contains a path and env-variable name only."""
  expected_name = secret_name(run_id)
  if name != expected_name:
    raise HandoffError("invalid_secret_name")
  path = SECRET_ROOT + "/" + name
  client_id = bootstrap_client_id(run_id)
  return (
      "set -eu\n"
      f"exec 3<{path!r}\n"
      f"IFS= read -r {SECRET_ENV} <&3 || [ -n \"${SECRET_ENV}\" ]\n"
      f"[ -n \"${SECRET_ENV}\" ]\n"
      "if IFS= read -r extra <&3; then exit 2; fi\n"
      "exec 3<&-\n"
      f"export {SECRET_ENV}\n"
      "exec /opt/keycloak/bin/kc.sh bootstrap-admin service --optimized \\\n"
      f"  --client-id {client_id} \\\n"
      f"  --client-secret:env={SECRET_ENV} --no-prompt\n"
  )


def bootstrap_helper_argv(*, image: str, name: str, run_id: str,
                          data_volume: str) -> list[str]:
  _validate_image(image)
  script = bootstrap_helper_script(name, run_id)
  expected_volume = "issue74-keycloak-data-" + run_id
  if data_volume != expected_volume:
    raise HandoffError("run_private_data_volume_required")
  mount = SECRET_ROOT + "/" + name
  return ["podman", "run", "--rm", "--volume",
      f"{data_volume}:/opt/keycloak/data:Z,U", "--secret",
      f"{name},target={mount},type=mount,uid=1000,gid=0,mode=0400",
      "--entrypoint", "/bin/bash", image, "-c", script]


class TargetPodmanAdapter:
  """Small target-side adapter; callers must instantiate only on the target."""

  def __init__(self, *, run=subprocess.run):
    self._run = run

  def inspect_secret(self, name: str):
    exists = self._run(["podman", "secret", "exists", name],
        capture_output=True, text=True, check=False)
    if exists.returncode == 1:
      return None
    if exists.returncode:
      raise HandoffError("secret_presence_check_failed")
    result = self._run(["podman", "secret", "inspect", name],
        capture_output=True, text=True, check=False)
    if result.returncode:
      raise HandoffError("secret_inspection_failed")
    try:
      records = json.loads(result.stdout)
      if not isinstance(records, list) or len(records) != 1:
        raise ValueError
      spec = records[0]["Spec"]
      actual_name = spec["Name"]
      labels = spec["Labels"]
      if (not isinstance(actual_name, str) or not isinstance(labels, dict)
          or actual_name != name
          or set(labels) != {LABEL_RUN, LABEL_PURPOSE}
          or not isinstance(labels.get(LABEL_RUN), str)
          or not isinstance(labels.get(LABEL_PURPOSE), str)):
        raise ValueError
      return {"name": actual_name, "labels": labels}
    except (KeyError, TypeError, ValueError, json.JSONDecodeError):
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


def bootstrap_admin(target, *, run_id: str, image: str,
                    data_volume: str) -> dict:
  """Generate and hand off a credential on the target, retaining its secret.

  Secret bytes are sent only through the target adapter's stdin argument. The
  helper deliberately does not remove the secret: teardown must separately
  verify exact absence of the temporary bootstrap admin account first.
  """
  name = secret_name(run_id)
  _validate_image(image)
  helper_argv = bootstrap_helper_argv(
      image=image, name=name, run_id=run_id, data_volume=data_volume)
  labels = {LABEL_RUN: run_id, LABEL_PURPOSE: "bootstrap-admin"}
  try:
    if target.inspect_secret(name) is not None:
      raise HandoffError("secret_name_conflict")
    secret_value = secrets.token_urlsafe(36)
    if not isinstance(secret_value, str) or not secret_value or "\n" in secret_value or "\r" in secret_value:
      raise HandoffError("invalid_bootstrap_secret")
    created = target.create_secret(name, stdin=secret_value.encode("utf-8"), labels=labels)
    if created != 0:
      raise HandoffError("secret_create_failed")
    created_record = target.inspect_secret(name)
    if not _owned(created_record, name, run_id):
      raise HandoffError("secret_readback_failed")
    status = target.run_bootstrap_helper(argv=helper_argv)
    if status != 0:
      raise HandoffError("bootstrap_helper_failed")
    return {"ok": True, "secret_ref": {"kind": "podman-secret", "name": name},
            "secret_retained": True}
  except HandoffError:
    raise
  except Exception:
    raise HandoffError("bootstrap_handoff_unavailable") from None
