"""Render the deterministic, deny-by-default run-owned Caddy configuration."""

from __future__ import annotations

from hashlib import sha256
import re


_HOSTNAME = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
_HOST_TOKEN = b"{{HOSTNAME}}"


class CaddyfileRejected(ValueError):
  """Fixed, value-free rejection for invalid template inputs."""


def render_caddyfile(template_bytes: bytes, expected_template_sha256: str,
                     hostname: str) -> bytes:
  if (type(template_bytes) is not bytes
      or type(expected_template_sha256) is not str
      or re.fullmatch(r"[a-f0-9]{64}", expected_template_sha256) is None
      or sha256(template_bytes).hexdigest() != expected_template_sha256
      or type(hostname) is not str or _HOSTNAME.fullmatch(hostname) is None
      or template_bytes.count(_HOST_TOKEN) != 2):
    raise CaddyfileRejected("Caddy configuration inputs are invalid")
  try:
    template_bytes.decode("utf-8", errors="strict")
  except UnicodeDecodeError:
    raise CaddyfileRejected("Caddy configuration inputs are invalid") from None
  return template_bytes.replace(_HOST_TOKEN, hostname.encode("ascii"))


def render_caddyfile_v8(template_bytes: bytes, expected_template_sha256: str,
                        hostname: str) -> bytes:
  """Render the 8443-only service; host-owned Serve remains out of band."""
  if (type(template_bytes) is not bytes
      or type(expected_template_sha256) is not str
      or re.fullmatch(r"[a-f0-9]{64}", expected_template_sha256) is None
      or sha256(template_bytes).hexdigest() != expected_template_sha256
      or type(hostname) is not str or _HOSTNAME.fullmatch(hostname) is None
      or template_bytes.count(_HOST_TOKEN) != 1
      or b":443" in template_bytes
      or b"assetlinks.json" in template_bytes):
    raise CaddyfileRejected("Caddy configuration inputs are invalid")
  try:
    template_bytes.decode("utf-8", errors="strict")
  except UnicodeDecodeError:
    raise CaddyfileRejected("Caddy configuration inputs are invalid") from None
  return template_bytes.replace(_HOST_TOKEN, hostname.encode("ascii"))