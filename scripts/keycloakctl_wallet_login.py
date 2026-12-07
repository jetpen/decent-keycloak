"""Standalone Issue #74 wallet-login qualification gate projection."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys

WALLET_LOGIN_GATES = (
  "current_identity", "exact_missing_identity", "registry_unavailable",
  "malformed_result", "history_incomplete", "ambiguous_registry_result",
  "mixed_legacy_rotated_head", "valid_current_key_proof", "stale_key_denial",
  "owner_key_rotation", "independent_rotation_readback",
  "account_denial_concurrency", "runtime_provider",
)
WALLET_LOGIN_RUNTIME_PROFILES = ("default", "wallet-login-adversarial")

WALLET_LOGIN_ADVERSARIAL_CASES = {
  "malformed_result": "hostile-peer-malformed",
  "history_incomplete": "hostile-peer-history-incomplete",
  "ambiguous_registry_result": "hostile-peer-ambiguous",
  "mixed_legacy_rotated_head": "hostile-peer-mixed-head",
}
EXPECTED_GATE_STATUSES = {
  name: ("unavailable" if name in WALLET_LOGIN_ADVERSARIAL_CASES else "pass")
  for name in WALLET_LOGIN_GATES
}


def _two_attempts(evidence, case_name, required_fields, predicate):
  matrix = evidence.get("registry_matrix") if isinstance(evidence, dict) else None
  case = matrix.get(case_name) if isinstance(matrix, dict) else None
  attempts = case.get("attempts") if isinstance(case, dict) else None
  if (not isinstance(attempts, list) or len(attempts) != 2
    or any(not isinstance(item, dict) or not required_fields.issubset(item) for item in attempts)):
    return "inconclusive"
  return "pass" if all(predicate(item) for item in attempts) else "fail"


def wallet_login_runtime_provider_gate_status(evidence):
  runtime = evidence.get("resolver_runtime") if isinstance(evidence, dict) else None
  if not isinstance(runtime, dict):
    return "inconclusive"
  if (runtime.get("runtime_qualification_status") != "runtime_facts_verified"
    or runtime.get("single_use_object_provider_path") != "infinispan"
    or runtime.get("single_use_object_provider_evidence") != "request_correlated_consumed_transaction"
    or type(runtime.get("transaction_consume_witness_count")) is not int
    or not 1 <= runtime["transaction_consume_witness_count"] <= 2
    or runtime.get("database_mode_effective") in (None, "unavailable")
    or runtime.get("cache_mode_effective") in (None, "unavailable")):
    return "inconclusive"
  if (runtime.get("database_mode_effective") != "dev-file"
    or runtime.get("cache_mode_effective") != "local"):
    return "fail"
  return "pass"


def wallet_login_account_denial_gate_status(evidence):
  concurrency = evidence.get("account_denial_concurrency") if isinstance(evidence, dict) else None
  if not isinstance(concurrency, dict):
    return "inconclusive"
  required = {"case_count", "max_concurrent_flows", "overlap_observed",
    "all_policy_denied", "all_request_correlated"}
  if not required.issubset(concurrency):
    return "inconclusive"
  count = concurrency["case_count"]
  maximum = concurrency["max_concurrent_flows"]
  if (type(count) is not int or count != 3
    or type(maximum) is not int or not 2 <= maximum <= 3
    or concurrency["overlap_observed"] is not True
    or type(concurrency["all_policy_denied"]) is not bool
    or type(concurrency["all_request_correlated"]) is not bool):
    return "inconclusive"
  if concurrency["all_policy_denied"] is not True or concurrency["all_request_correlated"] is not True:
    return "fail"
  cases = evidence.get("account_denial_cases")
  expected_cases = {"unmapped-account", "disabled-account", "ambiguous-account"}
  if not isinstance(cases, dict) or set(cases) != expected_cases:
    return "inconclusive"
  required_case_facts = (
    "local_account_mapping_decision_observed", "request_correlated_denial",
    "status_pending", "no_acceptance_or_callback", "no_authorization_code",
    "response_body_safe", "headers_safe", "location_safe", "redirects_safe",
  )
  for case in cases.values():
    if not isinstance(case, dict):
      return "inconclusive"
    if any(field not in case for field in required_case_facts) or "outcome" not in case:
      return "inconclusive"
    if (case.get("outcome") != "policy_denied"
      or case.get("current_registry_proof_http") != 403
      or any(case.get(field) is not True for field in required_case_facts)):
      return "fail"
  return "pass"


def classify_matrix(evidence):
  matrix = evidence.get("registry_matrix") if isinstance(evidence, dict) else None
  current_fields = {"direct_resolution", "exact_readback", "provider_http", "status_http", "status_pending", "outcome"}
  missing_fields = {"direct_resolution", "provider_http", "status_http", "status_pending",
    "no_acceptance_or_callback", "no_authorization_code", "provider_identity_log_read",
    "provider_identity_not_found_observed", "provider_identity_not_found_marker_count", "outcome"}
  unavailable_fields = {"direct_resolution", "provider_http", "status_http", "status_pending",
    "no_acceptance_or_callback", "no_authorization_code", "outcome"}
  rotation_fields = {"direct_resolution", "exact_readback", "provider_http", "rotation_publish",
    "current_sequence", "stale_key_proof_http", "current_key_proof_http",
    "stale_transaction_remains_pending", "current_transaction_accepted", "outcome"}
  statuses = {
    "current_identity": _two_attempts(evidence, "current_identity", current_fields, lambda a:
      a["direct_resolution"] == "resolved" and a["exact_readback"] is True
      and a["provider_http"] == 202 and a["status_http"] == 200
      and a["status_pending"] is False and a["outcome"] == "current_accepted"),
    "exact_missing_identity": _two_attempts(evidence, "missing_identity", missing_fields, lambda a:
      a["direct_resolution"] == "not_found" and a["provider_http"] == 401
      and a["status_http"] == 200 and a["status_pending"] is True
      and a["no_acceptance_or_callback"] is True and a["no_authorization_code"] is True
      and a["provider_identity_log_read"] is True
      and a["provider_identity_not_found_observed"] is True
      and a["provider_identity_not_found_marker_count"] == 1
      and a["outcome"] == "provider_not_found"),
    "registry_unavailable": _two_attempts(evidence, "unavailable_registry", unavailable_fields, lambda a:
      a["direct_resolution"] == "unavailable" and a["provider_http"] == 503
      and a["status_http"] == 200 and a["status_pending"] is True
      and a["no_acceptance_or_callback"] is True and a["no_authorization_code"] is True
      and a["outcome"] == "registry_unavailable"),
  }
  unavailable_case = matrix.get("unavailable_registry") if isinstance(matrix, dict) else None
  if statuses["registry_unavailable"] == "pass":
    if not isinstance(unavailable_case, dict) or any(
      field not in unavailable_case for field in ("bootstrap_override_readback", "bootstrap_restore_readback")):
      statuses["registry_unavailable"] = "inconclusive"
    elif any(unavailable_case[field] is not True for field in
      ("bootstrap_override_readback", "bootstrap_restore_readback")):
      statuses["registry_unavailable"] = "fail"
  rotation = _two_attempts(evidence, "rotation", rotation_fields, lambda a:
    a["direct_resolution"] == "resolved" and a["exact_readback"] is True
    and a["provider_http"] == 202 and a["rotation_publish"] == "passed"
    and a["stale_key_proof_http"] == 401 and a["current_key_proof_http"] == 202
    and a["stale_transaction_remains_pending"] is True
    and a["current_transaction_accepted"] is True and a["outcome"] == "current_accepted")
  rotation_case = matrix.get("rotation") if isinstance(matrix, dict) else None
  attempts = rotation_case.get("attempts") if isinstance(rotation_case, dict) else None
  attempts = attempts if isinstance(attempts, list) else []
  sequences = [attempt.get("current_sequence") if isinstance(attempt, dict) else None for attempt in attempts]
  independent = _two_attempts(evidence, "rotation",
    {"rotation_publish", "current_sequence", "independent_rotation_readback"}, lambda a:
    a["rotation_publish"] == "passed" and type(a["current_sequence"]) is int
    and a["independent_rotation_readback"] is True)
  if independent == "pass" and sequences != [2, 3]:
    independent = "fail"
  rotated_identity = evidence.get("rotated_identity_case") if isinstance(evidence, dict) else None
  owner_rotation = rotation
  if rotation == "pass":
    if independent != "pass":
      owner_rotation = "inconclusive" if independent == "inconclusive" else "fail"
    elif not isinstance(rotated_identity, dict) or "local_mapping_persisted" not in rotated_identity:
      owner_rotation = "inconclusive"
    elif rotated_identity["local_mapping_persisted"] is not True:
      owner_rotation = "fail"
  return {
    "current_identity": statuses["current_identity"],
    "exact_missing_identity": statuses["exact_missing_identity"],
    "registry_unavailable": statuses["registry_unavailable"],
    "valid_current_key_proof": rotation,
    "stale_key_denial": rotation,
    "owner_key_rotation": owner_rotation,
    "independent_rotation_readback": independent,
    "account_denial_concurrency": wallet_login_account_denial_gate_status(evidence),
    "runtime_provider": wallet_login_runtime_provider_gate_status(evidence),
  }


def classify_adversarial(evidence):
  matrix = evidence.get("registry_matrix") if isinstance(evidence, dict) else None
  result = {}
  for name, fixture in WALLET_LOGIN_ADVERSARIAL_CASES.items():
    case = matrix.get(name) if isinstance(matrix, dict) else None
    attempts = case.get("attempts") if isinstance(case, dict) else None
    if not isinstance(attempts, list) or len(attempts) != 2:
      result[name] = "inconclusive"
      continue
    qualified = True
    for attempt in attempts:
      qualified = (isinstance(attempt, dict)
        and attempt.get("fixture_evidence") == "test-only-hostile-peer"
        and attempt.get("fixture") == fixture
        and all(isinstance(attempt.get(key), str) and len(attempt[key]) == 64
          and all(c in "0123456789abcdef" for c in attempt[key])
          for key in ("fixture_source_sha256", "fixture_case_constants_sha256"))
        and attempt.get("direct_resolution") == "unavailable"
        and attempt.get("provider_http") == 503 and attempt.get("status_http") == 200
        and attempt.get("status_pending") is True
        and attempt.get("no_acceptance_or_callback") is True
        and attempt.get("no_authorization_code") is True
        and attempt.get("fixture_cli_key_observed") is True
        and attempt.get("fixture_provider_key_observed") is True
        and attempt.get("fixture_all_provider_peers_observed") is True)
      if not qualified:
        break
    result[name] = "unavailable" if qualified else "inconclusive"
  return result


def classify(evidence, adversarial):
  statuses = classify_matrix(evidence)
  statuses.update(classify_adversarial(adversarial))
  return statuses


class WalletLoginQualificationAdapters:
  """Only subprocess execution is an adapter; qualification policy remains local."""
  def __init__(self, root: Path):
    self.root = root

  def live_evidence(self, run_id: str, image_id: str) -> tuple[int, dict | None, dict | None]:
    from scripts import keycloakctl_cli

    environment = dict(os.environ)
    environment.update({"WALLET_IT_IMAGE": image_id,
        "WALLET_IT_PROFILE": WALLET_LOGIN_RUNTIME_PROFILES[0]})
    first = keycloakctl_cli.run_bounded_subprocess([sys.executable, "scripts/wallet_login_live_e2e.py"],
      cwd=self.root, env=environment, timeout=900,
      stdout_limit=4 * 1024 * 1024, stderr_limit=4 * 1024 * 1024)
    adversarial_env = dict(environment)
    adversarial_env["WALLET_IT_PROFILE"] = WALLET_LOGIN_RUNTIME_PROFILES[1]
    second = keycloakctl_cli.run_bounded_subprocess([sys.executable, "scripts/wallet_login_live_e2e.py"],
      cwd=self.root, env=adversarial_env, timeout=900,
      stdout_limit=4 * 1024 * 1024, stderr_limit=4 * 1024 * 1024)
    def extract(output, prefix):
      text = output.decode("utf-8", errors="replace")
      lines = [line[len(prefix):] for line in text.splitlines() if line.startswith(prefix)]
      if len(lines) != 1:
        return None
      try:
        value = json.loads(lines[0])
      except (TypeError, ValueError, RecursionError):
        return None
      return value if type(value) is dict else None
    matrix = extract(first.stdout + first.stderr, "evidence=")
    adversarial = extract(second.stdout + second.stderr, "wallet-login-adversarial-evidence=")
    return (first.returncode or second.returncode, matrix, adversarial)