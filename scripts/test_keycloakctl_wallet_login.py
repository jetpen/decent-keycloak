"""Behavioral contract for keycloakctl-owned wallet gate classification."""
import json
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent))

from scripts import keycloakctl_wallet_login as wallet
from scripts import wallet_login_live_e2e as probe


class WalletLoginClassifierTest(unittest.TestCase):
  def test_wallet_login_qualification_requires_exact_complete_gate_set(self):
    expected = {
        name: ("unavailable" if name in wallet.WALLET_LOGIN_ADVERSARIAL_CASES else "pass")
        for name in wallet.WALLET_LOGIN_GATES
    }
    self.assertEqual(wallet.EXPECTED_GATE_STATUSES, expected)
    self.assertNotEqual(wallet.EXPECTED_GATE_STATUSES, {key: value for key, value in expected.items() if key != "runtime_provider"})
    inconclusive = dict(expected)
    inconclusive["account_denial_concurrency"] = "inconclusive"
    self.assertNotEqual(wallet.EXPECTED_GATE_STATUSES, inconclusive)

  def test_adversarial_gates_only_record_unavailable_for_two_complete_failed_closed_attempts(self):
    cases = {
        "malformed_result": "hostile-peer-malformed",
        "history_incomplete": "hostile-peer-history-incomplete",
        "ambiguous_registry_result": "hostile-peer-ambiguous",
        "mixed_legacy_rotated_head": "hostile-peer-mixed-head",
    }
    def attempt(label):
      return {
          "fixture_evidence": "test-only-hostile-peer",
          "fixture": label,
          "fixture_source_sha256": "a" * 64,
          "fixture_case_constants_sha256": "b" * 64,
          "direct_resolution": "unavailable",
          "provider_http": 503,
          "status_http": 200,
          "status_pending": True,
          "no_acceptance_or_callback": True,
          "no_authorization_code": True,
          "fixture_cli_key_observed": True,
          "fixture_provider_key_observed": True,
          "fixture_all_provider_peers_observed": True,
      }
    evidence = {"registry_matrix": {
        name: {"attempts": [attempt(label), attempt(label)]}
        for name, label in cases.items()
    }}

    statuses = wallet.classify_adversarial(evidence)
    self.assertEqual({name: "unavailable" for name in cases}, statuses)

    evidence["registry_matrix"]["malformed_result"]["attempts"][0]["direct_resolution"] = "not_found"
    evidence["registry_matrix"]["history_incomplete"]["attempts"][1]["provider_http"] = 200
    statuses = wallet.classify_adversarial(evidence)
    self.assertEqual("inconclusive", statuses["malformed_result"])
    self.assertEqual("inconclusive", statuses["history_incomplete"])
    self.assertEqual("unavailable", statuses["ambiguous_registry_result"])

    self.assertEqual('pass', wallet.wallet_login_account_denial_gate_status({
        'account_denial_concurrency': {
            'case_count': 3, 'max_concurrent_flows': 3,
            'overlap_observed': True, 'all_policy_denied': True,
            'all_request_correlated': True,
        },
        'account_denial_cases': {
            name: {
                'outcome': 'policy_denied', 'current_registry_proof_http': 403,
                'local_account_mapping_decision_observed': True,
                'request_correlated_denial': True, 'status_pending': True,
                'no_acceptance_or_callback': True, 'no_authorization_code': True,
                'response_body_safe': True, 'headers_safe': True,
                'location_safe': True, 'redirects_safe': True,
            }
            for name in ('unmapped-account', 'disabled-account', 'ambiguous-account')
        }}))
    self.assertEqual('inconclusive', wallet.wallet_login_account_denial_gate_status({
        'account_denial_concurrency': {
            'case_count': 3, 'max_concurrent_flows': 3,
            'overlap_observed': True, 'all_policy_denied': True,
        }}))
    self.assertEqual('fail', wallet.wallet_login_account_denial_gate_status({
        'account_denial_concurrency': {
            'case_count': 3, 'max_concurrent_flows': 2,
            'overlap_observed': True, 'all_policy_denied': True,
            'all_request_correlated': False,
        }}))
    self.assertEqual('inconclusive', wallet.wallet_login_account_denial_gate_status({
        'account_denial_concurrency': {
            'case_count': 3, 'max_concurrent_flows': 3,
            'overlap_observed': True, 'all_policy_denied': True,
            'all_request_correlated': True,
        },
        'account_denial_cases': {
            'unmapped-account': {
                'outcome': 'policy_denied', 'current_registry_proof_http': 403,
                'local_account_mapping_decision_observed': True,
                'request_correlated_denial': True, 'status_pending': True,
                'no_acceptance_or_callback': True, 'no_authorization_code': True,
                'response_body_safe': True, 'headers_safe': True,
                'location_safe': True, 'redirects_safe': True,
            },
        }}))

  def test_runtime_provider_witness_is_projected_from_successful_current_identity_attempt(self):
    request_id = "0123456789abcdef0123456789abcdef"
    marker = (f"(executor-thread-1) Wallet proof transaction consumed "
        f"(request={request_id}, provider=infinispan)")
    evidence = {
        "resolver_runtime": {
            "runtime_qualification_status": "runtime_facts_verified",
            "database_mode_effective": "dev-file", "cache_mode_effective": "local",
            "single_use_object_provider_ids": ["infinispan"],
            "single_use_object_provider_evidence": "not_observed",
            "single_use_object_provider_path": "unavailable",
        },
        "registry_matrix": {"current_identity": {"attempts": [
            {
                "provider_http": 202, "outcome": "current_accepted", "exact_readback": True,
                "transaction_consume_witness": "observed",
                "transaction_consume_provider_id": "infinispan",
                "transaction_consume_marker_count": 1,
                "transaction_consume_marker": marker,
            },
            {
                "provider_http": 202, "outcome": "current_accepted", "exact_readback": True,
                "transaction_consume_witness": "observed",
                "transaction_consume_provider_id": "infinispan",
                "transaction_consume_marker_count": 1,
                "transaction_consume_marker": (
                    "(executor-thread-2) Wallet proof transaction consumed "
                    "(request=abcdefabcdefabcdefabcdefabcdefab, provider=infinispan)"),
            },
        ]}},
    }
    projected = probe.sanitize_live_checkpoint(evidence)
    runtime = projected["resolver_runtime"]
    self.assertEqual("infinispan", runtime["single_use_object_provider_path"])
    self.assertEqual("request_correlated_consumed_transaction",
        runtime["single_use_object_provider_evidence"])
    self.assertEqual(2, runtime["transaction_consume_witness_count"])
    self.assertEqual("pass", wallet.wallet_login_runtime_provider_gate_status(projected))
    self.assertNotIn(request_id, json.dumps(projected))
    self.assertNotIn("transaction_consume_marker", json.dumps(projected))
    incomplete = json.loads(json.dumps(evidence))
    incomplete["registry_matrix"]["current_identity"]["attempts"] = []
    incomplete_projection = probe.sanitize_live_checkpoint(incomplete)
    self.assertNotIn("transaction_consume_witness_count",
        incomplete_projection["resolver_runtime"])
    self.assertEqual("inconclusive", wallet.wallet_login_runtime_provider_gate_status(
        incomplete_projection))

  def test_runtime_provider_gate_requires_effective_selected_provider_facts(self):
    self.assertEqual('inconclusive', wallet.wallet_login_runtime_provider_gate_status({}))
    self.assertEqual('pass', wallet.wallet_login_runtime_provider_gate_status({
        'resolver_runtime': {
            'runtime_qualification_status': 'runtime_facts_verified',
            'single_use_object_provider_path': 'infinispan',
            'single_use_object_provider_evidence': 'request_correlated_consumed_transaction',
            'transaction_consume_witness_count': 1,
            'database_mode_effective': 'dev-file', 'cache_mode_effective': 'local',
        }}))
    self.assertEqual('pass', wallet.wallet_login_runtime_provider_gate_status({
        'resolver_runtime': {
            'runtime_qualification_status': 'runtime_facts_verified',
            'single_use_object_provider_path': 'infinispan',
            'single_use_object_provider_evidence': 'request_correlated_consumed_transaction',
            'transaction_consume_witness_count': 2,
            'database_mode_effective': 'dev-file', 'cache_mode_effective': 'local',
        }}))
    self.assertEqual('inconclusive', wallet.wallet_login_runtime_provider_gate_status({
        'resolver_runtime': {'runtime_qualification_status': 'open_runtime_facts_unavailable',
            'single_use_object_provider_path': 'unavailable',
            'database_mode_effective': 'unavailable', 'cache_mode_effective': 'unavailable'}}))
    self.assertEqual('inconclusive', wallet.wallet_login_runtime_provider_gate_status({
        'resolver_runtime': {
            'runtime_qualification_status': 'runtime_facts_verified',
            'single_use_object_provider_path': 'infinispan',
            'single_use_object_provider_evidence': 'request_correlated_consumed_transaction',
            'transaction_consume_witness_count': 3,
            'database_mode_effective': 'dev-file', 'cache_mode_effective': 'local',
        }}))

  def test_unavailable_bootstrap_readbacks_survive_sanitizer_and_reach_gate(self):
    attempts = [{
        "attempt_number": number,
        "direct_resolution": "unavailable", "provider_http": 503,
        "status_http": 200, "status_pending": True,
        "no_acceptance_or_callback": True, "no_authorization_code": True,
        "outcome": "registry_unavailable",
    } for number in (1, 2)]
    evidence = probe.sanitize_live_checkpoint({"registry_matrix": {
        "unavailable_registry": {
            "attempts": attempts,
            "bootstrap_override_readback": True,
            "bootstrap_restore_readback": True,
        },
    }})
    self.assertEqual("pass", wallet.classify_matrix(evidence)["registry_unavailable"])

  def test_live_matrix_gates_require_complete_two_attempt_receipts(self):
    current = lambda: {
        "direct_resolution": "resolved", "exact_readback": True,
        "provider_http": 202, "status_http": 200, "status_pending": False,
        "outcome": "current_accepted",
    }
    missing = lambda: {
        "direct_resolution": "not_found", "provider_http": 401,
        "status_http": 200, "status_pending": True,
        "no_acceptance_or_callback": True, "no_authorization_code": True,
        "provider_identity_log_read": True,
        "provider_identity_not_found_observed": True,
        "provider_identity_not_found_marker_count": 1,
        "outcome": "provider_not_found",
    }
    unavailable = lambda: {
        "direct_resolution": "unavailable", "provider_http": 503,
        "status_http": 200, "status_pending": True,
        "no_acceptance_or_callback": True, "no_authorization_code": True,
        "bootstrap_override_readback": True, "bootstrap_restore_readback": True,
        "outcome": "registry_unavailable",
    }
    rotation = lambda sequence: {
        "direct_resolution": "resolved", "exact_readback": True,
        "provider_http": 202, "rotation_publish": "passed",
        "current_sequence": sequence, "stale_key_proof_http": 401,
        "current_key_proof_http": 202,
        "stale_transaction_remains_pending": True,
        "current_transaction_accepted": True,
        "independent_rotation_readback": True,
        "outcome": "current_accepted",
    }
    evidence = {
        "wallet_login_qualification": {"stage": "complete"},
        "registry_matrix": {
            "current_identity": {"attempts": [current(), current()]},
            "missing_identity": {"attempts": [missing(), missing()]},
            "unavailable_registry": {"attempts": [unavailable(), unavailable()],
            "bootstrap_override_readback": True, "bootstrap_restore_readback": True},
            "rotation": {"attempts": [rotation(2), rotation(3)]},
        },
        "rotated_identity_case": {"local_mapping_persisted": True},
    }

    statuses = wallet.classify_matrix(evidence)
    self.assertEqual({
        "current_identity": "pass",
        "exact_missing_identity": "pass",
        "registry_unavailable": "pass",
        "valid_current_key_proof": "pass",
        "stale_key_denial": "pass",
        "owner_key_rotation": "pass",
        "independent_rotation_readback": "pass",
        "account_denial_concurrency": "inconclusive",
        "runtime_provider": "inconclusive",
    }, statuses)

    self.assertEqual('inconclusive', wallet.classify_matrix({
        'registry_matrix': {'unavailable_registry': {'attempts': [
            {key: value for key, value in unavailable().items() if key != 'bootstrap_restore_readback'},
            unavailable(),
        ]}}
    })['registry_unavailable'])
    self.assertEqual('fail', wallet.classify_matrix({
        'registry_matrix': {'unavailable_registry': {
            'attempts': [unavailable(), unavailable()],
            'bootstrap_override_readback': True, 'bootstrap_restore_readback': False,
        }}
    })['registry_unavailable'])

    evidence["registry_matrix"]["missing_identity"]["attempts"][1]["direct_resolution"] = "unavailable"
    self.assertEqual("fail", wallet.classify_matrix(evidence)["exact_missing_identity"])
    evidence["registry_matrix"]["rotation"]["attempts"][0].pop("independent_rotation_readback")
    self.assertEqual("inconclusive", wallet.classify_matrix(evidence)["independent_rotation_readback"])




if __name__ == "__main__":
  unittest.main()
