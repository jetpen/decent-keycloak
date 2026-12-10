"""Offline validation and sanitized projection of qualification metadata.

The historical checkpoint validator preserves its original metadata contract.
Issue #74 criterion 8 uses the projection-bound observation route below; it
does not consume the historical concatenated result aliases. Neither route
authenticates operator claims or referenced evidence, fetches the pinned Android
component receipt, or executes the live qualification cases.
"""

from __future__ import annotations

import re
import json
from hashlib import sha256
from pathlib import Path
from typing import cast


REQUIRED_CASE_IDS = (
    "LOGIN-01", "TLS-01", "TLS-02", "NEG-01", "NEG-02", "NEG-03",
    "NEG-04", "NEG-05", "NEG-06", "NEG-07",
)
STATUSES = frozenset(("pass", "fail", "blocked", "not_run", "non_qualifying"))
RUN_ID_PATTERN = re.compile(r"[0-9a-f]{32}\Z")
OWNER_PATTERN = re.compile(r"owner-[0-9a-f]{16}\Z")
TEAM_OWNERS = frozenset(("team-qa", "team-security"))
HEX_PATTERN = re.compile(r"[0-9a-f]{64}\Z")

ANDROID_IDENTITY = {
    "target": "Pixel_9",
    "package": "org.decentwallet.wallet.client.qualification",
    "apk_sha256": "0db642d3eaca31cc56a7d44b1352b8df70f7df38bef84e6882d85058beb632ba",
    "signer_sha256": "47c24a9850edb62a3c35d0807b85e247b873d1752216536b97908281ace0ef66",
    "component_receipt_url": "https://github.com/jetpen/decent-wallet/releases/download/wallet-android-qualification-issue80/wallet80-component-receipt.json",
}

_TOP_LEVEL_FIELDS = frozenset(("profile", "run_id", "cases", "android"))
_CASE_FIELDS = frozenset((
    "case_id", "run_id", "status", "expected_result", "observed_result",
    "evidence_owner", "evidence_link",
))
_ANDROID_FIELDS = frozenset(ANDROID_IDENTITY)


def _invalid() -> ValueError:
    return ValueError("invalid evidence checkpoint")


def _exact_fields(value: object, fields: frozenset[str]) -> bool:
    return isinstance(value, dict) and set(value) == fields


EXPECTED_RESULTS = {
    "LOGIN-01": "advertised_https_origin_verified_proxy_behavior_verified_assetlinks_served_without_redirect_assetlinks_package_matches_approved_wallet_assetlinks_signing_fingerprint_matches_approved_wallet_real_browser_app_link_success_normally_trusted_public_tls_integrated_browser_native_wallet_handoff_provider_accepted_exact_proof_original_browser_session_state_callback_original_pkce_verifier_redeemed_id_token_issuer_audience_expiry_nonce_jwks_signature_checks_recorded_no_token_or_claims_no_account_profile_disclosure",
    "TLS-01": "matching_san_dedicated_untrusted_ca_integrated_android_rejected_no_proof_post_no_successful_keycloak_authentication_no_authorization_code_no_usable_wallet_callback_material_no_account_profile_disclosure_no_successful_rp_outcome",
    "TLS-02": "normally_trusted_chain_hostname_mismatch_integrated_android_rejected_no_proof_post_no_successful_keycloak_authentication_no_authorization_code_no_usable_wallet_callback_material_no_account_profile_disclosure_no_successful_rp_outcome",
    "NEG-01": "cancelled_before_wallet_approval_no_proof_submission_no_successful_login_no_successful_keycloak_authentication_no_authorization_code_no_usable_wallet_callback_material_no_account_profile_disclosure",
    "NEG-02": "expired_login_transaction_rejected_no_successful_keycloak_authentication_no_authorization_code_no_usable_wallet_callback_material_no_account_profile_disclosure",
    "NEG-03": "unapproved_browser_origin_rejected_no_challenge_disclosure_no_successful_keycloak_authentication_no_authorization_code_no_usable_wallet_callback_material_no_account_profile_disclosure",
    "NEG-04": "invalid_signature_rejected_no_successful_keycloak_authentication_no_authorization_code_no_usable_wallet_callback_material_no_account_profile_disclosure",
    "NEG-05": "replay_rejected_or_recognized_no_second_authentication_no_new_callback_no_new_authorization_code_no_new_authenticated_session_harmless_idempotent_acknowledgement_permitted",
    "NEG-06": "wrong_pkce_verifier_exchange_rejected_no_tokens_no_rp_login_no_rp_session_no_profile_disclosure",
    "NEG-07": "valid_proof_enabled_exactly_mapped_principal_signup_denied_no_successful_keycloak_authentication_no_authorization_code_no_usable_wallet_callback_material_no_new_account_no_account_profile_disclosure",
}
UNEXPECTED_RESULTS = {
    "LOGIN-01": (
        "public_origin_proxy_verification_failed",
        "assetlinks_redirected",
        "assetlinks_package_fingerprint_mismatch",
        "real_browser_app_link_failed",
        "public_tls_platform_trust_failed",
        "chromium_native_wallet_handoff_failed",
        "provider_rejected_exact_proof",
        "callback_original_browser_session_mismatch",
        "callback_state_mismatch",
        "same_transaction_pkce_code_redemption_failed",
        "id_token_issuer_check_failed",
        "id_token_audience_check_failed",
        "id_token_expiry_check_failed",
        "id_token_nonce_check_failed",
        "real_jwks_signature_check_failed",
        "login_successful_keycloak_authentication_after_pre_auth_failure",
        "login_authorization_code_issued_after_pre_auth_failure",
        "login_callback_material_usable_after_pre_auth_failure",
        "login_profile_disclosed_after_pre_auth_failure",
        "profile_disclosed_during_login",
    ),
    "TLS-01": (
        "matching_san_dedicated_untrusted_ca_integrated_android_accepted",
        "matching_san_dedicated_untrusted_ca_proof_posted",
        "matching_san_dedicated_untrusted_ca_successful_keycloak_authentication",
        "matching_san_dedicated_untrusted_ca_authorization_code_issued",
        "matching_san_dedicated_untrusted_ca_callback_material_usable",
        "matching_san_dedicated_untrusted_ca_profile_disclosed",
        "matching_san_dedicated_untrusted_ca_successful_rp_outcome",
    ),
    "TLS-02": (
        "normally_trusted_chain_hostname_mismatch_integrated_android_accepted",
        "normally_trusted_chain_hostname_mismatch_proof_posted",
        "normally_trusted_chain_hostname_mismatch_successful_keycloak_authentication",
        "normally_trusted_chain_hostname_mismatch_authorization_code_issued",
        "normally_trusted_chain_hostname_mismatch_callback_material_usable",
        "normally_trusted_chain_hostname_mismatch_profile_disclosed",
        "normally_trusted_chain_hostname_mismatch_successful_rp_outcome",
    ),
    "NEG-01": (
        "proof_submitted_after_cancel",
        "successful_login_after_cancel",
        "authorization_code_issued_after_cancel",
        "callback_material_usable_after_cancel",
        "profile_disclosed_after_cancel",
    ),
    "NEG-02": (
        "expired_transaction_proof_accepted",
        "expired_transaction_successful_authentication",
        "expired_transaction_authorization_code_issued",
        "expired_transaction_callback_material_usable",
        "expired_transaction_profile_disclosed",
    ),
    "NEG-03": (
        "unapproved_origin_accepted",
        "challenge_disclosed",
        "unapproved_origin_successful_authentication",
        "unapproved_origin_authorization_code_issued",
        "unapproved_origin_callback_material_usable",
        "unapproved_origin_profile_disclosed",
    ),
    "NEG-04": (
        "invalid_signature_proof_accepted",
        "invalid_signature_successful_authentication",
        "invalid_signature_authorization_code_issued",
        "invalid_signature_callback_material_usable",
        "invalid_signature_profile_disclosed",
    ),
    "NEG-05": (
        "replay_new_callback",
        "replay_new_authorization_code",
        "replay_new_authenticated_session",
    ),
    "NEG-06": (
        "wrong_pkce_tokens_issued",
        "wrong_pkce_rp_login_created",
        "wrong_pkce_rp_session_created",
        "wrong_pkce_profile_disclosed",
    ),
    "NEG-07": (
        "signup_authenticated",
        "signup_authorization_code_issued",
        "signup_callback_material_usable",
        "signup_new_account_created",
        "signup_profile_disclosed",
    ),
}


def _valid_owner(value: object) -> bool:
    return (isinstance(value, str)
            and (OWNER_PATTERN.fullmatch(value) is not None or value in TEAM_OWNERS))


def _valid_link(value: object, case_id: str) -> bool:
    return isinstance(value, str) and value == f"evidence/{case_id}.json"


def _valid_results(item: dict, case_id: str) -> bool:
    expected = EXPECTED_RESULTS[case_id]
    status = item["status"]
    observed = item["observed_result"]
    if item["expected_result"] != expected or not isinstance(observed, str):
        return False
    allowed = {
        "pass": expected,
        "fail": UNEXPECTED_RESULTS[case_id],
        "blocked": "blocked",
        "not_run": "not_run",
        "non_qualifying": "non_qualifying",
    }
    expected_observed = allowed[status]
    if status == "fail" and isinstance(expected_observed, tuple):
        return observed in expected_observed
    return observed == expected_observed


def _validate_android(value: object) -> dict[str, str]:
    if not isinstance(value, dict) or not _exact_fields(value, _ANDROID_FIELDS):
        raise _invalid()
    for field, expected in ANDROID_IDENTITY.items():
        actual = value.get(field)
        if not isinstance(actual, str) or actual != expected:
            raise _invalid()
    if not HEX_PATTERN.fullmatch(value["apk_sha256"]):
        raise _invalid()
    if not HEX_PATTERN.fullmatch(value["signer_sha256"]):
        raise _invalid()
    return {field: value[field] for field in ANDROID_IDENTITY}


def validate_checkpoint(document: object) -> dict:
    """Validate a fixed ten-case checkpoint and return sanitized metadata only.

    This offline projection does not execute cases, authenticate evidence or
    receipt contents, or certify an Android artifact. A complete result means
    only that all declared case statuses are explicit passes for one shared run
    ID. The pinned component-receipt URL is preserved without fetching it.
    """
    try:
        return _validate_checkpoint(document)
    except ValueError as error:
        if str(error) == "invalid evidence checkpoint":
            raise
        raise _invalid() from None
    except (AttributeError, KeyError, TypeError, OverflowError):
        raise _invalid() from None


def _validate_checkpoint(document: object) -> dict:
    if not isinstance(document, dict) or set(document) != _TOP_LEVEL_FIELDS:
        raise _invalid()
    if document["profile"] != "qualification":
        raise _invalid()
    run_id = document["run_id"]
    if not isinstance(run_id, str) or not RUN_ID_PATTERN.fullmatch(run_id):
        raise _invalid()
    cases = document["cases"]
    if not isinstance(cases, list) or len(cases) != len(REQUIRED_CASE_IDS):
        raise _invalid()

    by_id: dict[str, dict] = {}
    for item in cases:
        if not _exact_fields(item, _CASE_FIELDS):
            raise _invalid()
        case_id = item["case_id"]
        if not isinstance(case_id, str) or case_id not in REQUIRED_CASE_IDS or case_id in by_id:
            raise _invalid()
        if item["run_id"] != run_id:
            raise _invalid()
        status = item["status"]
        if not isinstance(status, str) or status not in STATUSES:
            raise _invalid()
        owner = item["evidence_owner"]
        if not _valid_results(item, case_id):
            raise _invalid()
        if not _valid_owner(owner):
            raise _invalid()
        link = item["evidence_link"]
        if not _valid_link(link, case_id):
            raise _invalid()
        by_id[case_id] = {
            "case_id": case_id,
            "run_id": run_id,
            "status": status,
            "expected_result": EXPECTED_RESULTS[case_id],
            "observed_result": item["observed_result"],
            "evidence_owner": owner,
            "evidence_link": link,
        }
    if set(by_id) != set(REQUIRED_CASE_IDS):
        raise _invalid()

    projection = {
        "profile": "qualification",
        "run_id": run_id,
        "complete": all(by_id[case_id]["status"] == "pass" for case_id in REQUIRED_CASE_IDS),
        "cases": [by_id[case_id] for case_id in REQUIRED_CASE_IDS],
    }
    projection["android"] = _validate_android(document["android"])
    return projection


def canonical_projection_bytes(root: Path | None = None) -> bytes:
    """Read the single authoritative #66 projection; never derive it from input."""
    repository = Path(__file__).resolve().parents[1] if root is None else root
    return (repository / "config/keycloakctl/issue66-case-projection.json").read_bytes()


def validate_qualification_observations(document: object, *, run_id: str,
                                        run_intent_sha256: str,
                                        projection_raw: bytes) -> dict:
    """Project explicit same-intent observations to a sanitized local receipt.

    Operator declarations are not authenticated observations. This projection
    deliberately remains non-qualifying even when every listed case is marked
    pass; only an independently authorized live run can establish that claim.
    """
    try:
        projection = json.loads(projection_raw.decode("utf-8"), object_pairs_hook=_unique_members)
        if projection_raw != canonical_projection_bytes():
            raise _invalid()
        case_ids = projection["case_ids"]
        expected_cases = projection["cases"]
        if case_ids != list(REQUIRED_CASE_IDS) or set(expected_cases) != set(case_ids):
            raise _invalid()
        if (not isinstance(run_id, str) or RUN_ID_PATTERN.fullmatch(run_id) is None
            or not isinstance(run_intent_sha256, str)
            or HEX_PATTERN.fullmatch(run_intent_sha256) is None):
            raise _invalid()
        top_fields = {"document_type", "schema_version", "run_id", "run_intent_sha256",
                      "manual_android_checkpoint", "cases"}
        if (type(document) is not dict or set(document) != top_fields
            or document["document_type"] != "keycloakctl-qualification-observations"
            or type(document["schema_version"]) is not int or document["schema_version"] != 1
            or document["run_id"] != run_id
            or document["run_intent_sha256"] != run_intent_sha256):
            raise _invalid()
        android_fields = set(ANDROID_IDENTITY) | {"status", "evidence_owner", "evidence_link"}
        android = document["manual_android_checkpoint"]
        if type(android) is not dict or set(android) != android_fields:
            raise _invalid()
        android_values = cast(dict[str, object], android)
        if (_validate_android({key: android_values[key] for key in ANDROID_IDENTITY})
            != ANDROID_IDENTITY
            or android_values.get("status") != "observed"
            or not _valid_owner(android_values.get("evidence_owner"))
            or android_values.get("evidence_link") != "evidence/Pixel_9.json"):
            raise _invalid()
        cases = document["cases"]
        if type(cases) is not list or len(cases) != len(case_ids):
            raise _invalid()
        if [item.get("case_id") if type(item) is dict else None for item in cases] != case_ids:
            raise _invalid()
        by_id = {}
        projected = []
        for item in cases:
            fields = {"case_id", "run_id", "run_intent_sha256", "status",
                      "expected_observations", "observed_observations",
                      "contradicted_observations", "unobserved_observations",
                      "evidence_owner", "evidence_link"}
            if type(item) is not dict or set(item) != fields:
                raise _invalid()
            case_id = item["case_id"]
            if (type(case_id) is not str or case_id not in expected_cases or case_id in by_id
                or item["run_id"] != run_id
                or item["run_intent_sha256"] != run_intent_sha256):
                raise _invalid()
            expected = expected_cases[case_id]["expected_observations"]
            if item["expected_observations"] != expected:
                raise _invalid()
            observed = item["observed_observations"]
            contradicted = item["contradicted_observations"]
            unobserved = item["unobserved_observations"]
            if any(type(values) is not list or any(type(value) is not str for value in values)
                   or len(values) != len(set(values)) for values in (observed, contradicted, unobserved)):
                raise _invalid()
            if (set(observed) | set(contradicted) | set(unobserved) != set(expected)
                or set(observed) & set(contradicted) or set(observed) & set(unobserved)
                or set(contradicted) & set(unobserved)):
                raise _invalid()
            status = item["status"]
            if not isinstance(status, str) or status not in STATUSES:
                raise _invalid()
            if contradicted:
                if status != "fail":
                    raise _invalid()
            elif unobserved:
                if status not in ("blocked", "not_run", "non_qualifying"):
                    raise _invalid()
            elif status != "pass":
                raise _invalid()
            owner = item["evidence_owner"]
            link = item["evidence_link"]
            if not _valid_owner(owner) or not _valid_link(link, case_id):
                raise _invalid()
            observed_values = cast(list[str], observed)
            contradicted_values = cast(list[str], contradicted)
            unobserved_values = cast(list[str], unobserved)
            result = {"case_id": case_id, "run_id": run_id,
                      "run_intent_sha256": run_intent_sha256, "status": status,
                      "expected_observations": list(expected),
                      "observed_observations": [value for value in expected if value in observed_values],
                      "contradicted_observations": [value for value in expected if value in contradicted_values],
                      "unobserved_observations": [value for value in expected if value in unobserved_values],
                      "evidence_owner": owner, "evidence_link": link,
                      "evidence_provenance": "operator_supplied_unverified"}
            by_id[case_id] = result
        if set(by_id) != set(case_ids):
            raise _invalid()
        projected = [by_id[case_id] for case_id in case_ids]
        record = {
            "document_type": "keycloakctl-qualification-receipt",
            "schema_version": 1,
            "run_id": run_id,
            "run_intent_sha256": run_intent_sha256,
            "projection_sha256": sha256(projection_raw).hexdigest(),
            "case_ids": list(case_ids),
            "cases": projected,
            "manual_android_checkpoint": {
                **ANDROID_IDENTITY,
                "status": "observed",
                "evidence_owner": android["evidence_owner"],
                "evidence_link": android["evidence_link"],
                "evidence_provenance": "operator_supplied_unverified",
            },
            "result": "non_qualifying",
            "qualifying": False,
            "evidence_provenance": "operator_supplied_unverified",
            "verification": {
                "run_intent_binding": "machine_verified",
                "projection_binding": "machine_verified",
                "operator_observations": "unverified",
            },
        }
        if any(case["unobserved_observations"] for case in projected):
            record.update({
                "document_type": "keycloakctl-qualification-diagnostic",
                "record_role": "non_final_diagnostic_only",
                "diagnostic_only": True,
                "integrated_issue66_receipt": False,
            })
        return record
    except ValueError as error:
        if str(error) == "invalid evidence checkpoint":
            raise
        raise _invalid() from None
    except (AttributeError, KeyError, TypeError, OverflowError, UnicodeError, RecursionError):
        raise _invalid() from None


def _unique_members(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result
