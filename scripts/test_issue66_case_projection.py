"""Contract tests for the public Issue #66 ten-case projection input."""

from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from scripts.keycloakctl_evidence import REQUIRED_CASE_IDS
from scripts.test_issue74_restricted_artifacts import fixture_baseline


ROOT = Path(__file__).resolve().parents[1]
PROJECTION_PATH = ROOT / "config/keycloakctl/issue66-case-projection.json"
SOURCE_PATH = ROOT / "docs/acceptance/issue66-case-projection-source.md"
CASE_IDS = (
    "LOGIN-01", "TLS-01", "TLS-02", "NEG-01", "NEG-02", "NEG-03",
    "NEG-04", "NEG-05", "NEG-06", "NEG-07",
)

DEFINITION_SOURCES = {
    "LOGIN-01": "perform one integrated returning login.",
    "TLS-01": "matching SAN with a dedicated untrusted test CA (`TLS-01`)",
    "TLS-02": "a normally trusted chain with a hostname mismatch (`TLS-02`)",
    "NEG-01": "Cancel one fresh wallet login before approval.",
    "NEG-02": "Let one issued login transaction expire and verify that its proof is not accepted.",
    "NEG-03": "Make one browser-class request from an unapproved origin to the challenge endpoint.",
    "NEG-04": "Submit one otherwise well-formed proof with an invalid signature for a fresh transaction.",
    "NEG-05": "Retry the completed `LOGIN-01` transaction by presenting the same proof once.",
    "NEG-06": "Attempt one exchange of a legitimately issued code using a wrong PKCE verifier.",
    "NEG-07": "attempt ordinary signup with a valid proof for one already-enabled, exactly mapped Keycloak principal.",
}

# Each observation is independently addressable; its source anchor is exact text
# from the captured Issue #66 body. Repeated anchors represent separate outcomes
# listed in a single normative sentence, not one composite observation.
OBSERVATION_SOURCES = {
    "LOGIN-01": (
        ("https_origin_verified", "verify the advertised HTTPS origin"),
        ("proxy_behavior_verified", "proxy behavior"),
        ("assetlinks_served_without_redirect", "served without a redirect"),
        ("assetlinks_wallet_package_matches", "matches the approved Wallet package"),
        ("assetlinks_wallet_signer_matches", "signing fingerprint"),
        ("android_app_link_works", "real browser App Link works on the approved Android target"),
        ("trusted_public_tls_succeeds", "public certificate succeeds using normal Chromium/Android platform trust"),
        ("chromium_hands_off_to_native_wallet", "real Chromium hands off to the native wallet"),
        ("keycloak_accepts_exact_wallet_proof", "Keycloak receives and accepts the exact `decent-wallet-login-v1` proof"),
        ("callback_uses_original_browser_session", "callback completes for the original browser session"),
        ("callback_state_matches", "and state"),
        ("original_pkce_verifier_redeems_code", "redeemed using the original PKCE verifier for that same transaction"),
        ("id_token_issuer_validated", "configured issuer"),
        ("id_token_audience_validated", "audience"),
        ("id_token_expiry_validated", "its expiry"),
        ("id_token_nonce_validated", "the request nonce"),
        ("id_token_jwks_signature_validated", "real issuer's JWKS signature"),
        ("token_and_claims_not_recorded", "rather than the token or its claims"),
        ("no_account_profile_disclosure", "No account-profile disclosure is part of login."),
    ),
    "TLS-01": (
        ("matching_san_certificate", "matching SAN"),
        ("dedicated_untrusted_test_ca", "dedicated untrusted test CA"),
        ("integrated_android_rejects_tls", "integrated Android rejection"),
        ("trust_not_weakened", "without weakening trust"),
        ("hostname_verification_not_weakened", "or hostname verification"),
        ("no_proof_post", "no proof POST"),
        ("no_successful_keycloak_outcome", "successful Keycloak/RP outcome"),
        ("no_successful_rp_outcome", "successful Keycloak/RP outcome"),
        ("no_successful_keycloak_authentication", "no successful Keycloak authentication"),
        ("no_authorization_code", "authorization code"),
        ("no_usable_wallet_callback_material", "usable wallet callback material"),
        ("no_account_profile_disclosure", "account-profile disclosure"),
    ),
    "TLS-02": (
        ("normally_trusted_certificate_chain", "normally trusted chain"),
        ("hostname_mismatch", "hostname mismatch"),
        ("integrated_android_rejects_tls", "integrated Android rejection"),
        ("trust_not_weakened", "without weakening trust"),
        ("hostname_verification_not_weakened", "or hostname verification"),
        ("no_proof_post", "no proof POST"),
        ("no_successful_keycloak_outcome", "successful Keycloak/RP outcome"),
        ("no_successful_rp_outcome", "successful Keycloak/RP outcome"),
        ("no_successful_keycloak_authentication", "no successful Keycloak authentication"),
        ("no_authorization_code", "authorization code"),
        ("no_usable_wallet_callback_material", "usable wallet callback material"),
        ("no_account_profile_disclosure", "account-profile disclosure"),
    ),
    "NEG-01": (
        ("cancelled_before_wallet_approval", "Cancel one fresh wallet login before approval"),
        ("no_proof_submission", "no proof submission"),
        ("no_successful_login", "no successful login outcome"),
        ("no_successful_keycloak_authentication", "no successful Keycloak authentication"),
        ("no_authorization_code", "authorization code"),
        ("no_usable_wallet_callback_material", "usable wallet callback material"),
        ("no_account_profile_disclosure", "account-profile disclosure"),
    ),
    "NEG-02": (
        ("login_transaction_expired", "login transaction expire"),
        ("expired_proof_rejected", "proof is not accepted"),
        ("no_successful_keycloak_authentication", "no successful Keycloak authentication"),
        ("no_authorization_code", "authorization code"),
        ("no_usable_wallet_callback_material", "usable wallet callback material"),
        ("no_account_profile_disclosure", "account-profile disclosure"),
    ),
    "NEG-03": (
        ("unapproved_origin_used", "unapproved origin"),
        ("origin_rejected", "Observe origin rejection"),
        ("no_challenge_disclosure", "no challenge disclosure"),
        ("no_successful_keycloak_authentication", "no successful Keycloak authentication"),
        ("no_authorization_code", "authorization code"),
        ("no_usable_wallet_callback_material", "usable wallet callback material"),
        ("no_account_profile_disclosure", "account-profile disclosure"),
    ),
    "NEG-04": (
        ("otherwise_well_formed_proof", "otherwise well-formed proof"),
        ("invalid_signature_used", "invalid signature"),
        ("proof_rejected", "proof rejection without acceptance"),
        ("no_successful_keycloak_authentication", "no successful Keycloak authentication"),
        ("no_authorization_code", "authorization code"),
        ("no_usable_wallet_callback_material", "usable wallet callback material"),
        ("no_account_profile_disclosure", "account-profile disclosure"),
    ),
    "NEG-05": (
        ("completed_login_transaction_replayed", "completed `LOGIN-01` transaction"),
        ("no_second_authentication", "not a second authentication"),
        ("no_new_callback", "No new callback"),
        ("no_new_authorization_code", "authorization code"),
        ("no_new_authenticated_session", "authenticated session may result"),
    ),
    "NEG-06": (
        ("legitimate_code_used", "legitimately issued code"),
        ("wrong_pkce_verifier_used", "wrong PKCE verifier"),
        ("token_exchange_rejected", "token-exchange rejection"),
        ("no_tokens", "no tokens"),
        ("no_rp_login", "no RP login/session"),
        ("no_rp_session", "no RP login/session"),
        ("no_profile_disclosure", "no profile disclosure"),
        ("prior_code_need_not_be_absent", "does not require the previously issued code or Keycloak session to have been absent"),
    ),
    "NEG-07": (
        ("registration_enabled", "With registration enabled"),
        ("fresh_browser_session", "a fresh browser session"),
        ("already_enabled_principal", "already-enabled, exactly mapped Keycloak principal"),
        ("signup_denied", "Require denial"),
        ("no_authentication", "no authentication"),
        ("no_authorization_code", "code"),
        ("no_callback_material", "callback material"),
        ("no_new_account", "new account"),
        ("no_profile_disclosure", "profile disclosure"),
        ("disabled_account_not_a_substitute", "Do not substitute a disabled account"),
        ("login_not_a_substitute", "a login"),
        ("signup_recovery_not_a_substitute", "signup recovery"),
    ),
}


class Issue66CaseProjectionTests(unittest.TestCase):
  def setUp(self):
    self.assertTrue(PROJECTION_PATH.is_file(), "the Issue #66 projection artifact is missing")
    self.assertTrue(SOURCE_PATH.is_file(), "the Issue #66 source snapshot is missing")
    self.projection_raw = PROJECTION_PATH.read_bytes()
    self.projection = json.loads(self.projection_raw)
    self.source_raw = SOURCE_PATH.read_bytes()
    self.source_text = self.source_raw.decode("utf-8")

  def test_projection_is_a_canonical_schema_valid_issue74_input(self):
    import jsonschema

    schema = json.loads((ROOT / "config/keycloakctl/issue74-artifact.schema.json").read_text())
    validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
    self.assertEqual([], list(validator.iter_errors(self.projection)))
    canonical = json.dumps(self.projection, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False, allow_nan=False).encode("utf-8")
    self.assertEqual(canonical, self.projection_raw)
    self.assertNotIn(b"\xef\xbb\xbf", self.projection_raw)
    self.assertFalse(self.projection_raw.endswith(b"\n"))

  def test_projection_hash_binds_the_verbatim_issue66_body_snapshot(self):
    source = self.projection["source_issue"]
    self.assertEqual(66, source["number"])
    self.assertEqual("https://github.com/jetpen/decent-keycloak/issues/66", source["url"])
    self.assertEqual("docs/acceptance/issue66-case-projection-source.md",
                     source["source_snapshot"]["artifact_ref"])
    self.assertEqual(sha256(self.source_raw).hexdigest(), source["source_snapshot"]["sha256"])
    self.assertTrue(self.source_text.startswith("Part of [Keycloak #8]"))
    self.assertIn("## Acceptance criteria", self.source_text)
    self.assertIn("### Required negative inventory", self.source_text)

  def test_projection_has_exact_ordered_required_inventory_and_no_optional_cases(self):
    self.assertEqual(CASE_IDS, tuple(REQUIRED_CASE_IDS))
    self.assertEqual(list(CASE_IDS), self.projection["case_ids"])
    self.assertEqual(set(CASE_IDS), set(self.projection["cases"]))
    self.assertEqual(10, len(self.projection["cases"]))
    self.assertFalse(any(case_id.startswith("SIGNUP-") for case_id in self.projection["cases"]))

  def test_definitions_and_atomic_expected_observations_trace_to_exact_issue_body(self):
    self.assertEqual(set(CASE_IDS), set(DEFINITION_SOURCES))
    self.assertEqual(set(CASE_IDS), set(OBSERVATION_SOURCES))
    for case_id in CASE_IDS:
      with self.subTest(case_id=case_id):
        case = self.projection["cases"][case_id]
        definition = case["definition_projection"]
        self.assertEqual(DEFINITION_SOURCES[case_id], definition)
        self.assertIn(definition.casefold(), self.source_text.casefold())
        expected_sources = OBSERVATION_SOURCES[case_id]
        observations = case["expected_observations"]
        self.assertEqual([name for name, _ in expected_sources], observations)
        self.assertEqual(len(observations), len(set(observations)))
        for _, source_phrase in expected_sources:
          self.assertTrue(source_phrase.casefold() in self.source_text.casefold(),
                          f"{case_id}: source phrase missing: {source_phrase!r}")

  def test_tls_cases_preserve_trust_and_hostname_verification_prohibition(self):
    for case_id in ("TLS-01", "TLS-02"):
      with self.subTest(case_id=case_id):
        observations = set(self.projection["cases"][case_id]["expected_observations"])
        self.assertIn("trust_not_weakened", observations)
        self.assertIn("hostname_verification_not_weakened", observations)

  def test_issue74_public_cli_accepts_projection_with_exact_source_and_inventory_hashes(self):
    config_raw = b'{"version":1,"profile":"qualification","engine":"podman"}'
    baseline = fixture_baseline()
    baseline["runtime_config"]["sha256"] = sha256(config_raw).hexdigest()
    baseline["case_inventory"]["sha256"] = sha256(self.projection_raw).hexdigest()
    baseline["case_inventory"]["case_ids"] = list(CASE_IDS)

    baseline_raw = json.dumps(baseline, sort_keys=True, separators=(",", ":"),
                              ensure_ascii=False).encode("utf-8")

    with tempfile.TemporaryDirectory(prefix="issue66-projection-") as temporary:
      temporary_path = Path(temporary)
      data_home = temporary_path / "xdg-data"
      baseline_store = data_home / "keycloakctl/baselines"
      baseline_store.mkdir(parents=True)
      baseline_store.chmod(0o700)
      baseline_path = baseline_store / f"{sha256(baseline_raw).hexdigest()}.json"
      config_path = temporary_path / "config.json"
      baseline_path.write_bytes(baseline_raw)
      baseline_path.chmod(0o600)
      config_path.write_bytes(config_raw)
      result = subprocess.run(
          [sys.executable, str(ROOT / "keycloakctl"), "validate-artifacts",
           "--baseline", str(baseline_path), "--projection", str(PROJECTION_PATH),
           "--config", str(config_path)],
          cwd=ROOT, capture_output=True, text=True, check=False, timeout=30,
          env={**os.environ, "XDG_DATA_HOME": str(data_home),
               "PYTHONDONTWRITEBYTECODE": "1"})

    self.assertEqual((0, "artifacts valid\n", ""),
                     (result.returncode, result.stdout, result.stderr))

  def test_issue74_public_cli_rejects_rebound_projection_with_weakened_observations(self):
    projection = json.loads(self.projection_raw)
    projection["cases"]["TLS-01"]["expected_observations"].remove("trust_not_weakened")
    projection_raw = json.dumps(projection, sort_keys=True, separators=(",", ":"),
                                ensure_ascii=False).encode("utf-8")
    config_raw = b'{"version":1,"profile":"qualification","engine":"podman"}'
    baseline = fixture_baseline()
    baseline["runtime_config"]["sha256"] = sha256(config_raw).hexdigest()
    baseline["case_inventory"]["sha256"] = sha256(projection_raw).hexdigest()
    baseline["case_inventory"]["case_ids"] = list(CASE_IDS)
    baseline_raw = json.dumps(baseline, sort_keys=True, separators=(",", ":"),
                              ensure_ascii=False).encode("utf-8")

    with tempfile.TemporaryDirectory(prefix="issue66-weakened-projection-") as temporary:
      temporary_path = Path(temporary)
      data_home = temporary_path / "xdg-data"
      baseline_store = data_home / "keycloakctl/baselines"
      baseline_store.mkdir(parents=True)
      baseline_store.chmod(0o700)
      baseline_path = baseline_store / f"{sha256(baseline_raw).hexdigest()}.json"
      projection_path = temporary_path / "projection.json"
      config_path = temporary_path / "config.json"
      baseline_path.write_bytes(baseline_raw)
      baseline_path.chmod(0o600)
      projection_path.write_bytes(projection_raw)
      config_path.write_bytes(config_raw)
      result = subprocess.run(
          [sys.executable, str(ROOT / "keycloakctl"), "validate-artifacts",
           "--baseline", str(baseline_path), "--projection", str(projection_path),
           "--config", str(config_path)],
          cwd=ROOT, capture_output=True, text=True, check=False, timeout=30,
          env={**os.environ, "XDG_DATA_HOME": str(data_home),
               "PYTHONDONTWRITEBYTECODE": "1"})

    self.assertEqual((2, "", "error: invalid artifacts or bindings\n"),
                     (result.returncode, result.stdout, result.stderr))

if __name__ == "__main__":
  unittest.main()
