# Issue #73 Criterion 2 acceptance checkpoint

**Status: Criterion 2 accepted; Issue #73 remains open.** The evidence below satisfies Criterion 2 as written: an owner-reviewed, access-restricted v3 baseline and exact immutable ten-case projection are byte-bound and validated, the v3-only/no-migration boundary is tested, and the unresolved Wallet/RP prerequisites are explicitly represented as blocked rather than implied ready. Those open prerequisites gate live readiness under criterion 3 and integrated #66 qualification; they do not negate criterion 2's explicit requirement to disclose them. No live readiness, device handoff, deployment, or integrated qualification is claimed.

## Evidence covered

- **Owner-reviewed baseline:** Environment-baseline v3 revision 3 was approved for its exact bytes. Its owner-review record binds the baseline and candidate manifest; the canonical readback record binds that review to the restricted content-addressed store and records exact-byte equality between candidate and canonical baseline.
- **Restricted custody:** The canonical baseline is under the user-owned restricted store with mode `0600`; the store directory is mode `0700`. The exact reviewed bytes, owner review, and readback remain in restricted local evidence and are not copied into this repository.
- **Bindings:** The canonical `keycloakctl validate-artifacts` command returned `artifacts valid` for the reviewed baseline, its runtime-config v3 input, and the checked-in projection. This is offline schema and exact-byte binding evidence only.
- **Projection:** The projection remains the immutable ten-case source-bound inventory in `config/keycloakctl/issue66-case-projection.json`, with ordered IDs `LOGIN-01`, `TLS-01`, `TLS-02`, and `NEG-01` through `NEG-07`. The validator checked its binding against the baseline.
- **Version boundary:** New environment baselines are v3-only; v1/v2 baseline records are rejected and are not migrated. The candidate's owning tests cover the strict artifact/schema boundary.

The canonical readback record `baseline-v3-revision3-canonical-readback.v1.json` is immutable evidence of review, installation, and validator output. Its embedded `acceptance` fields are a contemporaneous pre-reconciliation status snapshot (`partial`, checkbox unchanged, issue not updated), not the later acceptance decision. The separate superseding decision is recorded in the restricted `criterion2-acceptance-reconciliation.v1.json`; it changes only Criterion 2's acceptance interpretation and preserves the readback facts and all open live-readiness gates. Private hashes and exact baseline contents remain restricted.

## Explicitly open gates

The reviewed baseline exposes, rather than claims to satisfy, the following prerequisites:

- A Wallet #80-owned source-bound artifact/component receipt matching the adopted `ben-x260.tailca8b51.ts.net` host is not available. The released Wallet #80 artifact binds a different host; the local host-matched APK is only an offline candidate.
- The one authorized Chromium 147 / Android 37 attempt ended `not_verified` before the fixture page loaded: zero fixture requests, zero taps, and no browser-to-Wallet handoff evidence. This attempt is not repeated or upgraded to a qualification result.
- RP live callback/readiness and run-scoped Caddy/Keycloak/RP provisioning/readback have not been performed. Offline RP fixture smoke and local readiness are not live readiness.
- Integrated #66 cases, canonical qualification receipt, and live teardown/readback remain separate open gates.

This document is a status record only. It authorizes no deployment, public exposure, or issue closure. The live issue body records Criterion 2 as accepted while keeping criterion 3 gated and Issue #73 open.
