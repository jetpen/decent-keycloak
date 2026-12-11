# Issue #66 integrated executor / evidence / receipt contract

**Status: partially adopted.** The owner-approved boundaries and outcome rules are recorded in [Issue #66 comment](https://github.com/jetpen/decent-keycloak/issues/66#issuecomment-7607709053). This file remains a local, non-normative design draft for unresolved implementation details; it does not authorize a positive public executor, any live operation, or an acceptance change. The public `integration-test` path remains unavailable.

This document records the earlier proposal and the remaining implementation gaps; it does not change Issues #66, #73, or #74, their acceptance criteria, the existing authorization contract, or any live-operation permission. It is intended to guide offline work without promoting illustrative receipt or adapter details into an adopted schema.

## Purpose and ownership

Issue #66 assigns Keycloak the integrated execution, cross-component interpretation, and canonical end-to-end receipt. Wallet #80 supplies an upstream source-bound APK and component receipt; its component result is not an integrated #66 pass. Issue #74 owns the lifecycle CLI, sealed run-intent, strict input validation, and operation dispatch. The disposable RP is a test fixture, not production-RP or WordPress qualification.

The currently merged #74 evidence recorder is not the #66 executor: it accepts caller-supplied observations, labels them `operator_supplied_unverified`, and always emits `qualifying: false`. It does not run the cases, authenticate their observations, or establish a canonical integrated receipt. The current public `integration-test` path therefore fails closed as unavailable. That is a safety state, not criterion-8 completion.

## Adopted constraints this draft preserves

These points come from the current #66 issue/body, its fixed projection, the current #74 body, and merged #74 changes; this draft does not reopen them:

- The required inventory is exactly ten ordered cases from `config/keycloakctl/issue66-case-projection.json`: `LOGIN-01`, `TLS-01`, `TLS-02`, `NEG-01`, `NEG-02`, `NEG-03`, `NEG-04`, `NEG-05`, `NEG-06`, and `NEG-07`. The checked-in projection bytes and ordered IDs are authoritative; do not substitute IDs, reorder cases, or add optional signup/OID4VP cases to the required run.
- The projection's `expected_observations` are the expected outcome vocabulary. The ten definitions cover one integrated returning login; two distinct Android TLS rejection controls; cancellation before wallet approval; expiry; unapproved origin; invalid proof signature; replay; wrong PKCE verifier; and denial of ordinary signup for an enabled, exactly mapped principal.
- The only optional signup-continuation cases named by #66 are `SIGNUP-01`, `SIGNUP-02`, `SIGNUP-03`, and `SIGNUP-04`; #66 permits them only when the optional scope and exact cases are explicitly included in the maintainer's authorization before execution and supported, with a combined maximum of 14. Current #74 qualification scope explicitly excludes these cases, so they remain out of profile unless #74's case-profile/run-intent contract is explicitly changed; this draft does not widen that scope.
- The qualification run consumes the exact Wallet #80 artifact/component receipt and the selected Pixel_9 evidence checkpoint. Wallet component observations do not replace any integrated #66 observation.
- A canonical receipt must be sanitized, versioned, tied to the approved configuration, identify every in-scope case and expected/observed outcome, and be read back. It must exclude wallet material, credentials, private keys, tokens/claims, transaction URLs, authorization codes, raw callbacks, and unredacted personal data.
- Missing, blocked, failed, or not-run required observations do not satisfy #66. Optional `SIGNUP-01`–`SIGNUP-04` cases are excluded under the current #74 profile; include them only after an explicit #74 profile/run-intent change and only if those exact cases are included in the maintainer's authorization before execution and supported by the implementation. The combined maximum remains 14.
- #74's current contract makes invocation-local `--allow-live` sufficient to initiate one exact run-intent-bound remote operation; it requires no external approval record or second remote gate. The approved #66 mapping keeps local Android/emulator runtime work separately and explicitly authorized and outside CLI control; environment provisioning/exposure also requires separate scope. Tailscale authentication remains transport/target authentication, not operation authorization.
- The required-profile receipt must explicitly record successful signup/OID4VP continuation as out of scope—not as passed or skipped required cases. Include `SIGNUP-01`–`SIGNUP-04` only after the #74 profile/run-intent contract is explicitly changed and adopted, the exact optional cases are included in the maintainer's authorization before execution, and the implementation supports them; the combined maximum is 14.
- `deploy`, `configure`, `integration-test`, verification, and `teardown` are distinct public operations. Teardown is a separate invocation; failure must preserve resources/evidence for diagnosis rather than trigger hidden cleanup or automatic retry.

## Remaining technical design proposals (not yet adopted)

### 1. Execution seam

**Proposal:** implement one Keycloak-owned integrated executor behind the existing public `integration-test` command. Keep the CLI as the existing #74 invocation-local authorization/run-intent gate and result projector; put case execution and cross-component interpretation behind one narrow executor interface. Internal adapters may vary by observation source, but the CLI must not synthesize a case outcome from a supplied status string. Do not add a separate approval record or second remote-operation gate; do not let `--allow-live` start or manage a local AVD/emulator, which remains separately authorized and outside the CLI contract.

The executor input should be an immutable execution context derived from the already-validated run-intent and the read-back-verified same-run deployment/configuration. At minimum it identifies the run ID, exact run-intent digest, target, profile, baseline/config/projection digests, source and harness identities, image identities, Wallet artifact/component-receipt identities, and the ten ordered case IDs. The executor must reject mismatches before a case starts and must not widen the sealed operation/case scope.

**Unresolved interface decisions:** where the executor runs (local coordinator, target-side helper, or split adapters); which component acquires each observation; how browser and Android control is coordinated without making the CLI manage an emulator; and which existing deployment readbacks are prerequisites for each case. The proposal intentionally does not prescribe SSH commands, browser automation, Android APIs, or a new host service.

### 2. Observation acquisition and authenticity

**Proposal:** each expected observation is produced by a named source adapter or by the explicitly approved manual Android checkpoint. The executor stores a bounded observation record with the exact case ID and observation ID, observed disposition, source identity, run/intent binding, and a sanitized evidence reference. A receipt can mark a fact `machine_verified` only when the owning source was actually queried/read back and the observed value was checked against the expected condition. A caller-supplied `pass` string or an unverified link is never sufficient for a qualifying result.

For the current required profile, use the projection's observation identifiers as the only observation vocabulary. For example, `LOGIN-01` must distinguish the original browser session/state, native-wallet handoff, proof acceptance, PKCE redemption, issuer/audience/expiry/nonce/JWKS checks, and the explicit no-token-recording/no-profile-disclosure outcomes. `TLS-01` and `TLS-02` must each evidence the prescribed certificate condition and the integrated Android rejection without trust/hostname weakening or proof submission. An earlier unrelated failure cannot satisfy a later observation. The current projection contains only the ten required cases; if #74 later adopts an optional profile, first define/version its exact optional observations and bind them in that profile's projection/run-intent rather than inventing IDs or extending the current projection implicitly.

**Unresolved evidence decision:** the accepted authentication/provenance mechanism for each source is unspecified. Candidates include authenticated readback from the participating service/client, an attested run-scoped observer, and human-owned evidence for manual device observations. The owner must decide which sources are authoritative, how their identities are established, how evidence binds to the exact run, and what evidence is retained privately versus referenced in the sanitized receipt. No signing key, attestation format, observer protocol, or manual-evidence trust rule is selected here.

### 3. Case aggregation and disposition

**Proposal:** derive each case's result from its complete projection-defined observation partition, never from an operator-selected result alone:

- `pass`: every expected observation is verified as observed, with no contradiction or missing observation.
- `fail`: at least one verified observation contradicts the expected behavior.
- `blocked`, `not_run`, or `non_qualifying`: preserve the specific reason and mark every missing observation; none counts as pass.
- Any earlier-stage failure remains attributed to that stage and cannot be re-labeled as a later case's expected rejection.

The full required-profile result is pass/qualifying only when all ten ordered cases are verified `pass`, all required Android observations are tied to the pinned Pixel_9 checkpoint, and every case is bound to the same run-intent and exact projection/artifact inputs. If an optional profile is later adopted in #74 and the exact optional cases are included in the maintainer's authorization before execution, every such in-scope case must also be verified `pass` before that expanded profile can qualify. Otherwise record a sanitized non-qualifying outcome or a diagnostic record, clearly distinct from the canonical qualifying receipt. The existing evidence recorder already implements a useful *input partition/status* model, but its unverified declarations cannot be promoted by aggregation alone.

### 4. Canonical integrated receipt and readback

**Proposal:** the executor produces a versioned canonical #66 integrated receipt from its verified observations. The receipt must include, at minimum:

- run ID, profile, run-intent digest, exact projection digest/order, baseline/config identity, source/harness and immutable image identities;
- exact Wallet #80 artifact digest/package/signer and component-receipt reference; browser, Android image/device, RP source/version, and TLS/configuration identifiers;
- each of the ten required case IDs in projection order, each expected observation ID, its verified disposition, and sanitized owner/evidence reference; if a versioned optional profile is later adopted, also record every exact optional case/observation from that profile and its verified outcome;
- an explicit signup-continuation scope statement: by default, successful signup/OID4VP disclosure is out of scope, not passed or skipped; include only `SIGNUP-01`–`SIGNUP-04` if a #74 profile/run-intent change is adopted and those exact cases are explicitly included in the maintainer's authorization before execution, with no more than 14 cases total. For an optional profile, include its required Wallet, RP, and ecosystem evidence links without claiming Ecosystem #51 complete;
- the aggregate result and an explicit `qualifying` value derived from the case outcomes, not caller input;
- enough provenance to read back and independently check that every recorded result belongs to the same run and pinned inputs.

No raw observations that contain credentials, tokens, wallet state, PII, callbacks, or transaction material enter the public receipt. If raw diagnostic material is needed, it remains in the explicitly approved restricted store and is referenced only through a sanitized, non-sensitive identifier.

**Unresolved receipt decisions:** the canonical `document_type` and schema/version; whether the existing `qualification-receipt.json` path (currently used for an always-non-qualifying operator-input record) is retired, versioned, or kept separate; the authoritative storage/publication location; which actor publishes it; and what exact independent readback proves publication. Also decide whether the receipt itself or a separate signed/attested envelope authenticates the observation provenance. Reconcile how #66's exact-operation authorization language maps to #74 remote CLI operations (`--allow-live` only, with no second remote gate), separately authorized local Android/emulator work, and any environment/provisioning actions outside the CLI. Resolve whether optional signup cases remain excluded under the current #74 profile or become an adopted opt-in profile whose exact scope is bound in the run-intent and maintainer authorization. Do not overwrite, rename, or upgrade the existing write-once operator-input receipt by assumption.

### 5. Failure, interruption, and retry

**Proposal:** persist progress before any non-replayable external action and read back the corresponding state before starting the next action. A process interruption or ambiguous result leaves the case/run unresolved and non-qualifying; never infer success from a returned status that lacks authenticated evidence. Do not automatically retry cases or remote mutations. Keep exact same-run intent and evidence immutable; conflicting receipt bytes must fail closed.

**Adopted recovery boundary:** never automatically retry or replay an ambiguous/interrupted case; preserve the incomplete outcome as non-qualifying, and require a fresh run-intent for a later attempt. The remaining implementation contract must define per-case transitions and how a persisted record proves prior actions will not be replayed. Teardown remains a separate per-invocation operation under the approved #74 `--allow-live` mapping; it must not erase evidence needed to diagnose an incomplete case.

## Offline acceptance after technical contracts are ratified

Before any live run, tests should exercise the production public CLI and the real executor coordinator with fake external source adapters only. Required controls:

1. Exercise the positive aggregation predicate using only synthetic evidence and fake adapters inside an isolated test harness/temp store. Any synthetic `qualifying: true` result used to test that predicate must be unpublishable, must not be written to the canonical live receipt location, and must be rejected as a qualification receipt by the production reader. Verify the canonical receipt shape/readback separately without treating synthetic evidence as live qualification.
2. Missing, duplicated, reordered, contradictory, mismatched-run, wrong-artifact, wrong-projection, unauthenticated, or malformed observation evidence cannot produce `qualifying: true`.
3. A wrong profile/schema, missing #74 per-invocation `--allow-live`, wrong target, or unbound case scope stops before every remote adapter and before durable run-state mutation. Under the current #74 profile, optional signup cases are rejected as out of scope. Assert that `--allow-live` alone never starts or manages a local AVD/emulator; manual Android runtime work remains outside the CLI and needs its separately explicit authorization. Do not add a second remote-approval test/gate absent an explicit contract change.
4. Failure and interruption at each case preserve truthful per-case status, prevent automatic replay, preserve diagnostic evidence, and leave later cases `not_run`.
5. Receipt collision, conflicting retry, or failed exact readback never overwrites earlier bytes or upgrades a diagnostic record.
6. Public stdout/stderr, durable run state, receipts, and test logs contain no synthetic secrets, wallet material, tokens, callbacks, authorization codes, or raw transaction URLs.
7. The default required-profile receipt explicitly records successful signup/OID4VP continuation as out of scope, not passed or skipped. Under the current #74 profile, no optional cases can be run; after an adopted profile/projection change, only `SIGNUP-01`–`SIGNUP-04` may be included, with those exact cases explicitly in the maintainer's authorization before execution and a combined maximum of 14. Record their Wallet, RP, and ecosystem evidence links without claiming Ecosystem #51 complete.

These tests establish offline contract wiring and sanitization only. They do not qualify browser/Android behavior, a live Keycloak/provider, public routing/TLS, the Wallet artifact on device, or any #66 case. After adoption and implementation, the eventual live profile must still exercise all in-scope cases and verify the canonical receipt/readback under the reconciled #66/#74 authorization contract; this draft grants no live authorization.

## Remaining concrete contracts before a positive executor

1. **Executor interface:** Keycloak ownership of the integrated coordinator is adopted. Specify the exact coordinator host/interface and the producer/consumer boundary for each source adapter; the CLI remains unable to start or manage Android.
2. **Observation authentication:** source-specific readback and a named human witness for Pixel_9 are adopted. Specify how each source/witness identity is established, how readback is correlated to the exact run, and what sanitized reference is retained. A status string or evidence link alone remains insufficient.
3. **Authorization and profile:** the approved mapping is recorded in the Issue #66 comment: #74 `--allow-live` for one bound remote CLI operation, separate explicit authorization for Android, and separate scope for environment/provisioning. The current profile remains the ten required cases; optional signup cases stay excluded until #74 adopts a profile/run-intent change.
4. **Receipt format and readback:** a separate versioned integrated receipt, write-once exact readback, and manual publication after sanitization review are adopted. Define the closed schema/document type, version, exact filename/store, independent readback procedure, and publication evidence. Never repurpose the operator-input receipt.
5. **Recovery detail:** automatic retry/replay is prohibited; an ambiguous/interrupted attempt remains non-qualifying and a later attempt needs a fresh run-intent. Define per-case transitions and how retained evidence proves an action will not be replayed.
6. **Aggregation:** all projected observations in the current ten-case profile must pass; a verified contradiction is `fail`, and missing/blocked/not-run observations are non-qualifying. Source authentication must be established before an observation reaches this policy.

The local `scripts/keycloakctl_qualification_policy.py` increment evaluates only the final aggregation rule against the exact checked-in projection. It is not wired to `integration-test`, does not authenticate observations, persist or publish a receipt, execute cases, or authorize live work. The public command must remain unavailable until the remaining contracts and positive producer/readback path are implemented.
