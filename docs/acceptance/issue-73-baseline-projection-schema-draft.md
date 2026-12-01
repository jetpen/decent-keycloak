# Issue #73 baseline / #66 projection schema draft

**DRAFT — for human owner review only.** This is an offline schema proposal, not an adopted contract, not an owner-approved or access-restricted artifact, not executable readiness, and not qualification evidence. It is intentionally separate from `config/keycloakctl/issue74-artifact.schema.json` and is not used by `keycloakctl` or any active validator. The current #74 documentation says field-level schema review remains pending. This draft does not reuse the historical proposal schema from PR #82.

The schema file is `config/keycloakctl/issue73-baseline-projection-draft.schema.json` (Draft 2020-12). Every proposed property/representation is labeled in its description; the closed `additionalProperties:false` boundaries are provisional draft shape, not adopted semantics. Hash spelling, field names, nested representation, and immutable/canonical byte rules still need owner review. No example baseline/projection data or real environment values are included.

## Requirement traceability

| Explicit requirement from the authorized #73/#74 scope | Draft mapping | Review boundary |
|---|---|---|
| Reusable/versioned baseline, exact #74 runtime-config hash, and exact separate #66 projection hash | `environmentBaseline.baseline_id`, `revision`, `runtime_config_sha256`, `projection_sha256` | Names, revision numbering/append-only lifecycle, exact-byte hashing/canonicalization, artifact references, and immutability mechanism are proposals. |
| Environment policy/readiness; source/runtime constraints; realm/provider | `environment_policy`, `readiness`, `source_runtime_constraints`, `realm_provider` | Grouping and representation are proposals. No readiness values, thresholds, time semantics, or policy meanings are specified. |
| Test RP source/revision/client; public HTTPS/App Link origin; browser and Wallet artifact/package/signer/Android target/image when available | `test_rp`, `public_https_app_link_origin`, `browser_wallet_android` | Grouping and value representations are proposals; no actual values are present. |
| Proxy/public-origin/TLS facts; non-secret config manifest hashes | `proxy_public_origin_tls`, `non_secret_config_manifest_hashes` | Grouping, names, hash scope/encoding, and representation need owner review. |
| Safe secret location/roles without values; explicit Wallet/RP readiness gaps | `safe_secret_roles_locations`, `wallet_rp_readiness_gaps` | The proposed secret-role record has only role and location-reference slots, not a value slot. A schema cannot establish that a supplied string is safe or non-secret; no secret values or references are supplied here. Gap wording/semantics remain unresolved. |
| Separate/immutable projection tied to a source snapshot reference/hash; exact ten #66 definitions in source order | `caseInventoryProjection.source_snapshot_ref`, `source_snapshot_sha256`, ordered `case_ids`, and a `cases` map with exactly the ten IDs | Reference syntax, snapshot contents/hash convention, and case-definition projection are not defined. Map values are opaque draft placeholders; owner review must bind them to the exact #66 source snapshot. |

The top-level schema admits either proposed record shape and is not wired to runtime validation. It cannot prove access restriction, owner acceptance, immutability, readiness, approval, or truth. It deliberately adds no low-entropy hashes, operator/run-window data, inferred authentication/authorization semantics, unsupported enum values, or thresholds.

## Issue #73 acceptance status (four criteria, source order)

| # | Acceptance criterion | Status after this slice |
|---|---|---|
| 1 | Named maintainer accepts provisioning/cleanup and Wallet/RP responsibilities are agreed | **Not evidenced fully.** This draft does not establish maintainer acceptance or resolve/record responsibility agreement. |
| 2 | Owner-reviewed, access-restricted baseline plus exact immutable projection | **Not satisfied.** Only a schema draft and this traceability note are provided. No owner review, restricted-store artifact, real baseline, exact projection bytes, or immutable artifact/hash readback exists. |
| 3 | Separately approved provisioning/readback | **Not run; gated.** No approval, provisioning, remote/local environment operation, or readback was performed or authorized by this slice. |
| 4 | No live #66 case or secrets published | **Preserved.** No case execution, case evidence, credentials, secret values, or sensitive machine values are included or published by this draft. |

## Unresolved owner-review items

- Confirm each field name, grouping, representation, hash/canonicalization rules, baseline revision lifecycle, and projection immutability mechanism against the current issue wording.
- Decide exact case-definition projection contents and source-snapshot identity/hash convention from #66; this draft only fixes the ten ordered IDs explicitly given in the authorized requirements.
- Review the actual environment policy, readiness/readiness gaps, source/runtime constraints, realm/provider, RP, origin, browser/Wallet/Android, proxy/TLS, non-secret manifest hashes, and safe secret-location/role facts. No values are proposed here.
- Provide the owner-reviewed access-restricted artifact process and evidence; separately resolve maintainer and Wallet/RP responsibility acceptance. Any missing contract detail remains unresolved rather than inferred.

This work is offline-only and leaves `config/keycloakctl/issue74-artifact.schema.json`, production validation, `keycloakctl`, and all runtime state unchanged. The coordinating agent freshly read the complete current #73 and #74 issue bodies/comments before this draft was delegated; the draft author did not make additional issue calls. Traceability is limited to the explicit issue requirements cited above and does not promote historical proposal material. No GitHub issues/comments were edited, and no remote or runtime operation was performed.
