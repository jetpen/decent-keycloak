# Issue #73 / #74 shared field-contract status

**Status: #73 is closed; criterion 2 is only partially evidenced here.** The owner selected the existing `config/keycloakctl/issue74-artifact.schema.json` strict validator schema as the single canonical shared field contract for #73 baseline/projection inputs. The separate divergent `issue73-baseline-projection-draft.schema.json` has been retired; `validate-artifacts` remains bound to the canonical path.

This resolves the identity of the field-level schema, not the remaining evidence for criterion 2. The issue's closure is not evidence of actual restricted baseline or projection artifacts, owner review or restricted-store readback, exact #66 case-definition/content readback, immutable artifact/hash readback, or confirmation of maintainer and Wallet/RP responsibility. Readiness, approval custody, authorization, and live qualification remain separate.

## Issue #73 acceptance status (four criteria, source order)

| # | Acceptance criterion | Current status |
|---|---|---|
| 1 | Named maintainer accepts provisioning/cleanup and Wallet/RP responsibilities are agreed | **Not evidenced fully.** Schema selection does not establish maintainer acceptance or responsibility agreement. |
| 2 | Owner-reviewed, access-restricted baseline plus exact immutable projection | **Partial: field-contract identity selected only.** Actual restricted artifacts, owner review/readback, exact case-definition/content readback, and immutable artifact/hash readback remain open. |
| 3 | Separately approved provisioning/readback | **Not run; gated.** No provisioning, environment operation, or readback was performed or authorized here. The previously discussed one-off operation window has expired and is not current authorization. |
| 4 | No live #66 case or secrets published | **Preserved.** No live case was run and no secret or restricted environment value is included or published by this change. |

The #74/#66 single-origin contract supersedes the diagnostic split-host proposal. The canonical baseline schema is now v2-only for new revisions; prior restricted records remain immutable history and are not rewritten. A v2 baseline pairs each restricted config reference and exact-byte digest in the closed `realm_config` and `oidc_client_config` objects. The CLI's structural validation does not open the restricted store; the explicit offline reader validates only the selected local bytes and does not establish actual custody, owner review, or readiness. The CLI still requires the two baseline origin fields and any supplied runtime origin fields to match; only `route.public_origin` permits one legacy trailing slash, ignored for equality but never for hashing.

Validation is not owner authentication, approval, readiness, responsibility confirmation, or proof of artifact truth. The previously discussed operation window has expired. PR #82 remains historical proposal material; selection of the #74 field schema does not ratify PR #82's whole schema. Issue #74 implementation and #66 integrated qualification retain their separate acceptance gates.
