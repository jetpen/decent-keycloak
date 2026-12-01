# Issue #73 / #74 shared field-contract status

**Status: owner-selected field schema only; #73 remains open and criterion 2 remains partial.** The owner selected the existing `config/keycloakctl/issue74-artifact.schema.json` strict validator schema as the canonical shared field contract for #73 baseline/projection inputs. The separate divergent `issue73-baseline-projection-draft.schema.json` has been retired. The canonical schema's field definitions are not changed by this selection, and the production `validate-artifacts` command remains bound to that path.

This resolves one subclaim of #73 acceptance criterion 2: the identity of the field-level schema. It does not claim criterion 2 complete and does not provide actual restricted baseline or projection artifacts, owner review or restricted-store readback, exact #66 case-definition/content readback, an immutable artifact/hash readback, or confirmation of maintainer and Wallet/RP responsibility. Readiness, approval custody, authorization, and live qualification remain separate and open.

## Issue #73 acceptance status (four criteria, source order)

| # | Acceptance criterion | Current status |
|---|---|---|
| 1 | Named maintainer accepts provisioning/cleanup and Wallet/RP responsibilities are agreed | **Not evidenced fully.** Schema selection does not establish maintainer acceptance or responsibility agreement. |
| 2 | Owner-reviewed, access-restricted baseline plus exact immutable projection | **Partial: field-contract identity selected only.** Actual restricted artifacts, owner review/readback, exact case-definition/content readback, and immutable artifact/hash readback remain open. |
| 3 | Separately approved provisioning/readback | **Not run; gated.** No provisioning, environment operation, or readback was performed or authorized here. The previously discussed one-off operation window has expired and is not current authorization. |
| 4 | No live #66 case or secrets published | **Preserved.** No live case was run and no secret or restricted environment value is included or published by this change. |

The existing public `validate-artifacts` path continues to perform local input validation under the canonical #74 schema. Validation is not owner authentication, approval, readiness, responsibility confirmation, or proof of artifact truth. PR #82 remains historical proposal material; selection of the #74 field schema does not ratify PR #82's whole schema. Issues #73, #74, and #66 remain open under their separate acceptance criteria.
