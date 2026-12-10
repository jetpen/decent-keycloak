# Issue #74 local qualification-evidence input

`./keycloakctl record-qualification-evidence --run-id RUN_ID --checkpoint FILE`
accepts one explicit strict-JSON operator checkpoint. It does not fetch evidence,
read the restricted artifact store, run `integration-test`, contact a remote
service, start an emulator, or prove that any listed observation occurred.

The checkpoint is a closed object with:

- `document_type: "keycloakctl-qualification-observations"` and integer
  `schema_version: 1`;
- the qualification `run_id` and exact `run_intent_sha256` for that run;
- `manual_android_checkpoint`, containing the pinned Wallet #80 `Pixel_9`
  package/APK/signer/component-receipt identity plus `status: "observed"`, a
  sanitized `evidence_owner`, and exactly `evidence/Pixel_9.json` as its safe
  evidence link;
- exactly the ten required `cases` in the canonical projection's case-ID
  order. Each entry repeats the run ID and intent digest, has an explicit
  status, and includes `expected_observations`, `observed_observations`,
  `contradicted_observations`, `unobserved_observations`, `evidence_owner`, and
  `evidence_link`. `expected_observations` must exactly equal that case's
  `expected_observations` array in
  `config/keycloakctl/issue66-case-projection.json`; the three outcome arrays
  must be a duplicate-free, disjoint partition of those exact identifiers.
  Case entries must be submitted in the canonical projection case-ID order.
  Outcome-array input order is unrestricted; stored receipt arrays are sorted
  into the corresponding projection observation order.

Use `pass` only when every expected observation was witnessed. A witnessed
contradiction belongs in `contradicted_observations` and maps to `fail`, never
`blocked`. `blocked`, `not_run`, and `non_qualifying` are accepted only when
there are explicitly unobserved observations. Valid incomplete inputs write a
separate, mode-0600, write-once `qualification-diagnostic.json` record with
each case's distinct status and safe evidence owner/link. It is explicitly
`diagnostic_only`, `non_qualifying`, and not an Issue #66 integrated receipt;
it never creates `qualification-receipt.json` and cannot satisfy acceptance.
A repeated diagnostic write is rejected without changing the original bytes.
A complete contradictory run can be recorded as a sanitized,
non-qualifying `qualification-receipt.json`. Missing cases, malformed or
incomplete observation partitions, extra IDs, mismatched run IDs/digests, and
non-canonical case order/projection expectations are rejected without writing
an outcome or claim.

Before creating either record, the command exclusively creates
`qualification-outcome-claim.json` (mode `0600`) binding the run ID, strict
record `document_type`, and SHA-256 of the exact canonical output bytes. That
claim is the atomic per-run winner across the receipt and diagnostic paths;
a competing different record is refused even if its filename differs. The
chosen receipt/diagnostic is then exclusively created and read back with exact
bytes and mode `0600`; the claim is also read back and checked against the
output digest. A retry after interruption may finish a missing output only
when its canonical type and bytes match the already-persisted claim exactly.
Concurrent identical submissions either return one success plus one duplicate refusal,
or both succeed idempotently; both cases require exact output readback. A later
duplicate submission is refused. Corrupt claims, conflicting outputs, or
malformed evidence fail closed and never overwrite either record.

A complete record is written once under
`target/keycloakctl/runs/<run-id>/qualification-receipt.json`, mode `0600`,
using exclusive creation and exact readback. It stores only fixed observation
IDs/statuses, pinned hashes/identity, and sanitized owner/reference fields.
Both the Android checkpoint and per-case declarations are labelled
`operator_supplied_unverified`. The run-intent and projection bindings are
labelled `machine_verified`; this verifies local bytes and bindings, not the
truth or authenticity of the operator's observations. Even ten supplied `pass`
statuses produce `result: "non_qualifying"` and `qualifying: false`. No live
#66 result, qualifying receipt, or Issue #74/#66 completion is claimed.
