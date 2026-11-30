# `keycloakctl` offline foundation

> **Historical foundation reference, not the current Issue #74 CLI contract.** The readiness/qualification examples and remote-phase descriptions below document an earlier mixed-scope design. The current checkpoint is local-only: `full` accepts `dev`, `ci`, `readiness`, and `qualification` profiles for local preparation/build/test and seals a local-only run-intent receipt. Readiness/qualification profiles do not enable remote lifecycle or qualification execution, and the proposed #73 owner-approved qualification intent is not implemented. See [the current offline/local migration map](issue-74-offline-migration-map.md) for this candidate's contract.

**This PR is an offline-foundation checkpoint for Issue #74, not completion of
that issue.** It adds the local setup/build/test path and a bounded read-only
preflight slice. Issue #74 must remain open. Still remaining: complete lifecycle
phase implementations and receipt parity; full target/proxy/network/App Links
preflight evidence; separately authorized live readiness and qualification runs;
and teardown/promotion safety. The live and qualification profiles are not
qualified by local tests or by the test-only fake-issuer RP fixture.

Run `./keycloakctl --help` with Python 3.11.13. For the local Java test phase, make
Java 21 and Maven available on `PATH`. The launcher finds its repository from
its own location, including when invoked outside the checkout. Explicit `--config`
paths are relative to the caller. [`scripts/lifecycle.py`](../../scripts/lifecycle.py)
remains for stages not yet migrated. `keycloakctl` provides local setup/build/test and `acceptance` owns the ordered Maven package, Surefire validation, provider-service-registration, Python-test, Python-compile, and diff-check stages used locally and by PR CI. The Surefire report validator is keycloakctl-owned. Acceptance writes a keycloakctl-owned durable receipt; this is partial phase-ownership parity.

The `acceptance --profile offline` command is the shared local/CI entry point. It performs local preflight, Maven/Surefire and canonical Python checks, provider registration, both local image builds and smokes, diff-check, and sanitized source-bound receipt writing. It retains the built local images and records cleanup as `not_run`; image retention cleanup is a separate explicit `./keycloakctl images cleanup` action. The RP fixture smoke runs the configured image entrypoint, starts a loopback listener on an ephemeral port, checks a fixed rejection response, and shuts down without issuer access. This is startup evidence, not an RP server/browser flow or qualification. The PR workflow invokes the same `./keycloakctl acceptance --profile offline` command. Resolver provenance receipts and live/remote phases remain open; this does not complete Issue #74.

## Local commands

```sh
./keycloakctl validate-config --config config/keycloakctl/readiness.json
dev_id=$(./keycloakctl setup --profile dev --config config/keycloakctl/dev.json)
# Run the currently migrated local acceptance stages through keycloakctl.
./keycloakctl acceptance --profile offline
# The canonical CI caller uses the same named profile through keycloakctl.
./keycloakctl setup --run-id "$dev_id"
# Fetches locked prerequisites on the host; `--network=none` disables build-step networking, not base-image acquisition.
./keycloakctl build --run-id "$dev_id" --config config/keycloakctl/dev.json
./keycloakctl test --run-id "$dev_id" --config config/keycloakctl/dev.json
# Set these to the access-controlled baseline/projection files supplied for this run.
: "${BASELINE_FILE:?set to the access-controlled baseline JSON}"
: "${PROJECTION_FILE:?set to the access-controlled case projection JSON}"
: "${RUN_PLAN_FILE:?set to the restricted per-run plan JSON}"
./keycloakctl full --profile dev --new-run --config config/keycloakctl/dev.json --baseline "$BASELINE_FILE" --projection "$PROJECTION_FILE" --run-plan "$RUN_PLAN_FILE"
# Set full_id to the ID printed by full --new-run.
./keycloakctl full --profile dev --run-id "$full_id" --config config/keycloakctl/dev.json --baseline "$BASELINE_FILE" --projection "$PROJECTION_FILE" --run-plan "$RUN_PLAN_FILE"
```

Use the ID printed by the corresponding setup or `full --new-run`. `setup` with
no ID creates a new run; with an ID it only reopens that run. `full` requires
exactly one of `--new-run` or `--run-id`, and never switches profiles or picks
another run. IDs are exactly 32 lowercase hexadecimal characters. Each worktree
reserves IDs exclusively in `.keycloakctl/run-ids/`; do not delete or roll back
this ledger. It prevents reuse even if a run manifest is missing or setup is
interrupted. Non-reuse does not survive deleting or restoring the entire ledger.

The canonical manifest is stored at `target/keycloakctl/runs/<run-id>/manifest.json`,
matching the Issue #74 run-state layout. The `keycloakctl test` phase deliberately
runs Maven `package` without the `clean` goal so Maven does not erase active run
manifests and receipts under `target/`. A manually invoked `mvn clean` still removes
`target/` and destroys those records; do not run it while preserving an active
`keycloakctl` run. The separate `.keycloakctl/run-ids/` reservation ledger remains
outside `target/`, so a cleaned run ID cannot be reused, but that run cannot be
resumed without its manifest. The local `build` phase packages the Keycloak provider with Maven on the
host; Maven may resolve Java dependencies from the network. It then fetches the
commit-pinned Identity and Registry sources and hash-pinned resolver artifacts
into a temporary directory outside the repository and verifies them. It supplies
them as named build contexts. The selected local engine builds both images with
`--network=none` for build steps and verifies immutable image IDs. The run records source
and config digests for resume checks. The run-scoped images are retained locally;
no build artifacts are added to Git. Resolver input fetching and Maven dependency
resolution require host network access; the engine may also fetch a missing `FROM`
image. `--network=none` applies to build steps, not image acquisition.

The run manifest records format version, run ID, profile, config digest and
completed `setup` phase. For runs created by `setup`, the digest is over canonical
JSON; local-only `full --new-run` binds the exact supplied config bytes instead.
Resume that `full` run with byte-identical config, baseline, projection, and run-plan
inputs, including exact bytes, or start a new run. The run-plan binds opaque
per-run assigned-operator IDs and a separate normal/cleanup-grace interval; these
are input references, not authenticated identities, approval, or an active window.
After local phases and sealing, the run-intent contains the source fingerprint and
completes only after the intent, source manifest, and mode-0600 completion marker
are read back. The marker is stored with the run payload under `target/` and is
checked with that payload on resume; it does not provide same-UID tamper resistance. Runtime target binding is deliberately bounded: `remote.target_dns_name`
matches baseline `target.dns_name`, `remote.target_user` matches `target.os_account`,
and `remote.target_ip` matches baseline `target.ip_address` when specified.
`target_host` remains an SSH alias and `proxy_ip` a separate hop; no mapping to
baseline target identity is inferred for those fields.
Its declared operation set is only `local-preflight`, `local-build`, and
`local-test`; readiness/qualification profiles name later intent, not completed
readiness/qualification work. Reservations bind the exact manifest bytes; missing or
conflicting readback is rejected, not repaired, and never releases the ID. Verified
`build.json` and `test.json` receipts provide the local phase cursor without
rewriting the reserved manifest. Test evidence binds test inputs, build receipt,
config and provider image ID. This is a local consistency check, not protection
against someone who can rewrite run data. Keep `target/keycloakctl/runs/` and
`.keycloakctl/run-ids/` intact when preserving a run.

[The closed schema](../../config/keycloakctl/config.schema.json) and the four
examples cover `dev`, `ci`, `readiness`, and `qualification`. Without a config,
`setup` defaults to `dev` (Podman); `ci` defaults to Docker. `--profile`, if
supplied with a config, must match it. The CLI also rejects duplicate JSON keys,
floating-point spellings, non-finite numbers, non-UTF-8 input and files over 8 KiB.
Do not pass secrets in config or argv. Raw configuration values, authorization
flags, and paths are not written to the manifest or echoed in refusals.

Only remote profiles accept `remote`. Its non-secret inputs can be incomplete
at setup. Before live preflight, the config must provide the canonical
Keycloak issuer/App Link origin in `public_origin`, a separate test-RP HTTPS
origin in `rp_public_origin` with a different DNS hostname, a valid configured
Tailscale SSH user and exact expected Tailscale DNS name (`target_dns_name`),
distinct target/proxy Tailscale IPv4 addresses, and `route_attested: true` as an
explicit operator acknowledgement. It is not itself an evidence reference or
proof: the pinned strict baseline separately requires opaque route/ACL evidence
references and a forwarded-header contract hash. Preflight validates those
fields' shape and the config-to-baseline binding, but does not fetch or verify
the referenced material, confirm owner review, or establish its truth. Both
origins use the form
`https://<DNS-host>[:port]` (maximum 267 characters: DNS host at most 253
characters; optional canonical port 1–65535), with no credentials, path, query
or fragment. The default SSH target name is `ben-x260`; `target_host` can
override it. Set `target_dns_name` to the exact expected Tailscale
`Self.DNSName` (without a trailing dot); this is checked separately from the
SSH target alias. The `.invalid` examples are intentionally non-runnable.

Read-only `preflight` is repeatable for local and live profiles. For local
`dev`/`ci` runs, it requires Python 3.11.13, Java 21, Maven, and Git, then validates
the selected local engine before issuing engine commands. Docker `DOCKER_HOST`,
Docker context selection, Podman `CONTAINER_HOST`, and Podman connection selection
are checked from their local settings; a non-local or unresolved endpoint is
rejected before any engine command. The local check validates the engine client
version, daemon/info readback, and image inventory rows with full immutable IDs;
Docker also requires Buildx, and Podman must report `Host.Security.Rootless`
exactly `true`. Probe output is
not printed, no images are built/pulled/run/removed, no Tailscale command is
invoked, and no run state is written. Success prints only `preflight passed`.

## Current local-only `full` behavior

For `dev`, `ci`, `readiness`, and `qualification`, `full` validates the
run-plan, performs local preflight, build, and test, seals the local run-intent,
and stops before `publish` or any other remote mutation. The readiness and
qualification profile names select input scope only; neither executes live
readiness or qualification work. A sealed intent is not owner approval. The new
run-plan and intent schemas declare canonical UTC date-time syntax and
`date-time` format, but Draft 2020-12 treats format as annotation by default; use
a format checker to reject invalid calendar dates. This CLI does so, and checks
chronology at runtime with exact fractional precision.

The older phase-sequencing description below is retained as historical design
context and is superseded by the adopted #73 run-intent contract above.

## Historical remote-phase design reference (superseded by the adopted #73 run-intent contract)

The following remote/live-phase descriptions are retained as design history only. This candidate's `full` command accepts `readiness` and `qualification` for local preparation/build/test, but stops before remote lifecycle or qualification execution with a local-only run-intent receipt. A bounded `publish` command now transfers exact pinned image IDs and writes/readbacks atomic write-once target manifests; this is fake-tested only, not a live transfer. Remote readiness, qualification cases, deploy, configure, and teardown remain deferred.

For live readiness/qualification profiles preflight retains the existing local
`tailscale version` and `podman --version` checks, then uses `tailscale ssh` with the configured target user and host.
Tailscale SSH validates the destination host key against the node key advertised
by Tailscale. The preflight checks exact normalized equality with the configured
Tailscale DNS name and exact configured Tailscale IPv4 address, then requires
`podman info --format json` to
report `Host.Security.Rootless` exactly `true`. It refuses on missing tools,
Tailscale SSH refusal, identity mismatch, failed/malformed Podman readback, or
rootful Podman. This probe has no
`--allow-live` gate and does not change the run manifest; it can be repeated.
The read-only remote commands are limited to `tailscale status --json` and
`podman info --format json`; remote commands are constants, while the target
user/host are validated config fields.

This implements only the bounded local-toolchain/engine subclaim plus the
existing live target-identity/rootless-container subclaims of criterion 6;
criterion 6 remains partial. The local `dev`/`ci` check does not verify target
identity or the planned topology. The current diagnostic route proposal uses
the canonical Keycloak issuer/App Link authority
`https://benx1.tailca8b51.ts.net/realms/<realm>`, a separately served
`/.well-known/assetlinks.json` on `benx1`, and the RP fixture at a distinct
`https://ben-x260.tailca8b51.ts.net/rp` authority. This proposal is pending owner
review before any deployment. `/keycloak` is not a second issuer and remains
private/unconfigured. The exact realm/path allowlist, forwarded-header
contract, ACL, and route attestation remain pending; this command does not
verify that topology or referenced material. The pinned baseline's route/ACL
evidence references and forwarded-header contract hash are shape-validated and
bound to the config, but `route_attested` is only operator acknowledgement, not
proof of truth or owner review. It does not verify proxy Tailscale identity,
fixed-port availability, public DNS/TLS, the App Links document, or configured
origin/proxy-route behavior. Those checks, as well as all deployment and live
qualification activity, remain out of scope for this bounded local check.

## Local build and remaining gated phases

`keycloakctl test` runs the offline Java package tests, verifies nonempty passing
Surefire reports, runs the canonical Python acceptance suite, then compiles the
lifecycle Python sources. It next checks the provider image's Keycloak 26.8.0 /
Java 21 version and runs the RP fixture image entrypoint with container networking
disabled. That smoke starts a loopback listener and checks a fixed rejection
response; it is startup evidence only, not browser or live qualification. The RP image uses the
fixture's hash-locked Python dependencies from the verified wheelhouse, then runs `diff-check`. Every stage must pass before a complete version-2 `test.json` is written. The
receipt records the ordered steps and binds completion to the test inputs, build
receipt, config, and provider image. Each failed stage stops later work and writes
a durable `failure-*.json` step receipt; a failed attempt does not create
`test.json`. Resumed local phases run in a temporary source snapshot made from the
validated manifest and exact caller-selected config/baseline/projection/run-plan
bytes. Changes to the original checkout during the run do not alter those phase
inputs; a fresh source capture/readback check is required before sealing. Existing
build/test receipts are accepted only when their source/config/image fingerprints
match the sealed run; otherwise they are preserved and the invocation is refused.

The PR workflow invokes `./keycloakctl acceptance --profile offline`; this invokes the same bounded local acceptance stages documented above.
Other existing lifecycle capabilities remain unmigrated, so
`scripts/lifecycle.py` stays until their replacement and caller parity are
verified.
- `readiness`: historical proposed phase sequence `setup → preflight → build → test → publish → deploy → configure → verify readiness → teardown`.
  This remote sequence is not the current `full` behavior; `full` stops after
  local intent sealing. Intended readiness evidence was a non-qualifying
  synthetic standard Code + PKCE smoke, with no wallet or Registry work.
The historical sequence for qualification includes preparation through `configure`, then a manual Android evidence checkpoint, `integration-test` for the fixed ten cases, and `verify qualification` against same-run evidence. Those phases are not implemented here: no Android management, optional signup/OID4VP cases or diagnostic evidence can qualify a run, and evidence ingestion remains open.
- Standalone phases take `--run-id`. Read-only `preflight` may be repeated with
  the same run/config at any point and never advances phase state. `teardown`
  refuses unless exact run-owned deployment resources have been independently
  read back; the foundation has no such ownership receipt, so even a completed
  `deploy` marker alone is insufficient and no teardown executes. `promote` is
  independent of readiness/qualification and #66: it requires a reviewed
  `--receipt`, explicit `--destination`, and `--allow-publish`; it remains
  unavailable until receipt and registry promotion safety are implemented.
  `publish` is a host transfer, separate from registry promotion.

`publish`, `deploy`, `configure`, live `integration-test`, `verify readiness`,
`teardown`, and `full` at a live phase require `--allow-live` on that invocation.
`publish` has a bounded write-once manifest implementation but its real transfer
has not been exercised; separate external owner approval is still mandatory.
`promote` instead requires `--allow-publish`. Neither flag is persisted or
substitutes for separately scoped human approval. Readiness, deploy, configure,
qualification, teardown and promotion remain unavailable through this CLI.

Exit `0` means the requested local setup, config validation, read-only preflight,
build, or test phase succeeded. Exit `2` means a refusal, such as bad input,
missing authorization or invalid phase order. Exit `3` means the next phase is
eligible but unavailable. Each `full` invocation runs only its current next step;
read-only preflight returns successfully without advancing the immutable manifest.
Standalone `build --run-id` records verified image IDs and build fingerprints;
verified phase receipts advance the local cursor. Resume rechecks source and
config fingerprints and exact image IDs before accepting existing build and test
records.

Run the public subprocess tests directly with
`python3.11 -m unittest -v scripts.test_keycloakctl`. They use scratch fixtures
and start the executable without inherited runtime credentials. The canonical
Python suite includes this module through `scripts/lifecycle.py python-tests`.
