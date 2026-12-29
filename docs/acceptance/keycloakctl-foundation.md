# `keycloakctl` offline foundation

> **Historical foundation reference, not the current Issue #74 CLI contract.** The readiness/qualification examples and phase-sequencing descriptions below document an earlier mixed-scope design. `full` remains a local-only orchestration path: it performs preparation/build/test and seals a local run-intent, but does not invoke live lifecycle or qualification. Separate `deploy`, `configure`, and `teardown` commands are now wired behind per-invocation `--allow-live` and have fake-adapter coverage. A later live run completed preflight, publish, deploy, and configure; readiness failed at RP issuer discovery (HTTP 400, sanitized `issuer-discovery-fetch-failed`), and teardown verified run-owned resource absence. No readiness-pass record was produced, and this run did not exercise the post-readiness Serve readback after a successful RP login. See [the current offline/local migration map](issue-74-offline-migration-map.md) for the run-bound status and remaining gates.

**This candidate is a review checkpoint for Issue #74, not completion of
that issue.** It adds the local setup/build/test path and production deploy,
configure, teardown, and synthetic-readiness-login paths. Offline tests cover
the one-shot in-memory credential helper, public Code + PKCE RP journey, and
sanitized readiness-only record. Live target/proxy/network/App Links preflight
evidence, live readiness/denial observations, qualification execution, and
required owner-held artifacts remain outstanding. Fake-adapter/local tests do
not qualify those gates. Issue #74 must remain open until its acceptance
criteria are verified and the issue is explicitly closed.

Run `mise exec -- ./keycloakctl --help` with Python 3.11.13. The repository `.mise.toml`
pins CPython 3.11.13 and Java 21 for local acceptance. After trusting/installing
the declared tools once (`mise trust`; `mise install`), run commands through
`mise exec --` so both the CLI and its child processes use the repository-selected
toolchain. The launcher finds its repository from
its own location, including when invoked outside the checkout. Explicit `--config`
paths are relative to the caller. The legacy `scripts/lifecycle.py` entrypoint and its obsolete compatibility/private-runner suites have been retired after migration of active callers, tests, docs, and CI. Retired legacy interfaces include old profiles, plans, run/promote compatibility, and old remote-host execution. Private immediate per-run image cleanup is superseded by the explicit operator-invoked, age-based `mise exec -- ./keycloakctl images cleanup` command; acceptance profiles retain built images and do not remove them automatically. `acceptance` owns the ordered Maven package, Surefire validation, provider-service-registration, Python-test, Python-compile, image build/smoke, and diff-check stages used locally and by PR CI. Use `mise exec -- ./keycloakctl acceptance --profile offline` locally; PR CI invokes `./keycloakctl acceptance --profile ci` with Python and Java supplied by its setup actions. The internal `scripts.keycloakctl_local_gates` commands remain available only to their owning CLI/tests. The live Issue #74 body records criteria 1, 2, and 4 complete based on previously accepted evidence; criteria 3 and 5–10 remain open. Issue #74 remains open because other criteria lack evidence. Acceptance writes a keycloakctl-owned durable receipt.

The `acceptance --profile offline` command is the local entry point; PR CI uses `acceptance --profile ci`. Both profiles perform local preflight, Maven/Surefire and canonical Python checks, provider registration, both local image builds and smokes, diff-check, and sanitized source-bound receipt writing. They retain the built local images and record cleanup as `not_run`; image retention cleanup is a separate explicit `mise exec -- ./keycloakctl images cleanup` action. The RP fixture smoke runs the configured image entrypoint, starts a loopback listener on an ephemeral port, checks a fixed rejection response, and shuts down without issuer access. This is startup evidence, not an RP server/browser flow or qualification. The PR workflow invokes `./keycloakctl acceptance --profile ci`. Resolver provenance receipts and live/remote phases remain open; this does not complete Issue #74.

## Local commands

```sh
mise exec -- ./keycloakctl validate-config --config config/keycloakctl/readiness.json
dev_id=$(mise exec -- ./keycloakctl setup --profile dev --config config/keycloakctl/dev.json)
# Run the currently migrated local acceptance stages through keycloakctl.
mise exec -- ./keycloakctl acceptance --profile offline
# The canonical CI caller uses the same named profile through keycloakctl.
mise exec -- ./keycloakctl setup --run-id "$dev_id"
# Fetches locked prerequisites on the host; `--network=none` disables build-step networking, not base-image acquisition.
mise exec -- ./keycloakctl build --run-id "$dev_id" --config config/keycloakctl/dev.json
mise exec -- ./keycloakctl test --run-id "$dev_id" --config config/keycloakctl/dev.json
# Set this to the lowercase SHA-256 of the exact owner-supplied baseline bytes.
: "${BASELINE_SHA256:?set to the exact baseline-byte SHA-256}"
BASELINE_FILE="${XDG_DATA_HOME:-$HOME/.local/share}/keycloakctl/baselines/${BASELINE_SHA256}.json"
# The ten-case projection is the public checked-in canonical source-bound artifact.
PROJECTION_FILE="config/keycloakctl/issue66-case-projection.json"
: "${RUN_PLAN_FILE:?set to the restricted per-run plan JSON}"
mise exec -- ./keycloakctl full --profile dev --new-run --config config/keycloakctl/dev.json --baseline "$BASELINE_FILE" --projection "$PROJECTION_FILE" --run-plan "$RUN_PLAN_FILE"
# Set full_id to the ID printed by full --new-run.
mise exec -- ./keycloakctl full --profile dev --run-id "$full_id" --config config/keycloakctl/dev.json --baseline "$BASELINE_FILE" --projection "$PROJECTION_FILE" --run-plan "$RUN_PLAN_FILE"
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
`target_host` remains an SSH alias. Version 1 retains its original contract and
has no `proxy_topology`; its target and proxy Tailscale IPs must differ at live
preflight. Version 2 requires `remote.proxy_topology` whenever `remote` is
present. The standalone JSON Schema validates that field's presence and enum;
`keycloakctl` validation and live preflight enforce address consistency:
`same-host` requires equal IPs, while `separate-host` requires distinct IPs.
Equality identifies only the same Tailscale node; it says nothing about proxy
process identity, isolation, ACLs, routing, forwarded headers, or TLS.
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
examples cover `dev`, `ci`, `readiness`, and `qualification`. `dev` and `ci`
remain version 1 local profiles. The live examples use runtime-config version 4,
preserve the explicit `same-host` topology with synthetic equal Tailscale IPs,
bind separate service (`:8443`) and Asset Links (standard HTTPS 443) origins,
and declare the persistent host-owned Tailscale Serve dependency for Asset Links.
They remain unready: their `.invalid` origins and `route_attested: false` are
intentional. Runtime-config v3 retains its prior split-origin/Caddy contract;
v4 is bound to environment-baseline v4 and does not reinterpret v3 records. Without a config,
`setup` defaults to `dev` (Podman); `ci` defaults to Docker. `--profile`, if
supplied with a config, must match it. The CLI also rejects duplicate JSON keys,
floating-point spellings, non-finite numbers, non-UTF-8 input and files over 8 KiB.
Do not pass secrets in config or argv. Raw configuration values, authorization
flags, and paths are not written to the manifest or echoed in refusals.

Only `readiness` and `qualification` accept `remote`; inputs may be incomplete
at setup. When both `public_origin` and `rp_public_origin` are supplied, the CLI
requires the same bare `https://<DNS-host>[:port]` in both fields. If a port is
written (1–65535), use the same explicit port everywhere; omitting it is not
equivalent to spelling `:443` in this declaration. Userinfo, paths, queries,
and fragments are not accepted. In the [canonical #73/#74 baseline schema](../../config/keycloakctl/issue74-artifact.schema.json),
the CLI ignores one optional legacy trailing slash in `route.public_origin`
for comparison only. `route.rp_public_origin` and both runtime fields must
be bare. `validate-artifacts`, `full`, and preflight share the baseline/config
binding check: both baseline fields and any supplied runtime route origins
must match, in addition to the exact-byte SHA-256 bindings. The standalone
schemas validate the fields' individual syntax; the CLI enforces equality.
Neither comparison nor validation rewrites inputs or prior records. A changed
bound config requires a new reviewed baseline revision, and changed bound
config or source requires a new run-intent. Each remote invocation separately
requires `--allow-live` authorization to initiate its bound action.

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

## Versioned HTTPS origins (Issue #74 input contract)

Runtime-config v1 and v2 preserve their existing shared-origin contracts. Version 3
retains `public_origin` and `rp_public_origin` (required to match exactly), adds
`assetlinks_origin` on the exact same hostname with no explicit port, and requires
`assetlinks_sha256`, the lowercase SHA-256 of the exact expected
`/.well-known/assetlinks.json` response bytes. The CLI never infers, strips, or
normalizes ports. The Asset Links origin therefore denotes standard HTTPS port
443 separately from the service listener. The digest is part of the exact
runtime-config bytes bound by the baseline; the example digest is a placeholder
and must be replaced with the reviewed expected file digest.

For the adopted split-origin design, the run-scoped Keycloak realm is served
directly under `/realms/`, the RP under `/rp/` with callback `/rp/callback`, and
`/.well-known/assetlinks.json` is served at the association origin root. V3
read-only preflight performs a certificate- and hostname-validated TLS handshake
on the service origin without requesting a Keycloak route, and fetches the exact
Asset Links route without following redirects; the response must match
`assetlinks_sha256` byte-for-byte by SHA-256. Both v3 probes connect directly to
`remote.proxy_ip`, which must be a canonical Tailscale IPv4 present in the target's
current `tailscale status --json` Self/Peer view; same-host mode binds it to the
target IP, while separate-host mode requires a listed peer. The configured
origin hostname remains the TLS SNI/certificate identity and HTTP Host value, but
v3 probes do not resolve that hostname or consult environment proxy settings.
This pins network traffic to the reviewed tailnet proxy address without
weakening hostname verification. After configuration,
`verify readiness` checks discovery at the exact run realm
`<service-origin>/realms/r-<run-id>/.well-known/openid-configuration`, then
exercises the RP `/rp/login` to `/rp/callback` Code + PKCE flow. The Master realm
is not a public route. These checks do not inspect proxy internals or establish
Android domain verification. A valid config is not operational authorization or
readiness evidence.

## Owner-attested environment inputs

Treat an existing owner attestation for an environment input as current until
concrete contradictory evidence, a known configuration change, or an explicit
expiry/freshness rule indicates drift. Do not request routine re-attestation
solely because time has passed. Refresh only the affected value after a failed
access/test, observed configuration drift, an owner-reported change, or an
applicable explicit expiry.

Preserve exact owner responses in restricted durable storage outside the
repository. Public docs and tracker updates may carry sanitized status only.
Label owner-reported values separately from independent readback; do not
upgrade them to independently verified facts. Attestations do not establish
readiness or authorize operations.

## Legacy shared-origin live contract (Issue #74 input contract)

The remaining shared-origin instructions in this section apply only to legacy
runtime-config v1/v2; they do not override the adopted v3 split-origin routes.
For v1/v2 live profiles, preflight requires both runtime origin fields, a baseline
and projection, a valid configured Tailscale SSH user, the exact expected
Tailscale `Self.DNSName` (`target_dns_name`, no trailing dot), topology-consistent
target/proxy Tailscale IPv4 addresses (version 1 requires distinct IPs; version 2
uses its required `proxy_topology` equality rule), and `route_attested: true`.
`target_host`
is an SSH alias (default `ben-x260`), not the expected node identity. The
`.invalid` examples are intentionally non-runnable, even with an explicit port.
Version 2 may omit `remote` before preflight; if present, it requires
`proxy_topology`. All existing target/origin/route inputs remain mandatory for
live preflight. `route_attested` remains an acknowledgement only and cannot prove
the route, proxy internals, isolation, ACLs, forwarded headers, or TLS. The
baseline separately requires opaque route/ACL evidence references and a
forwarded-header contract hash; those references are not verified by this field.

The CLI binds the selected origin to the sealed run configuration; standalone
`verify readiness` additionally checks exact public discovery and runs a
synthetic username/password Code + PKCE login through the RP fixture. Public
admin and management denial remain `inconclusive`: the accepted route/status
policy has not been adopted, so the command does not guess. It does not verify
the route's full behavior or App Links response.

The operator supplies valid TLS for the private tailnet HTTPS origins and
preconfigures a proxy that routes privately over the tailnet to `ben-x260` by
default. Public DNS, public-network reachability, and Funnel are deferred to #116
and are not current development/testing/acceptance requirements. The fixed
backend listeners are `TAILSCALE_IP:18080` (Keycloak) and `TAILSCALE_IP:18081` (RP),
with one active run at a time. Host firewall/proxy ACLs must allow only the
attested proxy tailnet source to reach those listeners. The operator signs off
on the route, ACLs, and forwarded-header contract in the reviewed non-secret
manifest. The remote preflight takes a bounded, read-only `ss -H -ltn` snapshot
and rejects listeners on the target Tailscale IP or a wildcard address for
ports 18080/18081. This is only a current conflict check: it does not reserve
the ports, inspect proxy internals, or verify ACL/route behavior.

For a declared `ORIGIN`, the intended route contract is:

- Keycloak's public context is `/keycloak`. The disposable realm issuer is
  `ORIGIN/keycloak/realms/<realm>`, with OIDC discovery at
  `ORIGIN/keycloak/realms/<realm>/.well-known/openid-configuration`.
  The required realm frontend/OIDC endpoints and static assets under
  `/keycloak/resources/` use the same origin and Keycloak context.
- The test RP is under `/rp`, with the exact registered callback
  `ORIGIN/rp/callback`.
- Wallet association is at `ORIGIN/.well-known/assetlinks.json` at the origin
  root, not under `/keycloak` or `/rp`. The live contract requires serving it
  without a redirect and matching the approved Wallet package and signer.

The pinned [Keycloak 26.8.0 reverse-proxy guide](https://github.com/keycloak/keycloak/blob/26.8.0/docs/guides/server/reverseproxy.adoc#L280-L362)
documents prefixing the frontend paths and matching the public context with
`http-relative-path` or equivalent hostname/proxy context configuration. Its
RFC 8414 note about mapping an unprefixed metadata path is not a blanket
`/.well-known/` route for this topology. `verify readiness` checks the
configured public Keycloak discovery issuer, creates a run-scoped synthetic
username/password through the existing bootstrap-admin mount, and performs the
public RP Code + PKCE callback/token/JWKS session flow. It does not configure or
inspect proxy allowlists, Serve, tunnels, or routing internals. Public admin and
management denial are recorded as inconclusive until an owner-approved
route/status policy exists; they are not treated as passed. Keep
`/keycloak/admin/`, `/keycloak/realms/master/`, admin UI/API, and management
listeners (including health/metrics) private; do not expose a catch-all
`/keycloak` backend or broaden routes to get a check to pass.

Before loading live-profile preflight config or invoking any probe, the CLI
requires `--allow-live` on that invocation. Supplying it is explicit
authorization to initiate the bound remote operation, including read-only
preflight; it may start `tailscale ssh` and trigger Tailscale authentication.
Tailscale authentication establishes transport identity and target access, not
additional approval. After local artifact checks, the current preflight adapter
checks local `tailscale version` and `podman --version`, then uses read-only
`tailscale ssh` for `tailscale status --json` and `podman info --format json`.
It binds the observed node ID, DNS name, and IP to the checked target and
requires rootless Podman. Preflight success is partial and does not advance
phase state; preflight adapter checks were exercised with fakes only.

The separate `verify readiness` command verifies the operator-provided
`public_origin` at `/keycloak/realms/master/.well-known/openid-configuration`,
then runs the run-scoped synthetic Code + PKCE login through the public RP
callback using the existing bootstrap-admin secret mount. The real RP fixture
validates the callback, token, and JWKS before reporting an authenticated
session; plaintext credentials are generated and kept only in the one-shot
helper's memory. Offline tests cover the helper and public CLI dispatch with
faked external Keycloak/transport boundaries. No actual public endpoint was
contacted and no live readiness was established. The sanitized readiness record
is explicitly non-qualifying; public admin/management denial are inconclusive
because their accepted paths/statuses are not adopted. The command does not
advance phase state. The fixed-port listener check is fake-tested only: it
rejects current target-IP/wildcard listeners on 18080/18081, but does not
reserve ports or establish live target state.
Criterion 6 still lacks observation of the operator-configured proxy and
ACLs/forwarded headers, proxy-side Tailscale identity, public DNS/TLS and
effective routing, policy-approved admin/management denial, and the actual App
Links response. No live #66 case is evidenced.

## Current local-only `full` behavior

For `dev`, `ci`, `readiness`, and `qualification`, `full` validates the
run-plan, performs local preflight, build, and test, seals the local run-intent,
and stops before `publish` or any other remote operation. The readiness and
qualification profile names select input scope only; `full` does not execute
readiness or qualification work. A separate `verify readiness` invocation
performs the run-intent-bound discovery check and synthetic RP login described
above; it writes only a sanitized readiness-only record and returns
inconclusive until public admin/management denial policy is adopted.
Qualification verification remains unavailable. The sealed intent constrains
operation scope; the per-invocation `--allow-live` flag separately authorizes
initiation and is not persisted. The new run-plan and intent schemas declare
canonical UTC date-time syntax and `date-time` format, but Draft 2020-12 treats format as annotation by default; use
a format checker to reject invalid calendar dates. This CLI does so, and checks
chronology at runtime with exact fractional precision.

The standalone `mise exec -- ./keycloakctl wallet-login-qualification --run-id RUN_ID --allow-live` capability is separate from `full` and the fixed ten-case #66 qualification profile. It requires a persisted, write-once `wallet-login-run-intent.json` whose closed scope binds the exact 13 gates, operation, local-Podman target, config, same-run build/test receipts, immutable provider image and source fingerprints. Qualification verifies this record before Podman endpoint/image inspection or live-adapter access, then writes version-4 attempt/receipt records with the intent hash. Fake-adapter public-dispatch tests cover success and missing/invalid-scope refusals; these prove offline contract handling only, not live qualification. Promotion preserves version-3 receipt support and accepts version-4 wallet receipts only when the receipt hash matches the persisted canonical run-intent and the overlapping run/build/test/image/source bindings validate. The former `scripts/lifecycle.py run wallet-login-qualification` entrypoint was retired; use the run-intent-bound keycloakctl command. No live wallet qualification or publication was performed; this offline evidence does not establish live wallet outcomes.

The older phase-sequencing description below is retained as historical design
context and is superseded by the adopted #73 run-intent contract above.

## Historical remote-phase design reference (superseded by the adopted #73 run-intent contract)

This historical design note originally described `full` as stopping before remote
lifecycle work and marked deploy/configure/teardown incomplete. Current status is
that `full` still stops before live readiness and qualification, while the
individual deploy/configure/teardown commands are implemented and covered only
by offline fake-adapter tests. The standalone readiness discovery assertion
remains a bounded increment, and the missing approval-status reader is not a
blocker under the current `--allow-live` authorization contract.

The Issue #74 owner-accepted bootstrap-secret handoff has a standalone,
hermetically tested model in `scripts/keycloakctl_bootstrap_secret.py`; the
production deploy path does not call that module. Instead,
`TailscalePodmanAdapter.bootstrap_admin()` implements the target-side handoff
inside `scripts/issue74_remote_adapter.py`: after fresh absence/ownership checks
it generates a run-scoped secret on the target and sends its bytes to Podman
create via stdin. The integrated one-shot helper uses the pinned Keycloak image,
a run-scoped bootstrap client ID, and a read-only mode-0400 secret mount; the
secret environment variable is scoped to that consumer only. Deploy starts the
run-owned Keycloak container, then reads back the exact temporary admin account
before starting the RP container. The secret remains after success and failure;
journal-based teardown
must verify exact temporary-admin absence before removing it and private files.
The Admin REST configure/teardown helper and target adapter have fake-only
coverage; no real target Podman command or remote readback was run. The adapter
uses Podman's documented `secret exists` status and default `secret inspect`
JSON array with `Spec.Name`/`Spec.Labels`, failing closed for unavailable or
malformed results. Readiness now generates a synthetic login user/password
inside the one-shot helper, uses the existing bootstrap-admin secret mount to
set the password, and drives the real RP Code + PKCE callback/token/JWKS flow.
This is offline-tested candidate wiring only; live readiness and denial checks
remain unproven.

The earlier #86 diagnostic proposal used an unprefixed Keycloak realm issuer
and root App Links on one host and `/rp` on a different host. That split-host
proposal and the older ungated-preflight description are historical only;
they do not govern Issue #74 inputs or authorize operation. See the versioned-origin
contract and current preflight gates above.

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

The PR workflow invokes `./keycloakctl acceptance --profile ci`; it runs the same bounded local acceptance stages documented above. Legacy lifecycle profiles/plans/run/promote compatibility and the legacy entrypoint are retired. Private immediate per-run image cleanup is superseded by explicit operator-invoked age-based `mise exec -- ./keycloakctl images cleanup`; acceptance profiles retain images and do not clean them automatically. The legacy remote-host execution route is retired; the distinct schema-v5 `deploy` command is now wired to a bounded Tailscale SSH/rootless Podman adapter for run-owned Keycloak and RP containers. It remains separate from `full`, which stops after local intent sealing. Offline fake-adapter coverage does not establish live readiness, qualification, or teardown.
- `readiness`: historical proposed phase sequence `setup → preflight → build → test → publish → deploy → configure → verify readiness → teardown`.
  This remote sequence is not the current `full` behavior; `full` stops after
  local intent sealing. Intended readiness evidence was a non-qualifying
  synthetic standard Code + PKCE smoke, with no wallet or Registry work.
The historical sequence for qualification includes preparation through `configure`, then a manual Android evidence checkpoint, `integration-test` for the fixed ten cases, and `verify qualification` against same-run evidence. `configure` is implemented with fake-adapter coverage only. Android management, optional signup/OID4VP cases, diagnostic evidence, fixed ten-case execution, and evidence ingestion remain unavailable.
- Standalone phases take `--run-id`. Read-only `preflight` may be repeated with
  the same run/config at any point and never advances phase state. `teardown`
  preflights ownership from the durable attempt journal, removes only exact
  run-owned resources, and verifies exact absence before removing the bootstrap
  secret/private files after the temporary admin is confirmed gone. This path
  has fake-adapter coverage only; no live resource/readback or teardown has
  been performed. A completed `deploy` marker alone is insufficient. `promote` is
  independent of readiness/qualification and #66: it accepts successful v3
  receipts and v4 wallet-login receipts only after securely reading the private
  canonical run-intent and matching its digest plus run/build/test/image/source
  bindings. It requires explicit `--allow-publish`, verifies local-target/runtime-profile and test-source bindings,
  retained-image and source/artifact provenance, then checks registry manifest/config readback before reporting an immutable reference.
  Offline fake-adapter tests cover public dispatch and refusal paths; no registry
  publication was performed. The destination
  precheck is not an atomic no-overwrite guarantee. `publish` is a host transfer,
  separate from registry promotion.

Live-profile `preflight`, `publish`, `deploy`, `configure`, live
`integration-test`, `verify readiness|qualification`, and `teardown` require
`--allow-live` on that invocation. The flag is explicit authorization to
initiate the bound remote operation and may trigger Tailscale authentication;
Tailscale identity verification is transport authentication, not a separate
approval gate. Optional legacy approval-reference/hash flags are not required
and do not authorize actions. `full` locally validates inputs, runs local
preflight/build/test, seals the local intent, and stops; it does not invoke the
standalone remote read-only preflight probe. The standalone `preflight`
command for readiness/qualification may perform those probes only with its own
per-invocation `--allow-live`. `full` has no live phase.
`publish` remains an offline candidate implementation only: it validates the sealed same-run intent/build/test records, checks the local Tailscale peer inventory for the sealed node ID, DNS name, and IP before starting `podman save`, connects to that bound IP, and records durable per-image attempt state plus exact write-once target-manifest readback. The remote helper independently compares its Tailscale `Self.ID`, DNS name, and Tailscale IP to the sealed target before Podman loads each image; the write-once manifest readback binds those same fields. The current run `c4ac1186914a4307a68a020ee73775ab` additionally exercised this path live: preflight, publish, deploy, and configure completed, but readiness failed and teardown later verified absence. This does not imply qualification. Unresolved attempts block replay. `deploy` now reads its schema-v5 run-intent-bound target/image IDs, writes and reads back the local plan, then invokes the bounded Tailscale SSH/rootless Podman adapter. It verifies the target identity, checks pinned images are already present (never pulls), creates only run-owned resources on the target's sealed IP and fixed ports, reads container/network state back before start, and writes a local compare-and-swap attempt journal. Offline tests cover the production CLI/helper path with fake Tailscale/Podman tools. Current run `c4ac1186914a4307a68a020ee73775ab` also completed live deploy and configure, but readiness failed, and teardown verified absence. This run did not complete integration testing or qualification. Production configure stages bound realm/client artifacts and creates a temporary master-realm verifier service account with only `view-clients`/`view-users`, then reads the exact role mapping back before the realm write. The separate `verify readiness` operation uses that existing bootstrap-admin secret mount for one-shot in-memory synthetic credentials and exercises the RP callback/token/JWKS flow; the fake-backed production dispatch writes readiness-only inconclusive evidence because admin/management denial policy is unspecified. Journal-based teardown is fake-adapter tested for exact ownership/removal readback; that statement describes the earlier snapshot. The current live run reached configure, readiness failed with an allowlisted issuer-discovery-fetch-failed category, and teardown later verified run-owned absence. It produced no readiness pass. The v8 lifecycle now performs post-preflight Tailscale Serve readbacks after configure, after successful readiness login, and after teardown, as required by #123. These checkpoints are covered by offline fake-adapter regressions; they were not all exercised by the prior live run, and the RP-login failure does not establish a Serve-related cause. Integration testing and qualification verification remain unavailable. Remote execution is limited to the run-bound preflight, publish, deploy, configure, failed readiness attempt, and verified teardown for `c4ac1186914a4307a68a020ee73775ab`; no integration-test or qualification operation ran.

For schema-v8 deploys, the RP fixture starts in `--serve` mode with the
run-specific issuer and client. It binds port 8081 only on its assigned RFC1918
address on the owned private Podman network, with no host port published. Caddy’s
existing callback-only route is unchanged.

On a Keycloak, relying-party, or Caddy startup failure, `deploy` attempts to preserve
`target/keycloakctl/runs/<run-id>/startup-failure.json` before returning the
failure. The private, write-once receipt binds the failure to the sealed intent,
deploy plan, and exact journal-owned container ID. It separates the last valid
synchronized Podman poll and the decision-time inspect (when used) from the
immediate failure probes: an inspect fallback, PID 1 visibility through
`podman top`, exact-container events between the start request and failure, and
fixed startup-log signatures. These probes are not an atomic snapshot. A `null`
observation means unavailable, including when the SSH request returns no
snapshot; an empty list means a successful read found no allowlisted matches.
Raw logs, event attributes, process lists, and credentials are never written.
Teardown leaves the receipt intact; it is neither a deploy success nor proof of
the cause of a reported exit.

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
Python suite includes this module in `mise exec -- ./keycloakctl acceptance --profile offline`.
