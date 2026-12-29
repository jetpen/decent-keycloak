# Contributing

Thanks for helping improve the experimental decent-keycloak provider. Keep changes focused, explain user-visible and security-relevant behavior, and do not present a local/offline result as live or production qualification.

## Prerequisites

Install the tools below before running `keycloakctl`. Versions are the CLI's current declared/checked values; where the project does not pin a patch version, that is stated explicitly rather than implying a tested version range.

| Tool | Required version | Notes |
|---|---|---|
| CPython | **3.11.13** | Exact version checked by keycloakctl preflight and used by CI. The repository `.mise.toml` selects this version locally. |
| Mise | Installed for local runtime selection; **version not pinned** | Use `mise exec -- <command>` to apply the repository's Python and Java versions, including when shell auto-activation is unavailable. |
| Authlib OIDC validator | **1.9.2** with hash-locked transitive dependencies | Installed from `requirements/issue8-oidc.lock`; used by the OIDC acceptance tests and live token validation. |
| Java build JDK | Any Java 21-compatible JDK | keycloakctl checks the Java major version only; no vendor, patch, or build is pinned. CI installs Java 21. |
| Apache Maven | Installed and on `PATH`; **version not pinned by keycloakctl** | Used for Maven packaging and Surefire. |
| Git | Installed and on `PATH`; **version not pinned by keycloakctl** | Required for source fingerprints, diff checks, and version control. |
| uv | Required when the invoking Python does not expose the locked `jsonschema` **4.26.0**; uv version not pinned | The top-level `keycloakctl` entrypoint uses `uv run` with the hash-locked `requirements/issue8-oidc.lock` for every command other than `acceptance` when that version is unavailable. It adds the repository root as the only `PYTHONPATH` entry and preserves the caller's working directory as the subprocess CWD; it drops all ambient `PYTHONPATH` entries, including empty entries, so neither ambient modules nor the working directory can shadow locked dependencies. The `acceptance` command stays on the invoking pinned interpreter. |
| Podman | Installed, daemon/service available; **version not pinned by keycloakctl** | Default local container engine. Pinned base images must already be present; local build uses `--pull=never`. |
| Docker Engine + Buildx | Installed and available; **versions not pinned by keycloakctl** | Alternative local container path for compatibility image builds; the current PR CI slice does not use Buildx. |
| OpenSSL | Installed; **version not pinned** | Required only for opt-in live profiles. |

The keycloakctl acceptance profile requires Python 3.11.13, Java 21, Maven, Git, the hash-locked OIDC dependency, and a local Podman engine (Docker/Buildx in CI). The canonical Python suite materializes pinned Identity/Registry sources, locked resolver artifacts, and locked PyPI wheels in temporary directories, so dependency acquisition may use the network; it does not contact the Registry. Image builds use network-isolated build steps and the engine's existing base images; a missing base may require acquisition. HTTP 503/unavailable is not a clean Identity miss; treat it as an indeterminate result, not as evidence that the Identity does not exist. The RP fixture image smoke runs its configured entrypoint with network access disabled, starts a loopback listener on an ephemeral port, checks its fixed generic rejection response, and shuts down without issuer access. This is startup evidence only, not browser/Keycloak or live qualification. The binary dependency inventory in [`container/resolver-binary-dependencies.lock.json`](container/resolver-binary-dependencies.lock.json) records each package version, upstream distribution URL, and SHA-256.

## Local development workflow

Work from a clean branch based on the current default branch, and keep each change limited to its requested scope. Before coding, read the relevant source, tests, and acceptance/support docs. For implementation changes, add or update the owning tests; run focused tests while iterating.

Inspect the available keycloakctl commands and the remaining migration inventory without invoking live operations:

```bash
mise exec -- ./keycloakctl --help
mise exec -- ./keycloakctl acceptance --help
mise exec -- ./keycloakctl image-fingerprints --help
```

Run the local offline keycloakctl acceptance profile from the worktree before publishing the PR or treating this slice as verified. PR CI runs the same gates with the `ci` profile:

```bash
mise exec -- ./keycloakctl acceptance --profile offline
```

Read the sanitized, source-bound receipt in `target/keycloakctl/acceptance/` and confirm the executed stages passed; cleanup is recorded as `not_run`. Both profiles retain their built images. The owner runs local preflight, Maven/Surefire, provider registration, canonical Python tests/compile, both local image builds and smokes, and whitespace checks. CI uses the `ci` profile with Docker/Buildx; local development defaults to Podman and uses `offline`. The RP fixture smoke runs its image entrypoint, binds an ephemeral loopback listener, checks a fixed rejection response, and shuts down; it is startup evidence only, not RP browser/Keycloak qualification. Image retention is managed through `mise exec -- ./keycloakctl images cleanup`; this explicit age-based command is the accepted replacement for private immediate per-run cleanup; offline/CI acceptance intentionally retains built images and does not remove them automatically. Remote transfer, readiness, live qualification, teardown of deployed resources, and Registry promotion remain gated; this acceptance profile does not exercise them. Old lifecycle profile/plan/run/promote compatibility and old private remote-host execution were retired, not migrated with exact behavior parity. The owner routes are `mise exec -- ./keycloakctl acceptance`, `mise exec -- ./keycloakctl build|test`, `mise exec -- ./keycloakctl images cleanup|pin|unpin|extend`, `mise exec -- ./keycloakctl promote`, and the run-intent-bound `mise exec -- ./keycloakctl verify readiness` discovery assertion. `scripts/keycloakctl_local_gates.py` internal commands are used only by their owning CLI/tests, not as a separate public acceptance entrypoint. Criterion 2 is recorded complete in the live Issue #74 body based on merged PR #106 and hosted acceptance check 48136817107. Issue #74 remains open; criteria 3 and 5–10 remain unchecked. This candidate does not claim full Issue #74 acceptance.

The canonical runtime image is tagged `localhost/decent-keycloak/provider` and carries the `wallet-provider` role label; its labels include the source revision and canonical lifecycle image-input fingerprints. The documented isolated fault-test builds pass a source revision too. Use the runtime receipt's immutable image ID for consumers. To run a periodic local age sweep, use `mise exec -- ./keycloakctl images cleanup`. The default age is three days and can be configured with `DECENT_IMAGE_RETENTION_DAYS` or `--max-age-days`. The command only considers images carrying all exact repository/component/role labels, never prunes bases or builder caches, checks active containers, and verifies ownership and absence around removal. Protect a consumer image indefinitely with `mise exec -- ./keycloakctl images pin <image-or-id> <name>`; use `mise exec -- ./keycloakctl images extend <image-or-id> <days>` for a bounded expiry, and `mise exec -- ./keycloakctl images unpin <image-or-id> <name>` to release it. See the README's image-lifecycle section for remote policy and GHCR verification limits.

The run-intent-bound `mise exec -- ./keycloakctl wallet-login-qualification --run-id RUN_ID --allow-live` command is the supported wallet qualification owner. Wallet classifier behavior tests live in `scripts/test_keycloakctl_wallet_login.py`, call `scripts.keycloakctl_wallet_login` directly, and run in the canonical keycloakctl Python suite. The old lifecycle profiles/plans/run/promote compatibility and remote-host execution route were retired without exact interface parity. The retained discovery outcome is only the run-intent-bound `mise exec -- ./keycloakctl verify readiness --run-id RUN_ID --config FILE --allow-live` assertion over the operator-provided public origin: up to 40 bounded HTTPS discovery requests, retrying I/O/timeout, malformed-JSON, and non-200 failures every 3 seconds, with a 10-second per-request timeout; redirects and wrong issuers are rejected immediately. It performs no SSH, Podman, proxy, Serve, Funnel, tunnel, or deployment setup and does not qualify the public route. Its fake-adapter tests are offline contract coverage only; no live request was exercised. Image cleanup is explicit and age-based through `mise exec -- ./keycloakctl images cleanup`, accepted in place of private immediate per-run cleanup; keycloakctl acceptance retains built images and records cleanup as `not_run`. The live Issue #74 body records criteria 1, 2, and 4 complete, with criteria 3 and 5–10 unchecked; Issue #74 remains open. Wallet evidence is synthetic-adapter-only and no live wallet qualification has passed. `--allow-live` is the operator's explicit per-invocation authorization to initiate the exact operation bound by the run-intent, target, and profile scope, and must be supplied on each remote-operation invocation; it may trigger Tailscale authentication, which is transport authentication, not another approval gate. The later live lifecycle attempt, recorded in `docs/acceptance/issue-74-offline-migration-map.md`, executed publish with target image-manifest readback, then deploy and configure; readiness failed at RP issuer discovery and teardown was verified absent. This does not establish wallet qualification or Issue #73 Criterion 3 acceptance.

## Documentation and evidence

- Keep the README oriented to new users and the contributor entry path. Put implementation coordination and changing progress in GitHub issues/comments, not in the README.
- Keep detailed test/qualification evidence with its relevant document under `docs/acceptance/`. Bind claims to the source, harness, and image that produced them; distinguish offline fixtures, wrappers, loopback results, and unqualified behavior.
- Never commit credentials, private keys, wallet proofs, raw Identity data, tokens, or unredacted logs/receipts. Use the existing allowlisted/sanitized evidence format.
- Update docs when a command, supported build target, configuration key, lifecycle gate, or qualification status changes. Do not change historical evidence in a way that makes it appear to belong to a newer source/image.
- Respect the pinned Keycloak version and Java 21 major-version compatibility boundary in [`docs/support-policy.md`](docs/support-policy.md). A build pass alone does not extend compatibility.

## Pull requests

Use a focused branch and commit, state the behavior/documentation changed, and list the exact local commands run with their outcomes. Explain limitations and any gates not run. Link the owning issue without closing it unless the complete issue acceptance criteria are verified and closure is explicitly requested. Do not merge or enable auto-merge as part of opening a PR for review.

Before publishing, check the final diff and `git diff --check`; stage only files belonging to the change. Never claim the broader Issue #5 is complete from this documentation or lifecycle slice: its Registry acceptance and remaining remediation criteria are tracked in [Issue #5](https://github.com/jetpen/decent-keycloak/issues/5).
