# Contributing

Thanks for helping improve the experimental decent-keycloak provider. Keep changes focused, explain user-visible and security-relevant behavior, and do not present a local/offline result as live or production qualification.

## Prerequisites

Install the tools below before running `keycloakctl`. Versions are the CLI's current declared/checked values; where the project does not pin a patch version, that is stated explicitly rather than implying a tested version range.

| Tool | Required version | Notes |
|---|---|---|
| CPython | **3.11.13** | Exact version checked by keycloakctl preflight and used by CI. |
| Authlib OIDC validator | **1.9.2** with hash-locked transitive dependencies | Installed from `requirements/issue8-oidc.lock`; used by the OIDC acceptance tests and live token validation. |
| Java build JDK | Any Java 21-compatible JDK | keycloakctl checks the Java major version only; no vendor, patch, or build is pinned. CI installs Java 21. |
| Apache Maven | Installed and on `PATH`; **version not pinned by keycloakctl** | Used for Maven packaging and Surefire. |
| Git | Installed and on `PATH`; **version not pinned by keycloakctl** | Required for source fingerprints, diff checks, and version control. |
| Podman | Installed, daemon/service available; **version not pinned by keycloakctl** | Default local container engine. Pinned base images must already be present; local build uses `--pull=never`. |
| Docker Engine + Buildx | Installed and available; **versions not pinned by keycloakctl** | Alternative local container path for compatibility image builds; the current PR CI slice does not use Buildx. |
| OpenSSL | Installed; **version not pinned** | Required only for opt-in live profiles. |

The keycloakctl acceptance profile requires Python 3.11.13, Java 21, Maven, Git, the hash-locked OIDC dependency, and a local Podman engine (Docker/Buildx in CI). The canonical Python suite materializes pinned Identity/Registry sources, locked resolver artifacts, and locked PyPI wheels in temporary directories, so dependency acquisition may use the network; it does not contact the Registry. Image builds use network-isolated build steps and the engine's existing base images; a missing base may require acquisition. HTTP 503/unavailable is not a clean Identity miss; treat it as an indeterminate result, not as evidence that the Identity does not exist. The RP fixture image smoke runs its configured entrypoint with network access disabled, starts a loopback listener on an ephemeral port, checks its fixed generic rejection response, and shuts down without issuer access. This is startup evidence only, not browser/Keycloak or live qualification. The binary dependency inventory in [`container/resolver-binary-dependencies.lock.json`](container/resolver-binary-dependencies.lock.json) records each package version, upstream distribution URL, and SHA-256.

## Local development workflow

Work from a clean branch based on the current default branch, and keep each change limited to its requested scope. Before coding, read the relevant source, tests, and acceptance/support docs. For implementation changes, add or update the owning tests; run focused tests while iterating.

Inspect the available keycloakctl commands and the remaining migration inventory without invoking live operations:

```bash
./keycloakctl --help
./keycloakctl acceptance --help
./keycloakctl image-fingerprints --help
```

Run the local offline keycloakctl acceptance profile from the worktree before publishing the PR or treating this slice as verified. PR CI runs the same gates with the `ci` profile:

```bash
./keycloakctl acceptance --profile offline
```

Read the sanitized, source-bound receipt in `target/keycloakctl/acceptance/` and confirm the executed acceptance stages passed; cleanup is recorded as `not_run`. Both profiles retain their built images and do not perform cleanup or verify cleanup readback. They run local preflight, Maven/Surefire, provider registration, canonical Python tests/compile, build and smoke both local images, and check whitespace. CI uses the `ci` profile with Docker/Buildx; local development defaults to Podman and uses `offline`. The RP fixture smoke runs its image entrypoint, binds an ephemeral loopback listener, checks a fixed rejection response, and shuts down; it is startup evidence only, not RP browser/Keycloak qualification. Remote transfer, readiness, live qualification, teardown of deployed resources, and Registry promotion remain gated; this acceptance profile does not exercise them. `scripts/lifecycle.py` remains in the repository for legacy compatibility and tests, but keycloakctl no longer imports it for source provenance, image fingerprints, or local acceptance inputs. Do not treat the remaining legacy commands as migrated or invoke a live procedure; the migration map records the open parity work. This receipt is not full Issue #74 acceptance.

The canonical runtime image is tagged `localhost/decent-keycloak/provider` and carries the `wallet-provider` role label; its labels include the source revision and canonical lifecycle image-input fingerprints. The documented isolated fault-test builds pass a source revision too. Use the runtime receipt's immutable image ID for consumers. To run a periodic local age sweep, use `./keycloakctl images cleanup`. The default age is three days and can be configured with `DECENT_IMAGE_RETENTION_DAYS` or `--max-age-days`. The command only considers images carrying all exact repository/component/role labels, never prunes bases or builder caches, checks active containers, and verifies ownership and absence around removal. Protect a consumer image indefinitely with `./keycloakctl images pin <image-or-id> <name>`; use `./keycloakctl images extend <image-or-id> <days>` for a bounded expiry, and `./keycloakctl images unpin <image-or-id> <name>` to release it. See the README's image-lifecycle section for remote policy and GHCR verification limits.

The legacy `scripts/lifecycle.py run wallet-login-qualification` route is retired and fails before lifecycle adapters; use the distinct run-intent-bound `./keycloakctl wallet-login-qualification` command instead. Legacy wallet classifier compatibility helpers delegate to `scripts.keycloakctl_wallet_login`. The legacy `remote-test-host` profile is also retired and refuses before local/remote preflight or lifecycle adapters; use `./keycloakctl verify readiness --run-id RUN_ID --config FILE --allow-live` for the run-intent-bound, read-only OIDC discovery assertion over the operator-preconfigured proxy route. It makes up to 40 requests, retrying I/O/timeout, malformed-JSON, and non-200 failures every 3 seconds, with a 10-second timeout per request. Redirects and issuer mismatches are rejected immediately. Private legacy transfer/deploy/Tailscale Serve/tunnel/teardown implementations remain only for characterization tests; public transfer, target, discovery, lifecycle, and embedded-target entrypoints refuse or return a fixed refusal before network/subprocess access. The lifecycle entry point remains for other unmigrated commands, and this is not full criterion-2 parity. Wallet evidence is synthetic-adapter-only; no live qualification, public readiness request, or publication was exercised. Other lifecycle behavior remains unmigrated or unqualified, as detailed in the [Issue #74 migration map](docs/acceptance/issue-74-offline-migration-map.md). `--allow-live` is the operator's explicit per-invocation authorization to initiate a supported remote action; it may trigger Tailscale authentication, which is transport authentication, not another approval gate. `publish` has a candidate-only transfer adapter and synthetic-boundary tests, but no live transfer/readback has been exercised. The remaining remote lifecycle verbs are unavailable or incomplete because their adapters and verified readbacks are incomplete. Issue #74 remains incomplete.

## Documentation and evidence

- Keep the README oriented to new users and the contributor entry path. Put implementation coordination and changing progress in GitHub issues/comments, not in the README.
- Keep detailed test/qualification evidence with its relevant document under `docs/acceptance/`. Bind claims to the source, harness, and image that produced them; distinguish offline fixtures, wrappers, loopback results, and unqualified behavior.
- Never commit credentials, private keys, wallet proofs, raw Identity data, tokens, or unredacted logs/receipts. Use the existing allowlisted/sanitized evidence format.
- Update docs when a command, supported build target, configuration key, lifecycle gate, or qualification status changes. Do not change historical evidence in a way that makes it appear to belong to a newer source/image.
- Respect the pinned Keycloak version and Java 21 major-version compatibility boundary in [`docs/support-policy.md`](docs/support-policy.md). A build pass alone does not extend compatibility.

## Pull requests

Use a focused branch and commit, state the behavior/documentation changed, and list the exact local commands run with their outcomes. Explain limitations and any gates not run. Link the owning issue without closing it unless the complete issue acceptance criteria are verified and closure is explicitly requested. Do not merge or enable auto-merge as part of opening a PR for review.

Before publishing, check the final diff and `git diff --check`; stage only files belonging to the change. Never claim the broader Issue #5 is complete from this documentation or lifecycle slice: its Registry acceptance and remaining remediation criteria are tracked in [Issue #5](https://github.com/jetpen/decent-keycloak/issues/5).
