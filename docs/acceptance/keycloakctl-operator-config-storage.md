# `keycloakctl` operator configuration and durable handoff

## Decision

Use the XDG user directories for operator-maintained inputs that must survive a
checkout, worktree, or `target/` cleanup. Keep each category separate:

| Purpose | Durable location | Contents and handling |
|---|---|---|
| Runtime profile configs | `~/.config/keycloakctl/profiles/` | Non-secret `dev`, `ci`, `readiness`, and `qualification` JSON consumed through the existing explicit `--config FILE` option. V1 is unchanged; v2 adds required `remote.proxy_topology` whenever `remote` is present. Create the directory mode `0700` and files mode `0600`; runtime files may contain sensitive host, route, and access metadata even though secrets are forbidden. |
| #73 environment baseline | `${XDG_DATA_HOME:-$HOME/.local/share}/keycloakctl/baselines/<lowercase-sha256>.json` | Exact baseline bytes are read only from the user-owned mode-`0700` store, through a non-symlink regular owner-owned mode-`0600` file bounded to 64 KiB. The filename digest must match the bytes. This slice reads only; it never creates, approves, or publishes a baseline. |
| #66 case projection | `config/keycloakctl/issue66-case-projection.json` in the checkout | Public, checked-in, source-bound canonical input. The consumer continues exact-byte/hash verification; it is not placed in restricted XDG storage. |
| Realm and OIDC-client config artifacts | `~/.local/share/keycloakctl/restricted-artifacts/` | Existing #74 offline-reader location, overrideable only with `KEYCLOAKCTL_RESTRICTED_ARTIFACT_STORE`; the reader requires an owner-owned mode-`0700` store and regular owner-owned mode-`0600` JSON files and verifies exact-byte hashes. |
| Run state and lifecycle records | Existing `keycloakctl` run/receipt locations | This decision does not relocate or migrate run-intents, reservations, or receipts. Preserve their existing lifecycle and retention contract. |

This is a durable storage convention, not automatic config discovery. Continue to
pass an explicit config path (for example,
`--config "$HOME/.config/keycloakctl/profiles/readiness.json"`) so a command's
inputs remain visible and reviewable. A caller-supplied `--config FILE` remains
supported. Do not add fallback search order or silently select a profile.

## #73 handoff contract

The runtime config is a non-secret input owned by the operator. The #73 baseline
pins the SHA-256 of the exact bytes of the selected profile file and the exact
hash of the source-bound ten-case projection. The baseline itself is a separate,
restricted, versioned artifact; it must not be placed in the profile directory or
rewritten in place. Realm/client artifacts remain separate opaque references in
the existing restricted-artifact store.

For the selected non-operational candidate, retain the draft as
`~/.config/keycloakctl/profiles/issue73-readiness-candidate.json`. It records only
the already selected `ben-x260` target label and shared HTTPS origin. It
intentionally has `route_attested: false` and omits target identity, target and
proxy addresses, and access attestations. It is not a ready runtime profile and
must fail live preflight until those values are freshly verified, owner-reviewed,
and bound by a new baseline revision. Do not overwrite a reviewed profile or
baseline when those inputs change; create a new revision and preserve the prior
bytes for history.

`keycloakctl validate-artifacts` reads the baseline only through the restricted
XDG baseline reader, requiring the exact content-addressed filename, store/file
ownership and modes, bounded no-follow reads, and exact-byte digest match. It
continues to read the checked-in canonical projection as a public input and
verifies its exact bytes/hash. This is path/custody enforcement only: it does not
create, approve, publish, or establish the truth or owner review of a baseline,
and it does not open the distinct realm/client artifact store. It does not prove
case execution, readiness, authorization, or full #73 acceptance.

## Secret and lifecycle rules

- Never store passwords, tokens, private keys, wallet material, raw callbacks,
  transaction URLs, or secret locators in XDG config, baseline, projection,
  receipts, or public evidence. Use the already accepted short-lived secret
  handoff for credentials.
- Keep checked-in `.example.invalid` profiles as safe templates. Do not copy a
  runnable live config into the repository or CI.
- A baseline must pin the exact config bytes supplied to `keycloakctl`; formatting
  changes are new bytes and require a new baseline revision. Do not regenerate or
  normalize a reviewed file at invocation time.
- The candidate profile and the chosen topology are scope only. They do not
  authorize #73 provisioning/public exposure, Android/device work, or a #74
  remote operation. #74 remote invocations still require their own
  run-intent-bound `--allow-live`.
