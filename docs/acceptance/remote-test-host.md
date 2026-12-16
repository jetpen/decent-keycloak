# Historical remote test-host lifecycle

> **Historical reference only — do not use these notes to operate a target.** The legacy `remote-test-host` execution implementation and public profile have been removed. The current `keycloakctl verify readiness` path additionally performs a synthetic RP login, but is not a migration of the old transfer/deploy/Serve/tunnel/teardown flow. No target-side setup or operation is authorized or performed by this document.

The former `remote-test-host` profile was documented as a tailnet-only integration flow. Its source combined the normal local build/test/image-smoke lifecycle with image transfer over Tailscale SSH, temporary Keycloak startup, and HTTPS master-realm OIDC discovery/issuer checks. It did not qualify browser, Android, wallet, or production behavior. This description is historical, not an invocation guide or evidence that a run succeeded.

## Historical configuration and prerequisites (not current instructions)

The former default target was `ben-x260.tailca8b51.ts.net` as user `ben`. The legacy flow accepted `REMOTE_TEST_HOST` and `REMOTE_TEST_USER` overrides and required the configured host to match the target's Tailscale self DNS name. Its local requirements were rootless Podman and Tailscale SSH; the target-side requirements were Tailscale SSH access, rootless Podman, Python 3.10+, and an unused loopback port 8080.

The old procedure called for checking the target's Tailscale status and SSH policy. Its one-time setup notes included enabling Tailscale SSH/operator access and tailnet HTTPS certificates, which could publish names in public certificate-transparency logs. Those actions are recorded only as historical context; this document does not authorize or recommend performing them.

The legacy preflight expected an unused Serve configuration and free port 8080. Its helper was designed to configure a single tailnet-only Serve route, then remove it during teardown. It did not use Funnel. These are source/documentation claims about the former implementation, not current verified behavior.

## Migration status

This procedure is historical legacy documentation. The former `remote-test-host` CLI profile and its helper module were removed. The separate `./keycloakctl verify readiness --run-id RUN_ID --config FILE --allow-live` route validates the same-run run-intent/config binding, verifies the configured public Keycloak issuer, creates a one-shot synthetic user through the existing bootstrap-admin secret mount, and exercises the public RP Code + PKCE callback/token/JWKS flow. It writes sanitized readiness-only evidence after exact discovery and Asset Links checks, representative admin/master/management and non-exact Asset Links denial probes, and the synthetic login flow pass; the record is not qualification evidence. This candidate path has offline tests only; no live readiness operation was run. It does not set up or inspect SSH, Podman, proxy, Serve, Funnel, tunnels, containers, or teardown. No target-side operation is authorized or performed by this document.

The legacy design did not enable Tailscale Funnel, publish a registry image, or expose Keycloak directly on a network interface. The old source bound Keycloak to `127.0.0.1:8080` and used Tailscale Serve for a private tailnet HTTPS route. Its bootstrap password handling was designed to use a private process environment rather than a command argument, local lifecycle variable, log, or receipt. This summary does not qualify that behavior.

## Historical image and cleanup design (not current instructions)

The former source streamed an image archive from local Podman to target Podman over Tailscale SSH and inspected it by immutable image ID. Those source implementations have been removed; the description above is historical only, not retained callable code, current behavior, or an authorized cleanup procedure.

Legacy receipts used `target/lifecycle/evidence/`. They are not evidence of current keycloakctl contract compliance. No failed or partial remote run should be resumed from this historical procedure.
