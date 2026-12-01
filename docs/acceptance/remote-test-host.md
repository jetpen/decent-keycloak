# Historical remote test-host lifecycle

> **Historical reference only — do not use these notes to operate a target.** The legacy `remote-test-host` flow has not been migrated to the current keycloakctl contract. No target-side setup or operation is authorized or performed by this document. Any future remote use must go through an implementation that enforces the current Issue #74 contract and requires fresh exact-scope authorization.

The former `remote-test-host` profile was documented as a tailnet-only integration flow. Its source combined the normal local build/test/image-smoke lifecycle with image transfer over Tailscale SSH, temporary Keycloak startup, and HTTPS master-realm OIDC discovery/issuer checks. It did not qualify browser, Android, wallet, or production behavior. This description is historical, not an invocation guide or evidence that a run succeeded.

## Historical configuration and prerequisites (not current instructions)

The former default target was `ben-x260.tailca8b51.ts.net` as user `ben`. The legacy flow accepted `REMOTE_TEST_HOST` and `REMOTE_TEST_USER` overrides and required the configured host to match the target's Tailscale self DNS name. Its local requirements were rootless Podman and Tailscale SSH; the target-side requirements were Tailscale SSH access, rootless Podman, Python 3.10+, and an unused loopback port 8080.

The old procedure called for checking the target's Tailscale status and SSH policy. Its one-time setup notes included enabling Tailscale SSH/operator access and tailnet HTTPS certificates, which could publish names in public certificate-transparency logs. Those actions are recorded only as historical context; this document does not authorize or recommend performing them.

The legacy preflight expected an unused Serve configuration and free port 8080. Its helper was designed to configure a single tailnet-only Serve route, then remove it during teardown. It did not use Funnel. These are source/documentation claims about the former implementation, not current verified behavior.

## Migration status

This procedure is historical legacy documentation. The `remote-test-host` flow has not been migrated to the current keycloakctl contract and must not be invoked; `scripts/lifecycle.py` is retained only until command/caller parity is demonstrated. In particular, the command formerly shown here did not bind to the adopted #73 baseline/run-intent/approval contract. No target-side operation is authorized or performed by this document. Future remote operations would require an implementation that enforces the current Issue #74 contract and fresh, exact-scope authorization.

The legacy design did not enable Tailscale Funnel, publish a registry image, or expose Keycloak directly on a network interface. The old source bound Keycloak to `127.0.0.1:8080` and used Tailscale Serve for a private tailnet HTTPS route. Its bootstrap password handling was designed to use a private process environment rather than a command argument, local lifecycle variable, log, or receipt. This summary does not qualify that behavior.

## Historical image and cleanup design (not current instructions)

The old source streamed an image archive from local Podman to target Podman over Tailscale SSH and inspected it by immutable image ID. It used run-scoped aliases rather than retagging or removing `decent-keycloak:latest`, and associated container identity/labels/image ID with a lifecycle run ID. The teardown code was designed to verify and remove only resources matching those values, then read back absence. These are descriptions of retained legacy code, not current verified behavior or an authorized cleanup procedure.

Legacy receipts used `target/lifecycle/evidence/`. They are not evidence of current keycloakctl contract compliance. No failed or partial remote run should be resumed from this historical procedure.
