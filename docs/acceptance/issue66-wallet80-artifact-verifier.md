# Wallet #80 component artifact provenance verifier

**Scope:** offline verification of the exact published Wallet #80 component release artifacts. This is an upstream component-provenance input only; it is not an Issue #66 observation, integrated qualification, or a canonical receipt.

## Invocation

```sh
python3 scripts/keycloakctl_wallet80_artifact.py \
  /path/to/wallet80-release \
  --android-sdk "$ANDROID_HOME"
```

`ANDROID_HOME` may be replaced by `ANDROID_SDK_ROOT`; `--android-sdk` overrides either. The directory must contain exactly the five assets from release `wallet-android-qualification-issue80`:

- `wallet80-component-receipt.json`
- `wallet80-component-receipt.md`
- `wallet-qualification.apk`
- `Pixel_9-results.json`
- `Medium_Phone-results.json`

The verifier performs no network access, writes no files, and prints only a bounded JSON provenance summary. It requires Android SDK `apksigner` 37.0.0 and `apkanalyzer` from `cmdline-tools/latest` to verify the APK signature, package, and version.

## Verification performed

- Require exact filenames, regular non-symlink files, size caps, and the pinned SHA-256 for each release asset. These pins were checked against GitHub release asset metadata for the exact prerelease tag.
- Reject duplicate JSON object members and validate the closed `wallet-component-qualification-receipt-v1` structure, fixed source commit, clean-source/matrix/published-prerelease claims, test totals, approved Android targets, and component-only scope limits.
- Require each released device report to match its corresponding report embedded in the receipt exactly, including source revision, Android image/API metadata, APK identity, and per-target outcomes.
- Require the APK's embedded `assets/qualification-provenance.json` to declare source revision `f560379267526361e2dcb9bfcb0f4ee63e2460e4`, trust-config digest `none`, and `offline: true`.
- Run `apksigner verify` and compare the single v2 signer certificate SHA-256. Run `apkanalyzer apk summary` and compare the actual package and version metadata to the receipt.

The output is explicitly typed `wallet80-component-artifact-provenance-v1` with `integrated_qualification: false`. It does not prove that the release publisher's claims are independently true, reproduce the build, verify source commit contents/tree equivalence, validate a live device observation, or establish the public origin/Asset Links, browser handoff, live TLS, Keycloak, RP, or OIDC outcomes. The pinned GitHub asset digests establish integrity relative to the reviewed release metadata; they are not a publisher signature or a new attestation protocol.

The verifier is deliberately not connected to `integration-test`, the operator-input evidence recorder, an integrated receipt writer, or the aggregation policy. Remaining source identities, run/case correlation, authenticated readbacks, Pixel_9 witness mapping, private evidence custody, and integrated receipt/readback decisions remain unresolved. Issues #66 and #74 stay open; acceptance checkboxes are unchanged.

## Offline tests

`python3 -m unittest scripts.test_keycloakctl_wallet80_artifact` uses synthetic small bundles and mocked Android-tool outputs. It covers successful component-only output, asset digest mismatch, report/receipt disagreement, duplicate JSON keys, APK signer mismatch, tool failure, symlink rejection, embedded provenance mismatch, and CLI serialization. It does not run an emulator or contact a remote service.
