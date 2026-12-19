# Issue #73 Criterion 3: offline acceptance checkpoint

This is a historical record of one passing offline run on an unmerged candidate, not acceptance of Criterion 3. The candidate's implementation is not part of this checkpoint.

| Field | Recorded value |
| --- | --- |
| Command | `mise exec -- ./keycloakctl acceptance --profile offline` |
| Run ID | `2b01b7081b774901b152c1157368b876` |
| Receipt status | `complete` |
| Source revision | `69f7718594be4429a8af69cc1a776dadc9910124` |
| Worktree | Dirty, with one untracked input |
| Worktree diff SHA-256 | `6728e0e72c79a839e20b3849267a8f2487e3981a5553a1b098f5a2b8aa39a3fc` |
| Image-source SHA-256 | `7287ab3c9bf01b5c904cfe65f9eac423c215a83ce2e0c75346c0bc3f6746b2b1` (36 files) |

The receipt records `pass` for `preflight`, `java-tests`, `surefire`, `provider-service-registration`, `python-tests`, `python-compile`, `provider-image-build`, `rp-fixture-image-build`, `image-smoke`, `rp-fixture-smoke`, and `diff-check`. It records `not_run` for `cleanup`.

The run log records 242 Java tests passed with no failures, errors, or skips. The Python suite ran 1,035 tests with one skip and no failures.

Criterion 3 remains unresolved. This receipt does not establish live deployment, route configuration, readiness, or teardown, and does not qualify any Issue #66 live case. The source revision and dirty-worktree fingerprint describe the tested candidate, not this documentation commit.
