# REPOSITORY.md

Rules for this repository only. The general rules are in `AGENTS.md`.

## Repository

`4x-ais` is the aiaiaiai auth identity service. Product scope and open
questions are in `docs/service-design.md`; configuration and the
host-owned secrets are in `docs/runtime.md`. The service is Rust (`src/`).

- Branches are `feat/*`, `fix/*`, and `docs/*`. Do not name a branch after a tool.
- `.github/workflows/publish.yml` publishes the service image from public
  `master` only. While this repository is private the workflow stops before
  the push. It publishes an artifact, not a deployment. Infra's
  `4x-ais` contract delivers that image on an explicit dispatch.
- The gates are `cargo fmt --all -- --check`, `cargo clippy --locked
  --all-targets -- -D warnings`, `cargo test --locked`,
  `bash scripts/smoke.sh` and `bash scripts/test-export.sh`.
- The token contract is the one `nilx-one/core` `aiaiaiai_sign_in` verifies;
  the tests run that verifier. Change both together or neither.
- Licensed under Apache-2.0 (`LICENSE`, `NOTICE`). Every new file carries the
  copyright header and `SPDX-License-Identifier: Apache-2.0`.

<!-- © 2026 aiaiaiai · aiaiaiai.org -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
