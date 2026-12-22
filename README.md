<!-- © 2026 aiaiaiai · aiaiaiai.org -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 4x-ais

The aiaiaiai auth identity service: the one sign-in page every product sends
people to, at `auth.aiaiaiai.org`. Scope and decisions are in
[docs/service-design.md](docs/service-design.md); configuration and the
host-owned secrets are in [docs/runtime.md](docs/runtime.md); its part in the
family protocol run by Prism Hub is in [docs/hub-protocol.md](docs/hub-protocol.md).

A Rust service (axum, SQLite). It owns people, their `pub_dress` and native
password, and the OpenID Connect issuer (code + PKCE, pairwise `sub`, EdDSA
`id_token`). It owns no product state. 0x1 reaches it only through
`nilx-one/core`'s `aiaiaiai_sign_in` client; the token contract here is the
one that client verifies, and the tests run that verifier.

## Role in the Prism family (target architecture)

Under the [Prism ecosystem contract](https://github.com/aiaiaiai-org/prism/blob/master/docs/ecosystem.md),
AIS is the identity and authorization authority, not the ingress, orchestration,
presentation or outbound-provider service. The existing direct public sign-in,
OIDC discovery/token/JWKS and product-token bootstrap remain as described in
[hub.v1](docs/hub-protocol.md); routed family operations go through Prism Hub.

One personal Level 1 AIS identity may own or explicitly manage many independent
Level 2 provider profiles (pages, brands or other managed accounts). Each profile
requires its own verified provider identity, consent, account-level permissions
and revocation lifecycle. Neither a matching username nor a link in a provider
account center grants access, and a managed profile is not another person or an
implicit login credential.

The proposed provider credential vault belongs to AIS. AIS verifies the
authenticated person, exact provider profile, requested operation, provider
scope and current grant before issuing an authorization. A scoped, encrypted
or opaque one-use authorization envelope binds the operation, recipient,
audience, expiry and replay identity; Prism Hub relays it only to the authorized
Prism Publish execution boundary. Hub does not persist raw tokens or refresh
credentials, and Signal, Porter and client interfaces receive neither raw
provider secrets nor credentials for other profiles. Revocation or expired
permission fails closed. AIS remains independent of product-specific content,
delivery policies and presentation; Hub coordinates all Prism components and
Publish executes the provider request.

This is a target ownership and routing decision, not a claim that the vault,
managed-profile grant API or credential handoff is implemented or deployed.
The existing identity runtime remains unchanged until those contracts and
their security tests land.

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
bash scripts/smoke.sh
```

`.github/workflows/publish.yml` publishes `ghcr.io/aiaiaiai-org/4x-ais:<commit>`
from public `master` and attests it. While the repository is private it stops
before the push. This workflow publishes an artifact; Railway builds and
deploys `master` directly, serving `auth.aiaiaiai.org` independently of
`aiaiaiai-org/infra`.

Licensed under Apache-2.0 (`LICENSE`, `NOTICE`).
