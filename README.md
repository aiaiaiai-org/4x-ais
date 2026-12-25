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

The proposed provider credential vault belongs to AIS. AIS pushes signed,
audience-bound grant events to Hub; Hub verifies the highest revision and
rechecks its local grant at reservation and dispatch. AIS checks the
authoritative current grant, consent, person, product, exact provider profile,
operation and scopes before handing an access token to Hub over authenticated
TLS for the reserved operation. Hub and Publish handle it only in bounded
trusted memory; a co-located Publish process receives it via a private input
pipe. Publish never calls AIS. Provider-supported short-lived tokens are
preferred; broader provider token lifetime or scope is not narrowed by an
internal authorization. AIS exclusively retains durable credentials and
refresh lifecycle. No raw token reaches clients, Signal, Porter, state or
diagnostics; Hub and Publish never persist it. Missing or revoked grants fail
closed. The concrete handoff and resolver interface remain to be implemented.
AIS remains independent of product content and delivery policy; Hub
orchestrates and Publish executes the provider request.

This is a target ownership and routing decision. Connecting Threads profiles,
permitting products and pushing signed grant events are built (see
[connected profiles](docs/meta-connected-profiles.md)). The credential vault,
publishing consent, token renewal and the credential handoff are not built, and
they need their contracts and security tests first.

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
bash scripts/smoke.sh
bash scripts/test-export.sh
```

`.github/workflows/publish.yml` publishes `ghcr.io/aiaiaiai-org/4x-ais:<commit>`
from public `master` and attests it. While the repository is private it stops
before the push. This workflow publishes an artifact;
`aiaiaiai-org/infra` delivers it to the host of `auth.aiaiaiai.org` on an
explicit dispatch.

Licensed under Apache-2.0 (`LICENSE`, `NOTICE`).
