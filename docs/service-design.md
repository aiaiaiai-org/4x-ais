<!-- © 2026 aiaiaiai · aiaiaiai.org -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# aiaiaiai AIS: the auth identity service

Status: identity runtime implemented (sign-in, registration, both skins, OIDC issuer); deployed by `aiaiaiai-org/infra` ([runtime](runtime.md)).
Host: `auth.aiaiaiai.org` (`edge-dev-1`).
Parent: [ECO-0001](https://github.com/aiaiaiai-org/.github/blob/main/ecosystem/identity/DESIGN.md),
and `nilx-one/web` `docs/unified-auth.md` and `docs/identity-boundary.md`.

## What exists today

Facts as of 2026-11-09. This repository now holds the identity runtime (`src/`, [runtime](runtime.md)): native sign-in and registration, the `cell` and `slug` skins, and the OIDC issuer whose tokens `nilx-one/core`'s client verifies. The `nilx-one/web` issuer below is the earlier implementation it replaces.

**`nilx-one/web`, `services/identity`** (the identity service that also runs
0x1 today):

- Native sign-in and registration: `pub_dress` + password, Argon2id, sessions,
  remembered Bond hint, rate limits (`api.rs`).
- Provider sign-in: Telegram (OIDC ID token, no secret), Discord, GitHub (identity only).
  Provider bindings and refusals (`browser_web_auth.rs`, Core's
  `provider_link`).
- The aiaiaiai issuer (`issuer.rs`, PR #593, merged): discovery, JWKS, a
  server-rendered `/authorize` (sign in or create), `/token`, EdDSA `id_token`s,
  pairwise `sub` per client. Contract 17.
- The 0x1 site's routes `/api/v1/auth/aiaiaiai/{config,start,callback}`. They
  only forward to Core's `SignInFlow`.
- Off until configured. Environment variables are not yet in
  `prepare-runtime-env.sh`.

**`nilx-one/core`**:

- `aiaiaiai_sign_in` (PRs #91, #92, merged): the 0x1 client of the issuer:
  `SignInFlow` (start, finish), `complete` (token exchange, JWKS, `id_token`
  verification, EdDSA only), and `resolve_aiaiaiai_account` with the
  `aiaiaiai_accounts` table (migration 0042).
- `client_pairwise_subject`: the per-client digest of the private subject.

**Deployment (updated 2026-12-25)**: `aiaiaiai-org/infra` delivers the
attested image of `master` to `edge-dev-1` on an explicit dispatch, serves it
on port 1927 behind that server's ingress and checks `/healthz`. The secrets
and the database live on the host. Railway ran the service before; its state
moves as described in [runtime](runtime.md), "Moving hosts".

**`nilx-one/web` docs**: `unified-auth.md` (contract), `identity-boundary.md`
(the split: identity keeps people, 0x1 keeps the game, the seeds wallet moves
to 0x1, one admin role `gm`, a full wipe of existing users announced through
the Telegram bot).

**Not yet built**: the one-time prefix change, provider sign-in, the issuer
session, the event outbox, the wipe, and the 0x1 host switching to this issuer.

## What it owns

Only what makes a person one person across products:

- the public `pub_dress` (`0x` + one hex digit + slug) and its uniqueness;
- the native password (Argon2id with a pepper, the same policy as today);
- sessions, and the one-session-per-client rule (Single Active Client);
- provider bindings (Telegram, Discord, GitHub, later others);
- the OpenID Connect issuer: authorization code + PKCE (S256), pairwise `sub`
  per client, EdDSA `id_token`s, discovery and JWKS.

It owns no game state. Avaia, precise locations, seeds, xPing and businesses
belong to 0x1 and stay there. AIS keeps only a Bond's base location, one H3
cell at resolution 8, which 0x1 reports when the cell changes
([hub protocol](hub-protocol.md)).

## Stack

Rust, axum, SQLite through sqlx, Argon2id, Ed25519 (`ed25519-dalek`). The same
choices as `services/identity` today, so the proven code (issuer, sessions,
rate limits, cookie signing, and the end-to-end tests) moves across rather than
being rewritten.

## Presentation: one flow, several skins

The security rules and the flow are the same for every client. A client differs
only in presentation, set by the server's client registry (ECO-0001 §4):

| Skin   | Who                                        | Header               | Prefix                                                           |
| ------ | ------------------------------------------ | -------------------- | ---------------------------------------------------------------- |
| `cell` | 0x-friendly products: 0x1, 0xda-market     | aiaiaiai AIS × 0x1   | the person sees and chooses the whole prefix, one of `0x0`–`0xf` |
| `slug` | serious clients: Prism, and other products | aiaiaiai AIS × Prism | never shown; the service assigns it                              |

The header names the product, as `aiaiaiai AIS × <product>`. The prefix is a
presentation choice only: the same `pub_dress` format and the same identity
underneath.

Every page follows the browser's first language: Ukrainian, Russian, and
English for any other.

### The 0x1 world

The 0x1 client opens in its own world: a glass panel over an evening river
city, the Avaia leaning on its corner, a hologram of the city below. It is a
skin over the same markup, fields and flow (`body.world-0x1` in
`static/auth.css`), and no other product's page changes with it.

- The city follows the language: Kyiv for Ukrainian and English, Saint
  Petersburg for Russian. The pictures and their origin are described in
  [static/world/README.md](../static/world/README.md).
- The header is the same `aiaiaiai AIS × 0x1`; the product stands apart as a
  badge, and `×` is there for screen readers only.
- Gold is the way in, cyan the other one. **Telegram** is offered only when
  this very request could continue through it (`provider::offers`): the 0x1
  client, a PKCE request from the product, and Telegram configured as a provider
  ([runtime](runtime.md#0x1-provider-sign-in)). A page held to one address does
  not offer it, because Telegram may answer for another one. Where it cannot
  work there is no button.
- The entry step says how a new person starts, since the button reads
  *Sign in*: a new name without a password.
- The Avaia's face follows the sign-in (neutral, impatient, happy, sad), and
  she shuts her eyes while a password is shown.
- What needs a script stays hidden until that script runs. Without one the
  page asks for the name first and the password on the next step, as before.
- `/0x1/telegram/result` plays the end of a chat sign-in in the same scene. It
  carries its own copy of the styles, because only that page's hashed style may
  run there; change the two together.

## Prefix rules

- Any hex digit `0`–`f` is valid, so there are sixteen prefixes, `0x0`–`0xf`.
- **The prefix is chosen as a whole.** The person picks one of the sixteen
  prefixes (`0x0`, `0x1`, …, `0xf`) as a single choice, not a fixed `0x`
  followed by a separate digit. The address grammar does not change
  (`0x` + one hex digit + slug); only what the person picks does. The same
  applies to the one-time change below: the offer lists whole prefixes.
- **`cell` products:** a new person picks the prefix and the slug.
- **`slug` products:** the service assigns the prefix. For now at random.
  Later it will derive a suggestion from the mailbox, for example
  `freezbylove@gmail.com` → `0xf` + `reezbylove`. That is a suggestion the
  person confirms, never an automatic choice (ECO-0001 §2).
- **One-time change:** on the first entry into a `cell` product, a person whose
  prefix was assigned sees the offer, **once**:

  > Ми підібрали вам `{prefix}`, виберіть інший, якщо цей не ок.

  The flag lives on the identity, not on a product, so it cannot be used again
  elsewhere. The English copy is written with the same meaning when the page
  is localized.
  - Assumption to confirm: a person who already chose a prefix in a `cell`
    product gets no second change.
  - A change keeps the identity and its `sub`; only the public address moves.

### Follow-up outside this repository

`packages/auth-view` in `nilx-one/web` still renders a fixed `0x` and a
separate digit selector (`.address-prefix`, `.digit-selector`). The 0x1 entry
point keeps that until the component is changed to a whole-prefix selector,
in its own change there. `static/auth.css` here skins the component as it is
today.

## 0x1 product-scoped browser entry

The human-facing 0x1 sign-in entry is `https://auth.aiaiaiai.org/0x1`.
It is a GET alias for the existing, fully validated `/authorize` OIDC code +
PKCE flow, **not** an independent login method. A relying 0x1 host must
generate `state`, `nonce`, PKCE challenge, and an exact registered callback
first, then open `/0x1?` with those request parameters. The entry selects
`client_id=0x1` exclusively: explicit alternative client IDs fail closed.
The submitted credential form and token exchange still use `/authorize`
and `/token`, preserving the normal issuer contract.

A bare `/0x1` without a relying-party transaction renders a localized,
static entry page with a fixed link to the 0x1 host's
`/api/v1/auth/aiaiaiai/start?return=%2F`. That host is responsible for
starting the real OIDC state, nonce and PKCE transaction before sending the
browser back to AIS. The entry page never creates an authorization code,
password form, AIS browser authorization cookie, session or arbitrary redirect.
If 0x1 has not enabled this host flow, its start endpoint must fail closed
until migration acceptance; the page alone does not enable sign-in or link
a messenger account.
A Telegram or other messenger adapter must use an authenticated,
one-time, short-lived login transaction initiated by its Core-backed host;
the host binds that transaction to verified provider evidence and exchanges
and verifies the OIDC result server-side. No authorization code, browser
cookie, bearer token, or signing key goes to a chat message.

### Product entries from the registry

Any other product gets the same kind of entry from its registry record
(`entry`, docs/runtime.md), not from code: `0xda-market` has
`https://auth.aiaiaiai.org/market`, and `/0xda-market` redirects there. Its
address-bar page links to market's own start endpoint on `market.nilx.one`;
a full request is the ordinary `/authorize` pinned to `0xda-market`, so a
person signs in to market as its own product, with a `sub` of its own, while
the same identity also opens 0x1. The 0x1 entry stays on its own route.

The production registry names the `0x1` and `0xda-market` sign-in clients; the
retired `nilx-one` client had no subjects to switch. An unregistered client still
receives a failure even for an otherwise valid scoped entry.

## Cross-service: no tunnel

The earlier plan assumed a tunnel between the servers. That was not needed. A
sign-in already uses public HTTPS: the browser goes to `auth.aiaiaiai.org`,
and Core calls `/token` and fetches JWKS over the same HTTPS. Cross-service
traffic is therefore:

1. **Sign-in:** the signed `id_token`, verified against cached JWKS. No call
   from 0x1 to the issuer per request.
2. **Back-office calls** (rare): OAuth `client_credentials` over HTTPS, with a
   client secret or a client-held key, scoped per client.
3. **Changes** (rename, prefix change, deletion, unlink): signed events. The
   issuer writes each event to an outbox in the same transaction as the change,
   and delivers it to the subscribed client with an HMAC over the body and a
   timestamp. Delivery is at least once; the receiver deduplicates by event id.
   Events carry only the pairwise `sub` of that client, never the private
   identifier.

Nothing about this needs new infrastructure. If event volume later justifies a
broker, NATS JetStream can replace the webhook without changing the events.

## Scope of the first release

1. The native flow: `pub_dress` + password, sign-in and registration, with the
   two skins.
2. The issuer endpoints, so 0x1 can use it as it does now.
3. The random prefix for `slug` products, and the one-time prefix change.
4. Events: `identity.created`, `identity.prefix_changed`, `identity.deleted`.

Not in the first release: passkeys, email sign-in, the mailbox suggestion,
provider connections beyond the ones already in `services/identity`, and any
game concept.

## Data

The new service starts with an empty database. Existing users are not migrated:
the owner has authorized a full wipe, announced to users through the Telegram
bot first (`docs/identity-boundary.md` in `nilx-one/web`).

## Repository conventions

- Branches: `feat/*`, `fix/*`, `docs/*`. No `claude/*` names.
- Gates: `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`.
- Licensed under Apache-2.0 (`LICENSE`, `NOTICE`), as `4x-errors`. Every new
  file carries the copyright header and `SPDX-License-Identifier: Apache-2.0`.

## Open questions

1. Confirm the one-time prefix rule above, including the second-change case.
2. Confirm the stack choice (Rust, as above).
3. The name of the first `slug` product that integrates, to test the second skin.

## Bond identity and password AutoFill

For human sign-in in AIS and 0x1, `pub_dress` is the public login, not
the stable identity. Its prefix is literal `0x` plus one discriminator
(`0`–`9`, `a`–`f`), followed by the exact slug. Never identify a Bond by
slug alone: `0x0sky` and `0x7sky` are different handles.

AIS resolves the authenticated account to its immutable, internal `priv_id`.
Authorized product bindings follow that identifier, not a mutable handle.
Never show it to users or put it into login fields (even hidden ones),
password-manager hints, public URLs or logs. Client-scoped OIDC subjects
remain separate; see the [0x1 identity contract](https://github.com/nilx-one/0x1/blob/master/documents/04-identity.md).

The cell editor shows the selector before the body. For a remembered or
autofilled login and at password focus, the username input holds the whole
address once, without a duplicate visible selector. Manual editing restores
the selector. Only the passwordless identify step sends separate prefix
and slug; password sign-in sends the complete address. Never recursively
parse a slug such as `0x0sky` inside `0x10x0sky`. A saved bare slug needs
an explicit prefix choice, not a guessed account.
