<!-- © 2026 aiaiaiai · aiaiaiai.org -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Runtime: configuration and the host-owned secrets

The service reads its whole configuration from the environment at start and
refuses to start when a setting is missing or unsafe.

## Who holds what

- **This repository defines every setting** and ships
  `deploy/prepare-runtime-env.sh`, which builds the runtime file on the host.
- **`aiaiaiai-org/infra` owns the deployment.** Its contract places the
  service on `edge-dev-1`, mounts the volume `4x-ais-data` at `/data`, runs
  that script before every start and routes `auth.aiaiaiai.org`. Each delivery
  is an explicit dispatch. Until the move below is done, the state is still in
  the Railway service's variables and volume.
- **The host holds the secrets.** They live only in the runtime file there. A
  deploy keeps them, refuses missing or malformed values and never mints
  replacements; only a brand new installation sets `AIS_MINT_SECRETS=yes`.
  The provider credentials below are kept the same way, and half a pair stops
  the deploy.
- **Keep a recovery copy** of the runtime file together with the database,
  off the host.

## Moving hosts

The secrets and the database are one state and travel together: either alone is
useless, and new secrets beside the old database lock everybody out.

1. Stop the service. Build `deploy/export/Dockerfile` from the repository root
   and run it in the service's place, with the same variables and volume. It
   only reads the volume, seals the state to the next host's public key, which
   is fixed in that file, and serves the ciphertext at `/state.age` on the
   service's port. Its log shows the number of identities, the public signing
   key and the ciphertext's SHA-256, and no secret.
2. Give the address and that hash to infra's **Import workload state**. It
   refuses a host that already has the runtime file or the volume.
3. Deliver the service there, then compare the `x` in
   `/.well-known/jwks.json` with the one in the export log.
4. Route the host name, switch DNS, and prove a sign-in. Keep the old volume
   and variables until then, and never start the service on both hosts.

## Settings

| Name                  | Secret | Meaning                                                                                                                                       |
| --------------------- | ------ | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `AIS_ISSUER`          | no     | The https origin, `https://auth.aiaiaiai.org`. Becomes `iss`, and the page answers only on this host.                                         |
| `AIS_SIGNING_KEY`     | yes    | Base64url 32-byte Ed25519 seed that signs every `id_token`. Its public half is served at `/.well-known/jwks.json`.                            |
| `AIS_SECRET`          | yes    | At least 32 bytes. Derives the pairwise-subject key and the key that seals form fields and cookies. Rotating it rotates every client's `sub`. |
| `AIS_PASSWORD_PEPPER` | yes    | At least 32 bytes, the Argon2id secret. Rotating it invalidates every password.                                                               |
| `AIS_CLIENTS`         | no     | JSON array of registered clients (below).                                                                                                     |
| `AIS_DATABASE_URL`    | no     | Default `sqlite:///data/ais.db`, on the workload's volume.                                                                                    |
| `AIS_BIND`            | no     | Default `0.0.0.0:1927`.                                                                                                                       |

`AIS_SECRET` and `AIS_PASSWORD_PEPPER` are independent values. They are
generated once and kept: a new `AIS_SECRET` changes every client's `sub`, a new
`AIS_PASSWORD_PEPPER` makes every stored password unusable, and a new
`AIS_SIGNING_KEY` invalidates tokens signed by the old key unless that key
remains available for verification. Maintain a secure, recoverable copy of
these values together with the database; a volume backup alone is not enough.
Do not assume a recovery copy exists without verifying it.

## 0x1 provider sign-in

Configure the client ID and secret together for each enabled provider in AIS.
Register the exact callback with the corresponding provider. Keep the
existing client callback `https://nilx.one/api/v1/auth/aiaiaiai/callback`
in the AIS client registry.

| Provider | Variables | OAuth callback |
| --- | --- | --- |
| Telegram | `AIS_TELEGRAM_OAUTH_CLIENT_ID`, `AIS_TELEGRAM_OAUTH_CLIENT_SECRET` | `https://auth.aiaiaiai.org/0x1/provider/telegram/callback` |
| Discord | `AIS_DISCORD_OAUTH_CLIENT_ID`, `AIS_DISCORD_OAUTH_CLIENT_SECRET` | `https://auth.aiaiaiai.org/0x1/provider/discord/callback` |

Discovery advertises the enabled providers in `0x1_providers_supported`.
Telegram requires the RS256 ID token and the `openid profile` scopes. The
profile `id` is the Telegram user id, as a JSON number or a canonical decimal
string.
Discord requires `identify`. AIS links the verified account ID when the
person sets a password. Existing AIS links support provider sign-in directly.
The relying client receives the usual PKCE authorization code. The 0x1
activation approval remains part of the product session.

## Connected profiles

`/accounts` lets a person tie Threads profiles to their identity and permit
products to publish to them ([design](meta-connected-profiles.md)). Configure
both or neither; without them the page works and offers nothing to connect.

| Name | Secret | Meaning |
| --- | --- | --- |
| `AIS_THREADS_APP_ID` | no | The Threads app id from the Meta App Dashboard. Account ids are scoped to it, so another app means connecting again. |
| `AIS_THREADS_APP_SECRET` | yes | Its secret. Threads requires it for the code exchange. |

Register the exact callback
`https://auth.aiaiaiai.org/accounts/threads/callback` in that app.

## Clients

```json
[
  {
    "client_id": "0x1",
    "name": "0x1",
    "skin": "cell",
    "redirect_uris": [
      "https://nilx.one/api/v1/auth/aiaiaiai/callback",
      "https://nilx.one/api/v1/telegram/login/callback"
    ],
    "pub_dress": true,
    "telegram_binding_redirect_uri": "https://nilx.one/api/v1/telegram/login/callback"
  }
]
```

- **`skin`** is presentation only. `cell` shows the whole prefix `0x0`–`0xf` as
  one choice; `slug` shows the name alone, and AIS assigns the prefix.
- **`pub_dress`** allows the client to ask for the address in the token.
- **`telegram_binding_redirect_uri`** names the client's Telegram chat login,
  which must be one of its redirect URIs. Only an authorization request on
  exactly that redirect may ask for the scope `telegram_binding`, and it must
  send `telegram_binding_hint`. The hint is base64url (unpadded) of
  `SHA-256("ais-telegram-binding-hint-v1" 0x00 nonce 0x00 decimal-telegram-id)`
  for the account the client expects, here the sender of `/login`. The ID
  token then carries `"telegram_binding": true` if and only if the person's
  linked Telegram account is that account and the PKCE code exchange supplies
  the same `telegram_binding_hint` in the token request. Otherwise the claim
  is absent.

  What this guarantees: AIS discloses one bit about an account the client
  already named, never the linked account or anything derived from it. A
  request on any other redirect, or a client without the field, gets
  `invalid_scope`; a missing or malformed hint, or a hint without the scope,
  gets `invalid_request`. What it does not guarantee: the hint travels in the
  authorization URL next to the nonce, so anyone who sees that URL can test
  guesses of the account id against it. For a chat login, the URL goes to that
  account's own chat. No product key or client credential is involved: the
  claim rides in the ID token the client already verifies.
- **Telegram chat login page.** A request on `telegram_binding_redirect_uri`
  renders the page with Telegram's Mini App SDK and `/static/telegram.js`. No
  other page has script. When the page runs inside Telegram, the script copies
  `Telegram.WebApp.initData` into a hidden `telegram_init_data` field (at most
  4 KiB). AIS holds no bot token and cannot verify it. It only returns the
  value as `telegram_init_data` in the token response, never inside the ID
  token, and only to the client that redeems the code with its PKCE verifier.
  The client verifies it with its own bot token: it is the client's proof of
  which Telegram account signed in, used when AIS has no Telegram link yet.
  Outside Telegram the field stays empty and nothing is returned.
- **`secret_sha256`** is optional. A client that has none is a **public
  client**: it holds no secret and names itself with `client_id` at `/token`.
  What binds its code to it is PKCE (S256, required of every client) and the
  exact redirect URI: a stolen code is useless without the verifier, which
  never leaves the client's own transaction. The 0x1 host is registered this
  way, so no secret is generated, stored or carried for it. A client that
  does hold a secret (lowercase hex SHA-256 of it; AIS never keeps the secret)
  must present it, and a public client that presents one is refused.
- **Redirect URIs** must match exactly and be https. A product that only
  speaks to other products (Prism Hub) may have none.
- **`product`** makes the client a family product under `hub.v1`
  ([hub protocol](hub-protocol.md)): it may ask `/token` for a product token
  with `grant_type=client_credentials` and a `private_key_jwt` assertion.

  ```json
  "product": {
    "keys": [{ "kid": "m1", "x": "<base64url Ed25519 public key>" }],
    "tokens": { "prism-hub": ["hub.call", "hub.events"] },
    "relay": false
  }
  ```

  `keys` are one to four public keys by `kid`; two at once let a product
  rotate without a gap. The private keys never leave the products. `tokens`
  names the other registered products it may get a token for, and the scopes
  it may hold for each; nothing listed, nothing granted. `relay` (Prism Hub
  only) lets it name, as `actor`, the product whose request it carries; the
  token then holds `act.sub`. The audience `ais` is AIS itself: a relay with
  `"ais": ["pass.issue"]` may ask `POST /family/pass` for person passes;
  `accounts.put` and `link.read` open `POST /family/accounts` and
  `POST /family/link` (the family link). No client may be named `ais`.
- **`telegram_bot`** (optional, a bot username without `@`) is the client's
  Telegram bot. Its sign-in result page in the bot's Mini App first asks
  Telegram to close; when the client does not, it opens that chat
  (`t.me/<bot>`), which returns the person to it.
- **`events_uri`** (optional, a normalized https URL) is where AIS delivers
  security events about the client's people. A client without one is not
  told. See "Security events" below.
- **`sign_in_uri`** (optional, a normalized https URL) is where AIS asks the
  client about its live sessions. A client without one is not asked. See
  "Password renewal" below.
- **`publication`** (optional) is the client's part in publishing to connected
  profiles. A `producer` can be permitted, per profile, by the person. A
  `router` is told of every permission; it needs an `events_uri`, and no
  redirect URI, key or secret.
- **`entry`** (optional) gives the client its own human-facing page on the
  issuer: `{"path": "market", "aliases": ["0xda-market"], "start_uri": "https://…"}`.
  `/<path>` follows the rules of the 0x1 entry (docs/service-design.md): the
  path fixes the client and a `client_id` naming another is refused; a request
  with OIDC parameters is the ordinary `/authorize`; an address-bar visit shows a
  page whose only action is a link to `start_uri`, the product's endpoint that
  creates state, nonce and PKCE. Each alias answers `308` to `/<path>` with the
  query kept and `Cache-Control: no-store`. A path or alias is 1-32 of
  `[a-z0-9-]`, names one client, and cannot be a path the issuer serves
  (`0x1`, `authorize`, `token`, …); a client with an entry needs a redirect URI
  sharing the origin of `start_uri`. Adding a product's page is a registry
  edit, not a code change.
- **The repository's client registry lives in `deploy/prepare-runtime-env.sh`.**
  Adding a product is a reviewed edit of that file. The next
  delivery applies it. The test `host_env_tests.rs` runs the
  script and feeds what it writes to the service's configuration parser.

## Password change

`GET /password?client_id=…&pub_dress=…` shows the form, and `POST /password`
handles it. Both query parameters are optional; `client_id` only chooses the
product name and world on the page. A product's "not you?" after a noticed
sign-in attempt links here. The person proves the current password, which
counts against the same limits as sign-in, and chooses a new one under the
same policy, not the current one. In one transaction AIS stores the new hash
and queues a password-change event for every client that was given a subject
for the person and registered an `events_uri`. That client then ends every
session of the person.

## Password renewal

The first start of this version on an existing database marks everyone in it
(`password_renewals`): each of them chooses a new password at the next
sign-in. It happens once per database (`PRAGMA user_version`). People who
register later are never marked. `/password` and `/accounts` refuse a marked
person until then.

**Release the clients' part first.** A client without a `sign_in_uri` cannot
vouch for its sessions, so its people are asked for the old password.

A marked person proves who they are, then chooses a new password:

| Where a live session is | Proof |
| --- | --- |
| in the product that opened the page | the session; the address is filled in |
| there, but the person names another address | the old password of that address |
| only in other products or browsers | "allow" in one of them; any "deny" stops the sign-in |
| nowhere, or nobody answers in two minutes | the old password |

A sign-in with a linked provider account is a proof as well. The new password
ends the person's sessions everywhere through the password-changed event. AIS
waits up to five seconds for its delivery before it opens the new session; a
client that is down then ends the new session too when the retry reaches it.
Proofs are kept in memory, bound to the browser and the address: a restart
means starting again.

AIS calls a client's `sign_in_uri` by `POST` with `Content-Type:
application/jwt`, five seconds, no redirects. The body is a JWT with `typ`
`ais-sign-in+jwt`, signed with the issuer key; the client verifies it against
the JWKS, with `iss`, `aud`, `exp` and one use per `jti`. No shared secret
exists. The claim `request` is one of:

- `{"type": "redeem", "code", "nonce"}`. A client with a live session adds
  `session_code` to its authorization request: a random code, valid once and
  briefly, stored with that session and the request's `nonce`. The client
  answers `{"sub": "…"}`, its pairwise subject for the session, only if both
  match, and any error otherwise. Without the `nonce` check someone else's
  code could be planted in a person's browser.
- `{"type": "approve", "sub", "product", "number", "answer_uri",
  "answer_token"}`. The client answers `{"active": true}` if the person has a
  live session that can show the question until `exp`, else
  `{"active": false}`. It shows the product and the number, and tells the
  person to allow only a sign-in they started that shows the same number.
  Then the client's server posts
  `{"answer_token": "…", "decision": "allow" | "deny"}` as JSON to
  `answer_uri`: `204` if it counted, `404` if the question is over. The token
  must not reach a browser.

A client that does not answer AIS counts as having no live session.

## Security events

Each event is a Security Event Token (RFC 8417). It is a compact JWT with
`typ` `secevent+jwt`, signed EdDSA with `AIS_SIGNING_KEY`, the same key as
every `id_token`. The client verifies it against `/.well-known/jwks.json`, so
**no shared secret exists**. Its claims are `iss`, `aud` (the client id),
`iat`, `jti`, `sub` (the client's pairwise subject) and `events`, which holds
exactly one type:

| Type | Meaning |
| --- | --- |
| `https://aiaiaiai.org/secevent/password-changed` | The person changed the password. |
| `https://aiaiaiai.org/secevent/profile-permission` | The person let a product publish to a profile, or stopped it. Goes to `router` clients only ([contract](meta-connected-profiles.md#permission)). |

The event is written to `security_event_outbox` with the change. It is
delivered by `POST` to `events_uri` with `Content-Type: application/secevent+jwt`,
redirects not followed, ten seconds per attempt:

- a 2xx answer removes it;
- `400` removes it as refused, logged;
- anything else, or no answer, retries after 30 s, doubling, at most hourly,
  for six days. Clients accept an event for seven.

A pass runs every fifteen seconds and right after a change. Delivery is at
least once; the client acts once per `jti`. The 0x1 client is
`nilx-one/core` `PublicInfoService::receive_security_event`, served by the
0x1 host at `/api/v1/ais/events`.

## What the service does not do yet

- the one-time prefix change on first entry into a `cell` product;
- provider sign-in with GitHub, and connecting a sign-in provider to an existing identity;
- an issuer session across products: every product sign-in asks for the
  password, which a password manager fills;
- the change-event outbox for renames, prefix changes and deletion (password
  changes have one, above);
- `resolve` by provider evidence, subject translation for events and
  `identity.providers` (`hub.v1`).

Each comes as its own change.
