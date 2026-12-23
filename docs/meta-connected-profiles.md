<!-- © 2026 aiaiaiai · aiaiaiai.org -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Connected Meta profiles

Status: connecting Threads profiles and permitting products is built in AIS
(`src/issuer/accounts.rs`). It is off until a Threads app is configured. Not
deployed. Instagram and publishing credentials are not built.

## Who does what

Owner decision, 2026-12-22:

- **AIS** ties a person's identity to their social profiles and gives the
  permission to publish. It is the only place where either is decided.
- **Prism Hub** routes. It learns of permissions from AIS and carries a
  publication only while one stands.
- **A product** supplies what is to be published. AIS knows nothing about the
  content, its rules or its thresholds.

One person can hold many profiles. A profile is never a person: connecting one
creates no second identity and is not a way to sign in. Connecting one also
permits nothing by itself.

## Two levels

| Level | Meaning | Rule |
| --- | --- | --- |
| 1, main | The person's own principal profile | At most one per person |
| 2, managed | A page, brand, project or other public profile | Any number per person |

The level is how the person arranges their profiles. It grants no rights and
changes no check: both levels are proved the same way, permitted the same way,
and disconnected independently. Meta's Accounts Center linking two profiles
proves nothing to AIS about either of them.

A connected profile belongs to one person. If somebody else already holds it,
connecting fails and nothing moves; the holder disconnects it first. Shared
management of one profile is not built.

## Connecting

1. The person opens `/accounts` and signs in with `pub_dress` and password. AIS
   has no session across products, so this page has its own: 15 minutes, held in
   memory, ended by a password change. The form is tied to the browser that
   opened it, so another site cannot sign a person in to somebody else's page.
2. **Connect Threads** sends them to Threads with a single-use `state` tied to
   that session, for ten minutes. The scope is `threads_basic` only.
3. The person picks and approves the profile on Threads' own screen.
4. AIS exchanges the code on the server and asks Threads who that is
   (`/v1.0/me`, `id` and `username`). An id sent by the browser is never used.
5. AIS **drops the token**. It only proves who holds the profile, and is not
   stored, logged or passed on. Publishing will need its own consent and token.
6. AIS shows the handle. Only the person's confirmation ties the profile, as
   main or managed.

A profile is known by `(provider, app_id, account_id)`: Meta scopes ids to the
app that reads them, so an id means nothing without its app. The handle is for
display and changes freely. Connecting the same profile again refreshes the
handle and keeps its permissions.

## Permission

On `/accounts` the person lets one product publish to one profile, or stops it.
Absent means no. Only a client registered as a publication **producer** is
offered, and only while a publication **router** is registered to hear of it
([runtime](runtime.md#clients)). A new product is a registry record, not code.

Each change is stored and queued in one transaction as a signed security event
([runtime](runtime.md#security-events)), `aud` the router:

```json
{
  "sub": "<the router's own pairwise subject for the person>",
  "events": {
    "https://aiaiaiai.org/secevent/profile-permission": {
      "product": "<client id of the producer>",
      "allowed": true,
      "revision": 7,
      "profile": {
        "provider": "threads",
        "app_id": "<Threads app id>",
        "account_id": "<id within that app>",
        "username": "<handle>"
      }
    }
  }
}
```

- The router verifies it against AIS's JWKS. **No shared secret exists.**
- `revision` grows with every change. The router keeps the highest it has seen
  for a profile and product, so a late or repeated event undoes nothing.
- Disconnecting a profile takes back every permission on it first. The person's
  other profiles are untouched.
- The router checks the permission when it dispatches, not only when it accepts
  work, and never falls back to another profile.
- A revocation takes effect when the router receives it: at once normally, and
  after a retry of at most an hour once an unreachable router is back.

## The one secret

Threads requires the app secret for the code exchange and documents no PKCE
alternative, so `AIS_THREADS_APP_SECRET` cannot be avoided. Everything else
here, permissions included, works without a new secret.

## Not built

- [ ] **Publishing credentials.** A permission is not a token. Publishing needs
  `threads_content_publish`, a long-lived token and its renewal, encrypted in
  AIS: the target vault for them (owner decision, Prism Hub #116). Under the
  [canonical Prism contract](https://github.com/aiaiaiai-org/prism/blob/master/docs/ecosystem.md),
  AIS pushes signed grants and checks its current grant and consent again when
  issuing an access token for a reserved operation over authenticated TLS to
  Hub. Hub passes it through a private per-operation input to Publish; both
  see the token only transiently in trusted memory. Neither persists or logs
  it; Publish never calls AIS. Refresh and durable credentials stay in AIS.
  Prefer provider-supported short-lived tokens without assuming artificial
  scope or expiry narrowing. It must come from the same Threads app id, or
  the account ids do not match.
- [ ] **Instagram.** A separate login, app credentials and permissions, for
  professional accounts only. Verify them against Meta's documentation first.
- [ ] Meta's deauthorize and data-deletion callbacks, which app review may ask
  for.
- [ ] Shared management and transfer of a profile between people.

## Acceptance before use

- [ ] A Threads app with the exact callback
  `https://auth.aiaiaiai.org/accounts/threads/callback`.
- [ ] Two controlled profiles connected under one identity; one disconnected
  while the other stays.
- [ ] The router registered, and a permission seen there given and taken back.

## References

- [AIS service design](service-design.md)
- [Prism Hub: publishing product signals](https://github.com/aiaiaiai-org/prism-hub/blob/master/docs/trading-outcome-publication.md)
- [Threads: access tokens and permissions](https://developers.facebook.com/documentation/threads/get-started/get-access-tokens-and-permissions)
- [Threads: profiles](https://developers.facebook.com/docs/threads/threads-profiles)
