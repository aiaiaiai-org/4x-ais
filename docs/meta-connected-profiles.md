<!-- © 2026 aiaiaiai · aiaiaiai.org -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Connected Meta profiles: AIS × Prism

Status: product proposal / implementation TODO. No OAuth client, production
credential, account binding, publication, or deployment is established by
this document.

## Goal

One authenticated aiaiaiai Identity can connect multiple independently
authorized Instagram and Threads profiles and manage them in one account
surface. One person is not one provider profile. Connecting a profile must
neither create a second AIS person nor authorize an automatic publication.
The first pilot is one owner with a primary personal profile and two
independent trading profiles, with one explicitly selected publication target.

## Two-level account model

| Level | Meaning | Relationships and authority |
| --- | --- | --- |
| Level 1 — personal | A real person represented by one AIS Identity; may designate a principal personal Meta profile. | One per person; signs in through AIS. Owns or explicitly manages zero or many Level 2 accounts. Primary social handle is presentation, not the AIS key. |
| Level 2 — managed profile | Public page, trading brand, thematic profile, project/public community account, or other social publishing destination. | Many per Level 1 owner; each has its own stable provider identity, consent, scopes, lifecycle and optional channel. Not a new AIS human identity, password or automatic sign-in credential. |

There is no fixed product limit on the number of Level 2 accounts; provider
quotas and app restrictions still apply. The hierarchy is a management model
inside our ecosystem, not a grant of inherited rights in Meta. Associating a
primary profile and several secondary pages in Accounts Center does not
automatically authorize any of their API operations. A particular provider
profile can be represented as the personal profile or a managed account,
but verification is identical in either case. No promotion of a Level 2
account to a personal identity, automatic ownership transfer, or cross-profile
publication fallback is implied. Shared managerial access is an independently
audited grant, not a second Level 1 owner identity for the page.

## Ownership

- AIS remains the human identity authority. Use the existing OIDC authorization
  code + PKCE flow, verifiable issuer and pairwise client subject. The AIS
  private identifier never leaves its boundary. An authenticated human may
  initiate a provider connection; a service token alone cannot prove the human.
- Prism Hub owns social-account records, account-level access, provider
  credentials, channels, publication policy, durable delivery state and
  revocation. Reuse its existing `SocialAccount` / `SocialAccountAccess`
  many-to-many model; do not create another human identity per social profile.
  Hub's existing local identity projection requires an explicit AIS-subject
  mapping/migration, not automatic merging by display name or handle.
- Prism Publish owns the provider adapter and deterministic execution; it has
  an existing official Threads text adapter. Prism Porter formats approved
  artifacts into platform-specific text without changing their financial facts.
- AIS may show linked profile metadata and connection state from an authorized
  Hub projection, or link to the product-managed connection surface.
  This is not new AIS storage for provider publishing tokens or product
  permissions. A future Meta *sign-in* method is distinct from a product
  publishing authorization; do not turn every connected social account into
  an AIS login credential.

## Current state versus missing pieces

AIS already issues OIDC identities. Hub already models social accounts and
human access separately, accepts scoped machine credentials and AIS product
tokens, and exposes publication validation and execution. Those are not proof
of a working human login-to-Hub binding, active Meta consent, or production
provider credentials. The example Threads channel in Hub configuration is
not evidence of OAuth authorization. Hub documents account provisioning,
provider OAuth, credential-to-channel binding and durable publication
idempotency as unfinished increments.

## Connection flow (proposed)

1. Sign into AIS and open connected accounts from the authenticated session.
   Show provider, handle, profile type, connection status and granted capability
   for each account. Offer independent Connect Threads and Connect Instagram
   actions, including adding another profile of the same provider.
2. Prism starts a short-lived single-use OAuth transaction bound to the verified
   AIS/Hub actor, selected workspace, provider and exact registered redirect.
   Use unpredictable state; use PKCE where supported by the provider. Validate
   callback state, issuer/endpoint, expiry and actor; never accept a caller's
   claimed provider account ID as proof of ownership.
3. On the official provider authorization screen the user selects and consents
   to the actual profile. Meta Accounts Center can help a person switch
   profiles, but does not imply a universal API credential for all connected
   accounts. Threads and Instagram have separate supported permissions and
   provider login flows.
4. Exchange the code on the server, read the authenticated provider account
   using the granted credential, and verify the stable provider-native
   identifier and permissions. Show the returned handle before confirming a
   connection; a mismatch cannot silently link the expected profile.
5. Persist an account plus the authenticated human's explicit access grant,
   and link the eligible channel. If provider identity is app-scoped, extend
   the Hub account key with an explicit provider-scope discriminator before
   persistence; never assume global uniqueness or disguise scope in a provider
   name. Handle renames as metadata updates. Repeated callback/connection of
   the same verified profile is idempotent; cross-owner conflicts fail closed.
   Shared access, transfer and regrant use explicit audited flows.
6. Store provider access/refresh credentials encrypted server-side, never
   in AIS UI, client storage, chat, Git, or a public API response. Track expiry,
   scope and renewal/reconnect status; revoking one profile disables only its
   corresponding credentials/channel. Check current membership, account grant,
   provider scopes and target channel policy on every publish.

| Provider | Initial pilot | Permissions and constraints |
| --- | --- | --- |
| Threads | Text | `threads_basic`, request `threads_content_publish` only for a publish-enabled connection; explicit token and app approval as applicable. |
| Instagram | List/connect; later single-image posts | Instagram Login API supports professional accounts (Business/Creator); `instagram_business_basic`, and separately `instagram_business_content_publishing` for publication. No assumption that ordinary personal Instagram profiles are supported for publishing. |

Confirm permissions, token lifecycle, app mode/review and identifier scope
against the live official Meta documentation when implementing. Keep all
automatic publication switches off by default.

## First publishing use case: 0xda-market → Threads

After connection acceptance, implement a separate, opt-in publication rule.
Trading Lab / Market must produce a verified final outcome for the owner's
own explicitly accepted trade (not a watched trader's result). Eligible
records are closed, owner-scoped, net profitable above 5%; use a documented
return denominator (for example realized net PnL divided by committed margin
for a margined trade), explicit fees/funding coverage, source and finality.
Exclude missing or ambiguous evidence. Simulated and realized outcomes remain
distinct; never describe a simulated return as realized money. Publish selected
successful cases, not a claim about the return of the whole portfolio.
Keep complete performance internally, without presenting filtered successes
as representative. The post may contain instrument, side, result, relevant
time and an optional link; omit balances, private identities and exchange
credentials unless deliberately authorized.

The producer emits a versioned event with immutable trade/close identity
and financial fields. Porter renders the channel variant deterministically
within Threads' text limit. Hub validates owner and selected channel,
deduplicates on trade close + destination + presentation version and stores
the result. Prism Publish performs preflight, then provider dispatch only
when explicitly enabled. If a final publish returns `outcome_unknown`, reconcile
the actual provider post before any retry. The same signal is not sent to
another profile by fallback.

## Implementation slices and acceptance

- [ ] Document/agree the AIS human subject and Hub account-access contract;
  register the genuine Prism relying party and exact callback only when
  its secure OIDC flow is implemented.
- [ ] Build verified AIS actor resolution and account listing; preserve existing
  identities, demonstrate two profiles under one owner without two AIS accounts.
- [ ] Implement Threads OAuth, encrypted credential lifecycle and explicit
  grant/channel association with fixture-based callback, replay, cross-user
  isolation, revocation, expiry, insufficient scope and changed-handle tests.
- [ ] Use two controlled Threads profiles; confirm both appear under the same
  AIS identity and independently disconnect one while the other stays usable.
  Run a no-publish validation before an explicitly approved live test.
- [ ] Add separate Instagram OAuth and capability handling; show ineligibility
  for nonprofessional profiles rather than granting imaginary publishing access.
- [ ] Add the owner-approved Market outcome artifact, Porter rendering and
  Hub's durable publication ledger; test losing, exactly 5%, missing fee data,
  duplicate and ambiguous outcomes with no live network writes.
- [ ] Select one real destination and approve the first text and live test.
  Validate receipt and post URL; only then separately enable bounded automation
  and provide a per-channel pause switch.

## References

- [AIS service design](service-design.md)
- [Prism Hub identity and social-account boundary](https://github.com/aiaiaiai-org/prism-hub/blob/master/docs/identity.md)
- [Prism Hub implementation status](https://github.com/aiaiaiai-org/prism-hub/blob/master/docs/status.md)
- [Prism Publish Threads provider](https://github.com/aiaiaiai-org/prism-publish/blob/master/docs/providers/threads.md)
- [Meta Threads API](https://developers.facebook.com/documentation/threads)
- [Meta Instagram API with Instagram Login](https://developers.facebook.com/docs/instagram-platform/instagram-api-with-instagram-login/)
