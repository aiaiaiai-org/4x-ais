// © 2026 aiaiaiai · aiaiaiai.org
// SPDX-License-Identifier: Apache-2.0

//! Security events (RFC 8417) to the clients a person uses
//! (docs/runtime.md, "Security events"). Each event is a compact JWT with
//! `typ` `secevent+jwt`, signed with the issuer key that signs every
//! `id_token`, so a client verifies it against the JWKS it already trusts and
//! no shared secret exists. It names only the client's pairwise subject.
//!
//! The event is written to the outbox in the transaction of the change, and
//! delivered at least once to the client's registered `events_uri`; the
//! client acts once per `jti`.

use std::{sync::Arc, time::Duration};

use tracing::warn;

use crate::{
    config::{Config, Publication},
    crypto::{Keys, random_token, sign_jwt_typed},
    store::{OutboxEvent, PermissionChange, Store},
};

/// The JWT `typ` of a security event.
pub const TOKEN_TYPE: &str = "secevent+jwt";
/// The person changed their password.
pub const PASSWORD_CHANGED: &str = "https://aiaiaiai.org/secevent/password-changed";
/// A person let a product publish to a connected profile, or stopped it.
pub const PROFILE_PERMISSION: &str = "https://aiaiaiai.org/secevent/profile-permission";
/// How long AIS keeps trying. Clients accept an event for seven days.
pub const GIVE_UP_AFTER: u64 = 6 * 24 * 60 * 60;
const FIRST_RETRY: u64 = 30;
const LAST_RETRY: u64 = 60 * 60;
const POLL: Duration = Duration::from_secs(15);
const BATCH: u32 = 20;

/// The events for every client that knows this person and asked to be told.
#[must_use]
pub fn password_changed(
    config: &Config,
    known_by: &[(String, String)],
    now: u64,
) -> Option<Vec<OutboxEvent>> {
    let mut events = Vec::new();
    for (client_id, sub) in known_by {
        let Some(client) = config.clients.get(client_id) else {
            continue;
        };
        if client.events_uri.is_none() {
            continue;
        }
        let jti = random_token(16)?;
        let claims = serde_json::json!({
            "iss": config.issuer_id(),
            "aud": client_id,
            "iat": now,
            "jti": jti,
            "sub": sub,
            "events": { PASSWORD_CHANGED: {} },
        });
        events.push(OutboxEvent {
            client_id: client_id.clone(),
            jti,
            token: sign_jwt_typed(&config.signing_key, &config.key_id, TOKEN_TYPE, &claims),
        });
    }
    Some(events)
}

/// One permission, told to every client that routes publications. `revision`
/// grows with every change, so a late event never undoes a newer one.
#[must_use]
pub fn profile_permission(
    config: &Config,
    keys: &Keys,
    subject: &[u8; 32],
    change: &PermissionChange<'_>,
    now: u64,
) -> Option<Vec<OutboxEvent>> {
    let mut events = Vec::new();
    for client in config.clients.values() {
        if client.publication != Some(Publication::Router) {
            continue;
        }
        let jti = random_token(16)?;
        let claims = serde_json::json!({
            "iss": config.issuer_id(),
            "aud": client.client_id,
            "iat": now,
            "jti": jti,
            "sub": keys.pairwise_subject(&client.client_id, subject),
            "events": { PROFILE_PERMISSION: {
                "product": change.product,
                "allowed": change.allowed,
                "revision": change.revision,
                "profile": {
                    "provider": change.profile.provider.id(),
                    "app_id": change.profile.app_id,
                    "account_id": change.profile.account_id,
                    "username": change.profile.username,
                },
            }},
        });
        events.push(OutboxEvent {
            client_id: client.client_id.clone(),
            jti,
            token: sign_jwt_typed(&config.signing_key, &config.key_id, TOKEN_TYPE, &claims),
        });
    }
    Some(events)
}

/// Delivers what is due in the outbox.
#[derive(Clone)]
pub struct EventSender {
    config: Arc<Config>,
    store: Store,
    http: reqwest::Client,
}

/// What became of one delivery.
#[derive(Debug, Eq, PartialEq)]
enum Delivery {
    Accepted,
    Refused,
    Later,
}

impl EventSender {
    #[must_use]
    pub fn new(config: Arc<Config>, store: Store) -> Self {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_default();
        Self {
            config,
            store,
            http,
        }
    }

    /// Delivers until the outbox has nothing due, forever. Each pass also
    /// runs right after a change queued an event, from its handler.
    pub async fn run(self) {
        loop {
            self.deliver_due(crate::issuer::now()).await;
            tokio::time::sleep(POLL).await;
        }
    }

    /// One pass over what is due now.
    pub async fn deliver_due(&self, now: u64) {
        let due = match self.store.due_events(now, BATCH).await {
            Ok(due) => due,
            Err(error) => {
                warn!(%error, "security event outbox is unavailable");
                return;
            }
        };
        for event in due {
            let outcome = if now.saturating_sub(event.created_at) > GIVE_UP_AFTER {
                warn!(client = %event.client_id, "security event dropped after retries");
                Delivery::Refused
            } else {
                self.deliver(&event.client_id, &event.token).await
            };
            let stored = match outcome {
                Delivery::Accepted | Delivery::Refused => self.store.forget_event(event.id).await,
                Delivery::Later => {
                    let wait = FIRST_RETRY
                        .saturating_mul(1 << event.attempts.min(16))
                        .min(LAST_RETRY);
                    self.store
                        .retry_event(event.id, now.saturating_add(wait))
                        .await
                }
            };
            if let Err(error) = stored {
                warn!(%error, "security event outbox is unavailable");
                return;
            }
        }
    }

    async fn deliver(&self, client_id: &str, token: &str) -> Delivery {
        // A client that no longer asks to be told is not told.
        let Some(uri) = self
            .config
            .clients
            .get(client_id)
            .and_then(|client| client.events_uri.clone())
        else {
            return Delivery::Refused;
        };
        let response = self
            .http
            .post(uri)
            .header(reqwest::header::CONTENT_TYPE, "application/secevent+jwt")
            .body(token.to_owned())
            .send()
            .await;
        match response {
            Ok(response) if response.status().is_success() => Delivery::Accepted,
            Ok(response) if response.status() == reqwest::StatusCode::BAD_REQUEST => {
                warn!(client = %client_id, "a client refused a security event as invalid");
                Delivery::Refused
            }
            _ => Delivery::Later,
        }
    }
}
