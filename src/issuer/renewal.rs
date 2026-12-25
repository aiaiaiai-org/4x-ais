// © 2026 aiaiaiai · aiaiaiai.org
// SPDX-License-Identifier: Apache-2.0

//! The first sign-in of a person whose password must be chosen again
//! (docs/runtime.md, "Password renewal").
//!
//! A person proves who they are in one of three ways, then chooses a new
//! password: a live session in the product that opened the page, a live
//! session in any product that answers "allow", or, when no product holds a
//! live session, the old password. A verified provider account counts as a
//! proof too. What was proved is kept in this process, bound to the browser
//! and the address, never in the page.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse as _, Response},
};
use nilxone_contracts::{PubDress, PubDressLabel};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use tokio::task::JoinSet;
use tracing::warn;
use url::Url;

use super::{AppState, Ctx, REQUEST_TTL, SubmitForm, complete_with_method, replace_password};
use crate::{
    config::Client,
    crypto::{random_bytes, random_token, sign_jwt_typed},
    page::{Message, Step},
    store::Identity,
};

/// The JWT `typ` of a request to a client's `sign_in_uri`.
pub(crate) const TOKEN_TYPE: &str = "ais-sign-in+jwt";
/// How long a product may show the question.
pub(crate) const ANSWER_TTL: u64 = 2 * 60;
const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a finished renewal waits for products to end their old sessions
/// before it opens the new one. What is not delivered by then is retried.
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ATTEMPTS: usize = 10_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    /// Products were asked; `until` ends the wait.
    Waiting {
        number: u8,
        until: u64,
    },
    /// No product holds a live session, or none answered in time.
    PasswordAllowed,
    /// Proved, by this method: only the new password is missing.
    Proven(&'static str),
    Denied,
}

struct Attempt {
    expires_at: u64,
    stage: Stage,
    /// Digests of the answer tokens given to the asked products.
    answers: Vec<[u8; 32]>,
}

type Key = (String, String);

#[derive(Clone)]
pub(super) struct Renewals {
    attempts: Arc<Mutex<HashMap<Key, Attempt>>>,
    http: reqwest::Client,
}

fn digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn key(browser: &str, pub_dress: &str) -> Option<Key> {
    let address = pub_dress.parse::<PubDress>().ok()?;
    let label = PubDressLabel::stem(&address).ok()?.as_str().to_owned();
    Some((browser.to_owned(), label))
}

impl Renewals {
    pub(super) fn new() -> Self {
        Self {
            attempts: Arc::default(),
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(CLIENT_TIMEOUT)
                .build()
                .unwrap_or_default(),
        }
    }

    fn put(&self, key: Key, stage: Stage, answers: Vec<[u8; 32]>, now: u64) -> bool {
        let mut attempts = self.attempts.lock().expect("renewal lock poisoned");
        attempts.retain(|_, attempt| attempt.expires_at > now);
        if attempts.len() >= MAX_ATTEMPTS && !attempts.contains_key(&key) {
            return false;
        }
        attempts.insert(
            key,
            Attempt {
                expires_at: now + REQUEST_TTL,
                stage,
                answers,
            },
        );
        true
    }

    /// Moves an attempt on. The answer tokens stay, so a "deny" still counts
    /// until the new password is stored.
    fn advance(&self, key: &Key, stage: Stage, now: u64) -> bool {
        {
            let mut attempts = self.attempts.lock().expect("renewal lock poisoned");
            if let Some(attempt) = attempts
                .get_mut(key)
                .filter(|attempt| attempt.expires_at > now)
            {
                if attempt.stage == Stage::Denied {
                    return false;
                }
                attempt.stage = stage;
                return true;
            }
        }
        self.put(key.clone(), stage, Vec::new(), now)
    }

    /// The stage now. A wait nobody answered becomes the password's turn: a
    /// session its owner cannot reach must not lock them out.
    fn stage(&self, key: &Key, now: u64) -> Option<Stage> {
        let mut attempts = self.attempts.lock().expect("renewal lock poisoned");
        let attempt = attempts
            .get_mut(key)
            .filter(|attempt| attempt.expires_at > now)?;
        if matches!(attempt.stage, Stage::Waiting { until, .. } if until <= now) {
            attempt.stage = Stage::PasswordAllowed;
        }
        Some(attempt.stage)
    }

    fn answer(&self, token: &str, allow: bool, now: u64) -> bool {
        let token = digest(token);
        let mut attempts = self.attempts.lock().expect("renewal lock poisoned");
        let Some(attempt) = attempts
            .values_mut()
            .find(|attempt| attempt.expires_at > now && attempt.answers.contains(&token))
        else {
            return false;
        };
        match (allow, attempt.stage) {
            (false, _) => attempt.stage = Stage::Denied,
            (true, Stage::Waiting { until, .. }) if until > now => {
                attempt.stage = Stage::Proven("pwd");
            }
            // Another product already allowed it.
            (true, Stage::Proven(_)) => {}
            (true, _) => return false,
        }
        true
    }

    /// Ends every attempt for this address, in every browser.
    fn finish(&self, label: &str) {
        self.attempts
            .lock()
            .expect("renewal lock poisoned")
            .retain(|(_, stored), _| stored != label);
    }

    async fn call<T: serde::de::DeserializeOwned>(
        &self,
        uri: Url,
        client_id: &str,
        token: String,
    ) -> Option<T> {
        let response = self
            .http
            .post(uri)
            .header(reqwest::header::CONTENT_TYPE, "application/jwt")
            .body(token)
            .send()
            .await;
        match response {
            Ok(response) if response.status().is_success() => response.json().await.ok(),
            Ok(response) => {
                warn!(client = %client_id, status = %response.status(), "a sign-in request was refused");
                None
            }
            Err(_) => {
                warn!(client = %client_id, "a client did not answer a sign-in request");
                None
            }
        }
    }
}

fn signed(
    state: &AppState,
    client_id: &str,
    now: u64,
    expires_at: u64,
    request: &serde_json::Value,
) -> Option<String> {
    let claims = serde_json::json!({
        "iss": state.config.issuer_id(),
        "aud": client_id,
        "iat": now,
        "exp": expires_at,
        "jti": random_token(16)?,
        "request": request,
    });
    Some(sign_jwt_typed(
        &state.config.signing_key,
        &state.config.key_id,
        TOKEN_TYPE,
        &claims,
    ))
}

#[derive(Deserialize)]
struct Redeemed {
    sub: String,
}

/// The person whose live session at `client` issued `code` for the sign-in
/// request with this `nonce`. The client answers once per code.
pub(super) async fn redeem_session(
    state: &AppState,
    client: &Client,
    code: &str,
    nonce: &str,
    now: u64,
) -> Option<Identity> {
    let uri = client.sign_in_uri.clone()?;
    let request = serde_json::json!({ "type": "redeem", "code": code, "nonce": nonce });
    let token = signed(state, &client.client_id, now, now + 60, &request)?;
    let answer: Redeemed = state.renewals.call(uri, &client.client_id, token).await?;
    // Only a subject AIS itself gave this client names anybody.
    let subject = state
        .store
        .subject_for(&client.client_id, &answer.sub)
        .await
        .ok()??;
    state.store.identity_of(&subject).await.ok()?
}

#[derive(Deserialize)]
struct Asked {
    active: bool,
}

/// Asks every product that knows the person. Answers with the digests of the
/// tokens held by those with a live session.
async fn ask(ctx: &Ctx<'_>, identity: &Identity, number: u8) -> Option<Vec<[u8; 32]>> {
    let state = ctx.state;
    let known_by = state
        .store
        .issued_subjects_of(&identity.subject)
        .await
        .ok()?;
    let mut calls = JoinSet::new();
    for (client_id, sub) in known_by {
        let Some(uri) = state
            .config
            .clients
            .get(&client_id)
            .and_then(|client| client.sign_in_uri.clone())
        else {
            continue;
        };
        let answer_token = random_token(32)?;
        let expires_at = ctx.now + ANSWER_TTL;
        let request = serde_json::json!({
            "type": "approve",
            "sub": sub,
            "product": ctx.client.name,
            "number": number,
            "answer_uri": format!("{}/sign-in/answer", state.config.issuer_id()),
            "answer_token": answer_token,
        });
        let token = signed(state, &client_id, ctx.now, expires_at, &request)?;
        let renewals = state.renewals.clone();
        calls.spawn(async move {
            let asked: Option<Asked> = renewals.call(uri, &client_id, token).await;
            asked
                .is_some_and(|asked| asked.active)
                .then(|| digest(&answer_token))
        });
    }
    let mut answers = Vec::new();
    while let Some(answer) = calls.join_next().await {
        answers.extend(answer.ok().flatten());
    }
    Some(answers)
}

fn address_key(ctx: &Ctx<'_>, identity: &Identity) -> Option<Key> {
    key(&ctx.request.browser, &identity.pub_dress)
}

fn unavailable(ctx: &Ctx<'_>) -> Response {
    ctx.error(StatusCode::SERVICE_UNAVAILABLE, Message::Unavailable)
}

fn slug_of(identity: &Identity) -> String {
    identity
        .pub_dress
        .parse::<PubDress>()
        .map(|address| address.slug().to_owned())
        .unwrap_or_default()
}

fn renew_step(
    ctx: &Ctx<'_>,
    identity: &Identity,
    status: StatusCode,
    message: Option<Message>,
) -> Response {
    ctx.render(
        status,
        message,
        Step::Renew {
            pub_dress: &identity.pub_dress,
            slug: &slug_of(identity),
        },
    )
}

fn password_step(ctx: &Ctx<'_>, identity: &Identity, message: Option<Message>) -> Response {
    ctx.sign_in_step(
        &identity.pub_dress,
        &slug_of(identity),
        message,
        StatusCode::OK,
    )
}

fn await_step(ctx: &Ctx<'_>, identity: &Identity, number: u8) -> Response {
    ctx.render(
        StatusCode::OK,
        None,
        Step::Await {
            pub_dress: &identity.pub_dress,
            slug: &slug_of(identity),
            number,
        },
    )
}

fn denied(ctx: &Ctx<'_>) -> Response {
    ctx.error(StatusCode::FORBIDDEN, Message::SignInDenied)
}

/// Records a proof and shows the new password form.
pub(super) fn prove(ctx: &Ctx<'_>, identity: &Identity, method: &'static str) -> Response {
    let Some(key) = address_key(ctx, identity) else {
        return unavailable(ctx);
    };
    if ctx
        .state
        .renewals
        .advance(&key, Stage::Proven(method), ctx.now)
    {
        renew_step(ctx, identity, StatusCode::OK, None)
    } else if ctx.state.renewals.stage(&key, ctx.now) == Some(Stage::Denied) {
        denied(ctx)
    } else {
        unavailable(ctx)
    }
}

/// The next step for a person who named their address, or, with
/// `password_ok`, who also gave the old password. The old password alone
/// never passes while a product holds a live session.
pub(super) async fn begin(ctx: &Ctx<'_>, identity: &Identity, password_ok: bool) -> Response {
    let Some(key) = address_key(ctx, identity) else {
        return unavailable(ctx);
    };
    let renewals = &ctx.state.renewals;
    let mut stage = renewals.stage(&key, ctx.now);
    // A live session here, but another address was named: its old password
    // proves it, as the person is already present in the product.
    if stage.is_none() && ctx.request.session_here {
        stage = Some(Stage::PasswordAllowed);
    }
    if stage.is_none() {
        let limiter = &ctx.state.limiter;
        if !limiter.allow(&format!("ask:source:{}", ctx.source), ctx.now, 20, 15 * 60)
            || !limiter.allow(&format!("ask:address:{}", key.1), ctx.now, 5, 15 * 60)
        {
            return ctx.error(StatusCode::TOO_MANY_REQUESTS, Message::RateLimited);
        }
        let Some([random]) = random_bytes::<1>() else {
            return unavailable(ctx);
        };
        let number = 10 + random % 90;
        let Some(answers) = ask(ctx, identity, number).await else {
            return unavailable(ctx);
        };
        let next = if answers.is_empty() {
            Stage::PasswordAllowed
        } else {
            Stage::Waiting {
                number,
                until: ctx.now + ANSWER_TTL,
            }
        };
        if !renewals.put(key, next, answers, ctx.now) {
            return unavailable(ctx);
        }
        stage = Some(next);
    }
    match stage {
        Some(Stage::Waiting { number, .. }) => await_step(ctx, identity, number),
        Some(Stage::PasswordAllowed) if password_ok => prove(ctx, identity, "pwd"),
        Some(Stage::PasswordAllowed) | None => password_step(ctx, identity, None),
        Some(Stage::Proven(_)) => renew_step(ctx, identity, StatusCode::OK, None),
        Some(Stage::Denied) => denied(ctx),
    }
}

/// The person a posted step names, with the stage this browser reached.
async fn posted(ctx: &Ctx<'_>, form: &SubmitForm) -> Result<(Identity, Key, Stage), Box<Response>> {
    let expired = || Box::new(ctx.error(StatusCode::BAD_REQUEST, Message::Expired));
    let unavailable = || Box::new(unavailable(ctx));
    let key = key(&ctx.request.browser, &form.pub_dress).ok_or_else(expired)?;
    let stage = ctx
        .state
        .renewals
        .stage(&key, ctx.now)
        .ok_or_else(expired)?;
    let address = form.pub_dress.parse::<PubDress>().map_err(|_| expired())?;
    let identity = ctx
        .state
        .store
        .find(&address)
        .await
        .map_err(|_| unavailable())?
        .ok_or_else(expired)?;
    // Renewed in another browser meanwhile: this proof is spent.
    match ctx.state.store.needs_renewal(&identity.subject).await {
        Ok(true) => Ok((identity, key, stage)),
        Ok(false) => Err(expired()),
        Err(_) => Err(unavailable()),
    }
}

/// `step=await`: the waiting page asks whether a product answered.
pub(super) async fn wait(ctx: &Ctx<'_>, form: &SubmitForm) -> Response {
    let (identity, _, stage) = match posted(ctx, form).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    match stage {
        Stage::Waiting { number, .. } => await_step(ctx, &identity, number),
        Stage::PasswordAllowed => password_step(ctx, &identity, Some(Message::NoAnswer)),
        Stage::Proven(_) => renew_step(ctx, &identity, StatusCode::OK, None),
        Stage::Denied => denied(ctx),
    }
}

/// `step=renew`: stores the new password and signs the person in.
pub(super) async fn renew(ctx: &Ctx<'_>, form: &SubmitForm) -> Response {
    let (identity, key, stage) = match posted(ctx, form).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    let method = match stage {
        Stage::Proven(method) => method,
        Stage::Denied => return denied(ctx),
        _ => return ctx.error(StatusCode::BAD_REQUEST, Message::Expired),
    };
    if !ctx.state.limiter.allow(
        &format!("renew:source:{}", ctx.source),
        ctx.now,
        20,
        15 * 60,
    ) {
        return renew_step(
            ctx,
            &identity,
            StatusCode::TOO_MANY_REQUESTS,
            Some(Message::RateLimited),
        );
    }
    let state = ctx.state;
    let still_proven = || state.renewals.stage(&key, ctx.now) == Some(stage);
    if let Err((status, message)) = replace_password(
        state,
        &identity,
        &form.password,
        &form.password_confirm,
        ctx.now,
        still_proven,
    )
    .await
    {
        if state.renewals.stage(&key, ctx.now) == Some(Stage::Denied) {
            return denied(ctx);
        }
        return renew_step(ctx, &identity, status, Some(message));
    }
    state.renewals.finish(&key.1);
    // Products end every session of the person on this event, so it goes out
    // before the new session can exist.
    let _ = tokio::time::timeout(DELIVERY_TIMEOUT, state.events.deliver_due(ctx.now)).await;
    complete_with_method(ctx, &identity, method).await
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Decision {
    Allow,
    Deny,
}

#[derive(Deserialize)]
pub(super) struct Answer {
    answer_token: String,
    decision: Decision,
}

/// `POST /sign-in/answer`: what the person chose in a product. The token is
/// the authority: AIS gave it to that product alone, for this question.
pub(super) async fn answer(State(state): State<AppState>, Json(answer): Json<Answer>) -> Response {
    let allow = matches!(answer.decision, Decision::Allow);
    if state
        .renewals
        .answer(&answer.answer_token, allow, super::now())
    {
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn waiting(renewals: &Renewals) -> Key {
        let key = key("browser", "0x0sky").unwrap();
        let stage = Stage::Waiting {
            number: 42,
            until: 120,
        };
        assert!(renewals.put(key.clone(), stage, vec![digest("one"), digest("two")], 0));
        key
    }

    #[test]
    fn any_denial_stops_even_after_an_allow() {
        let renewals = Renewals::new();
        let key = waiting(&renewals);
        assert!(!renewals.answer("other", true, 1));
        assert!(renewals.answer("one", true, 1));
        assert_eq!(renewals.stage(&key, 1), Some(Stage::Proven("pwd")));
        assert!(renewals.answer("two", false, 2));
        assert!(!renewals.answer("one", true, 3));
        assert!(!renewals.advance(&key, Stage::Proven("pwd"), 3));
        assert_eq!(renewals.stage(&key, 3), Some(Stage::Denied));
    }

    #[test]
    fn an_unanswered_question_leaves_the_old_password() {
        let renewals = Renewals::new();
        let key = waiting(&renewals);
        assert_eq!(renewals.stage(&key, 120), Some(Stage::PasswordAllowed));
        assert!(!renewals.answer("one", true, 121));
        assert!(renewals.answer("one", false, 121));
        assert_eq!(renewals.stage(&key, 121), Some(Stage::Denied));
    }
}
