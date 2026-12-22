// © 2026 aiaiaiai · aiaiaiai.org
// SPDX-License-Identifier: Apache-2.0

//! Connected profiles (docs/meta-connected-profiles.md): the page where a
//! person ties their social profiles to their identity and says which product
//! may publish to which of them.
//!
//! The provider's own consent screen proves who holds a profile. AIS reads the
//! profile's id and handle with the token it gets for that, then drops the
//! token: it is never stored, logged or passed on. Permissions leave AIS as
//! signed security events to the products that route publications.

use std::time::Duration;

use reqwest::{Client as Http, redirect::Policy};

use super::*;
use crate::{
    accounts_page::{self, Notice},
    config::{ConfigError, Publication},
    security_events::profile_permission,
    store::{ConnectOutcome, ProfileLevel, ProfileProvider, StoreError, VerifiedProfile},
};

const SESSION_COOKIE: &str = "__Host-ais_accounts";
/// Ties the sign-in form to the browser that opened it, so another site
/// cannot sign a person in to somebody else's account.
const FORM_COOKIE: &str = "__Host-ais_accounts_form";
const SESSION_TTL: u64 = 15 * 60;
const FORM_TTL: u64 = 15 * 60;
const CONNECT_TTL: u64 = 10 * 60;
const MAX_SESSIONS: usize = 10_000;
const PAGE: &str = "/accounts";
const THREADS_CALLBACK: &str = "/accounts/threads/callback";
const THREADS_AUTHORIZE: &str = "https://threads.com/oauth/authorize";
const THREADS_API: &str = "https://graph.threads.com";
/// Identity only. Publishing needs a permission of its own, and AIS never
/// publishes.
const THREADS_SCOPE: &str = "threads_basic";

const ID_KEY: &str = "AIS_THREADS_APP_ID";
const SECRET_KEY: &str = "AIS_THREADS_APP_SECRET";

/// The registered Threads app. Threads takes no PKCE verifier in place of the
/// secret, so the code exchange cannot do without it.
#[derive(Clone)]
pub(crate) struct ThreadsApp {
    id: String,
    secret: String,
}

impl ThreadsApp {
    pub(crate) fn from_lookup(
        get: &impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, ConfigError> {
        match (get(ID_KEY), get(SECRET_KEY)) {
            (None, None) => Ok(None),
            (Some(id), Some(secret))
                if id.parse::<u64>().is_ok_and(|value| value > 0) && !secret.trim().is_empty() =>
            {
                Ok(Some(Self { id, secret }))
            }
            _ => Err(ConfigError::Provider(ID_KEY, SECRET_KEY)),
        }
    }
}

#[derive(Clone)]
pub(super) struct Accounts {
    http: Http,
    threads_api: String,
    // Sessions last minutes and live in this process; a restart only means
    // the person signs in again.
    sessions: Arc<Mutex<HashMap<[u8; 32], Session>>>,
}

#[derive(Clone)]
struct Session {
    subject: [u8; 32],
    pub_dress: String,
    csrf: String,
    expires_at: u64,
    step: ConnectStep,
}

#[derive(Clone)]
enum ConnectStep {
    Idle,
    Redirected {
        state: String,
        expires_at: u64,
    },
    Exchanging(String),
    Verified {
        profile: VerifiedProfile,
        proof: String,
    },
}

impl Accounts {
    pub(super) fn new() -> Self {
        Self {
            http: Http::builder()
                .redirect(Policy::none())
                .timeout(Duration::from_secs(8))
                .build()
                .expect("profile HTTP client"),
            threads_api: THREADS_API.to_owned(),
            sessions: Arc::default(),
        }
    }

    #[cfg(test)]
    pub(super) fn with_threads_api(base: &str) -> Self {
        Self {
            threads_api: base.to_owned(),
            ..Self::new()
        }
    }

    fn insert(&self, session: Session, now: u64) -> Option<String> {
        let token = random_token(32)?;
        let mut sessions = self.sessions.lock().expect("account session lock poisoned");
        sessions.retain(|_, session| session.expires_at > now);
        if sessions.len() >= MAX_SESSIONS {
            return None;
        }
        sessions.insert(digest(&token), session);
        Some(token)
    }

    fn with<T>(
        &self,
        headers: &HeaderMap,
        now: u64,
        act: impl FnOnce(&mut Session) -> T,
    ) -> Option<T> {
        let key = digest(&read_cookie(headers, SESSION_COOKIE)?);
        let mut sessions = self.sessions.lock().expect("account session lock poisoned");
        sessions
            .get_mut(&key)
            .filter(|session| session.expires_at > now)
            .map(act)
    }

    fn remove(&self, headers: &HeaderMap) {
        if let Some(token) = read_cookie(headers, SESSION_COOKIE) {
            self.sessions
                .lock()
                .expect("account session lock poisoned")
                .remove(&digest(&token));
        }
    }

    /// A password change ends every open account page of the person.
    pub(super) fn forget(&self, subject: &[u8; 32]) {
        self.sessions
            .lock()
            .expect("account session lock poisoned")
            .retain(|_, session| session.subject != *subject);
    }
}

fn digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn same(left: &str, right: &str) -> bool {
    left.as_bytes().ct_eq(right.as_bytes()).into()
}

fn callback_uri(config: &Config) -> String {
    format!("{}{THREADS_CALLBACK}", config.issuer_id())
}

fn sign_in(
    language: Language,
    status: StatusCode,
    message: Option<Message>,
    address: &str,
) -> Response {
    let Some(form) = random_token(32) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let mut response = accounts_page::sign_in(language, status, message, address, &form);
    append_cookie(&mut response, &cookie(FORM_COOKIE, &form, FORM_TTL));
    response
}

async fn overview(
    state: &AppState,
    language: Language,
    session: &Session,
    status: StatusCode,
    notice: Option<Notice>,
) -> Response {
    let profiles = match state.store.connected_profiles(&session.subject).await {
        Ok(profiles) => profiles,
        Err(error) => {
            tracing::error!(%error, "reading connected profiles failed");
            return sign_in(
                language,
                StatusCode::SERVICE_UNAVAILABLE,
                Some(Message::Unavailable),
                "",
            );
        }
    };
    let pending = match &session.step {
        ConnectStep::Verified { profile, proof } => Some((profile, proof.as_str())),
        _ => None,
    };
    accounts_page::overview(
        &accounts_page::Overview {
            language,
            pub_dress: &session.pub_dress,
            csrf: &session.csrf,
            profiles: &profiles,
            pending,
            can_connect: state.config.threads_app.is_some(),
            products: &publishing_products(&state.config),
            notice,
        },
        status,
    )
}

/// The products a person may let publish, as (client id, name). Empty while
/// no router is registered: a permission nobody would hear about is not
/// offered.
fn publishing_products(config: &Config) -> Vec<(&str, &str)> {
    let routed = config
        .clients
        .values()
        .any(|client| client.publication == Some(Publication::Router));
    let mut products: Vec<_> = config
        .clients
        .values()
        .filter(|client| routed && client.publication == Some(Publication::Producer))
        .map(|client| (client.client_id.as_str(), client.name.as_str()))
        .collect();
    products.sort_unstable();
    products
}

/// `GET /accounts`.
pub(super) async fn show(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !on_issuer_host(&state, &headers) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let language = Language::from(&headers);
    match state
        .accounts
        .with(&headers, now(), |session| session.clone())
    {
        Some(session) => overview(&state, language, &session, StatusCode::OK, None).await,
        None => sign_in(language, StatusCode::OK, None, ""),
    }
}

#[derive(Deserialize)]
pub(super) struct SignInForm {
    form: String,
    pub_dress: String,
    password: String,
}

/// `POST /accounts/session`: the ordinary password check, under the ordinary
/// sign-in limits.
pub(super) async fn open_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<SignInForm>,
) -> Response {
    if !on_issuer_host(&state, &headers) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let language = Language::from(&headers);
    if !read_cookie(&headers, FORM_COOKIE).is_some_and(|cookie| same(&cookie, &form.form)) {
        return sign_in(
            language,
            StatusCode::BAD_REQUEST,
            Some(Message::Expired),
            "",
        );
    }
    let now = now();
    let identity =
        match check_password(&state, &headers, &form.pub_dress, &form.password, now).await {
            Ok(identity) => identity,
            Err(refusal) => {
                return sign_in(
                    language,
                    refusal.status,
                    Some(refusal.message),
                    &refusal.address,
                );
            }
        };
    let unavailable = || {
        sign_in(
            language,
            StatusCode::SERVICE_UNAVAILABLE,
            Some(Message::Unavailable),
            "",
        )
    };
    let Some(csrf) = random_token(32) else {
        return unavailable();
    };
    state.accounts.remove(&headers);
    let session = Session {
        subject: identity.subject,
        pub_dress: identity.pub_dress,
        csrf,
        expires_at: now + SESSION_TTL,
        step: ConnectStep::Idle,
    };
    let Some(token) = state.accounts.insert(session, now) else {
        return unavailable();
    };
    let mut response = redirect(PAGE);
    append_cookie(&mut response, &cookie(SESSION_COOKIE, &token, SESSION_TTL));
    append_cookie(&mut response, &cookie(FORM_COOKIE, "", 0));
    response
}

#[derive(Deserialize)]
pub(super) struct ActionForm {
    csrf: String,
    #[serde(default)]
    profile: String,
    #[serde(default)]
    product: String,
    #[serde(default)]
    allow: String,
    #[serde(default)]
    level: String,
    #[serde(default)]
    proof: String,
}

/// The session behind a posted form, when the form came from its own page.
fn acting(
    state: &AppState,
    headers: &HeaderMap,
    csrf: &str,
    now: u64,
) -> Result<Session, Box<Response>> {
    if !on_issuer_host(state, headers) {
        return Err(StatusCode::NOT_FOUND.into_response().into());
    }
    state
        .accounts
        .with(headers, now, |session| session.clone())
        .filter(|session| same(&session.csrf, csrf))
        .ok_or_else(|| {
            sign_in(
                Language::from(headers),
                StatusCode::UNAUTHORIZED,
                Some(Message::Expired),
                "",
            )
            .into()
        })
}

pub(super) async fn close_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<ActionForm>,
) -> Response {
    if let Err(response) = acting(&state, &headers, &form.csrf, now()) {
        return *response;
    }
    state.accounts.remove(&headers);
    let mut response = redirect(PAGE);
    append_cookie(&mut response, &cookie(SESSION_COOKIE, "", 0));
    response
}

/// `GET /accounts/threads/start`: a link, not a form, because `form-action`
/// would also have to allow every host Meta redirects through. Starting
/// changes nothing: the profile is tied only by the confirmation that follows.
pub(super) async fn start_threads(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !on_issuer_host(&state, &headers) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let now = now();
    let (Some(app), Some(oauth_state)) = (&state.config.threads_app, random_token(32)) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !state.limiter.allow(
        &format!("profile-start:{}", request_source(&headers)),
        now,
        30,
        60,
    ) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let started = state.accounts.with(&headers, now, |session| {
        session.step = ConnectStep::Redirected {
            state: oauth_state.clone(),
            expires_at: now + CONNECT_TTL,
        };
    });
    if started.is_none() {
        return redirect(PAGE);
    }
    let mut url = Url::parse(THREADS_AUTHORIZE).expect("static authorization URL");
    url.query_pairs_mut()
        .append_pair("client_id", &app.id)
        .append_pair("redirect_uri", &callback_uri(&state.config))
        .append_pair("scope", THREADS_SCOPE)
        .append_pair("response_type", "code")
        .append_pair("state", &oauth_state);
    redirect(url.as_str())
}

#[derive(Deserialize)]
pub(super) struct Callback {
    state: Option<String>,
    code: Option<String>,
}

/// `GET /accounts/threads/callback`: reads who was authorized and shows it for
/// confirmation. Nothing is stored yet.
pub(super) async fn threads_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(callback): Query<Callback>,
) -> Response {
    if !on_issuer_host(&state, &headers) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let language = Language::from(&headers);
    let now = now();
    let supplied = callback.state.unwrap_or_default();
    // The state is spent whatever comes next.
    let session = state
        .accounts
        .with(&headers, now, |session| {
            let ours = matches!(&session.step, ConnectStep::Redirected { state, expires_at }
                if *expires_at > now && same(state, &supplied));
            ours.then(|| {
                session.step = ConnectStep::Exchanging(supplied.clone());
                session.clone()
            })
        })
        .flatten();
    let Some(session) = session else {
        return sign_in(
            language,
            StatusCode::BAD_REQUEST,
            Some(Message::Expired),
            "",
        );
    };
    let code = callback
        .code
        .filter(|code| (1..=2048).contains(&code.len()));
    let verified = match (&state.config.threads_app, code) {
        (Some(app), Some(code)) => read_threads_profile(&state, app, &code).await,
        _ => None,
    };
    let Some(profile) = verified else {
        state.accounts.with(&headers, super::now(), |session| {
            if matches!(&session.step, ConnectStep::Exchanging(state) if same(state, &supplied)) {
                session.step = ConnectStep::Idle;
            }
        });
        return overview(
            &state,
            language,
            &session,
            StatusCode::BAD_GATEWAY,
            Some(Notice::NotConnected),
        )
        .await;
    };
    let Some(proof) = random_token(32) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let kept = state.accounts.with(&headers, super::now(), |session| {
        if matches!(&session.step, ConnectStep::Exchanging(state) if same(state, &supplied)) {
            session.step = ConnectStep::Verified { profile, proof };
            true
        } else {
            false
        }
    });
    if kept != Some(true) {
        return sign_in(
            language,
            StatusCode::BAD_REQUEST,
            Some(Message::Expired),
            "",
        );
    }
    redirect(PAGE)
}

/// Asks Threads itself which profile the code belongs to.
async fn read_threads_profile(
    state: &AppState,
    app: &ThreadsApp,
    code: &str,
) -> Option<VerifiedProfile> {
    #[derive(Deserialize)]
    struct Token {
        access_token: String,
    }
    #[derive(Deserialize)]
    struct Me {
        id: String,
        username: String,
    }
    let accounts = &state.accounts;
    let token = accounts
        .http
        .post(format!("{}/oauth/access_token", accounts.threads_api))
        .form(&[
            ("client_id", app.id.as_str()),
            ("client_secret", app.secret.as_str()),
            ("code", code),
            ("grant_type", "authorization_code"),
            ("redirect_uri", callback_uri(&state.config).as_str()),
        ])
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .json::<Token>()
        .await
        .ok()?;
    let me = accounts
        .http
        .get(format!(
            "{}/v1.0/me?fields=id,username",
            accounts.threads_api
        ))
        .bearer_auth(token.access_token)
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .json::<Me>()
        .await
        .ok()?;
    let id_ok = (1..=32).contains(&me.id.len()) && me.id.bytes().all(|b| b.is_ascii_digit());
    let name_ok = (1..=64).contains(&me.username.len())
        && me
            .username
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_'));
    (id_ok && name_ok).then(|| VerifiedProfile {
        provider: ProfileProvider::Threads,
        app_id: app.id.clone(),
        account_id: me.id,
        username: me.username,
    })
}

fn failed(error: &StoreError) -> (StatusCode, Option<Notice>) {
    tracing::error!(%error, "connected profile storage failed");
    (StatusCode::SERVICE_UNAVAILABLE, Some(Notice::Unavailable))
}

/// Sends what was queued, and shows the page again.
async fn settle(
    state: &AppState,
    headers: &HeaderMap,
    session: &Session,
    (status, notice): (StatusCode, Option<Notice>),
    now: u64,
) -> Response {
    if status == StatusCode::OK {
        let sender = state.events.clone();
        tokio::spawn(async move { sender.deliver_due(now).await });
        return redirect(PAGE);
    }
    overview(state, Language::from(headers), session, status, notice).await
}

/// `POST /accounts/confirm`: ties the profile Threads named to the person.
pub(super) async fn confirm(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<ActionForm>,
) -> Response {
    let now = now();
    let mut session = match acting(&state, &headers, &form.csrf, now) {
        Ok(session) => session,
        Err(response) => return *response,
    };
    let level = match form.level.as_str() {
        "main" => ProfileLevel::Main,
        "managed" => ProfileLevel::Managed,
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    let step = state.accounts.with(&headers, now, |session| {
        let current = matches!(&session.step, ConnectStep::Verified { proof, .. }
            if same(proof, &form.proof));
        if current {
            Some(std::mem::replace(&mut session.step, ConnectStep::Idle))
        } else {
            None
        }
    });
    session.step = ConnectStep::Idle;
    let Some(Some(ConnectStep::Verified { profile, .. })) = step else {
        return redirect(PAGE);
    };
    let config = &state.config;
    let keys = &state.keys;
    let outcome = state
        .store
        .connect_profile(&session.subject, &profile, level, now, &|change| {
            profile_permission(config, keys, &session.subject, change, now)
        })
        .await;
    let result = match outcome {
        Ok(ConnectOutcome::Connected) => (StatusCode::OK, None),
        Ok(ConnectOutcome::SomeoneElses) => (StatusCode::CONFLICT, Some(Notice::SomeoneElses)),
        Ok(ConnectOutcome::MainTaken) => (StatusCode::CONFLICT, Some(Notice::MainTaken)),
        Err(error) => failed(&error),
    };
    settle(&state, &headers, &session, result, now).await
}

/// `POST /accounts/cancel`: forgets a profile read but not confirmed.
pub(super) async fn cancel(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<ActionForm>,
) -> Response {
    let now = now();
    if let Err(response) = acting(&state, &headers, &form.csrf, now) {
        return *response;
    }
    state
        .accounts
        .with(&headers, now, |session| session.step = ConnectStep::Idle);
    redirect(PAGE)
}

/// `POST /accounts/permission`: lets one product publish to one profile, or
/// stops it. Stopping works even for a product no longer registered.
pub(super) async fn permission(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<ActionForm>,
) -> Response {
    let now = now();
    let session = match acting(&state, &headers, &form.csrf, now) {
        Ok(session) => session,
        Err(response) => return *response,
    };
    let allowed = match form.allow.as_str() {
        "yes" => true,
        "no" => false,
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    if allowed
        && !publishing_products(&state.config)
            .iter()
            .any(|(id, _)| *id == form.product)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let (config, keys) = (&state.config, &state.keys);
    let outcome = state
        .store
        .set_profile_permission(
            &session.subject,
            &form.profile,
            &form.product,
            allowed,
            now,
            &|change| profile_permission(config, keys, &session.subject, change, now),
        )
        .await;
    let result = match outcome {
        Ok(true) => (StatusCode::OK, None),
        Ok(false) => (StatusCode::NOT_FOUND, Some(Notice::NoSuchProfile)),
        Err(error) => failed(&error),
    };
    settle(&state, &headers, &session, result, now).await
}

/// `POST /accounts/disconnect`: unties one profile and takes back every
/// permission on it. The person's other profiles are untouched.
pub(super) async fn disconnect(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<ActionForm>,
) -> Response {
    let now = now();
    let session = match acting(&state, &headers, &form.csrf, now) {
        Ok(session) => session,
        Err(response) => return *response,
    };
    let (config, keys) = (&state.config, &state.keys);
    let outcome = state
        .store
        .disconnect_profile(&session.subject, &form.profile, now, &|change| {
            profile_permission(config, keys, &session.subject, change, now)
        })
        .await;
    let result = match outcome {
        Ok(true) => (StatusCode::OK, None),
        Ok(false) => (StatusCode::NOT_FOUND, Some(Notice::NoSuchProfile)),
        Err(error) => failed(&error),
    };
    settle(&state, &headers, &session, result, now).await
}
