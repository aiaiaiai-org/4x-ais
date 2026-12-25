// © 2026 aiaiaiai · aiaiaiai.org
// SPDX-License-Identifier: Apache-2.0

//! The OpenID Connect issuer at `auth.aiaiaiai.org`: authorization code with
//! PKCE (S256 only), a pairwise `sub` per client and EdDSA `id_token`s. The
//! token contract is the one `nilx-one/core`'s `aiaiaiai_sign_in` verifies.

pub(crate) mod accounts;
pub(crate) mod provider;
mod renewal;

use std::{
    collections::HashMap,
    str::FromStr as _,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Form, Json, Router,
    extract::{Path, Query, State},
    http::{
        HeaderMap, HeaderValue, StatusCode, Uri,
        header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, HOST, LOCATION, SET_COOKIE},
    },
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use nilxone_contracts::{PubDress, PubDressLabel};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use url::Url;

use crate::{
    config::{Client, Config, Skin},
    crypto::{Keys, random_token, sign_jwt, sign_jwt_typed},
    limiter::Limiter,
    page::{self, Language, Message, Step, View, World},
    password::{PasswordEngine, PolicyError},
    product_token::{self, ASSERTION_TYPE, GrantError, TOKEN_TTL},
    store::{DISCRIMINATORS, Identity, Registration, Store},
};

/// Binds an authorization request to the browser that opened it, so a form
/// posted from another site cannot finish someone else's sign-in.
const BROWSER_COOKIE: &str = "__Host-ais_authz";
/// Remembers the last address on this origin. A hint, never authentication.
const HINT_COOKIE: &str = "__Host-ais_hint";
const REQUEST_DOMAIN: &str = "authorization-request";
const ASSIGNMENT_DOMAIN: &str = "address-assignment";
const HINT_DOMAIN: &str = "address-hint";
const REQUEST_TTL: u64 = 15 * 60;
const CODE_TTL: u64 = 60;
const ID_TOKEN_TTL: u64 = 5 * 60;
const HINT_TTL: u64 = 180 * 24 * 60 * 60;
const MAX_PARAMETER_BYTES: usize = 512;
const MAX_TELEGRAM_INIT_DATA_BYTES: usize = 4096;
const MAX_PENDING_CODES: usize = 10_000;
const STYLESHEET: &str = include_str!("../static/auth.css");

/// A code waiting for its single exchange. The pairwise subject is fixed at
/// sign-in, so nothing that happens before the exchange changes who it names.
#[derive(Clone)]
struct PendingCode {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    nonce: String,
    subject: String,
    pub_dress: Option<String>,
    /// Whether the person's linked Telegram account is the one the request
    /// named in `telegram_binding_hint`.
    telegram_binding: bool,
    telegram_binding_hint: Option<String>,
    /// Telegram's initData from the page, passed through to the client.
    telegram_init_data: Option<String>,
    auth_method: &'static str,
    auth_time: u64,
    expires_at: u64,
}

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) config: Arc<Config>,
    pub(crate) keys: Keys,
    pub(crate) store: Store,
    passwords: PasswordEngine,
    limiter: Limiter,
    dummy_hash: Arc<str>,
    // Codes live sixty seconds in this process; a restart only means the
    // person signs in again.
    codes: Arc<Mutex<HashMap<[u8; 32], PendingCode>>>,
    providers: provider::ProviderFlows,
    accounts: accounts::Accounts,
    renewals: renewal::Renewals,
    events: crate::security_events::EventSender,
}

pub fn router(config: Config, store: Store) -> Router {
    router_with(
        config,
        store,
        provider::ProviderFlows::new(),
        accounts::Accounts::new(),
    )
}

#[cfg(test)]
pub(crate) fn router_for_provider_test(config: Config, store: Store) -> Router {
    router_with(
        config,
        store,
        provider::ProviderFlows::for_test(),
        accounts::Accounts::new(),
    )
}

/// The service with Threads answering at `threads_api`.
#[cfg(test)]
pub(crate) fn router_for_accounts_test(config: Config, store: Store, threads_api: &str) -> Router {
    router_with(
        config,
        store,
        provider::ProviderFlows::new(),
        accounts::Accounts::with_threads_api(threads_api),
    )
}

fn router_with(
    config: Config,
    store: Store,
    providers: provider::ProviderFlows,
    accounts: accounts::Accounts,
) -> Router {
    let passwords = PasswordEngine::new(&config.password_pepper);
    let dummy_hash = passwords
        .hash("ais constant-shape dummy password")
        .expect("password hashing must initialize");
    let config = Arc::new(config);
    let state = AppState {
        keys: Keys::derive(&config.secret),
        events: crate::security_events::EventSender::new(config.clone(), store.clone()),
        config,
        store,
        passwords,
        limiter: Limiter::default(),
        dummy_hash: Arc::from(dummy_hash),
        codes: Arc::default(),
        providers,
        accounts,
        renewals: renewal::Renewals::new(),
    };
    Router::new()
        .route("/", get(|| async { page::landing() }))
        .route("/healthz", get(|| async { "ok\n" }))
        .route("/static/auth.css", get(stylesheet))
        .route("/static/credential-autofill.js", get(credential_autofill))
        .route("/static/0x1-avaia.js", get(avaia_script))
        .route("/static/sign-in-wait.js", get(sign_in_wait_script))
        .route("/sign-in/answer", post(renewal::answer))
        .route("/static/telegram.js", get(telegram_script))
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/.well-known/jwks.json", get(jwks))
        .route("/authorize", get(authorize).post(submit))
        .route("/0x1", get(one_entry))
        .route("/0x1/provider/{provider}/callback", get(provider::callback))
        .route("/password", get(password_form).post(change_password))
        .route("/accounts", get(accounts::show))
        .route("/accounts/session", post(accounts::open_session))
        .route("/accounts/sign-out", post(accounts::close_session))
        .route("/accounts/threads/start", get(accounts::start_threads))
        .route(
            "/accounts/threads/callback",
            get(accounts::threads_callback),
        )
        .route("/accounts/confirm", post(accounts::confirm))
        .route("/accounts/cancel", post(accounts::cancel))
        .route("/accounts/permission", post(accounts::permission))
        .route("/accounts/disconnect", post(accounts::disconnect))
        .route("/{entry}", get(client_entry))
        .route("/0x1/telegram/result", get(telegram_result))
        .route("/token", post(token))
        .route("/family/pass", post(crate::pass::issue))
        .route("/family/accounts", post(crate::family::put))
        .route("/family/link", post(crate::family::link))
        .route("/family/bond/profile", post(crate::family::bond_profile))
        .route(
            "/family/bond/context",
            post(crate::family::put_bond_context),
        )
        .route(
            "/family/telegram-identity",
            post(crate::telegram_identity::resolve),
        )
        .route(
            "/family/telegram-link",
            post(crate::telegram_purchase::report_link),
        )
        .route(
            "/family/telegram-purchase",
            post(crate::telegram_purchase::authorize),
        )
        .with_state(state)
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

/// Core sends only the client. The page reads how the sign-in went from
/// Core's progress route, with the state Core put in the fragment.
#[derive(Deserialize)]
struct ResultQuery {
    client_id: String,
}

async fn telegram_result(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ResultQuery>,
) -> Response {
    if !on_issuer_host(&state, &headers) || World::of(&query.client_id) != World::OneX {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(client) = state.config.clients.get(&query.client_id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(callback) = client.telegram_binding_redirect_uri.as_deref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    crate::telegram_result::callback_page(&origin_of(callback), client.telegram_bot.as_deref())
}

async fn telegram_script() -> Response {
    let mut response = page::TELEGRAM_FORM_SCRIPT.into_response();
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/javascript; charset=utf-8"),
    );
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    response
}

// A fixed same-origin script for password-manager AutoFill; never interpolates
// or reads a user's password on the server.
async fn credential_autofill() -> Response {
    local_script(page::CREDENTIAL_AUTOFILL_SCRIPT)
}

async fn avaia_script() -> Response {
    local_script(include_str!("../static/0x1-avaia.js"))
}

async fn sign_in_wait_script() -> Response {
    local_script(include_str!("../static/sign-in-wait.js"))
}

fn local_script(script: &'static str) -> Response {
    let mut response = script.into_response();
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/javascript; charset=utf-8"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    response
}

async fn stylesheet() -> Response {
    let mut response = STYLESHEET.into_response();
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/css; charset=utf-8"),
    );
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    response
}

fn public_json(value: serde_json::Value) -> Response {
    let mut response = Json(value).into_response();
    response.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    response
}

async fn discovery(State(state): State<AppState>) -> Response {
    let issuer = state.config.issuer_id();
    public_json(serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/.well-known/jwks.json"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "client_credentials"],
        "subject_types_supported": ["pairwise"],
        "id_token_signing_alg_values_supported": ["EdDSA"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none", "private_key_jwt"],
        "token_endpoint_auth_signing_alg_values_supported": ["EdDSA"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["openid", "pub_dress", "telegram_binding"],
        "0x1_providers_supported": ([provider::Provider::Telegram, provider::Provider::Discord]
            .into_iter()
            .filter(|provider| state.config.provider_clients.enabled(*provider))
            .map(provider::Provider::path)
            .collect::<Vec<_>>()),
        "claims_supported": ["iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "amr", "pub_dress", "telegram_binding"],
    }))
}

async fn jwks(State(state): State<AppState>) -> Response {
    let key = state.config.signing_key.verifying_key();
    public_json(serde_json::json!({ "keys": [{
        "kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA",
        "kid": state.config.key_id,
        "x": URL_SAFE_NO_PAD.encode(key.as_bytes()),
    }]}))
}

// ---------------------------------------------------------------------------
// The authorization request
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct AuthorizeQuery {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    nonce: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    resume: Option<String>,
    provider: Option<provider::Provider>,
    telegram_binding_hint: Option<String>,
    /// A one-time code the client tied to its live session and this `nonce`.
    session_code: Option<String>,
}

/// A validated request, carried through the page as a sealed form field.
#[derive(Clone, Debug, Deserialize, Serialize)]
struct AuthorizationRequest {
    client_id: String,
    redirect_uri: String,
    state: String,
    nonce: String,
    code_challenge: String,
    pub_dress_scope: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    locked_pub_dress: Option<String>,
    /// The hint of a `telegram_binding` request. Defaulted, so a request
    /// sealed before this field existed still opens.
    #[serde(default)]
    telegram_binding_hint: Option<String>,
    browser: String,
    expires_at: u64,
    #[serde(default)]
    provider_registration: bool,
    /// The client proved a live session for this request. It lets another
    /// address be renewed with its old password, without asking elsewhere.
    #[serde(default)]
    session_here: bool,
}

#[derive(Deserialize, Serialize)]
struct Assignment {
    pub_dress: String,
    browser: String,
}

#[derive(Deserialize, Serialize)]
struct Hint {
    pub_dress: String,
    expires_at: u64,
}

fn read_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|pair| {
            let (key, value) = pair.trim().split_once('=')?;
            (key == name && !value.is_empty()).then(|| value.to_owned())
        })
}

fn cookie(name: &str, value: &str, max_age: u64) -> String {
    format!("{name}={value}; Path=/; Max-Age={max_age}; Secure; HttpOnly; SameSite=Lax")
}

fn append_cookie(response: &mut Response, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        response.headers_mut().append(SET_COOKIE, value);
    }
}

fn on_issuer_host(state: &AppState, headers: &HeaderMap) -> bool {
    headers
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|host| host.eq_ignore_ascii_case(&state.config.issuer_host()))
}

fn redirect(location: &str) -> Response {
    let mut response = StatusCode::SEE_OTHER.into_response();
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert(LOCATION, value);
    }
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn redirect_error(redirect_uri: &str, error: &str, client_state: &str) -> Response {
    let Ok(mut location) = Url::parse(redirect_uri) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    {
        let mut query = location.query_pairs_mut();
        query.append_pair("error", error);
        if !client_state.is_empty() && client_state.len() <= MAX_PARAMETER_BYTES {
            query.append_pair("state", client_state);
        }
    }
    redirect(location.as_str())
}

fn origin_of(uri: &str) -> String {
    Url::parse(uri)
        .map(|url| url.origin().ascii_serialization())
        .unwrap_or_default()
}

/// Human-facing 0x1 entry. The relying client must still supply a complete
/// OIDC authorization request (PKCE/state/nonce/registered callback). A bare
/// URL does not confer a product session or silently initiate a login.
///
/// Scope is fixed to the 0x1 client, never inferred from query parameters,
/// the user's public address, or legacy nilx-one client credentials.
async fn one_entry(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(mut query): Query<AuthorizeQuery>,
) -> Response {
    if !on_issuer_host(&state, &headers) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if query.client_id.as_deref().is_some_and(|id| id != "0x1") {
        return StatusCode::BAD_REQUEST.into_response();
    }
    // An address-bar visit has no relying-party PKCE transaction. Show the
    // product entry without inventing state, a code, or a product session.
    if is_address_bar_visit(&query) {
        return page::product_entry(Language::from(&headers), &state.config.issuer_host());
    }
    query.client_id = Some("0x1".to_owned());
    authorize(State(state), headers, Query(query)).await
}

fn is_address_bar_visit(query: &AuthorizeQuery) -> bool {
    query.response_type.is_none()
        && query.client_id.is_none()
        && query.redirect_uri.is_none()
        && query.scope.is_none()
        && query.state.is_none()
        && query.nonce.is_none()
        && query.code_challenge.is_none()
        && query.code_challenge_method.is_none()
        && query.resume.is_none()
        && query.provider.is_none()
}

/// A product's own entry, `/<path>` as its registry record names it. The
/// same rules as the 0x1 entry: the client is fixed by the path, never by
/// the query; an address-bar visit sends the person to the product to start
/// a real sign-in; anything else is the ordinary `/authorize`. An alias
/// redirects to the path with the query kept.
async fn client_entry(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<String>,
    uri: Uri,
) -> Response {
    if !on_issuer_host(&state, &headers) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let clients = state.config.clients.values();
    let Some((client, entry)) = clients
        .filter_map(|client| client.entry.as_ref().map(|entry| (client, entry)))
        .find(|(_, entry)| entry.path == path || entry.aliases.contains(&path))
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if entry.path != path {
        let target = match uri.query() {
            Some(query) => format!("/{}?{query}", entry.path),
            None => format!("/{}", entry.path),
        };
        let Ok(value) = HeaderValue::from_str(&target) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let mut response = StatusCode::PERMANENT_REDIRECT.into_response();
        response.headers_mut().insert(LOCATION, value);
        response
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return response;
    }
    let Ok(Query(mut query)) = Query::<AuthorizeQuery>::try_from_uri(&uri) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if query
        .client_id
        .as_deref()
        .is_some_and(|id| id != client.client_id)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if is_address_bar_visit(&query) {
        return page::client_entry(
            Language::from(&headers),
            &state.config.issuer_host(),
            client,
            entry,
        );
    }
    query.client_id = Some(client.client_id.clone());
    authorize(State(state), headers, Query(query)).await
}

async fn authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AuthorizeQuery>,
) -> Response {
    let language = Language::from(&headers);
    if !on_issuer_host(&state, &headers) {
        return StatusCode::NOT_FOUND.into_response();
    }
    // Until client and redirect are known, nothing may redirect anywhere.
    let Some(client) = query
        .client_id
        .as_deref()
        .and_then(|id| state.config.clients.get(id))
        .cloned()
    else {
        return page::error_page(
            language,
            World::Ecosystem,
            StatusCode::BAD_REQUEST,
            Message::UnknownClient,
        );
    };
    let Some(redirect_uri) = query
        .redirect_uri
        .clone()
        .filter(|uri| client.redirect_uris.iter().any(|allowed| allowed == uri))
    else {
        return page::error_page(
            language,
            World::Ecosystem,
            StatusCode::BAD_REQUEST,
            Message::UnknownClient,
        );
    };
    let client_state = query.state.clone().unwrap_or_default();
    let fail = |error: &str| redirect_error(&redirect_uri, error, &client_state);
    if client_state.is_empty() || client_state.len() > MAX_PARAMETER_BYTES {
        return fail("invalid_request");
    }
    if query.response_type.as_deref() != Some("code") {
        return fail("unsupported_response_type");
    }
    let scopes: Vec<&str> = query
        .scope
        .as_deref()
        .unwrap_or("")
        .split(' ')
        .filter(|scope| !scope.is_empty())
        .collect();
    if !scopes.contains(&"openid")
        || scopes
            .iter()
            .any(|scope| !matches!(*scope, "openid" | "pub_dress" | "telegram_binding"))
        || (scopes.contains(&"pub_dress") && !client.pub_dress_scope)
    {
        return fail("invalid_scope");
    }
    // The binding answers only the client's Telegram chat login, and only
    // for the one account that request names.
    let telegram_binding_hint = if scopes.contains(&"telegram_binding") {
        if client.telegram_binding_redirect_uri.as_deref() != Some(redirect_uri.as_str()) {
            return fail("invalid_scope");
        }
        match query
            .telegram_binding_hint
            .clone()
            .filter(|hint| is_binding_digest(hint))
        {
            Some(hint) => Some(hint),
            None => return fail("invalid_request"),
        }
    } else {
        if query.telegram_binding_hint.is_some() {
            return fail("invalid_request");
        }
        None
    };
    let Some(nonce) = query
        .nonce
        .clone()
        .filter(|value| !value.is_empty() && value.len() <= MAX_PARAMETER_BYTES)
    else {
        return fail("invalid_request");
    };
    let Some(code_challenge) = query.code_challenge.clone().filter(|value| {
        value.len() == 43
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    }) else {
        return fail("invalid_request");
    };
    if query.code_challenge_method.as_deref() != Some("S256") {
        return fail("invalid_request");
    }
    let Some(browser) = random_token(24) else {
        return page::error_page(
            language,
            World::of(&client.client_id),
            StatusCode::SERVICE_UNAVAILABLE,
            Message::Unavailable,
        );
    };
    let now = now();
    let hint = read_cookie(&headers, HINT_COOKIE)
        .and_then(|value| state.keys.open::<Hint>(HINT_DOMAIN, &value))
        .filter(|hint| hint.expires_at > now)
        .and_then(|hint| PubDress::from_str(&hint.pub_dress).ok());
    // A person who must renew their password cannot be locked to a form that
    // only takes the old one.
    let renewing = match &hint {
        Some(address) => match state.store.find(address).await {
            Ok(Some(identity)) => state
                .store
                .needs_renewal(&identity.subject)
                .await
                .unwrap_or(true),
            Ok(None) => false,
            Err(_) => true,
        },
        None => false,
    };
    // Resume can only lock the address already remembered by this issuer.
    // A URL parameter alone cannot choose a locked account.
    let locked_address = hint.as_ref().filter(|address| {
        client.client_id == "0x1"
            && telegram_binding_hint.is_none()
            && query.resume.as_deref() == Some(address.as_str())
            && !renewing
    });
    let mut request = AuthorizationRequest {
        client_id: client.client_id.clone(),
        redirect_uri,
        state: client_state,
        nonce,
        code_challenge,
        pub_dress_scope: scopes.contains(&"pub_dress"),
        locked_pub_dress: locked_address.map(|address| address.as_str().to_owned()),
        telegram_binding_hint,
        browser: browser.clone(),
        expires_at: now + REQUEST_TTL,
        provider_registration: false,
        session_here: false,
    };
    if let Some(provider) = query.provider {
        if query.resume.is_some() {
            return redirect_error(&request.redirect_uri, "invalid_request", &request.state);
        }
        return provider::start(&state, request, provider, &headers, now);
    }
    let session_code = query
        .session_code
        .as_deref()
        .filter(|code| (1..=MAX_PARAMETER_BYTES).contains(&code.len()));
    // A code that does not redeem changes nothing: the ordinary page opens.
    if let Some(code) = session_code
        && request.locked_pub_dress.is_none()
        && let Some(identity) =
            renewal::redeem_session(&state, &client, code, &request.nonce, now).await
    {
        request.session_here = true;
        let signed = state.keys.seal(REQUEST_DOMAIN, &request);
        let ctx = Ctx {
            state: &state,
            redirect_origin: origin_of(&request.redirect_uri),
            request,
            client,
            language,
            signed: &signed,
            now,
            source: request_source(&headers),
            telegram_init_data: None,
        };
        let mut response = match state.store.needs_renewal(&identity.subject).await {
            Ok(true) => renewal::prove(&ctx, &identity, "pwd"),
            Ok(false) => ctx.sign_in_as(&identity).await,
            Err(_) => ctx.error(StatusCode::SERVICE_UNAVAILABLE, Message::Unavailable),
        };
        append_cookie(
            &mut response,
            &cookie(BROWSER_COOKIE, &browser, REQUEST_TTL),
        );
        return response;
    }
    let signed = state.keys.seal(REQUEST_DOMAIN, &request);
    let issuer_host = state.config.issuer_host();
    let view = View {
        language,
        world: World::of(&client.client_id),
        issuer_host: &issuer_host,
        skin: client.skin,
        product: &client.name,
        signed: &signed,
        redirect_origin: &origin_of(&request.redirect_uri),
        message: None,
        locked_address: locked_address.is_some(),
        telegram: request.telegram_binding_hint.is_some(),
    };
    let (prefix, slug) = hint.as_ref().map_or(('0', ""), |address| {
        (address.discriminator(), address.slug())
    });
    let step = match locked_address {
        Some(address) => Step::SignIn {
            pub_dress: address.as_str(),
            slug: address.slug(),
        },
        None => Step::Identify { prefix, slug },
    };
    let mut response = page::render(&view, StatusCode::OK, step);
    append_cookie(
        &mut response,
        &cookie(BROWSER_COOKIE, &browser, REQUEST_TTL),
    );
    response
}

// ---------------------------------------------------------------------------
// The page: identify, then sign in or create
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct SubmitForm {
    request: String,
    step: String,
    #[serde(default)]
    prefix: String,
    #[serde(default)]
    slug: String,
    #[serde(default)]
    pub_dress: String,
    #[serde(default)]
    assignment: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    password_confirm: String,
    /// Telegram's signed initData, copied in by the page of a Telegram chat
    /// login. AIS cannot verify it (it holds no bot token): it only passes it
    /// to the client in the code exchange, and the client verifies it.
    #[serde(default)]
    telegram_init_data: String,
}

/// Everything one submitted step needs to answer.
struct Ctx<'a> {
    state: &'a AppState,
    request: AuthorizationRequest,
    client: Client,
    language: Language,
    signed: &'a str,
    redirect_origin: String,
    now: u64,
    source: String,
    /// The initData of a Telegram chat login's final step, if any.
    telegram_init_data: Option<String>,
}

impl Ctx<'_> {
    fn error(&self, status: StatusCode, message: Message) -> Response {
        page::error_page(
            self.language,
            World::of(&self.client.client_id),
            status,
            message,
        )
    }

    fn render(&self, status: StatusCode, message: Option<Message>, step: Step<'_>) -> Response {
        let issuer_host = self.state.config.issuer_host();
        let view = View {
            language: self.language,
            world: World::of(&self.client.client_id),
            issuer_host: &issuer_host,
            skin: self.client.skin,
            product: &self.client.name,
            signed: self.signed,
            redirect_origin: &self.redirect_origin,
            message,
            locked_address: self.request.locked_pub_dress.is_some(),
            telegram: self.request.telegram_binding_hint.is_some(),
        };
        page::render(&view, status, step)
    }

    fn identify_again(
        &self,
        status: StatusCode,
        message: Message,
        prefix: char,
        slug: &str,
    ) -> Response {
        self.render(status, Some(message), Step::Identify { prefix, slug })
    }

    fn assignment(&self, pub_dress: &PubDress) -> String {
        self.state.keys.seal(
            ASSIGNMENT_DOMAIN,
            &Assignment {
                pub_dress: pub_dress.as_str().to_owned(),
                browser: self.request.browser.clone(),
            },
        )
    }

    fn register_step(
        &self,
        pub_dress: &PubDress,
        message: Option<Message>,
        status: StatusCode,
    ) -> Response {
        let assignment = self.assignment(pub_dress);
        self.render(
            status,
            message,
            Step::Register {
                pub_dress: pub_dress.as_str(),
                slug: pub_dress.slug(),
                assignment: &assignment,
            },
        )
    }

    /// The sign-in step for an address as it was registered, which may differ
    /// in case from what the person typed.
    async fn sign_in_as(&self, identity: &Identity) -> Response {
        match self.state.store.needs_renewal(&identity.subject).await {
            Ok(true) => return renewal::begin(self, identity, false).await,
            Ok(false) => {}
            Err(_) => return self.error(StatusCode::SERVICE_UNAVAILABLE, Message::Unavailable),
        }
        let slug = PubDress::from_str(&identity.pub_dress)
            .map(|address| address.slug().to_owned())
            .unwrap_or_default();
        self.sign_in_step(&identity.pub_dress, &slug, None, StatusCode::OK)
    }

    fn sign_in_step(
        &self,
        pub_dress: &str,
        slug: &str,
        message: Option<Message>,
        status: StatusCode,
    ) -> Response {
        self.render(status, message, Step::SignIn { pub_dress, slug })
    }
}

/// The client address as the edge saw it. Only the last hop is the edge's own:
/// anything before it arrived from the client and is whatever the client
/// wanted, so trusting the first hop would let anyone pick their own limit key.
fn request_source(headers: &HeaderMap) -> String {
    headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.rsplit(',').next())
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.len() <= 64)
        .unwrap_or("unknown")
        .to_owned()
}

/// Whether the address has a public label. `PubDress` accepts some spellings
/// (punctuation, edge hyphens) that no label can carry; those are invalid
/// input, not taken addresses.
fn representable(address: &PubDress) -> bool {
    PubDressLabel::stem(address).is_ok()
}

fn parse_prefix(value: &str) -> Option<char> {
    let mut chars = value.chars();
    match (chars.next(), chars.next()) {
        (Some(prefix), None) if DISCRIMINATORS.contains(&prefix) => Some(prefix),
        _ => None,
    }
}

async fn submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<SubmitForm>,
) -> Response {
    let language = Language::from(&headers);
    if !on_issuer_host(&state, &headers) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let now = now();
    let Some(request) = state
        .keys
        .open::<AuthorizationRequest>(REQUEST_DOMAIN, &form.request)
        .filter(|request| request.expires_at > now)
        .filter(|request| {
            read_cookie(&headers, BROWSER_COOKIE).is_some_and(|browser| {
                bool::from(browser.as_bytes().ct_eq(request.browser.as_bytes()))
            })
        })
    else {
        return page::error_page(
            language,
            World::Ecosystem,
            StatusCode::BAD_REQUEST,
            Message::Expired,
        );
    };
    let Some(client) = state.config.clients.get(&request.client_id).cloned() else {
        return page::error_page(
            language,
            World::Ecosystem,
            StatusCode::BAD_REQUEST,
            Message::UnknownClient,
        );
    };
    // Only a Telegram chat login carries initData, and only a plausible one:
    // the client rejects anything Telegram did not sign.
    let telegram_init_data = Some(form.telegram_init_data.clone()).filter(|data| {
        request.telegram_binding_hint.is_some()
            && (1..=MAX_TELEGRAM_INIT_DATA_BYTES).contains(&data.len())
    });
    let ctx = Ctx {
        state: &state,
        telegram_init_data,
        redirect_origin: origin_of(&request.redirect_uri),
        request,
        client,
        language,
        signed: &form.request,
        now,
        source: request_source(&headers),
    };
    if let Some(address) = ctx.request.locked_pub_dress.as_deref() {
        if form.step != "sign_in" || form.pub_dress.as_str() != address {
            return ctx.error(StatusCode::BAD_REQUEST, Message::InvalidCredentials);
        }
        return sign_in(&ctx, &form).await;
    }
    if ctx.request.provider_registration && form.step != "register" {
        return ctx.error(StatusCode::BAD_REQUEST, Message::Expired);
    }
    match form.step.as_str() {
        "identify" => identify(&ctx, &form).await,
        "choose" => choose(&ctx, &form).await,
        "sign_in" => sign_in(&ctx, &form).await,
        "register" => register(&ctx, &form).await,
        "await" => renewal::wait(&ctx, &form).await,
        "renew" => renewal::renew(&ctx, &form).await,
        "other" => ctx.render(
            StatusCode::OK,
            None,
            Step::Identify {
                prefix: '0',
                slug: "",
            },
        ),
        _ => ctx.error(StatusCode::BAD_REQUEST, Message::Expired),
    }
}

async fn identify(ctx: &Ctx<'_>, form: &SubmitForm) -> Response {
    let slug = form.slug.trim();
    let prefix = match ctx.client.skin {
        Skin::Cell => parse_prefix(&form.prefix),
        // The prefix plays no part in whether a slug is valid.
        Skin::Slug => Some('0'),
    };
    let Some(candidate) = prefix
        .and_then(|prefix| PubDress::from_str(&format!("0x{prefix}{slug}")).ok())
        .filter(representable)
    else {
        return ctx.identify_again(
            StatusCode::UNPROCESSABLE_ENTITY,
            Message::InvalidAddress,
            '0',
            slug,
        );
    };
    if !ctx
        .state
        .limiter
        .allow(&format!("resolve:{}", ctx.source), ctx.now, 60, 60)
    {
        return ctx.identify_again(
            StatusCode::TOO_MANY_REQUESTS,
            Message::RateLimited,
            candidate.discriminator(),
            slug,
        );
    }
    let unavailable = || ctx.error(StatusCode::SERVICE_UNAVAILABLE, Message::Unavailable);
    match ctx.client.skin {
        Skin::Cell => match ctx.state.store.find(&candidate).await {
            Ok(Some(identity)) => ctx.sign_in_as(&identity).await,
            Ok(None) => match ctx.state.store.is_free(&candidate).await {
                Ok(true) => ctx.register_step(&candidate, None, StatusCode::OK),
                Ok(false) => ctx.identify_again(
                    StatusCode::CONFLICT,
                    Message::Taken,
                    candidate.discriminator(),
                    slug,
                ),
                Err(_) => unavailable(),
            },
            Err(_) => unavailable(),
        },
        Skin::Slug => match ctx.state.store.find_by_slug(candidate.slug()).await {
            Ok(found) if found.is_empty() => {
                match ctx.state.store.free_prefix_for(candidate.slug()).await {
                    Ok(Some(assigned)) => ctx.register_step(&assigned, None, StatusCode::OK),
                    Ok(None) => {
                        ctx.identify_again(StatusCode::CONFLICT, Message::NoFreePrefix, '0', slug)
                    }
                    Err(_) => unavailable(),
                }
            }
            Ok(found) if found.len() == 1 => ctx.sign_in_as(&found[0]).await,
            Ok(found) => {
                let prefixes: Vec<char> = found
                    .iter()
                    .filter_map(|identity| PubDress::from_str(&identity.pub_dress).ok())
                    .map(|address| address.discriminator())
                    .collect();
                ctx.render(
                    StatusCode::OK,
                    Some(Message::ChoosePrefix),
                    Step::ChoosePrefix {
                        slug: candidate.slug(),
                        prefixes: &prefixes,
                    },
                )
            }
            Err(_) => unavailable(),
        },
    }
}

/// `slug` products: the person picked which of several addresses is theirs.
async fn choose(ctx: &Ctx<'_>, form: &SubmitForm) -> Response {
    let slug = form.slug.trim();
    let Some(candidate) = parse_prefix(&form.prefix)
        .and_then(|prefix| PubDress::from_str(&format!("0x{prefix}{slug}")).ok())
        .filter(representable)
    else {
        return ctx.identify_again(
            StatusCode::UNPROCESSABLE_ENTITY,
            Message::InvalidAddress,
            '0',
            slug,
        );
    };
    // The same lookup budget as `identify`: otherwise this step would probe
    // which prefixes of a slug are taken without limit.
    if !ctx
        .state
        .limiter
        .allow(&format!("resolve:{}", ctx.source), ctx.now, 60, 60)
    {
        return ctx.identify_again(
            StatusCode::TOO_MANY_REQUESTS,
            Message::RateLimited,
            '0',
            slug,
        );
    }
    match ctx.state.store.find(&candidate).await {
        Ok(Some(identity)) => ctx.sign_in_as(&identity).await,
        Ok(None) => ctx.identify_again(
            StatusCode::UNPROCESSABLE_ENTITY,
            Message::InvalidCredentials,
            '0',
            slug,
        ),
        Err(_) => ctx.error(StatusCode::SERVICE_UNAVAILABLE, Message::Unavailable),
    }
}

async fn sign_in(ctx: &Ctx<'_>, form: &SubmitForm) -> Response {
    let Some((pub_dress, label)) = PubDress::from_str(&form.pub_dress)
        .ok()
        .and_then(|address| {
            let label = PubDressLabel::stem(&address).ok()?.as_str().to_owned();
            Some((address, label))
        })
    else {
        return ctx.identify_again(
            StatusCode::UNPROCESSABLE_ENTITY,
            Message::InvalidAddress,
            '0',
            "",
        );
    };
    let retry = |status, message| {
        ctx.sign_in_step(pub_dress.as_str(), pub_dress.slug(), Some(message), status)
    };
    let source_key = format!("auth:source:{}", ctx.source);
    // Keyed by the canonical label, so case variants of one address share
    // one lock.
    let address_key = format!("auth:address:{label}");
    if !ctx.state.limiter.allow(&source_key, ctx.now, 20, 15 * 60)
        || !ctx.state.limiter.allow(&address_key, ctx.now, 10, 15 * 60)
        || !ctx.state.limiter.allow("auth:global", ctx.now, 2_000, 60)
    {
        return retry(StatusCode::TOO_MANY_REQUESTS, Message::RateLimited);
    }
    let identity = match ctx.state.store.find(&pub_dress).await {
        Ok(value) => value,
        Err(_) => {
            return ctx.error(StatusCode::SERVICE_UNAVAILABLE, Message::Unavailable);
        }
    };
    // The same Argon2 work whether or not the address exists.
    let hash = identity.as_ref().map_or_else(
        || ctx.state.dummy_hash.to_string(),
        |identity| identity.password_hash.clone(),
    );
    let password = form.password.clone();
    let engine = ctx.state.passwords.clone();
    let matches = tokio::task::spawn_blocking(move || engine.verify(&password, &hash))
        .await
        .unwrap_or(false);
    let Some(identity) = identity.filter(|_| matches) else {
        return retry(StatusCode::UNAUTHORIZED, Message::InvalidCredentials);
    };
    ctx.state.limiter.clear(&address_key);
    match ctx.state.store.needs_renewal(&identity.subject).await {
        Ok(true) => renewal::begin(ctx, &identity, true).await,
        Ok(false) => complete(ctx, &identity).await,
        Err(_) => ctx.error(StatusCode::SERVICE_UNAVAILABLE, Message::Unavailable),
    }
}

async fn register(ctx: &Ctx<'_>, form: &SubmitForm) -> Response {
    let Some(assigned) = ctx
        .state
        .keys
        .open::<Assignment>(ASSIGNMENT_DOMAIN, &form.assignment)
        .filter(|assignment| {
            bool::from(
                assignment
                    .browser
                    .as_bytes()
                    .ct_eq(ctx.request.browser.as_bytes()),
            )
        })
        .and_then(|assignment| PubDress::from_str(&assignment.pub_dress).ok())
    else {
        return ctx.error(StatusCode::BAD_REQUEST, Message::Expired);
    };
    let retry = |status, message| ctx.register_step(&assigned, Some(message), status);
    if !ctx
        .state
        .limiter
        .allow(&format!("register:{}", ctx.source), ctx.now, 8, 60 * 60)
        || !ctx
            .state
            .limiter
            .allow("register:global", ctx.now, 500, 60 * 60)
    {
        return retry(StatusCode::TOO_MANY_REQUESTS, Message::RateLimited);
    }
    if form.password != form.password_confirm {
        return retry(StatusCode::UNPROCESSABLE_ENTITY, Message::PasswordsDiffer);
    }
    let normalized = match ctx.state.passwords.validate(&form.password) {
        Ok(value) => value,
        Err(PolicyError::Length) => {
            return retry(StatusCode::UNPROCESSABLE_ENTITY, Message::PasswordLength);
        }
        Err(PolicyError::Whitespace) => {
            return retry(
                StatusCode::UNPROCESSABLE_ENTITY,
                Message::PasswordWhitespace,
            );
        }
    };
    let engine = ctx.state.passwords.clone();
    let Ok(Some(hash)) = tokio::task::spawn_blocking(move || engine.hash(&normalized)).await else {
        return ctx.error(StatusCode::SERVICE_UNAVAILABLE, Message::Unavailable);
    };
    if ctx.request.provider_registration {
        return provider::register(ctx, &assigned, &hash).await;
    }
    let prefix_assigned = ctx.client.skin == Skin::Slug;
    match ctx
        .state
        .store
        .register(&assigned, prefix_assigned, &hash, ctx.now)
        .await
    {
        Ok(Registration::Registered(identity)) => complete(ctx, &identity).await,
        Ok(Registration::Unrepresentable) => ctx.identify_again(
            StatusCode::UNPROCESSABLE_ENTITY,
            Message::InvalidAddress,
            '0',
            assigned.slug(),
        ),
        Ok(Registration::Taken) => ctx.identify_again(
            StatusCode::CONFLICT,
            Message::Taken,
            match ctx.client.skin {
                Skin::Cell => assigned.discriminator(),
                Skin::Slug => '0',
            },
            assigned.slug(),
        ),
        Err(_) => ctx.error(StatusCode::SERVICE_UNAVAILABLE, Message::Unavailable),
    }
}

/// The hint a client sends with `telegram_binding`: it names the Telegram
/// account the client expects for this sign-in. AIS answers only whether the
/// person's linked account is that one, so the client learns one bit about an
/// account it already named and nothing else. The hint itself travels in the
/// authorization URL next to the nonce, so anyone who sees that URL can test
/// guesses of the account id against it.
pub(crate) fn telegram_binding_hint(nonce: &str, telegram_id: i64) -> String {
    let mut digest = Sha256::new();
    digest.update(b"ais-telegram-binding-hint-v1\0");
    digest.update(nonce.as_bytes());
    digest.update(b"\0");
    digest.update(telegram_id.to_string().as_bytes());
    URL_SAFE_NO_PAD.encode(digest.finalize())
}

fn is_binding_digest(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn code_key(code: &str) -> [u8; 32] {
    Sha256::digest(code.as_bytes()).into()
}

/// The person is authenticated: hand the client a single-use code.
async fn complete(ctx: &Ctx<'_>, identity: &Identity) -> Response {
    complete_with_method(ctx, identity, "pwd").await
}

async fn complete_with_method(
    ctx: &Ctx<'_>,
    identity: &Identity,
    auth_method: &'static str,
) -> Response {
    let request = &ctx.request;
    let subject = ctx
        .state
        .keys
        .pairwise_subject(&request.client_id, &identity.subject);
    let Some(code) = random_token(32) else {
        return redirect_error(&request.redirect_uri, "server_error", &request.state);
    };
    let telegram_binding = if let Some(hint) = &request.telegram_binding_hint {
        match ctx
            .state
            .store
            .telegram_for_subject(&identity.subject)
            .await
        {
            Ok(telegram_id) => telegram_id.is_some_and(|telegram_id| {
                bool::from(
                    telegram_binding_hint(&request.nonce, telegram_id)
                        .as_bytes()
                        .ct_eq(hint.as_bytes()),
                )
            }),
            Err(error) => {
                tracing::error!(%error, "Telegram link lookup for sign-in failed");
                return redirect_error(&request.redirect_uri, "server_error", &request.state);
            }
        }
    } else {
        false
    };
    // Kept before the code exists, so every subject a client can hold is one
    // AIS can find the person by again.
    if let Err(error) = ctx
        .state
        .store
        .remember_subject(&request.client_id, &subject, &identity.subject)
        .await
    {
        tracing::error!(%error, "remembering an issued subject failed");
        return redirect_error(&request.redirect_uri, "server_error", &request.state);
    }
    {
        let mut codes = ctx.state.codes.lock().expect("code store lock poisoned");
        codes.retain(|_, pending| pending.expires_at > ctx.now);
        if codes.len() >= MAX_PENDING_CODES {
            return redirect_error(
                &request.redirect_uri,
                "temporarily_unavailable",
                &request.state,
            );
        }
        codes.insert(
            code_key(&code),
            PendingCode {
                client_id: request.client_id.clone(),
                redirect_uri: request.redirect_uri.clone(),
                code_challenge: request.code_challenge.clone(),
                nonce: request.nonce.clone(),
                subject,
                pub_dress: request.pub_dress_scope.then(|| identity.pub_dress.clone()),
                telegram_binding,
                telegram_binding_hint: request.telegram_binding_hint.clone(),
                telegram_init_data: ctx.telegram_init_data.clone(),
                auth_method,
                auth_time: ctx.now,
                expires_at: ctx.now + CODE_TTL,
            },
        );
    }
    let Ok(mut location) = Url::parse(&request.redirect_uri) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    location
        .query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &request.state);
    let mut response = redirect(location.as_str());
    append_cookie(
        &mut response,
        &format!("{BROWSER_COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax"),
    );
    let hint = ctx.state.keys.seal(
        HINT_DOMAIN,
        &Hint {
            pub_dress: identity.pub_dress.clone(),
            expires_at: ctx.now + HINT_TTL,
        },
    );
    append_cookie(&mut response, &cookie(HINT_COOKIE, &hint, HINT_TTL));
    response
}

// ---------------------------------------------------------------------------
// The token endpoint
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct TokenForm {
    grant_type: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    client_assertion_type: Option<String>,
    client_assertion: Option<String>,
    audience: Option<String>,
    scope: Option<String>,
    actor: Option<String>,
    telegram_binding_hint: Option<String>,
}

async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    let now = now();
    if form.grant_type.as_deref() == Some("client_credentials") {
        return product_token(&state, &form, now).await;
    }
    let Some(client) = authenticate_client(&state, &headers, &form) else {
        let mut response = token_error(StatusCode::UNAUTHORIZED, "invalid_client");
        response.headers_mut().insert(
            "www-authenticate",
            HeaderValue::from_static("Basic realm=\"aiaiaiai\""),
        );
        return response;
    };
    if form.grant_type.as_deref() != Some("authorization_code") {
        return token_error(StatusCode::BAD_REQUEST, "unsupported_grant_type");
    }
    let (Some(code), Some(redirect_uri), Some(verifier)) = (
        form.code.as_deref(),
        form.redirect_uri.as_deref(),
        form.code_verifier.as_deref(),
    ) else {
        return token_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    // Taken out before any check: a code is spent by its first exchange,
    // right or wrong.
    let pending = state
        .codes
        .lock()
        .expect("code store lock poisoned")
        .remove(&code_key(code));
    let verifier_ok = (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'));
    let Some(pending) = pending.filter(|pending| {
        pending.expires_at > now
            && pending.client_id == client.client_id
            && pending.redirect_uri == redirect_uri
            && verifier_ok
            && bool::from(
                URL_SAFE_NO_PAD
                    .encode(Sha256::digest(verifier.as_bytes()))
                    .as_bytes()
                    .ct_eq(pending.code_challenge.as_bytes()),
            )
    }) else {
        return token_error(StatusCode::BAD_REQUEST, "invalid_grant");
    };
    let mut claims = serde_json::json!({
        "iss": state.config.issuer_id(),
        "sub": pending.subject,
        "aud": client.client_id,
        "exp": now + ID_TOKEN_TTL,
        "iat": now,
        "auth_time": pending.auth_time,
        "nonce": pending.nonce,
        "amr": [pending.auth_method],
    });
    if let Some(pub_dress) = pending.pub_dress {
        claims["pub_dress"] = serde_json::Value::String(pub_dress);
    }
    if pending.telegram_binding
        && pending
            .telegram_binding_hint
            .as_deref()
            .is_some_and(|hint| {
                form.telegram_binding_hint
                    .as_deref()
                    .is_some_and(|expected| bool::from(hint.as_bytes().ct_eq(expected.as_bytes())))
            })
    {
        claims["telegram_binding"] = serde_json::Value::Bool(true);
    }
    let id_token = sign_jwt(&state.config.signing_key, &state.config.key_id, &claims);
    // OIDC requires an access token in the response. No resource accepts it
    // yet: there is no userinfo endpoint.
    let Some(access_token) = random_token(32) else {
        return token_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    let mut body = serde_json::json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": ID_TOKEN_TTL,
        "id_token": id_token,
    });
    // The Telegram chat login's own evidence, returned only to the client
    // that proved the code with its PKCE verifier. The client verifies it
    // with its bot token; AIS asserts nothing about it.
    if let Some(init_data) = pending.telegram_init_data {
        body["telegram_init_data"] = serde_json::Value::String(init_data);
    }
    no_store(StatusCode::OK, body)
}

fn invalid_client() -> Response {
    token_error(StatusCode::UNAUTHORIZED, "invalid_client")
}

/// `client_credentials` with `private_key_jwt`: a family product's token for
/// one audience (docs/hub-protocol.md). A secret is never accepted here.
async fn product_token(state: &AppState, form: &TokenForm, now: u64) -> Response {
    if form.client_secret.is_some() || form.client_assertion_type.as_deref() != Some(ASSERTION_TYPE)
    {
        return invalid_client();
    }
    let (Some(assertion), Some(audience)) =
        (form.client_assertion.as_deref(), form.audience.as_deref())
    else {
        return token_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Some(client_id) = product_token::claimed_client(assertion) else {
        return invalid_client();
    };
    if form
        .client_id
        .as_ref()
        .is_some_and(|named| named != &client_id)
    {
        return invalid_client();
    }
    let Some((client, product)) = state
        .config
        .clients
        .get(&client_id)
        .and_then(|client| Some((client, client.product.as_ref()?)))
    else {
        return invalid_client();
    };
    let issuer = state.config.issuer_id();
    let endpoint = format!("{issuer}/token");
    let verified = match product_token::verify_assertion(
        assertion,
        &client.client_id,
        product,
        &[issuer, endpoint.as_str()],
        now,
    ) {
        Ok(verified) => verified,
        Err(error) => {
            tracing::info!(client = %client.client_id, ?error, "product assertion refused");
            return invalid_client();
        }
    };
    let scopes = match product_token::grant_scopes(product, audience, form.scope.as_deref()) {
        Ok(scopes) => scopes,
        Err(GrantError::Target) => return token_error(StatusCode::BAD_REQUEST, "invalid_target"),
        Err(GrantError::Scope) => return token_error(StatusCode::BAD_REQUEST, "invalid_scope"),
    };
    // Only a relay names the product it acts for, and only a registered one.
    if let Some(actor) = form.actor.as_deref() {
        let known = state
            .config
            .clients
            .get(actor)
            .is_some_and(|actor| actor.product.is_some());
        if !product.relay || !known || actor == client.client_id {
            return token_error(StatusCode::BAD_REQUEST, "invalid_request");
        }
    }
    // Spent only once everything else held, so a refused request does not
    // burn an assertion the product may correct and resend.
    match state
        .store
        .spend_assertion(&verified.client_id, &verified.jti, verified.expires_at, now)
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            tracing::info!(client = %client.client_id, "product assertion replayed");
            return invalid_client();
        }
        Err(error) => {
            tracing::error!(%error, "spending a product assertion failed");
            return token_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
        }
    }
    let Some(jti) = random_token(16) else {
        return token_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    let scope = scopes.into_iter().collect::<Vec<_>>().join(" ");
    let mut claims = serde_json::json!({
        "iss": issuer,
        "sub": client.client_id,
        "client_id": client.client_id,
        "aud": audience,
        "scope": scope,
        "iat": now,
        "exp": now + TOKEN_TTL,
        "jti": jti,
    });
    if let Some(actor) = form.actor.as_deref() {
        claims["act"] = serde_json::json!({ "sub": actor });
    }
    let access_token = sign_jwt_typed(
        &state.config.signing_key,
        &state.config.key_id,
        "at+jwt",
        &claims,
    );
    no_store(
        StatusCode::OK,
        serde_json::json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": TOKEN_TTL,
            "scope": scope,
        }),
    )
}

fn authenticate_client(state: &AppState, headers: &HeaderMap, form: &TokenForm) -> Option<Client> {
    let basic = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Basic "))
        .and_then(|encoded| STANDARD.decode(encoded.trim()).ok())
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|pair| {
            let (id, secret) = pair.split_once(':')?;
            Some((form_decode(id), form_decode(secret)))
        });
    let (client_id, secret) = match (basic, &form.client_id, &form.client_secret) {
        (Some((id, secret)), None, None) => (id, Some(secret)),
        (None, Some(id), Some(secret)) => (id.clone(), Some(secret.clone())),
        // A public client names itself and sends no secret.
        (None, Some(id), None) => (id.clone(), None),
        _ => return None,
    };
    let client = state.config.clients.get(&client_id)?;
    match (client.secret_sha256, secret) {
        (Some(expected), Some(secret)) => {
            let supplied: [u8; 32] = Sha256::digest(secret.as_bytes()).into();
            bool::from(supplied.ct_eq(&expected)).then(|| client.clone())
        }
        (None, None) => Some(client.clone()),
        // A public client that presents a secret, or a confidential one that
        // presents none, is misconfigured or an impostor; neither is let in.
        _ => None,
    }
}

/// RFC 6749 §2.3.1: Basic credentials are form-encoded first.
fn form_decode(value: &str) -> String {
    url::form_urlencoded::parse(format!("v={value}").as_bytes())
        .next()
        .map(|(_, decoded)| decoded.into_owned())
        .unwrap_or_default()
}

pub(crate) fn token_error(status: StatusCode, error: &'static str) -> Response {
    no_store(status, serde_json::json!({ "error": error }))
}

pub(crate) fn no_store(status: StatusCode, value: serde_json::Value) -> Response {
    let mut response = (status, Json(value)).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert("pragma", HeaderValue::from_static("no-cache"));
    response
}

#[derive(Deserialize)]
struct PasswordQuery {
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    pub_dress: Option<String>,
}

#[derive(Deserialize)]
struct PasswordForm {
    #[serde(default)]
    client_id: String,
    pub_dress: String,
    password: String,
    new_password: String,
    new_password_confirm: String,
}

/// The product the page is shown for: presentation only. An unknown or
/// absent client gets the neutral page; nothing else depends on it.
fn password_presentation(state: &AppState, client_id: Option<&str>) -> (World, Option<Client>) {
    let client = client_id.and_then(|id| state.config.clients.get(id).cloned());
    let world = client
        .as_ref()
        .map_or(World::Ecosystem, |client| World::of(&client.client_id));
    (world, client)
}

/// `GET /password`: the password change form. A product links here from
/// "not you?" (`?client_id=`), optionally naming the address.
async fn password_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PasswordQuery>,
) -> Response {
    let language = Language::from(&headers);
    let (world, client) = password_presentation(&state, query.client_id.as_deref());
    let address = query
        .pub_dress
        .as_deref()
        .filter(|value| value.len() <= MAX_PARAMETER_BYTES && PubDress::from_str(value).is_ok())
        .unwrap_or("");
    page::password_page(
        language,
        world,
        client.as_ref().map(|client| client.name.as_str()),
        client.as_ref().map(|client| client.client_id.as_str()),
        StatusCode::OK,
        None,
        page::PasswordStep::Form { pub_dress: address },
    )
}

/// Why a password did not prove the person, and the address to show again.
struct PasswordRefusal {
    status: StatusCode,
    message: Message,
    address: String,
}

/// Proves a person by address and password, under the sign-in limits. Every
/// form that takes a password outside a product sign-in goes through here.
async fn check_password(
    state: &AppState,
    headers: &HeaderMap,
    pub_dress: &str,
    password: &str,
    now: u64,
) -> Result<Identity, PasswordRefusal> {
    let refuse = |status, message, address: &str| PasswordRefusal {
        status,
        message,
        address: address.to_owned(),
    };
    let Some((pub_dress, label)) = PubDress::from_str(pub_dress.trim())
        .ok()
        .and_then(|address| {
            let label = PubDressLabel::stem(&address).ok()?.as_str().to_owned();
            Some((address, label))
        })
    else {
        return Err(refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            Message::InvalidAddress,
            "",
        ));
    };
    let address = pub_dress.as_str();
    let source_key = format!("auth:source:{}", request_source(headers));
    let address_key = format!("auth:address:{label}");
    if !state.limiter.allow(&source_key, now, 20, 15 * 60)
        || !state.limiter.allow(&address_key, now, 10, 15 * 60)
        || !state.limiter.allow("auth:global", now, 2_000, 60)
    {
        return Err(refuse(
            StatusCode::TOO_MANY_REQUESTS,
            Message::RateLimited,
            address,
        ));
    }
    let Ok(identity) = state.store.find(&pub_dress).await else {
        return Err(refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            Message::Unavailable,
            address,
        ));
    };
    // The same Argon2 work whether or not the address exists.
    let hash = identity.as_ref().map_or_else(
        || state.dummy_hash.to_string(),
        |identity| identity.password_hash.clone(),
    );
    let (password, engine) = (password.to_owned(), state.passwords.clone());
    let matches = tokio::task::spawn_blocking(move || engine.verify(&password, &hash))
        .await
        .unwrap_or(false);
    let Some(identity) = identity.filter(|_| matches) else {
        return Err(refuse(
            StatusCode::UNAUTHORIZED,
            Message::InvalidCredentials,
            address,
        ));
    };
    state.limiter.clear(&address_key);
    // The old password alone does not renew itself here: that takes a product
    // sign-in, which asks the person's live sessions first.
    match state.store.needs_renewal(&identity.subject).await {
        Ok(false) => Ok(identity),
        Ok(true) => Err(refuse(
            StatusCode::FORBIDDEN,
            Message::RenewalNeeded,
            address,
        )),
        Err(_) => Err(refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            Message::Unavailable,
            address,
        )),
    }
}

/// Stores a new password and queues a password-change event for every client
/// that knows the person, in one transaction. `still_allowed` is asked right
/// before the write, after the slow hashing.
async fn replace_password(
    state: &AppState,
    identity: &Identity,
    password: &str,
    confirm: &str,
    now: u64,
    still_allowed: impl Fn() -> bool,
) -> Result<(), (StatusCode, Message)> {
    const UNAVAILABLE: (StatusCode, Message) =
        (StatusCode::SERVICE_UNAVAILABLE, Message::Unavailable);
    let invalid = |message| (StatusCode::UNPROCESSABLE_ENTITY, message);
    if password != confirm {
        return Err(invalid(Message::PasswordsDiffer));
    }
    let normalized = state
        .passwords
        .validate(password)
        .map_err(|error| match error {
            PolicyError::Length => invalid(Message::PasswordLength),
            PolicyError::Whitespace => invalid(Message::PasswordWhitespace),
        })?;
    let (engine, candidate, current) = (
        state.passwords.clone(),
        normalized.clone(),
        identity.password_hash.clone(),
    );
    if tokio::task::spawn_blocking(move || engine.verify(&candidate, &current))
        .await
        .unwrap_or(false)
    {
        return Err(invalid(Message::SamePassword));
    }
    let engine = state.passwords.clone();
    let Ok(Some(new_hash)) = tokio::task::spawn_blocking(move || engine.hash(&normalized)).await
    else {
        return Err(UNAVAILABLE);
    };
    let known_by = state
        .store
        .issued_subjects_of(&identity.subject)
        .await
        .map_err(|_| UNAVAILABLE)?;
    let events = crate::security_events::password_changed(&state.config, &known_by, now)
        .ok_or(UNAVAILABLE)?;
    if !still_allowed() {
        return Err((StatusCode::FORBIDDEN, Message::Expired));
    }
    match state
        .store
        .change_password(
            &identity.subject,
            &identity.password_hash,
            &new_hash,
            &events,
            now,
        )
        .await
    {
        Ok(true) => {}
        // Changed concurrently since it was checked: the person tries again.
        Ok(false) => return Err((StatusCode::CONFLICT, Message::InvalidCredentials)),
        Err(_) => return Err(UNAVAILABLE),
    }
    // A code issued before the change would still open a session after it:
    // every pending code for this person is dropped with the old password.
    state
        .codes
        .lock()
        .expect("code store lock poisoned")
        .retain(|_, pending| {
            pending.subject
                != state
                    .keys
                    .pairwise_subject(&pending.client_id, &identity.subject)
        });
    state.accounts.forget(&identity.subject);
    Ok(())
}

/// `POST /password`: proves the current password, stores the new one, and
/// queues a password-change event for every client that knows the person,
/// in one transaction. The sign-in limits apply, keyed the same way, so this
/// form is no way around them.
async fn change_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<PasswordForm>,
) -> Response {
    let now = now();
    let language = Language::from(&headers);
    let (world, client) = password_presentation(&state, Some(form.client_id.as_str()));
    let render = |status, message, address: &str| {
        page::password_page(
            language,
            world,
            client.as_ref().map(|client| client.name.as_str()),
            client.as_ref().map(|client| client.client_id.as_str()),
            status,
            message,
            page::PasswordStep::Form { pub_dress: address },
        )
    };
    let identity =
        match check_password(&state, &headers, &form.pub_dress, &form.password, now).await {
            Ok(identity) => identity,
            Err(refusal) => {
                return render(refusal.status, Some(refusal.message), &refusal.address);
            }
        };
    if let Err((status, message)) = replace_password(
        &state,
        &identity,
        &form.new_password,
        &form.new_password_confirm,
        now,
        || true,
    )
    .await
    {
        return render(status, Some(message), &identity.pub_dress);
    }
    let sender = state.events.clone();
    tokio::spawn(async move { sender.deliver_due(now).await });
    page::password_page(
        language,
        world,
        client.as_ref().map(|client| client.name.as_str()),
        client.as_ref().map(|client| client.client_id.as_str()),
        StatusCode::OK,
        None,
        page::PasswordStep::Changed,
    )
}
