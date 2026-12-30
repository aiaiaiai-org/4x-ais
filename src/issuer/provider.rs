// © 2026 aiaiaiai · aiaiaiai.org
// SPDX-License-Identifier: Apache-2.0

use std::time::Duration;

use axum::extract::Path;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use reqwest::{Client as Http, redirect::Policy};

use super::*;
use crate::{
    config::ConfigError,
    store::{ProviderAccount, StoreError},
};

const TELEGRAM_ISSUER: &str = "https://oauth.telegram.org";
const CALLBACK_ROOT: &str = "/0x1/provider/";
const TELEGRAM_KEYS: &str = "https://oauth.telegram.org/.well-known/jwks.json";
const DISCORD_AUTHORIZE: &str = "https://discord.com/oauth2/authorize";
const DISCORD_TOKEN: &str = "https://discord.com/api/v10/oauth2/token";
const MAX_ID_TOKEN_BYTES: usize = 8192;
const MAX_FLOWS: usize = 10_000;
const FLOW_TTL: u64 = 5 * 60;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Provider {
    Telegram,
    Discord,
}

impl Provider {
    pub(super) fn path(self) -> &'static str {
        match self {
            Self::Telegram => "telegram",
            Self::Discord => "discord",
        }
    }

    /// The variable names of the client ID and, where one is needed, of the
    /// client secret.
    fn settings(self) -> (&'static str, Option<&'static str>) {
        match self {
            // Telegram signs the person's ID token itself: the public client
            // ID is all AIS needs, and there is no code to exchange.
            Self::Telegram => ("AIS_TELEGRAM_OAUTH_CLIENT_ID", None),
            Self::Discord => (
                "AIS_DISCORD_OAUTH_CLIENT_ID",
                Some("AIS_DISCORD_OAUTH_CLIENT_SECRET"),
            ),
        }
    }

    fn callback(self, config: &Config) -> String {
        format!(
            "{}{CALLBACK_ROOT}{}/callback",
            config.issuer_id(),
            self.path()
        )
    }
}

#[derive(Clone)]
pub(crate) struct Credentials {
    id: String,
    secret: Option<String>,
}

#[derive(Clone)]
pub(crate) struct ProviderClients {
    telegram: Option<Credentials>,
    discord: Option<Credentials>,
}

impl ProviderClients {
    pub(crate) fn from_lookup(get: &impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let credentials = |provider: Provider| {
            let (id_key, secret_key) = provider.settings();
            let valid_id = |id: &str| id.parse::<u64>().is_ok_and(|value| value > 0);
            let error = || ConfigError::Provider(id_key, secret_key.unwrap_or(id_key));
            match (get(id_key), secret_key.map(get)) {
                (None, None | Some(None)) => Ok(None),
                (Some(id), None) if valid_id(&id) => Ok(Some(Credentials { id, secret: None })),
                (Some(id), Some(Some(secret))) if valid_id(&id) && !secret.trim().is_empty() => {
                    Ok(Some(Credentials {
                        id,
                        secret: Some(secret),
                    }))
                }
                _ => Err(error()),
            }
        };
        Ok(Self {
            telegram: credentials(Provider::Telegram)?,
            discord: credentials(Provider::Discord)?,
        })
    }

    fn get(&self, provider: Provider) -> Option<&Credentials> {
        match provider {
            Provider::Telegram => self.telegram.as_ref(),
            Provider::Discord => self.discord.as_ref(),
        }
    }

    pub(crate) fn enabled(&self, provider: Provider) -> bool {
        self.get(provider).is_some()
    }
}

#[derive(Clone)]
pub(super) struct ProviderFlows {
    http: Http,
    pending: Arc<Mutex<HashMap<String, Pending>>>,
    #[cfg(test)]
    use_mock_provider: bool,
}

struct Pending {
    expires_at: u64,
    step: ProviderStep,
}

enum ProviderStep {
    Redirect {
        request: Box<AuthorizationRequest>,
        provider: Provider,
        state: String,
        /// Telegram: the nonce its ID token must carry.
        nonce: String,
    },
    Register(VerifiedAccount),
}

struct VerifiedAccount {
    provider: Provider,
    account: ProviderAccount,
    username: Option<String>,
}

impl ProviderFlows {
    pub(super) fn new() -> Self {
        Self {
            http: Http::builder()
                .redirect(Policy::none())
                .timeout(Duration::from_secs(8))
                .build()
                .expect("provider HTTP client"),
            pending: Arc::default(),
            #[cfg(test)]
            use_mock_provider: false,
        }
    }

    #[cfg(test)]
    pub(super) fn for_test() -> Self {
        Self {
            use_mock_provider: true,
            ..Self::new()
        }
    }

    fn insert(&self, browser: &str, entry: Pending, now: u64) -> bool {
        let mut pending = self.pending.lock().expect("provider flow lock poisoned");
        pending.retain(|_, entry| entry.expires_at > now);
        if pending.len() >= MAX_FLOWS || pending.contains_key(browser) {
            return false;
        }
        pending.insert(browser.to_owned(), entry);
        true
    }

    fn take_if(
        &self,
        browser: &str,
        now: u64,
        matches: impl FnOnce(&ProviderStep) -> bool,
    ) -> Option<Pending> {
        let mut pending = self.pending.lock().expect("provider flow lock poisoned");
        if pending
            .get(browser)
            .is_some_and(|entry| entry.expires_at > now && matches(&entry.step))
        {
            pending.remove(browser)
        } else {
            None
        }
    }
}

/// Whether this request can continue through the provider. The sign-in page
/// asks before it offers the way in, so it never shows a button that `start`
/// would refuse.
pub(super) fn offers(state: &AppState, request: &AuthorizationRequest, provider: Provider) -> bool {
    state.config.provider_clients.enabled(provider) && accepts(request)
}

fn accepts(request: &AuthorizationRequest) -> bool {
    request.client_id == "0x1"
        && request.telegram_binding_hint.is_none()
        && Url::parse(&request.redirect_uri)
            .is_ok_and(|callback| callback.path() == "/api/v1/auth/aiaiaiai/callback")
}

pub(super) fn start(
    state: &AppState,
    request: AuthorizationRequest,
    provider: Provider,
    headers: &HeaderMap,
    now: u64,
) -> Response {
    let fail = |error| redirect_error(&request.redirect_uri, error, &request.state);
    let Some(credentials) = state.config.provider_clients.get(provider) else {
        return fail("temporarily_unavailable");
    };
    if !accepts(&request) {
        return fail("invalid_request");
    }
    if !state.limiter.allow(
        &format!("provider-start:{}", request_source(headers)),
        now,
        30,
        60,
    ) {
        return fail("temporarily_unavailable");
    }
    let (Some(upstream_state), Some(nonce)) = (random_token(32), random_token(32)) else {
        return fail("server_error");
    };
    let expires_at = (now + FLOW_TTL).min(request.expires_at);
    let browser = request.browser.clone();
    let pending = Pending {
        expires_at,
        step: ProviderStep::Redirect {
            request: Box::new(request.clone()),
            provider,
            state: upstream_state.clone(),
            nonce: nonce.clone(),
        },
    };
    if !state.providers.insert(&browser, pending, now) {
        return fail("temporarily_unavailable");
    }
    let Some(cancel) = error_url(&request.redirect_uri, "access_denied", &request.state) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let mut response = match provider {
        Provider::Telegram => page::telegram_login_page(
            Language::from(headers),
            &page::TelegramLogin {
                client_id: &credentials.id,
                redirect_uri: &provider.callback(&state.config),
                state: &upstream_state,
                nonce: &nonce,
                cancel_href: &cancel,
                redirect_origin: &origin_of(&request.redirect_uri),
            },
        ),
        Provider::Discord => {
            let mut url = Url::parse(DISCORD_AUTHORIZE).expect("static provider authorization URL");
            url.query_pairs_mut()
                .append_pair("response_type", "code")
                .append_pair("client_id", &credentials.id)
                .append_pair("redirect_uri", &provider.callback(&state.config))
                .append_pair("state", &upstream_state)
                .append_pair("scope", "identify");
            redirect(url.as_str())
        }
    };
    append_cookie(&mut response, &cookie(BROWSER_COOKIE, &browser, FLOW_TTL));
    response
}

#[derive(Deserialize)]
pub(super) struct Callback {
    state: Option<String>,
    code: Option<String>,
    error: Option<String>,
}

pub(super) async fn callback(
    State(state): State<AppState>,
    Path(provider): Path<Provider>,
    headers: HeaderMap,
    Query(callback): Query<Callback>,
) -> Response {
    if !on_issuer_host(&state, &headers) {
        return StatusCode::NOT_FOUND.into_response();
    }
    // Telegram comes back through the page that opened it, never by redirect.
    if provider != Provider::Discord {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(flow) = take_redirect(&state, provider, &headers, callback.state.as_deref()) else {
        return expired(&headers);
    };
    let request = &flow.request;
    let fail = |error| redirect_error(&request.redirect_uri, error, &request.state);
    let Some(code) = callback
        .code
        .filter(|value| (1..=2048).contains(&value.len()))
    else {
        return fail("access_denied");
    };
    if callback.error.is_some() {
        return fail("access_denied");
    }
    let Some(verified) = discord_account(&state, &code).await else {
        return fail("temporarily_unavailable");
    };
    signed_in(&state, &headers, flow, verified).await
}

#[derive(Deserialize)]
pub(super) struct TelegramToken {
    state: String,
    id_token: String,
}

/// The ID token the Telegram sign-in page posts back.
pub(super) async fn telegram_token(
    State(state): State<AppState>,
    Path(provider): Path<Provider>,
    headers: HeaderMap,
    Form(form): Form<TelegramToken>,
) -> Response {
    if !on_issuer_host(&state, &headers) || provider != Provider::Telegram {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(flow) = take_redirect(&state, provider, &headers, Some(&form.state)) else {
        return expired(&headers);
    };
    let fail = |error| redirect_error(&flow.request.redirect_uri, error, &flow.request.state);
    if !(1..=MAX_ID_TOKEN_BYTES).contains(&form.id_token.len()) {
        return fail("access_denied");
    }
    let Some(verified) = telegram_account(&state, &form.id_token, &flow.nonce).await else {
        return fail("temporarily_unavailable");
    };
    signed_in(&state, &headers, flow, verified).await
}

/// One started flow, taken out of the pending set: it can finish once.
struct Started {
    request: AuthorizationRequest,
    nonce: String,
    browser: String,
    expires_at: u64,
}

fn take_redirect(
    state: &AppState,
    provider: Provider,
    headers: &HeaderMap,
    supplied: Option<&str>,
) -> Option<Started> {
    let browser = read_cookie(headers, BROWSER_COOKIE)?;
    let Pending {
        expires_at,
        step: ProviderStep::Redirect { request, nonce, .. },
    } = state.providers.take_if(&browser, now(), |step| {
        matches!(step, ProviderStep::Redirect { provider: expected, state, .. }
            if *expected == provider && supplied
                .is_some_and(|supplied| bool::from(state.as_bytes().ct_eq(supplied.as_bytes()))))
    })?
    else {
        return None;
    };
    Some(Started {
        request: *request,
        nonce,
        browser,
        expires_at,
    })
}

fn expired(headers: &HeaderMap) -> Response {
    page::error_page(
        Language::from(headers),
        World::OneX,
        StatusCode::BAD_REQUEST,
        Message::Expired,
    )
}

/// The provider vouched for an account: sign in its identity, or continue to
/// the password of a new one.
async fn signed_in(
    state: &AppState,
    headers: &HeaderMap,
    flow: Started,
    verified: VerifiedAccount,
) -> Response {
    let Started {
        mut request,
        browser,
        mut expires_at,
        ..
    } = flow;
    let language = Language::from(headers);
    let provider = verified.provider;
    let fail = |error| redirect_error(&request.redirect_uri, error, &request.state);
    let now = super::now();
    if expires_at <= now {
        return expired(headers);
    }
    let Some(client) = state.config.clients.get(&request.client_id).cloned() else {
        return fail("server_error");
    };
    match state.store.identity_for_provider(&verified.account).await {
        Ok(Some(identity)) => {
            let ctx = Ctx {
                state,
                redirect_origin: origin_of(&request.redirect_uri),
                request,
                client,
                language,
                signed: "",
                now,
                source: request_source(headers),
                telegram_init_data: None,
            };
            complete_with_method(&ctx, &identity, provider.path()).await
        }
        Ok(None) => {
            let address = match new_address(&state.store, verified.username.as_deref()).await {
                Ok(Some(address)) => address,
                _ => return fail("temporarily_unavailable"),
            };
            request.provider_registration = true;
            // A successful OAuth exchange leaves the remaining request lifetime
            // for the password step. No upstream code can be exchanged again.
            expires_at = request.expires_at;
            let signed = state.keys.seal(REQUEST_DOMAIN, &request);
            if !state.providers.insert(
                &browser,
                Pending {
                    expires_at,
                    step: ProviderStep::Register(verified),
                },
                now,
            ) {
                return redirect_error(
                    &request.redirect_uri,
                    "temporarily_unavailable",
                    &request.state,
                );
            }
            let ctx = Ctx {
                state,
                redirect_origin: origin_of(&request.redirect_uri),
                request,
                client,
                language,
                signed: &signed,
                now,
                source: request_source(headers),
                telegram_init_data: None,
            };
            let mut response = ctx.register_step(&address, None, StatusCode::OK);
            append_cookie(
                &mut response,
                &cookie(BROWSER_COOKIE, &browser, expires_at - now),
            );
            response
        }
        Err(_) => fail("temporarily_unavailable"),
    }
}

/// Telegram's profile `id` is the user id. Official examples encode it as a
/// JSON number; live ID tokens also send a canonical decimal string.
#[derive(Deserialize)]
#[serde(untagged)]
enum TelegramId {
    Number(i64),
    Text(String),
}

impl TelegramId {
    fn account(self) -> Option<i64> {
        match self {
            Self::Number(id) => (id > 0).then_some(id),
            Self::Text(text) => canonical_telegram_id(&text),
        }
    }
}

fn canonical_telegram_id(value: &str) -> Option<i64> {
    if value.is_empty()
        || !value.bytes().all(|byte| byte.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return None;
    }
    value.parse().ok().filter(|id: &i64| *id > 0)
}

async fn telegram_account(state: &AppState, token: &str, nonce: &str) -> Option<VerifiedAccount> {
    #[cfg(test)]
    if state.providers.use_mock_provider {
        return mock_account(Provider::Telegram, token, "verified-provider-token");
    }
    let credentials = state.config.provider_clients.get(Provider::Telegram)?;
    let keys = state
        .providers
        .http
        .get(TELEGRAM_KEYS)
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .json::<JwkSet>()
        .await
        .ok()?;
    let (id, username) = verify_telegram(token, &keys, &credentials.id, nonce)?;
    Some(VerifiedAccount {
        provider: Provider::Telegram,
        account: ProviderAccount::Telegram(id),
        username,
    })
}

/// The Telegram user an ID token names, if Telegram signed it for this bot, it
/// has not expired and it answers this very sign-in's nonce.
fn verify_telegram(
    token: &str,
    keys: &JwkSet,
    client_id: &str,
    nonce: &str,
) -> Option<(i64, Option<String>)> {
    #[derive(Deserialize)]
    struct Claims {
        id: TelegramId,
        nonce: String,
        preferred_username: Option<String>,
    }
    let header = decode_header(token).ok()?;
    if header.alg != Algorithm::RS256 {
        return None;
    }
    let key = DecodingKey::from_jwk(keys.find(header.kid.as_deref()?)?).ok()?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.leeway = 0;
    validation.set_issuer(&[TELEGRAM_ISSUER]);
    validation.set_audience(&[client_id]);
    validation.set_required_spec_claims(&["sub", "exp", "iss", "aud"]);
    let claims = decode::<Claims>(token, &key, &validation).ok()?.claims;
    if !bool::from(claims.nonce.as_bytes().ct_eq(nonce.as_bytes())) {
        return None;
    }
    Some((claims.id.account()?, claims.preferred_username))
}

async fn discord_account(state: &AppState, code: &str) -> Option<VerifiedAccount> {
    #[cfg(test)]
    if state.providers.use_mock_provider {
        return mock_account(Provider::Discord, code, "verified-provider-code");
    }
    let credentials = state.config.provider_clients.get(Provider::Discord)?;
    let callback = Provider::Discord.callback(&state.config);
    #[derive(Deserialize)]
    struct Token {
        access_token: String,
    }
    #[derive(Deserialize)]
    struct User {
        id: String,
        username: String,
    }
    let http = &state.providers.http;
    let token = http
        .post(DISCORD_TOKEN)
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", credentials.id.as_str()),
            ("redirect_uri", callback.as_str()),
            ("code", code),
            ("client_secret", credentials.secret.as_deref()?),
        ])
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .json::<Token>()
        .await
        .ok()?;
    let user = http
        .get("https://discord.com/api/v10/users/@me")
        .bearer_auth(token.access_token)
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .json::<User>()
        .await
        .ok()?;
    user.id.parse::<u64>().ok().filter(|id| *id > 0)?;
    Some(VerifiedAccount {
        provider: Provider::Discord,
        account: ProviderAccount::Discord(user.id),
        username: Some(user.username),
    })
}

#[cfg(test)]
fn mock_account(provider: Provider, supplied: &str, accepted: &str) -> Option<VerifiedAccount> {
    (supplied == accepted).then(|| VerifiedAccount {
        provider,
        account: match provider {
            Provider::Telegram => ProviderAccount::Telegram(73),
            Provider::Discord => ProviderAccount::Discord("73".to_owned()),
        },
        username: Some("Freturning".to_owned()),
    })
}

/// Provider usernames can include separators that are not valid in a public
/// DNS label. Reduce those runs to one hyphen before applying 0x1's grammar.
fn slug_parts(username: Option<&str>) -> (Option<char>, String) {
    let name = username
        .unwrap_or_default()
        .chars()
        .take(32)
        .collect::<String>();
    let name = name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    let mut chars = name.chars();
    let preferred = chars.next().map(|c| c.to_ascii_lowercase());
    let body = chars.as_str().trim_start_matches('-');
    match preferred {
        Some(prefix) if DISCRIMINATORS.contains(&prefix) && body.len() >= 2 => {
            (Some(prefix), body.to_owned())
        }
        _ if name.len() >= 2 => (None, name),
        _ => (None, "player".to_owned()),
    }
}

async fn new_address(
    store: &Store,
    username: Option<&str>,
) -> Result<Option<PubDress>, StoreError> {
    let (preferred_prefix, slug) = slug_parts(username);
    if let Some(candidate) =
        preferred_prefix.and_then(|prefix| PubDress::from_str(&format!("0x{prefix}{slug}")).ok())
        && store.is_free(&candidate).await?
    {
        return Ok(Some(candidate));
    }
    if let Some(candidate) = store.free_prefix_for(&slug).await? {
        return Ok(Some(candidate));
    }
    let stem = slug[..slug.len().min(29)].trim_end_matches('-');
    // Try every three-digit suffix at most once, starting at a random offset.
    let entropy = crate::crypto::random_bytes::<2>().ok_or(StoreError::Entropy)?;
    let start = u16::from_be_bytes(entropy) % 1000;
    for index in 0..1000 {
        let suffix = (start + index) % 1000;
        if let Some(candidate) = store.free_prefix_for(&format!("{stem}{suffix:03}")).await? {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

pub(super) async fn register(ctx: &Ctx<'_>, address: &PubDress, hash: &str) -> Response {
    let now = super::now();
    let browser = &ctx.request.browser;
    let Some(Pending {
        expires_at,
        step: ProviderStep::Register(verified),
    }) = ctx.state.providers.take_if(browser, now, |step| {
        matches!(step, ProviderStep::Register(_))
    })
    else {
        return ctx.error(StatusCode::BAD_REQUEST, Message::Expired);
    };
    match ctx
        .state
        .store
        .register_provider(address, hash, now, &verified.account)
        .await
    {
        Ok(Registration::Registered(identity)) => {
            complete_with_method(ctx, &identity, verified.provider.path()).await
        }
        Ok(Registration::Taken) => {
            // A parallel signup of the same provider account must not create
            // another identity or change the password it already set.
            match ctx
                .state
                .store
                .identity_for_provider(&verified.account)
                .await
            {
                Ok(Some(identity)) => {
                    return complete_with_method(ctx, &identity, verified.provider.path()).await;
                }
                Ok(None) => {}
                Err(_) => return ctx.error(StatusCode::SERVICE_UNAVAILABLE, Message::Unavailable),
            }
            let updated = new_address(&ctx.state.store, verified.username.as_deref()).await;
            if let Ok(Some(address)) = updated
                && ctx.state.providers.insert(
                    browser,
                    Pending {
                        expires_at,
                        step: ProviderStep::Register(verified),
                    },
                    now,
                )
            {
                return ctx.register_step(&address, Some(Message::Taken), StatusCode::CONFLICT);
            }
            ctx.error(StatusCode::CONFLICT, Message::NoFreePrefix)
        }
        Ok(Registration::Unrepresentable) | Err(_) => {
            ctx.error(StatusCode::SERVICE_UNAVAILABLE, Message::Unavailable)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn telegram_id(json: &str) -> Option<i64> {
        #[derive(Deserialize)]
        struct Claims {
            id: TelegramId,
        }
        serde_json::from_str::<Claims>(json).ok()?.id.account()
    }

    #[test]
    fn telegram_id_accepts_a_json_number_or_a_canonical_decimal_string() {
        assert_eq!(telegram_id(r#"{"id":73}"#), Some(73));
        assert_eq!(telegram_id(r#"{"id":"8306595751"}"#), Some(8_306_595_751));
    }

    #[test]
    fn telegram_id_rejects_zero_blank_and_noncanonical_forms() {
        for json in [
            "{}",
            r#"{"id":null}"#,
            r#"{"id":0}"#,
            r#"{"id":-1}"#,
            r#"{"id":true}"#,
            r#"{"id":"0"}"#,
            r#"{"id":"073"}"#,
            r#"{"id":"+73"}"#,
            r#"{"id":"-1"}"#,
            r#"{"id":"73.0"}"#,
            r#"{"id":" 73"}"#,
            r#"{"id":""}"#,
        ] {
            assert_eq!(telegram_id(json), None, "{json}");
        }
    }

    // Signed once with a key that was then discarded: only its public half and
    // the tokens are kept.
    #[test]
    fn telegram_id_token_must_be_signed_for_this_bot_and_this_sign_in() {
        #[derive(Deserialize)]
        struct Fixtures {
            keys: JwkSet,
            tokens: HashMap<String, String>,
        }
        let fixtures: Fixtures =
            serde_json::from_str(include_str!("telegram_id_tokens.json")).unwrap();
        let verify = |token: &str, client_id: &str, nonce: &str| {
            verify_telegram(token, &fixtures.keys, client_id, nonce)
        };
        let valid = fixtures.tokens["valid"].as_str();
        assert_eq!(
            verify(valid, "42", "the-nonce"),
            Some((73, Some("Freturning".to_owned())))
        );
        assert_eq!(verify(valid, "43", "the-nonce"), None, "another bot");
        assert_eq!(verify(valid, "42", "another"), None, "another sign-in");
        for name in ["expired", "other_issuer", "no_nonce"] {
            assert_eq!(
                verify(&fixtures.tokens[name], "42", "the-nonce"),
                None,
                "{name}"
            );
        }
        // Claims of one token under the signature of another.
        let (claims, _) = fixtures.tokens["expired"].rsplit_once('.').unwrap();
        let (_, signature) = valid.rsplit_once('.').unwrap();
        assert_eq!(
            verify(&format!("{claims}.{signature}"), "42", "the-nonce"),
            None
        );
    }

    #[test]
    fn derives_from_provider_names_without_exposing_provider_ids() {
        assert_eq!(slug_parts(Some("Alice")), (Some('a'), "lice".to_owned()));
        assert_eq!(slug_parts(Some("0sky")), (Some('0'), "sky".to_owned()));
        assert_eq!(slug_parts(Some("sky._ua")), (None, "sky-ua".to_owned()));
        assert_eq!(slug_parts(Some("a1")), (None, "a1".to_owned()));
        assert_eq!(slug_parts(None), (None, "player".to_owned()));
    }

    #[tokio::test]
    async fn provider_registration_has_one_owner_and_rolls_back_a_duplicate() {
        let store = Store::connect("sqlite::memory:").await.unwrap();
        for (provider, first, second) in [
            (ProviderAccount::Telegram(42), "0x0alice", "0x1alice"),
            (
                ProviderAccount::Discord("42".to_owned()),
                "0x0sky",
                "0x1sky",
            ),
        ] {
            let first = first.parse().unwrap();
            let second = second.parse().unwrap();
            let Registration::Registered(identity) = store
                .register_provider(&first, "hash", 1, &provider)
                .await
                .unwrap()
            else {
                panic!("expected a registered account");
            };
            assert_eq!(
                store.identity_for_provider(&provider).await.unwrap(),
                Some(identity)
            );
            assert_eq!(
                store
                    .register_provider(&second, "other", 2, &provider)
                    .await
                    .unwrap(),
                Registration::Taken
            );
            assert!(store.is_free(&second).await.unwrap());
        }
    }

    #[tokio::test]
    async fn appends_three_digits_when_all_prefixes_are_taken() {
        let store = Store::connect("sqlite::memory:").await.unwrap();
        for prefix in DISCRIMINATORS {
            let used = format!("0x{prefix}sky").parse().unwrap();
            assert!(matches!(
                store.register(&used, false, "hash", 1).await.unwrap(),
                Registration::Registered(_)
            ));
        }
        let candidate = new_address(&store, Some("sky")).await.unwrap().unwrap();
        let suffix = candidate.slug().strip_prefix("sky").unwrap();
        assert_eq!(suffix.len(), 3);
        assert!(suffix.bytes().all(|byte| byte.is_ascii_digit()));
    }
}
