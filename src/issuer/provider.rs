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

    fn settings(self) -> (&'static str, &'static str, &'static str, &'static str) {
        match self {
            Self::Telegram => (
                "AIS_TELEGRAM_OAUTH_CLIENT_ID",
                "AIS_TELEGRAM_OAUTH_CLIENT_SECRET",
                "https://oauth.telegram.org/auth",
                "https://oauth.telegram.org/token",
            ),
            Self::Discord => (
                "AIS_DISCORD_OAUTH_CLIENT_ID",
                "AIS_DISCORD_OAUTH_CLIENT_SECRET",
                "https://discord.com/oauth2/authorize",
                "https://discord.com/api/v10/oauth2/token",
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
    secret: String,
}

#[derive(Clone)]
pub(crate) struct ProviderClients {
    telegram: Option<Credentials>,
    discord: Option<Credentials>,
}

impl ProviderClients {
    pub(crate) fn from_lookup(get: &impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let credentials = |provider: Provider| {
            let (id_key, secret_key, _, _) = provider.settings();
            match (get(id_key), get(secret_key)) {
                (None, None) => Ok(None),
                (Some(id), Some(secret))
                    if id.parse::<u64>().is_ok_and(|value| value > 0)
                        && !secret.trim().is_empty() =>
                {
                    Ok(Some(Credentials { id, secret }))
                }
                _ => Err(ConfigError::Provider(id_key, secret_key)),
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
        verifier: String,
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
    if request.client_id != "0x1"
        || request.telegram_binding_hint.is_some()
        || !Url::parse(&request.redirect_uri)
            .is_ok_and(|callback| callback.path() == "/api/v1/auth/aiaiaiai/callback")
    {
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
    let (Some(upstream_state), Some(verifier)) = (random_token(32), random_token(32)) else {
        return fail("server_error");
    };
    let (_, _, authorize_url, _) = provider.settings();
    let mut url = Url::parse(authorize_url).expect("static provider authorization URL");
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &credentials.id)
        .append_pair("redirect_uri", &provider.callback(&state.config))
        .append_pair("state", &upstream_state)
        .append_pair(
            "scope",
            match provider {
                Provider::Telegram => "openid profile",
                Provider::Discord => "identify",
            },
        );
    if provider == Provider::Telegram {
        url.query_pairs_mut()
            .append_pair(
                "code_challenge",
                &URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
            )
            .append_pair("code_challenge_method", "S256");
    }
    let expires_at = (now + FLOW_TTL).min(request.expires_at);
    let browser = request.browser.clone();
    let pending = Pending {
        expires_at,
        step: ProviderStep::Redirect {
            request: Box::new(request.clone()),
            provider,
            state: upstream_state,
            verifier,
        },
    };
    if !state.providers.insert(&browser, pending, now) {
        return fail("temporarily_unavailable");
    }
    let mut response = redirect(url.as_str());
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
    let language = Language::from(&headers);
    let expired = || {
        page::error_page(
            language,
            World::OneX,
            StatusCode::BAD_REQUEST,
            Message::Expired,
        )
    };
    let now = now();
    let Some(browser) = read_cookie(&headers, BROWSER_COOKIE) else {
        return expired();
    };
    let Some(Pending { mut expires_at, step: ProviderStep::Redirect { request, verifier, .. } }) =
        state.providers.take_if(&browser, now, |step| {
            matches!(step, ProviderStep::Redirect { provider: expected, state, .. }
                if *expected == provider && callback.state.as_deref()
                    .is_some_and(|supplied| bool::from(state.as_bytes().ct_eq(supplied.as_bytes()))))
        })
    else {
        return expired();
    };
    let mut request = *request;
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
    let Some(verified) = exchange(&state, provider, &code, &verifier).await else {
        return fail("temporarily_unavailable");
    };
    let now = super::now();
    if expires_at <= now {
        return expired();
    }
    let Some(client) = state.config.clients.get(&request.client_id).cloned() else {
        return fail("server_error");
    };
    match state.store.identity_for_provider(&verified.account).await {
        Ok(Some(identity)) => {
            let Ok(renewing) = state.store.needs_renewal(&identity.subject).await else {
                return fail("temporarily_unavailable");
            };
            let signed = state.keys.seal(REQUEST_DOMAIN, &request);
            let remaining = request.expires_at.saturating_sub(now);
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
            if renewing {
                let mut response = super::renewal::prove(&ctx, &identity, provider.path());
                append_cookie(&mut response, &cookie(BROWSER_COOKIE, &browser, remaining));
                return response;
            }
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

async fn exchange(
    state: &AppState,
    provider: Provider,
    code: &str,
    verifier: &str,
) -> Option<VerifiedAccount> {
    #[cfg(test)]
    if state.providers.use_mock_provider {
        if code != "verified-provider-code" {
            return None;
        }
        return Some(VerifiedAccount {
            provider,
            account: match provider {
                Provider::Telegram => ProviderAccount::Telegram(73),
                Provider::Discord => ProviderAccount::Discord("73".to_owned()),
            },
            username: Some("Freturning".to_owned()),
        });
    }
    let credentials = state.config.provider_clients.get(provider)?;
    let (_, _, _, token_url) = provider.settings();
    let callback = provider.callback(&state.config);
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("client_id", credentials.id.as_str()),
        ("redirect_uri", callback.as_str()),
        ("code", code),
    ];
    match provider {
        Provider::Telegram => form.push(("code_verifier", verifier)),
        Provider::Discord => form.push(("client_secret", credentials.secret.as_str())),
    }
    let http = &state.providers.http;
    let request = http.post(token_url).form(&form);
    let request = match provider {
        Provider::Telegram => request.basic_auth(&credentials.id, Some(&credentials.secret)),
        Provider::Discord => request,
    };
    let response = request.send().await.ok()?.error_for_status().ok()?;
    match provider {
        Provider::Telegram => {
            #[derive(Deserialize)]
            struct Token {
                id_token: String,
            }
            #[derive(Deserialize)]
            struct Claims {
                id: TelegramId,
                preferred_username: Option<String>,
            }
            let token = response.json::<Token>().await.ok()?.id_token;
            let header = decode_header(&token).ok()?;
            if header.alg != Algorithm::RS256 {
                return None;
            }
            let keys = http
                .get("https://oauth.telegram.org/.well-known/jwks.json")
                .send()
                .await
                .ok()?
                .error_for_status()
                .ok()?
                .json::<JwkSet>()
                .await
                .ok()?;
            let key = DecodingKey::from_jwk(keys.find(header.kid.as_deref()?)?).ok()?;
            let mut validation = Validation::new(Algorithm::RS256);
            validation.leeway = 0;
            validation.set_issuer(&[TELEGRAM_ISSUER]);
            validation.set_audience(&[credentials.id.as_str()]);
            validation.set_required_spec_claims(&["sub", "exp", "iss", "aud"]);
            let claims = decode::<Claims>(&token, &key, &validation).ok()?.claims;
            Some(VerifiedAccount {
                provider,
                account: ProviderAccount::Telegram(claims.id.account()?),
                username: claims.preferred_username,
            })
        }
        Provider::Discord => {
            #[derive(Deserialize)]
            struct Token {
                access_token: String,
            }
            #[derive(Deserialize)]
            struct User {
                id: String,
                username: String,
            }
            let token = response.json::<Token>().await.ok()?;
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
                provider,
                account: ProviderAccount::Discord(user.id),
                username: Some(user.username),
            })
        }
    }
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
