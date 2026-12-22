// © 2026 aiaiaiai · aiaiaiai.org
// SPDX-License-Identifier: Apache-2.0

//! Connected profiles, end to end against a stand-in for Threads.

use axum::{Form, Json, http::Uri, routing};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use std::collections::HashMap;

use super::*;
use crate::{
    config::{Client, ConfigError, Publication},
    issuer::router_for_accounts_test,
    security_events::PROFILE_PERMISSION,
    store::{ConnectedProfile, ProfileLevel},
};

const APP_ID: &str = "4242";
const APP_SECRET: &str = "threads-app-secret";
const TOKEN_PREFIX: &str = "threads-token-";

/// Answers as Threads does. The code is `<id>.<handle>`, so a test says who
/// consents.
async fn threads() -> String {
    let token = routing::post(|Form(form): Form<HashMap<String, String>>| async move {
        assert_eq!(form["client_id"], APP_ID);
        assert_eq!(form["client_secret"], APP_SECRET);
        assert_eq!(form["grant_type"], "authorization_code");
        assert_eq!(
            form["redirect_uri"],
            format!("{ISSUER}/accounts/threads/callback")
        );
        if form["code"] == "refused" {
            return Err(StatusCode::BAD_REQUEST);
        }
        Ok(Json(serde_json::json!({
            "access_token": format!("{TOKEN_PREFIX}{}", form["code"]),
            "token_type": "bearer", "user_id": 17_841_405_793_187_218_u64,
        })))
    });
    let me = routing::get(|uri: Uri, headers: HeaderMap| async move {
        assert_eq!(uri.query(), Some("fields=id,username"), "no token in a URL");
        let bearer = headers[header::AUTHORIZATION].to_str().unwrap().to_owned();
        let code = bearer
            .strip_prefix(&format!("Bearer {TOKEN_PREFIX}"))
            .unwrap();
        let (id, username) = code.split_once('.').unwrap();
        Json(serde_json::json!({ "id": id, "username": username }))
    });
    let service = Router::new()
        .route("/oauth/access_token", token)
        .route("/v1.0/me", me);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });
    format!("http://{address}")
}

/// The test registry with one producer (the market) and one router.
fn config() -> Config {
    let mut config = test_config();
    config.threads_app = crate::issuer::accounts::ThreadsApp::from_lookup(&|key: &str| match key {
        "AIS_THREADS_APP_ID" => Some(APP_ID.to_owned()),
        "AIS_THREADS_APP_SECRET" => Some(APP_SECRET.to_owned()),
        _ => None,
    })
    .unwrap();
    let client = |config: &mut Config, id: &str, change: fn(&mut Client)| {
        change(config.clients.get_mut(id).unwrap());
    };
    client(&mut config, "0xda-market", |client| {
        client.publication = Some(Publication::Producer);
    });
    client(&mut config, "prism-hub", |client| {
        client.publication = Some(Publication::Router);
        client.events_uri = Some(Url::parse("https://hub.invalid/ais/events").unwrap());
    });
    config
}

struct Person {
    cookie: String,
}

struct World {
    app: Router,
    store: Store,
}

impl World {
    async fn new() -> Self {
        Self::with(config()).await
    }

    async fn with(config: Config) -> Self {
        let store = Store::connect("sqlite::memory:").await.unwrap();
        let app = router_for_accounts_test(config, store.clone(), &threads().await);
        Self { app, store }
    }

    async fn sign_in(&self, address: &str) -> Person {
        let page = send(&self.app, get("/accounts")).await;
        let form = hidden(&page.body, "form");
        let cookie = set_cookie(&page.headers, "__Host-ais_accounts_form").unwrap();
        let reply = send(
            &self.app,
            post_form(
                "/accounts/session",
                &cookie,
                &[
                    ("form", &form),
                    ("pub_dress", address),
                    ("password", PASSWORD),
                ],
            ),
        )
        .await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER, "{}", reply.body);
        Person {
            cookie: set_cookie(&reply.headers, "__Host-ais_accounts").unwrap(),
        }
    }

    async fn visit(&self, person: &Person, uri: &str) -> Reply {
        let mut request = get(uri);
        request
            .headers_mut()
            .insert(header::COOKIE, person.cookie.parse().unwrap());
        send(&self.app, request).await
    }

    async fn act(&self, person: &Person, path: &str, fields: &[(&str, &str)]) -> Reply {
        let page = self.visit(person, "/accounts").await;
        let csrf = hidden(&page.body, "csrf");
        let mut fields = fields.to_vec();
        fields.push(("csrf", &csrf));
        let proof = if path == "confirm" && page.body.contains("name=\"proof\"") {
            hidden(&page.body, "proof")
        } else {
            String::new()
        };
        if path == "confirm" && !fields.iter().any(|(key, _)| *key == "proof") {
            fields.push(("proof", &proof));
        }
        send(
            &self.app,
            post_form(&format!("/accounts/{path}"), &person.cookie, &fields),
        )
        .await
    }

    /// Consents at Threads as `code`, up to the confirmation.
    async fn consent(&self, person: &Person, code: &str) -> Reply {
        let started = self.visit(person, "/accounts/threads/start").await;
        let url = location(&started.headers);
        assert_eq!(url.host_str(), Some("threads.com"));
        assert_eq!(query(&url, "scope").as_deref(), Some("threads_basic"));
        let state = query(&url, "state").unwrap();
        self.visit(
            person,
            &format!("/accounts/threads/callback?code={code}&state={state}"),
        )
        .await
    }

    async fn connect(&self, person: &Person, code: &str, level: &str) -> Reply {
        let consented = self.consent(person, code).await;
        assert_eq!(consented.status, StatusCode::SEE_OTHER);
        self.act(person, "confirm", &[("level", level)]).await
    }

    async fn profiles(&self, address: &str) -> Vec<ConnectedProfile> {
        let person = self
            .store
            .find(&address.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        self.store
            .connected_profiles(&person.subject)
            .await
            .unwrap()
    }

    /// The permission events told so far, oldest first.
    async fn told(&self) -> Vec<serde_json::Value> {
        let tokens: Vec<String> = sqlx::query_scalar(
            "SELECT token FROM security_event_outbox WHERE client_id = 'prism-hub' ORDER BY id",
        )
        .fetch_all(&self.store.pool_for_tests())
        .await
        .unwrap();
        tokens
            .iter()
            .map(|token| {
                let payload = token.split('.').nth(1).unwrap();
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
            })
            .collect()
    }
}

#[tokio::test]
async fn one_person_holds_two_profiles_and_loses_only_the_one_disconnected() {
    let world = World::new().await;
    register_cell(&world.app, "0", "sky").await;
    let sky = world.sign_in("0x0sky").await;

    for (code, level) in [("1.sky", "main"), ("2.brand", "managed")] {
        let reply = world.connect(&sky, code, level).await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER, "{}", reply.body);
    }
    let held = world.profiles("0x0sky").await;
    assert_eq!(
        held.iter()
            .map(|profile| (profile.username.as_str(), profile.level))
            .collect::<Vec<_>>(),
        [
            ("sky", ProfileLevel::Main),
            ("brand", ProfileLevel::Managed)
        ]
    );
    let people: i64 = sqlx::query_scalar("SELECT count(*) FROM identities")
        .fetch_one(&world.store.pool_for_tests())
        .await
        .unwrap();
    assert_eq!(people, 1, "a profile is not a person");
    assert!(world.told().await.is_empty(), "connecting permits nothing");

    let main = &held[0].id;
    let reply = world.act(&sky, "disconnect", &[("profile", main)]).await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    let left = world.profiles("0x0sky").await;
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].username, "brand");
}

#[tokio::test]
async fn a_permission_reaches_the_router_and_disconnecting_takes_it_back() {
    let world = World::new().await;
    register_cell(&world.app, "0", "sky").await;
    let sky = world.sign_in("0x0sky").await;
    world.connect(&sky, "1.sky", "managed").await;
    let id = world.profiles("0x0sky").await[0].id.clone();
    let allow = |allow: &'static str| {
        [
            ("profile", id.clone()),
            ("product", "0xda-market".to_owned()),
            ("allow", allow.to_owned()),
        ]
    };
    // A repeat tells nobody twice.
    for _ in 0..2 {
        let fields = allow("yes");
        let fields: Vec<_> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let reply = world.act(&sky, "permission", &fields).await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER, "{}", reply.body);
    }
    // The same profile under a new handle is still the same profile.
    world.connect(&sky, "1.sky.renamed", "managed").await;
    assert_eq!(world.profiles("0x0sky").await.len(), 1);
    world.act(&sky, "disconnect", &[("profile", &id)]).await;

    let told = world.told().await;
    let seen: Vec<_> = told
        .iter()
        .map(|claims| {
            assert_eq!(claims["aud"], "prism-hub");
            let event = &claims["events"][PROFILE_PERMISSION];
            assert_eq!(event["product"], "0xda-market");
            assert_eq!(event["profile"]["provider"], "threads");
            assert_eq!(event["profile"]["app_id"], APP_ID);
            assert_eq!(event["profile"]["account_id"], "1");
            (
                event["revision"].as_i64().unwrap(),
                event["allowed"].as_bool().unwrap(),
                event["profile"]["username"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            (1, true, "sky".to_owned()),
            (2, true, "sky.renamed".to_owned()),
            (3, false, "sky.renamed".to_owned()),
        ]
    );
    assert_eq!(told[0]["sub"].as_str().unwrap().len(), 43);
    let all = serde_json::to_string(&told).unwrap();
    assert!(!all.contains(TOKEN_PREFIX) && !all.contains("0x0sky"));
}

#[tokio::test]
async fn a_profile_never_moves_to_another_person_and_nobody_acts_on_it_but_its_holder() {
    let world = World::new().await;
    register_cell(&world.app, "0", "sky").await;
    register_cell(&world.app, "1", "eve").await;
    let sky = world.sign_in("0x0sky").await;
    let eve = world.sign_in("0x1eve").await;
    world.connect(&sky, "1.sky", "main").await;

    let reply = world.connect(&eve, "1.sky", "managed").await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    let id = world.profiles("0x0sky").await[0].id.clone();
    for (path, fields) in [
        ("disconnect", vec![("profile", id.as_str())]),
        (
            "permission",
            vec![
                ("profile", id.as_str()),
                ("product", "0xda-market"),
                ("allow", "yes"),
            ],
        ),
    ] {
        let reply = world.act(&eve, path, &fields).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
    }
    assert_eq!(world.profiles("0x0sky").await.len(), 1);
    assert!(world.told().await.is_empty());

    // One main profile per person.
    let second = world.connect(&sky, "3.other", "main").await;
    assert_eq!(second.status, StatusCode::CONFLICT);
    assert_eq!(world.profiles("0x0sky").await.len(), 1);
}

#[tokio::test]
async fn a_callback_is_spent_once_in_its_own_session_and_stores_nothing_by_itself() {
    let world = World::new().await;
    register_cell(&world.app, "0", "sky").await;
    register_cell(&world.app, "1", "eve").await;
    let sky = world.sign_in("0x0sky").await;
    let eve = world.sign_in("0x1eve").await;

    let started = world.visit(&sky, "/accounts/threads/start").await;
    let state = query(&location(&started.headers), "state").unwrap();
    let callback = format!("/accounts/threads/callback?code=1.sky&state={state}");
    let foreign = world.visit(&eve, &callback).await;
    assert_eq!(foreign.status, StatusCode::BAD_REQUEST);
    let wrong = world
        .visit(&sky, "/accounts/threads/callback?code=1.sky&state=guess")
        .await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        world.visit(&sky, &callback).await.status,
        StatusCode::SEE_OTHER
    );
    let page = world.visit(&sky, "/accounts").await;
    assert!(page.body.contains("@sky"), "the handle is shown first");
    assert!(world.profiles("0x0sky").await.is_empty());
    let replay = world.visit(&sky, &callback).await;
    assert_eq!(replay.status, StatusCode::BAD_REQUEST);

    world.act(&sky, "cancel", &[]).await;
    world.act(&sky, "confirm", &[("level", "main")]).await;
    assert!(world.profiles("0x0sky").await.is_empty());

    // A refused code, a denied consent or a profile AIS cannot read.
    for code in ["refused", "", "x1.sky", "1.a%3Cb%3E"] {
        let reply = world.consent(&sky, code).await;
        assert_eq!(reply.status, StatusCode::BAD_GATEWAY, "{code}");
    }
}

#[tokio::test]
async fn a_stale_confirmation_cannot_connect_a_different_profile() {
    let world = World::new().await;
    register_cell(&world.app, "0", "sky").await;
    let sky = world.sign_in("0x0sky").await;
    world.consent(&sky, "1.sky").await;
    let page = world.visit(&sky, "/accounts").await;
    let stale = hidden(&page.body, "proof");

    world.consent(&sky, "2.brand").await;
    let page = world.visit(&sky, "/accounts").await;
    assert!(page.body.contains("@brand"));
    assert_ne!(hidden(&page.body, "proof"), stale);
    world
        .act(&sky, "confirm", &[("level", "main"), ("proof", &stale)])
        .await;
    assert!(world.profiles("0x0sky").await.is_empty());

    world.act(&sky, "confirm", &[("level", "managed")]).await;
    let held = world.profiles("0x0sky").await;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].username, "brand");
    assert_eq!(held[0].level, ProfileLevel::Managed);
}

#[tokio::test]
async fn forms_from_elsewhere_and_ended_sessions_do_nothing() {
    let world = World::new().await;
    register_cell(&world.app, "0", "sky").await;
    // A sign-in form this browser never opened.
    let forged = send(
        &world.app,
        post_form(
            "/accounts/session",
            "",
            &[
                ("form", "x"),
                ("pub_dress", "0x0sky"),
                ("password", PASSWORD),
            ],
        ),
    )
    .await;
    assert_eq!(forged.status, StatusCode::BAD_REQUEST);
    assert!(set_cookie(&forged.headers, "__Host-ais_accounts").is_none());

    let sky = world.sign_in("0x0sky").await;
    world.connect(&sky, "1.sky", "main").await;
    let id = world.profiles("0x0sky").await[0].id.clone();
    let forged = send(
        &world.app,
        post_form(
            "/accounts/disconnect",
            &sky.cookie,
            &[("csrf", "x"), ("profile", &id)],
        ),
    )
    .await;
    assert_eq!(forged.status, StatusCode::UNAUTHORIZED);
    assert_eq!(world.profiles("0x0sky").await.len(), 1);

    // A new password ends the open page.
    let new = "a brand new passphrase";
    let changed = send(
        &world.app,
        post_form(
            "/password",
            "",
            &[
                ("pub_dress", "0x0sky"),
                ("password", PASSWORD),
                ("new_password", new),
                ("new_password_confirm", new),
            ],
        ),
    )
    .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    let page = world.visit(&sky, "/accounts").await;
    assert!(!page.body.contains("@sky"));
}

#[tokio::test]
async fn only_registered_producers_are_offered_and_only_with_a_router_to_tell() {
    let world = World::new().await;
    register_cell(&world.app, "0", "sky").await;
    let sky = world.sign_in("0x0sky").await;
    world.connect(&sky, "1.sky", "main").await;
    let id = world.profiles("0x0sky").await[0].id.clone();
    let fields = |product| {
        [
            ("profile", id.as_str()),
            ("product", product),
            ("allow", "yes"),
        ]
    };
    let reply = world.act(&sky, "permission", &fields("partner")).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);

    let mut unrouted = config();
    unrouted.clients.get_mut("prism-hub").unwrap().publication = None;
    let world = World::with(unrouted).await;
    register_cell(&world.app, "0", "sky").await;
    let sky = world.sign_in("0x0sky").await;
    world.connect(&sky, "1.sky", "main").await;
    let id = world.profiles("0x0sky").await[0].id.clone();
    let reply = world
        .act(
            &sky,
            "permission",
            &[
                ("profile", &id),
                ("product", "0xda-market"),
                ("allow", "yes"),
            ],
        )
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn without_a_threads_app_nothing_can_be_connected() {
    let mut config = config();
    config.threads_app = None;
    let world = World::with(config).await;
    register_cell(&world.app, "0", "sky").await;
    let sky = world.sign_in("0x0sky").await;
    let page = world.visit(&sky, "/accounts").await;
    assert!(!page.body.contains("/accounts/threads/start"));
    let start = world.visit(&sky, "/accounts/threads/start").await;
    assert_eq!(start.status, StatusCode::NOT_FOUND);
}

#[test]
fn half_a_threads_app_or_a_deaf_router_stops_the_service() {
    let half = crate::issuer::accounts::ThreadsApp::from_lookup(&|key: &str| {
        (key == "AIS_THREADS_APP_ID").then(|| APP_ID.to_owned())
    });
    assert!(matches!(half, Err(ConfigError::Provider(..))));

    let parse = |clients: serde_json::Value| {
        Config::from_lookup(move |key| {
            Some(match key {
                "AIS_ISSUER" => ISSUER.to_owned(),
                "AIS_SIGNING_KEY" => URL_SAFE_NO_PAD.encode([3_u8; 32]),
                "AIS_SECRET" | "AIS_PASSWORD_PEPPER" => "s".repeat(32),
                "AIS_CLIENTS" => clients.to_string(),
                _ => return None,
            })
        })
    };
    let router = serde_json::json!({ "client_id": "hub", "name": "Hub", "skin": "slug",
        "redirect_uris": [], "publication": "router" });
    assert!(parse(serde_json::json!([router])).is_err());
    let mut told = router;
    told["events_uri"] = "https://hub.example/ais/events".into();
    assert!(
        parse(serde_json::json!([told])).is_ok(),
        "no key, no secret"
    );
}
