// © 2026 aiaiaiai · aiaiaiai.org
// SPDX-License-Identifier: Apache-2.0

//! The first sign-in after a move, against products that answer AIS.

use std::sync::{Arc, Mutex};

use super::*;

const NEW: &str = "a brand new passphrase";

/// A product's `sign_in_uri` and `events_uri`: what it answers and was sent.
#[derive(Clone, Default)]
struct Product {
    active: bool,
    sub: String,
    requests: Arc<Mutex<Vec<serde_json::Value>>>,
    events: Arc<Mutex<usize>>,
}

impl Product {
    async fn serve(&self) -> String {
        let (product, told) = (self.clone(), self.events.clone());
        let routes = Router::new()
            .route(
                "/sign-in",
                axum::routing::post(move |body: String| {
                    let product = product.clone();
                    async move {
                        let claims = token_payload(&body);
                        let answer = match claims["request"]["type"].as_str() {
                            Some("redeem") => serde_json::json!({ "sub": product.sub }),
                            _ => serde_json::json!({ "active": product.active }),
                        };
                        product.requests.lock().unwrap().push(claims);
                        axum::Json(answer)
                    }
                }),
            )
            .route(
                "/events",
                axum::routing::post(move || {
                    let told = told.clone();
                    async move {
                        *told.lock().unwrap() += 1;
                        StatusCode::ACCEPTED
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
        format!("http://{address}")
    }

    fn asked(&self) -> Vec<serde_json::Value> {
        self.requests.lock().unwrap().clone()
    }
}

/// `0x0sky`, known to 0x1, moved: must choose a new password.
async fn moved(active: bool) -> (Router, Product, Store) {
    let store = Store::connect("sqlite::memory:").await.unwrap();
    let plain = app_with_store(store.clone());
    let (flow, reply) = register_cell_for(&plain, "0x1", "0", "sky").await;
    let sub = flow.verified(&plain, &reply).await.unwrap().subject;
    register_cell(&plain, "1", "other").await;
    sqlx::query("INSERT INTO password_renewals (subject) SELECT subject FROM identities")
        .execute(&store.pool_for_tests())
        .await
        .unwrap();
    let product = Product {
        active,
        sub,
        ..Product::default()
    };
    let base = product.serve().await;
    let mut config = test_config();
    let client = config.clients.get_mut("0x1").unwrap();
    client.sign_in_uri = Some(Url::parse(&format!("{base}/sign-in")).unwrap());
    client.events_uri = Some(Url::parse(&format!("{base}/events")).unwrap());
    (router(config, store.clone()), product, store)
}

async fn identify(app: &Router, flow: &Flow, prefix: &str, slug: &str) -> Reply {
    flow.post(
        app,
        &[("step", "identify"), ("prefix", prefix), ("slug", slug)],
    )
    .await
}

async fn sign_in(app: &Router, flow: &Flow, address: &str) -> Reply {
    let fields = [
        ("step", "sign_in"),
        ("pub_dress", address),
        ("password", PASSWORD),
    ];
    flow.post(app, &fields).await
}

async fn renew(app: &Router, flow: &Flow, address: &str, password: &str) -> Reply {
    let fields = [
        ("step", "renew"),
        ("pub_dress", address),
        ("password", password),
        ("password_confirm", password),
    ];
    flow.post(app, &fields).await
}

async fn wait(app: &Router, flow: &Flow) -> Reply {
    flow.post(app, &[("step", "await"), ("pub_dress", "0x0sky")])
        .await
}

async fn answer(app: &Router, token: &str, decision: &str) -> StatusCode {
    let body = serde_json::json!({ "answer_token": token, "decision": decision });
    let request = Request::post("/sign-in/answer")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    send(app, request).await.status
}

/// 0x1 opens the page and says it holds a live session.
async fn open_with_session(app: &Router) -> Flow {
    let mut url = Url::parse(&format!("{ISSUER}/authorize")).unwrap();
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", "0x1")
        .append_pair("redirect_uri", ONE_CALLBACK)
        .append_pair("scope", "openid pub_dress")
        .append_pair("state", "the-state")
        .append_pair("nonce", "nonce-0x1")
        .append_pair("code_challenge", &code_challenge(VERIFIER))
        .append_pair("code_challenge_method", "S256")
        .append_pair("session_code", "one-time");
    let reply = send(app, get(&format!("/authorize?{}", url.query().unwrap()))).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    Flow {
        client_id: "0x1",
        callback: ONE_CALLBACK,
        nonce: "nonce-0x1".into(),
        request: hidden(&reply.body, "request"),
        cookie: set_cookie(&reply.headers, "__Host-ais_authz").unwrap(),
        page: reply.body,
    }
}

#[tokio::test]
async fn a_live_session_here_needs_only_the_new_password() {
    let (app, product, _) = moved(true).await;
    let flow = open_with_session(&app).await;
    assert!(flow.page.contains("value=\"renew\""), "{}", flow.page);
    assert_eq!(hidden(&flow.page, "pub_dress"), "0x0sky");
    let asked = product.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0]["aud"], "0x1");
    assert_eq!(asked[0]["request"]["nonce"], "nonce-0x1");

    let same = renew(&app, &flow, "0x0sky", PASSWORD).await;
    assert_eq!(same.status, StatusCode::UNPROCESSABLE_ENTITY);
    // The proof is for this address alone.
    let stolen = renew(&app, &flow, "0x1other", NEW).await;
    assert_eq!(stolen.status, StatusCode::BAD_REQUEST);

    let done = renew(&app, &flow, "0x0sky", NEW).await;
    // The product ended its old sessions before the new one could open.
    assert_eq!(*product.events.lock().unwrap(), 1);
    let signed_in = flow.verified(&app, &done).await.unwrap();
    assert_eq!(signed_in.subject, product.sub);

    // Once only: the next sign-in is the ordinary one.
    let next = open(&app, "0x1", ONE_CALLBACK, None).await;
    let page = identify(&app, &next, "0", "sky").await;
    assert!(page.body.contains("value=\"sign_in\""), "{}", page.body);
    let old = sign_in(&app, &next, "0x0sky").await;
    assert_eq!(old.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn another_address_beside_a_live_session_needs_its_old_password() {
    let (app, _, _) = moved(true).await;
    let flow = open_with_session(&app).await;
    let entry = flow.post(&app, &[("step", "other")]).await;
    assert!(entry.body.contains("value=\"identify\""), "{}", entry.body);
    let page = identify(&app, &flow, "1", "other").await;
    assert!(page.body.contains("value=\"sign_in\""), "{}", page.body);
    let early = renew(&app, &flow, "0x1other", NEW).await;
    assert_eq!(early.status, StatusCode::BAD_REQUEST);
    let proved = sign_in(&app, &flow, "0x1other").await;
    assert!(proved.body.contains("value=\"renew\""), "{}", proved.body);
    let done = renew(&app, &flow, "0x1other", NEW).await;
    flow.verified(&app, &done).await.unwrap();
}

#[tokio::test]
async fn a_session_elsewhere_must_allow_the_sign_in() {
    let (app, product, _) = moved(true).await;
    let flow = open(&app, "0x1", ONE_CALLBACK, None).await;
    let page = identify(&app, &flow, "0", "sky").await;
    assert!(page.body.contains("sign-in-wait.js"), "{}", page.body);
    let asked = product.asked().pop().unwrap();
    assert_eq!(asked["sub"], serde_json::Value::Null);
    assert_eq!(asked["request"]["sub"], product.sub);
    let number = asked["request"]["number"].as_u64().unwrap();
    assert!(page.body.contains(&format!("<strong>{number}</strong>")));

    // The old password does not go around the question.
    let around = sign_in(&app, &flow, "0x0sky").await;
    assert!(around.body.contains("value=\"await\""), "{}", around.body);
    let early = renew(&app, &flow, "0x0sky", NEW).await;
    assert_eq!(early.status, StatusCode::BAD_REQUEST);
    let changed = send(
        &app,
        post_password(&[
            ("client_id", "0x1"),
            ("pub_dress", "0x0sky"),
            ("password", PASSWORD),
            ("new_password", NEW),
            ("new_password_confirm", NEW),
        ]),
    )
    .await;
    assert_eq!(changed.status, StatusCode::FORBIDDEN);

    let token = asked["request"]["answer_token"].as_str().unwrap();
    assert_eq!(answer(&app, "guess", "allow").await, StatusCode::NOT_FOUND);
    assert_eq!(answer(&app, token, "allow").await, StatusCode::NO_CONTENT);
    // Allowed for the browser that asked, not for another one.
    let other = open(&app, "0x1", ONE_CALLBACK, None).await;
    let refused = renew(&app, &other, "0x0sky", NEW).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);

    let allowed = wait(&app, &flow).await;
    assert!(allowed.body.contains("value=\"renew\""), "{}", allowed.body);
    let done = renew(&app, &flow, "0x0sky", NEW).await;
    flow.verified(&app, &done).await.unwrap();
}

#[tokio::test]
async fn a_denied_sign_in_stops() {
    let (app, product, _) = moved(true).await;
    let flow = open(&app, "0x1", ONE_CALLBACK, None).await;
    identify(&app, &flow, "0", "sky").await;
    let asked = product.asked().pop().unwrap();
    let token = asked["request"]["answer_token"].as_str().unwrap();
    assert_eq!(answer(&app, token, "deny").await, StatusCode::NO_CONTENT);
    assert_eq!(wait(&app, &flow).await.status, StatusCode::FORBIDDEN);
    let password = sign_in(&app, &flow, "0x0sky").await;
    assert_eq!(password.status, StatusCode::FORBIDDEN);
    let renewed = renew(&app, &flow, "0x0sky", NEW).await;
    assert_eq!(renewed.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn without_a_live_session_the_old_password_proves_the_person() {
    let (app, product, _) = moved(false).await;
    let flow = open(&app, "0x1", ONE_CALLBACK, None).await;
    let page = identify(&app, &flow, "0", "sky").await;
    assert!(page.body.contains("value=\"sign_in\""), "{}", page.body);
    assert_eq!(product.asked().len(), 1);
    let proved = sign_in(&app, &flow, "0x0sky").await;
    assert!(proved.body.contains("value=\"renew\""), "{}", proved.body);
    let done = renew(&app, &flow, "0x0sky", NEW).await;
    flow.verified(&app, &done).await.unwrap();
}

#[tokio::test]
async fn only_people_from_before_the_move_are_marked_and_only_once() {
    let folder = tempfile::tempdir().unwrap();
    let url = format!("sqlite://{}", folder.path().join("ais.db").display());
    let marked = |store: Store| async move {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM password_renewals")
            .fetch_one(&store.pool_for_tests())
            .await
            .unwrap()
    };
    let store = Store::connect(&url).await.unwrap();
    let address = "0x0sky".parse().unwrap();
    store.register(&address, false, "hash", 1).await.unwrap();
    // New people never renew, also after a restart.
    assert_eq!(marked(Store::connect(&url).await.unwrap()).await, 0);
    // A database written before this version.
    sqlx::query("PRAGMA user_version = 0")
        .execute(&store.pool_for_tests())
        .await
        .unwrap();
    let store = Store::connect(&url).await.unwrap();
    assert_eq!(marked(store.clone()).await, 1);
    let subject = store.find(&address).await.unwrap().unwrap().subject;
    assert!(
        store
            .change_password(&subject, "hash", "new", &[], 2)
            .await
            .unwrap()
    );
    assert_eq!(marked(Store::connect(&url).await.unwrap()).await, 0);
}
