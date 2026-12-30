// © 2026 aiaiaiai · aiaiaiai.org
// SPDX-License-Identifier: Apache-2.0

//! `deploy/prepare-runtime-env.sh` is what infra runs on the host before the
//! container starts. These tests run that very script and feed what it writes
//! to the service's own configuration parser. Docker is a stub on `PATH` that
//! says whether the data volume exists.

use std::{collections::HashMap, os::unix::fs::PermissionsExt as _, path::Path, process::Command};

use crate::config::Config;

const SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/deploy/prepare-runtime-env.sh");

#[derive(Clone, Copy, PartialEq)]
enum Volume {
    Absent,
    Exists,
}

fn runtime_env(directory: &Path) -> std::path::PathBuf {
    directory.join("secrets").join("runtime.env")
}

fn run(directory: &Path, volume: Volume) -> std::process::Output {
    run_as(directory, volume, "yes")
}

/// Infra's deploy never sets `AIS_MINT_SECRETS`; only a new installation does.
fn deploy(directory: &Path, volume: Volume) -> std::process::Output {
    run_as(directory, volume, "")
}

fn run_as(directory: &Path, volume: Volume, mint: &str) -> std::process::Output {
    let provider = directory.join("provider.env");
    std::fs::write(&provider, "").unwrap();
    let bin = directory.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let docker = bin.join("docker");
    std::fs::write(
        &docker,
        "#!/bin/sh\n\
         if [ \"$1 $2\" = \"volume inspect\" ]; then\n\
           if [ \"$FAKE_VOLUME\" = exists ]; then echo '[{\"Name\":\"4x-ais-data\"}]'; exit 0; fi\n\
           echo \"Error response from daemon: get $3: no such volume\" >&2; exit 1\n\
         fi\n\
         exit 2\n",
    )
    .unwrap();
    std::fs::set_permissions(&docker, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    Command::new("sh")
        .arg(SCRIPT)
        .arg(runtime_env(directory))
        .arg(provider)
        .env("PATH", path)
        .env("AIS_MINT_SECRETS", mint)
        .env(
            "FAKE_VOLUME",
            if volume == Volume::Exists {
                "exists"
            } else {
                "absent"
            },
        )
        .output()
        .expect("sh runs")
}

fn read(directory: &Path) -> HashMap<String, String> {
    std::fs::read_to_string(runtime_env(directory))
        .unwrap()
        .lines()
        .map(|line| {
            let (key, value) = line.split_once('=').expect("KEY=value");
            (key.to_owned(), value.to_owned())
        })
        .collect()
}

fn write(directory: &Path, values: &HashMap<String, String>) -> String {
    let text: String = values.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
    std::fs::write(runtime_env(directory), &text).unwrap();
    text
}

#[test]
fn the_host_script_writes_an_environment_the_service_accepts() {
    let directory = tempfile::tempdir().unwrap();
    let output = run(directory.path(), Volume::Absent);
    assert!(output.status.success(), "{output:?}");
    let values = read(directory.path());
    let config = Config::from_lookup(|key| values.get(key).cloned()).expect("the service starts");
    assert_eq!(config.issuer_id(), "https://auth.aiaiaiai.org");

    // Four clients: 0x1 and 0xda-market (public, each on its two exact
    // callbacks) and the two products that only speak to other products.
    let mut ids = config.clients.keys().cloned().collect::<Vec<_>>();
    ids.sort();
    assert_eq!(ids, ["0x1", "0xda-market", "prism-ai", "prism-hubot"]);
    // The deployment policy, pinned: least privilege for both products.
    for id in ["prism-ai", "prism-hubot"] {
        let client = &config.clients[id];
        assert!(client.redirect_uris.is_empty(), "{id}");
        assert_eq!(client.secret_sha256, None, "{id}");
        assert!(!client.pub_dress_scope, "{id}");
        assert_eq!(client.telegram_binding_redirect_uri, None, "{id}");
        let product = client.product.as_ref().expect(id);
        assert!(!product.relay, "{id}");
        assert_eq!(product.keys.keys().collect::<Vec<_>>(), ["k1"], "{id}");
    }
    let hubot = config.clients["prism-hubot"].product.as_ref().unwrap();
    let grants = hubot.tokens.iter().collect::<Vec<_>>();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].0, "prism-ai");
    assert_eq!(grants[0].1.iter().collect::<Vec<_>>(), ["tts.synthesize"]);
    assert!(
        config.clients["prism-ai"]
            .product
            .as_ref()
            .unwrap()
            .tokens
            .is_empty()
    );
    let client = &config.clients["0x1"];
    assert_eq!(client.secret_sha256, None);
    assert!(client.pub_dress_scope);
    assert_eq!(
        client.redirect_uris,
        [
            "https://nilx.one/api/v1/auth/aiaiaiai/callback",
            crate::tests::TELEGRAM_CALLBACK,
        ]
    );
    assert_eq!(
        client.events_uri.as_ref().map(url::Url::as_str),
        Some("https://nilx.one/api/v1/ais/events")
    );
    assert_eq!(client.telegram_bot.as_deref(), Some("nilxone_bot"));
    assert!(client.entry.is_none(), "0x1 keeps its own /0x1 route");

    // 0xda-market: public, its own callbacks on market.nilx.one, and /market.
    let market = &config.clients["0xda-market"];
    assert_eq!(market.secret_sha256, None);
    assert!(market.pub_dress_scope);
    assert!(market.product.is_none());
    assert_eq!(
        market.redirect_uris,
        [
            "https://market.nilx.one/auth/aiaiaiai/callback",
            "https://market.nilx.one/bot?provider=telegram",
        ]
    );
    assert_eq!(
        market.telegram_binding_redirect_uri.as_deref(),
        Some("https://market.nilx.one/bot?provider=telegram")
    );
    assert_eq!(market.telegram_bot.as_deref(), Some("zeroxda_market_bot"));
    let entry = market.entry.as_ref().expect("market has an entry");
    assert_eq!(entry.path, "market");
    assert_eq!(entry.aliases, ["0xda-market"]);
    assert_eq!(
        entry.start_uri.as_str(),
        "https://market.nilx.one/auth/aiaiaiai/start?return=%2F"
    );

    // The secrets are the host's alone: private files, independent values.
    let secrets = directory.path().join("secrets");
    assert_eq!(
        std::fs::metadata(&secrets).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(runtime_env(directory.path()))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_ne!(values["AIS_SECRET"], values["AIS_PASSWORD_PEPPER"]);
    assert!(!String::from_utf8_lossy(&output.stdout).contains(&values["AIS_SECRET"]));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(&values["AIS_SECRET"]));
}

#[test]
fn the_secrets_are_generated_once_and_kept_across_redeploys() {
    let directory = tempfile::tempdir().unwrap();
    assert!(run(directory.path(), Volume::Absent).status.success());
    let first = read(directory.path());
    // A redeploy: the file and the volume both exist. None of the three changes:
    // a new one would change every `sub`, every password check or every token.
    assert!(deploy(directory.path(), Volume::Exists).status.success());
    assert_eq!(read(directory.path()), first);
}

#[test]
fn a_deploy_never_mints_the_secrets_of_a_service_that_was_not_imported() {
    let directory = tempfile::tempdir().unwrap();
    let output = deploy(directory.path(), Volume::Absent);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("never mints"));
    assert!(!runtime_env(directory.path()).exists());
}

#[test]
fn the_telegram_client_id_survives_a_redeploy_and_its_old_secret_does_not() {
    let directory = tempfile::tempdir().unwrap();
    assert!(run(directory.path(), Volume::Absent).status.success());
    let mut values = read(directory.path());
    values.insert(
        "AIS_TELEGRAM_OAUTH_CLIENT_ID".to_owned(),
        "1234567890".to_owned(),
    );
    let kept = values.clone();
    values.insert(
        "AIS_TELEGRAM_OAUTH_CLIENT_SECRET".to_owned(),
        "no-longer-read".to_owned(),
    );
    write(directory.path(), &values);
    assert!(deploy(directory.path(), Volume::Exists).status.success());
    assert_eq!(read(directory.path()), kept);
}

#[test]
fn provider_credentials_survive_a_redeploy_and_half_a_pair_stops_it() {
    for (id, secret) in [
        (
            "AIS_DISCORD_OAUTH_CLIENT_ID",
            "AIS_DISCORD_OAUTH_CLIENT_SECRET",
        ),
        ("AIS_THREADS_APP_ID", "AIS_THREADS_APP_SECRET"),
    ] {
        let directory = tempfile::tempdir().unwrap();
        assert!(run(directory.path(), Volume::Absent).status.success());
        let mut values = read(directory.path());
        values.insert(id.to_owned(), "1234567890".to_owned());
        values.insert(secret.to_owned(), "a=provider+secret/value".to_owned());
        write(directory.path(), &values);
        assert!(deploy(directory.path(), Volume::Exists).status.success());
        assert_eq!(read(directory.path()), values);

        for missing in [id, secret] {
            let mut half = values.clone();
            half.remove(missing);
            let broken = write(directory.path(), &half);
            assert!(!deploy(directory.path(), Volume::Exists).status.success());
            assert_eq!(
                std::fs::read_to_string(runtime_env(directory.path())).unwrap(),
                broken
            );
        }
    }
}

#[test]
fn a_lost_secrets_file_next_to_a_surviving_volume_fails_loudly() {
    let directory = tempfile::tempdir().unwrap();
    let output = run(directory.path(), Volume::Exists);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("data volume"));
    assert!(
        !runtime_env(directory.path()).exists(),
        "no secrets were minted"
    );
}

#[test]
fn an_existing_file_is_never_completed_or_repaired_by_minting() {
    // Each is a partial write, a hand edit or a restore from an old copy.
    for missing in ["AIS_SIGNING_KEY", "AIS_SECRET", "AIS_PASSWORD_PEPPER"] {
        for empty_value in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            assert!(run(directory.path(), Volume::Absent).status.success());
            let mut values = read(directory.path());
            if empty_value {
                values.insert(missing.to_owned(), String::new());
            } else {
                values.remove(missing);
            }
            let broken = write(directory.path(), &values);
            let output = run(directory.path(), Volume::Exists);
            assert!(
                !output.status.success(),
                "{missing} (empty: {empty_value}) was accepted"
            );
            assert_eq!(
                std::fs::read_to_string(runtime_env(directory.path())).unwrap(),
                broken,
                "{missing} was replaced"
            );
        }
    }

    // An empty file is not a first creation either, even with no volume.
    let directory = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(directory.path().join("secrets")).unwrap();
    std::fs::write(runtime_env(directory.path()), "").unwrap();
    assert!(!run(directory.path(), Volume::Absent).status.success());
    assert_eq!(
        std::fs::read_to_string(runtime_env(directory.path())).unwrap(),
        ""
    );
}

#[test]
fn a_present_but_unusable_secret_stops_the_deploy_and_is_not_replaced() {
    for bad in [
        "AIS_SIGNING_KEY=short",
        "AIS_SIGNING_KEY=not+base64url+not+base64url+not+base64+",
        // 43 base64url characters, but the last one carries nonzero spare bits:
        // the service's strict decode refuses it, so the container would crash-loop.
        "AIS_SIGNING_KEY=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        "AIS_SECRET=too-short",
        "AIS_PASSWORD_PEPPER=too-short",
    ] {
        let directory = tempfile::tempdir().unwrap();
        assert!(run(directory.path(), Volume::Absent).status.success());
        let mut values = read(directory.path());
        let (name, value) = bad.split_once('=').unwrap();
        values.insert(name.to_owned(), value.to_owned());
        let broken = write(directory.path(), &values);
        let output = run(directory.path(), Volume::Exists);
        assert!(!output.status.success(), "{bad} was accepted");
        assert_eq!(
            std::fs::read_to_string(runtime_env(directory.path())).unwrap(),
            broken,
            "{bad} was replaced"
        );
    }

    // The same value twice is refused too.
    let directory = tempfile::tempdir().unwrap();
    assert!(run(directory.path(), Volume::Absent).status.success());
    let mut values = read(directory.path());
    values.insert(
        "AIS_PASSWORD_PEPPER".to_owned(),
        values["AIS_SECRET"].clone(),
    );
    write(directory.path(), &values);
    assert!(!run(directory.path(), Volume::Exists).status.success());
}

#[test]
fn every_generated_signing_key_is_one_the_service_decodes() {
    // The generated seed always ends in a canonical character, so the strict
    // decode the service applies accepts it, whatever the random bytes were.
    for _ in 0..20 {
        let directory = tempfile::tempdir().unwrap();
        assert!(run(directory.path(), Volume::Absent).status.success());
        let values = read(directory.path());
        Config::from_lookup(|key| values.get(key).cloned()).expect("the service starts");
    }
}
