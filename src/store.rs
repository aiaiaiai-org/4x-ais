// © 2026 aiaiaiai · aiaiaiai.org
// SPDX-License-Identifier: Apache-2.0

//! People, their native credentials, and shared Bond profile data. The private
//! subject never leaves AIS: OIDC subjects stay pairwise, and authorized family
//! products address a Bond by its separate random `priv_id`.

use std::str::FromStr as _;

use nilxone_contracts::{PubDress, PubDressLabel};

use crate::h3_cell::H3Cell;
use sqlx::{
    Row as _, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};

/// The sixteen prefixes, `0x0`–`0xf`.
pub const DISCRIMINATORS: [char; 16] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
];

const SCHEMA: &str = r"
CREATE TABLE IF NOT EXISTS identities (
    subject BLOB PRIMARY KEY NOT NULL CHECK (length(subject) = 32),
    pub_dress TEXT NOT NULL UNIQUE COLLATE BINARY,
    -- The canonical (UTS-46) DNS label of the address. Unique, so two
    -- addresses that read alike cannot both be taken, and every lookup goes
    -- through it, so a person finds their address however they type its case.
    label TEXT NOT NULL UNIQUE COLLATE NOCASE,
    prefix_assigned INTEGER NOT NULL CHECK (prefix_assigned IN (0, 1)),
    password_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL CHECK (created_at >= 0)
) STRICT;

-- Shared profile fields attach to the immutable identity, never to a handle.
CREATE TABLE IF NOT EXISTS bond_context (
    subject BLOB PRIMARY KEY NOT NULL REFERENCES identities(subject) ON DELETE CASCADE,
    localization TEXT,
    -- The base location only: one H3 cell at resolution 8. Precise positions
    -- stay with the product that measured them.
    h3_cell TEXT CHECK (h3_cell IS NULL OR length(h3_cell) = 15),
    revision INTEGER NOT NULL CHECK (revision > 0)
) STRICT;

CREATE TRIGGER IF NOT EXISTS identities_subject_immutable
BEFORE UPDATE OF subject ON identities
WHEN OLD.subject <> NEW.subject
BEGIN
    SELECT RAISE(ABORT, 'AIS private subject is immutable');
END;

-- The shared Bond identifier: random, independent of the private subject and
-- of every key, assigned once and never changed.
CREATE TABLE IF NOT EXISTS bond_ids (
    subject BLOB PRIMARY KEY NOT NULL REFERENCES identities(subject) ON DELETE CASCADE,
    priv_id BLOB NOT NULL UNIQUE CHECK (length(priv_id) = 32)
) STRICT;

CREATE TRIGGER IF NOT EXISTS bond_ids_immutable
BEFORE UPDATE ON bond_ids
BEGIN
    SELECT RAISE(ABORT, 'Bond priv_id is immutable');
END;

-- Product assertions already spent, kept until they would have expired, so a
-- signed assertion buys exactly one token.
CREATE TABLE IF NOT EXISTS spent_assertions (
    client_id TEXT NOT NULL,
    jti TEXT NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at >= 0),
    PRIMARY KEY (client_id, jti)
) STRICT;

-- Which pairwise subject AIS gave which client for which person. A pairwise
-- subject is a one-way digest, so this is how AIS finds the person again when
-- a product names them by its own subject (a person pass, hub.v1). Nothing
-- else is kept: no address, no time, no product state.
CREATE TABLE IF NOT EXISTS issued_subjects (
    client_id TEXT NOT NULL,
    sub TEXT NOT NULL,
    subject BLOB NOT NULL CHECK (length(subject) = 32),
    PRIMARY KEY (client_id, sub)
) STRICT;

-- The family link (hub.v1): which account a person holds in a product, as
-- that product reported it. For 0x1 the account is the Bond. Nothing about
-- the account itself is kept: no balance, no state.
CREATE TABLE IF NOT EXISTS family_links (
    subject BLOB NOT NULL CHECK (length(subject) = 32),
    product TEXT NOT NULL,
    account TEXT NOT NULL,
    label TEXT NOT NULL,
    as_of INTEGER NOT NULL CHECK (as_of >= 0),
    PRIMARY KEY (subject, product),
    UNIQUE (product, account)
) STRICT;

-- Security events (RFC 8417) on their way to a client's events URI, written
-- in the transaction of the change they report. A row leaves when the
-- client accepted it, refused it as invalid, or it grew too old to apply.
-- `token` is the signed event: it names only the client's pairwise subject.
CREATE TABLE IF NOT EXISTS security_event_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id TEXT NOT NULL,
    jti TEXT NOT NULL UNIQUE,
    token TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at INTEGER NOT NULL CHECK (next_attempt_at >= 0),
    created_at INTEGER NOT NULL CHECK (created_at >= 0)
) STRICT;

CREATE INDEX IF NOT EXISTS security_event_outbox_due
ON security_event_outbox (next_attempt_at);

-- People who must choose a new password at their next sign-in. The row leaves
-- with the change of the password.
CREATE TABLE IF NOT EXISTS password_renewals (
    subject BLOB PRIMARY KEY NOT NULL REFERENCES identities(subject) ON DELETE CASCADE
) STRICT;

-- One verified Telegram account per person. A null account is a tombstone:
-- delayed reports cannot restore an older link after a disconnect.
CREATE TABLE IF NOT EXISTS telegram_links (
    subject BLOB PRIMARY KEY NOT NULL REFERENCES identities(subject),
    telegram_id INTEGER UNIQUE CHECK (telegram_id > 0),
    revision INTEGER NOT NULL CHECK (revision > 0)
) STRICT;

CREATE TABLE IF NOT EXISTS discord_links (
    subject BLOB PRIMARY KEY NOT NULL REFERENCES identities(subject),
    discord_id TEXT NOT NULL UNIQUE
) STRICT;

-- Social profiles a person proved to hold (docs/meta-connected-profiles.md).
-- An account id is the provider's, and scoped to the provider app that read
-- it. Level 1 is the person's own main profile, at most one; level 2 is a
-- managed one. No provider token is ever kept here.
CREATE TABLE IF NOT EXISTS connected_profiles (
    id TEXT PRIMARY KEY NOT NULL,
    subject BLOB NOT NULL REFERENCES identities(subject),
    provider TEXT NOT NULL CHECK (provider IN ('threads')),
    app_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    username TEXT NOT NULL,
    level INTEGER NOT NULL CHECK (level IN (1, 2)),
    connected_at INTEGER NOT NULL CHECK (connected_at >= 0),
    UNIQUE (provider, app_id, account_id)
) STRICT;

CREATE UNIQUE INDEX IF NOT EXISTS connected_profiles_one_main
ON connected_profiles (subject) WHERE level = 1;

CREATE INDEX IF NOT EXISTS connected_profiles_subject
ON connected_profiles (subject);

-- Which product may publish to which profile. Absent means no.
CREATE TABLE IF NOT EXISTS profile_permissions (
    profile_id TEXT NOT NULL REFERENCES connected_profiles(id) ON DELETE CASCADE,
    client_id TEXT NOT NULL,
    allowed_at INTEGER NOT NULL CHECK (allowed_at >= 0),
    PRIMARY KEY (profile_id, client_id)
) STRICT;

-- One counter for every permission change ever made, so its reader can order
-- events that arrive late.
CREATE TABLE IF NOT EXISTS profile_revision (
    one INTEGER PRIMARY KEY NOT NULL CHECK (one = 1),
    value INTEGER NOT NULL CHECK (value >= 0)
) STRICT;
INSERT OR IGNORE INTO profile_revision (one, value) VALUES (1, 0);
";

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("storage failed: {0}")]
    Storage(#[from] sqlx::Error),
    #[error("no entropy")]
    Entropy,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Identity {
    pub subject: [u8; 32],
    pub pub_dress: String,
    pub password_hash: String,
}

/// Provider account IDs are taken only from a verified provider response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ProviderAccount {
    Telegram(i64),
    Discord(String),
}

#[derive(Debug, Eq, PartialEq)]
pub enum Registration {
    Registered(Identity),
    /// The address, or one that reads alike, is already someone's.
    Taken,
    /// The address cannot be represented as a public label.
    Unrepresentable,
}

/// What a product's report of a link did.
#[derive(Debug, Eq, PartialEq)]
pub enum LinkReport {
    Stored,
    /// AIS already holds a report as new or newer: a replay, ignored.
    Stale,
    /// That account is already linked to another person.
    AccountTaken,
}

/// A person's account in one product, as last reported.
#[derive(Debug, Eq, PartialEq)]
pub struct FamilyLink {
    pub account: String,
    pub label: String,
    pub as_of: u64,
}

#[derive(serde::Serialize)]
pub(crate) struct BondProfile {
    priv_id: String,
    pub_dress: String,
    localization: Option<String>,
    location: Option<H3Cell>,
    revision: i64,
}

pub(crate) struct BondContextUpdate {
    pub(crate) localization: Option<String>,
    pub(crate) location: Option<H3Cell>,
    pub(crate) expected_revision: i64,
}

pub(crate) enum ProfileUpdate {
    Updated(BondProfile),
    Unknown,
    Stale,
}

/// `bond_` followed by the 32 random bytes of the Bond's `priv_id` in
/// lowercase hex.
pub(crate) fn encode_priv_id(priv_id: &[u8; 32]) -> String {
    use std::fmt::Write as _;

    let mut value = String::with_capacity(69);
    value.push_str("bond_");
    for byte in priv_id {
        write!(value, "{byte:02x}").expect("writing to a String cannot fail");
    }
    value
}

pub(crate) fn decode_priv_id(value: &str) -> Option<[u8; 32]> {
    let hex = value.strip_prefix("bond_")?;
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut bytes = [0; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

async fn read_bond_profile(
    connection: &mut sqlx::SqliteConnection,
    subject: &[u8; 32],
) -> Result<Option<BondProfile>, StoreError> {
    let row = sqlx::query(
        "SELECT i.pub_dress, c.localization, c.h3_cell, \
         COALESCE(c.revision, 0) AS revision FROM identities i \
         LEFT JOIN bond_context c ON c.subject = i.subject WHERE i.subject = ?",
    )
    .bind(subject.as_slice())
    .fetch_optional(&mut *connection)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let location = row
        .try_get::<Option<String>, _>("h3_cell")?
        .map(|cell| cell.parse::<H3Cell>())
        .transpose()
        .map_err(|_| sqlx::Error::Protocol("stored Bond location is invalid".into()))?;
    let priv_id = ensure_priv_id(connection, subject).await?;
    Ok(Some(BondProfile {
        priv_id: encode_priv_id(&priv_id),
        pub_dress: row.try_get("pub_dress")?,
        localization: row.try_get("localization")?,
        location,
        revision: row.try_get("revision")?,
    }))
}

/// The Bond's `priv_id`, assigned on first use. `INSERT OR IGNORE` keeps the
/// first value when two callers race, so the identifier never changes. The
/// caller has already confirmed that the identity exists.
async fn ensure_priv_id(
    connection: &mut sqlx::SqliteConnection,
    subject: &[u8; 32],
) -> Result<[u8; 32], StoreError> {
    let candidate = crate::crypto::random_bytes::<32>().ok_or(StoreError::Entropy)?;
    sqlx::query("INSERT OR IGNORE INTO bond_ids (subject, priv_id) VALUES (?, ?)")
        .bind(subject.as_slice())
        .bind(candidate.as_slice())
        .execute(&mut *connection)
        .await?;
    let stored: Vec<u8> = sqlx::query_scalar("SELECT priv_id FROM bond_ids WHERE subject = ?")
        .bind(subject.as_slice())
        .fetch_one(&mut *connection)
        .await?;
    stored
        .try_into()
        .map_err(|_| sqlx::Error::Protocol("stored Bond priv_id is invalid".into()).into())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProfileProvider {
    Threads,
}

impl ProfileProvider {
    pub fn id(self) -> &'static str {
        match self {
            Self::Threads => "threads",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Threads => "Threads",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProfileLevel {
    Main,
    Managed,
}

/// A profile as its provider named it, after the holder's own consent there.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedProfile {
    pub provider: ProfileProvider,
    pub app_id: String,
    pub account_id: String,
    pub username: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectedProfile {
    pub id: String,
    pub provider: ProfileProvider,
    pub account_id: String,
    pub username: String,
    pub level: ProfileLevel,
    /// The products let publish to it.
    pub products: Vec<String>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum ConnectOutcome {
    Connected,
    /// Another person holds this connection; it never moves silently.
    SomeoneElses,
    /// The person already has a main profile.
    MainTaken,
}

/// One permission as it now stands.
#[derive(Debug)]
pub struct PermissionChange<'a> {
    pub profile: &'a VerifiedProfile,
    pub product: &'a str,
    pub allowed: bool,
    pub revision: i64,
}

/// Signs the events that tell of a change. It runs inside the transaction of
/// the change, so neither is kept without the other.
pub type SignChange<'a> =
    dyn Fn(&PermissionChange<'_>) -> Option<Vec<OutboxEvent>> + Send + Sync + 'a;

async fn queue_events(
    connection: &mut sqlx::SqliteConnection,
    events: &[OutboxEvent],
    now: i64,
) -> Result<(), StoreError> {
    for event in events {
        sqlx::query(
            "INSERT INTO security_event_outbox \
             (client_id, jti, token, next_attempt_at, created_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&event.client_id)
        .bind(&event.jti)
        .bind(&event.token)
        .bind(now)
        .bind(now)
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}

async fn tell_permission(
    connection: &mut sqlx::SqliteConnection,
    profile: &VerifiedProfile,
    product: &str,
    allowed: bool,
    now: i64,
    sign: &SignChange<'_>,
) -> Result<(), StoreError> {
    let revision: i64 =
        sqlx::query_scalar("UPDATE profile_revision SET value = value + 1 RETURNING value")
            .fetch_one(&mut *connection)
            .await?;
    let events = sign(&PermissionChange {
        profile,
        product,
        allowed,
        revision,
    })
    .ok_or(StoreError::Entropy)?;
    queue_events(connection, &events, now).await
}

async fn permitted_products(
    connection: &mut sqlx::SqliteConnection,
    profile_id: &str,
) -> Result<Vec<String>, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT client_id FROM profile_permissions WHERE profile_id = ? ORDER BY client_id",
    )
    .bind(profile_id)
    .fetch_all(&mut *connection)
    .await?)
}

fn stored_provider(value: &str) -> Result<ProfileProvider, StoreError> {
    match value {
        "threads" => Ok(ProfileProvider::Threads),
        _ => Err(sqlx::Error::Protocol("stored profile provider is unknown".into()).into()),
    }
}

/// The person's own profile by its id here, or `None` for anyone else's.
async fn owned_profile(
    connection: &mut sqlx::SqliteConnection,
    subject: &[u8; 32],
    id: &str,
) -> Result<Option<VerifiedProfile>, StoreError> {
    let row = sqlx::query(
        "SELECT provider, app_id, account_id, username FROM connected_profiles \
         WHERE id = ? AND subject = ?",
    )
    .bind(id)
    .bind(subject.as_slice())
    .fetch_optional(&mut *connection)
    .await?;
    row.map(|row| {
        Ok(VerifiedProfile {
            provider: stored_provider(row.try_get("provider")?)?,
            app_id: row.try_get("app_id")?,
            account_id: row.try_get("account_id")?,
            username: row.try_get("username")?,
        })
    })
    .transpose()
}

/// A signed security event for one client, to queue with a change.
#[derive(Clone, Debug)]
pub struct OutboxEvent {
    pub client_id: String,
    pub jti: String,
    pub token: String,
}

/// A queued security event.
#[derive(Clone, Debug)]
pub struct QueuedEvent {
    pub id: i64,
    pub client_id: String,
    pub token: String,
    pub attempts: u32,
    pub created_at: u64,
}

fn clock(now: u64) -> Result<i64, StoreError> {
    i64::try_from(now).map_err(|_| sqlx::Error::Protocol("time out of range".into()).into())
}

#[derive(Clone)]
pub struct Store {
    pool: SqlitePool,
}

impl Store {
    pub async fn connect(url: &str) -> Result<Self, StoreError> {
        let options = SqliteConnectOptions::from_str(url)?
            .create_if_missing(true)
            .foreign_keys(true)
            .journal_mode(SqliteJournalMode::Wal);
        let pool = SqlitePoolOptions::new()
            .max_connections(if url.contains(":memory:") { 1 } else { 5 })
            .connect_with(options)
            .await?;
        sqlx::raw_sql(SCHEMA).execute(&pool).await?;
        let store = Self { pool };
        store.mark_moved_people().await?;
        Ok(store)
    }

    /// Once per database: everyone registered before password renewal existed
    /// chooses a new password. `user_version` remembers that it happened.
    async fn mark_moved_people(&self) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        let version: i64 = sqlx::query_scalar("PRAGMA user_version")
            .fetch_one(&mut *tx)
            .await?;
        if version < 1 {
            sqlx::query(
                "INSERT OR IGNORE INTO password_renewals (subject) SELECT subject FROM identities",
            )
            .execute(&mut *tx)
            .await?;
            sqlx::query("PRAGMA user_version = 1")
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Whether the person must choose a new password before a sign-in.
    pub async fn needs_renewal(&self, subject: &[u8; 32]) -> Result<bool, StoreError> {
        Ok(
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM password_renewals WHERE subject = ?)")
                .bind(subject.as_slice())
                .fetch_one(&self.pool)
                .await?,
        )
    }

    pub(crate) async fn identity_of(
        &self,
        subject: &[u8; 32],
    ) -> Result<Option<Identity>, StoreError> {
        let row = sqlx::query(
            "SELECT subject, pub_dress, password_hash FROM identities WHERE subject = ?",
        )
        .bind(subject.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(identity))
    }

    pub(crate) async fn bond_profile(
        &self,
        subject: &[u8; 32],
    ) -> Result<Option<BondProfile>, StoreError> {
        let mut connection = self.pool.acquire().await?;
        read_bond_profile(&mut connection, subject).await
    }

    /// The Bond's `priv_id`, or `None` for an unknown identity.
    pub(crate) async fn bond_priv_id(
        &self,
        subject: &[u8; 32],
    ) -> Result<Option<[u8; 32]>, StoreError> {
        let mut connection = self.pool.acquire().await?;
        let known: Option<i64> = sqlx::query_scalar("SELECT 1 FROM identities WHERE subject = ?")
            .bind(subject.as_slice())
            .fetch_optional(&mut *connection)
            .await?;
        if known.is_none() {
            return Ok(None);
        }
        ensure_priv_id(&mut connection, subject).await.map(Some)
    }

    pub(crate) async fn update_bond_profile(
        &self,
        subject: &[u8; 32],
        update: BondContextUpdate,
    ) -> Result<ProfileUpdate, StoreError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let Some(current) = read_bond_profile(&mut tx, subject).await? else {
            return Ok(ProfileUpdate::Unknown);
        };
        if current.revision != update.expected_revision {
            return Ok(ProfileUpdate::Stale);
        }
        let revision = current
            .revision
            .checked_add(1)
            .ok_or_else(|| sqlx::Error::Protocol("Bond context revision exhausted".into()))?;
        sqlx::query(
            "INSERT INTO bond_context (subject, localization, h3_cell, revision) \
             VALUES (?, ?, ?, ?) ON CONFLICT(subject) DO UPDATE SET \
             localization = excluded.localization, h3_cell = excluded.h3_cell, \
             revision = excluded.revision",
        )
        .bind(subject.as_slice())
        .bind(update.localization)
        .bind(update.location.map(|cell| cell.to_string()))
        .bind(revision)
        .execute(&mut *tx)
        .await?;
        let profile = read_bond_profile(&mut tx, subject)
            .await?
            .ok_or(sqlx::Error::RowNotFound)?;
        tx.commit().await?;
        Ok(ProfileUpdate::Updated(profile))
    }

    /// The address that reads like this one, as it was registered.
    pub async fn find(&self, pub_dress: &PubDress) -> Result<Option<Identity>, StoreError> {
        let Ok(label) = PubDressLabel::stem(pub_dress) else {
            return Ok(None);
        };
        let row =
            sqlx::query("SELECT subject, pub_dress, password_hash FROM identities WHERE label = ?")
                .bind(label.as_str())
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map(identity))
    }

    /// Every address that reads like `0x?{slug}`, whatever its prefix.
    pub async fn find_by_slug(&self, slug: &str) -> Result<Vec<Identity>, StoreError> {
        let labels: Vec<String> = DISCRIMINATORS
            .iter()
            .filter_map(|discriminator| {
                let address = PubDress::from_str(&format!("0x{discriminator}{slug}")).ok()?;
                PubDressLabel::stem(&address)
                    .ok()
                    .map(|label| label.as_str().to_owned())
            })
            .collect();
        if labels.is_empty() {
            return Ok(Vec::new());
        }
        let placeholders = vec!["?"; labels.len()].join(", ");
        let sql = format!(
            "SELECT subject, pub_dress, password_hash FROM identities \
             WHERE label IN ({placeholders}) ORDER BY pub_dress"
        );
        let mut query = sqlx::query(&sql);
        for label in &labels {
            query = query.bind(label);
        }
        let rows = query.fetch_all(&self.pool).await?;
        Ok(rows.into_iter().map(identity).collect())
    }

    /// Whether the address, or one that reads alike, is free. Advisory only:
    /// `register` is the collision boundary.
    pub async fn is_free(&self, pub_dress: &PubDress) -> Result<bool, StoreError> {
        let Ok(label) = PubDressLabel::stem(pub_dress) else {
            return Ok(false);
        };
        let taken: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM identities WHERE label = ?)")
                .bind(label.as_str())
                .fetch_one(&self.pool)
                .await?;
        Ok(!taken)
    }

    /// A free address for this slug with a prefix AIS chooses, for products
    /// that never show the prefix. The order is random, so the prefix says
    /// nothing about when the person arrived.
    pub async fn free_prefix_for(&self, slug: &str) -> Result<Option<PubDress>, StoreError> {
        let mut order = DISCRIMINATORS;
        let entropy = crate::crypto::random_bytes::<16>().ok_or(StoreError::Entropy)?;
        for index in (1..order.len()).rev() {
            order.swap(index, usize::from(entropy[index]) % (index + 1));
        }
        for discriminator in order {
            let Ok(candidate) = PubDress::from_str(&format!("0x{discriminator}{slug}")) else {
                return Ok(None);
            };
            if self.is_free(&candidate).await? {
                return Ok(Some(candidate));
            }
        }
        Ok(None)
    }

    pub async fn register(
        &self,
        pub_dress: &PubDress,
        prefix_assigned: bool,
        password_hash: &str,
        now: u64,
    ) -> Result<Registration, StoreError> {
        self.register_identity(pub_dress, prefix_assigned, password_hash, now, None)
            .await
    }

    pub(crate) async fn register_provider(
        &self,
        pub_dress: &PubDress,
        password_hash: &str,
        now: u64,
        provider: &ProviderAccount,
    ) -> Result<Registration, StoreError> {
        self.register_identity(pub_dress, true, password_hash, now, Some(provider))
            .await
    }

    pub(crate) async fn identity_for_provider(
        &self,
        provider: &ProviderAccount,
    ) -> Result<Option<Identity>, StoreError> {
        let row = match provider {
            ProviderAccount::Telegram(id) => {
                sqlx::query(
                    "SELECT identities.subject, pub_dress, password_hash FROM identities \
                 JOIN telegram_links USING (subject) WHERE telegram_id = ?",
                )
                .bind(id)
                .fetch_optional(&self.pool)
                .await?
            }
            ProviderAccount::Discord(id) => {
                sqlx::query(
                    "SELECT identities.subject, pub_dress, password_hash FROM identities \
                 JOIN discord_links USING (subject) WHERE discord_id = ?",
                )
                .bind(id)
                .fetch_optional(&self.pool)
                .await?
            }
        };
        Ok(row.map(identity))
    }

    async fn register_identity(
        &self,
        pub_dress: &PubDress,
        prefix_assigned: bool,
        password_hash: &str,
        now: u64,
        provider: Option<&ProviderAccount>,
    ) -> Result<Registration, StoreError> {
        let Ok(label) = PubDressLabel::stem(pub_dress) else {
            return Ok(Registration::Unrepresentable);
        };
        let subject = crate::crypto::random_bytes::<32>().ok_or(StoreError::Entropy)?;
        let created_at = i64::try_from(now).unwrap_or(i64::MAX);
        let mut tx = self.pool.begin().await?;
        let result = sqlx::query(
            "INSERT INTO identities (subject, pub_dress, label, prefix_assigned, password_hash, created_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(subject.as_slice())
        .bind(pub_dress.as_str())
        .bind(label.as_str())
        .bind(i64::from(prefix_assigned))
        .bind(password_hash)
        .bind(created_at)
        .execute(&mut *tx)
        .await;
        match result {
            Ok(_) => {}
            // The unique constraints are the collision boundary: a check
            // before the insert can always lose a race.
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
                return Ok(Registration::Taken);
            }
            Err(error) => return Err(error.into()),
        }
        let link = match provider {
            Some(ProviderAccount::Telegram(id)) => Some(
                sqlx::query(
                    "INSERT INTO telegram_links (subject, telegram_id, revision) VALUES (?, ?, 1)",
                )
                .bind(subject.as_slice())
                .bind(id)
                .execute(&mut *tx)
                .await,
            ),
            Some(ProviderAccount::Discord(id)) => Some(
                sqlx::query("INSERT INTO discord_links (subject, discord_id) VALUES (?, ?)")
                    .bind(subject.as_slice())
                    .bind(id)
                    .execute(&mut *tx)
                    .await,
            ),
            None => None,
        };
        match link {
            Some(Err(sqlx::Error::Database(error))) if error.is_unique_violation() => {
                return Ok(Registration::Taken);
            }
            Some(Err(error)) => return Err(error.into()),
            _ => {}
        }
        tx.commit().await?;
        Ok(Registration::Registered(Identity {
            subject,
            pub_dress: pub_dress.as_str().to_owned(),
            password_hash: password_hash.to_owned(),
        }))
    }

    #[cfg(test)]
    pub(crate) fn pool_for_tests(&self) -> SqlitePool {
        self.pool.clone()
    }

    /// The clients that were given a subject for this person, with it.
    pub async fn issued_subjects_of(
        &self,
        subject: &[u8; 32],
    ) -> Result<Vec<(String, String)>, StoreError> {
        Ok(sqlx::query_as(
            "SELECT client_id, sub FROM issued_subjects WHERE subject = ? ORDER BY client_id",
        )
        .bind(subject.as_slice())
        .fetch_all(&self.pool)
        .await?)
    }

    /// Replaces the person's password hash and queues `events` for delivery,
    /// in one transaction: a change is never kept without its events, nor an
    /// event without its change. `expected_hash` is the hash the current
    /// password was checked against, so a concurrent change wins once.
    /// Answers whether the password changed.
    pub async fn change_password(
        &self,
        subject: &[u8; 32],
        expected_hash: &str,
        new_hash: &str,
        events: &[OutboxEvent],
        now: u64,
    ) -> Result<bool, StoreError> {
        let now = clock(now)?;
        let mut transaction = self.pool.begin().await?;
        let changed = sqlx::query(
            "UPDATE identities SET password_hash = ? WHERE subject = ? AND password_hash = ?",
        )
        .bind(new_hash)
        .bind(subject.as_slice())
        .bind(expected_hash)
        .execute(&mut *transaction)
        .await?
        .rows_affected()
            == 1;
        if !changed {
            return Ok(false);
        }
        sqlx::query("DELETE FROM password_renewals WHERE subject = ?")
            .bind(subject.as_slice())
            .execute(&mut *transaction)
            .await?;
        queue_events(&mut transaction, events, now).await?;
        transaction.commit().await?;
        Ok(true)
    }

    /// Events due for delivery, oldest first.
    pub async fn due_events(&self, now: u64, limit: u32) -> Result<Vec<QueuedEvent>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, client_id, token, attempts, created_at FROM security_event_outbox \
             WHERE next_attempt_at <= ? ORDER BY next_attempt_at, id LIMIT ?",
        )
        .bind(clock(now)?)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(QueuedEvent {
                    id: row.try_get("id")?,
                    client_id: row.try_get("client_id")?,
                    token: row.try_get("token")?,
                    attempts: u32::try_from(row.try_get::<i64, _>("attempts")?).unwrap_or(u32::MAX),
                    created_at: u64::try_from(row.try_get::<i64, _>("created_at")?)
                        .unwrap_or_default(),
                })
            })
            .collect()
    }

    /// The event left the outbox: delivered, refused, or too old.
    pub async fn forget_event(&self, id: i64) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM security_event_outbox WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Tries the event again at `next_attempt_at`.
    pub async fn retry_event(&self, id: i64, next_attempt_at: u64) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE security_event_outbox SET attempts = attempts + 1, next_attempt_at = ? \
             WHERE id = ?",
        )
        .bind(clock(next_attempt_at)?)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The person's profiles, the main one first.
    pub async fn connected_profiles(
        &self,
        subject: &[u8; 32],
    ) -> Result<Vec<ConnectedProfile>, StoreError> {
        let mut connection = self.pool.acquire().await?;
        let rows = sqlx::query(
            "SELECT id, provider, account_id, username, level FROM connected_profiles \
             WHERE subject = ? ORDER BY level, connected_at, id",
        )
        .bind(subject.as_slice())
        .fetch_all(&mut *connection)
        .await?;
        let mut profiles = Vec::with_capacity(rows.len());
        for row in rows {
            let id: String = row.try_get("id")?;
            profiles.push(ConnectedProfile {
                products: permitted_products(&mut connection, &id).await?,
                provider: stored_provider(row.try_get("provider")?)?,
                account_id: row.try_get("account_id")?,
                username: row.try_get("username")?,
                level: if row.try_get::<i64, _>("level")? == 1 {
                    ProfileLevel::Main
                } else {
                    ProfileLevel::Managed
                },
                id,
            });
        }
        Ok(profiles)
    }

    /// Ties a verified profile to the person. Connecting the same one again
    /// refreshes its handle and level and keeps its permissions.
    pub async fn connect_profile(
        &self,
        subject: &[u8; 32],
        profile: &VerifiedProfile,
        level: ProfileLevel,
        now: u64,
        sign: &SignChange<'_>,
    ) -> Result<ConnectOutcome, StoreError> {
        let now = clock(now)?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let held: Option<(String, Vec<u8>, String)> = sqlx::query_as(
            "SELECT id, subject, username FROM connected_profiles \
             WHERE provider = ? AND app_id = ? AND account_id = ?",
        )
        .bind(profile.provider.id())
        .bind(&profile.app_id)
        .bind(&profile.account_id)
        .fetch_optional(&mut *tx)
        .await?;
        if held.as_ref().is_some_and(|(_, owner, _)| owner != subject) {
            return Ok(ConnectOutcome::SomeoneElses);
        }
        let known = held.as_ref().map_or("", |(id, _, _)| id.as_str());
        let other_main: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM connected_profiles \
             WHERE subject = ? AND level = 1 AND id <> ?)",
        )
        .bind(subject.as_slice())
        .bind(known)
        .fetch_one(&mut *tx)
        .await?;
        if level == ProfileLevel::Main && other_main {
            return Ok(ConnectOutcome::MainTaken);
        }
        let level = match level {
            ProfileLevel::Main => 1_i64,
            ProfileLevel::Managed => 2,
        };
        if let Some((id, _, username)) = held {
            sqlx::query("UPDATE connected_profiles SET username = ?, level = ? WHERE id = ?")
                .bind(&profile.username)
                .bind(level)
                .bind(&id)
                .execute(&mut *tx)
                .await?;
            if username != profile.username {
                for product in permitted_products(&mut tx, &id).await? {
                    tell_permission(&mut tx, profile, &product, true, now, sign).await?;
                }
            }
        } else {
            let id = crate::crypto::random_token(16).ok_or(StoreError::Entropy)?;
            sqlx::query(
                "INSERT INTO connected_profiles \
                 (id, subject, provider, app_id, account_id, username, level, connected_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(id)
            .bind(subject.as_slice())
            .bind(profile.provider.id())
            .bind(&profile.app_id)
            .bind(&profile.account_id)
            .bind(&profile.username)
            .bind(level)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(ConnectOutcome::Connected)
    }

    /// Lets a product publish to the person's profile, or stops it. Answers
    /// whether the profile is theirs. A repeat changes nothing and tells
    /// nobody.
    pub async fn set_profile_permission(
        &self,
        subject: &[u8; 32],
        profile_id: &str,
        product: &str,
        allowed: bool,
        now: u64,
        sign: &SignChange<'_>,
    ) -> Result<bool, StoreError> {
        let now = clock(now)?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let Some(profile) = owned_profile(&mut tx, subject, profile_id).await? else {
            return Ok(false);
        };
        let change = if allowed {
            sqlx::query(
                "INSERT OR IGNORE INTO profile_permissions (profile_id, client_id, allowed_at) \
                 VALUES (?, ?, ?)",
            )
            .bind(profile_id)
            .bind(product)
            .bind(now)
        } else {
            sqlx::query("DELETE FROM profile_permissions WHERE profile_id = ? AND client_id = ?")
                .bind(profile_id)
                .bind(product)
        };
        if change.execute(&mut *tx).await?.rows_affected() == 1 {
            tell_permission(&mut tx, &profile, product, allowed, now, sign).await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    /// Unties the person's profile, taking back every permission on it first.
    /// Answers whether the profile was theirs.
    pub async fn disconnect_profile(
        &self,
        subject: &[u8; 32],
        profile_id: &str,
        now: u64,
        sign: &SignChange<'_>,
    ) -> Result<bool, StoreError> {
        let now = clock(now)?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let Some(profile) = owned_profile(&mut tx, subject, profile_id).await? else {
            return Ok(false);
        };
        for product in permitted_products(&mut tx, profile_id).await? {
            tell_permission(&mut tx, &profile, &product, false, now, sign).await?;
        }
        sqlx::query("DELETE FROM connected_profiles WHERE id = ?")
            .bind(profile_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Remembers the pairwise subject a client was given for a person.
    pub async fn remember_subject(
        &self,
        client_id: &str,
        sub: &str,
        subject: &[u8; 32],
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT OR IGNORE INTO issued_subjects (client_id, sub, subject) VALUES (?, ?, ?)",
        )
        .bind(client_id)
        .bind(sub)
        .bind(subject.as_slice())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The person a client knows by `sub`, if AIS gave it that subject.
    pub async fn subject_for(
        &self,
        client_id: &str,
        sub: &str,
    ) -> Result<Option<[u8; 32]>, StoreError> {
        let row: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT subject FROM issued_subjects WHERE client_id = ? AND sub = ?",
        )
        .bind(client_id)
        .bind(sub)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.and_then(|bytes| <[u8; 32]>::try_from(bytes).ok()))
    }

    /// Records the account a person holds in `product`, unless AIS already
    /// holds a report at least as new.
    pub async fn put_link(
        &self,
        subject: &[u8; 32],
        product: &str,
        account: &str,
        label: &str,
        as_of: u64,
    ) -> Result<LinkReport, StoreError> {
        let result = sqlx::query(
            "INSERT INTO family_links (subject, product, account, label, as_of) VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT (subject, product) DO UPDATE SET \
             account = excluded.account, label = excluded.label, as_of = excluded.as_of \
             WHERE excluded.as_of > family_links.as_of",
        )
        .bind(subject.as_slice())
        .bind(product)
        .bind(account)
        .bind(label)
        .bind(i64::try_from(as_of).unwrap_or(i64::MAX))
        .execute(&self.pool)
        .await;
        match result {
            Ok(done) if done.rows_affected() == 0 => Ok(LinkReport::Stale),
            Ok(_) => Ok(LinkReport::Stored),
            // The (product, account) constraint: one account, one person.
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
                Ok(LinkReport::AccountTaken)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// The account a person holds in `product`, if it was reported.
    pub async fn link_for(
        &self,
        subject: &[u8; 32],
        product: &str,
    ) -> Result<Option<FamilyLink>, StoreError> {
        let row = sqlx::query(
            "SELECT account, label, as_of FROM family_links WHERE subject = ? AND product = ?",
        )
        .bind(subject.as_slice())
        .bind(product)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|row| FamilyLink {
            account: row.get("account"),
            label: row.get("label"),
            as_of: u64::try_from(row.get::<i64, _>("as_of")).unwrap_or_default(),
        }))
    }

    pub(crate) async fn put_telegram_link(
        &self,
        subject: &[u8; 32],
        telegram_id: Option<i64>,
        revision: i64,
    ) -> Result<LinkReport, StoreError> {
        let result = sqlx::query(
            "INSERT INTO telegram_links (subject, telegram_id, revision) VALUES (?, ?, ?) \
             ON CONFLICT (subject) DO UPDATE SET telegram_id = excluded.telegram_id, \
             revision = excluded.revision WHERE excluded.revision > telegram_links.revision",
        )
        .bind(subject.as_slice())
        .bind(telegram_id)
        .bind(revision)
        .execute(&self.pool)
        .await;
        match result {
            Ok(done) if done.rows_affected() == 0 => Ok(LinkReport::Stale),
            Ok(_) => Ok(LinkReport::Stored),
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
                Ok(LinkReport::AccountTaken)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// The Telegram account linked to a person, if any.
    pub(crate) async fn telegram_for_subject(
        &self,
        subject: &[u8; 32],
    ) -> Result<Option<i64>, StoreError> {
        let row: Option<Option<i64>> =
            sqlx::query_scalar("SELECT telegram_id FROM telegram_links WHERE subject = ?")
                .bind(&subject[..])
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.flatten())
    }

    pub(crate) async fn subject_for_telegram(
        &self,
        telegram_id: i64,
    ) -> Result<Option<[u8; 32]>, StoreError> {
        let row: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT subject FROM telegram_links WHERE telegram_id = ?")
                .bind(telegram_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.and_then(|bytes| <[u8; 32]>::try_from(bytes).ok()))
    }

    /// Records a product assertion as spent. `false` when it already was.
    pub async fn spend_assertion(
        &self,
        client_id: &str,
        jti: &str,
        expires_at: u64,
        now: u64,
    ) -> Result<bool, StoreError> {
        let to_i64 = |value: u64| i64::try_from(value).unwrap_or(i64::MAX);
        sqlx::query("DELETE FROM spent_assertions WHERE expires_at <= ?")
            .bind(to_i64(now))
            .execute(&self.pool)
            .await?;
        let result = sqlx::query(
            "INSERT INTO spent_assertions (client_id, jti, expires_at) VALUES (?, ?, ?)",
        )
        .bind(client_id)
        .bind(jti)
        .bind(to_i64(expires_at))
        .execute(&self.pool)
        .await;
        match result {
            Ok(_) => Ok(true),
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
}

fn identity(row: sqlx::sqlite::SqliteRow) -> Identity {
    let subject: Vec<u8> = row.get("subject");
    Identity {
        subject: subject
            .try_into()
            .expect("the schema keeps subjects at 32 bytes"),
        pub_dress: row.get("pub_dress"),
        password_hash: row.get("password_hash"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(value: &str) -> PubDress {
        PubDress::from_str(value).unwrap()
    }

    #[tokio::test]
    async fn registers_once_and_finds_by_address_and_slug() {
        let store = Store::connect("sqlite::memory:").await.unwrap();
        let sky = address("0x0sky");
        assert!(store.is_free(&sky).await.unwrap());
        let Registration::Registered(identity) =
            store.register(&sky, false, "hash", 1).await.unwrap()
        else {
            panic!("registers")
        };
        assert_eq!(store.find(&sky).await.unwrap(), Some(identity.clone()));
        assert_eq!(
            store.register(&sky, false, "hash", 2).await.unwrap(),
            Registration::Taken
        );
        assert!(!store.is_free(&sky).await.unwrap());
        store
            .register(&address("0x1sky"), true, "hash", 3)
            .await
            .unwrap();
        let both = store.find_by_slug("sky").await.unwrap();
        assert_eq!(both.len(), 2);
        assert_ne!(both[0].subject, both[1].subject);
    }

    #[tokio::test]
    async fn an_address_that_reads_alike_is_taken() {
        let store = Store::connect("sqlite::memory:").await.unwrap();
        store
            .register(&address("0x0Sky"), false, "hash", 1)
            .await
            .unwrap();
        let alike = address("0x0sky");
        assert!(!store.is_free(&alike).await.unwrap());
        // However it is typed, the person finds the address they registered.
        let found = store.find(&alike).await.unwrap().expect("found alike");
        assert_eq!(found.pub_dress, "0x0Sky");
        let by_slug = store.find_by_slug("SKY").await.unwrap();
        assert_eq!(by_slug, vec![found]);
        assert_eq!(
            store.register(&alike, false, "hash", 2).await.unwrap(),
            Registration::Taken
        );
    }

    #[tokio::test]
    async fn assigns_a_free_prefix_until_none_is_left() {
        let store = Store::connect("sqlite::memory:").await.unwrap();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..16 {
            let candidate = store
                .free_prefix_for("sky")
                .await
                .unwrap()
                .expect("a free prefix");
            assert_eq!(candidate.slug(), "sky");
            assert!(seen.insert(candidate.discriminator()));
            store.register(&candidate, true, "hash", 1).await.unwrap();
        }
        assert_eq!(store.free_prefix_for("sky").await.unwrap(), None);
    }
}
