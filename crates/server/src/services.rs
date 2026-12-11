//! Service credentials and their persistence, shared by the CLI and admin routes.
//!
//! A service (for example a sandbox platform) is an API-only caller: with its
//! `tnsvc_` token it creates, lists and deletes its own tunnels and their
//! access links, within its own live-tunnel quota. It cannot manage clients
//! or services and never sees other owners' tunnels.

use std::sync::Arc;

use rusqlite::{OptionalExtension, TransactionBehavior, params, params_from_iter, types::Value};
use serde::Serialize;
use tunnel_protocol::SERVICE_TOKEN_PREFIX;

use crate::accounts::insert_audit;
use crate::clients::validate_new_name;
use crate::db::{Db, authorized, expire_owner_tunnels};
use crate::state::AppState;
use crate::tokens::{self, now};

/// Bounds of a service's live-tunnel quota.
pub const MAX_TUNNELS_RANGE: std::ops::RangeInclusive<u32> = 1..=10_000;

pub enum Error {
    Invalid(String),
    Taken,
    NotFound,
    SignedOut,
    Other(anyhow::Error),
}

impl From<anyhow::Error> for Error {
    fn from(e: anyhow::Error) -> Self {
        if e.is::<ServiceSessionEnded>() { Self::SignedOut } else { Self::Other(e) }
    }
}

pub fn validate_quota(max_tunnels: Option<u32>) -> Result<(), Error> {
    if max_tunnels.is_none_or(|limit| MAX_TUNNELS_RANGE.contains(&limit)) {
        Ok(())
    } else {
        Err(Error::Invalid(format!(
            "Tunnel limit must be within {}..={}",
            MAX_TUNNELS_RANGE.start(),
            MAX_TUNNELS_RANGE.end()
        )))
    }
}

/// A new service token. Callers hand it out (or store it) before committing
/// its hash with [`add`] or [`rotate`], so a failed hand-out never leaves a
/// credential nobody holds.
pub fn new_token() -> String {
    tokens::random_token(SERVICE_TOKEN_PREFIX)
}

pub fn validate_new(name: &str, max_tunnels: Option<u32>) -> Result<(), Error> {
    validate_new_name(name).map_err(Error::Invalid)?;
    validate_quota(max_tunnels)
}

/// One-paste credential for platforms that need the token and public API host.
pub fn connection_string(token: &str, api_host: &str) -> String {
    format!("{token}@{api_host}")
}

/// Create service `name` holding `token`.
pub async fn add(
    db: &Db,
    name: &str,
    max_tunnels: Option<u32>,
    token: &str,
    actor: Option<ServiceActor>,
) -> Result<ServiceRow, Error> {
    validate_new(name, max_tunnels)?;
    let id = format!("sv{}", tokens::random_tunnel_id());
    insert(db, id, name.to_string(), tokens::hash_token(token), max_tunnels, actor).await?.ok_or(Error::Taken)
}

/// Replace service `name`'s token with `token`; the old one stops working at once.
pub async fn rotate(db: &Db, target: ServiceTarget, token: &str, actor: Option<ServiceActor>) -> Result<(), Error> {
    if update_token(db, target, tokens::hash_token(token), actor).await? { Ok(()) } else { Err(Error::NotFound) }
}

pub async fn set_quota(db: &Db, name: &str, max_tunnels: Option<u32>) -> Result<(), Error> {
    validate_quota(max_tunnels)?;
    if update_quota(db, name.to_string(), max_tunnels).await? { Ok(()) } else { Err(Error::NotFound) }
}

/// Revoke a service and close its tunnels on the running server.
pub async fn delete(state: &Arc<AppState>, target: ServiceTarget, actor: Option<ServiceActor>) -> Result<(), Error> {
    let deleted = state
        .revoke_tunnels(move |state| async move {
            let tunnels = delete_record(&state.db, target, actor).await?;
            Ok((tunnels.is_some(), tunnels.unwrap_or_default()))
        })
        .await?;
    if deleted { Ok(()) } else { Err(Error::NotFound) }
}

#[derive(Debug, thiserror::Error)]
#[error("The admin session ended or lost permission")]
struct ServiceSessionEnded;

/// The UI user and session to recheck inside a service mutation.
pub(crate) struct ServiceActor {
    user: String,
    session: String,
    auth_epoch: i64,
    ip: Option<String>,
}

impl ServiceActor {
    pub(crate) fn new(user: String, session: String, auth_epoch: i64, ip: Option<String>) -> Self {
        Self { user, session, auth_epoch, ip }
    }

    fn check(tx: &rusqlite::Transaction<'_>, actor: Option<&Self>) -> anyhow::Result<()> {
        let Some(Self { user, session, auth_epoch, .. }) = actor else { return Ok(()) };
        let admin: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM users WHERE id = ?1 AND role IN ('admin', 'owner'))",
            [user],
            |r| r.get(0),
        )?;
        if !admin || !authorized(tx, user, Some(*auth_epoch), session)? {
            return Err(ServiceSessionEnded.into());
        }
        Ok(())
    }
    fn audit(&self, tx: &rusqlite::Transaction<'_>, action: &'static str, name: &str) -> rusqlite::Result<()> {
        insert_audit(tx, Some(&self.user), action, Some(name), self.ip.as_deref())
    }
}

/// A service credential.
#[derive(Debug, Clone, Serialize)]
pub struct ServiceRow {
    pub id: String,
    pub name: String,
    pub max_tunnels: Option<u32>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    /// Unexpired tunnels it created.
    pub tunnels: i64,
}

/// The UI uses the immutable ID so stale actions cannot hit a replacement
/// with the same name. The CLI and management API address services by name.
pub enum ServiceTarget {
    Id(String),
    Name(String),
}

impl ServiceTarget {
    fn key(&self) -> (&'static str, &str) {
        match self {
            Self::Id(id) => ("id", id),
            Self::Name(name) => ("name", name),
        }
    }
}

/// New service `name` holding `token_hash`. `None` if the name is taken.
async fn insert(
    db: &Db,
    id: String,
    name: String,
    token_hash: String,
    max_tunnels: Option<u32>,
    actor: Option<ServiceActor>,
) -> anyhow::Result<Option<ServiceRow>> {
    db.call(move |c| {
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ServiceActor::check(&tx, actor.as_ref())?;
        let t = now();
        let inserted = tx.execute(
            "INSERT INTO services (id, name, token_hash, max_tunnels, created_at) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(name) DO NOTHING",
            params![id, name, token_hash, max_tunnels, t],
        )?;
        if let Some(actor) = actor.filter(|_| inserted == 1) {
            actor.audit(&tx, "service_added", &name)?;
        }
        tx.commit()?;
        Ok((inserted == 1).then_some(ServiceRow {
            id,
            name,
            max_tunnels,
            created_at: t,
            last_used_at: None,
            tunnels: 0,
        }))
    })
    .await
}

/// The service holding `token_hash`, recording use at most once a minute.
pub(crate) async fn by_token_hash(db: &Db, token_hash: String) -> anyhow::Result<Option<(String, String)>> {
    db.call(move |c| {
        let t = now();
        let found: Option<(String, String)> = c
            .query_row("SELECT id, name FROM services WHERE token_hash = ?1", params![token_hash], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        if let Some((id, _)) = &found {
            c.execute(
                "UPDATE services SET last_used_at = ?2 WHERE id = ?1 AND (last_used_at IS NULL OR last_used_at < ?2 - 60)",
                params![id, t],
            )?;
        }
        Ok(found)
    })
    .await
}

/// Ascending name keyset page (all services when `limit` is `None`).
pub(crate) async fn list(db: &Db, cursor: Option<String>, limit: Option<u32>) -> anyhow::Result<Vec<ServiceRow>> {
    db.call(move |c| {
        let mut values = vec![Value::Integer(now())];
        let mut sql = "SELECT s.id, s.name, s.max_tunnels, s.created_at, s.last_used_at,
                    (SELECT COUNT(*) FROM tunnels t WHERE t.client_id = s.id AND t.expires_at > ?1)
             FROM services s"
            .to_string();
        if let Some(cursor) = cursor {
            values.push(Value::Text(cursor));
            sql.push_str(&format!(" WHERE s.name > ?{}", values.len()));
        }
        sql.push_str(" ORDER BY s.name");
        if let Some(limit) = limit {
            values.push(Value::Integer(i64::from(limit) + 1));
            sql.push_str(&format!(" LIMIT ?{}", values.len()));
        }
        let mut stmt = c.prepare(&sql)?;
        Ok(stmt
            .query_map(params_from_iter(values), |r| {
                Ok(ServiceRow {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    max_tunnels: r.get(2)?,
                    created_at: r.get(3)?,
                    last_used_at: r.get(4)?,
                    tunnels: r.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?)
    })
    .await
}

/// Set a service's live-tunnel quota. Tunnels above a lowered quota keep
/// running; new ones are refused until the count drops below it.
async fn update_quota(db: &Db, name: String, max_tunnels: Option<u32>) -> anyhow::Result<bool> {
    db.call(move |c| {
        Ok(c.execute("UPDATE services SET max_tunnels = ?2 WHERE name = ?1", params![name, max_tunnels])? == 1)
    })
    .await
}

/// Replace a service's token. The old token stops working at once.
async fn update_token(
    db: &Db,
    target: ServiceTarget,
    token_hash: String,
    actor: Option<ServiceActor>,
) -> anyhow::Result<bool> {
    db.call(move |c| {
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ServiceActor::check(&tx, actor.as_ref())?;
        let (column, value) = target.key();
        let name: Option<String> = tx
            .query_row(
                &format!("UPDATE services SET token_hash = ?2 WHERE {column} = ?1 RETURNING name"),
                params![value, token_hash],
                |r| r.get(0),
            )
            .optional()?;
        if let (Some(actor), Some(name)) = (actor, &name) {
            actor.audit(&tx, "service_token_rotated", name)?;
        }
        tx.commit()?;
        Ok(name.is_some())
    })
    .await
}

/// Delete a service and return the tunnels it owned.
pub(crate) async fn delete_record(
    db: &Db,
    target: ServiceTarget,
    actor: Option<ServiceActor>,
) -> anyhow::Result<Option<Vec<String>>> {
    db.call(move |c| {
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ServiceActor::check(&tx, actor.as_ref())?;
        let (column, value) = target.key();
        let found: Option<(String, String)> = tx
            .query_row(&format!("SELECT id, name FROM services WHERE {column} = ?1"), [value], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        let Some((id, name)) = found else { return Ok(None) };
        let tunnels = expire_owner_tunnels(&tx, &id)?;
        tx.execute("DELETE FROM services WHERE id = ?1", params![id])?;
        if let Some(actor) = actor {
            actor.audit(&tx, "service_deleted", &name)?;
        }
        tx.commit()?;
        Ok(Some(tunnels))
    })
    .await
}
