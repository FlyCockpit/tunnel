//! Bounded concurrent share inspection and the compatible top-level status.

use anyhow::Context;
use serde_json::{Value, json};
use std::time::Duration;
use tokio::net::UnixStream;

use super::registry::{self, Entry, Kind};
use crate::ipc::{ConnState, Reach, Request, Response, Status};
use crate::login::{Api, Login, TunnelInfo};
use crate::paths::{Paths, terminal_text};
use crate::state::Persisted;

struct Inspection {
    entry: Entry,
    status: Status,
    info: Option<TunnelInfo>,
}

async fn query(paths: &Paths, recover: bool) -> Status {
    let result = tokio::time::timeout(Duration::from_secs(7), async {
        let stream = if recover {
            match crate::ipc::ensure_daemon(paths, false, None, None, None).await? {
                Reach::Running(s) => Some(s),
                Reach::Terminal(p, state) => return Ok(Status::from_persisted(&p, state)),
                Reach::Stopped => None,
            }
        } else {
            UnixStream::connect(&paths.socket).await.ok()
        };
        if let Some(stream) = stream
            && let Some(Response::Status { status }) =
                crate::ipc::call(stream, &Request::Status, Duration::from_secs(2)).await?
        {
            return Ok(status);
        }
        Ok::<_, anyhow::Error>(saved(paths))
    })
    .await;
    match result {
        Ok(Ok(status)) => status,
        _ => {
            let mut s = saved(paths);
            s.last_error = Some("daemon unavailable or did not answer".into());
            s
        }
    }
}

fn saved(paths: &Paths) -> Status {
    Persisted::load(&paths.state_file).map_or_else(Status::stopped, |p| {
        let state = if p.revoked {
            ConnState::Revoked
        } else if p.replaced {
            ConnState::Replaced
        } else {
            ConnState::Stopped
        };
        Status::from_persisted(&p, state)
    })
}

async fn query_entry(entry: &mut Entry) -> Status {
    // Only restarting a dead daemon needs the share to itself; a share busy with
    // another command (`share --to` connecting) is still asked how it is doing.
    let operation = tokio::time::timeout(Duration::from_secs(1), registry::operation_lock(&entry.paths)).await;
    let operation = operation.ok().and_then(Result::ok);
    let Some(record) = registry::load_shared(&entry.paths) else {
        return saved(&entry.paths);
    };
    entry.record = record;
    let owns_state = registry::persisted_share_token(&entry.record, Persisted::load(&entry.paths.state_file)).is_some();
    if entry.legacy && !owns_state {
        return Status::stopped();
    }
    let recover =
        operation.is_some() && entry.record.kind == Kind::Background && !entry.ended() && !entry.record.ending;
    drop(operation);
    query(&entry.paths, recover).await
}

async fn inspect(mut entry: Entry, login: Option<&Login>) -> Inspection {
    // Foreground processes own their lifetimes; status must never resurrect them.
    let status = query_entry(&mut entry).await;
    let mut status = if status.tunnel_id.as_deref().is_some_and(|id| id != entry.record.tunnel_id) {
        // A legacy root daemon may now serve an unrelated expose tunnel.
        Status::stopped()
    } else {
        status
    };
    if status.state == ConnState::Stopped
        && crate::registry::Registry::discover(&Paths::at(entry.paths.dir.clone()))
            .iter()
            .any(|r| r.share.tunnel_id == entry.record.tunnel_id && r.replaced)
    {
        status.state = ConnState::Replaced;
    }
    status.tunnel_id = Some(entry.record.tunnel_id.clone());
    if status.target.is_none() {
        status.target = entry.record.target;
    }
    if status.ports.is_empty() {
        status.ports = entry
            .record
            .ports
            .iter()
            .map(|&port| crate::ipc::PortStatus { port, host: None, connected: false })
            .collect();
    }
    if entry.ended() {
        status.state = ConnState::Revoked;
        for p in &mut status.ports {
            p.connected = false;
        }
    }
    let info = match login.filter(|l| l.api == entry.record.api).and_then(|l| Api::new(l).ok()) {
        Some(api) => tokio::time::timeout(Duration::from_secs(2), api.tunnel(&entry.record.tunnel_id))
            .await
            .ok()
            .and_then(Result::ok)
            .flatten(),
        None => None,
    };
    Inspection { entry, status, info }
}

fn share_json(item: &Inspection) -> anyhow::Result<Value> {
    let record = &item.entry.record;
    let name = item.info.as_ref().map_or(record.name.as_deref(), |i| i.name.as_deref());
    let mut v = item.status.to_json(item.info.as_ref().map(|i| &i.access), name)?;
    v.as_object_mut().context("status is an object")?.remove("tunnel_id");
    v["id"] = record.tunnel_id.clone().into();
    v["kind"] = record.kind.as_str().into();
    let expiry = item.info.as_ref().map_or(record.expires_at, |i| i.expires_at);
    v["expires_at"] = expiry.into();
    if expiry == super::output::NEVER_EXPIRES {
        v["never_expires"] = true.into();
    }
    v["connected"] = (item.status.state == ConnState::Connected).into();
    Ok(v)
}

fn top_index(root_present: bool, shares: usize) -> Option<usize> {
    (!root_present && shares == 1).then_some(0)
}

pub(crate) async fn status(json_output: bool) -> anyhow::Result<i32> {
    let root = Paths::resolve()?;
    let login = Login::load().ok().flatten();
    let entries = registry::entries(&root)?;
    let root_present = root.state_file.exists() || UnixStream::connect(&root.socket).await.is_ok();
    let legacy = entries.iter().find(|e| e.legacy);
    let root_status = if root_present {
        if let Some(legacy) = legacy
            .filter(|e| super::registry::persisted_share_token(&e.record, Persisted::load(&root.state_file)).is_some())
        {
            query_entry(&mut legacy.clone()).await
        } else {
            query(&root, true).await
        }
    } else {
        Status::stopped()
    };
    let root_info = async {
        let login = login.as_ref()?;
        let id = root_status.tunnel_id.as_deref()?;
        let api = Api::new(login).ok()?;
        tokio::time::timeout(Duration::from_secs(2), api.tunnel(id)).await.ok()?.ok()?
    };
    let (inspections, root_info) = tokio::join!(
        futures_util::future::join_all(entries.into_iter().map(|e| inspect(e, login.as_ref()))),
        root_info
    );
    let single = top_index(root_present, inspections.len()).map(|i| &inspections[i]);
    let top = single.map_or(&root_status, |i| &i.status);
    let root_share = inspections.iter().find(|i| i.entry.legacy && i.status.tunnel_id == root_status.tunnel_id);
    let top_item = single.or(root_share);
    let top_info = top_item.and_then(|i| i.info.as_ref()).or(root_info.as_ref());
    let name = top_info.map_or_else(|| top_item.and_then(|i| i.entry.record.name.as_deref()), |i| i.name.as_deref());
    let access = top_info.map(|info| &info.access);
    let shares: Vec<_> = inspections.iter().map(share_json).collect::<anyhow::Result<_>>()?;
    let service = crate::service::installed_summary().ok().flatten();
    if !json_output && service.as_ref().is_some_and(|s| s["linger"] == false) {
        eprintln!("tunnel: lingering is off: shares stop at logout; run `tunnel service install` to enable it.");
    }
    if json_output {
        let mut value = top.to_json(access, name)?;
        value["shares"] = json!(shares);
        if let Some(service) = service {
            value["service"] = service;
        }
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        // The root daemon (`expose`), or that nothing runs; a 1.0 share is listed below.
        if inspections.is_empty() || (root_present && root_share.is_none()) {
            top.print_access(false, access, name);
        }
        for (i, (item, value)) in inspections.iter().zip(&shares).enumerate() {
            if i > 0 || (root_present && root_share.is_none()) {
                println!();
            }
            println!(
                "share: {} ({}, {})",
                terminal_text(&item.entry.record.tunnel_id),
                item.entry.record.kind.as_str(),
                expiry_text(value["expires_at"].as_i64().unwrap_or_default(), crate::ice::unix_now() as i64)
            );
            item.status.print_access(false, item.info.as_ref().map(|i| &i.access), value["name"].as_str());
        }
    }
    Ok(top.exit_code())
}

fn expiry_text(expires_at: i64, now: i64) -> String {
    if expires_at == super::output::NEVER_EXPIRES {
        "never expires".into()
    } else if expires_at <= now {
        "expired".into()
    } else {
        format!("expires in {}", super::output::human_duration((expires_at - now) as u64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_is_said_in_words() {
        assert_eq!(expiry_text(super::super::output::NEVER_EXPIRES, 5), "never expires");
        assert_eq!(expiry_text(5, 5), "expired");
        assert_eq!(expiry_text(3605, 5), "expires in 1h");
    }

    #[test]
    fn status_top_level_prefers_root_then_exactly_one_share() {
        assert_eq!(top_index(true, 1), None);
        assert_eq!(top_index(true, 2), None);
        assert_eq!(top_index(false, 1), Some(0));
        assert_eq!(top_index(false, 0), None);
        assert_eq!(top_index(false, 2), None);
    }
}
