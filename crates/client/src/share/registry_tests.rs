use super::lifecycle::parse_args;
use super::registry::*;
use crate::paths::Paths;

fn entry(id: &str, name: Option<&str>, ended: bool) -> Entry {
    Entry {
        paths: Paths::at(std::path::PathBuf::from("/nonexistent")),
        legacy: false,
        record: Shared {
            tunnel_id: id.into(),
            name: name.map(str::to_string),
            expires_at: if ended { 1 } else { super::output::NEVER_EXPIRES },
            ports: vec![3000],
            ..Shared::default()
        },
    }
}

#[test]
fn stale_share_save_preserves_deletion_marker() {
    let paths = Paths::at(std::env::temp_dir().join(format!("tnsave-{}", rand::random::<u32>())));
    crate::paths::ensure_private_dir(&paths.dir).unwrap();
    let mut stale = entry("abcdefghij", None, false).record;
    save_shared(&paths, &stale).unwrap();
    mark_ending(&paths, &stale.tunnel_id).unwrap();
    stale.name = Some("updated by --to".into());
    save_shared(&paths, &stale).unwrap();
    let saved = load_shared(&paths).unwrap();
    assert!(saved.ending);
    assert_eq!(saved.name, stale.name);
    std::fs::remove_dir_all(paths.dir).unwrap();
}

#[test]
fn targets_resolve_ids_names_and_live_defaults() {
    let a = entry("aaaaaaaaaa", Some("preview"), false);
    let b = entry("bbbbbbbbbb", Some("preview"), false);
    assert_eq!(select(std::slice::from_ref(&a), None).unwrap().record.tunnel_id, a.record.tunnel_id);
    assert!(select(&[], None).is_err());
    assert!(select(&[a.clone(), b.clone()], None).is_err());
    assert_eq!(select(&[a.clone(), b.clone()], Some("aaaaaaaaaa")).unwrap().record.tunnel_id, a.record.tunnel_id);
    assert!(select(&[a.clone(), b], Some("preview")).err().unwrap().to_string().contains("ambiguous"));
    assert_eq!(select(std::slice::from_ref(&a), Some("preview")).unwrap().record.tunnel_id, a.record.tunnel_id);
    assert!(select(std::slice::from_ref(&a), Some("unknown")).err().unwrap().to_string().contains("ports [3000]"));
    let ended = entry("ended00000", Some("old"), true);
    assert!(select(std::slice::from_ref(&ended), None).is_err());
    assert_eq!(select(&[a.clone(), ended.clone()], None).unwrap().record.tunnel_id, a.record.tunnel_id);
    assert_eq!(select(&[ended], Some("old")).unwrap().record.tunnel_id, "ended00000");
    let named_id = entry("cccccccccc", Some("aaaaaaaaaa"), false);
    assert_eq!(select(&[a, named_id], Some("aaaaaaaaaa")).unwrap().record.tunnel_id, "aaaaaaaaaa");
}

#[test]
fn numeric_ids_win_before_ports_and_numeric_names() {
    let entries = vec![entry("12345", Some("3000"), false)];
    assert_eq!(parse_args(&entries, &["12345".into(), "3000".into()]).unwrap(), (Some("12345".into()), vec![3000]));
    assert_eq!(parse_args(&entries, &["3000".into()]).unwrap(), (None, vec![3000]));
    assert_eq!(select(&entries, Some("3000")).unwrap().record.tunnel_id, "12345");
    assert!(parse_args(&entries, &["3000".into(), "name".into()]).is_err());
    assert!(parse_args(&entries, &["name".into(), "other".into()]).is_err());
    assert!(parse_args(&entries, &["0".into()]).unwrap().1.is_empty());
}

#[test]
fn records_list_skip_junk_prune_and_read_legacy() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let root = Paths::at(std::env::temp_dir().join(format!("tnreg-{}", rand::random::<u32>())));
    crate::paths::ensure_private_dir(&root.dir).unwrap();
    let shares = root.shares_dir().unwrap();
    crate::paths::ensure_private_dir(&shares).unwrap();
    let paths = create_paths(&root, "abcdefghij").unwrap();
    let mut record = entry("abcdefghij", Some("demo"), false).record;
    save_shared(&paths, &record).unwrap();
    assert_eq!(std::fs::metadata(shared_path(&paths)).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(&paths.dir).unwrap().permissions().mode() & 0o777, 0o700);
    std::fs::write(shares.join("junk"), "bad").unwrap();
    std::fs::create_dir(shares.join("bad0000000")).unwrap();
    std::fs::write(shares.join("bad0000000/share.json"), "invalid json").unwrap();
    symlink(&paths.dir, shares.join("symlink000")).unwrap();
    assert_eq!(entries(&root).unwrap().len(), 1);
    std::fs::write(shared_path(&root), r#"{"tunnel_id":"legacy0000","api":"http://example.invalid"}"#).unwrap();
    let found = entries(&root).unwrap();
    assert_eq!(found.len(), 2);
    assert!(found.iter().any(|e| e.legacy && e.record.kind == Kind::Background && e.paths.dir == root.dir));
    record.expires_at = 1;
    save_shared(&paths, &record).unwrap();
    let lock = crate::daemon::lock_daemon(&paths).unwrap().unwrap();
    prune(&root).unwrap();
    assert!(paths.dir.exists());
    drop(lock);
    prune(&root).unwrap();
    assert!(!paths.dir.exists());
    assert!(shared_path(&root).exists());
    assert!(create_paths(&root, "../escape").is_err());
    assert!(!valid_id("UPPER00000"));
    std::fs::remove_dir_all(root.dir).unwrap();
}

#[tokio::test]
async fn rollback_keeps_retry_marker_when_delete_fails() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let _ = rustls::crypto::ring::default_provider().install_default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let n = stream.read(&mut [0; 4096]).await.unwrap();
        assert!(n > 0);
        stream.write_all(b"HTTP/1.1 500 Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
    });
    let paths = Paths::at(std::env::temp_dir().join(format!("tnrollback-{}", rand::random::<u32>()))).for_share();
    crate::paths::ensure_private_dir(&paths.dir).unwrap();
    let mut record = entry("abcdefghij", None, false).record;
    record.api = api.clone();
    save_shared(&paths, &record).unwrap();
    crate::state::Persisted { tunnel_id: Some(record.tunnel_id.clone()), ..Default::default() }
        .save(&paths.state_file)
        .unwrap();
    let login = crate::login::Login { name: "test".into(), api, server: String::new(), token: "tncli_test".into() };
    super::rollback(&crate::login::Api::new(&login).unwrap(), &login, &record.tunnel_id, Some(&paths)).await;
    peer.await.unwrap();
    assert!(load_shared(&paths).unwrap().ending);
    assert!(!paths.state_file.exists());
    std::fs::remove_dir_all(paths.dir).unwrap();
}

#[tokio::test]
async fn unshare_all_continues_after_partial_failure_and_keeps_retry_record() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let _ = rustls::crypto::ring::default_provider().install_default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let peer = tokio::spawn(async move {
        for code in [500, 204] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = stream.read(&mut [0; 4096]).await.unwrap();
            stream
                .write_all(format!("HTTP/1.1 {code} Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes())
                .await
                .unwrap();
        }
    });
    let root = Paths::at(std::env::temp_dir().join(format!("tnall-{}", rand::random::<u32>())));
    crate::paths::ensure_private_dir(&root.dir).unwrap();
    let mut listed = Vec::new();
    for id in ["aaaaaaaaaa", "bbbbbbbbbb"] {
        let paths = create_paths(&root, id).unwrap();
        let mut record = entry(id, None, false).record;
        record.api = api.clone();
        save_shared(&paths, &record).unwrap();
        listed.push(Entry { paths, record, legacy: false });
    }
    let login = crate::login::Login { name: "test".into(), api, server: String::new(), token: "tncli_test".into() };
    assert_eq!(super::lifecycle::unshare_all(listed, Ok(Some(login))).await, 1);
    peer.await.unwrap();
    assert!(root.dir.join("shares/aaaaaaaaaa/share.json").exists());
    assert!(!root.dir.join("shares/bbbbbbbbbb").exists());
    // A new share must not prune a retry record merely because a Stop was accepted.
    prune(&root).unwrap();
    let remaining = entries(&root).unwrap();
    assert_eq!(remaining.len(), 1);
    assert!(select(&remaining, None).is_ok());
    std::fs::remove_dir_all(root.dir).unwrap();
}
