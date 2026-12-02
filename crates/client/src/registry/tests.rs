use super::*;
use std::os::unix::fs::PermissionsExt;
struct Fixture {
    root: Paths,
    registry: Registry,
}
impl Fixture {
    fn new() -> Self {
        let root = Paths::at(std::env::temp_dir().join(format!("tn-persist-{:x}", rand::random::<u32>())));
        crate::paths::ensure_private_dir(&root.dir).unwrap();
        Self { registry: Registry { dir: root.dir.join("registry") }, root }
    }
    fn share(&self) -> Shared {
        Shared {
            tunnel_id: "abcdefghij".into(),
            api: "https://api.example.com".into(),
            server: "wss://ws.example.com".into(),
            token: Some("tntun_synthetic".into()),
            ports: vec![3000],
            expires_at: i64::MAX,
            ..Default::default()
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root.dir);
    }
}
#[test]
fn persistent_registry_create_modes_and_password_boundary() {
    let f = Fixture::new();
    let share = f.share();
    f.registry.write(&share, &f.root).unwrap();
    let path = f.registry.path(&share.tunnel_id).unwrap();
    let json = std::fs::read_to_string(&path).unwrap();
    assert!(!json.contains("password"));
    assert!(json.contains("tntun_synthetic"));
    assert_eq!(std::fs::metadata(path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(&f.registry.dir).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(f.registry.list().unwrap().len(), 1);
    for kind in [Kind::For, Kind::Foreground] {
        let mut foreground = share.clone();
        foreground.tunnel_id = "foreground".into();
        foreground.kind = kind;
        f.registry.write(&foreground, &f.root).unwrap();
    }
    assert_eq!(f.registry.list().unwrap().len(), 1);
}
#[test]
fn persistent_restore_plan_expiry_removing_replaced_and_isolation() {
    let f = Fixture::new();
    f.registry.write(&f.share(), &f.root).unwrap();
    let mut r = f.registry.list().unwrap().pop().unwrap();
    assert!(r.restorable(100));
    r.share.expires_at = 99;
    assert!(!r.restorable(100));
    r.share.expires_at = i64::MAX;
    r.removing = true;
    assert!(!r.restorable(100));
    r.removing = false;
    r.replaced = true;
    assert!(!r.restorable(100));
    let paths = Reservation::try_acquire(&f.registry, "abcdefghij").unwrap().prepare(&f.root, false).unwrap();
    assert_eq!(crate::state::Persisted::load_strict(&paths.state_file).unwrap().unwrap().ports, vec![3000]);
    f.registry.update("abcdefghij", |r| r.removing = true).unwrap();
    f.registry.write(&f.share(), &paths).unwrap();
    assert!(f.registry.get("abcdefghij").unwrap().unwrap().removing);
    // A removing record cannot be prepared even while its daemon is still stopping.
    let _daemon = crate::storage::lock(&paths.lock_file, false).unwrap().unwrap();
    assert!(Reservation::try_acquire(&f.registry, "abcdefghij").unwrap().prepare(&f.root, false).is_err());
    assert_eq!(
        registry_dir(Some(f.root.dir.clone()), Some("/elsewhere".into()), None).unwrap(),
        f.root.dir.join("registry")
    );
    assert_eq!(
        registry_dir(None, Some("relative".into()), Some("/home/example".into())).unwrap(),
        PathBuf::from("/home/example/.local/state/tunnel/shares")
    );
    assert_eq!(registry_dir(None, Some("/state".into()), None).unwrap(), PathBuf::from("/state/tunnel/shares"));
    f.registry.forget("abcdefghij").unwrap();
    assert!(f.registry.list().unwrap().is_empty());
}
#[test]
fn persistent_registry_refuses_symlinks_and_malformed_records() {
    let f = Fixture::new();
    f.registry.ensure().unwrap();
    let path = f.registry.path("abcdefghij").unwrap();
    std::os::unix::fs::symlink("/etc/passwd", &path).unwrap();
    assert!(f.registry.get("abcdefghij").is_err());
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, b"{}").unwrap();
    assert!(f.registry.list().unwrap().is_empty());
}

#[test]
fn persistent_registry_adopts_a_legacy_record_only_with_a_known_token() {
    let f = Fixture::new();
    let path = f.root.dir.join("share.json");
    std::fs::write(&path, r#"{"tunnel_id":"legacy0000","api":"https://api.example.com"}"#).unwrap();
    f.registry.adopt_runtime(&f.root).unwrap();
    assert!(f.registry.list().unwrap().is_empty());
    crate::state::Persisted {
        server: "wss://ws.example.com".into(),
        token: "tntun_synthetic".into(),
        ports: vec![3000],
        tunnel_id: Some("legacy0000".into()),
        ..Default::default()
    }
    .save(&f.root.state_file)
    .unwrap();
    f.registry.adopt_runtime(&f.root).unwrap();
    let r = f.registry.get("legacy0000").unwrap().unwrap();
    assert_eq!(r.runtime_dir, f.root.dir);
    assert_eq!(r.share.token.as_deref(), Some("tntun_synthetic"));
    assert_eq!(r.share.ports, vec![3000]);
    assert_eq!(r.share.expires_at, 253_402_300_799);
    // A pre-service runtime may omit its token; matching saved state proves
    // ownership without replacing it from a registry snapshot.
    let reservation = Reservation::try_acquire(&f.registry, "legacy0000").unwrap();
    assert_eq!(reservation.prepare(&f.root, false).unwrap().dir, f.root.dir);
}

#[test]
fn persistent_offer_marker_is_beside_registry_and_survives_runtime_changes() {
    for (explicit, xdg, home, expected) in [
        (None, Some("/state"), None, "/state/tunnel/service-offered"),
        (None, None, Some("/home/example"), "/home/example/.local/state/tunnel/service-offered"),
        (Some("/isolated"), Some("/state"), None, "/isolated/service-offered"),
    ] {
        let registry = Registry {
            dir: registry_dir(explicit.map(Into::into), xdg.map(Into::into), home.map(Into::into)).unwrap(),
        };
        assert_eq!(registry.dir.parent().unwrap().join("service-offered"), PathBuf::from(expected));
    }
}

#[test]
fn persistent_registry_skips_corruption_beside_a_good_record() {
    let f = Fixture::new();
    f.registry.write(&f.share(), &f.root).unwrap();
    std::fs::write(f.registry.path("corrupt000").unwrap(), b"{").unwrap();
    std::fs::create_dir(f.registry.path("baddir0000").unwrap()).unwrap();
    std::os::unix::fs::symlink("/nonexistent", f.registry.path("badlink000").unwrap()).unwrap();
    assert_eq!(
        f.registry.list().unwrap().iter().map(|r| r.share.tunnel_id.as_str()).collect::<Vec<_>>(),
        ["abcdefghij"]
    );
}

#[test]
fn persistent_supervisor_preserves_a_cli_share_at_another_runtime_root() {
    let f = Fixture::new();
    let share = f.share();
    f.registry.write(&share, &f.root).unwrap();
    crate::storage::atomic(&f.root.dir.join("share.json"), &serde_json::to_vec(&share).unwrap()).unwrap();
    crate::state::Persisted {
        tunnel_id: Some(share.tunnel_id.clone()),
        token: share.token.clone().unwrap(),
        server: share.server.clone(),
        ports: share.ports.clone(),
        ..Default::default()
    }
    .save(&f.root.state_file)
    .unwrap();
    let manager = Paths::at(f.root.dir.join("manager-runtime"));
    crate::paths::ensure_private_dir(&manager.dir).unwrap();
    let restored = Reservation::try_acquire(&f.registry, &share.tunnel_id).unwrap().prepare(&manager, false).unwrap();
    assert_eq!(restored.dir, f.root.dir);
    assert!(f.root.state_file.exists());
    assert!(!manager.dir.join("shares").exists());
}

#[tokio::test]
async fn persistent_reservation_serializes_destinations_until_daemon_handoff() {
    let f = Fixture::new();
    f.registry.write(&f.share(), &f.root).unwrap();
    let other = Paths::at(f.root.dir.join("other-root"));
    crate::paths::ensure_private_dir(&other.dir).unwrap();
    let first = Reservation::acquire(&f.registry, "abcdefghij").await.unwrap();
    let first_paths = first.prepare(&f.root, false).unwrap();
    // The first restorer has published a destination but has not spawned yet.
    let second = Reservation::acquire(&f.registry, "abcdefghij");
    tokio::pin!(second);
    assert!(tokio::time::timeout(std::time::Duration::from_millis(100), &mut second).await.is_err());
    assert!(!other.dir.join("shares").exists());
    // Model the child acquiring its daemon lock before releasing the reservation.
    let _daemon = crate::storage::lock(&first_paths.lock_file, false).unwrap().unwrap();
    drop(first);
    let second = second.await.unwrap();
    let second_paths = second.prepare(&other, false).unwrap();
    assert_eq!(second_paths.dir, first_paths.dir);
    assert_eq!(f.registry.get("abcdefghij").unwrap().unwrap().runtime_dir, first_paths.dir);
    assert!(!other.dir.join("shares").exists());
    drop(second);
    f.registry.forget("abcdefghij").unwrap();
    assert!(f.registry.dir.join("abcdefghij.lock").is_file(), "never unlink a potentially held reservation inode");
}

#[test]
fn persistent_reservation_rechecks_removal_before_start_and_releases_operation() {
    let f = Fixture::new();
    let share = f.share();
    f.registry.write(&share, &f.root).unwrap();
    let reservation = Reservation::try_acquire(&f.registry, &share.tunnel_id).unwrap();
    f.registry.transition(&share.tunnel_id, Transition::Removing).unwrap();
    assert!(reservation.prepare(&f.root, false).err().unwrap().downcast_ref::<Deferred>().is_some());
    let paths = reservation.prepare(&f.root, true).unwrap();
    assert!(files::lock(&paths.dir.join("operation.lock"), false).unwrap().is_none());
    f.registry.forget(&share.tunnel_id).unwrap();
    assert!(Reservation::try_acquire(&f.registry, &share.tunnel_id).is_err());
    drop(reservation);
    assert!(files::lock(&paths.dir.join("operation.lock"), false).unwrap().is_some());
    assert!(Reservation::try_acquire(&f.registry, &share.tunnel_id).is_ok());
}

#[test]
fn persistent_registry_lifecycle_transactions_preserve_other_state() {
    let f = Fixture::new();
    let mut share = f.share();
    f.registry.write(&share, &f.root).unwrap();
    let moved = Paths::at(f.root.dir.join("moved"));
    f.registry.update(&share.tunnel_id, |r| r.runtime_dir = moved.dir.clone()).unwrap();
    f.registry.transition(&share.tunnel_id, Transition::Replaced).unwrap();
    f.registry.transition(&share.tunnel_id, Transition::Removing).unwrap();
    f.registry.transition(&share.tunnel_id, Transition::Resume).unwrap();
    let record = f.registry.get(&share.tunnel_id).unwrap().unwrap();
    assert_eq!(record.runtime_dir, moved.dir);
    assert!(record.removing);
    assert!(!record.replaced);
    assert_eq!(record.share.ports, share.ports);
    // A later snapshot can update desired ports but cannot undo deletion.
    share.ports.push(5173);
    f.registry.write(&share, &moved).unwrap();
    let record = f.registry.get(&share.tunnel_id).unwrap().unwrap();
    assert!(record.removing);
    assert_eq!(record.share.ports, [3000, 5173]);
    assert!(!record.restorable(0));
    f.registry.transition("alreadygone", Transition::Replaced).unwrap();
    assert!(f.registry.get("alreadygone").unwrap().is_none());
}

#[test]
fn persistent_discovery_preserves_newer_records_and_adoption_cannot_resurrect_forget() {
    let f = Fixture::new();
    let mut share = f.share();
    files::atomic(&f.root.dir.join("share.json"), &serde_json::to_vec(&share).unwrap()).unwrap();
    f.registry.adopt_share(&f.root).unwrap();
    share.name = Some("newer".into());
    f.registry.write(&share, &f.root).unwrap();
    f.registry.transition(&share.tunnel_id, Transition::Removing).unwrap();
    let before = std::fs::read(f.registry.path(&share.tunnel_id).unwrap()).unwrap();
    f.registry.adopt_runtime(&f.root).unwrap();
    assert_eq!(std::fs::read(f.registry.path(&share.tunnel_id).unwrap()).unwrap(), before);
    f.registry.forget(&share.tunnel_id).unwrap();
    let lock = files::lock(&f.root.dir.join("share.lock"), false).unwrap().unwrap();
    assert!(f.registry.adopt_share(&f.root).is_err());
    files::remove(&f.root.dir.join("share.json")).unwrap();
    drop(lock);
    f.registry.adopt_share(&f.root).unwrap();
    assert!(f.registry.get(&share.tunnel_id).unwrap().is_none());
}

/// 1.0 wrote no token into `share.json`.
#[test]
fn persistent_tokenless_legacy_share_keeps_replaced_and_repairs_missing_state() {
    for replaced in [false, true] {
        let f = Fixture::new();
        let mut share = f.share();
        share.token = None;
        std::fs::write(f.root.dir.join("share.json"), serde_json::to_vec(&share).unwrap()).unwrap();
        crate::state::Persisted {
            server: share.server.clone(),
            token: "tntun_synthetic".into(),
            ports: vec![3000, 5173],
            tunnel_id: Some(share.tunnel_id.clone()),
            replaced,
            ..Default::default()
        }
        .save(&f.root.state_file)
        .unwrap();
        f.registry.adopt_runtime(&f.root).unwrap();
        let record = f.registry.get(&share.tunnel_id).unwrap().unwrap();
        assert_eq!(record.replaced, replaced);
        assert_eq!(record.restorable(0), !replaced);
        files::remove(&f.root.state_file).unwrap();
        let reservation = Reservation::try_acquire(&f.registry, &share.tunnel_id).unwrap();
        assert_eq!(reservation.prepare(&f.root, false).unwrap().dir, f.root.dir);
        let state = crate::state::Persisted::load_bounded(&f.root.state_file).unwrap().unwrap();
        assert_eq!((state.ports, state.replaced), (vec![3000, 5173], replaced));
    }
}
#[test]
fn persistent_preparation_repairs_either_runtime_file_and_validates_ownership_first() {
    for missing_share in [false, true] {
        for missing_state in [false, true] {
            let f = Fixture::new();
            let mut share = f.share();
            share.ports = vec![3000, 5173];
            f.registry.write(&share, &f.root).unwrap();
            let reservation = Reservation::try_acquire(&f.registry, &share.tunnel_id).unwrap();
            let paths = reservation.prepare(&f.root, false).unwrap();
            drop(reservation);
            if missing_share {
                files::remove(&paths.dir.join("share.json")).unwrap();
            }
            if missing_state {
                files::remove(&paths.state_file).unwrap();
            }
            let reservation = Reservation::try_acquire(&f.registry, &share.tunnel_id).unwrap();
            let restored = reservation.prepare(&f.root, false).unwrap();
            assert_eq!(restored.dir, paths.dir);
            assert!(restored.dir.join("share.json").is_file());
            assert_eq!(
                crate::state::Persisted::load_bounded(&restored.state_file).unwrap().unwrap().ports,
                [3000, 5173]
            );
        }
    }
    let f = Fixture::new();
    let share = f.share();
    f.registry.write(&share, &f.root).unwrap();
    let state = crate::state::Persisted {
        token: "tntun_other".into(),
        tunnel_id: Some("other00000".into()),
        ..Default::default()
    };
    state.save(&f.root.state_file).unwrap();
    let before = std::fs::read(&f.root.state_file).unwrap();
    let reservation = Reservation::try_acquire(&f.registry, &share.tunnel_id).unwrap();
    assert!(reservation.prepare(&f.root, false).err().unwrap().to_string().contains("ownership differs"));
    assert!(!f.root.dir.join("share.json").exists());
    assert_eq!(std::fs::read(&f.root.state_file).unwrap(), before);
    assert!(files::lock(&f.root.dir.join("operation.lock"), false).unwrap().is_some());
}
