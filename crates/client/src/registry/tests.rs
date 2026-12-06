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

#[test]
fn persistent_legacy_daemon_adoption_and_transitions_prevent_resurrection() {
    // 1. Live 1.0 daemon (empty daemon.lock) -> adopted as legacy_unconfirmed.
    //    If runtime state is lost before any 1.1 observation, prepare transitions
    //    it to replaced=true rather than restoring it.
    let f = Fixture::new();
    let share = f.share();
    files::atomic(&f.root.dir.join("share.json"), &serde_json::to_vec(&share).unwrap()).unwrap();
    crate::state::Persisted {
        server: share.server.clone(),
        token: share.token.clone().unwrap(),
        ports: vec![3000],
        tunnel_id: Some(share.tunnel_id.clone()),
        ..Default::default()
    }
    .save(&f.root.state_file)
    .unwrap();
    let legacy_lock = files::lock(&f.root.lock_file, false).unwrap().unwrap();
    f.registry.adopt_runtime(&f.root).unwrap();
    let record = f.registry.get(&share.tunnel_id).unwrap().unwrap();
    assert!(!record.replaced);
    assert!(record.legacy_unconfirmed);
    assert!(record.restorable(0));
    // Simulate 1.0 daemon exiting 4 and volatile runtime files disappearing before observation.
    drop(legacy_lock);
    files::remove(&f.root.state_file).unwrap();
    files::remove(&f.root.dir.join("share.json")).unwrap();
    let reservation = Reservation::try_acquire(&f.registry, &share.tunnel_id).unwrap();
    let paths = reservation.prepare(&f.root, false).unwrap();
    let record = f.registry.get(&share.tunnel_id).unwrap().unwrap();
    assert!(record.replaced);
    assert!(!record.legacy_unconfirmed);
    assert!(!record.restorable(0));
    let repaired = crate::state::Persisted::load_bounded(&paths.state_file).unwrap().unwrap();
    assert!(repaired.replaced, "repaired state must stay replaced");
    drop(reservation);

    // Explicit Resume clears replaced and legacy_unconfirmed.
    f.registry.transition(&share.tunnel_id, Transition::Resume).unwrap();
    let record = f.registry.get(&share.tunnel_id).unwrap().unwrap();
    assert!(!record.replaced && !record.legacy_unconfirmed && record.restorable(0));

    // 2. Live 1.0 daemon stops cleanly (state.replaced=false) while runtime state
    //    still exists -> adopt_runtime confirms it as restorable_without_runtime.
    let f2 = Fixture::new();
    let share2 = f2.share();
    files::atomic(&f2.root.dir.join("share.json"), &serde_json::to_vec(&share2).unwrap()).unwrap();
    crate::state::Persisted {
        server: share2.server.clone(),
        token: share2.token.clone().unwrap(),
        ports: vec![3000],
        tunnel_id: Some(share2.tunnel_id.clone()),
        ..Default::default()
    }
    .save(&f2.root.state_file)
    .unwrap();
    let legacy_lock = files::lock(&f2.root.lock_file, false).unwrap().unwrap();
    f2.registry.adopt_runtime(&f2.root).unwrap();
    assert!(f2.registry.get(&share2.tunnel_id).unwrap().unwrap().legacy_unconfirmed);
    drop(legacy_lock);
    f2.registry.adopt_runtime(&f2.root).unwrap();
    let confirmed = f2.registry.get(&share2.tunnel_id).unwrap().unwrap();
    assert!(!confirmed.replaced && !confirmed.legacy_unconfirmed && confirmed.restorable(0));

    // 3. Already-adopted share whose unsupervised daemon wrote state.replaced=true
    //    syncs replaced=true on adopt_runtime, but defers while a reservation is held.
    crate::state::Persisted {
        server: share2.server.clone(),
        token: share2.token.clone().unwrap(),
        ports: vec![3000],
        tunnel_id: Some(share2.tunnel_id.clone()),
        replaced: true,
        ..Default::default()
    }
    .save(&f2.root.state_file)
    .unwrap();
    let held_res = Reservation::try_acquire(&f2.registry, &share2.tunnel_id).unwrap();
    f2.registry.adopt_runtime(&f2.root).unwrap();
    assert!(!f2.registry.get(&share2.tunnel_id).unwrap().unwrap().replaced, "must defer while reserved");
    drop(held_res);
    f2.registry.adopt_runtime(&f2.root).unwrap();
    assert!(f2.registry.get(&share2.tunnel_id).unwrap().unwrap().replaced);

    // 4. First-time adoption of a live daemon with a 16-hex-byte lock (e.g. a
    //    1.1.0 daemon started while persistence was unavailable) stays
    //    legacy_unconfirmed until it stops cleanly or a new daemon claims it.
    let f3 = Fixture::new();
    let share3 = f3.share();
    files::atomic(&f3.root.dir.join("share.json"), &serde_json::to_vec(&share3).unwrap()).unwrap();
    crate::state::Persisted {
        server: share3.server.clone(),
        token: share3.token.clone().unwrap(),
        ports: vec![3000],
        tunnel_id: Some(share3.tunnel_id.clone()),
        ..Default::default()
    }
    .save(&f3.root.state_file)
    .unwrap();
    let old_110_lock = files::lock(&f3.root.lock_file, false).unwrap().unwrap();
    std::fs::write(&f3.root.lock_file, "0123456789abcdef").unwrap();
    f3.registry.adopt_runtime(&f3.root).unwrap();
    let adopted_110 = f3.registry.get(&share3.tunnel_id).unwrap().unwrap();
    assert!(!adopted_110.replaced && adopted_110.legacy_unconfirmed);
    // Repeated discovery while it still runs does not auto-confirm it.
    f3.registry.adopt_runtime(&f3.root).unwrap();
    assert!(f3.registry.get(&share3.tunnel_id).unwrap().unwrap().legacy_unconfirmed);
    // Losing runtime state transitions it to replaced=true rather than restoring.
    drop(old_110_lock);
    files::remove(&f3.root.state_file).unwrap();
    let res = Reservation::try_acquire(&f3.registry, &share3.tunnel_id).unwrap();
    res.prepare(&f3.root, false).unwrap();
    assert!(f3.registry.get(&share3.tunnel_id).unwrap().unwrap().replaced);
    drop(res);

    // 5. Removal preparation (removing=true) on a legacy_unconfirmed share with
    //    lost runtime files must transition to replaced=true rather than
    //    fabricating a non-replaced state.json.
    let f4 = Fixture::new();
    let share4 = f4.share();
    files::atomic(&f4.root.dir.join("share.json"), &serde_json::to_vec(&share4).unwrap()).unwrap();
    crate::state::Persisted {
        server: share4.server.clone(),
        token: share4.token.clone().unwrap(),
        ports: vec![3000],
        tunnel_id: Some(share4.tunnel_id.clone()),
        ..Default::default()
    }
    .save(&f4.root.state_file)
    .unwrap();
    let legacy_lock = files::lock(&f4.root.lock_file, false).unwrap().unwrap();
    f4.registry.adopt_runtime(&f4.root).unwrap();
    assert!(f4.registry.get(&share4.tunnel_id).unwrap().unwrap().legacy_unconfirmed);
    drop(legacy_lock);
    files::remove(&f4.root.state_file).unwrap();
    files::remove(&f4.root.dir.join("share.json")).unwrap();
    let res = Reservation::try_acquire(&f4.registry, &share4.tunnel_id).unwrap();
    let paths = res.prepare(&f4.root, true).unwrap();
    let rec = f4.registry.get(&share4.tunnel_id).unwrap().unwrap();
    assert!(rec.replaced && !rec.legacy_unconfirmed);
    let repaired = crate::state::Persisted::load_bounded(&paths.state_file).unwrap().unwrap();
    assert!(repaired.replaced, "removal prepare must never fabricate replaced=false");
    drop(res);

    // 6. Existing record created by released 1.1.0 (lacking `legacy_unconfirmed`
    //    and `confirmed_start_id`) whose live daemon (either 1.0 empty lock OR
    //    unclaimed 1.1.0 16-hex-byte lock) is still running gets classified as
    //    legacy_unconfirmed on discovery so subsequent runtime loss refuses
    //    resurrection; a positively claimed daemon stays confirmed.
    for lock_contents in ["", "0123456789abcdef"] {
        let f5 = Fixture::new();
        let share5 = f5.share();
        files::atomic(&f5.root.dir.join("share.json"), &serde_json::to_vec(&share5).unwrap()).unwrap();
        let state5 = crate::state::Persisted {
            server: share5.server.clone(),
            token: share5.token.clone().unwrap(),
            ports: vec![3000],
            tunnel_id: Some(share5.tunnel_id.clone()),
            ..Default::default()
        };
        state5.save(&f5.root.state_file).unwrap();
        // Write a 1.1.0-format record (replaced=false, no legacy_unconfirmed/confirmed_start_id).
        f5.registry.write(&share5, &f5.root).unwrap();
        let rec_path = f5.registry.path(&share5.tunnel_id).unwrap();
        let raw = std::fs::read_to_string(&rec_path).unwrap();
        assert!(!raw.contains("legacy_unconfirmed") && !raw.contains("confirmed_start_id"));
        let live_lock = files::lock(&f5.root.lock_file, false).unwrap().unwrap();
        if !lock_contents.is_empty() {
            std::fs::write(&f5.root.lock_file, lock_contents).unwrap();
        }
        // Discover from a different runtime root (e.g. XDG_RUNTIME_DIR changed)
        // to prove recorded runtime directories are still synchronized.
        let other_root = Paths::at(f5.root.dir.join("new-runtime-root"));
        crate::paths::ensure_private_dir(&other_root.dir).unwrap();
        f5.registry.adopt_runtime(&other_root).unwrap();
        let classified = f5.registry.get(&share5.tunnel_id).unwrap().unwrap();
        assert!(!classified.replaced && classified.legacy_unconfirmed, "lock={lock_contents:?}");
        drop(live_lock);
        files::remove(&f5.root.state_file).unwrap();
        let res = Reservation::try_acquire(&f5.registry, &share5.tunnel_id).unwrap();
        res.prepare(&other_root, false).unwrap();
        assert!(f5.registry.get(&share5.tunnel_id).unwrap().unwrap().replaced, "lock={lock_contents:?}");
        drop(res);

        // Positive confirmation via daemon_holds(..., Some(start_id)) keeps the
        // live daemon confirmed across discovery and preparation.
        let claimed_lock = files::lock(&f5.root.lock_file, false).unwrap().unwrap();
        std::fs::write(&f5.root.lock_file, "fedcba9876543210").unwrap();
        Registry::daemon_holds(&rec_path, &state5, Some("fedcba9876543210")).unwrap();
        f5.registry.adopt_runtime(&f5.root).unwrap();
        let claimed = f5.registry.get(&share5.tunnel_id).unwrap().unwrap();
        assert!(!claimed.replaced && !claimed.legacy_unconfirmed);
        assert_eq!(claimed.confirmed_start_id.as_deref(), Some("fedcba9876543210"));
        drop(claimed_lock);
    }

    // 7. First-time adoption of a live daemon whose state.json is already gone
    //    (token-bearing share.json only) stays legacy_unconfirmed too.
    let f6 = Fixture::new();
    let share6 = f6.share();
    files::atomic(&f6.root.dir.join("share.json"), &serde_json::to_vec(&share6).unwrap()).unwrap();
    let live_without_state = files::lock(&f6.root.lock_file, false).unwrap().unwrap();
    std::fs::write(&f6.root.lock_file, "0123456789abcdef").unwrap();
    f6.registry.adopt_runtime(&f6.root).unwrap();
    let adopted_no_state = f6.registry.get(&share6.tunnel_id).unwrap().unwrap();
    assert!(!adopted_no_state.replaced && adopted_no_state.legacy_unconfirmed);
    drop(live_without_state);
    let res = Reservation::try_acquire(&f6.registry, &share6.tunnel_id).unwrap();
    res.prepare(&f6.root, false).unwrap();
    assert!(f6.registry.get(&share6.tunnel_id).unwrap().unwrap().replaced);
}
