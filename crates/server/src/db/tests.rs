use super::*;

fn temp_db() -> (Db, std::path::PathBuf) {
    let path = std::env::temp_dir()
        .join("tunnel-db-tests")
        .join(format!("tunnel-test-{}.db", crate::tokens::random_tunnel_id()));
    let db = Db::open(&path).unwrap();
    // Clients belong to a user; tests share one member with generous quotas.
    db.conn
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO users (id, username, password_hash, role, limit_tunnels, limit_clients, created_at)
             VALUES ('utest', 'tester', 'x', 'member', 1000, 1000, 0)",
            [],
        )
        .unwrap();
    (db, path)
}

fn password_access(hash: &str) -> Access {
    Access { mode: AccessMode::Password, password_user: Some("ann".into()), password_hash: Some(hash.into()) }
}

async fn has_grant(db: &Db, session_id: &str, tunnel: &str) -> bool {
    let hash = crate::tokens::hash_token(session_id);
    let grants = db.session_grants(vec![hash.clone()]).await.unwrap();
    grants.get(&hash).is_some_and(|g| g.iter().any(|(t, _)| t == tunnel))
}

fn granted(r: Option<Redemption>) -> String {
    match r {
        Some(Redemption::Granted { session_id, .. }) => session_id,
        other => panic!("expected a grant, got {other:?}"),
    }
}

struct TestDir(std::path::PathBuf);

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn isolated_db() -> (Db, TestDir) {
    let dir = TestDir(std::env::temp_dir().join("tunnel-db-tests").join(crate::tokens::random_tunnel_id()));
    let db = Db::open(&dir.0.join("state.db")).unwrap();
    (db, dir)
}

async fn create_password_tunnel(db: &Db, id: &str) {
    db.create_tunnel(
        NewTunnel {
            id: id.into(),
            token_hash: format!("test-{id}"),
            label: None,
            name: None,
            metadata: None,
            max_ports: 8,
            host_header: HostHeaderMode::Rewrite,
            inject_ice: false,
            expires_at: now() + 86_400,
            access: password_access("h1"),
            client_id: None,
        },
        20,
    )
    .await
    .unwrap()
    .unwrap();
}

#[tokio::test]
async fn startup_seals_legacy_passwords_and_preserves_absent_passwords() {
    use crate::pepper::{PepperSet, Purpose};
    let dir = TestDir(std::env::temp_dir().join("tunnel-db-tests").join(crate::tokens::random_tunnel_id()));
    let path = dir.0.join("tunnel.db");
    let db = Db::open(&path).unwrap();
    let phc = crate::password::hash("legacy password".into()).await.unwrap();
    let raw = phc.clone();
    db.call(move |c| {
        c.execute(
            "INSERT INTO users (id, username, password_hash, role, created_at)
             VALUES ('legacy', 'legacy', ?1, 'member', 0), ('owner', 'owner', '!', 'owner', 0)",
            params![raw],
        )?;
        Ok(())
    })
    .await
    .unwrap();
    create_password_tunnel(&db, "legacytun").await;
    create_password_tunnel(&db, "linktunnel").await;
    db.update_tunnel("legacytun".into(), TunnelPatch { access: Some(password_access(&phc)), ..Default::default() })
        .await
        .unwrap();
    db.update_tunnel("linktunnel".into(), TunnelPatch { access: Some(Access::default()), ..Default::default() })
        .await
        .unwrap();
    let peppers = PepperSet::new("public conversion fixture", None);
    let keys = || (crate::seal::Keys::new("public conversion fixture"), None);
    let counts = crate::reseal::seal(&db, peppers.clone(), keys()).await.unwrap();
    assert_eq!(counts, crate::reseal::Counts { converted: 2, rewrapped: 0, ..Default::default() });
    for file in [&path, &path.with_extension("db-wal")] {
        match std::fs::read(file) {
            Ok(bytes) => assert!(!bytes.windows(phc.len()).any(|part| part == phc.as_bytes())),
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::NotFound),
        }
    }
    let user = db.credentials(None, Some("legacy".into())).await.unwrap().unwrap();
    let tunnel = db.get_tunnel("legacytun".into()).await.unwrap().unwrap();
    for (stored, purpose, id) in [
        (user.password_hash, Purpose::User, "legacy"),
        (tunnel.access.password_hash.unwrap(), Purpose::Tunnel, "legacytun"),
    ] {
        assert!(stored.starts_with(&format!("pw1:{}:", peppers.current.id())));
        assert_eq!(
            crate::password::verify_password(
                peppers.current.clone(),
                stored,
                purpose,
                id.into(),
                "legacy password".into()
            )
            .await,
            crate::password::Verdict::Match
        );
    }
    assert_eq!(db.credentials(None, Some("owner".into())).await.unwrap().unwrap().password_hash, "!");
    assert!(db.get_tunnel("linktunnel".into()).await.unwrap().unwrap().access.password_hash.is_none());
    assert_eq!(crate::reseal::seal(&db, peppers, keys()).await.unwrap(), crate::reseal::Counts::default());
}

#[tokio::test]
async fn sealing_cleans_deleted_legacy_passwords_even_without_conversions() {
    let dir = TestDir(std::env::temp_dir().join("tunnel-db-tests").join(crate::tokens::random_tunnel_id()));
    let path = dir.0.join("tunnel.db");
    let db = Db::open(&path).unwrap();
    let phc = crate::password::DUMMY_PHC;
    let writer = Connection::open(&path).unwrap();
    writer.execute_batch("PRAGMA secure_delete=OFF").unwrap();
    writer.execute("INSERT INTO users (id, username, password_hash, role, created_at) VALUES ('deleted', 'deleted', ?1, 'member', 0)", [phc]).unwrap();
    writer.execute("DELETE FROM users WHERE id = 'deleted'", []).unwrap();
    writer.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
    drop(writer);
    assert!(std::fs::read(&path).unwrap().windows(phc.len()).any(|bytes| bytes == phc.as_bytes()));
    let peppers = crate::pepper::PepperSet::new("public cleanup fixture", None);
    for _ in 0..2 {
        let keys = (crate::seal::Keys::new("public cleanup fixture"), None);
        assert_eq!(crate::reseal::seal(&db, peppers.clone(), keys).await.unwrap(), crate::reseal::Counts::default());
        for file in [&path, &path.with_extension("db-wal")] {
            match std::fs::read(file) {
                Ok(bytes) => assert!(!bytes.windows(phc.len()).any(|part| part == phc.as_bytes())),
                Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::NotFound),
            }
        }
    }
}

#[tokio::test]
async fn totp_only_rotation_checkpoints_and_removes_old_values() {
    use crate::pepper::PepperSet;
    use crate::seal::{Keys, totp_aad};
    let (db, dir) = isolated_db();
    let old = Keys::new("public old totp fixture");
    let sealed = old.seal(b"public totp fixture", &totp_aad("u1"));
    let before = sealed.clone();
    db.call(move |c| {
        c.execute(
            "INSERT INTO users (id, username, password_hash, role, created_at, totp_secret_sealed, totp_pending_sealed)
             VALUES ('u1', 'ann', '!', 'owner', 0, ?1, ?1)",
            [sealed],
        )?;
        c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
        Ok(())
    })
    .await
    .unwrap();
    let peppers = PepperSet::new("public current totp fixture", Some("public old totp fixture"));
    let counts =
        crate::reseal::seal(&db, peppers.clone(), (Keys::new("public current totp fixture"), Some(old))).await.unwrap();
    assert_eq!(counts, crate::reseal::Counts { converted: 0, rewrapped: 2, ..Default::default() });
    let path = dir.0.join("state.db");
    assert_eq!(std::fs::metadata(path.with_extension("db-wal")).unwrap().len(), 0);
    let bytes = std::fs::read(&path).unwrap();
    assert!(!bytes.windows(before.len()).any(|part| part == before.as_bytes()));
    let current = Keys::new("public current totp fixture");
    assert_eq!(crate::reseal::check(&path, &peppers, (&current, None)).unwrap(), crate::reseal::Counts::default());
}

#[tokio::test]
async fn sealing_refuses_a_busy_checkpoint() {
    let (db, dir) = isolated_db();
    db.call(|c| {
        c.execute(
            "INSERT INTO users (id, username, password_hash, role, created_at) VALUES ('u1', 'ann', ?1, 'owner', 0)",
            [crate::password::DUMMY_PHC],
        )?;
        c.busy_timeout(std::time::Duration::from_millis(1))?;
        Ok(())
    })
    .await
    .unwrap();
    let reader = Connection::open(dir.0.join("state.db")).unwrap();
    reader.execute_batch("BEGIN; SELECT * FROM users;").unwrap();
    let error = crate::reseal::seal(
        &db,
        crate::pepper::PepperSet::new("public checkpoint fixture", None),
        (crate::seal::Keys::new("public checkpoint fixture"), None),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(error.contains("checkpoint is busy"));
    reader.execute_batch("ROLLBACK").unwrap();
}

#[tokio::test]
async fn every_open_enables_secure_delete() {
    let (db, dir) = isolated_db();
    let second = Db::open(&dir.0.join("state.db")).unwrap();
    for db in [&db, &second] {
        let enabled: i32 =
            db.call(|c| Ok(c.pragma_query_value(None, "secure_delete", |row| row.get(0))?)).await.unwrap();
        assert_eq!(enabled, 1);
    }
}

#[tokio::test]
async fn invalid_phcs_are_refused_raw_and_under_either_password_key() {
    use crate::pepper::{PepperSet, Purpose};
    let peppers = PepperSet::new("public current phc fixture", Some("public previous phc fixture"));
    for (table, purpose) in [("users", Purpose::User), ("tunnels", Purpose::Tunnel)] {
        for invalid in [
            "$argon2id$fixture".to_string(),
            crate::password::DUMMY_PHC.replace("argon2id", "argon2i"),
            crate::password::DUMMY_PHC.replace("m=19456", "m=0"),
            crate::password::DUMMY_PHC.replace("v=19", "v=99"),
            crate::password::DUMMY_PHC.rsplit_once('$').unwrap().0.to_string() + "$AA",
        ] {
            for key in [None, Some(&peppers.current), peppers.previous.as_ref()] {
                let (db, dir) = isolated_db();
                let stored = key.map_or_else(|| invalid.clone(), |key| key.wrap(&invalid, purpose, "u1"));
                let value = stored.clone();
                if table == "tunnels" {
                    create_password_tunnel(&db, "u1").await;
                }
                db.call(move |c| {
                    if table == "users" {
                        c.execute("INSERT INTO users (id, username, password_hash, role, created_at) VALUES ('u1', 'ann', ?1, 'owner', 0)", [value])?;
                    } else {
                        c.execute("UPDATE tunnels SET password_hash = ?1 WHERE id = 'u1'", [value])?;
                    }
                    Ok(())
                }).await.unwrap();
                let keys = crate::seal::Keys::new("public current phc fixture");
                let error =
                    crate::reseal::check(&dir.0.join("state.db"), &peppers, (&keys, None)).unwrap_err().to_string();
                assert!(error.contains(&format!("{table} row u1")));
                assert!(error.contains("invalid Argon2id PHC"));
                assert!(!error.contains(&invalid));
                assert!(!error.contains(&stored));
                let error = crate::reseal::seal(&db, peppers.clone(), (keys, None)).await.unwrap_err().to_string();
                assert!(error.contains(&format!("{table} row u1")));
                assert!(error.contains("invalid Argon2id PHC"));
                let actual = db
                    .call(move |c| {
                        let query = format!("SELECT password_hash FROM {table} WHERE id = 'u1'");
                        Ok(c.query_row(&query, [], |row| row.get::<_, String>(0))?)
                    })
                    .await
                    .unwrap();
                assert_eq!(actual, stored);
                let synchronous: i32 =
                    db.call(|c| Ok(c.pragma_query_value(None, "synchronous", |row| row.get(0))?)).await.unwrap();
                assert_eq!(synchronous, 1);
            }
        }
    }
}

#[tokio::test]
async fn copied_login_provenance_keeps_longest_expiry_in_either_order() {
    let (db, _dir) = isolated_db();
    create_password_tunnel(&db, "sourceaaaa").await;
    create_password_tunnel(&db, "targetaaaa").await;
    let mut hashes = Vec::new();
    for ttl in [60, 3600] {
        let session = granted(db.login_grant("sourceaaaa".into(), "h1".into(), ttl, vec![]).await.unwrap());
        hashes.push(crate::tokens::hash_token(&session));
    }
    let expected = db.session_grants(vec![hashes[1].clone()]).await.unwrap()[&hashes[1]][0].1;
    for presented in [hashes.clone(), hashes.into_iter().rev().collect()] {
        let merged = granted(db.login_grant("targetaaaa".into(), "h1".into(), 7200, presented).await.unwrap());
        let hash = crate::tokens::hash_token(&merged);
        let provenance: i64 = db
            .call(move |c| {
                Ok(c.query_row(
                    "SELECT expires_at FROM gate_grant_logins WHERE session_hash = ?1 AND tunnel_id = 'sourceaaaa'",
                    params![hash],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap();
        assert_eq!(provenance, expected);
    }
}

#[tokio::test]
async fn unknown_or_damaged_password_seals_roll_back_the_whole_conversion() {
    use crate::pepper::{PepperSet, Purpose};
    for unknown_key in [false, true] {
        let (db, _dir) = isolated_db();
        let peppers = PepperSet::new("public current fixture", None);
        let other = PepperSet::new("public other fixture", None);
        let bad = if unknown_key {
            other.current.wrap(crate::password::DUMMY_PHC, Purpose::Tunnel, "badtunnel")
        } else {
            // A known key id does not excuse a value bound to another row.
            peppers.current.wrap(crate::password::DUMMY_PHC, Purpose::Tunnel, "otherrow")
        };
        db.call(|c| {
            c.execute(
                "INSERT INTO users (id, username, password_hash, role, created_at)
                VALUES ('legacy', 'legacy', ?1, 'member', 0)",
                [crate::password::DUMMY_PHC],
            )?;
            Ok(())
        })
        .await
        .unwrap();
        create_password_tunnel(&db, "badtunnel").await;
        db.update_tunnel("badtunnel".into(), TunnelPatch { access: Some(password_access(&bad)), ..Default::default() })
            .await
            .unwrap();
        let error = crate::reseal::seal(&db, peppers.clone(), (crate::seal::Keys::new("public current fixture"), None))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("tunnels row badtunnel"));
        assert!(error.contains(peppers.current.id()));
        assert!(error.contains(if unknown_key { other.current.id() } else { peppers.current.id() }));
        assert!(error.contains("the database was sealed with a different ui_secret"));
        assert!(!error.contains(&bad));
        assert_eq!(
            db.credentials(None, Some("legacy".into())).await.unwrap().unwrap().password_hash,
            crate::password::DUMMY_PHC,
            "earlier conversions must roll back"
        );
        assert_eq!(db.get_tunnel("badtunnel".into()).await.unwrap().unwrap().access.password_hash, Some(bad));
    }
}

#[tokio::test]
async fn omitted_password_preserves_transaction_hash_and_login_grants() {
    let (db, _dir) = isolated_db();
    let id = "preserveaa".to_string();
    create_password_tunnel(&db, &id).await;
    // A partial PATCH was prepared while h1 was current, then a different
    // PATCH rotated the password before the partial PATCH committed.
    let mut partial = password_access("h1");
    partial.password_user = Some("beth".into());
    let patch = TunnelPatch { access: Some(partial), keep_password_hash: true, ..Default::default() };
    db.update_tunnel(id.clone(), TunnelPatch { access: Some(password_access("h2")), ..Default::default() })
        .await
        .unwrap();
    let session = granted(db.login_grant(id.clone(), "h2".into(), 3600, vec![]).await.unwrap());
    let updated = db.update_tunnel(id.clone(), patch).await.unwrap().unwrap();
    assert_eq!(updated.row.access.password_hash.as_deref(), Some("h2"));
    assert_eq!(updated.row.access.password_user.as_deref(), Some("beth"));
    assert!(updated.access_changed);
    assert!(!updated.grants_changed, "username-only changes keep grants and gate epochs");
    assert!(has_grant(&db, &session, &id).await, "preserving the hash must not revoke logins");
    let unchanged = db
        .update_tunnel(
            id.clone(),
            TunnelPatch {
                access: Some(Access { password_hash: None, ..updated.row.access }),
                keep_password_hash: true,
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
    assert!(!unchanged.access_changed);
    assert!(has_grant(&db, &session, &id).await);
}

#[tokio::test]
async fn rotation_reseals_passwords_and_both_totp_columns() {
    use crate::pepper::{PepperSet, Purpose};
    use crate::seal::{Keys, totp_aad};
    let (db, _dir) = isolated_db();
    let peppers = PepperSet::new("public new rotation fixture", Some("public old rotation fixture"));
    let old = peppers.previous.as_ref().unwrap();
    let phc = crate::password::hash("rotation password".into()).await.unwrap();
    let user_hash = old.wrap(&phc, Purpose::User, "rotating");
    let old_totp = Keys::new("public old rotation fixture");
    let sealed = old_totp.seal(b"public totp fixture", &totp_aad("rotating"));
    db.call(move |c| {
        c.execute(
            "INSERT INTO users (id, username, password_hash, role, created_at,
            totp_secret_sealed, totp_pending_sealed) VALUES ('rotating', 'rotating', ?1, 'owner', 0, ?2, ?2)",
            params![user_hash, sealed],
        )?;
        Ok(())
    })
    .await
    .unwrap();
    create_password_tunnel(&db, "rotatetun").await;
    db.update_tunnel(
        "rotatetun".into(),
        TunnelPatch {
            access: Some(password_access(&old.wrap(&phc, Purpose::Tunnel, "rotatetun"))),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let counts =
        crate::reseal::seal(&db, peppers, (Keys::new("public new rotation fixture"), Some(old_totp))).await.unwrap();
    assert_eq!(counts, crate::reseal::Counts { converted: 0, rewrapped: 4, ..Default::default() });
    let current = PepperSet::new("public new rotation fixture", None);
    let user = db.credentials(None, Some("rotating".into())).await.unwrap().unwrap();
    let tunnel = db.get_tunnel("rotatetun".into()).await.unwrap().unwrap();
    for (stored, purpose, id) in [
        (user.password_hash, Purpose::User, "rotating"),
        (tunnel.access.password_hash.unwrap(), Purpose::Tunnel, "rotatetun"),
    ] {
        assert_eq!(
            crate::password::verify_password(
                current.current.clone(),
                stored,
                purpose,
                id.into(),
                "rotation password".into()
            )
            .await,
            crate::password::Verdict::Match
        );
    }
    let keys = Keys::new("public new rotation fixture");
    for sealed in [user.totp_sealed.unwrap(), user.totp_pending_sealed.unwrap()] {
        assert_eq!(keys.open(&sealed, &totp_aad("rotating")).as_deref(), Some(b"public totp fixture".as_slice()));
    }
    assert_eq!(crate::reseal::seal(&db, current, (keys, None)).await.unwrap(), crate::reseal::Counts::default());
}

#[tokio::test]
async fn omitted_password_cannot_restore_password_after_mode_change() {
    let (db, _dir) = isolated_db();
    let id = "modechange".to_string();
    create_password_tunnel(&db, &id).await;
    db.update_tunnel(id.clone(), TunnelPatch { access: Some(Access::default()), ..Default::default() }).await.unwrap();
    let error = db
        .update_tunnel(
            id.clone(),
            TunnelPatch {
                access: Some(password_access("h1")),
                keep_password_hash: true,
                label: Some("must roll back".into()),
                ..Default::default()
            },
        )
        .await
        .err()
        .expect("an omitted password cannot resurrect the earlier hash");
    assert!(error.is::<PasswordRequired>());
    let row = db.get_tunnel(id).await.unwrap().unwrap();
    assert_eq!(row.access, Access::default());
    assert!(row.label.is_none());
}

#[tokio::test]
async fn unreadable_totp_rolls_back_password_rotation() {
    use crate::pepper::{PepperSet, Purpose};
    let (db, _dir) = isolated_db();
    let peppers = PepperSet::new("public new fixture", Some("public previous fixture"));
    let stored = peppers.previous.as_ref().unwrap().wrap(crate::password::DUMMY_PHC, Purpose::User, "u1");
    let before = stored.clone();
    db.call(move |c| {
        c.execute(
            "INSERT INTO users (id, username, password_hash, role, created_at, totp_pending_sealed)
            VALUES ('u1', 'ann', ?1, 'owner', 0, 'invalid')",
            params![stored],
        )?;
        Ok(())
    })
    .await
    .unwrap();
    let error = crate::reseal::seal(
        &db,
        peppers,
        (crate::seal::Keys::new("public new fixture"), Some(crate::seal::Keys::new("public previous fixture"))),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(error.contains("users row u1"));
    assert!(error.contains("the database was sealed with a different ui_secret"));
    let user = db.credentials(None, Some("u1".into())).await.unwrap().unwrap();
    assert_eq!(user.password_hash, before);
    assert_eq!(user.totp_pending_sealed.as_deref(), Some("invalid"));
}

#[tokio::test]
async fn reusable_link_provenance_keeps_longest_redemption_and_copy() {
    let (db, _dir) = isolated_db();
    let id = "provenance".to_string();
    create_password_tunnel(&db, &id).await;
    db.create_access_link(NewAccessLink {
        id: "reusable".into(),
        tunnel_id: id.clone(),
        token_hash: "test-link".into(),
        single_use: false,
        label: None,
        owner_port: None,
        session_ttl_s: 60,
        expires_at: now() + 3600,
    })
    .await
    .unwrap();
    let short = granted(Some(
        db.redeem_access_link(id.clone(), "test-link".into(), vec![], None, String::new()).await.unwrap(),
    ));
    // Deterministically model a later redemption with a longer expiry.
    db.call(|c| {
        c.execute("UPDATE access_links SET session_ttl_s = 600 WHERE id = 'reusable'", [])?;
        Ok(())
    })
    .await
    .unwrap();
    let long = granted(Some(
        db.redeem_access_link(
            id.clone(),
            "test-link".into(),
            vec![crate::tokens::hash_token(&short)],
            None,
            String::new(),
        )
        .await
        .unwrap(),
    ));
    let long_hash = crate::tokens::hash_token(&long);
    let expected = db.session_grants(vec![long_hash.clone()]).await.unwrap()[&long_hash][0].1;
    let provenance: i64 = db
        .call(move |c| {
            Ok(c.query_row(
                "SELECT expires_at FROM gate_grant_links WHERE session_hash = ?1 AND link_id = 'reusable'",
                params![long_hash],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(provenance, expected, "re-redeeming must extend copied provenance");
    let mut merged = Vec::new();
    // Overlapping carried sessions must keep the maximum in either order.
    for sessions in [[&short, &long], [&long, &short]] {
        merged.push(granted(
            db.login_grant(id.clone(), "h1".into(), 7200, sessions.map(|s| crate::tokens::hash_token(s)).to_vec())
                .await
                .unwrap(),
        ));
    }
    db.update_tunnel(id.clone(), TunnelPatch { access: Some(password_access("h2")), ..Default::default() })
        .await
        .unwrap();
    for session in merged {
        let hash = crate::tokens::hash_token(&session);
        let expiry = db.session_grants(vec![hash.clone()]).await.unwrap()[&hash][0].1;
        assert_eq!(expiry, expected, "rotation must cap at the longest link provenance");
    }
}

#[tokio::test]
async fn password_change_revokes_only_login_grants() {
    let (db, path) = temp_db();
    let id = "t1aaaaaaaa".to_string();
    db.create_tunnel(
        NewTunnel {
            id: id.clone(),
            token_hash: "tok".into(),
            label: None,
            name: None,
            metadata: None,
            max_ports: 8,
            host_header: HostHeaderMode::Rewrite,
            inject_ice: false,
            expires_at: now() + 3600,
            access: password_access("h1"),
            client_id: None,
        },
        20,
    )
    .await
    .unwrap();
    db.create_access_link(NewAccessLink {
        id: "al1".into(),
        tunnel_id: id.clone(),
        token_hash: "link".into(),
        single_use: false,
        label: None,
        owner_port: None,
        session_ttl_s: 3600,
        expires_at: now() + 600,
    })
    .await
    .unwrap();

    // Link session; then a login that carries it (both provenances); then a login-only session.
    let s_link =
        granted(Some(db.redeem_access_link(id.clone(), "link".into(), vec![], None, String::new()).await.unwrap()));
    let s_both =
        granted(db.login_grant(id.clone(), "h1".into(), 3600, vec![crate::tokens::hash_token(&s_link)]).await.unwrap());
    let s_login = granted(db.login_grant(id.clone(), "h1".into(), 3600, vec![]).await.unwrap());
    assert!(db.login_grant(id.clone(), "wrong".into(), 3600, vec![]).await.unwrap().is_none());
    for s in [&s_link, &s_both, &s_login] {
        assert!(has_grant(&db, s, &id).await);
    }

    // New password: the login-only session is out; link-backed ones stay; the old hash no longer logs in.
    db.update_tunnel(id.clone(), TunnelPatch { access: Some(password_access("h2")), ..Default::default() })
        .await
        .unwrap();
    assert!(!has_grant(&db, &s_login, &id).await);
    assert!(has_grant(&db, &s_both, &id).await);
    assert!(has_grant(&db, &s_link, &id).await);
    assert!(db.login_grant(id.clone(), "h1".into(), 3600, vec![]).await.unwrap().is_none());

    // Same password again changes nothing; leaving password mode revokes new logins and blocks more.
    let s_login2 = granted(db.login_grant(id.clone(), "h2".into(), 3600, vec![]).await.unwrap());
    db.update_tunnel(id.clone(), TunnelPatch { access: Some(password_access("h2")), ..Default::default() })
        .await
        .unwrap();
    assert!(has_grant(&db, &s_login2, &id).await);
    db.update_tunnel(id.clone(), TunnelPatch { access: Some(Access::default()), ..Default::default() }).await.unwrap();
    assert!(!has_grant(&db, &s_login2, &id).await);
    assert!(has_grant(&db, &s_link, &id).await);
    assert!(db.login_grant(id.clone(), "h2".into(), 3600, vec![]).await.unwrap().is_none());
    let row = db.get_tunnel(id.clone()).await.unwrap().unwrap();
    assert_eq!(row.access, Access::default());

    drop(db);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

#[tokio::test]
async fn client_enrollment_and_delete() {
    let (db, path) = temp_db();
    assert!(
        db.create_client("c1".into(), "laptop".into(), "utest".into(), "code".into(), now() + 900, None)
            .await
            .unwrap()
            .is_ok()
    );
    assert!(
        db.create_client("c2".into(), "laptop".into(), "utest".into(), "code2".into(), now() + 900, None)
            .await
            .unwrap()
            .is_err()
    );
    assert!(
        db.create_client("c3".into(), "old".into(), "utest".into(), "stale".into(), now() - 1, None)
            .await
            .unwrap()
            .is_ok()
    );

    assert!(db.enroll_client("wrong".into(), "t".into()).await.unwrap().is_none());
    assert!(db.enroll_client("stale".into(), "t".into()).await.unwrap().is_none(), "expired code");
    assert_eq!(db.enroll_client("code".into(), "tok".into()).await.unwrap().as_deref(), Some("laptop"));
    assert!(db.enroll_client("code".into(), "tok2".into()).await.unwrap().is_none(), "single use");
    assert_eq!(db.client_by_token_hash("tok".into()).await.unwrap().map(|c| c.id).as_deref(), Some("c1"));

    let mk = |id: &str, client: Option<&str>| NewTunnel {
        id: id.into(),
        token_hash: format!("tt-{id}"),
        label: None,
        name: None,
        metadata: None,
        max_ports: 8,
        host_header: HostHeaderMode::Rewrite,
        inject_ice: false,
        expires_at: now() + 3600,
        access: Access::default(),
        client_id: client.map(str::to_string),
    };
    db.create_tunnel(mk("own1aaaaaa", Some("c1")), 20).await.unwrap();
    db.create_tunnel(mk("adm1aaaaaa", None), 20).await.unwrap();
    assert_eq!(db.list_tunnels_page(Some("c1".into()), None, None, 500).await.unwrap().len(), 1);
    let listed = db.list_clients().await.unwrap();
    let laptop = listed.iter().find(|c| c.name == "laptop").unwrap();
    assert!(laptop.enrolled && laptop.tunnels == 1);
    assert!(!listed.iter().find(|c| c.name == "old").unwrap().enrolled);

    assert_eq!(db.delete_client("laptop".into()).await.unwrap(), Some(vec!["own1aaaaaa".to_string()]));
    assert!(db.client_by_token_hash("tok".into()).await.unwrap().is_none());
    assert!(db.get_tunnel("own1aaaaaa".into()).await.unwrap().unwrap().is_expired());
    assert!(!db.get_tunnel("adm1aaaaaa".into()).await.unwrap().unwrap().is_expired());
    assert_eq!(db.expired_tunnel_ids().await.unwrap(), vec!["own1aaaaaa".to_string()]);
    assert!(db.delete_client("laptop".into()).await.unwrap().is_none());

    drop(db);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

#[tokio::test]
async fn password_change_caps_merged_grant_at_link_expiry() {
    let (db, path) = temp_db();
    let id = "t2aaaaaaaa".to_string();
    db.create_tunnel(
        NewTunnel {
            id: id.clone(),
            token_hash: "tok2".into(),
            label: None,
            name: None,
            metadata: None,
            max_ports: 8,
            host_header: HostHeaderMode::Rewrite,
            inject_ice: false,
            expires_at: now() + 86_400,
            access: password_access("h1"),
            client_id: None,
        },
        20,
    )
    .await
    .unwrap()
    .unwrap();
    db.create_access_link(NewAccessLink {
        id: "short".into(),
        tunnel_id: id.clone(),
        token_hash: "shortlink".into(),
        single_use: false,
        label: None,
        owner_port: None,
        session_ttl_s: 60,
        expires_at: now() + 600,
    })
    .await
    .unwrap();
    let s_link = granted(Some(
        db.redeem_access_link(id.clone(), "shortlink".into(), vec![], None, String::new()).await.unwrap(),
    ));
    let merged =
        granted(db.login_grant(id.clone(), "h1".into(), 7200, vec![crate::tokens::hash_token(&s_link)]).await.unwrap());
    let hash = crate::tokens::hash_token(&merged);
    let before = db.session_grants(vec![hash.clone()]).await.unwrap()[&hash][0].1;
    assert!(before > now() + 3600, "merged grant carries the login's expiry");

    db.update_tunnel(id.clone(), TunnelPatch { access: Some(password_access("h2")), ..Default::default() })
        .await
        .unwrap();
    let after = db.session_grants(vec![hash.clone()]).await.unwrap()[&hash][0].1;
    assert!(after <= now() + 60, "capped at the link's own expiry, got {}", after - now());

    drop(db);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

#[tokio::test]
async fn tunnel_for_deleted_client_is_not_created() {
    let (db, path) = temp_db();
    let t = |id: &str, client: &str| NewTunnel {
        id: id.into(),
        token_hash: format!("h-{id}"),
        label: None,
        name: None,
        metadata: None,
        max_ports: 8,
        host_header: HostHeaderMode::Rewrite,
        inject_ice: false,
        expires_at: now() + 600,
        access: Access::default(),
        client_id: Some(client.into()),
    };
    assert!(db.create_tunnel(t("gone1aaaaa", "no-such-client"), 20).await.unwrap().is_none());
    db.create_client("cx".into(), "x".into(), "utest".into(), "c".into(), now() + 60, None).await.unwrap().unwrap();
    assert!(db.create_tunnel(t("live1aaaaa", "cx"), 20).await.unwrap().is_some());
    db.delete_client("x".into()).await.unwrap();
    assert!(db.create_tunnel(t("late1aaaaa", "cx"), 20).await.unwrap().is_none());
    let indexes: i64 = db
        .call(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name IN ('tunnels_expires_at', 'tunnels_client')",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(indexes, 2);
    drop(db);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

#[tokio::test]
async fn service_quota_counts_live_tunnels_and_delete_expires_them() {
    let (db, path) = temp_db();
    db.call(|c| {
        c.execute(
            "INSERT INTO services (id, name, token_hash, max_tunnels, created_at) VALUES ('sv1', 'wssp', 'svc-hash', 2, 0)",
            [],
        )?;
        Ok(())
    }).await.unwrap();
    assert_eq!(
        crate::services::by_token_hash(&db, "svc-hash".into()).await.unwrap(),
        Some(("sv1".into(), "wssp".into()))
    );
    // The client default (1 here) does not apply to services.
    db.create_tunnel(new_tunnel("aaaaaaaaaa", Some("sv1"), now() + 600), 1).await.unwrap().unwrap();
    db.create_tunnel(new_tunnel("bbbbbbbbbb", Some("sv1"), now() - 1), 1).await.unwrap().unwrap();
    db.create_tunnel(new_tunnel("cccccccccc", Some("sv1"), now() + 600), 1).await.unwrap().unwrap();
    let over = db.create_tunnel(new_tunnel("dddddddddd", Some("sv1"), now() + 600), 1).await;
    assert!(over.unwrap_err().is::<TunnelQuotaExceeded>());
    assert!(crate::services::set_quota(&db, "wssp", Some(3)).await.is_ok());
    db.create_tunnel(new_tunnel("dddddddddd", Some("sv1"), now() + 600), 1).await.unwrap().unwrap();
    let listed = crate::services::list(&db, None, None).await.unwrap();
    assert_eq!((listed[0].max_tunnels, listed[0].tunnels), (Some(3), 3));

    let mut ended = crate::services::delete_record(&db, crate::services::ServiceTarget::Name("wssp".into()), None)
        .await
        .unwrap()
        .unwrap();
    ended.sort();
    assert_eq!(ended, ["aaaaaaaaaa", "bbbbbbbbbb", "cccccccccc", "dddddddddd"]);
    assert!(db.get_tunnel("aaaaaaaaaa".into()).await.unwrap().unwrap().is_expired());
    assert!(crate::services::by_token_hash(&db, "svc-hash".into()).await.unwrap().is_none());
    assert!(db.create_tunnel(new_tunnel("eeeeeeeeee", Some("sv1"), now() + 600), 1).await.unwrap().is_none());
    assert!(
        crate::services::delete_record(&db, crate::services::ServiceTarget::Name("wssp".into()), None)
            .await
            .unwrap()
            .is_none()
    );
    drop(db);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

#[tokio::test]
async fn public_and_lifetime_rules_use_the_owners_current_permissions() {
    let (db, path) = temp_db();
    db.create_client("c1".into(), "laptop".into(), "utest".into(), "code".into(), now() + 900, None)
        .await
        .unwrap()
        .unwrap();
    let defaults =
        crate::limits::Defaults::new(&crate::config::Limits { member_max_tunnel_ttl_s: 3600, ..Default::default() });
    let policy = Policy { allow_all_public: false, defaults };
    let public = Access { mode: AccessMode::Public, password_user: None, password_hash: None };
    let mut t = new_tunnel("aaaaaaaaaa", Some("c1"), now() + 600);
    t.access = public.clone();
    let refused = db.create_tunnel_with(t, 20, policy).await;
    assert!(refused.err().unwrap().is::<PublicNotAllowed>(), "a member without can_public");
    let long = db.create_tunnel_with(new_tunnel("bbbbbbbbbb", Some("c1"), now() + 7200), 20, policy).await;
    assert!(long.err().unwrap().is::<TtlTooLong>());
    db.create_tunnel_with(new_tunnel("aaaaaaaaaa", Some("c1"), now() + 600), 20, policy).await.unwrap().unwrap();
    let patch = |access: Access| TunnelPatch {
        label: Some("changed".into()),
        access: Some(access),
        owner_policy: Some(("c1".into(), policy)),
        ..TunnelPatch::default()
    };
    let refused = db.update_tunnel("aaaaaaaaaa".into(), patch(public.clone())).await;
    assert!(refused.err().unwrap().is::<PublicNotAllowed>());
    let row = db.get_tunnel("aaaaaaaaaa".into()).await.unwrap().unwrap();
    assert_eq!((row.access.mode, row.label), (AccessMode::Link, None), "nothing of a refused patch is applied");
    let extend = TunnelPatch {
        expires_at: Some(now() + 7200),
        owner_policy: Some(("c1".into(), policy)),
        ..TunnelPatch::default()
    };
    assert!(db.update_tunnel("aaaaaaaaaa".into(), extend).await.err().unwrap().is::<TtlTooLong>());
    // Permission granted meanwhile: the same patch now passes.
    db.call(|c| {
        c.execute("UPDATE users SET can_public = 1 WHERE id = 'utest'", [])?;
        Ok(())
    })
    .await
    .unwrap();
    let switched = db.update_tunnel("aaaaaaaaaa".into(), patch(public.clone())).await.unwrap().unwrap();
    assert_eq!(switched.row.access.mode, AccessMode::Public);
    // Revoked again: an already public tunnel stays editable.
    db.call(|c| {
        c.execute("UPDATE users SET can_public = 0 WHERE id = 'utest'", [])?;
        Ok(())
    })
    .await
    .unwrap();
    let kept = db.update_tunnel("aaaaaaaaaa".into(), patch(public)).await.unwrap().unwrap();
    assert_eq!(kept.row.access.mode, AccessMode::Public);
    drop(db);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

#[tokio::test]
async fn tunnel_token_rotates_only_while_unexpired() {
    let (db, path) = temp_db();
    db.create_tunnel(new_tunnel("aaaaaaaaaa", None, now() + 600), 1).await.unwrap().unwrap();
    db.create_tunnel(new_tunnel("bbbbbbbbbb", None, now() - 1), 1).await.unwrap().unwrap();
    assert!(db.rotate_tunnel_token("aaaaaaaaaa".into(), "new-hash".into()).await.unwrap());
    assert_eq!(db.tunnel_token_state("aaaaaaaaaa".into()).await.unwrap().unwrap().0, "new-hash");
    assert!(db.find_tunnel_by_token_hash("hash-aaaaaaaaaa".into()).await.unwrap().is_none());
    assert!(!db.rotate_tunnel_token("bbbbbbbbbb".into(), "x".into()).await.unwrap());
    assert!(!db.rotate_tunnel_token("zzzzzzzzzz".into(), "y".into()).await.unwrap());
    drop(db);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

fn new_tunnel(id: &str, client_id: Option<&str>, expires_at: i64) -> NewTunnel {
    NewTunnel {
        id: id.into(),
        token_hash: format!("hash-{id}"),
        label: None,
        name: None,
        metadata: None,
        max_ports: 8,
        host_header: HostHeaderMode::Rewrite,
        inject_ice: false,
        expires_at,
        access: Access::default(),
        client_id: client_id.map(str::to_string),
    }
}

#[tokio::test]
async fn tunnel_quota_boundary_expiry_deletion_and_admin_exemption() {
    let (db, path) = temp_db();
    db.create_client("client".into(), "client".into(), "utest".into(), "code".into(), now() + 600, None)
        .await
        .unwrap()
        .unwrap();
    let denied = db.create_tunnel(new_tunnel("zero", Some("client"), now() + 600), 0).await.unwrap_err();
    assert!(denied.is::<TunnelQuotaExceeded>());
    db.create_tunnel(new_tunnel("expired", Some("client"), now()), 1).await.unwrap().unwrap();
    db.create_tunnel(new_tunnel("live", Some("client"), now() + 600), 1).await.unwrap().unwrap();
    let denied = db.create_tunnel(new_tunnel("denied", Some("client"), now() + 600), 1).await.unwrap_err();
    assert!(denied.is::<TunnelQuotaExceeded>());
    assert!(db.get_tunnel("denied".into()).await.unwrap().is_none());
    db.create_tunnel(new_tunnel("admin1", None, now() + 600), 0).await.unwrap().unwrap();
    db.create_tunnel(new_tunnel("admin2", None, now() + 600), 0).await.unwrap().unwrap();
    db.delete_tunnel("live".into()).await.unwrap();
    db.create_tunnel(new_tunnel("replacement", Some("client"), now() + 600), 1).await.unwrap().unwrap();
    drop(db);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

#[tokio::test]
async fn concurrent_connections_cannot_exceed_tunnel_quota() {
    let (db, path) = temp_db();
    db.create_client("client".into(), "client".into(), "utest".into(), "code".into(), now() + 600, None)
        .await
        .unwrap()
        .unwrap();
    let other = Db::open(&path).unwrap();
    let mut pending = Vec::new();
    for i in 0..12 {
        let conn = if i % 2 == 0 { db.clone() } else { other.clone() };
        pending.push(tokio::spawn(async move {
            conn.create_tunnel(new_tunnel(&format!("concurrent-{i}"), Some("client"), now() + 600), 3).await
        }));
    }
    let mut inserted = 0;
    for task in pending {
        match task.await.unwrap() {
            Ok(Some(_)) => inserted += 1,
            Err(e) => assert!(e.is::<TunnelQuotaExceeded>()),
            Ok(None) => panic!("client still exists"),
        }
    }
    assert_eq!(inserted, 3);
    assert_eq!(db.list_tunnels_page(Some("client".into()), None, None, 500).await.unwrap().len(), 3);
    drop(other);
    drop(db);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

#[test]
fn fresh_schema_is_versioned_and_reopens() {
    let (db, path) = temp_db();
    {
        let conn = db.conn.lock().unwrap();
        let version: i32 = conn.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        check_schema(&conn, SCHEMA_VERSION).unwrap();
        for table in ["gate_grant_links", "gate_grant_logins"] {
            let required: bool = conn
                .query_row(
                    &format!("SELECT [notnull] FROM pragma_table_info('{table}') WHERE name = 'expires_at'"),
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(required);
        }
        conn.execute("INSERT INTO clients (id, name, created_at, user_id) VALUES ('c1', 'saved', 1, 'utest')", [])
            .unwrap();
    }
    drop(db);
    let reopened = Db::open(&path).unwrap();
    assert_eq!(
        reopened.conn.lock().unwrap().query_row("SELECT name FROM clients", [], |r| r.get::<_, String>(0)).unwrap(),
        "saved"
    );
    drop(reopened);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

#[test]
fn concurrent_first_opens_of_a_new_file_all_succeed() {
    let dir = std::env::temp_dir().join("tunnel-db-tests");
    std::fs::create_dir_all(&dir).unwrap();
    for _ in 0..20 {
        let path = dir.join(format!("first-open-{}.db", crate::tokens::random_tunnel_id()));
        let start = Arc::new(std::sync::Barrier::new(8));
        let opens: Vec<_> = (0..8)
            .map(|_| {
                let (path, start) = (path.clone(), start.clone());
                std::thread::spawn(move || {
                    start.wait();
                    Db::open(&path).map(drop).map_err(|e| format!("{e:#}"))
                })
            })
            .collect();
        for open in opens {
            open.join().unwrap().unwrap();
        }
        let c = Connection::open(&path).unwrap();
        assert_eq!(c.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0)).unwrap(), SCHEMA_VERSION);
        drop(c);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }
}

#[test]
fn refuses_a_database_with_another_schema_version_and_adds_nothing() {
    let path = std::env::temp_dir()
        .join("tunnel-db-tests")
        .join(format!("other-version-{}.db", crate::tokens::random_tunnel_id()));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    Connection::open(&path).unwrap().execute_batch("CREATE TABLE tunnels (id TEXT PRIMARY KEY)").unwrap();
    let schema = |c: &Connection| -> Vec<String> {
        let mut q = c.prepare("SELECT name FROM sqlite_schema ORDER BY name").unwrap();
        q.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
    };
    let before = schema(&Connection::open(&path).unwrap());
    for version in [0, 1, SCHEMA_VERSION + 1] {
        Connection::open(&path).unwrap().pragma_update(None, "user_version", version).unwrap();
        let err = Db::open(&path).err().expect("refused").to_string();
        assert_eq!(
            err,
            format!("unsupported database schema version {version}; this build needs schema version {SCHEMA_VERSION}")
        );
        let c = Connection::open(&path).unwrap();
        assert_eq!(schema(&c), before, "a refused database gains nothing");
        assert_eq!(c.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0)).unwrap(), version);
    }
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

/// Runs `name` (a test in this module) alone in a child test process, so the
/// umask it sets never reaches other tests, even when it panics.
fn in_child_process(name: &str) -> bool {
    const CHILD: &str = "TUNNEL_DB_TEST_CHILD";
    if std::env::var_os(CHILD).is_some() {
        return false;
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &format!("db::tests::{name}"), "--test-threads=1", "--nocapture"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("test result: ok. 1 passed"),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    true
}

fn sidecar(path: &std::path::Path, suffix: &str) -> std::path::PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    std::path::PathBuf::from(s)
}

fn file_mode(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn database_files_are_private_under_a_permissive_umask() {
    use std::os::unix::fs::PermissionsExt;
    unsafe extern "C" {
        fn umask(mask: u32) -> u32;
    }
    if in_child_process("database_files_are_private_under_a_permissive_umask") {
        return;
    }
    // SAFETY: only swaps this child process's file-creation mask.
    unsafe { umask(0o022) };

    // A fresh data dir: the first open creates the database and its WAL files.
    let dir = TestDir(std::env::temp_dir().join("tunnel-db-tests").join(crate::tokens::random_tunnel_id()));
    let path = dir.0.join("tunnel.db");
    let db = Db::open(&path).unwrap();
    db.conn
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO users (id, username, password_hash, role, created_at) VALUES ('u', 'u', 'x', 'member', 0)",
            [],
        )
        .unwrap();
    let files = [path.clone(), sidecar(&path, "-wal"), sidecar(&path, "-shm")];
    for p in &files {
        assert_eq!(file_mode(p), 0o600, "{}", p.display());
    }

    // Files an older build left looser are tightened on the next open.
    for p in &files {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let again = Db::open(&path).unwrap();
    for p in &files {
        assert_eq!(file_mode(p), 0o600, "{}", p.display());
    }
    // The first connection still works next to the second.
    assert_eq!(
        db.conn.lock().unwrap().query_row("SELECT COUNT(*) FROM users", [], |r| r.get::<_, i64>(0)).unwrap(),
        again.conn.lock().unwrap().query_row("SELECT COUNT(*) FROM users", [], |r| r.get::<_, i64>(0)).unwrap()
    );
}

#[test]
fn refuses_uri_paths_before_creating_anything() {
    let name = std::path::Path::new("file:tunnel-uri-test/x.db?mode=rwc");
    let err = Db::open(name).err().expect("a URI path must be refused");
    assert_eq!(err.to_string(), format!("database path {} must not be a SQLite URI", name.display()));
    assert!(!std::path::Path::new("file:tunnel-uri-test").exists());
    assert!(!std::path::Path::new("tunnel-uri-test").exists());
}

/// Root CLI commands open the database in a directory the service account
/// owns: a symlink planted there is never followed to change a mode, and a
/// database that is a symlink (existing or dangling target) is refused.
#[test]
fn preparing_never_changes_modes_through_symlinks() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = TestDir(std::env::temp_dir().join("tunnel-db-tests").join(crate::tokens::random_tunnel_id()));
    std::fs::create_dir_all(&dir.0).unwrap();
    let outside: Vec<_> = (0..3).map(|i| dir.0.join(format!("outside-{i}"))).collect();
    for p in &outside {
        std::fs::write(p, b"not a database").unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let db = dir.0.join("tunnel.db");
    std::fs::write(&db, b"").unwrap();
    symlink(&outside[0], sidecar(&db, "-wal")).unwrap();
    symlink(&outside[1], sidecar(&db, "-shm")).unwrap();
    make_private(&db).unwrap();
    assert_eq!(file_mode(&db), 0o600);

    let link = dir.0.join("link.db");
    symlink(&outside[2], &link).unwrap();
    let dangling = dir.0.join("dangling.db");
    symlink(dir.0.join("missing.db"), &dangling).unwrap();
    for p in [&link, &dangling] {
        let err = Db::open(p).err().expect("a symlinked database must be refused");
        assert!(
            err.to_string().ends_with(&format!("{} must not be a symlink", p.file_name().unwrap().display())),
            "{err}"
        );
    }
    assert!(!dir.0.join("missing.db").exists());
    // A database swapped for a symlink after preparing it is refused by SQLite itself.
    let swapped = dir.0.join("swapped.db");
    std::fs::write(&swapped, b"").unwrap();
    make_private(&swapped).unwrap();
    std::fs::remove_file(&swapped).unwrap();
    symlink(&outside[2], &swapped).unwrap();
    assert!(open_nofollow(&swapped).is_err());
    for p in &outside {
        assert_eq!(file_mode(p), 0o644, "{}", p.display());
        assert_eq!(std::fs::read(p).unwrap(), b"not a database");
    }

    // A symlinked directory above the database still works.
    std::fs::create_dir(dir.0.join("real")).unwrap();
    symlink(dir.0.join("real"), dir.0.join("alias")).unwrap();
    drop(Db::open(&dir.0.join("alias").join("tunnel.db")).unwrap());
    assert_eq!(file_mode(&dir.0.join("real").join("tunnel.db")), 0o600);
}

/// Preparing an open database must not drop this process's POSIX locks on it
/// (closing a descriptor of the file would): another process still sees the
/// write lock, for a WAL database (held on `-shm`) and a rollback-journal one
/// (held on the database file itself).
#[test]
fn preparing_an_open_database_keeps_its_locks() {
    use std::os::unix::fs::PermissionsExt;
    const PROBE: &str = "TUNNEL_DB_LOCK_PROBE";
    if let Some(paths) = std::env::var_os(PROBE) {
        for path in std::env::split_paths(&paths) {
            let c = rusqlite::Connection::open(&path).unwrap();
            c.busy_timeout(std::time::Duration::ZERO).unwrap();
            let err = c.execute_batch("BEGIN IMMEDIATE").unwrap_err();
            assert_eq!(err.sqlite_error_code(), Some(rusqlite::ErrorCode::DatabaseBusy), "{}: {err}", path.display());
        }
        return;
    }
    let (db, dir) = isolated_db();
    let wal = dir.0.join("state.db");
    let journal = dir.0.join("journal.db");
    let plain = rusqlite::Connection::open(&journal).unwrap();
    plain.execute_batch("CREATE TABLE t (x)").unwrap();
    db.conn.lock().unwrap().execute_batch("BEGIN IMMEDIATE").unwrap();
    plain.execute_batch("BEGIN IMMEDIATE").unwrap();
    for p in [&wal, &journal] {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
        make_private(p).unwrap();
        assert_eq!(file_mode(p), 0o600);
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "db::tests::preparing_an_open_database_keeps_its_locks", "--test-threads=1"])
        .env(PROBE, std::env::join_paths([&wal, &journal]).unwrap())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("test result: ok. 1 passed"),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    db.conn.lock().unwrap().execute_batch("ROLLBACK").unwrap();
    plain.execute_batch("ROLLBACK").unwrap();
}

#[test]
fn the_recovery_mail_cooldown_column_is_a_live_additive_upgrade() {
    let path = std::env::temp_dir()
        .join("tunnel-db-tests")
        .join(format!("recovery-mail-{}.db", crate::tokens::random_tunnel_id()));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    drop(Db::open(&path).unwrap());
    // As the first mail build left it: no `users.recovery_mail_at`.
    {
        let c = Connection::open(&path).unwrap();
        c.execute_batch("ALTER TABLE users DROP COLUMN recovery_mail_at;").unwrap();
    }
    let err = format!("{:#}", Db::open(&path).err().expect("refused"));
    assert!(err.contains("schema differs from this build's (users)"), "{err}");
    // The upgrade is one added column.
    {
        let c = Connection::open(&path).unwrap();
        c.execute_batch("ALTER TABLE users ADD COLUMN recovery_mail_at INTEGER;").unwrap();
    }
    drop(Db::open(&path).unwrap());
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

#[test]
fn refuses_a_database_whose_schema_differs_from_this_builds() {
    let path = std::env::temp_dir()
        .join("tunnel-db-tests")
        .join(format!("other-schema-{}.db", crate::tokens::random_tunnel_id()));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    drop(Db::open(&path).unwrap());
    // As a build before the sign-in reset links left it: same version, no `invites.user_id`.
    {
        let c = Connection::open(&path).unwrap();
        c.execute_batch("DROP INDEX invites_user; ALTER TABLE invites DROP COLUMN email;").unwrap();
    }
    let err = format!("{:#}", Db::open(&path).err().expect("refused"));
    assert!(err.contains("schema differs from this build's (invites, invites_user)"), "{err}");
    // Comments and layout do not count: a column added later reads the same.
    {
        let c = Connection::open(&path).unwrap();
        c.execute_batch("ALTER TABLE invites ADD COLUMN email TEXT; CREATE INDEX invites_user ON invites(user_id);")
            .unwrap();
    }
    drop(Db::open(&path).unwrap());
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

#[tokio::test]
async fn recovery_codes_convert_without_the_codes_rotate_and_stay_single_use() {
    use crate::pepper::{PepperSet, Purpose};
    use crate::reseal::Counts;
    use crate::seal::Keys;
    let (db, dir) = isolated_db();
    let path = dir.0.join("state.db");
    let hash = |code: &str| crate::tokens::hash_token(code);
    // Legacy rows as older versions stored them: plain `hex(SHA-256(code))`.
    let legacy = [hash("aaaaabbbbb"), hash("cccccddddd"), hash("eeeeefffff")];
    let rows = legacy.clone();
    db.call(move |c| {
        c.execute(
            "INSERT INTO users (id, username, password_hash, role, created_at) VALUES ('u1', 'ann', '!', 'owner', 0)",
            [],
        )?;
        c.execute("INSERT INTO recovery_codes (user_id, code_hash, used_at) VALUES ('u1', ?1, 5)", [&rows[0]])?;
        for row in &rows[1..] {
            c.execute("INSERT INTO recovery_codes (user_id, code_hash) VALUES ('u1', ?1)", [row])?;
        }
        Ok(())
    })
    .await
    .unwrap();
    let old = PepperSet::new("public old recovery fixture", None);
    let old_keys = || (Keys::new("public old recovery fixture"), None);
    assert_eq!(
        crate::reseal::check(&path, &old, (&old_keys().0, None)).unwrap(),
        Counts { codes: 3, codes_converted: 3, ..Default::default() }
    );

    // Conversion seals the stored hashes; the plain hashes leave the files.
    let counts = crate::reseal::seal(&db, old.clone(), old_keys()).await.unwrap();
    assert_eq!(counts, Counts { codes: 3, codes_converted: 3, ..Default::default() });
    for file in [&path, &path.with_extension("db-wal")] {
        match std::fs::read(file) {
            Ok(bytes) => {
                for h in &legacy {
                    assert!(!bytes.windows(h.len()).any(|part| part == h.as_bytes()), "plain hash left in {file:?}");
                }
            }
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::NotFound),
        }
    }
    let stored: Vec<(String, Option<i64>)> = db
        .call(|c| {
            Ok(c.prepare("SELECT code_hash, used_at FROM recovery_codes ORDER BY rowid")?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<_, _>>()?)
        })
        .await
        .unwrap();
    for (value, _) in &stored {
        assert!(value.starts_with(&format!("rc1:{}:", old.current.id())), "{value}");
    }
    assert_eq!(stored[0].1, Some(5), "a used code stays used");
    assert_eq!(old.current.unwrap(&stored[1].0, Purpose::Recovery, "u1").as_deref(), Some(legacy[1].as_str()));
    assert_eq!(
        crate::reseal::seal(&db, old.clone(), old_keys()).await.unwrap(),
        Counts { codes: 3, ..Default::default() }
    );

    // Verify after conversion; single use; a used or unknown code is refused.
    let pepper = old.current.clone();
    assert!(!db.use_recovery_code("u1".into(), hash("aaaaabbbbb"), pepper.clone()).await.unwrap(), "used before");
    assert!(!db.use_recovery_code("u1".into(), hash("zzzzzzzzzz"), pepper.clone()).await.unwrap());
    assert!(!db.use_recovery_code("u2".into(), hash("cccccddddd"), pepper.clone()).await.unwrap(), "other user");
    assert!(db.use_recovery_code("u1".into(), hash("cccccddddd"), pepper.clone()).await.unwrap());
    assert!(!db.use_recovery_code("u1".into(), hash("cccccddddd"), pepper.clone()).await.unwrap(), "single use");
    assert_eq!(db.recovery_codes_left("u1".into()).await.unwrap(), 1);

    // A different ui_secret without the old one refuses to start and changes nothing.
    let other = PepperSet::new("public other recovery fixture", None);
    let error = crate::reseal::seal(&db, other.clone(), (Keys::new("public other recovery fixture"), None))
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("recovery_codes row") && error.contains(old.current.id()), "{error}");
    assert!(!error.contains(&legacy[1]), "{error}");
    let after: Vec<String> = db
        .call(|c| {
            Ok(c.prepare("SELECT code_hash FROM recovery_codes ORDER BY rowid")?
                .query_map([], |r| r.get(0))?
                .collect::<Result<_, _>>()?)
        })
        .await
        .unwrap();
    assert_eq!(after, stored.iter().map(|(v, _)| v.clone()).collect::<Vec<_>>());
    assert!(!db.use_recovery_code("u1".into(), hash("eeeeefffff"), other.current.clone()).await.unwrap());

    // Rotation: the previous secret re-seals every row; codes keep working, used ones stay used.
    let rotated = PepperSet::new("public new recovery fixture", Some("public old recovery fixture"));
    let rotated_keys = || (Keys::new("public new recovery fixture"), Some(Keys::new("public old recovery fixture")));
    let before = crate::reseal::check(&path, &rotated, (&rotated_keys().0, rotated_keys().1.as_ref())).unwrap();
    assert_eq!(before, Counts { codes: 3, codes_rewrapped: 3, ..Default::default() });
    assert_eq!(before.previous(), 3);
    assert_eq!(crate::reseal::seal(&db, rotated.clone(), rotated_keys()).await.unwrap(), before);
    let new = PepperSet::new("public new recovery fixture", None);
    assert_eq!(
        crate::reseal::check(&path, &new, (&Keys::new("public new recovery fixture"), None)).unwrap(),
        Counts { codes: 3, ..Default::default() }
    );
    assert!(!db.use_recovery_code("u1".into(), hash("eeeeefffff"), old.current.clone()).await.unwrap(), "old key");
    assert!(!db.use_recovery_code("u1".into(), hash("cccccddddd"), new.current.clone()).await.unwrap(), "still used");
    assert!(db.use_recovery_code("u1".into(), hash("eeeeefffff"), new.current.clone()).await.unwrap());
    assert_eq!(db.recovery_codes_left("u1".into()).await.unwrap(), 0);
}

#[tokio::test]
async fn damaged_recovery_code_rows_refuse_to_start() {
    let peppers = crate::pepper::PepperSet::new("public damaged recovery fixture", None);
    let wrong_user = peppers.current.wrap(&crate::tokens::hash_token("x"), crate::pepper::Purpose::Recovery, "u2");
    let not_a_hash = peppers.current.wrap("not a hash", crate::pepper::Purpose::Recovery, "u1");
    for bad in ["ABCDEF".repeat(11)[..64].to_string(), "garbage".into(), wrong_user, not_a_hash] {
        let (db, _dir) = isolated_db();
        let row = bad.clone();
        db.call(move |c| {
            c.execute(
                "INSERT INTO users (id, username, password_hash, role, created_at) VALUES ('u1', 'ann', '!', 'owner', 0)",
                [],
            )?;
            c.execute("INSERT INTO recovery_codes (user_id, code_hash) VALUES ('u1', ?1)", [row])?;
            Ok(())
        })
        .await
        .unwrap();
        let keys = (crate::seal::Keys::new("public damaged recovery fixture"), None);
        let error = crate::reseal::seal(&db, peppers.clone(), keys).await.unwrap_err().to_string();
        assert!(error.contains("recovery_codes row"), "{bad}: {error}");
    }
}

#[tokio::test]
async fn a_recovery_code_is_used_once_by_concurrent_servers() {
    let (db, dir) = isolated_db();
    let pepper = crate::pepper::Pepper::new("public concurrent recovery fixture");
    let hash = crate::tokens::hash_token("abcde23456");
    let sealed = pepper.wrap(&hash, crate::pepper::Purpose::Recovery, "u1");
    db.call(move |c| {
        c.execute(
            "INSERT INTO users (id, username, password_hash, role, created_at) VALUES ('u1', 'ann', '!', 'owner', 0)",
            [],
        )?;
        c.execute("INSERT INTO recovery_codes (user_id, code_hash) VALUES ('u1', ?1)", [sealed])?;
        Ok(())
    })
    .await
    .unwrap();
    // Independent connections, so only SQLite's locking keeps the code single-use.
    let others: Vec<Db> = (0..4).map(|_| Db::open(&dir.0.join("state.db")).unwrap()).collect();
    let results = futures_util::future::join_all(
        others.iter().map(|db| db.use_recovery_code("u1".into(), hash.clone(), pepper.clone())),
    )
    .await;
    assert_eq!(results.into_iter().map(Result::unwrap).filter(|used| *used).count(), 1);
    assert_eq!(db.recovery_codes_left("u1".into()).await.unwrap(), 0);
}

#[test]
fn version_two_upgrade_preserves_rows_and_refuses_wrong_shapes() {
    let dir = std::env::temp_dir().join(format!("tunnel-migration-{}", crate::tokens::random_tunnel_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("v2.db");
    let c = Connection::open(&path).unwrap();
    c.execute_batch(SCHEMAS[0]).unwrap();
    c.pragma_update(None, "user_version", 2).unwrap();
    c.execute_batch(
        "INSERT INTO users (id, username, password_hash, role, created_at)
         VALUES ('u1', 'ann', '!', 'member', 1);
         INSERT INTO clients (id, name, user_id, created_at) VALUES ('cl1', 'machine', 'u1', 2);
         INSERT INTO tunnels (id, token_hash, max_ports, host_header, inject_ice, created_at, expires_at, client_id)
         VALUES ('abcdefghij', 'fixture-hash', 1, 'rewrite', 0, 3, 253402300799, 'cl1');
         INSERT INTO access_links (id, tunnel_id, token_hash, single_use, session_ttl_s, created_at, expires_at)
         VALUES ('al_fixture', 'abcdefghij', 'link-fixture-hash', 0, 3600, 4, 253402300799);",
    )
    .unwrap();
    let before = schema_shape(&c).unwrap();
    c.execute_batch("CREATE TABLE unexpected (id TEXT)").unwrap();
    let wrong = schema_shape(&c).unwrap();
    drop(c);
    let err = Db::open(&path).err().expect("wrong v2 shape refused").to_string();
    assert!(err.contains("schema differs"), "{err}");
    let c = Connection::open(&path).unwrap();
    assert_eq!(schema_shape(&c).unwrap(), wrong);
    assert_eq!(c.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0)).unwrap(), 2);
    c.execute_batch("DROP TABLE unexpected").unwrap();
    assert_eq!(schema_shape(&c).unwrap(), before);
    drop(c);
    // An upgrade that does not commit leaves version 2 as it was.
    let mut c = Connection::open(&path).unwrap();
    let tx = c.transaction().unwrap();
    prepare(&tx).unwrap();
    check_schema(&tx, SCHEMA_VERSION).unwrap();
    drop(tx);
    assert_eq!(schema_shape(&c).unwrap(), before);
    assert_eq!(c.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0)).unwrap(), 2);
    drop(c);
    let db = Db::open(&path).unwrap();
    let c = db.conn.lock().unwrap();
    assert_eq!(c.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0)).unwrap(), SCHEMA_VERSION);
    check_schema(&c, SCHEMA_VERSION).unwrap();
    for table in ["users", "clients", "tunnels", "access_links"] {
        assert_eq!(c.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get::<_, i64>(0)).unwrap(), 1);
    }
    assert_eq!(
        c.query_row("SELECT username FROM users WHERE id = 'u1'", [], |r| r.get::<_, String>(0)).unwrap(),
        "ann"
    );
    assert_eq!(c.query_row("SELECT COUNT(*) FROM user_settings", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
    drop(c);
    drop(db);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn version_three_service_quota_upgrade_preserves_credentials_and_limits() {
    let mut c = Connection::open_in_memory().unwrap();
    for schema in &SCHEMAS[..2] {
        c.execute_batch(schema).unwrap();
    }
    c.pragma_update(None, "user_version", 3).unwrap();
    c.execute("INSERT INTO services VALUES ('sv1', 'platform', 'hash', 7, 100, 200)", []).unwrap();
    let tx = c.transaction().unwrap();
    prepare(&tx).unwrap();
    tx.commit().unwrap();
    let row = c
        .query_row("SELECT * FROM services", [], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, u32>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
            ))
        })
        .unwrap();
    assert_eq!(row, ("sv1".into(), "platform".into(), "hash".into(), 7, 100, 200));
    assert_eq!(c.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0)).unwrap(), SCHEMA_VERSION);
    assert_eq!(c.execute("UPDATE services SET max_tunnels = NULL WHERE id = 'sv1'", []).unwrap(), 1);
}
