// The shared fixtures expose helpers used by different integration targets.
#[allow(dead_code)]
#[path = "support/server.rs"]
mod server;

#[allow(dead_code)]
#[path = "support/machine.rs"]
mod machine;

use machine::{Machine, daemon_lock, id, ipc};
use serde_json::Value;
use std::time::Duration;

#[cfg(target_os = "linux")]
#[tokio::test]
async fn supervised_client_checks_parent_pid_and_dies_with_it() {
    use std::process::Stdio;
    use tokio::io::AsyncReadExt;
    use tokio::process::Command;

    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    assert!(machine.run(&["--version"]).await.status.success());
    for (pid, error) in [("0", "positive process ID"), ("2147483647", "parent that started this tunnel client is gone")]
    {
        let output = machine.command(&["--version"]).env("TUNNEL_PARENT_PID", pid).output().await.unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains(error));
    }

    // Let sh stay as the parent while the freshly exec'd client starts listening.
    let mut supervisor = machine::Process::new(
        Command::new("/bin/sh")
            .args(["-c", "TUNNEL_PARENT_PID=$$ \"$@\" & read -r line", "sh", env!("CARGO_BIN_EXE_tunnel")])
            .arg("--state-dir")
            .arg(machine.state_root())
            .arg("daemon")
            .env("TUNNEL_TOKEN", "tntun_test")
            .env("TUNNEL_SERVER", &server.ws)
            .env("TUNNEL_ICE_PORT", "0")
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
        true,
    );
    let socket = machine.state_root().join("daemon.sock");
    tokio::time::timeout(Duration::from_secs(10), async {
        while tokio::net::UnixStream::connect(&socket).await.is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("supervised client did not start");

    supervisor.start_kill().unwrap(); // Signal only the shell, leaving the kernel to kill the client.
    let mut stdout = supervisor.stdout.take().unwrap();
    tokio::time::timeout(Duration::from_secs(10), stdout.read_to_end(&mut Vec::new()))
        .await
        .expect("client kept stdout open after its parent died")
        .unwrap();
    supervisor.wait().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn independent_shares_links_targets_and_signal_cleanup() {
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let (a, b) = tokio::join!(
        machine.json(&["share", "3000", "--name", "alpha", "--ttl", "8h", "--json"]),
        machine.json(&[
            "share",
            "5173",
            "--password",
            "--username",
            "reviewer",
            "--name",
            "beta",
            "--ttl",
            "2h",
            "--json"
        ])
    );
    assert_ne!(id(&a), id(&b));
    assert_eq!(a["name"], "alpha");
    assert_eq!(a["mode"], "link");
    assert_eq!(b["mode"], "password");
    assert_eq!(b["username"], "reviewer");
    assert!(a["expires_at"].as_u64().unwrap() > b["expires_at"].as_u64().unwrap());
    assert_eq!(a["open_url"], format!("https://ui.example.com/tunnels#{}", id(&a)));
    for share in [&a, &b] {
        assert_eq!(share["links"][0]["connected"], true);
        let dir = machine.share_dir(id(share));
        assert!(dir.join("share.json").exists() && dir.join("state.json").exists());
        let record = std::fs::read_to_string(dir.join("share.json")).unwrap();
        assert!(!record.contains("synthetic-test-password"));
        let record: Value = serde_json::from_str(&record).unwrap();
        assert_eq!(record["kind"], "background");
        assert_eq!(record["name"], share["name"]);
    }
    let link = machine.json(&["link", id(&a), "--json"]).await;
    assert_eq!(link["links"][0]["single_use"], true);
    assert_eq!(server.data.lock().unwrap().link_ttls, vec![3600, 3600]);
    let status = machine.json(&["status", "--json"]).await;
    assert_eq!(status["state"], "stopped");
    let shares = status["shares"].as_array().unwrap();
    assert_eq!(shares.len(), 2);
    assert!(shares.iter().all(|s| s["connected"] == true && s["kind"] == "background"));
    assert!(shares.iter().any(|s| s["mode"] == "password" && s["username"] == "reviewer"));
    for args in [&["unshare"][..], &["link"][..]] {
        let output = machine.run(args).await;
        assert_eq!(output.status.code(), Some(1));
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(err.contains(id(&a)) && err.contains(id(&b)) && err.contains("alpha") && err.contains("beta"));
        for (share, name) in [(&a, "alpha"), (&b, "beta")] {
            let line = format!("{}  {name}  ports", id(share));
            assert!(err.lines().any(|l| l.starts_with(&line)), "one share per line: {err}");
        }
    }
    // Root stop does not affect either share.
    assert!(machine.run(&["stop"]).await.status.success());
    assert_eq!(server.count(), 2);
    // Name resolution uses a fresh web rename, even when the local name is stale.
    server.rename(id(&a), "renamed from web");
    assert_eq!(machine.json(&["links", "renamed from web", "--json"]).await["tunnel"], id(&a));
    let changed = machine.json(&["share", "8080", "--to", id(&a), "--name", "alpha2", "--json"]).await;
    assert_eq!(id(&changed), id(&a));
    assert_eq!(server.count(), 2);
    // Port-only removal chooses a unique share and refuses overlapping shares.
    let overlap = machine.json(&["share", "3000", "--name", "overlap", "--json"]).await;
    let ambiguous = machine.run(&["unshare", "3000"]).await;
    assert_eq!(ambiguous.status.code(), Some(1));
    let err = String::from_utf8_lossy(&ambiguous.stderr);
    assert!(err.contains(id(&a)) && err.contains(id(&overlap)));
    assert!(machine.run(&["unshare", id(&overlap)]).await.status.success());
    let removed = machine.run(&["unshare", "8080"]).await;
    assert!(removed.status.success());
    assert!(String::from_utf8_lossy(&removed.stderr).contains(id(&a)));
    assert!(String::from_utf8_lossy(&removed.stderr).contains("alpha2"));
    // Unlink searches this machine's shares, and an explicit wrong share cannot revoke a link.
    let link_id = link["links"][0]["id"].as_str().unwrap();
    assert_eq!(machine.run(&["unlink", link_id, "--share", id(&b)]).await.status.code(), Some(1));
    assert!(machine.run(&["unlink", link_id]).await.status.success());
    // ICE files are private to each share; exactly one daemon owns the local HTTP port.
    let mut endpoints = 0;
    for share in [&a, &b] {
        let output = machine.run(&["ice", "--share", id(share), "--format", "env"]).await;
        assert!(output.status.success());
        let env = String::from_utf8_lossy(&output.stdout);
        assert!(env.contains(machine.share_dir(id(share)).join("ice.json").to_str().unwrap()));
        endpoints += usize::from(env.contains("TUNNEL_ICE_URL"));
    }
    assert_eq!(endpoints, 1);
    // Both foreground kinds coexist with the two background shares, for every supported signal.
    for flag in ["--for=1h", "--until-exit"] {
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            let (mut child, share) = machine.foreground(flag).await;
            assert_eq!(server.count(), 3);
            let state = machine.json(&["status", "--json"]).await;
            let entry = state["shares"].as_array().unwrap().iter().find(|s| s["id"] == id(&share)).unwrap();
            assert_eq!(entry["kind"], if flag == "--until-exit" { "foreground" } else { "for" });
            // SAFETY: child.id is a live child owned by this test, and signal is a valid Unix signal.
            assert_eq!(unsafe { libc::kill(child.id().unwrap() as i32, signal) }, 0);
            assert!(tokio::time::timeout(Duration::from_secs(10), child.wait()).await.unwrap().unwrap().success());
            assert!(!server.contains(id(&share)) && !machine.share_dir(id(&share)).exists());
            assert_eq!(server.count(), 2);
        }
    }
    let output = machine.run(&["unshare", id(&a)]).await;
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(!machine.share_dir(id(&a)).exists());
    let status = machine.json(&["status", "--json"]).await;
    assert_eq!(status["tunnel_id"], id(&b));
    assert_eq!(status["shares"].as_array().unwrap().len(), 1);
    assert_eq!(status["shares"][0]["connected"], true);
    assert!(machine.run(&["unshare", "--all"]).await.status.success());
    assert_eq!(server.count(), 0);
    assert_eq!(machine.json(&["status", "--json"]).await["shares"], serde_json::json!([]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreground_expiry_and_external_unshare_end_the_process() {
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let (mut child, share) = machine.foreground("--until-exit").await;
    server.expire(id(&share));
    assert!(tokio::time::timeout(Duration::from_secs(12), child.wait()).await.unwrap().unwrap().success());
    let (mut child, share) = machine.foreground("--for=1h").await;
    assert!(machine.run(&["unshare", id(&share)]).await.status.success());
    let _ = tokio::time::timeout(Duration::from_secs(12), child.wait()).await.unwrap().unwrap();
    assert_eq!(server.count(), 0);
}

async fn create_remote(server: &server::Server, name: &str) -> Value {
    reqwest::Client::new()
        .post(format!("{}/v1/tunnels", server.api))
        .json(&serde_json::json!({"name":name,"ttl_s":28800,"access":{"mode":"link"}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_root_share_is_managed_in_place_and_preserves_a_different_root_tunnel() {
    tunnel_protocol::tls::install_crypto_provider().unwrap();
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let legacy = create_remote(&server, "legacy").await;
    let legacy_id = legacy["id"].as_str().unwrap();
    std::fs::write(
        machine.root.join("share.json"),
        serde_json::to_vec(&serde_json::json!({
            "tunnel_id":legacy_id,"api":server.api,"token":legacy["tunnel_token"]
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        machine.root.join("state.json"),
        serde_json::to_vec(&serde_json::json!({
            "server":server.ws,"token":legacy["tunnel_token"],"ports":[3000],"revoked":false,
            "replaced":false,"tunnel_id":legacy_id,"host_template":null
        }))
        .unwrap(),
    )
    .unwrap();
    // Status recovers the legacy daemon from the root, using the saved token.
    let _ = machine.json(&["status", "--json"]).await;
    let linked = machine.json(&["link", legacy_id, "--json"]).await;
    assert_eq!(id(&linked), legacy_id);
    let added = machine.json(&["share", "5173", "--to", legacy_id, "--name", "legacy renamed", "--json"]).await;
    assert_eq!(id(&added), legacy_id);
    assert!(!machine.root.join("shares").exists());
    assert!(machine.json(&["links", legacy_id, "--json"]).await["links"].as_array().unwrap().len() >= 2);
    let refused =
        [machine.command(&["stop"]), machine.command(&["expose", "8080"]), machine.command(&["unexpose", "3000"])];
    for mut command in refused {
        command.env("TUNNEL_TOKEN", "tntun_other");
        let output = command.output().await.unwrap();
        assert_eq!(output.status.code(), Some(1));
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(err.contains(&format!("tunnel unshare {legacy_id}")));
    }
    let other = create_remote(&server, "root expose").await;
    let other_id = other["id"].as_str().unwrap();
    // Simulate an older expose command that took over the root after the 1.0 record was written.
    ipc(
        &machine.root,
        serde_json::json!({"type":"expose","ports":[8080],"token":other["tunnel_token"],"server":server.ws}),
    )
    .await;
    let status = machine.json(&["status", "--json"]).await;
    assert_eq!(status["tunnel_id"], other_id);
    assert_eq!(status["shares"][0]["id"], legacy_id);
    assert_eq!(status["shares"][0]["connected"], false);
    let patches = server.data.lock().unwrap().patches;
    let refused = machine.run(&["share", "5173", "--to", legacy_id, "--public", "--name", "must not change"]).await;
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("root daemon no longer serves"));
    assert_eq!(server.data.lock().unwrap().patches, patches, "refusal must send no PATCH");
    assert!(machine.run(&["unshare", legacy_id]).await.status.success());
    assert!(!machine.root.join("share.json").exists());
    assert!(!server.contains(legacy_id));
    let status = machine.json(&["status", "--json"]).await;
    assert_eq!(status["tunnel_id"], other_id);
    assert_eq!(status["state"], "connected");
    assert_eq!(status["shares"], serde_json::json!([]));
    assert!(machine.run(&["stop"]).await.status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn background_recovery_ignores_inherited_tokens_and_foreground_status_never_restarts() {
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let share = machine.json(&["share", "3000", "--json"]).await;
    let dir = machine.share_dir(id(&share));
    let state = std::fs::read(dir.join("state.json")).unwrap();
    ipc(&dir, serde_json::json!({"type":"stop"})).await;
    // Restore the on-disk state of a crashed daemon, without requiring platform-specific PID inspection.
    {
        let _lock = daemon_lock(&dir).await;
        std::fs::write(dir.join("state.json"), &state).unwrap();
    }
    let recovered = machine
        .command(&["status", "--json"])
        .env("TUNNEL_TOKEN", "tntun_unrelated-root")
        .env("TUNNEL_SERVER", "ws://127.0.0.1:1")
        .env("TUNNEL_STATE_DIR", "/nonexistent/unrelated")
        .output()
        .await
        .unwrap();
    assert!(recovered.status.success(), "{}", String::from_utf8_lossy(&recovered.stderr));
    let _ = machine.json(&["link", id(&share), "--json"]).await;
    assert_eq!(server.data.lock().unwrap().sessions[id(&share)], 2);
    let (mut child, foreground) = machine.foreground("--until-exit").await;
    let dir = machine.share_dir(id(&foreground));
    let state = std::fs::read(dir.join("state.json")).unwrap();
    ipc(&dir, serde_json::json!({"type":"stop"})).await;
    {
        let _lock = daemon_lock(&dir).await;
        std::fs::write(dir.join("state.json"), &state).unwrap();
    }
    let status = machine.json(&["status", "--json"]).await;
    let entry = status["shares"].as_array().unwrap().iter().find(|e| e["id"] == id(&foreground)).unwrap();
    assert_eq!(entry["state"], "stopped");
    assert_eq!(entry["connected"], false);
    assert_eq!(server.data.lock().unwrap().sessions[id(&foreground)], 1);
    let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await.unwrap().unwrap();
    // --to also restarts the selected background share from state.
    let state = std::fs::read(machine.share_dir(id(&share)).join("state.json")).unwrap();
    ipc(&machine.share_dir(id(&share)), serde_json::json!({"type":"stop"})).await;
    {
        let dir = machine.share_dir(id(&share));
        let _lock = daemon_lock(&dir).await;
        std::fs::write(dir.join("state.json"), state).unwrap();
    }
    let added = machine.json(&["share", "5173", "--to", id(&share), "--json"]).await;
    assert_eq!(id(&added), id(&share));
    assert_eq!(added["links"][0]["connected"], true);
    assert_eq!(server.data.lock().unwrap().sessions[id(&share)], 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn share_to_requires_a_saved_valid_token_before_patching() {
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let share = machine.json(&["share", "3000", "--json"]).await;
    let dir = machine.share_dir(id(&share));
    ipc(&dir, serde_json::json!({"type":"stop"})).await;
    {
        let _lock = daemon_lock(&dir).await;
        assert!(!dir.join("state.json").exists());
    }
    let mut record: Value = serde_json::from_slice(&std::fs::read(dir.join("share.json")).unwrap()).unwrap();
    for token in [Value::Null, Value::String("invalid-saved-token".into())] {
        record["token"] = token;
        std::fs::write(dir.join("share.json"), serde_json::to_vec(&record).unwrap()).unwrap();
        let refused =
            machine.run(&["share", "5173", "--to", id(&share), "--public", "--name", "must not change"]).await;
        assert_eq!(refused.status.code(), Some(1));
        assert_eq!(server.data.lock().unwrap().patches, 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreground_signal_serializes_with_to_after_failed_delete() {
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let (mut foreground, share) = machine.foreground("--until-exit").await;
    let dir = machine.share_dir(id(&share));
    // --to holds operation.lock and has loaded ending=false when its PATCH pauses.
    let gate = server.pause("PATCH", &format!("/v1/tunnels/{}", id(&share)));
    let updater = machine
        .command(&["share", "5173", "--to", id(&share), "--public", "--name", "updated", "--json"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    gate.entered().await;
    server.data.lock().unwrap().fail_delete = true;
    // SAFETY: foreground is a live child owned by this test.
    assert_eq!(unsafe { libc::kill(foreground.id().unwrap() as i32, libc::SIGTERM) }, 0);
    assert!(tokio::time::timeout(Duration::from_millis(500), foreground.wait()).await.is_err());
    let record: Value = serde_json::from_slice(&std::fs::read(dir.join("share.json")).unwrap()).unwrap();
    assert_eq!(record["ending"], false, "cleanup must wait for --to's operation");
    gate.release();
    let updated = tokio::time::timeout(Duration::from_secs(15), updater.wait_with_output()).await.unwrap().unwrap();
    assert!(updated.status.success(), "{}", String::from_utf8_lossy(&updated.stderr));
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), foreground.wait()).await.unwrap().unwrap().code(),
        Some(1)
    );
    {
        let _lock = daemon_lock(&dir).await;
        assert!(!dir.join("state.json").exists());
        assert!(!dir.join("daemon.sock").exists());
    }
    let record: Value = serde_json::from_slice(&std::fs::read(dir.join("share.json")).unwrap()).unwrap();
    assert_eq!(record["ending"], true);
    assert_eq!(record["name"], "updated");
    let patches = server.data.lock().unwrap().patches;
    assert_eq!(machine.run(&["share", "8080", "--to", id(&share), "--public"]).await.status.code(), Some(1));
    let _ = machine.json(&["status", "--json"]).await;
    assert_eq!(server.data.lock().unwrap().patches, patches);
    assert_eq!(server.data.lock().unwrap().sessions[id(&share)], 1);
    server.data.lock().unwrap().fail_delete = false;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delayed_daemon_refuses_ending_missing_records_and_removed_directories() {
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let (mut foreground, share) = machine.foreground("--until-exit").await;
    let dir = machine.share_dir(id(&share));
    // Stop this extra process before exec, so it reaches daemon.lock only after cleanup.
    let mut delayed = tokio::process::Command::new("/bin/sh")
        .kill_on_drop(true)
        .args([
            "-c",
            "kill -STOP $$; exec \"$@\"",
            "delayed-daemon",
            env!("CARGO_BIN_EXE_tunnel"),
            "daemon",
            "--share-daemon",
            "--state-dir",
        ])
        .arg(&dir)
        .env_clear()
        .env("TUNNEL_TOKEN", format!("tntun_{}", id(&share)))
        .env("TUNNEL_SERVER", &server.ws)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut status = 0;
    // SAFETY: waitpid observes the child above; WUNTRACED waits for its controlled stop.
    assert_eq!(
        unsafe { libc::waitpid(delayed.id().unwrap() as i32, &mut status, libc::WUNTRACED) },
        delayed.id().unwrap() as i32
    );
    assert!(libc::WIFSTOPPED(status));
    server.data.lock().unwrap().fail_delete = true;
    // SAFETY: foreground is a live child owned by this test.
    assert_eq!(unsafe { libc::kill(foreground.id().unwrap() as i32, libc::SIGTERM) }, 0);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), foreground.wait()).await.unwrap().unwrap().code(),
        Some(1)
    );
    // SAFETY: delayed is our stopped child, resumed only after cleanup has finished.
    assert_eq!(unsafe { libc::kill(delayed.id().unwrap() as i32, libc::SIGCONT) }, 0);
    assert!(tokio::time::timeout(Duration::from_secs(10), delayed.wait()).await.unwrap().unwrap().success());
    assert!(!dir.join("state.json").exists() && !dir.join("daemon.sock").exists());
    // The supplied token must also be refused with no record, and with no directory.
    for remove_dir in [false, true] {
        if remove_dir {
            std::fs::remove_dir_all(&dir).unwrap();
        } else {
            std::fs::remove_file(dir.join("share.json")).unwrap();
        }
        let result = tokio::process::Command::new(env!("CARGO_BIN_EXE_tunnel"))
            .args(["daemon", "--share-daemon", "--state-dir", dir.to_str().unwrap()])
            .kill_on_drop(true)
            .env("TUNNEL_TOKEN", format!("tntun_{}", id(&share)))
            .env("TUNNEL_SERVER", &server.ws)
            .output()
            .await
            .unwrap();
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        assert!(!dir.join("state.json").exists() && !dir.join("daemon.sock").exists());
        assert_eq!(dir.exists(), !remove_dir);
    }
    assert_eq!(server.data.lock().unwrap().sessions[id(&share)], 1);
    server.data.lock().unwrap().fail_delete = false;
}

/// A daemon past its first look at the record still sees a mark made before
/// its socket exists: cleanup that found no socket is never undone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_daemon_already_starting_refuses_a_share_marked_for_deletion() {
    use std::os::unix::ffi::OsStrExt;
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let share = machine.json(&["share", "3000", "--json"]).await;
    let dir = machine.share_dir(id(&share));
    let state = std::fs::read(dir.join("state.json")).unwrap();
    let mut record: Value = serde_json::from_slice(&std::fs::read(dir.join("share.json")).unwrap()).unwrap();
    // Unshare fails on the server: the record stays, marked, and the daemon is gone.
    server.data.lock().unwrap().fail_delete = true;
    assert_eq!(machine.run(&["unshare", id(&share)]).await.status.code(), Some(1));
    record["ending"] = false.into();
    std::fs::write(dir.join("share.json"), record.to_string()).unwrap();
    // Reading the saved state holds the daemon up after its first look.
    let fifo = dir.join("state.json");
    let path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: `path` is a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    let mut daemon = machine.daemon(&dir).spawn().unwrap();
    // Opening the write end returns once the daemon reads: it is past the first look.
    let writer = tokio::task::spawn_blocking({
        let fifo = fifo.clone();
        move || std::fs::OpenOptions::new().write(true).open(fifo).unwrap()
    });
    let mut writer = tokio::time::timeout(Duration::from_secs(20), writer).await.unwrap().unwrap();
    record["ending"] = true.into();
    std::fs::write(dir.join("share.json"), record.to_string()).unwrap();
    std::io::Write::write_all(&mut writer, &state).unwrap();
    drop(writer);
    assert!(tokio::time::timeout(Duration::from_secs(20), daemon.wait()).await.unwrap().unwrap().success());
    assert!(!dir.join("daemon.sock").exists() && !dir.join("state.json").exists());
    assert_eq!(server.data.lock().unwrap().sessions[id(&share)], 1, "it never connected");
    server.data.lock().unwrap().fail_delete = false;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreground_setup_deadline_cancels_slow_api_successfully() {
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    // A slow create response can leave less than the requested minute on the server.
    server.data.lock().unwrap().create_ttl = Some(20);
    let gate = server.pause("GET", "/v1/tunnels/a000000001");
    let child = machine
        .command(&["share", "3000", "--password", "--for=1m", "--json"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    gate.entered().await;
    // Hold setup's metadata request beyond the share deadline, within the API timeout.
    let output = tokio::time::timeout(Duration::from_secs(25), child.wait_with_output()).await;
    gate.release();
    let output = output.expect("setup ignored the expiry deadline").unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(output.stdout.is_empty(), "setup must not print expired links");
    assert!(!machine.share_dir("a000000001").exists());
    assert_eq!(server.count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ice_share_targets_named_share_even_while_root_expose_daemon_runs() {
    tunnel_protocol::tls::install_crypto_provider().unwrap();
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let exposed = create_remote(&server, "root-expose").await;
    // A parent's PID handoff to each CLI must stay out of the detached daemons.
    let parent = std::process::id().to_string();
    let mut expose = machine.command(&["expose", "3000"]);
    expose
        .env("TUNNEL_TOKEN", exposed["tunnel_token"].as_str().unwrap())
        .env("TUNNEL_SERVER", &server.ws)
        .env("TUNNEL_PARENT_PID", &parent);
    let expose_out = expose.output().await.unwrap();
    assert!(expose_out.status.success(), "{}", String::from_utf8_lossy(&expose_out.stderr));
    let status = serde_json::json!({"type":"status"});
    tokio::time::timeout(Duration::from_secs(10), ipc(&machine.state_root(), status.clone())).await.unwrap();

    let share_out = machine
        .command(&["share", "5173", "--name", "target-ice", "--json"])
        .env("TUNNEL_PARENT_PID", &parent)
        .output()
        .await
        .unwrap();
    assert!(share_out.status.success(), "{}", String::from_utf8_lossy(&share_out.stderr));
    let share: Value = serde_json::from_slice(&share_out.stdout).unwrap();
    let share_dir = machine.share_dir(id(&share));
    tokio::time::timeout(Duration::from_secs(10), ipc(&share_dir, status)).await.unwrap();
    let share_ice = share_dir.join("ice.json");

    // Explicit --share by id and by name both target the share, not the root expose daemon.
    for selector in [id(&share), "target-ice"] {
        let out = machine.run(&["ice", "--share", selector, "--format", "env"]).await;
        assert!(out.status.success(), "selector={selector}: {}", String::from_utf8_lossy(&out.stderr));
        let env = String::from_utf8_lossy(&out.stdout);
        assert!(env.contains(share_ice.to_str().unwrap()), "selector={selector}: {env}");
    }

    // Unknown --share fails instead of returning the root expose daemon's ICE config.
    let unknown = machine.run(&["ice", "--share", "no-such-share", "--format", "env"]).await;
    assert_eq!(unknown.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("unknown share"));

    // Plain `tunnel ice` (without --share) still targets the root expose daemon.
    let root_out = machine.run(&["ice", "--format", "env"]).await;
    assert!(root_out.status.success(), "{}", String::from_utf8_lossy(&root_out.stderr));
    let root_env = String::from_utf8_lossy(&root_out.stdout);
    assert!(!root_env.contains(share_ice.to_str().unwrap()), "plain ice should use root: {root_env}");

    assert!(machine.run(&["stop"]).await.status.success());
    assert!(machine.run(&["unshare", "--all"]).await.status.success());
}
