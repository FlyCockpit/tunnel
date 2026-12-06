//! User-service recovery using the multishare fake API and WebSocket peer.
#[allow(dead_code)]
#[path = "support/machine.rs"]
mod machine;
#[allow(dead_code)]
#[path = "support/server.rs"]
mod server;
use machine::{Machine, Process, daemon_lock, id, ipc};
use serde_json::Value;
use std::time::Duration;
#[path = "support/service_coordination.rs"]
mod coordination;

async fn service_status(machine: &Machine) -> Value {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let mut socket = tokio::net::UnixStream::connect(machine.state_root().join("service.sock")).await.unwrap();
    socket.write_all(b"{\"type\":\"status\"}\n").await.unwrap();
    let mut line = String::new();
    BufReader::new(socket).read_line(&mut line).await.unwrap();
    serde_json::from_str(&line).unwrap()
}
async fn supervisor(machine: &Machine) -> Process {
    let log =
        std::fs::OpenOptions::new().create(true).append(true).open(machine.root.join("service-test.log")).unwrap();
    let mut command = machine.command(&["service", "run"]);
    command.process_group(0).stdout(std::process::Stdio::null()).stderr(log);
    let mut child = Process::new(command.spawn().unwrap(), true);
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            assert!(
                child.try_wait().unwrap().is_none(),
                "supervisor exited: {}",
                std::fs::read_to_string(machine.root.join("service-test.log")).unwrap()
            );
            if tokio::net::UnixStream::connect(machine.state_root().join("service.sock")).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    child
}
async fn terminate(child: &mut tokio::process::Child) {
    // SAFETY: child is an unreaped child owned by this test.
    assert_eq!(unsafe { libc::kill(child.id().unwrap() as i32, libc::SIGTERM) }, 0);
    assert!(tokio::time::timeout(Duration::from_secs(10), child.wait()).await.unwrap().unwrap().success());
}
async fn wait_for(mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(12), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_supervisor_restores_reaps_and_respects_share_lifetimes() {
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let mut service = supervisor(&machine).await;
    let duplicate = machine.run(&["service", "run"]).await;
    assert!(duplicate.status.success());
    assert!(String::from_utf8_lossy(&duplicate.stderr).contains("another service supervisor"));
    let share = machine.json(&["share", "3000", "--json"]).await;
    let status = service_status(&machine).await;
    assert_eq!(status["status"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(status["status"]["shares"][0]["tunnel_id"], id(&share));
    assert!(status["status"]["shares"][0]["pid"].is_number(), "daemon belongs to supervisor");
    let record = machine.root.join("registry").join(format!("{}.json", id(&share)));
    assert!(record.exists());
    terminate(&mut service).await;
    assert!(record.exists() && machine.share_dir(id(&share)).join("state.json").exists());
    // Simulate volatile runtime contents disappearing at reboot.
    std::fs::remove_dir_all(machine.root.join("shares")).unwrap();
    let listed = machine.json(&["status", "--json"]).await;
    assert_eq!(listed["shares"][0]["connected"], false);
    assert_eq!(server.data.lock().unwrap().sessions[id(&share)], 1);
    let mut service = supervisor(&machine).await;
    wait_for(|| server.data.lock().unwrap().sessions[id(&share)] == 2).await;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let listed = machine.json(&["status", "--json"]).await;
            if listed["shares"][0]["connected"] == true {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap();
    assert!(machine.run(&["unshare", id(&share)]).await.status.success());
    wait_for(|| !record.exists()).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(!machine.share_dir(id(&share)).exists());
    assert_eq!(server.data.lock().unwrap().sessions[id(&share)], 2);
    let revoked = machine.json(&["share", "5173", "--json"]).await;
    server.expire(id(&revoked));
    wait_for(|| !machine.root.join("registry").join(format!("{}.json", id(&revoked))).exists()).await;
    assert!(!machine.share_dir(id(&revoked)).exists());
    let (mut foreground, fg) = machine.foreground("--until-exit").await;
    assert!(!machine.root.join("registry").join(format!("{}.json", id(&fg))).exists());
    terminate(&mut service).await;
    let mut service = supervisor(&machine).await;
    assert!(service_status(&machine).await["status"]["shares"].as_array().unwrap().is_empty());
    assert_eq!(server.data.lock().unwrap().sessions[id(&fg)], 1);
    terminate(&mut foreground).await;
    terminate(&mut service).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistent_registry_only_share_targets_to_ports_and_delete() {
    use std::os::unix::fs::PermissionsExt;
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let share = machine.json(&["share", "3000", "--password", "--json"]).await;
    let record = machine.root.join("registry").join(format!("{}.json", id(&share)));
    assert_eq!(std::fs::metadata(&record).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(machine.root.join("registry")).unwrap().permissions().mode() & 0o777, 0o700);
    assert!(!std::fs::read_to_string(&record).unwrap().contains("synthetic-test-password"));
    let dir = machine.share_dir(id(&share));
    ipc(&dir, serde_json::json!({"type":"stop"})).await;
    {
        let _lock = daemon_lock(&dir).await;
    }
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(machine.json(&["status", "--json"]).await["shares"][0]["connected"], false);
    let offline_link = machine.json(&["link", id(&share), "--json"]).await;
    assert_eq!(offline_link["links"][0]["connected"], false);
    assert_eq!(server.data.lock().unwrap().sessions[id(&share)], 1);
    let added = machine.json(&["share", "5173", "--to", id(&share), "--name", "restored", "--json"]).await;
    assert_eq!(added["links"][0]["connected"], true);
    let saved: Value = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    assert_eq!(saved["ports"], serde_json::json!([3000, 5173]));
    assert_eq!(saved["name"], "restored");
    assert!(machine.run(&["unshare", id(&share), "3000"]).await.status.success());
    let saved: Value = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    assert_eq!(saved["ports"], serde_json::json!([5173]));
    machine.json(&["share", "9090", "--to", id(&share), "--json"]).await;
    ipc(&dir, serde_json::json!({"type":"stop"})).await;
    {
        let _lock = daemon_lock(&dir).await;
    }
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(machine.run(&["unshare", id(&share), "9090"]).await.status.success());
    let saved: Value = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    assert_eq!(saved["ports"], serde_json::json!([5173]));
    // Offline partial removal must reconstruct both runtime files. Restarting
    // without a supervisor preserves 5173 while adding the requested port.
    assert!(dir.join("share.json").is_file() && dir.join("state.json").is_file());
    // Also recover a share-only runtime left by an older client.
    std::fs::remove_file(dir.join("state.json")).unwrap();
    machine.json(&["share", "9090", "--to", id(&share), "--json"]).await;
    let state = ipc(&dir, serde_json::json!({"type":"status"})).await;
    let ports: Vec<_> =
        state["status"]["ports"].as_array().unwrap().iter().map(|p| p["port"].as_u64().unwrap()).collect();
    assert_eq!(ports, [5173, 9090]);
    let saved: Value = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    assert_eq!(saved["ports"], serde_json::json!([5173, 9090]));
    assert_eq!(server.data.lock().unwrap().sessions[id(&share)], 3);
    assert!(machine.run(&["unshare", id(&share)]).await.status.success());
    assert!(!record.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_supervisor_external_replaced_removing_and_local_expiry() {
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let external = machine.json(&["share", "3000", "--json"]).await;
    let mut service = supervisor(&machine).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(server.data.lock().unwrap().sessions[id(&external)], 1);
    assert!(service_status(&machine).await["status"]["shares"][0]["pid"].is_null());
    server.expire(id(&external));
    let record = |id: &str| machine.root.join("registry").join(format!("{id}.json"));
    wait_for(|| !record(id(&external)).exists()).await;
    let replaced = machine.json(&["share", "5173", "--json"]).await;
    server.replace(id(&replaced));
    wait_for(|| {
        std::fs::read(record(id(&replaced)))
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .is_some_and(|r| r["replaced"] == true)
    })
    .await;
    let status = machine.run(&["status", "--json"]).await;
    assert_eq!(status.status.code(), Some(4));
    let status: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["shares"][0]["state"], "replaced");
    assert_eq!(server.data.lock().unwrap().sessions[id(&replaced)], 1);
    let pending = machine.json(&["share", "8080", "--json"]).await;
    server.data.lock().unwrap().fail_delete = true;
    assert_eq!(machine.run(&["unshare", id(&pending)]).await.status.code(), Some(1));
    let pending_record: Value = serde_json::from_slice(&std::fs::read(record(id(&pending))).unwrap()).unwrap();
    assert_eq!(pending_record["removing"], true);
    terminate(&mut service).await;
    let mut service = supervisor(&machine).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(server.data.lock().unwrap().sessions[id(&pending)], 1);
    assert_eq!(server.data.lock().unwrap().sessions[id(&replaced)], 1);
    // SAFETY: service is our live child. SIGHUP must not stop it.
    assert_eq!(unsafe { libc::kill(service.id().unwrap() as i32, libc::SIGHUP) }, 0);
    assert_eq!(service_status(&machine).await["type"], "status");
    server.data.lock().unwrap().fail_delete = false;
    assert!(machine.run(&["unshare", id(&pending)]).await.status.success());
    assert!(machine.run(&["unshare", id(&replaced)]).await.status.success());
    let expired = machine.json(&["share", "9090", "--json"]).await;
    terminate(&mut service).await;
    let mut local: Value = serde_json::from_slice(&std::fs::read(record(id(&expired))).unwrap()).unwrap();
    local["expires_at"] = 1.into();
    std::fs::write(record(id(&expired)), local.to_string()).unwrap();
    let mut service = supervisor(&machine).await;
    wait_for(|| !record(id(&expired)).exists()).await;
    assert_eq!(server.data.lock().unwrap().sessions[id(&expired)], 1);
    terminate(&mut service).await;
}

/// Without a service the daemon itself records that another client took over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_restores_no_share_replaced_while_unsupervised() {
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let share = machine.json(&["share", "3000", "--json"]).await;
    let dir = machine.share_dir(id(&share));
    let record = machine.root.join("registry").join(format!("{}.json", id(&share)));
    let replaced = || serde_json::from_slice::<Value>(&std::fs::read(&record).unwrap()).unwrap()["replaced"] == true;
    let sessions = || server.data.lock().unwrap().sessions[id(&share)];
    server.replace(id(&share));
    drop(daemon_lock(&dir).await);
    assert!(replaced());
    std::fs::remove_dir_all(machine.root.join("shares")).unwrap();
    let mut service = supervisor(&machine).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(sessions(), 1);
    terminate(&mut service).await;
    // Taking it back is explicit, and lasts.
    machine.json(&["share", "5173", "--to", id(&share), "--json"]).await;
    wait_for(|| sessions() == 2).await;
    assert!(!replaced());
    ipc(&dir, serde_json::json!({"type":"stop"})).await;
    drop(daemon_lock(&dir).await);
    std::fs::remove_dir_all(machine.root.join("shares")).unwrap();
    let mut service = supervisor(&machine).await;
    wait_for(|| sessions() == 3).await;
    terminate(&mut service).await;
}

/// The runtime root of an expired 1.0 record also holds other shares.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistent_prune_of_an_expired_root_record_keeps_the_rest_of_the_root() {
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let old = machine.json(&["share", "3000", "--json"]).await;
    let kept = machine.json(&["share", "5173", "--json"]).await;
    let dir = machine.share_dir(id(&old));
    ipc(&dir, serde_json::json!({"type":"stop"})).await;
    drop(daemon_lock(&dir).await);
    std::fs::remove_dir_all(&dir).unwrap();
    let record = machine.root.join("registry").join(format!("{}.json", id(&old)));
    let mut saved: Value = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    saved["runtime_dir"] = machine.root.to_str().unwrap().into();
    saved["expires_at"] = 1.into();
    std::fs::write(&record, saved.to_string()).unwrap();
    let new = machine.json(&["share", "9090", "--json"]).await;
    assert!(!record.exists() && !machine.root.join("share.json").exists() && !machine.root.join("state.json").exists());
    for share in [&kept, &new] {
        ipc(&machine.share_dir(id(share)), serde_json::json!({"type":"status"})).await;
        assert!(machine.root.join("registry").join(format!("{}.json", id(share))).exists());
    }
}

/// One share whose recorded runtime directory is unusable leaves the others manageable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistent_unusable_runtime_directory_blocks_only_its_own_share() {
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let broken = machine.json(&["share", "3000", "--json"]).await;
    let healthy = machine.json(&["share", "5173", "--json"]).await;
    let dir = machine.share_dir(id(&broken));
    ipc(&dir, serde_json::json!({"type":"stop"})).await;
    drop(daemon_lock(&dir).await);
    std::fs::remove_dir_all(&dir).unwrap();
    let file = machine.root.join("not-a-directory");
    std::fs::write(&file, b"keep").unwrap();
    let record = machine.root.join("registry").join(format!("{}.json", id(&broken)));
    let mut saved: Value = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    saved["runtime_dir"] = file.to_str().unwrap().into();
    for expires_at in [i64::MAX, 1] {
        saved["expires_at"] = expires_at.into();
        std::fs::write(&record, saved.to_string()).unwrap();
        let status = machine.json(&["status", "--json"]).await;
        let shares = status["shares"].as_array().unwrap();
        assert!(shares.iter().any(|s| s["id"] == id(&healthy) && s["connected"] == true), "{status}");
        // Pruning skips it as well.
        let new = machine.json(&["share", "9090", "--json"]).await;
        assert!(machine.run(&["unshare", id(&new)]).await.status.success());
    }
    assert_eq!(machine.run(&["unshare", "--all"]).await.status.code(), Some(1));
    assert!(!server.contains(id(&healthy)) && record.exists());
    assert_eq!(std::fs::read(&file).unwrap(), b"keep");
}

/// 1.0 kept the token only in `state.json`; changes must still reach the record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistent_tokenless_legacy_share_keeps_later_changes_after_runtime_loss() {
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let share = machine.json(&["share", "3000", "--json"]).await;
    let dir = machine.share_dir(id(&share));
    ipc(&dir, serde_json::json!({"type":"stop"})).await;
    drop(daemon_lock(&dir).await);
    let shared: Value = serde_json::from_slice(&std::fs::read(dir.join("share.json")).unwrap()).unwrap();
    std::fs::remove_dir_all(machine.root.join("shares")).unwrap();
    let record = machine.root.join("registry").join(format!("{}.json", id(&share)));
    std::fs::remove_file(&record).unwrap();
    std::fs::write(
        machine.root.join("share.json"),
        serde_json::json!({"tunnel_id":id(&share),"api":server.api}).to_string(),
    )
    .unwrap();
    std::fs::write(
        machine.root.join("state.json"),
        serde_json::json!({"server":server.ws,"token":shared["token"],"ports":[3000, 5173],"revoked":false,
            "replaced":false,"tunnel_id":id(&share),"host_template":null})
        .to_string(),
    )
    .unwrap();
    assert!(machine.run(&["unshare", id(&share), "3000"]).await.status.success());
    let saved = || serde_json::from_slice::<Value>(&std::fs::read(&record).unwrap()).unwrap();
    assert_eq!(saved()["ports"], serde_json::json!([5173]));
    machine.json(&["share", "8080", "--to", id(&share), "--json"]).await;
    assert_eq!(saved()["ports"], serde_json::json!([5173, 8080]));
    assert_eq!(saved()["token"], shared["token"]);
    ipc(&machine.root, serde_json::json!({"type":"stop"})).await;
    drop(daemon_lock(&machine.root).await);
    for file in ["share.json", "state.json"] {
        let _ = std::fs::remove_file(machine.root.join(file));
    }
    let mut service = supervisor(&machine).await;
    wait_for(|| machine.root.join("daemon.sock").exists()).await;
    let status = ipc(&machine.root, serde_json::json!({"type":"status"})).await;
    let ports: Vec<_> = status["status"]["ports"].as_array().unwrap().iter().map(|p| &p["port"]).collect();
    assert_eq!(ports, [5173, 8080]);
    terminate(&mut service).await;
}

/// A 1.0 root share whose supervised daemon was replaced: only share commands
/// may serve it again, and the old daemon's exit, reaped late, says nothing
/// about the daemon they started.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_late_exit_of_a_legacy_root_daemon_leaves_its_replacement_restorable() {
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let share = machine.json(&["share", "3000", "--json"]).await;
    let dir = machine.share_dir(id(&share));
    ipc(&dir, serde_json::json!({"type":"stop"})).await;
    drop(daemon_lock(&dir).await);
    // Make it the 1.0 layout: record and state in the root, no registry record.
    let token: Value = serde_json::from_slice(&std::fs::read(dir.join("share.json")).unwrap()).unwrap();
    std::fs::write(
        machine.root.join("share.json"),
        serde_json::json!({"tunnel_id":id(&share),"api":server.api,"token":token["token"]}).to_string(),
    )
    .unwrap();
    std::fs::write(
        machine.root.join("state.json"),
        serde_json::json!({"server":server.ws,"token":token["token"],"ports":[3000],"revoked":false,
            "replaced":false,"tunnel_id":id(&share),"host_template":null})
        .to_string(),
    )
    .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let record = machine.root.join("registry").join(format!("{}.json", id(&share)));
    std::fs::remove_file(&record).unwrap();
    let sessions = || server.data.lock().unwrap().sessions[id(&share)];
    let mut service = supervisor(&machine).await;
    wait_for(|| sessions() == 2).await;
    let signal = |service: &Process, signal| {
        // SAFETY: the supervisor is our unreaped child; its daemons are not signalled.
        assert_eq!(unsafe { libc::kill(service.id().unwrap() as i32, signal) }, 0);
    };
    // Frozen only after it handed the start over, so commands get the reservation.
    let reservation = machine.root.join("registry").join(format!("{}.lock", id(&share)));
    wait_for(|| !coordination::held(&reservation)).await;
    signal(&service, libc::SIGSTOP);
    server.replace(id(&share));
    drop(daemon_lock(&machine.root).await);
    for args in [vec!["expose", "8080"], vec!["unexpose", "3000"]] {
        let refused = machine.run(&args).await;
        assert_eq!(refused.status.code(), Some(1));
        let err = String::from_utf8_lossy(&refused.stderr).into_owned();
        assert!(err.contains(&format!("tunnel share <PORT> --to {}", id(&share))), "{err}");
    }
    // Its own token is no way around, and neither is the bare daemon.
    for args in [vec!["expose", "8080"], vec!["daemon"]] {
        let mut command = machine.command(&args);
        command.env("TUNNEL_TOKEN", token["token"].as_str().unwrap());
        let refused = tokio::time::timeout(Duration::from_secs(10), command.output()).await.unwrap().unwrap();
        assert_eq!(refused.status.code(), Some(1));
    }
    assert_eq!(sessions(), 2);
    machine.json(&["share", "8080", "--to", id(&share), "--json"]).await;
    wait_for(|| sessions() == 3).await;
    // Gone again before the old exit is reaped: a held lock is not what decides.
    let pid = std::process::Command::new("/bin/sh")
        .args(["-c", "pgrep -f -- \"$1\" | head -n 1", "sh"])
        .arg(format!("daemon --state-dir {}", machine.root.display()))
        .output()
        .unwrap();
    let pid: i32 = String::from_utf8(pid.stdout).unwrap().trim().parse().unwrap();
    // SAFETY: the command line names this test's own state directory.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
    drop(daemon_lock(&machine.root).await);
    signal(&service, libc::SIGCONT);
    wait_for(|| sessions() == 4).await;
    let saved = || serde_json::from_slice::<Value>(&std::fs::read(&record).unwrap()).unwrap();
    assert_eq!(saved()["replaced"], false);
    // Reboot: the runtime record stays, the supervisor starts again.
    terminate(&mut service).await;
    let mut service = supervisor(&machine).await;
    wait_for(|| sessions() == 5).await;
    let status = ipc(&machine.root, serde_json::json!({"type":"status"})).await;
    let ports: Vec<_> = status["status"]["ports"].as_array().unwrap().iter().map(|p| &p["port"]).collect();
    assert_eq!(ports, [3000, 8080]);
    // Its own exit still counts.
    server.replace(id(&share));
    wait_for(|| saved()["replaced"] == true).await;
    assert_eq!(sessions(), 5);
    terminate(&mut service).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_supervisor_fatal_setup_exits_five_without_restoring() {
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    std::fs::remove_file(machine.root.join("config/tunnel/login.json")).unwrap();
    let result = machine.run(&["service", "run"]).await;
    assert_eq!(result.status.code(), Some(5));
    assert!(String::from_utf8_lossy(&result.stderr).contains("not logged in"));
    assert!(!machine.root.join("shares").exists());
    // brew services' systemd unit cannot exempt exit 5 from restarts.
    let result = machine.command(&["service", "run"]).env("TUNNEL_SERVICE_FATAL_OK", "1").output().await.unwrap();
    assert!(result.status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistent_default_registry_restores_into_a_new_runtime_root() {
    let server = server::Server::start().await;
    let mut machine = Machine::new_default(&server.api, &server.ws);
    let share = machine.json(&["share", "3000", "--json"]).await;
    let record = machine.root.join(".local/state/tunnel/shares").join(format!("{}.json", id(&share)));
    assert!(record.exists());
    let old = machine.share_dir(id(&share));
    ipc(&old, serde_json::json!({"type":"stop"})).await;
    {
        let _lock = daemon_lock(&old).await;
    }
    std::fs::remove_dir_all(&old).unwrap();
    machine.move_runtime("run-b");
    assert_eq!(machine.json(&["status", "--json"]).await["shares"][0]["connected"], false);
    let mut service = supervisor(&machine).await;
    wait_for(|| server.data.lock().unwrap().sessions[id(&share)] == 2).await;
    let changed = machine.json(&["share", "5173", "--to", id(&share), "--target", "192.0.2.2", "--json"]).await;
    assert_eq!(changed["links"][0]["connected"], true);
    let saved: Value = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    assert_eq!(saved["runtime_dir"], machine.share_dir(id(&share)).to_str().unwrap());
    assert_eq!(saved["target"], "192.0.2.2");
    terminate(&mut service).await;
    assert!(machine.run(&["unshare", id(&share)]).await.status.success());
    assert!(!record.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_supervisor_isolates_corrupt_records_bad_dirs_locks_and_spawn_failures() {
    use std::os::fd::AsRawFd;
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let mut shares = Vec::new();
    for port in 3000..3009 {
        let share = machine.json(&["share", &port.to_string(), "--json"]).await;
        let dir = machine.share_dir(id(&share));
        ipc(&dir, serde_json::json!({"type":"stop"})).await;
        drop(daemon_lock(&dir).await);
        shares.push(share);
    }
    let corrupt = machine.root.join("registry").join(format!("{}.json", id(&shares[0])));
    std::fs::write(&corrupt, b"{").unwrap();
    let bad_dir = machine.share_dir(id(&shares[1]));
    std::fs::remove_dir_all(&bad_dir).unwrap();
    std::fs::write(&bad_dir, "not a directory").unwrap();
    let bad_log = machine.share_dir(id(&shares[2])).join("daemon.log");
    std::fs::remove_file(&bad_log).unwrap();
    std::fs::create_dir(&bad_log).unwrap();
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(machine.share_dir(id(&shares[3])).join("share.lock"))
        .unwrap();
    // SAFETY: this file owns the lock descriptor throughout the test.
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
    // Runtime state files are as untrusted as registry records. In particular,
    // opening a FIFO must never wait for a writer in the supervisor's main loop.
    for (index, kind) in [(4, "fifo"), (5, "large"), (6, "symlink"), (7, "directory")] {
        let state = machine.share_dir(id(&shares[index])).join("state.json");
        match kind {
            "fifo" => {
                use std::os::unix::ffi::OsStrExt;
                let name = std::ffi::CString::new(state.as_os_str().as_bytes()).unwrap();
                // SAFETY: this test-owned path is valid and NUL terminated.
                assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
            }
            "large" => std::fs::write(state, vec![b' '; 128 * 1024 + 1]).unwrap(),
            "symlink" => std::os::unix::fs::symlink("/nonexistent", state).unwrap(),
            _ => std::fs::create_dir(state).unwrap(),
        }
    }
    let mut service = supervisor(&machine).await;
    wait_for(|| server.data.lock().unwrap().sessions[id(&shares[8])] == 2).await;
    let failures = || std::fs::read_to_string(machine.root.join("service-test.log")).unwrap();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let before = failures();
    assert!(before.contains("malformed share registry record"));
    assert!(before.contains("not a directory"));
    assert!(before.contains("share is busy"));
    assert!(before.contains("not our regular file"));
    assert!(before.contains("too large"));
    tokio::time::sleep(Duration::from_millis(2200)).await;
    assert_eq!(failures(), before, "unchanged failures are logged once");
    assert!(service.try_wait().unwrap().is_none());
    // One failed control request is returned only to its client.
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let mut socket = tokio::net::UnixStream::connect(machine.state_root().join("service.sock")).await.unwrap();
    socket.write_all(b"{\"type\":\"start\",\"tunnel_id\":\"unknown000\"}\n").await.unwrap();
    let mut line = String::new();
    BufReader::new(socket).read_line(&mut line).await.unwrap();
    assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["type"], "error");
    assert_eq!(service_status(&machine).await["type"], "status");
    drop(lock);
    wait_for(|| server.data.lock().unwrap().sessions[id(&shares[3])] == 2).await;
    terminate(&mut service).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistent_cli_tolerates_missing_home_unusable_registry_and_service_inspection() {
    for missing_home in [true, false] {
        let server = server::Server::start().await;
        let machine = Machine::new_default(&server.api, &server.ws);
        let share = machine.json(&["share", "3000", "--json"]).await;
        if !missing_home {
            let registry = machine.root.join(".local/state/tunnel/shares");
            std::fs::rename(&registry, registry.with_extension("backup")).unwrap();
            std::fs::write(registry, "unusable registry").unwrap();
        }
        let run = |args: &[&str]| {
            let mut command = machine.command(args);
            // There can be no real manager invocation, even if the fixture has our marker.
            command.env("PATH", "/nonexistent");
            if missing_home {
                command.env_remove("HOME");
            }
            command
        };
        let unit = machine.root.join(if cfg!(target_os = "macos") {
            "Library/LaunchAgents/com.flycockpit.tunnel.plist"
        } else {
            "config/systemd/user/tunnel.service"
        });
        std::fs::create_dir_all(unit.parent().unwrap()).unwrap();
        for definition in ["foreign unit", "# Generated by tunnel service install"] {
            std::fs::write(&unit, definition).unwrap();
            let status = run(&["status", "--json"]).output().await.unwrap();
            assert!(status.status.success(), "{}", String::from_utf8_lossy(&status.stderr));
            let value: Value = serde_json::from_slice(&status.stdout).unwrap();
            assert!(value.get("service").is_none());
            assert_eq!(value["shares"][0]["connected"], true);
            let stderr = String::from_utf8_lossy(&status.stderr);
            assert_eq!(stderr.matches("registry unavailable").count(), usize::from(!missing_home));
            assert_eq!(stderr.matches("warning:").count(), usize::from(!missing_home));
        }
        for args in [vec!["ice", "--share", id(&share)], vec!["share", "5173", "--to", id(&share), "--json"]] {
            let result = run(&args).output().await.unwrap();
            assert!(result.status.success(), "{args:?}: {}", String::from_utf8_lossy(&result.stderr));
        }
        let result = run(&["share", "9090", "--json"]).output().await.unwrap();
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        if !missing_home {
            let stderr = String::from_utf8_lossy(&result.stderr);
            assert!(stderr.contains("will not survive a reboot"));
            assert_eq!(stderr.matches("registry unavailable").count(), 1);
        }
        let added: Value = serde_json::from_slice(&result.stdout).unwrap();
        let mut expose = run(&["expose", "8080"]);
        expose.env("TUNNEL_TOKEN", format!("tntun_{}", id(&added))).env("TUNNEL_SERVER", &server.ws);
        let output = expose.output().await.unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert!(run(&["stop"]).output().await.unwrap().status.success());
        for id in [id(&share), id(&added)] {
            let output = run(&["unshare", id]).output().await.unwrap();
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            assert!(!machine.share_dir(id).exists());
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistent_unshare_gone_registry_only_share_needs_no_folder() {
    tunnel_protocol::tls::install_crypto_provider().unwrap();
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    for last_port in [false, true] {
        let share = machine.json(&["share", "3000", "--json"]).await;
        let dir = machine.share_dir(id(&share));
        ipc(&dir, serde_json::json!({"type":"stop"})).await;
        drop(daemon_lock(&dir).await);
        std::fs::remove_dir_all(&dir).unwrap();
        reqwest::Client::new()
            .delete(format!("{}/v1/tunnels/{}", server.api, id(&share)))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let record = machine.root.join("registry").join(format!("{}.json", id(&share)));
        if !last_port {
            let blocked = machine.root.join("blocked");
            std::fs::write(&blocked, "not a folder").unwrap();
            let mut value: Value = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
            value["runtime_dir"] = blocked.join("share").to_str().unwrap().into();
            std::fs::write(&record, value.to_string()).unwrap();
        }
        let args = if last_port { vec!["unshare", id(&share), "3000"] } else { vec!["unshare", id(&share)] };
        let result = machine.run(&args).await;
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        assert!(!record.exists());
        assert!(!dir.exists(), "deletion must not leave materialized folders");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistent_adoption_and_unshare_forget_under_the_same_share_lock() {
    use std::os::fd::AsRawFd;
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let share = machine.json(&["share", "3000", "--json"]).await;
    let record = machine.root.join("registry").join(format!("{}.json", id(&share)));
    let gate = server.pause("DELETE", &format!("/v1/tunnels/{}", id(&share)));
    let mut deletion = Process::new(
        machine
            .command(&["unshare", id(&share)])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
        false,
    );
    gate.entered().await;
    let lock = std::fs::OpenOptions::new().write(true).open(machine.share_dir(id(&share)).join("share.lock")).unwrap();
    // SAFETY: the test owns this lock descriptor until local cleanup is allowed.
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
    gate.release();
    // Server deletion has succeeded, but forgetting must wait for share.lock.
    wait_for(|| !server.contains(id(&share))).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(record.exists(), "forget must not happen before taking share.lock");
    let before = std::fs::read(&record).unwrap();
    machine.run(&["status", "--json"]).await;
    assert_eq!(std::fs::read(&record).unwrap(), before);
    drop(lock);
    assert!(tokio::time::timeout(Duration::from_secs(10), deletion.wait()).await.unwrap().unwrap().success());
    assert!(!record.exists());
    machine.run(&["status", "--json"]).await;
    assert!(!record.exists(), "a delayed listing must not resurrect the share");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_supervisor_fatal_directory_lock_and_socket_setup_exits_five() {
    let server = server::Server::start().await;
    for bad_path in ["registry", "service.lock", "service.sock"] {
        let machine = Machine::new(&server.api, &server.ws);
        if bad_path == "registry" {
            std::fs::write(machine.root.join(bad_path), "not a directory").unwrap();
        } else {
            std::fs::create_dir(machine.root.join(bad_path)).unwrap();
        }
        assert_eq!(machine.run(&["service", "run"]).await.status.code(), Some(5), "{bad_path}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_test_processes_stop_during_panic_unwinding() {
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let service = supervisor(&machine).await;
    let share = machine.json(&["share", "3000", "--json"]).await;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _service = service;
        panic!("exercise test process cleanup");
    }));
    assert!(result.is_err());
    drop(daemon_lock(&machine.share_dir(id(&share))).await);
    // A replacement can acquire service.lock; the previous supervisor was reaped.
    let mut replacement = supervisor(&machine).await;
    terminate(&mut replacement).await;
}

/// A live 1.0 daemon (empty daemon.lock) adopted while unsupervised cannot write
/// `replaced` into the registry itself; losing runtime state afterwards must not
/// resurrect it until the user explicitly takes it back with `share --to`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_does_not_resurrect_unsupervised_legacy_share_after_runtime_loss() {
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let share = machine.json(&["share", "3000", "--json"]).await;
    let dir = machine.share_dir(id(&share));
    ipc(&dir, serde_json::json!({"type":"stop"})).await;
    drop(daemon_lock(&dir).await);
    let token: Value = serde_json::from_slice(&std::fs::read(dir.join("share.json")).unwrap()).unwrap();
    let record = machine.root.join("registry").join(format!("{}.json", id(&share)));
    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::remove_file(&record).unwrap();

    // Place a 1.0 layout in the root while a 1.0 daemon holds an empty daemon.lock.
    std::fs::write(
        machine.root.join("share.json"),
        serde_json::json!({"tunnel_id":id(&share),"api":server.api}).to_string(),
    )
    .unwrap();
    std::fs::write(
        machine.root.join("state.json"),
        serde_json::json!({"server":server.ws,"token":token["token"],"ports":[3000],"revoked":false,
            "replaced":false,"tunnel_id":id(&share),"host_template":null})
        .to_string(),
    )
    .unwrap();
    let legacy_lock = daemon_lock(&machine.root).await;
    assert_eq!(std::fs::metadata(machine.root.join("daemon.lock")).unwrap().len(), 0);

    // 1.1 status adopts the running 1.0 share as legacy_unconfirmed.
    let _ = machine.run(&["status", "--json"]).await;
    let saved = || serde_json::from_slice::<Value>(&std::fs::read(&record).unwrap()).unwrap();
    assert_eq!(saved()["replaced"], false);
    assert_eq!(saved()["legacy_unconfirmed"], true);

    // The 1.0 daemon is replaced while unsupervised and volatile runtime files are
    // wiped before any supervisor or 1.1 CLI observes state.json.
    drop(legacy_lock);
    for file in ["share.json", "state.json", "daemon.lock"] {
        let _ = std::fs::remove_file(machine.root.join(file));
    }

    let sessions = || server.data.lock().unwrap().sessions[id(&share)];
    let mut service = supervisor(&machine).await;
    wait_for(|| saved()["replaced"] == true).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(sessions(), 1, "supervisor must not reconnect an unconfirmed 1.0 share after runtime loss");
    assert_eq!(saved().get("legacy_unconfirmed"), None);
    let status = machine.run(&["status", "--json"]).await;
    assert_eq!(status.status.code(), Some(4));
    let status: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["shares"][0]["state"], "replaced");
    terminate(&mut service).await;

    // Explicit `share --to` takes it back with a 1.1 daemon and makes it durable.
    machine.json(&["share", "5173", "--to", id(&share), "--json"]).await;
    wait_for(|| sessions() == 2).await;
    assert_eq!(saved()["replaced"], false);
    assert_eq!(saved().get("legacy_unconfirmed"), None);
    ipc(&machine.root, serde_json::json!({"type":"stop"})).await;
    drop(daemon_lock(&machine.root).await);
    for file in ["share.json", "state.json"] {
        let _ = std::fs::remove_file(machine.root.join(file));
    }
    let mut service = supervisor(&machine).await;
    wait_for(|| sessions() == 3).await;
    terminate(&mut service).await;
}

/// When an already-adopted 1.0 daemon exits 4 (writing `replaced` only to
/// runtime state.json), the next 1.1 listing persists `replaced` durably.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistent_status_syncs_replaced_from_unsupervised_legacy_state() {
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let share = machine.json(&["share", "3000", "--json"]).await;
    let dir = machine.share_dir(id(&share));
    ipc(&dir, serde_json::json!({"type":"stop"})).await;
    drop(daemon_lock(&dir).await);
    let token: Value = serde_json::from_slice(&std::fs::read(dir.join("share.json")).unwrap()).unwrap();
    let record = machine.root.join("registry").join(format!("{}.json", id(&share)));
    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::remove_file(&record).unwrap();

    std::fs::write(
        machine.root.join("share.json"),
        serde_json::json!({"tunnel_id":id(&share),"api":server.api}).to_string(),
    )
    .unwrap();
    let state_json = |replaced: bool| {
        serde_json::json!({"server":server.ws,"token":token["token"],"ports":[3000],"revoked":false,
            "replaced":replaced,"tunnel_id":id(&share),"host_template":null})
        .to_string()
    };
    std::fs::write(machine.root.join("state.json"), state_json(false)).unwrap();
    let legacy_lock = daemon_lock(&machine.root).await;
    let _ = machine.run(&["status", "--json"]).await;
    drop(legacy_lock);

    // 1.0 daemon exits 4 and writes replaced=true only to runtime state.json.
    std::fs::write(machine.root.join("state.json"), state_json(true)).unwrap();
    let status = machine.run(&["status", "--json"]).await;
    assert_eq!(status.status.code(), Some(4));
    let saved: Value = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    assert_eq!(saved["replaced"], true);
    assert_eq!(saved.get("legacy_unconfirmed"), None);
}

/// A 1.1 share daemon started without TUNNEL_SHARE_RECORD still locates its
/// durable registry record (both explicit root and default XDG state home) and
/// persists `replaced` on exit 4 so runtime loss cannot resurrect it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsupervised_daemon_without_record_env_persists_replaced_durably() {
    for default_layout in [false, true] {
        let server = server::Server::start().await;
        let machine = if default_layout {
            Machine::new_default(&server.api, &server.ws)
        } else {
            Machine::new(&server.api, &server.ws)
        };
        let share = machine.json(&["share", "3000", "--json"]).await;
        let dir = machine.share_dir(id(&share));
        let record = if default_layout {
            machine.root.join(".local/state/tunnel/shares").join(format!("{}.json", id(&share)))
        } else {
            machine.root.join("registry").join(format!("{}.json", id(&share)))
        };
        ipc(&dir, serde_json::json!({"type":"stop"})).await;
        drop(daemon_lock(&dir).await);
        // Recreate state.json and launch the share daemon WITHOUT TUNNEL_SHARE_RECORD.
        let shared: Value = serde_json::from_slice(&std::fs::read(dir.join("share.json")).unwrap()).unwrap();
        std::fs::write(
            dir.join("state.json"),
            serde_json::json!({"server":server.ws,"token":shared["token"],"ports":[3000],"revoked":false,
                "replaced":false,"tunnel_id":id(&share),"host_template":null})
            .to_string(),
        )
        .unwrap();
        let mut cmd = machine.daemon(&dir);
        if default_layout {
            cmd.env("HOME", &machine.root);
        }
        let mut daemon = Process::new(cmd.spawn().unwrap(), false);
        wait_for(|| server.data.lock().unwrap().sessions[id(&share)] == 2).await;

        server.replace(id(&share));
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(10), daemon.wait()).await.unwrap().unwrap().code(),
            Some(4)
        );
        let saved: Value = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
        assert_eq!(saved["replaced"], true, "default_layout={default_layout}");

        // Wipe runtime dir and start supervisor: must NOT reconnect.
        std::fs::remove_dir_all(&dir).unwrap();
        let mut service = supervisor(&machine).await;
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert_eq!(server.data.lock().unwrap().sessions[id(&share)], 2);
        terminate(&mut service).await;
    }
}

/// Updating a live confirmed share with `share --to` reuses the running daemon
/// and must preserve its durable confirmation across status and reboot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_share_to_preserves_durable_confirmation_across_status_and_runtime_loss() {
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let share = machine.json(&["share", "3000", "--json"]).await;
    let dir = machine.share_dir(id(&share));
    let record = machine.root.join("registry").join(format!("{}.json", id(&share)));
    let saved = || serde_json::from_slice::<Value>(&std::fs::read(&record).unwrap()).unwrap();
    let claim = saved()["confirmed_start_id"].as_str().unwrap().to_string();

    machine.json(&["share", "5173", "--to", id(&share), "--json"]).await;
    assert_eq!(saved()["confirmed_start_id"].as_str(), Some(claim.as_str()));
    assert_eq!(saved().get("legacy_unconfirmed"), None);

    // Listing while live must not downgrade the confirmed daemon.
    let status = machine.json(&["status", "--json"]).await;
    assert_eq!(status["shares"][0]["connected"], true);
    assert_eq!(saved().get("legacy_unconfirmed"), None);
    assert_eq!(saved()["confirmed_start_id"].as_str(), Some(claim.as_str()));

    // Clean stop + volatile runtime wipe -> supervisor still restores it.
    ipc(&dir, serde_json::json!({"type":"stop"})).await;
    drop(daemon_lock(&dir).await);
    std::fs::remove_dir_all(&dir).unwrap();
    let mut service = supervisor(&machine).await;
    wait_for(|| server.data.lock().unwrap().sessions[id(&share)] == 2).await;
    assert_eq!(saved()["replaced"], false);
    terminate(&mut service).await;
}
