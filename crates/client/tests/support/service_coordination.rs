use super::*;
use std::os::fd::AsRawFd;
use std::path::Path;

fn hold(path: &Path) -> std::fs::File {
    let file = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(path).unwrap();
    // SAFETY: the test owns this file descriptor for the lifetime of the lock.
    assert_eq!(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
    file
}
pub(super) fn held(path: &Path) -> bool {
    let file = std::fs::OpenOptions::new().write(true).open(path);
    // SAFETY: this probe owns its descriptor; a successful probe releases on drop.
    file.is_ok_and(|file| unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0)
}
fn spawn(machine: &Machine, args: &[&str]) -> Process {
    Process::new(
        machine.command(args).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap(),
        false,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistent_failed_unshare_waits_for_durable_mark_before_stop_and_reboot() {
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let share = machine.json(&["share", "3000", "--json"]).await;
    let dir = machine.share_dir(id(&share));
    let registry = machine.root.join("registry");
    let record = registry.join(format!("{}.json", id(&share)));
    let lock = hold(&registry.join("registry.lock"));
    let before = std::fs::read(&record).unwrap();
    let mut deletion = spawn(&machine, &["unshare", id(&share)]);
    wait_for(|| held(&dir.join("operation.lock"))).await;
    // Exhaust the bounded retry: marking failure must leave the daemon serving.
    let status = tokio::time::timeout(Duration::from_secs(7), deletion.wait()).await.unwrap().unwrap();
    assert!(!status.success());
    assert_eq!(std::fs::read(&record).unwrap(), before);
    ipc(&dir, serde_json::json!({"type":"status"})).await;
    assert!(server.contains(id(&share)));
    drop(lock);
    // Now release transient contention while unshare is pending. At the DELETE
    // barrier the mark must already be durable, even though DELETE will fail.
    let lock = hold(&registry.join("registry.lock"));
    server.data.lock().unwrap().fail_delete = true;
    let gate = server.pause("DELETE", &format!("/v1/tunnels/{}", id(&share)));
    let mut deletion = spawn(&machine, &["unshare", id(&share)]);
    wait_for(|| held(&dir.join("operation.lock"))).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(deletion.try_wait().unwrap().is_none());
    assert_eq!(std::fs::read(&record).unwrap(), before);
    ipc(&dir, serde_json::json!({"type":"status"})).await;
    drop(lock);
    gate.entered().await;
    assert_eq!(serde_json::from_slice::<Value>(&std::fs::read(&record).unwrap()).unwrap()["removing"], true);
    gate.release();
    assert!(!deletion.wait().await.unwrap().success());
    drop(daemon_lock(&dir).await);
    std::fs::remove_dir_all(&dir).unwrap();
    let mut service = supervisor(&machine).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(service_status(&machine).await["status"]["shares"][0]["removing"], true);
    assert_eq!(server.data.lock().unwrap().sessions[id(&share)], 1);
    assert!(!dir.exists());
    terminate(&mut service).await;
    server.data.lock().unwrap().fail_delete = false;
    assert!(machine.run(&["unshare", id(&share)]).await.status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistent_port_and_name_updates_retry_registry_contention() {
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let share = machine.json(&["share", "3000", "--json"]).await;
    let record = machine.root.join("registry").join(format!("{}.json", id(&share)));
    let gate = server.pause("PATCH", &format!("/v1/tunnels/{}", id(&share)));
    let mut update = spawn(&machine, &["share", "5173", "--to", id(&share), "--name", "renamed", "--json"]);
    gate.entered().await;
    let lock = hold(&machine.root.join("registry/registry.lock"));
    gate.release();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(update.try_wait().unwrap().is_none());
    drop(lock);
    assert!(update.wait().await.unwrap().success());
    let saved: Value = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    assert_eq!(saved["ports"], serde_json::json!([3000, 5173]));
    assert_eq!(saved["name"], "renamed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistent_supervisor_and_to_reserve_one_destination_across_runtime_roots() {
    let server = server::Server::start().await;
    let mut machine = Machine::new_default(&server.api, &server.ws);
    let share = machine.json(&["share", "3000", "--json"]).await;
    let old = machine.share_dir(id(&share));
    ipc(&old, serde_json::json!({"type":"stop"})).await;
    drop(daemon_lock(&old).await);
    std::fs::remove_dir_all(&old).unwrap();
    machine.move_runtime("cli-root");
    let gate = server.pause("GET", &format!("/v1/tunnels/{}", id(&share)));
    let mut update = spawn(&machine, &["share", "5173", "--to", id(&share), "--json"]);
    // --to has prepared and published its destination, but has not spawned.
    gate.entered().await;
    let other = machine.root.join("manager-root");
    std::fs::create_dir(&other).unwrap();
    let log = std::fs::File::create(machine.root.join("other-service.log")).unwrap();
    let mut service = Process::new(
        machine
            .command(&["service", "run"])
            .env("XDG_RUNTIME_DIR", &other)
            .process_group(0)
            .stdout(std::process::Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap(),
        true,
    );
    wait_for(|| other.join("tunnel/service.sock").exists()).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(server.data.lock().unwrap().sessions[id(&share)], 1);
    assert!(!other.join("tunnel/shares").exists());
    gate.release();
    assert!(update.wait().await.unwrap().success());
    wait_for(|| server.data.lock().unwrap().sessions[id(&share)] == 2).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(server.data.lock().unwrap().sessions[id(&share)], 2);
    assert!(!other.join("tunnel/shares").exists());
    terminate(&mut service).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistent_forget_retries_registry_contention_after_server_delete() {
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let share = machine.json(&["share", "3000", "--json"]).await;
    let record = machine.root.join("registry").join(format!("{}.json", id(&share)));
    let gate = server.pause("DELETE", &format!("/v1/tunnels/{}", id(&share)));
    let mut deletion = spawn(&machine, &["unshare", id(&share)]);
    gate.entered().await;
    let lock = hold(&machine.root.join("registry/registry.lock"));
    gate.release();
    wait_for(|| !server.contains(id(&share))).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(deletion.try_wait().unwrap().is_none());
    assert_eq!(serde_json::from_slice::<Value>(&std::fs::read(&record).unwrap()).unwrap()["removing"], true);
    drop(lock);
    assert!(deletion.wait().await.unwrap().success());
    assert!(!record.exists() && !machine.share_dir(id(&share)).exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistent_partial_unshare_rereads_destination_after_cross_root_restore() {
    let server = server::Server::start().await;
    let mut machine = Machine::new_default(&server.api, &server.ws);
    let share = machine.json(&["share", "3000", "5173", "--name", "crossroot", "--json"]).await;
    let old = machine.share_dir(id(&share));
    ipc(&old, serde_json::json!({"type":"stop"})).await;
    drop(daemon_lock(&old).await);
    std::fs::remove_dir_all(&old).unwrap();
    machine.move_runtime("cli-root");
    // Name refresh pauses after discovery captured the old registry location.
    let gate = server.pause("GET", &format!("/v1/tunnels/{}", id(&share)));
    let mut removal = spawn(&machine, &["unshare", "crossroot", "3000"]);
    gate.entered().await;
    let other = machine.root.join("manager-root");
    std::fs::create_dir(&other).unwrap();
    let log = std::fs::File::create(machine.root.join("other-service.log")).unwrap();
    let mut service = Process::new(
        machine
            .command(&["service", "run"])
            .env("XDG_RUNTIME_DIR", &other)
            .process_group(0)
            .stdout(std::process::Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap(),
        true,
    );
    let restored = other.join("tunnel/shares").join(id(&share));
    wait_for(|| restored.join("daemon.sock").exists()).await;
    wait_for(|| server.data.lock().unwrap().sessions[id(&share)] == 2).await;
    gate.release();
    assert!(removal.wait().await.unwrap().success());
    let status = ipc(&restored, serde_json::json!({"type":"status"})).await;
    assert_eq!(status["status"]["ports"].as_array().unwrap().len(), 1);
    assert_eq!(status["status"]["ports"][0]["port"], 5173);
    assert!(!machine.share_dir(id(&share)).exists());
    let record = machine.root.join(".local/state/tunnel/shares").join(format!("{}.json", id(&share)));
    let saved: Value = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    assert_eq!(saved["runtime_dir"], restored.to_str().unwrap());
    assert_eq!(saved["ports"], serde_json::json!([5173]));
    machine.json(&["share", "9090", "--to", id(&share), "--json"]).await;
    let status = ipc(&restored, serde_json::json!({"type":"status"})).await;
    assert_eq!(status["status"]["ports"].as_array().unwrap().len(), 2);
    assert_eq!(server.data.lock().unwrap().sessions[id(&share)], 2);
    assert!(!machine.share_dir(id(&share)).exists());
    terminate(&mut service).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistent_unshare_refuses_readable_but_unwritable_registry_before_stop() {
    use std::os::unix::fs::PermissionsExt;
    let server = server::Server::start().await;
    let machine = Machine::new(&server.api, &server.ws);
    let share = machine.json(&["share", "3000", "--json"]).await;
    let dir = machine.share_dir(id(&share));
    let registry = machine.root.join("registry");
    let record = registry.join(format!("{}.json", id(&share)));
    let before = std::fs::read(&record).unwrap();
    // A readable registry and writable runtime must not bypass the durable mark.
    std::fs::set_permissions(&registry, std::fs::Permissions::from_mode(0o500)).unwrap();
    server.data.lock().unwrap().fail_delete = true;
    let whole = machine.run(&["unshare", id(&share)]).await;
    let last_port = machine.run(&["unshare", id(&share), "3000"]).await;
    // Restore permissions before assertions so fixture cleanup also works on failure.
    std::fs::set_permissions(&registry, std::fs::Permissions::from_mode(0o700)).unwrap();
    for result in [whole, last_port] {
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("no daemon stopped"));
        assert_eq!(std::fs::read(&record).unwrap(), before);
    }
    let status = ipc(&dir, serde_json::json!({"type":"status"})).await;
    assert_eq!(status["status"]["ports"][0]["port"], 3000);
    assert!(server.contains(id(&share)));
    // A subsequent accepted stop with failed DELETE must persist its mark and
    // remain suppressed after runtime loss and restored registry writability.
    assert!(!machine.run(&["unshare", id(&share)]).await.status.success());
    assert_eq!(serde_json::from_slice::<Value>(&std::fs::read(&record).unwrap()).unwrap()["removing"], true);
    drop(daemon_lock(&dir).await);
    std::fs::remove_dir_all(&dir).unwrap();
    let mut service = supervisor(&machine).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(!dir.exists());
    assert_eq!(server.data.lock().unwrap().sessions[id(&share)], 1);
    terminate(&mut service).await;
    server.data.lock().unwrap().fail_delete = false;
    assert!(machine.run(&["unshare", id(&share)]).await.status.success());
}
