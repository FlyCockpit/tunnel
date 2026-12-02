use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

const BIN: &str = env!("CARGO_BIN_EXE_tunnel");

/// Own long-lived CLI processes through assertion unwinding as well as normal exit.
pub struct Process {
    child: Child,
    group: bool,
}
impl Process {
    pub fn new(child: Child, group: bool) -> Self {
        Self { child, group }
    }
}
impl std::ops::Deref for Process {
    type Target = Child;
    fn deref(&self) -> &Child {
        &self.child
    }
}
impl std::ops::DerefMut for Process {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.child
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        let Some(pid) = self.child.id() else { return };
        let target = if self.group { -(pid as i32) } else { pid as i32 };
        // SAFETY: this unreaped child (and its private group) belongs to the test.
        unsafe {
            libc::kill(target, libc::SIGTERM);
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(6);
        while self.child.try_wait().ok().flatten().is_none() {
            if std::time::Instant::now() >= deadline {
                // SAFETY: the child has not been reaped, so its PID cannot be reused.
                unsafe {
                    libc::kill(target, libc::SIGKILL);
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

pub struct Machine {
    pub root: PathBuf,
    ice_port: u16,
    explicit: bool,
    runtime: PathBuf,
}

impl Machine {
    pub fn new(api: &str, ws: &str) -> Self {
        let root = PathBuf::from(format!("/tmp/tn-{:x}", rand::random::<u32>()));
        std::fs::create_dir_all(root.join("config/tunnel")).unwrap();
        std::fs::write(
            root.join("config/tunnel/login.json"),
            serde_json::to_vec(&serde_json::json!({
                "name":"test-machine", "api":api,"server":ws,"token":"tncli_test-only"
            }))
            .unwrap(),
        )
        .unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        Self { runtime: root.clone(), root, ice_port: port, explicit: true }
    }

    pub fn new_default(api: &str, ws: &str) -> Self {
        let mut machine = Self::new(api, ws);
        machine.explicit = false;
        machine.move_runtime("run-a");
        machine
    }
    pub fn move_runtime(&mut self, name: &str) {
        self.runtime = self.root.join(name);
        std::fs::create_dir(&self.runtime).unwrap();
    }
    pub fn state_root(&self) -> PathBuf {
        if self.explicit { self.root.clone() } else { self.runtime.join("tunnel") }
    }

    fn std_command(&self, args: &[&str]) -> std::process::Command {
        let mut cmd = std::process::Command::new(BIN);
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.root)
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("XDG_RUNTIME_DIR", &self.runtime)
            .env("TUNNEL_ICE_PORT", self.ice_port.to_string())
            .env("TUNNEL_SHARE_PASSWORD", "synthetic-test-password");
        if self.explicit {
            cmd.arg("--state-dir").arg(&self.root);
        }
        cmd.args(args);
        cmd
    }

    pub fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::from(self.std_command(args));
        cmd.kill_on_drop(true);
        cmd
    }

    /// A share's daemon, run in the foreground.
    pub fn daemon(&self, dir: &Path) -> Command {
        let mut cmd = Command::new(BIN);
        cmd.kill_on_drop(true)
            .env_clear()
            .env("TUNNEL_ICE_PORT", self.ice_port.to_string())
            .args(["daemon", "--share-daemon", "--state-dir"])
            .arg(dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd
    }

    pub async fn run(&self, args: &[&str]) -> std::process::Output {
        tokio::time::timeout(Duration::from_secs(25), self.command(args).output()).await.expect("CLI timeout").unwrap()
    }

    pub async fn json(&self, args: &[&str]) -> Value {
        let output = self.run(args).await;
        assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
        serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|e| panic!("{args:?}: {e}: {}", String::from_utf8_lossy(&output.stdout)))
    }

    pub async fn foreground(&self, flag: &str) -> (Process, Value) {
        let mut child = Process::new(
            self.command(&["share", "9090", flag, "--name", "foreground", "--json"])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
            false,
        );
        let mut line = String::new();
        tokio::time::timeout(
            Duration::from_secs(25),
            BufReader::new(child.stdout.take().unwrap()).read_line(&mut line),
        )
        .await
        .expect("foreground setup timeout")
        .unwrap();
        assert!(!line.is_empty(), "foreground command exited before printing a share");
        (child, serde_json::from_str(&line).unwrap())
    }

    pub fn share_dir(&self, id: &str) -> PathBuf {
        self.state_root().join("shares").join(id)
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        // Also runs after assertion failures. Other runtime workers keep the fake API serving.
        let mut cmd = self.std_command(&["unshare", "--all"]);
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
        if let Ok(mut child) = cmd.spawn() {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            loop {
                if child.try_wait().ok().flatten().is_some() {
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        stop_sockets(&self.state_root());
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn stop_sockets(root: &Path) {
    use std::io::{Read, Write};
    let dirs = std::iter::once(root.to_path_buf())
        .chain(std::fs::read_dir(root.join("shares")).into_iter().flatten().flatten().map(|d| d.path()));
    for dir in dirs {
        if let Ok(mut sock) = std::os::unix::net::UnixStream::connect(dir.join("daemon.sock")) {
            let _ = sock.set_read_timeout(Some(Duration::from_secs(1)));
            let _ = sock.write_all(b"{\"type\":\"stop\"}\n");
            let _ = sock.read(&mut [0; 1024]);
        }
        // A Stop reply precedes the daemon's exit and state removal.
        if let Ok(lock) = std::fs::OpenOptions::new().write(true).open(dir.join("daemon.lock")) {
            use std::os::fd::AsRawFd;
            let deadline = std::time::Instant::now() + Duration::from_secs(4);
            // SAFETY: the file owns this descriptor throughout the bounded wait.
            while unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                if std::time::Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

pub fn id(value: &Value) -> &str {
    value["tunnel"].as_str().unwrap()
}

pub async fn ipc(root: &Path, request: Value) -> Value {
    use tokio::io::AsyncWriteExt;
    let mut sock = tokio::net::UnixStream::connect(root.join("daemon.sock")).await.unwrap();
    sock.write_all(format!("{request}\n").as_bytes()).await.unwrap();
    let mut response = String::new();
    BufReader::new(sock).read_line(&mut response).await.unwrap();
    let response: Value = serde_json::from_str(&response).unwrap();
    assert_eq!(response["type"], "status");
    response
}

/// Stop replies precede state removal; only the released lock proves exit.
pub async fn daemon_lock(dir: &Path) -> std::fs::File {
    use std::os::fd::AsRawFd;
    let lock =
        std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("daemon.lock")).unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            // SAFETY: lock owns the fd throughout the wait and after return.
            if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                break;
            }
            assert_eq!(std::io::Error::last_os_error().kind(), std::io::ErrorKind::WouldBlock);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("daemon did not exit");
    lock
}
