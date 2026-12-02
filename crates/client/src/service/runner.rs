//! All manager commands have a deadline and bounded, concurrently drained output.
use anyhow::{Context, bail};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

pub(super) struct Output {
    pub(super) code: Option<i32>,
    pub(super) stdout: String,
    pub(super) stderr: String,
}
impl Output {
    pub(super) fn success(&self) -> bool {
        self.code == Some(0)
    }
}
pub(super) trait Runner {
    fn run(&mut self, program: &str, args: &[&str]) -> anyhow::Result<Output>;
    fn pause(&mut self) {
        std::thread::sleep(Duration::from_millis(100));
    }
}
pub(super) struct System {
    runtime: Option<PathBuf>,
}
impl System {
    pub(super) fn new(runtime: Option<PathBuf>) -> Self {
        Self { runtime }
    }
}
fn nonblocking(pipe: &impl AsRawFd) -> std::io::Result<()> {
    // SAFETY: pipe owns this descriptor; only its file status flags change.
    unsafe {
        let flags = libc::fcntl(pipe.as_raw_fd(), libc::F_GETFL);
        if flags < 0 || libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}
fn capture(mut pipe: impl Read, stop: Arc<AtomicBool>) -> String {
    let mut kept = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
            Ok(n) => {
                let left = (16 * 1024usize).saturating_sub(kept.len());
                kept.extend_from_slice(&buf[..n.min(left)]);
                if kept.len() == 16 * 1024 && stop.load(Ordering::Acquire) {
                    break;
                }
            }
        }
    }
    String::from_utf8_lossy(&kept).into_owned()
}
impl Runner for System {
    fn run(&mut self, program: &str, args: &[&str]) -> anyhow::Result<Output> {
        use std::os::unix::process::CommandExt;
        let mut cmd = Command::new(program);
        cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        if let Some(path) = &self.runtime {
            cmd.env("XDG_RUNTIME_DIR", path);
        }
        // A process group lets timeout kill descendants holding the capture pipes too.
        cmd.process_group(0);
        let mut child = cmd.spawn().with_context(|| format!("running {program}"))?;
        let stdout = child.stdout.take().context("missing command stdout")?;
        let stderr = child.stderr.take().context("missing command stderr")?;
        if let Err(e) = nonblocking(&stdout).and_then(|_| nonblocking(&stderr)) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e.into());
        }
        let stop = Arc::new(AtomicBool::new(false));
        let out_stop = stop.clone();
        let err_stop = stop.clone();
        let out = std::thread::spawn(move || capture(stdout, out_stop));
        let err = std::thread::spawn(move || capture(stderr, err_stop));
        let deadline = Instant::now() + Duration::from_secs(5);
        let result = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status.code()),
                Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
                Ok(None) => break Err(anyhow::anyhow!("{program} timed out after 5s")),
                Err(error) => break Err(error.into()),
            }
        };
        // SAFETY: this process group belongs to our child, not the caller's group.
        if result.is_err() {
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
        }
        let _ = child.wait();
        stop.store(true, Ordering::Release);
        let stdout = out.join().unwrap_or_default();
        let stderr = err.join().unwrap_or_default();
        Ok(Output { code: result?, stdout, stderr })
    }
}
pub(super) fn require(r: &mut dyn Runner, program: &str, args: &[&str]) -> anyhow::Result<Output> {
    let output = r.run(program, args)?;
    if !output.success() {
        bail!("{program} {} failed: {}", args.join(" "), crate::paths::terminal_text(output.stderr.trim()));
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn service_runner_bounds_output_and_kills_on_timeout() {
        let mut runner = System::new(None);
        let output = runner
            .run(
                "/bin/sh",
                &["-c", "i=0; while [ $i -lt 20000 ]; do printf '0123456789'; i=$((i+1)); done; printf error >&2"],
            )
            .unwrap();
        assert!(output.success());
        assert_eq!(output.stdout.len(), 16 * 1024);
        assert_eq!(output.stderr, "error");
        let began = Instant::now();
        let error = runner.run("/bin/sh", &["-c", "sleep 30"]).err().expect("timeout required");
        assert!(error.to_string().contains("timed out"));
        assert!(began.elapsed() < Duration::from_secs(8));
    }
}
