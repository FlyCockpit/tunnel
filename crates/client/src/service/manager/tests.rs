use super::super::runner::Output;
use super::*;
use crate::service::manager::*;
use std::path::PathBuf;

struct Fixture(Context);
impl Fixture {
    fn new(platform: Platform) -> Self {
        let home = std::env::temp_dir().join(format!("tn-manager-{:x}", rand::random::<u64>()));
        std::fs::create_dir(&home).unwrap();
        Self(Context {
            platform,
            uid: 1000,
            user: "example".into(),
            file: home.join("config/tunnel.service"),
            brew_file: home.join("brew.service"),
            logs: home.join("logs"),
            runtime: None,
            config: None,
            state_override: false,
            home,
        })
    }
    fn definition(&self) {
        files::private_tree(self.0.file.parent().unwrap()).unwrap();
        files::atomic(&self.0.file, format!("# {}\n", render::MARKER).as_bytes()).unwrap();
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0.home);
    }
}
#[derive(Default)]
struct Fake {
    calls: Vec<String>,
    active: bool,
    enabled: bool,
    linger: bool,
    refuse_linger: bool,
    fail: Option<String>,
    timeout: Option<String>,
    gui: bool,
    user: bool,
    gui_loaded: bool,
    user_loaded: bool,
    unit_path: Option<String>,
    bootstrap_failures: usize,
    brew: bool,
    states: std::collections::VecDeque<(i32, &'static str)>,
    bootout_in_progress: bool,
    bootout_checks: u8,
}
fn output(code: i32, text: &str) -> Output {
    Output {
        code: Some(code),
        stdout: text.into(),
        stderr: if code == 0 { String::new() } else { "synthetic failure".into() },
    }
}
impl Fake {
    fn at(f: &Fixture) -> Self {
        Self { unit_path: Some(f.0.file.parent().unwrap().to_str().unwrap().into()), ..Self::default() }
    }
}
impl Runner for Fake {
    fn pause(&mut self) {}
    fn run(&mut self, program: &str, args: &[&str]) -> anyhow::Result<Output> {
        let call = format!("{program} {}", args.join(" "));
        self.calls.push(call.clone());
        if self.timeout.as_ref() == Some(&call) {
            anyhow::bail!("synthetic manager timeout");
        }
        if self.fail.as_ref() == Some(&call) {
            return Ok(output(1, ""));
        }
        if program == "systemctl" {
            if args.last() == Some(&"homebrew.tunnel.service") && args.get(1) == Some(&"is-enabled") {
                return Ok(output(if self.brew { 0 } else { 1 }, ""));
            }
            if args.last() == Some(&"--property=UnitPath") {
                return Ok(output(0, &format!("UnitPath={}", self.unit_path.as_deref().unwrap_or("/not-searched"))));
            }
            return Ok(match args.get(1).copied() {
                Some("is-active") => {
                    if let Some((code, state)) = self.states.pop_front() {
                        output(code, state)
                    } else {
                        output(if self.active { 0 } else { 3 }, if self.active { "active" } else { "inactive" })
                    }
                }
                Some("is-enabled") => output(if self.enabled { 0 } else { 1 }, ""),
                Some("start" | "restart") => {
                    self.active = true;
                    output(0, "")
                }
                Some("enable") => {
                    self.enabled = true;
                    output(0, "")
                }
                Some("stop") => {
                    self.active = false;
                    output(0, "")
                }
                Some("disable") => {
                    self.enabled = false;
                    output(0, "")
                }
                _ => output(0, "Version=256"),
            });
        }
        if program == "loginctl" {
            if args.first() == Some(&"--no-ask-password") {
                if !self.refuse_linger {
                    self.linger = true;
                }
                return Ok(output(if self.refuse_linger { 1 } else { 0 }, ""));
            }
            return Ok(output(0, if self.linger { "Linger=yes" } else { "Linger=no" }));
        }
        if program == "launchctl" {
            if args.first() == Some(&"print") {
                if args[1].contains("homebrew.mxcl") {
                    return Ok(output(if self.brew { 0 } else { 113 }, ""));
                }
                let yes = if args[1].ends_with("/com.flycockpit.tunnel") {
                    if self.bootout_checks > 0 {
                        self.bootout_checks -= 1;
                        true
                    } else {
                        if args[1].starts_with("gui/") { self.gui_loaded } else { self.user_loaded }
                    }
                } else if args[1].starts_with("gui/") {
                    self.gui
                } else {
                    self.user
                };
                let mut result = output(if yes { 0 } else { 113 }, if yes { "state = running\npid = 100" } else { "" });
                if !yes {
                    result.stderr = "Could not find domain for synthetic fixture".into();
                }
                return Ok(result);
            }
            if args.first() == Some(&"bootout") {
                if args[1].starts_with("gui/") {
                    self.gui_loaded = false;
                } else {
                    self.user_loaded = false;
                }
                if self.bootout_in_progress {
                    self.bootout_checks = 2;
                    return Ok(output(36, ""));
                }
            }
            if args.first() == Some(&"bootstrap") {
                if self.bootstrap_failures > 0 {
                    self.bootstrap_failures -= 1;
                    return Ok(output(5, ""));
                }
                if args[1].starts_with("gui/") {
                    self.gui_loaded = true;
                } else {
                    self.user_loaded = true;
                }
            }
            return Ok(output(0, ""));
        }
        panic!("unexpected command {call}")
    }
}
#[tokio::test]
async fn service_linux_fresh_active_linger_sequences() {
    for active in [false, true] {
        for linger in [false, true] {
            for refuse in [false, true] {
                let f = Fixture::new(Platform::Linux);
                let mut r = Fake { active, linger, refuse_linger: refuse, ..Fake::at(&f) };
                install(&f.0, &mut r, true).unwrap();
                assert!(f.0.file.exists());
                let commands = r.calls.join("\n");
                let sequence = [
                    "systemctl --user show --property=Version",
                    "systemctl --user is-active tunnel.service",
                    "systemctl --user daemon-reload",
                    "systemctl --user enable tunnel.service",
                    if active {
                        "systemctl --user restart tunnel.service"
                    } else {
                        "systemctl --user start tunnel.service"
                    },
                    "systemctl --user is-enabled tunnel.service",
                    "systemctl --user is-active tunnel.service",
                ];
                let mut offset = 0;
                for call in sequence {
                    offset += commands[offset..].find(call).unwrap() + call.len();
                }
                assert_eq!(r.calls.iter().filter(|c| c.contains("enable-linger")).count(), usize::from(!linger));
                assert_eq!(r.linger, linger || !refuse);
                r.calls.clear();
                uninstall(&f.0, &mut r).unwrap();
                assert!(!f.0.file.exists());
                assert_eq!(
                    r.calls,
                    [
                        "systemctl --user show --property=Version",
                        "systemctl --user stop tunnel.service",
                        "systemctl --user disable tunnel.service",
                        "systemctl --user is-active tunnel.service",
                        "systemctl --user reset-failed tunnel.service",
                        "systemctl --user daemon-reload"
                    ]
                );
            }
        }
    }
}
#[tokio::test]
async fn service_linux_preflight_and_partial_failures_preserve_definition() {
    for failure in [
        "systemctl --user show --property=Version",
        "systemctl --user show --property=UnitPath",
        "systemctl --user daemon-reload",
        "systemctl --user enable tunnel.service",
        "systemctl --user start tunnel.service",
    ] {
        let f = Fixture::new(Platform::Linux);
        let mut r = Fake { fail: Some(failure.into()), ..Fake::at(&f) };
        let err = install(&f.0, &mut r, true).unwrap_err();
        assert_eq!(f.0.file.exists(), !failure.contains("--property"));
        if !failure.contains("--property") {
            assert!(format!("{err:#}").contains("finished: unit written"));
        }
    }
    for failure in [
        "systemctl --user show --property=Version",
        "systemctl --user stop tunnel.service",
        "systemctl --user disable tunnel.service",
        "systemctl --user is-active tunnel.service",
    ] {
        let f = Fixture::new(Platform::Linux);
        f.definition();
        let mut r = Fake { active: true, fail: Some(failure.into()), ..Fake::at(&f) };
        assert!(uninstall(&f.0, &mut r).is_err());
        assert!(f.0.file.exists());
    }
}
#[tokio::test]
async fn service_refuses_root_foreign_file_custom_state_and_homebrew() {
    let mut f = Fixture::new(Platform::Linux);
    let mut r = Fake::at(&f);
    f.0.uid = 0;
    assert!(install(&f.0, &mut r, true).unwrap_err().to_string().contains("root"));
    assert!(r.calls.is_empty());
    f.0.uid = 1000;
    f.0.state_override = true;
    assert!(install(&f.0, &mut r, true).is_err());
    assert!(r.calls.is_empty());
    f.0.state_override = false;
    std::fs::create_dir_all(f.0.file.parent().unwrap()).unwrap();
    std::fs::write(&f.0.file, "foreign").unwrap();
    assert!(install(&f.0, &mut r, true).is_err());
    assert!(uninstall(&f.0, &mut r).is_err());
    assert!(r.calls.is_empty());
    std::fs::remove_file(&f.0.file).unwrap();
    std::fs::write(&f.0.brew_file, "homebrew").unwrap();
    assert!(install(&f.0, &mut r, true).unwrap_err().to_string().contains("Homebrew"));
    assert!(!f.0.file.exists());
    std::fs::remove_file(&f.0.brew_file).unwrap();
    r.brew = true;
    assert!(install(&f.0, &mut r, true).is_err());
    assert!(!f.0.file.exists());
}
#[tokio::test]
async fn service_launchd_gui_user_none_reload_retry_and_uninstall() {
    for gui in [true, false] {
        let f = Fixture::new(Platform::Mac);
        let mut r = Fake { gui, user: true, gui_loaded: gui, user_loaded: !gui, bootstrap_failures: 1, ..Fake::at(&f) };
        install(&f.0, &mut r, true).unwrap();
        let domain = if gui { "gui/1000" } else { "user/1000" };
        assert!(r.calls.contains(&format!("launchctl bootout {domain}/com.flycockpit.tunnel")));
        assert_eq!(r.calls.iter().filter(|s| s.starts_with("launchctl bootstrap")).count(), 2);
        assert!(r.calls.contains(&format!("launchctl kickstart {domain}/com.flycockpit.tunnel")));
        uninstall(&f.0, &mut r).unwrap();
        assert!(!f.0.file.exists() && !f.0.logs.exists());
    }
    let f = Fixture::new(Platform::Mac);
    let mut r = Fake::at(&f);
    assert!(install(&f.0, &mut r, true).unwrap_err().to_string().contains("no reachable"));
    assert!(!f.0.file.exists());
    f.definition();
    assert!(uninstall(&f.0, &mut r).is_err());
    assert!(f.0.file.exists());
}
#[tokio::test]
async fn service_launchd_bootout_failure_and_homebrew_keep_files() {
    let f = Fixture::new(Platform::Mac);
    f.definition();
    let mut r = Fake {
        gui: true,
        gui_loaded: true,
        fail: Some("launchctl bootout gui/1000/com.flycockpit.tunnel".into()),
        ..Fake::at(&f)
    };
    assert!(uninstall(&f.0, &mut r).is_err());
    assert!(f.0.file.exists());
    r.brew = true;
    assert!(install(&f.0, &mut r, true).is_err());
    assert!(f.0.file.exists());
}

#[test]
fn service_rendering_hostile_paths_and_binary_rules() {
    let exe = PathBuf::from("/Applications/Tunnel % $HOME & < >.app/tunnel");
    let env = std::path::Path::new("/home/example/quote\" slash\\ $HOME %h");
    let unit = render::unit(&exe, Some(env), None).unwrap();
    // `:` keeps systemd from expanding `$` in the path.
    assert!(unit.contains("ExecStart=:\"/Applications/Tunnel %% $HOME"), "{unit}");
    assert!(unit.contains("%%") && unit.contains("$HOME") && unit.contains("\\\"") && unit.contains("\\\\"));
    assert!(!unit.contains("network-online") && !unit.contains("PATH="));
    assert_eq!(render::binary(unit.as_bytes()), Some(exe.clone()));
    let plist = render::plist(&exe, env, Some(env)).unwrap();
    for escaped in ["&amp;", "&lt;", "&gt;", "&quot;"] {
        assert!(plist.contains(escaped));
    }
    assert_eq!(render::binary(plist.as_bytes()), Some(exe));
    for bad in ["/a\nb", "/a\rb", "/a\0b"] {
        assert!(render::unit(std::path::Path::new(bad), None, None).is_err());
    }
    use std::os::unix::ffi::OsStringExt;
    let bad = PathBuf::from(std::ffi::OsString::from_vec(vec![b'/', 255]));
    assert!(render::plist(&bad, env, None).is_err());
    assert!(render::unit(std::path::Path::new("/a/quote\"tunnel"), None, None).is_err());
    for bad in [
        "/tmp/tunnel",
        "/var/tmp/tunnel",
        "/private/tmp/tunnel",
        "/private/var/tmp/tunnel",
        "/dev/shm/tunnel",
        "/repo/target/debug/tunnel",
        "/repo/target/release/tunnel",
        "/custom/temp/tunnel",
    ] {
        assert!(
            super::super::locations::check_binary(
                std::path::Path::new(bad),
                false,
                Some(std::path::Path::new("/custom/temp"))
            )
            .is_err(),
            "{bad}"
        );
        assert!(super::super::locations::check_binary(std::path::Path::new(bad), true, None).is_ok());
    }
    assert!(super::super::locations::check_binary(std::path::Path::new("/usr/local/bin/tunnel"), false, None).is_ok());
}

#[tokio::test]
async fn service_login_starts_installed_service_and_homebrew() {
    let f = Fixture::new(Platform::Linux);
    f.definition();
    let mut r = Fake::at(&f);
    restart_after_login(&f.0, &mut r).unwrap();
    assert!(r.calls.contains(&"systemctl --user start tunnel.service".into()));
    std::fs::remove_file(&f.0.file).unwrap();
    std::fs::write(&f.0.brew_file, b"homebrew").unwrap();
    r.calls.clear();
    r.active = false;
    restart_after_login(&f.0, &mut r).unwrap();
    assert!(r.calls.contains(&"systemctl --user start homebrew.tunnel.service".into()));
}

#[test]
fn service_summary_reports_linger_and_unreachable_state() {
    let f = Fixture::new(Platform::Linux);
    let mut r = Fake::at(&f);
    assert_eq!(summary(&f.0, &mut r).unwrap()["installed"], false);
    assert!(r.calls.is_empty());
    f.definition();
    let value = summary(&f.0, &mut r).unwrap();
    assert_eq!(value, serde_json::json!({"installed":true,"running":false,"linger":false}));
    r.fail = Some("systemctl --user is-active tunnel.service".into());
    assert!(summary(&f.0, &mut r).unwrap()["running"].is_null());
    let value = brew_summary(&f.0, &mut r).unwrap();
    assert_eq!(value, serde_json::json!({"installed":true,"running":false,"linger":false}));
}

#[tokio::test]
async fn service_linux_transitions_and_start_limit_reset() {
    let f = Fixture::new(Platform::Linux);
    let mut r = Fake { states: [(3, "activating")].into(), ..Fake::at(&f) };
    install(&f.0, &mut r, true).unwrap();
    assert!(r.calls.iter().any(|s| s == "systemctl --user restart tunnel.service"));
    let reset = r.calls.iter().position(|s| s.contains("reset-failed")).unwrap();
    let restart = r.calls.iter().position(|s| s == "systemctl --user restart tunnel.service").unwrap();
    assert!(reset < restart);
    r.states = [(3, "activating"), (3, "deactivating"), (3, "inactive")].into();
    r.calls.clear();
    // Missing units can reject reset-failed; cleanup must still complete.
    r.fail = Some("systemctl --user reset-failed tunnel.service".into());
    uninstall(&f.0, &mut r).unwrap();
    assert_eq!(r.calls.iter().filter(|s| s.contains("is-active")).count(), 3);
    assert!(!f.0.file.exists());
    r.fail = None;
    r.states = [(3, "failed")].into();
    install(&f.0, &mut r, true).unwrap();
    let reset = r.calls.iter().rposition(|s| s.contains("reset-failed")).unwrap();
    let start = r.calls.iter().rposition(|s| s == "systemctl --user start tunnel.service").unwrap();
    assert!(reset < start);
    r.states = [(3, "deactivating"); 10].into();
    assert!(uninstall(&f.0, &mut r).is_err());
    assert!(f.0.file.exists());
}

#[tokio::test]
async fn service_launchd_in_progress_bootout_waits_for_unload() {
    let f = Fixture::new(Platform::Mac);
    f.definition();
    let mut r = Fake { gui: true, gui_loaded: true, bootout_in_progress: true, ..Fake::at(&f) };
    uninstall(&f.0, &mut r).unwrap();
    assert_eq!(r.bootout_checks, 0);
    assert!(!f.0.file.exists());
}

#[tokio::test]
async fn service_launchd_session_change_discovers_and_unloads_both_domains() {
    let f = Fixture::new(Platform::Mac);
    let mut r = Fake { user: true, ..Fake::at(&f) };
    install(&f.0, &mut r, true).unwrap();
    assert!(r.user_loaded && !r.gui_loaded);
    // A GUI session appears after installation in the user domain.
    r.gui = true;
    r.calls.clear();
    assert_eq!(summary(&f.0, &mut r).unwrap()["running"], true);
    restart_after_login(&f.0, &mut r).unwrap();
    assert!(r.calls.contains(&"launchctl kickstart user/1000/com.flycockpit.tunnel".into()));
    assert!(!r.calls.iter().any(|c| c.starts_with("launchctl bootstrap")));
    uninstall(&f.0, &mut r).unwrap();
    assert!(!r.user_loaded && !r.gui_loaded && !f.0.file.exists());
    // Reinstall migrates all existing jobs into the preferred GUI domain.
    f.definition();
    r.user_loaded = true;
    r.gui_loaded = true;
    r.calls.clear();
    install(&f.0, &mut r, true).unwrap();
    let bootstrap = r.calls.iter().position(|c| c.starts_with("launchctl bootstrap")).unwrap();
    for domain in ["gui", "user"] {
        let bootout = r
            .calls
            .iter()
            .position(|c| c == &format!("launchctl bootout {domain}/1000/com.flycockpit.tunnel"))
            .unwrap();
        assert!(bootout < bootstrap);
    }
    assert!(r.gui_loaded && !r.user_loaded);
    // A second job and an indeterminate reachable domain must prevent deletion.
    r.user_loaded = true;
    r.fail = Some("launchctl print user/1000/com.flycockpit.tunnel".into());
    assert!(uninstall(&f.0, &mut r).is_err());
    assert!(f.0.file.exists() && r.user_loaded && r.gui_loaded);
    assert!(summary(&f.0, &mut r).is_err());
    assert!(restart_after_login(&f.0, &mut r).is_err());
    r.fail = Some("launchctl bootout user/1000/com.flycockpit.tunnel".into());
    assert!(uninstall(&f.0, &mut r).is_err());
    assert!(f.0.file.exists() && r.user_loaded && !r.gui_loaded);
    r.fail = None;
    uninstall(&f.0, &mut r).unwrap();
    assert!(!r.user_loaded && !r.gui_loaded && !f.0.file.exists());
}

#[tokio::test]
async fn service_linux_shell_config_override_must_be_searched_before_any_write() {
    let mut f = Fixture::new(Platform::Linux);
    let mut r = Fake::at(&f);
    let original_path = f.0.file.parent().unwrap().to_owned();
    // The manager was started before the shell selected a different config home.
    f.0.config = Some(f.0.home.join("shell-config"));
    f.0.file = f.0.config.as_ref().unwrap().join("systemd/user/tunnel.service");
    let error = install(&f.0, &mut r, true).unwrap_err().to_string();
    assert!(error.contains("XDG_CONFIG_HOME") && error.contains("nothing was written"), "{error}");
    assert!(!f.0.config.as_ref().unwrap().exists());
    assert!(!r.calls.iter().any(|c| c.contains("daemon-reload") || c.contains("--user enable")));
    // The same override is compatible when actually in the manager's UnitPath.
    r.unit_path = Some(format!("{}:{}", original_path.display(), f.0.file.parent().unwrap().display()));
    install(&f.0, &mut r, true).unwrap();
    assert!(f.0.file.exists());
    uninstall(&f.0, &mut r).unwrap();
}

#[test]
fn service_context_discovers_files_and_removes_only_owned_logs() {
    let f = Fixture::new(Platform::Mac);
    assert!(f.0.installed().is_none());
    std::os::unix::fs::symlink(f.0.home.join("absent"), &f.0.brew_file).unwrap();
    assert!(f.0.brew_present());
    assert!(f.0.installed().is_none());
    std::fs::remove_file(&f.0.brew_file).unwrap();
    std::fs::write(&f.0.brew_file, b"homebrew").unwrap();
    assert!(matches!(f.0.installed(), Some(Installation::Homebrew)));
    f.0.publish(&format!("# {}\n", render::MARKER)).unwrap();
    assert!(matches!(f.0.installed(), Some(Installation::Tunnel)));
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&f.0.logs).unwrap().permissions().mode() & 0o777, 0o700);
    std::fs::write(f.0.logs.join("keep.log"), b"other log").unwrap();
    f.0.remove_definition().unwrap();
    assert!(!f.0.file.exists());
    assert!(f.0.brew_file.exists());
    assert!(!f.0.logs.join("service.log").exists());
    assert!(!f.0.logs.join("service.err.log").exists());
    assert!(f.0.logs.join("keep.log").exists());
    std::fs::remove_file(f.0.logs.join("keep.log")).unwrap();
    f.0.publish(&format!("# {}\n", render::MARKER)).unwrap();
    f.0.remove_definition().unwrap();
    assert!(!f.0.logs.exists());
}

#[tokio::test]
async fn service_launchd_domain_probe_errors_prevent_publication_and_deletion() {
    for timeout in [false, true] {
        for domain in ["gui/1000", "user/1000"] {
            let f = Fixture::new(Platform::Mac);
            let probe = format!("launchctl print {domain}");
            let mut r = Fake { gui: true, user: true, user_loaded: true, gui_loaded: true, ..Fake::at(&f) };
            if timeout {
                r.timeout = Some(probe);
            } else {
                r.fail = Some(probe);
            }
            assert!(install(&f.0, &mut r, true).is_err());
            assert!(!f.0.file.exists() && !f.0.logs.exists());
            assert!(r.user_loaded && r.gui_loaded);
            f.definition();
            let before = std::fs::read(&f.0.file).unwrap();
            r.calls.clear();
            assert!(uninstall(&f.0, &mut r).is_err());
            assert_eq!(std::fs::read(&f.0.file).unwrap(), before);
            assert!(r.user_loaded && r.gui_loaded);
            assert!(!r.calls.iter().any(|c| c.contains("bootout") || c.contains("bootstrap")));
        }
    }
}
