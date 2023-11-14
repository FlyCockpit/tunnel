//! `tunnel`: the sandbox side of Tunnel.
//!
//! Commands talk to one background daemon over a Unix socket. The daemon owns
//! the single control connection to the tunnel server and splices
//! server-opened streams to loopback ports.

#[cfg(not(unix))]
compile_error!("the tunnel client supports only Unix targets (Linux and macOS)");

mod commands;
mod daemon;
mod ice;
mod ipc;
mod login;
mod paths;
mod registry;
mod service;
mod share;
mod state;
mod storage;

use clap::{Parser, Subcommand, ValueEnum};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "tunnel", version, about = "Expose sandbox ports through Tunnel", disable_help_subcommand = true)]
struct Cli {
    /// Root state directory (absolute); independent shares live under shares/<id>.
    /// Default `$TUNNEL_STATE_DIR`, else `$XDG_RUNTIME_DIR/tunnel`, else `/tmp/tunnel-<uid>`.
    #[arg(long, global = true, value_name = "DIR")]
    state_dir: Option<std::path::PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Manage the opt-in user service that restores background shares after reboot/login.
    Service {
        #[command(subcommand)]
        command: service::Command,
    },
    /// Expose local ports (starts the daemon if needed). Token from TUNNEL_TOKEN.
    Expose {
        #[arg(required = true, num_args = 1.., value_parser = clap::value_parser!(u16).range(1..))]
        ports: Vec<u16>,
        /// Dial the ports on this IP address instead of loopback (default $TUNNEL_TARGET_HOST; no hostnames).
        #[arg(long, value_name = "IP")]
        target: Option<String>,
    },
    /// Stop exposing a port.
    Unexpose {
        #[arg(value_parser = clap::value_parser!(u16).range(1..))]
        port: u16,
    },
    /// Show tunnel and per-port status.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Print the current ICE (STUN/TURN) config, or run a command with it in the environment.
    Ice {
        /// Select a share by id or unique name (without --share, a root daemon wins).
        #[arg(long)]
        share: Option<String>,
        #[arg(long, value_enum, default_value_t = IceFormat::Json)]
        format: IceFormat,
        /// Ask the server for a new credential even if the cached one is fresh.
        #[arg(long)]
        fresh: bool,
        /// Exec the command after `--` with TURN_* / ICE_* variables set.
        #[arg(long, requires = "command")]
        exec: bool,
        #[arg(last = true, requires = "exec", value_name = "CMD")]
        command: Vec<String>,
    },
    /// Stop the root daemon and forget exposed ports. Shares keep running.
    Stop,
    /// Log this machine in: `tunnel login https://<server>` asks you to approve
    /// it in the browser; `tunnel login` with the code `tunnel-server client add`
    /// printed works without one (prompted for, so it stays out of process
    /// listings and shell history).
    Login {
        /// `https://<server>`, or `<code>@<host>`; omit (or `-`) to be prompted / read it from stdin.
        code: Option<String>,
        /// Machine name for browser approval (default: this host's name).
        #[arg(long)]
        name: Option<String>,
        /// Do not try to open the approval page in a browser.
        #[arg(long)]
        no_browser: bool,
        /// Install the user service after login, without prompting.
        #[arg(long, conflicts_with = "no_service")]
        service: bool,
        /// Decline the once-only service offer.
        #[arg(long)]
        no_service: bool,
    },
    /// Revoke this machine's server login and remove the local login (also when offline).
    Logout,
    /// Share local ports from a logged-in machine. Default access: a one-time link per port.
    #[command(after_long_help = SHARE_NOTES)]
    Share {
        /// Add ports to an existing share (id or unique name).
        #[arg(long, conflicts_with_all = ["ttl", "label", "for_s", "until_exit", "link_ttl"])]
        to: Option<String>,
        /// Stay in the foreground until interrupted, then unshare. Lifetime comes from --ttl.
        #[arg(long, conflicts_with = "for_s")]
        until_exit: bool,
        #[arg(required = true, num_args = 1.., value_parser = clap::value_parser!(u16).range(1..))]
        ports: Vec<u16>,
        /// Anyone with the URL can open it (for members only if an admin allowed public previews for them, or the server's `allow_public_for_clients` is on).
        #[arg(long, conflicts_with_all = ["password", "link"])]
        public: bool,
        /// Visitors sign in with a username and password (password from $TUNNEL_SHARE_PASSWORD or a prompt).
        #[arg(long, conflicts_with = "link")]
        password: bool,
        /// Access links only (the default for a new share; switches an existing one back).
        #[arg(long)]
        link: bool,
        /// Username for --password (default "preview").
        #[arg(long, requires = "password")]
        username: Option<String>,
        /// How long the tunnel lives, e.g. 30m, 8h, 2d, or `never` (only if your
        /// account's tunnel lifetime is Unlimited); the daemon keeps it up after
        /// this command ends, until `tunnel unshare <id>`. Not with --for.
        #[arg(long, default_value = "8h", value_parser = login::parse_ttl)]
        ttl: login::Ttl,
        /// Stay in the foreground, then unshare: `--for` (1h) or `--for=30m`;
        /// Ctrl-C (or SIGTERM) unshares sooner. Always makes a new tunnel. Not with --ttl.
        #[arg(long = "for", value_name = "DURATION", num_args = 0..=1, require_equals = true,
              default_missing_value = "1h", value_parser = login::parse_duration, conflicts_with = "ttl")]
        for_s: Option<u64>,
        /// How long each access link `share` mints works, e.g. 30m, 2h (default 1h);
        /// single-use links, capped to the tunnel's remaining life. Not with --public,
        /// --password or --to.
        #[arg(long, value_name = "DURATION", value_parser = share::parse_link_ttl,
              conflicts_with_all = ["public", "password", "to"])]
        link_ttl: Option<u64>,
        /// A machine-readable tag (default `share-<hostname>`); `GET /v1/tunnels?label=` matches it exactly.
        #[arg(long)]
        label: Option<String>,
        /// Display name for people, e.g. --name "Checkout redesign": shown first in the web UI's
        /// tunnel list and in `tunnel status`. A label only: the URL keeps its random id and the
        /// name need not be unique. With --to it renames that share; links keep working.
        /// Up to 80 characters, no control characters.
        #[arg(long, value_name = "NAME", value_parser = login::parse_name)]
        name: Option<String>,
        /// Dial the ports on this IP address instead of loopback (default $TUNNEL_TARGET_HOST; no hostnames).
        #[arg(long, value_name = "IP")]
        target: Option<String>,
        /// Print one JSON object: {"tunnel","mode","expires_at","links":[{"port","url","connected",…}]};
        /// password mode adds "username" and each link's "login_url".
        #[arg(long)]
        json: bool,
    },
    /// Print a new access link for what this machine is sharing.
    Link {
        /// Tunnel id or unique share name.
        target: Option<String>,
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
        port: Option<u16>,
        /// Usable more than once until it expires.
        #[arg(long)]
        reusable: bool,
        /// How long the link works, e.g. 10m, 1h.
        #[arg(long, default_value = "1h", value_parser = login::parse_duration)]
        ttl: u64,
        /// A note shown by `tunnel links` and the web UI, e.g. who got the link.
        #[arg(long)]
        label: Option<String>,
        /// Print one JSON object, shaped like `share --json`.
        #[arg(long)]
        json: bool,
    },
    /// List the access links of what this machine is sharing (their URLs are not stored).
    Links {
        /// Tunnel id or unique share name.
        target: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Revoke one access link (see `tunnel links`) and end the visits it allowed.
    Unlink {
        /// The link id.
        id: String,
        #[arg(long)]
        share: Option<String>,
    },
    /// Stop sharing: delete the shared tunnel and stop its daemon. With
    /// ports, stop sharing only those (the tunnel goes once none are left).
    Unshare {
        /// Optional share target first, followed by ports.
        args: Vec<String>,
        /// Remove every share, including ended records.
        #[arg(long, conflicts_with = "args")]
        all: bool,
    },
    /// Help for a command, or `tunnel help agent`: how AI agents should share apps with tunnel.
    Help {
        /// A command name, or `agent`.
        topic: Option<String>,
    },
    /// Run the daemon in the foreground, e.g. under systemd. Token, server and
    /// target come from TUNNEL_TOKEN, TUNNEL_SERVER and TUNNEL_TARGET_HOST (or the
    /// state dir's saved tunnel); ports from `expose` over the state dir's socket.
    /// Exits 3 when the tunnel is gone or its token rejected, 4 when replaced.
    Daemon {
        #[arg(long, hide = true)]
        share_daemon: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum IceFormat {
    /// `export K='v'` lines for `eval "$(...)"`.
    Env,
    /// The ICE config JSON.
    Json,
    /// The path of the ICE file the daemon keeps fresh.
    File,
}

fn main() {
    #[cfg(target_os = "linux")]
    if let Err(e) = arm_parent_death_signal() {
        eprintln!("tunnel: {e:#}");
        std::process::exit(1);
    }

    let cli = Cli::parse();
    let is_daemon = matches!(cli.cmd, Cmd::Daemon { .. } | Cmd::Service { command: service::Command::Run });
    init_tracing(is_daemon);
    // Before anything opens a TLS connection (login, the tunnel WebSocket).
    if let Err(e) = tunnel_protocol::tls::install_crypto_provider() {
        eprintln!("tunnel: {e}");
        std::process::exit(2);
    }

    if let Some(dir) = cli.state_dir
        && let Err(e) = paths::set_state_dir(dir)
    {
        eprintln!("tunnel: {e:#}");
        std::process::exit(2);
    }

    let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("tunnel: starting runtime: {e}");
            std::process::exit(1);
        }
    };
    let code = match runtime.block_on(run(cli.cmd)) {
        Ok(code) => code,
        Err(e) => {
            if is_daemon {
                tracing::error!("{e:#}");
            } else {
                eprintln!("tunnel: {}", paths::terminal_lines(&format!("{e:#}")));
            }
            1
        }
    };
    std::process::exit(code);
}

#[cfg(target_os = "linux")]
fn arm_parent_death_signal() -> anyhow::Result<()> {
    let Some(pid) = std::env::var_os(paths::ENV_PARENT_PID) else { return Ok(()) };
    let expected = pid
        .to_str()
        .and_then(|pid| pid.parse::<libc::pid_t>().ok())
        .filter(|pid| *pid > 0)
        .ok_or_else(|| anyhow::anyhow!("TUNNEL_PARENT_PID must be a positive process ID"))?;
    let unused: libc::c_ulong = 0;
    // SAFETY: PR_SET_PDEATHSIG takes a signal number and no pointer arguments.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, unused, unused, unused) } == -1 {
        anyhow::bail!("arming parent-death signal: {}", std::io::Error::last_os_error());
    }
    // Check after arming so a parent exit before prctl is detected too.
    // SAFETY: getppid takes no arguments and has no preconditions.
    anyhow::ensure!(unsafe { libc::getppid() } == expected, "the parent that started this tunnel client is gone");
    Ok(())
}

/// `tunnel share --help` notes on how visitors get in.
const SHARE_NOTES: &str = "\
Plain share creates an independent background share that outlives your agent and shell.
Install `tunnel service install` to restore background shares after reboot/login.
Record its id; always target it in link, links, unlink --share and unshare. Never act on
someone else's share. --to <id|name> adds ports; --name renames only with --to.

Use --for only when the human wants a share that ends by itself; use --until-exit only
when it should end with this command. Both unshare on Ctrl-C, SIGTERM and SIGHUP.
--ttl (default 8h) sets background and --until-exit lifetimes. --for and --ttl are exclusive.
Use public access and --ttl never only when the human asks and the account permits it.

Send the owner to open_url (Open it signed in). Links are for other people: by default
they work once, within 1 hour (--link-ttl sets another lifetime, 30s at least), capped
to the tunnel's remaining life. The tunnel's own lifetime is printed separately.
Visitors' browsers get the sign-in page: a link, or the password form. Only page loads
(`Sec-Fetch-Dest: document`, `iframe` or `frame`; without that header, `Accept: text/html`)
are redirected. Anything else (curl, fetch, an agent) gets 401, in password mode too.
In password mode give visitors login_url, username and password; never use HTTP Basic.
Respect account limits; never delete other shares to make room.

AI agents: `tunnel help agent`.";

/// The agent skill (docs/agent/SKILL.md), for `tunnel help agent`.
const AGENT_SKILL: &str = include_str!("../../../docs/agent/SKILL.md");

fn help(topic: Option<&str>) -> anyhow::Result<i32> {
    use clap::CommandFactory;
    let mut cli = Cli::command();
    match topic {
        Some("agent") => print!("{AGENT_SKILL}"),
        Some(name) => match cli.find_subcommand_mut(name) {
            Some(sub) => sub.print_long_help()?,
            None => anyhow::bail!("no help topic '{name}'; try `tunnel help` or `tunnel help agent`"),
        },
        None => {
            cli.print_long_help()?;
            println!("\nAI agents: `tunnel help agent` explains how to share an app safely.");
        }
    }
    Ok(0)
}

async fn run(cmd: Cmd) -> anyhow::Result<i32> {
    match cmd {
        Cmd::Service { command } => service::run(command).await,
        Cmd::Help { topic } => help(topic.as_deref()),
        Cmd::Expose { ports, target } => commands::expose(ports, target).await,
        Cmd::Unexpose { port } => commands::unexpose(port).await,
        Cmd::Status { json } => commands::status(json).await,
        Cmd::Ice { format, fresh, exec: _, command, share } => commands::ice(format, fresh, command, share).await,
        Cmd::Stop => commands::stop().await,
        Cmd::Login { code, name, no_browser, service, no_service } => {
            let result = share::login(code.as_deref(), name.as_deref(), !no_browser).await?;
            if result == 0 {
                service::after_login(if service {
                    Some(true)
                } else if no_service {
                    Some(false)
                } else {
                    None
                });
            }
            Ok(result)
        }
        Cmd::Logout => share::logout().await,
        Cmd::Share {
            ports,
            public,
            password,
            link,
            username,
            ttl,
            for_s,
            until_exit,
            to,
            label,
            name,
            target,
            link_ttl,
            json,
        } => {
            let access = share::ShareAccess { public, password, link, username };
            let foreground =
                if until_exit || for_s.is_some() { Some(share::Foreground { duration_s: for_s }) } else { None };
            let out = share::Output { json };
            share::share(ports, access, ttl, label, name, target, out, foreground, to, link_ttl).await
        }
        Cmd::Link { target, port, reusable, ttl, label, json } => {
            share::link(target, port, reusable, ttl, label, share::Output { json }).await
        }
        Cmd::Links { target, json } => share::links(target, json).await,
        Cmd::Unlink { id, share } => share::unlink(&id, share).await,
        Cmd::Unshare { args, all } => share::unshare(args, all).await,
        Cmd::Daemon { share_daemon } => daemon::run(share_daemon).await.map(|()| 0),
    }
}

fn init_tracing(daemon: bool) {
    let default = if daemon { "info" } else { "warn" };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default));
    // The client handshake traces the full request, including Authorization.
    let filter = protect_log_filter(filter);
    // No ANSI colors when stderr is a file (daemon.log) or a pipe.
    let ansi = std::io::IsTerminal::is_terminal(&std::io::stderr());
    let builder = tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr).with_ansi(ansi);
    if daemon {
        builder.init();
    } else {
        builder.without_time().init();
    }
}

fn protect_log_filter(filter: EnvFilter) -> EnvFilter {
    filter.add_directive("tungstenite::handshake::client=off".parse().expect("valid log directive"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_for_defaults_to_an_hour_and_excludes_ttl() {
        let for_s = |args: &[&str]| match Cli::try_parse_from(args).map(|c| c.cmd) {
            Ok(Cmd::Share { for_s, ports, .. }) => Ok((for_s, ports)),
            Ok(_) => panic!("not share"),
            Err(e) => Err(e.kind()),
        };
        assert_eq!(for_s(&["tunnel", "share", "3000"]), Ok((None, vec![3000])));
        assert_eq!(for_s(&["tunnel", "share", "3000", "--for"]), Ok((Some(3600), vec![3000])));
        assert_eq!(for_s(&["tunnel", "share", "3000", "--for=30m"]), Ok((Some(1800), vec![3000])));
        assert_eq!(for_s(&["tunnel", "share", "--for=2h", "3000", "5173"]), Ok((Some(7200), vec![3000, 5173])));
        // A bare `--for` never takes a port as its duration.
        assert_eq!(for_s(&["tunnel", "share", "--for", "3000"]), Ok((Some(3600), vec![3000])));
        assert_eq!(for_s(&["tunnel", "share", "3000", "--for", "5173"]), Ok((Some(3600), vec![3000, 5173])));
        assert!(for_s(&["tunnel", "share", "3000", "--for", "30m"]).is_err());
        assert_eq!(
            for_s(&["tunnel", "share", "3000", "--for", "--ttl", "1h"]),
            Err(clap::error::ErrorKind::ArgumentConflict)
        );
    }

    #[test]
    fn share_takes_a_display_name() {
        let name = |args: &[&str]| match Cli::try_parse_from(args).map(|c| c.cmd) {
            Ok(Cmd::Share { name, ports, .. }) => Ok((name, ports)),
            Ok(_) => panic!("not share"),
            Err(e) => Err(e.kind()),
        };
        assert_eq!(name(&["tunnel", "share", "3000"]), Ok((None, vec![3000])));
        assert_eq!(
            name(&["tunnel", "share", "3000", "--name", "  Checkout redesign "]),
            Ok((Some("Checkout redesign".into()), vec![3000]))
        );
        assert_eq!(
            name(&["tunnel", "share", "--name=API + UI", "3000", "5173"]),
            Ok((Some("API + UI".into()), vec![3000, 5173]))
        );
        let too_long = "x".repeat(81);
        for bad in ["", " ", "a\u{1b}[2Jb", too_long.as_str()] {
            assert_eq!(
                name(&["tunnel", "share", "3000", "--name", bad]),
                Err(clap::error::ErrorKind::ValueValidation),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn agent_skill_and_share_help_describe_independent_background_shares() {
        for needle in [
            "background share",
            "outlives",
            "Record",
            "open_url",
            "1 hour",
            "--until-exit",
            "Never act on a share you did",
            "login_url",
            "Sec-Fetch-Dest: document",
            "Accept: text/html",
            "401",
            "--link-ttl",
            "Host: localhost:<port>",
            "Access-Control-Allow-Origin",
            "Set-Cookie",
        ] {
            assert!(AGENT_SKILL.contains(needle), "skill lacks {needle:?}");
        }
        let help = <Cli as clap::CommandFactory>::command()
            .find_subcommand_mut("share")
            .unwrap()
            .render_long_help()
            .to_string();
        for needle in [
            "independent background share",
            "outlives",
            "--to",
            "--until-exit",
            "Open it signed in",
            "1 hour",
            "--link-ttl",
            "login_url",
            "Sec-Fetch-Dest: document",
            "Accept: text/html",
            "401",
        ] {
            assert!(help.contains(needle), "share help lacks {needle:?}");
        }
        for doc in [AGENT_SKILL, SHARE_NOTES] {
            assert!(!doc.contains("takes the daemon over"));
            assert!(!doc.contains("check `tunnel status --json` first"));
        }
    }

    #[test]
    fn new_share_argument_conflicts_and_link_default() {
        for extra in [
            vec!["--ttl", "1h"],
            vec!["--label", "tag"],
            vec!["--for"],
            vec!["--until-exit"],
            vec!["--link-ttl", "30m"],
        ] {
            let mut args = vec!["tunnel", "share", "3000", "--to", "abcdefghij"];
            args.extend(extra);
            assert_eq!(Cli::try_parse_from(args).err().unwrap().kind(), clap::error::ErrorKind::ArgumentConflict);
        }
        assert!(Cli::try_parse_from(["tunnel", "share", "3000", "--to", "abcdefghij"]).is_ok());
        assert!(Cli::try_parse_from(["tunnel", "share", "3000", "--until-exit", "--ttl", "never"]).is_ok());
        for args in [
            vec!["tunnel", "share", "3000", "--until-exit", "--for"],
            vec!["tunnel", "unshare", "--all", "3000"],
            vec!["tunnel", "unshare", "--all", "abcdefghij"],
        ] {
            assert_eq!(Cli::try_parse_from(args).err().unwrap().kind(), clap::error::ErrorKind::ArgumentConflict);
        }
        let Cmd::Link { ttl, .. } = Cli::try_parse_from(["tunnel", "link", "abcdefghij"]).unwrap().cmd else {
            panic!("link")
        };
        assert_eq!(ttl, 3600);
    }

    #[test]
    fn share_link_ttl_is_optional_and_conflicts_with_other_modes() {
        let link_ttl = |args: &[&str]| match Cli::try_parse_from(args).map(|c| c.cmd) {
            Ok(Cmd::Share { link_ttl, .. }) => Ok(link_ttl),
            Ok(_) => panic!("not share"),
            Err(e) => Err(e.kind()),
        };
        assert_eq!(link_ttl(&["tunnel", "share", "3000"]), Ok(None));
        assert_eq!(link_ttl(&["tunnel", "share", "3000", "--link-ttl", "30m"]), Ok(Some(1800)));
        assert_eq!(link_ttl(&["tunnel", "share", "3000", "--link-ttl=45s"]), Ok(Some(45)));
        assert_eq!(
            link_ttl(&["tunnel", "share", "3000", "--link-ttl", "never"]),
            Err(clap::error::ErrorKind::ValueValidation)
        );
        // The server's shortest access-link lifetime.
        assert_eq!(
            link_ttl(&["tunnel", "share", "3000", "--link-ttl", "10s"]),
            Err(clap::error::ErrorKind::ValueValidation)
        );
        assert_eq!(link_ttl(&["tunnel", "share", "3000", "--link-ttl", "30s"]), Ok(Some(30)));
        // A link-mode share may also be in the foreground: --link-ttl applies there too.
        assert_eq!(link_ttl(&["tunnel", "share", "3000", "--for=1h", "--link-ttl", "10m"]), Ok(Some(600)));
        for mode in [vec!["--public"], vec!["--password"]] {
            let mut args = vec!["tunnel", "share", "3000"];
            args.extend(mode);
            args.extend(["--link-ttl", "30m"]);
            assert_eq!(Cli::try_parse_from(args).err().unwrap().kind(), clap::error::ErrorKind::ArgumentConflict);
        }
    }

    #[test]
    fn handshake_logging_is_disabled_even_when_trace_is_requested() {
        for directives in ["trace", "trace,tungstenite::handshake::client=trace"] {
            let subscriber = tracing_subscriber::fmt()
                .with_env_filter(protect_log_filter(EnvFilter::new(directives)))
                .with_writer(std::io::sink)
                .finish();
            tracing::subscriber::with_default(subscriber, || {
                assert!(!tracing::enabled!(target: "tungstenite::handshake::client", tracing::Level::TRACE));
                assert!(!tracing::enabled!(target: "tungstenite::handshake::client", tracing::Level::DEBUG));
                assert!(tracing::enabled!(target: "tunnel_client", tracing::Level::TRACE));
            });
        }
    }
}
