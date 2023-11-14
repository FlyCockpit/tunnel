# Tunnel client

The `tunnel` command exposes local ports (HTTP, WebSockets, SSE)
through the Tunnel server over one outbound WSS connection, and keeps TURN
credentials fresh for server-side WebRTC peers. Unix only (Linux, macOS).

## Build

```sh
cargo build --release -p tunnel-client
```

The binary is `target/release/tunnel`.

## Commands

```sh
TUNNEL_TOKEN=tntun_… tunnel expose 3000                  # starts the daemon if needed, adds the port
tunnel expose 8080 5173                                  # adds ports to the running daemon
tunnel expose 3000 --target 10.20.0.2                    # dial 10.20.0.2:3000 instead of loopback (IP literals only)
tunnel unexpose 8080
tunnel status                                            # human-readable
tunnel status --json                                     # for scripts and automation
tunnel ice --format json|env|file [--fresh]              # current ICE config
tunnel ice --exec -- npm run dev                         # run a command with TURN_*/ICE_* set
tunnel stop                                              # stop the daemon and forget its ports (shares keep running)
```

The first `expose` starts one background daemon; later commands talk to it over
a Unix socket. (Shares, below, each have their own daemon.) If the daemon dies (crash, OOM kill), the next command restarts
it from the persisted state with the same token and ports.

`expose` with a `TUNNEL_TOKEN` different from the daemon's switches the
daemon to the new tunnel (ports from the old tunnel are dropped).

`status --json`:

```json
{
  "state": "connected",
  "tunnel_id": "ab12cd3efg",
  "host_template": "{port}-ab12cd3efg.previews.example.com",
  "ports": [{ "port": 3000, "host": "3000-ab12cd3efg.previews.example.com", "connected": true }],
  "last_error": null,
  "ice_file": "/run/tunnel/ice.json"
}
```

`state` is one of `connecting`, `connected`, `revoked` (tunnel deleted or
expired, or token rejected), `replaced` (another client connected with the same
token), `stopped` (no daemon and no tunnel).

`status` also lists every share of the machine, in `"shares"` in JSON: `id`,
`name`, `kind` (`background`, `foreground` for `--until-exit`, or `for`),
`state`, `connected`, `mode` (plus `username` and each port's `login_url` in
password mode), `expires_at`, `never_expires`, `ports`, `target` and
`last_error`. The top-level fields describe the `expose` daemon or
1.0 share if it runs or has saved state, else the share if there is exactly one, else say `stopped`.
`status` restarts a background share's daemon that died, never a foreground one.

## Logged-in machines

Outside a sandbox, a machine can create its own tunnels instead of receiving a
tunnel token:

```sh
tunnel login https://tunnel.example.com                  # approve this machine in the browser (--name, --no-browser)
tunnel login                                             # or paste the code from `tunnel-server client add <name>`
tunnel share 3000 [5173 …]                               # a new link-only share; prints its id and a one-time link per port
tunnel share 3000 --public                               # anyone with the URL (if the server allows it)
TUNNEL_SHARE_PASSWORD=… tunnel share 3000 --password [--username bob]
tunnel share 3000 --for=30m                              # foreground: unshares after 30 min or on Ctrl-C (bare --for: 1h)
tunnel share 3000 --link-ttl 30m                         # each one-time link works 30 min instead of 1 hour
tunnel share 3000 --until-exit                           # foreground: unshares on Ctrl-C, SIGTERM or SIGHUP
tunnel share 5173 --to <ID|NAME>                         # add a port to a share
tunnel share 3000 --to <ID|NAME> --link [--name "API"]   # change its access or name
tunnel link [ID|NAME] [--port 3000] [--reusable] [--ttl 30m] [--label bob]
tunnel links [ID|NAME]                                   # a share's links (ids, use, expiry; no URLs)
tunnel unlink <LINK ID> [--share ID|NAME]                # revoke one link and the visits it allowed
tunnel unshare [ID|NAME] [PORT …]                        # delete a share (or stop sharing just those ports)
tunnel unshare --all                                     # delete every share
tunnel ice --share <ID|NAME>                             # a share's ICE config (always targets that share; without --share, an expose tunnel or 1.0 share wins)
tunnel logout
```

**Plain `share` always makes a new share** with its own tunnel, daemon, ports,
access, name and expiry; it never changes another one. It runs in the
background and outlives the command and the shell it ran in. Record the id it
prints and use it as the target of later commands.

A target is a share's id, or a name (`--name`) that exactly one share has; an
id always wins. Without one, a command acts only when exactly one live share
exists, and says which; with several it refuses and lists them. In `unshare`
an all-digit argument that is no share's id is a port, and a port alone acts on
the only share that has it. Without the user service, a share that expired or was deleted on the server
stays in `status` until a later `share` clears it. The service forgets these records. `unshare --all` goes on past
failures, keeps what it could not delete for another try, and then exits 1.

`share`, `link` and `links` take `--json` for scripts and agents. `share --json`
and `link --json` print one line (errors and notes go to stderr):

```json
{"tunnel":"ab12cd3efg","open_url":"https://tunnel.example.com/tunnels#ab12cd3efg",
 "mode":"link","expires_at":1795400000,
 "links":[{"port":3000,"url":"https://…","connected":true,"id":"lk…","expires_at":1795370000,"single_use":true}]}
```

`open_url` ("Open it signed in" in text) is the web UI's tunnel list, where the
owner opens the preview signed in, without a link; it is left out when the
server has no web UI. Access links are for other people.

`"traffic_limited": true` is added when the account has reached its monthly
traffic cap (visitors then see "Traffic limit reached"; `share` also warns on
stderr). `link --json` always describes the one new access link. For `share --json`
in `public` and `password` mode each entry has the preview URL instead of a
link (no `id`), and `password` adds `"username"`. With `share --for --json`
that line is the only output on stdout; the process then waits and exits
after unsharing (exit 0, or 3/4 if the tunnel was revoked or replaced
meanwhile). `--until-exit` does the same without a duration. Both always make
their own share, whatever else runs. The tunnel's lifetime is the `--for`
duration, or `--ttl` (8 h) for `--until-exit`, so it also ends if the process is
killed; the plain-text output names that expiry either way. `unshare` with
nothing shared prints `nothing shared` and exits 0.

Browser login prints a code and the approval page (`https://<ui host>/device`);
sign in there, type the code, check the machine name and address, and approve.
It works from SSH sessions too (the page opens on any device). The machine
then belongs to the approving account.

The login (server and client token) is saved in
`$XDG_CONFIG_HOME/tunnel/login.json` (default
`~/.config/tunnel/login.json`, 0600). One link covers every port of its
share. Access links work in link, password and public modes, and sign-in takes
place on the zone host, separate from preview content. A gate session covers
every port of its tunnel. Each client token may own at most
`limits.max_tunnels_per_client` live tunnels (default 20). Creating another
returns HTTP 429 with `error.code: "tunnel_quota"`; admin tokens are exempt.
Deleting the client revokes
its token and deletes its tunnels. `tunnel logout` revokes the machine's login
on the server (`DELETE /v1/login`), ending its tunnels, then removes the local
login. A 204 confirms revocation; a 401 means it was already invalid. If the
server is offline, times out (within ten seconds), or gives another answer,
the local login is still removed. Logout says "The server did not confirm the
revocation; the machine's login may still be valid: remove it under Machines
in the web UI" and includes the UI URL when known. Remove that machine under
Machines to ensure the server login is revoked.
`expose` also uses the logged-in server when `TUNNEL_SERVER` is unset.

New shares live for 8 hours by default (`share --ttl 30m|8h|2d` overrides this,
within the account's tunnel lifetime limit; `--ttl never` makes a tunnel that
lives until `tunnel unshare`, for accounts whose lifetime is Unlimited).
Refusals name the limit and who can raise it, e.g. `creating tunnel: HTTP 429:
this account's live-tunnel limit (10, across all its machines) is reached; …
ask an admin to raise the limit`.
`share --to` keeps the share's expiry, and its access mode unless an access flag
is given. Password mode defaults to username `preview`. `share` prints links
that work once, for up to 1 hour (`share --link-ttl 30m|2h` sets another
lifetime, 30 seconds at least; it is refused with `--public`, `--password` and
`--to`); `link` uses the same 1 hour default (`--ttl` overrides it), and
selects the first shared port unless `--port` is given. Link lifetimes are capped
at the tunnel's remaining lifetime with a small margin. `share` prints the
tunnel's own remaining lifetime (`Tunnel expires in 8h.`) separately from each
link's, so `--ttl 8h` is never confused with the hour a one-time link works.

## Environment

| Variable | Meaning |
|---|---|
| `TUNNEL_TOKEN` | Tunnel token (`tntun_…`). Pass by environment, never argv. The client refuses values without the `tntun_` prefix. |
| `TUNNEL_SERVER` | Tunnel server, e.g. `wss://tunnel.example.com` (`https://` and bare hosts are accepted). `expose` falls back to the logged-in server, then the daemon's saved server (when reusing its tunnel), then `TUNNEL_DEFAULT_SERVER` baked in at build time. |
| `TUNNEL_TARGET_HOST` | IPv4 or IPv6 literal the daemon dials for exposed ports instead of loopback (e.g. a VM's address when the client runs on its host). Hostnames are refused. Saved with the tunnel; `--target` on `expose`/`share` sets it too. Only exposed ports are ever dialled. |
| `TUNNEL_STATE_DIR` | State directory, used as is (absolute path); same as the global `--state-dir`. One `expose` daemon per directory, and the shares made with it under `shares/`. |
| `TUNNEL_ICE_FILE` | ICE file the daemon keeps fresh. Default `/run/tunnel/ice.json` if writable, else `<state dir>/ice.json`. Shares ignore it and keep theirs in their own folder. |
| `TUNNEL_ICE_PORT` | Port of `http://127.0.0.1:<port>/ice` (default `47801`). Requests need `Authorization: Bearer $TUNNEL_ICE_TOKEN`. |
| `TUNNEL_SHARE_PASSWORD` | Password for `share --password`; otherwise prompted without echo. |
| `RUST_LOG` | Log filter (daemon default `info`, commands `warn`). |

State lives in `--state-dir` / `$TUNNEL_STATE_DIR` if given, else
`$XDG_RUNTIME_DIR/tunnel/` (else `/tmp/tunnel-<uid>/`), mode 0700: `daemon.sock`, `state.json` (0600,
holds the token), `daemon.log`, `daemon.lock`, `ice-token`, and
`ice.json` (unless `TUNNEL_ICE_FILE` or the writable `/run/tunnel/` default
places the ICE file elsewhere).

Each share has its own folder, `<state dir>/shares/<tunnel id>/`, with the same
files plus its record `share.json` (0600: the tunnel's token and ports, never a
visitor password). The share's socket path must fit the system's limit (107
bytes; 103 on macOS): `share` refuses a state directory given explicitly that
is too long, and keeps shares of a too long `$XDG_RUNTIME_DIR` under
`/tmp/tunnel-<uid>/shares`. A share made by 1.0 (`share.json` beside `state.json`)
is listed and managed in place; until it is unshared, `expose`, `unexpose`, `stop`
and `daemon` refuse its state directory: use `share <PORT> --to <ID>` and
`unshare <ID> [PORT]`.

`ice --format env` prints `export K='v'` lines for `TURN_URLS`
(comma-separated `turn:`/`turns:` URLs), `TURN_USERNAME`, `TURN_CREDENTIAL`,
`ICE_SERVERS_JSON` (JSON array), `ICE_EXPIRES_AT` (unix seconds),
and `TUNNEL_ICE_FILE`. It also prints `TUNNEL_ICE_URL` and `TUNNEL_ICE_TOKEN`
only when the daemon bound its local `/ice` endpoint. The default
`127.0.0.1:47801` port is shared by all users and daemons (the first one has it); `TUNNEL_ICE_PORT` overrides it.
If the port is taken, use `TUNNEL_ICE_FILE`. The bearer token lives in
`<state dir>/ice-token` and survives daemon restarts.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | OK |
| 1 | Error (message on stderr) |
| 3 | Revoked: the tunnel was deleted or expired, or the token was rejected. Create a new tunnel. |
| 4 | Replaced: another client connected with this token. The daemon stopped instead of fighting it. |
| 5 | Fatal service setup: no login, unusable runtime/registry directory, or startup lock/socket failure. Under launchd and `brew services` this is logged and exits 0 to avoid a restart loop. |

`ice --exec` replaces the client process and returns the executed command's exit
status. Invalid command-line arguments exit with code 2 (Clap).

The daemon exits with the same terminal codes. A revoked daemon is never restarted until
a different token is supplied; a replaced one can be restarted by an explicit
`expose` or `share`, or by supplying a different token. These codes are stable.

## Persistent shares and the user service

Every **background** share is saved even without a service, as one JSON file at
`$XDG_STATE_HOME/tunnel/shares/<id>.json`. Only an absolute `XDG_STATE_HOME` is
used; the default on Linux and macOS is `~/.local/state/tunnel/shares`.
With `--state-dir` or `TUNNEL_STATE_DIR`, the registry is instead
`<state-dir>/registry`, so temporary state remains self-contained.
Directories are owned by the current user and mode 0700; records are 0600.
Records contain the tunnel id, server, API, tunnel token, desired ports, target,
name, kind, creation and expiry times, runtime directory, and `removing` and
`replaced` flags. They never contain the visitor password. Treat the registry
as credentials. `--for` and `--until-exit` shares never enter this registry.
A 1.0 root `share.json` is adopted when its tunnel token is known. Adoption
fills a missing registry record and syncs durable replacement/confirmation flags
for existing records without overwriting other saved fields.
If the registry is unusable, runtime commands still work and warn once on
stderr that background shares will not survive a reboot. Missing `HOME` alone
is silent. Service inspection is also best effort in `tunnel status`.

`status` merges runtime and persistent records. After a reboot without a
service, registry-only shares appear as not connected; they can be selected,
unshared, or restarted with `share <PORT> --to <ID>`. Unshare marks a record
before stopping its daemon and deletes it after server deletion succeeds.
Registry lock contention is retried for up to five seconds. If a persistent
record exists and can be read, failure to save its removal mark fails unshare
before stopping the daemon, including when the registry has become read-only.
A failed server deletion leaves that durable mark for retry, so restoration
skips the share. Shares without a persistent record, or without a resolvable
registry (for example, no `HOME`), still unshare using runtime files. Offline port removal holds `daemon.lock`; if a
starting daemon holds it, unshare waits up to five seconds for IPC and otherwise
fails without changing ports.

Background mutations and starts share a persistent `<id>.lock` reservation in
the registry, including operations from different runtime roots. Under this
reservation each operation rereads the record, chooses the running daemon's
location, the existing recorded directory, or the current runtime root, and
repairs missing `share.json` and `state.json` under `daemon.lock`. Unshare keeps
the reservation through mutation; startup keeps it until the child owns
`daemon.lock`, answers IPC, or exits. Reservation files are retained to avoid
splitting a held lock inode.

```sh
tunnel service install          # opt in and start; refuses root
tunnel service status [--json]  # manager, linger, binary and supervisor versions
tunnel service uninstall        # stop/remove service; keep registry and linger
tunnel unshare --all             # separately delete all shares
```

On Linux the service is `~/.config/systemd/user/tunnel.service`
(`XDG_CONFIG_HOME` is respected and passed to the service). Before writing,
installation checks the user bus and the running manager's `UnitPath`. If the
chosen unit directory is absent from that search path, installation refuses
without writing; unset a shell-only `XDG_CONFIG_HOME` or configure the manager
before retrying. If it is unreachable, log in directly as your
ordinary user instead of using `su`, or have an administrator enable lingering
and try again. Manager commands and the unit environment fill a missing
`XDG_RUNTIME_DIR` from `/run/user/<uid>` only when that directory exists and
belongs to you. Ordinary CLI commands keep the 1.0 rule:
`$XDG_RUNTIME_DIR/tunnel`, else `/tmp/tunnel-<uid>`. Shares are found through
their registry records' runtime directories. Supervisor discovery first tries
the current runtime root, then the owned Linux `/run/user/<uid>/tunnel` root;
explicit state directories never use that fallback.
Installation attempts to enable lingering
without sudo or an interactive password prompt. With lingering, shares start at
boot and survive logout. If refused, installation still succeeds, but shares
stop at logout; the output gives `sudo loginctl enable-linger <user>`.
Both status commands warn when an installed service lacks lingering.

On macOS the LaunchAgent is
`~/Library/LaunchAgents/com.flycockpit.tunnel.plist`; it starts when you log in.
It prefers a reachable `gui/<uid>` domain, falling back to `user/<uid>`.
Status and login recovery discover existing jobs in both domains. Installation
unloads every existing job before bootstrapping into the preferred domain;
uninstall confirms all discovered jobs are unloaded before deleting the plist.
Domain probes treat only known missing-domain responses as absent. Initial
probes reject timeouts and indeterminate domain/job states before publishing
or deleting the plist.
Logs in `~/Library/Logs/tunnel` are capped by truncating oversized files in
place at supervisor startup and periodically (4 MiB per file).
Uninstall removes our logs and the log directory if empty.

Installation refuses explicit state directories and custom `XDG_STATE_HOME`
settings, and refuses a binary in temporary or `target/debug` / `target/release`
directories unless `--force` is given. It uses a canonical executable path, or
Homebrew's existing stable `opt/tunnel/bin/tunnel` link. Homebrew also offers
`brew services start tunnel`; choose it or `tunnel service install`. Installation
refuses a detected Homebrew service. Service management never overwrites or
removes a definition without Tunnel's generated-file marker.

After login, an installed stopped service is started again. On a terminal
(stdin and stdout), login offers installation once, default yes. The offer marker
persists at `$XDG_STATE_HOME/tunnel/service-offered` (default
`~/.local/state/tunnel/service-offered`), or `<state-dir>/service-offered` with
an explicit state directory. `login --service`
and `login --no-service` decide without prompting. Noninteractive login without
a flag prints an installation hint. A service installation failure never fails
an otherwise successful login.

`tunnel service run` supervises one separate child daemon per background share.
Its runtime state reads reject symlinks, nonregular files (including FIFOs), and
files larger than 128 KiB. A bad share is reported and skipped while other shares
and supervisor control requests continue.
A second supervisor on the same runtime root logs one line and exits 0.
An unusable record or share is skipped independently, with one warning per
change; control request errors are answered only to that client. Only fatal
startup states exit 5 (0 under launchd and `brew services`); other supervisor errors, including
failed upgrade re-execution, exit 1 so the manager can restart it. It
restores offline: each daemon determines liveness through its tunnel connection.
Exit 3 forgets the record, exit 4 marks it replaced without restarting it (the
daemon also marks it itself, so this holds without the service), and
an accepted unshare is never restarted. Each daemon writes a start id into
`daemon.lock`; an exit counts only while the lock still names that daemon. Other failures restart after exponential
backoff from 1 to 60 seconds, reset after a stable minute. Existing daemons in
the recorded or current runtime location retain their locks and are polled.
The control socket `<runtime-root>/service.sock` is 0600 and uses bounded newline
JSON requests: `{"type":"start","tunnel_id":"<id>"}` or `{"type":"status"}`.
Status returns `version`, `exe`, `pid`, and `shares` under its `status` field.
Background share commands prefer this socket with a short timeout and fall back
to their usual detached daemon. Foreground shares always own their daemon.
SIGTERM/SIGINT stop and reap supervisor children within five seconds while
keeping state and registry; SIGHUP does not stop the supervisor.

The supervisor checks its stable executable pathname every 30 seconds using
device, inode, size and mtime. A change must remain stable across two checks
and the replacement must successfully answer `--version` within a timeout.
Once all its child daemons report zero open visitor streams (`active_streams`
in daemon status), it stops/reaps its children and re-executes the same path
with the same arguments; restoration starts daemons on the new version. This
also works when Linux's `current_exe()` names a deleted old binary after an
atomic upgrade. A busy share delays the upgrade until streams finish.

## Supervised daemon

A supervisor (for example a systemd unit started by a sandbox host) can run the
daemon in the foreground instead of letting commands start it:

```sh
# environment (from a 0600 file, never argv): TUNNEL_TOKEN, TUNNEL_SERVER, TUNNEL_TARGET_HOST
tunnel --state-dir /run/user/1000/host/tunnels/sbx-1 daemon      # logs to stderr; exit 3 = gone, 4 = replaced
tunnel --state-dir /run/user/1000/host/tunnels/sbx-1 expose 3000 5173
tunnel --state-dir /run/user/1000/host/tunnels/sbx-1 status --json   # includes tunnel_id, target and features
```

- One daemon per state directory; a second one exits 0 at once. The directory is
  created (0700) if missing; its parent must exist.
- The daemon saves the token in `state.json` in that directory, so put it on
  tmpfs (`/run/user/<uid>/…`) if the token must not reach persistent disk.
  A daemon refuses to start on an unreadable or malformed `state.json`
  (`tunnel stop` removes it) instead of falling back to defaults.
- Ports can also be sent over `<state dir>/daemon.sock` as the `expose` command does
  (newline-delimited JSON `{"type":"expose","ports":[3000]}`).
- `status --json` lists the daemon's `features`; `"target"` means it honours
  `--target` / `TUNNEL_TARGET_HOST` (a command refuses `--target` with a
  running daemon that does not list it). IPv4-mapped IPv6 targets are
  treated as the IPv4 address.
- On Linux the daemon marks itself non-dumpable, so other processes of the same
  user cannot read its memory or environment through `/proc` or ptrace.
- A Linux supervisor can pass its own PID as `TUNNEL_PARENT_PID` when it starts
  `tunnel daemon` directly or through a wrapper that execs the client in place.
  The client arms `SIGKILL` on parent death and checks that the supervisor is
  still its parent before loading credentials.
- Suggested supervision: restart on failure, but not on exit 3 (and treat 4 as
  "another client holds the tunnel").

## Using it from scripts / automation

An automation service can create a tunnel and run the client on another machine.
Keep the admin token in that service and pass only the tunnel token to the client:

1. `POST /v1/tunnels` with the admin token (or reuse the machine's live tunnel).
2. Run in the sandbox: `TUNNEL_TOKEN=tntun_… tunnel expose <port>`.
3. Poll `GET /v1/tunnels/{id}` (or `tunnel status --json`) until the port is connected.
4. Export into the application shell with `tunnel ice --format env`.
   `TUNNEL_ICE_FILE` is always supplied; `TUNNEL_ICE_URL` and `TUNNEL_ICE_TOKEN`
   are supplied only if the daemon bound its local `/ice` port (default
   `127.0.0.1:47801`, shared by all users; override with `TUNNEL_ICE_PORT`).
   Otherwise, use the file. If needed, your script can set
   `TUNNEL_HOST_TEMPLATE` from the API's `host_template` and
   `TUNNEL_ICE_SERVERS` from `ice --format json`; the client does not export these two variables.
5. On "stop preview": `DELETE /v1/tunnels/{id}`; the daemon exits and `status --json` reports `revoked`.

Server-side WebRTC peers (SFU, aiortc, Pion, voice agents) can use TURN over TLS on
443. Restart the dev server with the credential in its environment:

```sh
tunnel ice --exec -- npm run dev
# or
eval "$(tunnel ice --format env)"; npm run dev
```

(`eval "$(…)" npm run dev` on one line does not work: `eval` joins its
arguments into one string.) Values loaded at process start expire with the
credential TTL (24h by default, configured by `webrtc.sandbox_ttl_s`); long-running peers should re-read `$TUNNEL_ICE_FILE`.
When the local `/ice` port bound successfully, they can instead
`GET $TUNNEL_ICE_URL` with `Authorization: Bearer $TUNNEL_ICE_TOKEN`.
If another user or process holds the port, those two variables are omitted;
use the file or choose another port with `TUNNEL_ICE_PORT`. Browser code needs nothing: the edge injects
ICE config into preview pages when WebRTC and the tunnel's `inject_ice` setting
are enabled (`inject_ice` defaults to true).

**Never write TURN credentials, ICE config, or preview hostnames into source
files or committed `.env` files.** They expire, and the preview host is not a
deployment URL. Read them from the environment or the ICE file at runtime.
