# Changelog

All notable changes to Tunnel are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Changed

- Building from source needs Rust 1.95 or later (was 1.89).

## 1.3.0 - 2026-12-17

### Added

- Admins can create, rotate and delete service credentials in the web UI.
  The UI and CLI display new service credentials as `tnsvc_…@<api-host>`.
- Services can have unlimited live tunnels. New services default to unlimited,
  and existing quotas are preserved during the database upgrade.

### Changed

- Protected `/healthz` checks now require the health token in the Authorization bearer header. Update monitors that send `?token=`.
- The web UI hides one-time credentials, links and recovery codes by default.
  Copy uses the full value, and Show and Hide control its visibility.

### Security

- Update the mail dependency to lettre 0.11.26 for the latest RustSec fixes.
- Update rustls to 0.23.49. It includes a TLS 1.3 early-data fix. Servers now
  choose X25519MLKEM768 whenever a client offers it, even if the client lists
  a classical group first. P-384 is now the preferred classical group, ahead
  of X25519 and P-256. Clients send a P-384 key share alongside the hybrid one.
- Update rusqlite to 0.44 (bundled SQLite 3.55.0) and the remaining
  dependencies to their latest compatible releases.

## 1.2.0 - 2026-12-06

### Security

- Prefer hybrid post-quantum key exchange (X25519MLKEM768) for TLS. The
  server's listener (previews, web UI, API, `/v1/connect`, TURN over TLS), the
  client's tunnel connection and login, and the server's ACME, DNS-provider,
  setup and SMTP connections now use rustls with aws-lc-rs instead of ring.
  They offer X25519MLKEM768 first and still accept X25519, P-256 and P-384,
  so older clients, browsers and servers connect as before. Building from
  source still needs only a C compiler (no CMake or NASM on Linux or macOS).

### Fixed

- Reassemble TLS ClientHello messages fragmented across multiple TLS records
  during SNI inspection on `:443`, so large hybrid post-quantum ClientHellos
  (X25519MLKEM768) still route TURN-over-TLS and HTTPS reliably.
- `tunnel ice --share <id|name>` now always targets the named share even while
  an `expose` tunnel or a 1.0 share is running (without `--share`, an `expose`
  tunnel or 1.0 share still wins).
- Persist `replaced` explicitly for adopted 1.0 shares and refuse to resurrect
  an unconfirmed 1.0 share if its runtime state disappears before the upgraded
  client confirms it.
- Avoid a redundant immediate `/ui/api/session` refresh when the Account page
  mounts straight from a fresh startup, recovery, or sign-in lookup.

## 1.1.0 - 2026-12-02

### Added

- The "Access required" page offers the owner a link to their tunnels in the
  web UI, without naming anyone. `gate_owner_link = false` in `config.toml`
  turns it off for the server; each user can turn it off for their own
  tunnels under Account. `https://<ui_host>/tunnels#<id>` opens the tunnel
  list at that tunnel, also through sign-in.
- `tunnel share --to <id|name>` adds ports to an existing share (and changes
  its name or access). `link`, `links`, `unshare` and `ice --share` take a
  share's id or its unique name, and `unshare --all` removes every share.
  `ice --share` has no effect while there is an `expose` tunnel or a 1.0 share.
- `tunnel share --until-exit` stays in the foreground and unshares on Ctrl-C,
  SIGTERM or SIGHUP; its tunnel lives for `--ttl`.
- `tunnel status` lists every share on the machine (`shares` in `--json`).
- Background shares can come back after a reboot and stay up after logout, with
  an opt-in user service: `tunnel service install` (systemd user service on
  Linux, where staying up after logout needs lingering; LaunchAgent on macOS,
  which starts when you log in) or, with Homebrew, `brew services start tunnel`;
  use only one. `tunnel service status` and `uninstall` manage the first, and
  `tunnel login` offers it once on a terminal (`--service`/`--no-service`).
  It keeps one daemon per share running and follows an upgraded binary once no
  visitor stream is open. Background
  shares are recorded in `~/.local/state/tunnel/shares` (their tunnel tokens,
  never a visitor password), service or not. Without the service nothing else
  changes.
- `share` prints where the owner opens the preview signed in (`open_url` in
  `--json`).

### Changed

- **Plain `tunnel share` always creates a new, independent share.** It no
  longer reuses the machine's earlier share, or renames it or changes its
  access: use `--to`. Each share has its own daemon and folder
  (`<state dir>/shares/<id>`). Without a target, `link`, `links` and `unshare`
  act only when there is exactly one share, and otherwise list them, one per
  line; `unshare <port>` acts on the only share that has that port.
- `--for` no longer refuses while another share is up. `tunnel stop` stops only
  the `expose` daemon and leaves shares alone.
- Access links last 1 hour by default (10 minutes before), still single-use.
- `tunnel status --json`: the top-level fields describe the `expose` daemon or
  1.0 share if there is one, else the only share; with several shares and
  neither of those they say `stopped`, and `shares` has the details.
- A share made by 1.0 keeps running and is listed and managed like the others.
  Until it is unshared, `expose`, `unexpose`, `stop` and `daemon` refuse its state
  directory: use `share <port> --to <id>` and `unshare <id> [port]`.
- The database schema moves to version 3 (a new `user_settings` table).
  Version 2 databases are upgraded at start and version 2 backups can still be
  restored; a 1.0 server cannot open an upgraded database.

## 1.0.0 - 2026-12-01

### Added

- Resource limits on the public listeners: connection caps server-wide and
  per address (`limits.max_connections`, `max_connections_per_ip`), idle and
  slow-reader and stalled-upload timeouts (60 s) for HTTP/1.1 and HTTP/2, HTTP/2 keep-alive
  pings, a 256 KiB / 10-second limit and an in-flight budget for API and web UI request bodies, a
  server-wide budget for proxy buffers (`limits.proxy_memory_mib`) with a
  per-address share (`limits.max_proxy_requests_per_ip`), and per-address
  rate limits on `/v1/device/token` and `/ui/api/session` checked before any
  body is read (for session checks, the per-address ceiling; then a budget
  per signed-in session, or per address without one; refused session checks
  carry `Retry-After`, and the web UI keeps its signed-in state, header nav and user menu on a failed
  check, says why and retries). A connection left with
  only stalled responses gets a graceful close at once instead of after a
  further idle minute. The tunnel's Yamux window drops from 150 MiB to 56 MiB per
  connection (192 streams, 128 requests in progress per tunnel, down from
  512) while a single large download gets up to 8 MiB of window (about 17×
  faster at a 100 ms round trip). Older clients still connect; their uploads
  keep the old fixed window. Rate limiters drop their oldest entries instead
  of refusing new keys when full. Status pages link a cached icon instead of
  embedding 13 KB of images, and only a single DNS label in front of the
  preview zone counts as a preview host.
- Device approval and headless enrollment ask for a fresh password after ten
  minutes for accounts without two-factor sign-in. Session responses include remaining recovery
  codes, and code sign-ins identify when a recovery code was used.
- Removing public permission switches existing public tunnels to link-only
  and ends anonymous access immediately, including existing streams.
- `tunnel logout` revokes its own machine token via `DELETE /v1/login` and closes
  its tunnels before removing the local login. Unconfirmed revocations
  (offline, timeout, or unexpected server answers) still remove the local
  login and explain that it may remain valid and how to remove it in the web UI.

- Row-bound AES-256-GCM wrapping of every account and tunnel Argon2id password
  hash, using an HKDF-SHA256 key derived from `ui_secret`. A database-only leak
  no longer permits offline password guessing without the config secret.
  Setup now generates `ui_secret` even without the UI, and `serve` requires it.
  Startup converts legacy hashes atomically and refuses unknown keys or damaged
  seals; restore checks backup keys without modifying the backup.
- Two-factor recovery codes are stored sealed too: the code's SHA-256 inside
  row-bound AES-256-GCM under a separate HKDF-SHA256 key from `ui_secret`, so a
  database-only leak no longer allows offline guessing of the 50-bit codes.
  Startup converts existing codes without needing them, and `secret check`
  reports recovery-code counts.
- `tunnel-server secret rotate`: retain the old key as `ui_secret_previous`,
  generate a new server secret, and restart to re-seal passwords, recovery codes
  and TOTP secrets in one transaction. Existing sessions remain valid; open UI pages need a reload.
  Back up the config with the database; losing the secret requires password
  resets and two-factor re-enrollment.
- First public release of Tunnel, licensed under MIT.
- A single server binary with TLS termination, DNS-01 certificate issuance and
  Cloudflare, Hetzner, DigitalOcean and Route53 support.
- Link-only, password and public tunnel access, with zone-host sign-in and
  single-use or reusable access links.
- One outbound WSS connection carrying multiple local ports with Yamux,
  supporting HTTP, WebSockets and SSE.
- A built-in STUN/TURN relay and automatic browser ICE configuration.
- Root and rootless setup, sandboxed systemd service, backup and restore,
  health checks and Prometheus metrics.
- A REST management API with OpenAPI and scoped per-machine client logins,
  sharing commands and access links; `GET /v1/server` (origins, preview host
  template, the caller's limits) and `GET /v1/tunnels/{id}/access-links`.
- Service credentials (`tnsvc_`) for platforms that manage tunnels on behalf of
  others, each with its own live-tunnel quota; tunnel-token rotation; a
  `label` filter on the tunnel list; public previews limited to the admin
  unless `limits.allow_public_for_clients` is set.
- Revoking an access link, a gate session expiring, an access change and
  closing the tunnel end the visitor's in-flight requests as well: streaming
  responses (SSE, long downloads), uploads and WebSockets;
  `tunnel_access_cuts_total` counts them.
- Accounts and a web UI on its own `ui_host`: an owner created with
  `tunnel-server admin link` (also the recovery path), admins and members
  invited with single-use expiring links, per-user limits set by admins (for
  members) and the owner (for admins) in the Users page — live tunnels,
  machines, tunnel lifetime and monthly traffic, each Server default, a number
  or Unlimited (an unlimited lifetime allows tunnels that never expire),
  audited, shown on the Account page and in `GET /v1/server` — public previews only for admins or members an
  admin allows, disabling users, TOTP two-factor sign-in with recovery codes,
  an audit log, and strict CSRF, `Origin` and `Sec-Fetch-Site` checks on the
  cookie-authenticated `/ui/api/*`. Every machine client belongs to an account.
  The sign-in page explains how to claim an owner account that has no
  password yet.
- The web UI (`crates/web`, Leptos rendered in the browser, about 390 kB
  gzip) embedded in release servers (`--features ui`).
- Machine login approved in the browser (`tunnel login https://<ui_host>`,
  RFC 8628 device flow), or with a login code for machines without a browser.
- Renaming machines: in the web UI (own machines; admins also members', the
  owner anyone's; audited), `tunnel-server client rename`, and
  `PATCH /v1/clients/{name}` for the admin token. New machine and service names
  made only of dots, or `enroll`, are refused (they collide with URL paths).
- Tunnel display names: `tunnel share --name`, `name` on the tunnel API, and
  Rename in the web UI (audited). A label only: URLs and links never change.
  Shown first in the dashboard and in `tunnel status`.
- Open on your own tunnel in the web UI goes to the preview signed in, without
  its password or link prompt, through a single-use owner link bound to that
  port (a minute at most, audited; a browser's repeated request from the same
  address within seconds still lands). Others' tunnels get Visit (their normal
  sign-in).
- The web UI works on phones and tablets: a two-row header, tables that
  become one card per row, and 44 px touch targets.
- One user menu in the web UI's header, as in the other FlyCockpit apps: who
  is signed in, Account, the admin pages (Users, Server), the theme (Light,
  Dark, System) and Sign out, usable from the keyboard and with a screen
  reader. Signed out, a theme button opens the theme choices.
- Every dead end in the web UI and on the preview gate says what to do next:
  errors read as sentences, a wrong password points to the reset, a
  signed-out machine approval says why it asks for a sign-in, an unusable
  invite or access link says so and whom to ask, and the preview sign-in
  form names the preview it opens. Two-factor setup can be left with
  Not now, and deleting a tunnel, revoking a link or an invite and removing
  a machine ask first. On Machines, a new machine's name clears once its
  code is made, a taken name is flagged at the field, and removing that
  machine hides its code.
- A reload of the web UI paints its own header, nav and footer at once (from
  a non-secret "last signed in as" hint), with only the content as a
  placeholder; the Users page's limits editor has one row per limit with the
  unit inline and errors next to the field; Account → Sessions names devices
  ("Chrome on Linux") with the raw user agent under Browser details.
- `tunnel-server user invite [--role member|admin] [--hours N]` and
  `user delete <name>` for managing accounts from the server's shell.
- Sign-in reset links for someone locked out: Reset sign-in in the Users page
  (admins for members, the owner for admins; a fresh code with two-factor
  sign-in on) or `tunnel-server user reset <name> [--hours N]`. Single-use,
  an hour by default; opening one sets a new password, turns two-factor
  sign-in off, ends the account's sessions, revokes all machine logins and closes
  their tunnels. Void after any sign-in or role
  change of the account, or once its maker may no longer reset it; audited.
- Optional email (`[smtp]`, lettre over rustls): `setup` offers it (flags
  `--smtp-*`, password from `$SMTP_PASS`), `tunnel-server mail setup | test |
  off` changes it later; failures name the step. With it: mailed invites
  (confirming the address), a confirmed address per account (changes confirmed
  by mail, the old address told), "Forgot password?" (same answer for every
  input, rate limited, keeps two-factor sign-in and asks for its code; revokes
  all machine logins and ends their tunnels when accepted), sign-in
  resets mailed by admins (sharing the one-mail-per-two-minutes account limit
  with "Forgot password?"), and security notices. Without it nothing changes.
- Traffic counters per tunnel and per user and month (request/response bodies
  and WebSocket messages, counted while they flow, kept in memory and flushed
  about once a minute), shown in the web UI and the API (`bytes_in`/`bytes_out`,
  `traffic_limited`, `GET /v1/server` `limits.traffic`), and optional monthly
  per-user caps set by admins (`limits.member_monthly_traffic_gb` for new
  members): at the cap the user's tunnels answer 503 "Traffic limit reached"
  and in-flight requests and WebSockets are cut, until the cap is raised, the
  month is reset or a new month starts.
- Client: `TUNNEL_TARGET_HOST` / `--target` to forward exposed ports to an IP
  address instead of loopback, `--state-dir` / `TUNNEL_STATE_DIR` with a
  documented foreground `tunnel daemon` for supervisors, the forwarding target
  in `status --json`, and a non-dumpable daemon on Linux.
- Agent conveniences in the client: `--json` on `share`, `link` and `links`;
  `tunnel unshare [PORT…]` (deletes the shared tunnel, or stops sharing some
  ports); `share --for[=DURATION]` (foreground, unshares when the time is up
  or on a signal); `tunnel links` and `tunnel unlink <ID>`; `link --label`;
  an agent skill printed by `tunnel help agent` (`docs/agent/SKILL.md`).
- A server-served client installer, `/install.sh`, that installs this server's
  version from the GitHub release only if it matches the release's
  `sha256.sum`, then signs the machine in through the browser.
- GitHub Release binaries for Linux and macOS: static Linux servers and client
  archives (`tunnel-<target>.tar.xz`), `sha256.sum` checked fail closed by both
  installers, signed build provenance (GitHub artifact attestations, keyless),
  a Homebrew formula pinning each archive's checksum, and third-party license
  notices.
