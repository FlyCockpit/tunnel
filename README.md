<p align="center">
  <img src=".github/assets/logo.png" alt="" width="160" height="160">
</p>

<h1 align="center">Tunnel</h1>

<p align="center">A self-hosted preview tunnel that exposes ports from machines with no public IP over one outbound WSS connection, behind an access gate.</p>

<p align="center">
  <a href="LICENSE"><img src="https://shieldcn.dev/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://github.com/FlyCockpit/tunnel/releases"><img src="https://shieldcn.dev/github/FlyCockpit/tunnel/release.svg" alt="GitHub release"></a>
  <a href="https://www.rust-lang.org/tools/install"><img src="https://shieldcn.dev/badge/Rust-1.95%2B-orange.svg?logo=rust" alt="Rust 1.95+"></a>
  <a href="https://github.com/FlyCockpit"><img src="https://shieldcn.dev/badge/part%20of-FlyCockpit-0ea5e9.svg" alt="Part of FlyCockpit"></a>
</p>

A sandbox or development machine with no public IP and only outbound 443 runs `tunnel`, which keeps one WSS connection to a VPS running `tunnel-server`. Visitors open `https://{port}-{id}.previews.example.com`, pass a cookie gate minted from a click-time access link, and reach the local port over HTTP/1.1, HTTP/2, WebSockets, SSE, and WebRTC (built-in STUN/TURN relay). It is for people who build apps in sandboxes or on laptops and need to share a running preview.

## Features

- **One binary server.** `tunnel-server` terminates its own TLS and issues Let's Encrypt certificates over DNS-01 (Cloudflare, Hetzner, DigitalOcean, Route53).
- **Post-quantum TLS.** The server, the client and every outbound connection use rustls with aws-lc-rs and prefer hybrid X25519MLKEM768 key exchange, with P-384, X25519 and P-256 for peers that lack it.
- **Access gate.** Each tunnel is link-only, password-protected or public, with a cookie gate on the zone host. Access links work in every mode.
- **One outbound connection.** `tunnel` multiplexes every exposed port with Yamux over a single WSS connection.
- **WebRTC.** A built-in STUN/TURN relay (no coturn), with ICE configuration injected into preview pages.
- **Operations.** An interactive or non-interactive setup wizard (rootless supported), a systemd unit, backup and restore, `/healthz`, and Prometheus metrics.
- **Management API.** A REST API with an OpenAPI document at `/v1/openapi.json`, plus per-machine client logins (`login`, `share`, `link`).

## How it works

```text
tunnel ──one WSS (Yamux)──▶ tunnel-server ◀── visitor (HTTPS)
  (sandbox)                 SNI peek → TLS → hyper → gate → proxy over a Yamux stream
```

The server peeks at each TLS ClientHello on port 443: TURN-over-TLS goes to the relay, everything else is terminated and served by hyper. Requests for a preview host pass the access gate and are forwarded over a Yamux stream on the sandbox's connection. The axum management API and a SQLite store run in the same binary.

## Quick start

```sh
# On the server: the wizard sets up DNS, the certificate and the service,
# and prints the admin token once
cargo build --release -p tunnel-server
./target/release/tunnel-server setup
# Create a one-time login code for a laptop
./target/release/tunnel-server client add laptop

# On the laptop: paste the login code, then share a port
cargo build --release -p tunnel-client
./target/release/tunnel login
./target/release/tunnel share 3000
```

Running server setup without `sudo` selects rootless mode; use `sudo` for a system install.

## Installation

### Build from source

Requires Rust 1.95+ and a C compiler: aws-lc-rs (TLS and the crypto for
secrets at rest) and the bundled SQLite compile C code. CMake, NASM and clang
are not needed on x86_64 and aarch64 Linux (glibc or musl) or macOS. Static musl builds need
`musl-gcc` (`musl-tools` on Debian and Ubuntu), as the release workflow uses.

```sh
cargo build --release -p tunnel-server
# Bake the default tunnel server into the sandbox client (TUNNEL_SERVER overrides it at runtime):
TUNNEL_DEFAULT_SERVER=wss://tunnel.example.com cargo build --release -p tunnel-client
cargo test --workspace
```

Static Linux binaries (what `install.sh` downloads, and what sandboxes run):

```sh
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl -p tunnel-server
cargo build --release --target x86_64-unknown-linux-musl -p tunnel-client
# aarch64 from x86_64 needs a cross C toolchain, e.g. `cargo zigbuild` or `cross`:
cargo zigbuild --release --target aarch64-unknown-linux-musl -p tunnel-server
```

`tunnel` is supported on Linux and macOS (non-Unix targets fail with `compile_error!`).

### Release artifacts and installer

GitHub Releases are the distribution channel. The release workflow builds:

- `tunnel-server-<target>` for `x86_64-unknown-linux-musl` and
  `aarch64-unknown-linux-musl` (static Linux binaries, web UI embedded).
- `tunnel-<target>.tar.xz` (holding `tunnel-<target>/tunnel`) for those two
  and for `aarch64-apple-darwin` and `x86_64-apple-darwin`.
- `install.sh` (server), `tunnel.rb` (Homebrew formula pinning each client
  archive's SHA-256), third-party notices (`THIRD_PARTY_LICENSES.html`, and
  `THIRD_PARTY_LICENSES_WEB_UI*` for the embedded web UI and its font), and
  `sha256.sum` covering every asset.

The workflow checks the release tag against the workspace version, uses the
version's changelog entry as release notes, and signs SLSA build provenance
for every binary, archive and `sha256.sum` with GitHub artifact attestations
(keyless; no signing key or repository secret). Verify a download with:

```sh
sha256sum --ignore-missing -c sha256.sum
gh attestation verify tunnel-server-x86_64-unknown-linux-musl --repo FlyCockpit/tunnel
```

Both installers refuse to install anything that does not match `sha256.sum`
(no file, no entry, no hashing tool or a mismatch stops them). The server's
installer is `install.sh` in the release; the client's is served by every
server with the web UI at `https://<ui_host>/install.sh` (it installs that
server's version into `~/.local/bin`, then runs `tunnel login https://<ui_host>`).
Homebrew users can install the client from the tap
(`brew install FlyCockpit/tap/tunnel`).

### Server setup

On the server (Debian 12+, Ubuntu 22.04+, Fedora 40+, RHEL/Alma/Rocky 9+):

On a minimal Debian/Ubuntu VPS, install the prerequisites first. ACME uses the
system CA store, so `ca-certificates` is required even with a static binary:

```sh
# Already root (many VPS images have no sudo):
apt-get update
apt-get install -y ca-certificates curl
# Otherwise:
sudo apt-get update
sudo apt-get install -y ca-certificates curl
```

```sh
# Already root:
curl -fsSL https://github.com/FlyCockpit/tunnel/releases/latest/download/install.sh | sh
# Otherwise:
curl -fsSL https://github.com/FlyCockpit/tunnel/releases/latest/download/install.sh | sudo sh
```

Append `-s -- --staging` to `sh` to test against Let's Encrypt staging.
Open inbound TCP 80 and 443 in any cloud provider firewall as well as the host firewall.
For Cloudflare, give the API token **Zone → DNS → Edit** AND **Zone → Zone → Read**
for the selected zone. The plain "Edit zone DNS" template lacks Zone Read,
which setup needs for `GET /zones`.

The installer verifies the binary, installs it to `/usr/local/bin`, and
execs `tunnel-server setup </dev/tty`. The wizard asks for domains,
ACME email, DNS provider (Cloudflare, Hetzner, DigitalOcean, Route53) and
token, and whether to enable WebRTC; then creates the service user and
directories, generates the server secret (`ui_secret`) even without the web UI,
writes `/etc/tunnel-server/config.toml`, creates and verifies
DNS records, issues the certificate (DNS-01), configures the
firewall, installs the systemd unit, self-tests, and prints the admin token
once. For root installs, `config.toml` is owned by `root:tunnel-server` with
mode 0640, and the data directory must be the default `/var/lib/tunnel`
(setup and `restore` refuse to change ownership of any other path as root). The systemd unit uses `NoNewPrivileges`, `ProtectSystem=strict` and
restricted writable paths. Re-running `setup` changes nothing unless an answer changed.
Setup will not take over another program's names: it refuses an existing `tunnel-server`
account that isn't a no-login account with home `/var/lib/tunnel`, and an existing
`tunnel-server.service` whose `ExecStart` isn't `tunnel-server`. Rootless setup leaves
alone any `/etc/tunnel-server` that doesn't hold a Tunnel config.

#### Rootless install

To get the binary without root, download the server asset and verification files
directly. You need `curl` and `sha256sum` available to your user.
Choose `x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl` for your server:

```sh
target=x86_64-unknown-linux-musl
release=https://github.com/FlyCockpit/tunnel/releases/latest/download
curl -fSLO "$release/tunnel-server-$target"
curl -fSLO "$release/sha256.sum"
sha256sum -c --ignore-missing sha256.sum
gh attestation verify "tunnel-server-$target" --repo FlyCockpit/tunnel   # optional, needs the GitHub CLI
chmod +x "tunnel-server-$target"
./tunnel-server-$target setup
```

Setup copies itself to `~/.local/bin/tunnel-server`.

Run setup as a normal user (no root after one preflight command).
Its preflight prints one `sudo sh -c '…'` line (unprivileged
ports from 80, lingering, and moving an existing root install); after that,
setup, upgrades, and restarts need no root. The user unit is written under
`$XDG_CONFIG_HOME/systemd/user` (default `~/.config/systemd/user`), so
`XDG_CONFIG_HOME` must be the same for setup and the user's systemd manager.
Non-interactive:

```sh
tunnel-server setup --yes --host tunnel.example.com --email you@example.com \
  --dns-token-file ~/cf-token --frame-ancestors '*'
```

One hostname covers everything: the API and sandbox tunnel use it, previews are
`*.<host>`, TURN is `turn.<host>`, and two DNS records (`<host>`, `*.<host>`) suffice.

The web UI gets its own name (see [Hosts and domains](#web-ui-accounts-and-hosts)):
by default `<first label>-ui.<rest>` (e.g. `tunnel-ui.example.com`), since
names under the preview zone are previews; `--ui-host none` turns it off.
Setup asks whether other people will use the server (`--multi-user`); if so,
the preview zone must be on a separate registrable domain, possibly at
another DNS provider, and setup then needs that zone's settings too:

```sh
tunnel-server setup --yes --host tunnel.example.com --email you@example.com \
  --dns-token-file ~/cf-token --multi-user true \
  --preview-zone previews.example-previews.com \
  --preview-dns-provider hetzner --preview-dns-zone example-previews.com \
  --preview-dns-token-file ~/hetzner-token
```

The config keeps the extra zone under `[[extra_dns]]`; each name uses the most
specific zone holding it, for records and for DNS-01 certificate challenges.
For a DNS provider setup does not support, create the records it prints
yourself (`--skip-dns`; setup still verifies them) and bring your own
certificate (`--own-certificate true`): put `fullchain.pem` and `privkey.pem`
covering every listed name into the data directory's `certs/`; the server
reloads replacements within a minute, never issues or renews one itself, and
warns in its log when the certificate needs replacing. A first setup with the
web UI ends by printing the one-time link that creates the owner account.
With a web UI, setup also offers an optional email step (skipped unless you
say yes; see [Email](#email-optional)); scripted installs pass `--smtp-host`,
`--smtp-port`, `--smtp-user`, `--smtp-from` and `--smtp-test-to`, with the
password in `$SMTP_PASS`.

## Configuration

The server configuration lives in `/etc/tunnel-server/config.toml` (rootless installs: `$XDG_CONFIG_HOME/tunnel-server/config.toml`, default `~/.config/tunnel-server/config.toml`; the data directory is `$XDG_DATA_HOME/tunnel`, default `~/.local/share/tunnel`). It holds the host, the DNS provider token, `frame_ancestors`, the `[webrtc]` section, limits and the optional `[smtp]` mail settings (with the mail server password). The admin token is stored hashed. The server needs TCP 443 and 80, and with WebRTC also UDP/TCP 3478 and UDP 49160–49999 by default.

Every HTTPS response carries `Strict-Transport-Security: max-age=31536000`
(without `includeSubDomains`, so other subdomains of the domain you use are
unaffected).

The client reads `TUNNEL_TOKEN`, `TUNNEL_SERVER`, `TUNNEL_ICE_FILE` and `TUNNEL_ICE_PORT`; see the [client README](crates/client/README.md#environment).

### Resource limits

Anyone can reach a public preview, so the public listeners bound what one
client can hold:

- **Connections:** at most `limits.max_connections` (8192) open on `:443`
  and `:80` together, and `limits.max_connections_per_ip` (256) per address
  (IPv6 per /64). Over either, a new connection is closed at once. Size
  `max_connections` to your memory with what one connection can make the
  server hold: unread request data up to its HTTP/2 connection window (512
  KiB, at most 256 KiB per stream) or the HTTP/1.1 buffer (64 KiB); for each
  response waiting for the visitor (up to 100 per HTTP/2 connection), about 64
  KiB of send buffer plus the chunk being sent (proxied chunks are at most
  the tunnel window, 256 KiB); plus headers and framing. Proxied requests
  and API bodies have their own budgets below.
- **Time:** request headers within 30 seconds; a connection with no request,
  response or WebSocket in progress is closed after 60 seconds (HTTP/2 gets
  `GOAWAY` first); HTTP/2 pings every 30 seconds find dead peers.
- **API and web UI bodies:** at most 256 KiB, arriving within 10 seconds, and
  at most 1024 being read or handled at once (32 per address; more get a
  503).
- **Slow readers:** a response the visitor stops reading for 60 seconds (its
  TCP or HTTP/2 window stays full) is aborted, which releases the tunnel
  stream and its buffer; a connection left with nothing but such responses
  gets a graceful close at once (HTTP/2 `GOAWAY`, closed 10 seconds later;
  while other requests or streams on it are in progress, the close waits for
  them, but any still running once it has started get only those 10
  seconds), and one with more than 8 of them is closed. A quiet origin (SSE, long polls) is not a slow reader. An
  upload to a preview that sends nothing for 60 seconds while the app is
  reading it is cut.
- **Proxy buffers:** each proxied request or WebSocket in progress may buffer
  up to 320 KiB (its tunnel stream's 256 KiB window and 64 KiB of HTTP/2
  send buffer). `limits.proxy_memory_mib` (512) caps that server-wide (about
  1600 at once; more get a 503 "Server busy"), `limits.max_proxy_requests_per_ip`
  (256) caps one visitor address, and each tunnel takes at most 128. An
  upload holds its place until both it and the response are done. On top of
  that budget, a tunnel connection's streams can grow into 8 MiB more between
  them while their readers keep up, so large downloads stay fast over long
  round trips (one stream: about 43 MB/s at 100 ms instead of 2.5 MB/s); a
  visitor who reads fast and then stops can pin that 8 MiB per connected
  tunnel until the slow-reader limit cuts it.
- **Rate limits** (per address, per minute, counted before the body is read):
  `/v1/device/code` (`limits.login_rate_per_min`), `/v1/device/token` (60,
  answered with RFC 8628 `slow_down`) and `GET /ui/api/session` (600 per
  address in all). Once its cookie is resolved, a session check also counts
  against 120 per signed-in session (so colleagues behind one NAT do not
  share a budget) or, without a session, 120 per address. Refused session
  checks carry `Retry-After`; the web UI then keeps what it shows, says why
  and retries at that time. The
  limiters track at most 100,000 addresses or keys each and drop the oldest
  windows first when full.

`tunnel_connections_refused_total` and `tunnel_proxy_refused_total` on the
metrics endpoint count what these limits turned away.

### Web UI, accounts and hosts

The web UI lives on its own host, `ui_host`, and is off until that is set.
`ui_secret` is the server secret: setup always generates it, and `serve` requires
at least 32 random characters even without the UI. It seals TOTP secrets,
peppers every stored account and tunnel password hash, and derives CSRF tokens.
Password hashes use Argon2id inside AES-256-GCM encryption with an HKDF-SHA256
key derived from `ui_secret`, bound to the row id and to account or tunnel use.
Two-factor recovery codes are stored as the code's SHA-256 inside AES-256-GCM
under a second key derived from `ui_secret` and bound to the user.
Keep this secret with the config's other secrets. The UI host serves the app, its JSON
API under `/ui/api/*`, the client installer (`/install.sh`) and the bearer API
under `/v1/*`; `api_host` serves the bearer API under `/v1/*` too.

A database-only leak does not allow offline password or recovery-code guessing
without `config.toml`'s `ui_secret`. It still exposes usernames, email addresses, metadata
and hashes of high-entropy random tokens. A leak of both the database and config
allows offline Argon2id password guessing, as before.

**Hosts and domains.** `ui_host` and `preview_zone` are independent:

| Layout | Example | Use |
|---|---|---|
| Separate registrable domain (recommended) | UI `tunnel.example.com`, previews `*.example-previews.com` | required when people other than you use the server |
| Preview zone under a separate domain | UI `tunnel.example.com`, previews `*.p.example-previews.com` | same, when the preview domain also hosts other things |
| Same domain | UI `tunnel.example.com`, previews `*.previews.example.com` | single-user only; the UI's status page warns |

The UI must never be the preview zone or a name under it (the server refuses
that config): previews run code anyone with a machine wrote, and a page on the
preview apex or a preview host would be same-origin or a parent of every
preview. The preview zone's apex serves only the sign-in pages
(`/__access/…`, `/__login`) and nothing else. Even with the UI on a
separate name, previews on the same registrable domain are *same-site* with
it: the UI defends against that (below), but a preview can still evict the
UI's cookie by flooding the cookie jar (sign-out only), password managers may
offer UI passwords on preview pages, and look-alike pages live on your own
domain. A separate preview domain removes all three. Operators of public
multi-tenant servers should also get the preview zone onto the
[Public Suffix List](https://publicsuffix.org/) (as `github.io` is), which
makes browsers treat each preview host as its own site, isolating previews
from each other too.

**Defenses on the UI.** The session cookie is `__Host-tunnel-ui` (host-only,
`Secure`, `HttpOnly`, `SameSite=Strict`); the edge never forwards it to an
origin. Every `/ui/api/*` request must carry `X-Tunnel-CSRF` (a custom header
forces a CORS preflight, which the server never grants; writes need the
session's token), an `Origin` of exactly `https://<ui_host>` (required except
on GET), and `Sec-Fetch-Site: same-origin` when the browser sends it. Pages
use a strict CSP (`script-src 'self' 'wasm-unsafe-eval'`, no inline script,
`frame-ancestors 'none'`). The bearer API ignores cookies and `Origin`, and
access-link redemption on the preview zone stays a cross-site top-level GET.

**Accounts.** `tunnel-server admin link` prints a one-time link (15 minutes)
to create the owner account; run on a server that has an owner, it resets the
owner's password and turns two-factor sign-in off (the recovery path; the
reset also revokes all of the owner's machine logins and ends their tunnels).
Machines added before anyone signed up (`client add` or `POST /v1/clients` without a user) belong to
an owner account without a password, which the setup link later claims.
Accounts are owner, admin or member. Admins invite people with single-use,
expiring links (`https://<ui_host>/invite#…`, 7 days by default; the token
stays in the fragment, out of logs), manage members, and see every tunnel;
only the owner invites or changes admins. Members see and manage only their
own machines, tunnels and links, within their limits (below). Members
cannot create public previews unless an admin allows it for them
(`can_public`) or `limits.allow_public_for_clients` is on; access links and
password mode always work. Removing public permission (including demoting an admin
to member without it) switches their existing public tunnels to link-only
and ends anonymous access immediately; allowing it again keeps those tunnels
link-only. Disabling a user ends their sessions, removes their
machines and closes their tunnels. Sign-in is username and password
(Argon2id) with optional TOTP and ten single-use recovery codes; changing the
password or the second factor ends the user's other sessions, and a sign-in
that was being checked while that happened does not get a session. Sign-in is
limited per address (`limits.login_rate_per_min`, default 10) and per username
(three times that, so one address cannot lock anyone out) before any password
is hashed; five wrong codes in a row lock the second factor for 15 minutes,
doubling up to a day. Users with two-factor sign-in confirm approving or
adding a machine with a code when their last check is older than ten minutes.
Approving or adding a machine without two-factor sign-in asks for the current
password after ten minutes. The UI keeps an audit log (90 days).
Someone locked out (a forgotten password, or a lost authenticator and
recovery codes) gets a sign-in reset link: **Reset sign-in** in the Users
page (admins for members, the owner for admins) or `tunnel-server user reset
<name> [--hours N]`. Like an invite it is single-use, hashed at rest, in the
fragment, and handed over by whoever made it; it lasts an hour by default
(15 minutes to a day). Opening it sets a new password, turns two-factor
sign-in off, deletes the recovery codes and ends every session of the
account, revokes all its machine logins and ends their tunnels. It stops working once the
account signs in differently (a new password or second factor), changes role
or is disabled, or once its maker's own sign-in, role or status changes (so
recovering from a stolen admin session also voids the links it made); a newer
link replaces it. Making one is audited, and needs a fresh code like adding
a machine.
`tunnel-server user list` lists accounts; from the server's shell,
`user invite [--role member|admin] [--hours N]` prints an invite link (as the
owner would make one) and `user delete <name>` removes an account other than
the owner, with its sessions and machines. There is no open sign-up and no
SSO; email is optional (see [Email](#email-optional)): without it, every
link is copied and handed over as above.

**Limits.** Every account has four limits: live tunnels across all its
machines, machines, the longest tunnel lifetime, and monthly traffic. In the
Users page, admins set them for members and the owner sets them for admins
(nobody limits the owner, who is always unlimited; nobody changes their own).
Each is one of:

| Setting | Members | Admins |
|---|---|---|
| Server default (follows the config; a changed value applies after a restart) | `limits.member_max_tunnels` (10), `member_max_clients` (5), `member_max_tunnel_ttl_s` (7 days, at most `max_tunnel_ttl_s`), `member_monthly_traffic_gb` (unset: none) | no tunnel, machine or traffic limit; lifetime `limits.max_tunnel_ttl_s` (30 days) |
| A number | that many live tunnels or machines (0 allowed), that many seconds of lifetime (60 s to 100 years; it replaces `max_tunnel_ttl_s` for this user), that many bytes a month (at least 1 MB) | same |
| Unlimited | no limit; an unlimited lifetime lets the user's machines create tunnels that **never expire** (`tunnel share --ttl never`, API `never_expires: true`) until deleted | same |

New accounts start on the server default, and a role change resets all four
to it (so `PATCH /ui/api/users/{id}` takes `role` or `limits`, not both). Lowering a limit never stops what already runs: existing tunnels and
machines stay, and new ones are refused with a message naming the limit, its
value and who can raise it (HTTP 429 `tunnel_quota` / `client_quota`). A
lifetime limit applies to new tunnels and to renewals (`PATCH` `ttl_s`,
HTTP 422 `tunnel_ttl_limit` beyond it), and the user's tunnels that would
outlive the new limit are shortened to end that long after the change (they
keep running until then; so tunnels that never expire do not outlive taking
Unlimited away). A traffic limit applies at once (below). Each change is
audited (`limit_set`: who, the user, old → new; `tunnels_shortened`). Users
see their limits and use on the Account page; `GET /v1/server` gives a
machine's `limits.max_tunnel_ttl_s` (`null`: unlimited) and
`limits.account` (each limit, `null` for unlimited, with the tunnels and
machines in use, and who can raise them); the UI API's users carry
`limits.<name>.setting`, `default` and `effective`. `limits.max_tunnels_per_client`
(live tunnels per machine) still applies to every machine. Service
credentials and the admin token keep their own rules (`max_tunnels`,
`max_tunnel_ttl_s`).

**Traffic.** The server counts what each tunnel relays (request and response
bodies and WebSocket messages, both directions; headers are not counted) per
tunnel and, for tunnels of a user's machines, per user and calendar month
(UTC). Counters live in memory and are written to the database about once a
minute (nothing is written while idle; a restart may lose the last minute,
in the user's favour). The monthly cap is the account's traffic limit
(above; members on the server default follow
`limits.member_monthly_traffic_gb`, default: no cap). Once a
user reaches their cap, their tunnels answer **503 "Traffic limit reached"**
(no caching) and what they were relaying is cut at once (downloads, uploads,
WebSockets); their machines can still sign in and create tunnels, and the
API's tunnel views and `GET /v1/server` say `traffic_limited`. Raising or
removing the cap, "Reset month" (audited) or the next month lifts it. Members
see their month on the Account page; tunnel lists show each tunnel's traffic.
Service and admin-token tunnels are counted per tunnel and never capped. On a
public tunnel anyone with the URL spends its owner's traffic. Monthly figures
are kept for a year.

**Machines.** `tunnel login https://<ui_host>` on a machine prints a code and
opens the approval page (RFC 8628 device flow); the user signs in, types the
code (it never appears in a link, so nobody can send you a link that approves
their machine), checks the machine's name and address, and approves. The new
client belongs to them. Users with two-factor sign-in confirm with a code when
their last check is older than ten minutes. Machines without a browser still
use one-time login codes (`tunnel-server client add <name> [--user <name>]`,
or "Add a headless machine" in the UI). Machines can be renamed in the UI (your
own; admins also members', the owner anyone's), with
`tunnel-server client rename <name> <new-name>`, or `PATCH /v1/clients/{name}`
with the admin token; the login, token and tunnels stay as they are, and the
UI's audit log records the change. New names (machines and services) are 1–64
letters, digits, `.`, `_` or `-`; not only dots, and not `enroll`.

**Services** (`tnsvc_`, below) are not accounts: platforms such as a sandbox
service keep their own quota, and account limits never apply to them.

### Email (optional)

Everything works without email. With an SMTP server the web UI can also mail
invites, password resets and security notices. Set it up when installing
(`setup` asks; the default is no) or later on a running server:

```sh
sudo tunnel-server mail setup            # asks, sends a test mail, saves, restarts
sudo tunnel-server mail test you@example.com
sudo tunnel-server mail off
```

`mail setup` asks for the server, port, user, password (not echoed) and
sender, then sends a test mail and reports each step. Scripted, e.g. with
Amazon SES (any provider's SMTP relay works the same way):

```sh
IFS= read -rs SMTP_PASS && export SMTP_PASS   # the SMTP password, as typed, not echoed or kept in history
sudo -E tunnel-server mail setup --yes \
  --smtp-host email-smtp.eu-west-1.amazonaws.com --smtp-port 587 \
  --smtp-user '<SMTP user name>' --smtp-from 'Tunnel <tunnel@example.com>' \
  --smtp-test-to you@example.com
```

The settings land in `config.toml` (`[smtp]`: `host`, `port`, `user`, `pass`,
`from`), which is root-only or 0600 like the DNS token. The password comes
from `$SMTP_PASS` or the prompt, never a command-line flag. Port 465 is TLS
from the start; any other port (587 by default) must offer STARTTLS, and mail
is never sent unencrypted over the network (a relay on `localhost` or a
loopback address may be plain). A failed test names the step: DNS lookup,
connect, TLS, greeting, sign-in, sender, recipient or message. The Status
page and `tunnel-server status` show whether mail is on.

With mail on:

- **Invites** can be mailed (the link is still shown); signing up with a mailed
  link confirms that address for the account.
- **Account → Email**: add or change your address (current password; a fresh
  code with two-factor sign-in); it changes when you open the confirmation
  link mailed to it (an hour), and the old address is told.
- **Forgot password?** on the sign-in page mails a link (30 minutes, single
  use) to the account's confirmed address. The answer is the same, and as
  fast, whether or not the account or address exists, and it is limited per
  address, per account (one mail per two minutes) and server-wide (60
  requests a minute, counted before anything is looked up). The link
  stops working when the account's sign-in or address changes. With
  two-factor sign-in on, the page also asks for a code or recovery code, and
  the reset keeps two-factor sign-in on: an email address is never a second
  factor. Every accepted reset ends all sessions, revokes all machine logins
  and ends their tunnels. A signed-in password change keeps machine logins.
  A lost authenticator still needs an admin's **Reset sign-in**,
  which can now also be mailed. Mailed resets of either kind share the
  per-account limit: an admin asking within two minutes of the last one is
  told how long to wait, and can still hand the link over instead.
- **Security notices** go to the confirmed address when the password changes
  or is reset, two-factor sign-in is turned on or off, a machine is added or
  approved, the role changes, or the address changes.

Links point only to `ui_host`, never to the address a request came from.
Mails never contain TOTP secrets, recovery codes or machine tokens. Mails go
out in the background a few at a time, give up after 60 seconds and are not
retried. Email addresses are personal data: backups contain them.

### WebRTC

WebRTC is off by default. Before enabling it on a public server, review the
per-tunnel and per-source allocation quotas and per-relay bandwidth limit below,
along with `webrtc.relay_min_port` and `webrtc.relay_max_port`: every allocation
uses this server's bandwidth and ports.

`setup --webrtc true` turns on the built-in STUN/TURN relay (no coturn,
works rootless). It listens on UDP and TCP 3478 and takes TURN over TLS on 443
(SNI `turn.<host>`, covered by the wildcard certificate and DNS record). Relays
use UDP ports at the public IPv4 in `webrtc.relay_min_port` through
`webrtc.relay_max_port` (inclusive; default 49160–49999). Setup opens the
configured STUN/TURN port (default UDP/TCP 3478) and UDP relay range in active
ufw/firewalld for a system install; rootless setup prints the required rules.
Open those ports in any cloud firewall too. Relays never reach non-public
addresses or the server's own other ports; relay-to-relay traffic stays in
process. The total is capped at 1,200 relays and by the configured port range
(840 ports by default), with 3 Mbit/s per relay in both directions combined
and at most 1,000 TCP/TLS connections. Credentials are the per-tunnel ones the edge injects and
`tunnel ice` prints (TURN REST, `webrtc.static_auth_secret`). Per-tunnel
and per-source-IP relay quotas are each 240 (IPv6 sources share a /64 quota).
Reaching a relay quota returns TURN error 486 (Allocation Quota Reached).
Deleting a tunnel immediately invalidates its credentials and closes its existing relays. TCP/TLS
TURN connections are closed if they do not authenticate promptly.

## Usage

### Administration

Admin commands: `tunnel-server status`, `token rotate`, `secret rotate | check`, `backup <path>`, `restore <path>`,
`cert renew [--force]`, `admin link`, `user list | invite [--role member|admin] [--hours N] | reset <name> [--hours N] | delete <name>`,
`mail setup | test <address> | off`,
`client add <name> [--user <name>] | list | rename <name> <new-name> | delete <name>`, and
`service add <name> --max-tunnels <n> | list | set <name> --max-tunnels <n> | rotate <name> | delete <name>`
(root only for a root install).

Health check: `GET https://<host>/healthz` returns JSON (`status`, `database`,
`certificate_days_left`): 200 when healthy, 503 when the database does not answer
or the certificate is missing or has fewer than 7 full days left. It is open by default
and omits the version. `tunnel-server health-token set` restricts it to
callers presenting the printed health token in the `Authorization: Bearer …`
header. These authenticated responses also include `version`.
Other callers receive 404.
`health-token clear` reopens it.

Backups: `backup <path>` writes a consistent copy of the database (0600; it holds
sealed password hashes, two-factor secrets and token hashes). Back up
`config.toml`, which holds `ui_secret`, together with the database; also back up
the separate `certs/` directory. Losing `ui_secret` means every account and tunnel
password must be reset and two-factor sign-in re-enrolled. `restore <path>` checks
the copy's integrity and refuses a backup sealed with another `ui_secret`, unless
that secret is configured as `ui_secret_previous`. Legacy unsealed password
hashes are accepted and converted at startup. Restore then stops the service,
keeps the current database as `tunnel.db.before-restore-<time>`, swaps the copy in,
and starts the service again. The server
and `restore` accept only databases with the schema this build creates (its
version and every table, column and index), so a database made or left by
another build is refused rather than misread. The one exception is a
database of 1.0 (schema 2): the server adds the new table at its next start,
and `restore` accepts such a backup unchanged. A 1.0 server cannot open the
database afterwards, so keep a backup if you may go back.

Backups taken before the password- and recovery-code-sealing upgrades still
contain unwrapped password hashes or plain recovery-code hashes, as do pre-upgrade
database copies kept by `restore` as `tunnel.db.before-restore-*`. Delete these
copies once they are no longer needed; if one may have leaked, have its users
generate new recovery codes (turn two-factor sign-in off and on).

Rotate the server secret with `tunnel-server secret rotate`. It saves the old
`ui_secret` as `ui_secret_previous`, generates a new secret, and tries to restart
the service. On restart, passwords, recovery codes and TOTP secrets are re-sealed in one
transaction before listening; a wrong key or damaged seal rolls the transaction
back and refuses startup. If the service was stopped or restarting failed,
start it to apply the rotation. Another rotation is refused while the database
still needs the previous key. The non-secret `sealed-key-id` file in the data directory records which key the server last started with, and only one server at a time serves a data directory (`serve.lock`). Admin commands that change the config or replace the database (`setup`, `mail`, `token rotate`, `health-token`, `restore`, `secret rotate`) run one at a time (`config.toml.lock`). `secret check` reports, without changing anything,
whether the database's seals open with the configured secret (and how many
legacy or previous-key values the next start will seal, passwords and recovery codes counted separately). Web UI sessions stay signed in; reload open pages
for new CSRF tokens. Keep `ui_secret_previous` until you no longer need to restore
backups made before the rotation; a later rotation replaces it. Keep the config
backup matching any older database backup you retain.

### Tunnels and access

`POST /v1/tunnels` and `PATCH /v1/tunnels/{id}` take
`access: {mode: "link" | "password" | "public", username, password}`. The creator
(admin, client or service token) chooses the mode and can change it; a tunnel token
cannot change access settings. Only the admin token may make a tunnel public
unless `limits.allow_public_for_clients = true`; client and service tokens
otherwise get HTTP 403 `public_not_allowed` when creating a public tunnel or
switching one to public (link and password mode stay available).

- **Link** (default): visitors need an access link to establish a gate session.
  With the web UI on, the "Access required" page of a tunnel made by a user's
  machine also offers "Is this your tunnel? Open it from your tunnels page",
  a plain link to the UI that grants nothing by itself and names no one. Each
  user can turn it off for their tunnels (Account, "Access required page");
  `gate_owner_link = false` in `config.toml` turns it off for the server.
- **Password**: visitors sign in with the configured username and password;
  access links also work. An expired or consumed link shows the login page.
  Only page loads (`Sec-Fetch-Dest: document`, `iframe` or `frame`; without
  that header, `Accept: text/html`) are redirected to the form at
  `https://<zone>/__login?to={port}-{id}&next=…`. Other requests without a
  session (curl, `fetch`, agents) get a 401 whose body names that login URL
  (`{"error":"password_required","message","login_url"}` with
  `Accept: application/json`, else HTML). There is no HTTP Basic.
- **Public**: anyone with the preview URL can visit without a gate session.

**Names.** A tunnel can carry a display name for people: `tunnel share 3000
--name "Checkout redesign"`, `name` on `POST`/`PATCH /v1/tunnels`, or Rename
on the web UI's Tunnels page (whoever may manage the tunnel: its user, admins
for members', the owner for anyone's; audited as `tunnel_renamed`). It is a
label only: URLs keep their random ids, names need not be unique, and renaming
never changes or ends a link. Names are trimmed, at most 80 characters, and
may not contain control, zero-width or bidi-override characters (HTTP 422);
`""` removes one. The dashboard shows the name first and the preview host
under it; `tunnel status` prints `name:`, and `share --json`/`status --json`
carry `name`. `label` stays a separate, machine-readable tag (`share-<host>`
by default) that `GET /v1/tunnels?label=` matches exactly.

**Open (owner sign-in).** On the Tunnels page, Open on one of your own tunnels
takes you to the preview signed in, without its password or link prompt: the
click asks the server (`POST /ui/api/tunnels/{id}/open`, CSRF-protected) for
a single-use owner link to that port, valid for a minute at most (less in a
tunnel's last minute; refused in its last 30 seconds), and the new tab goes
through it. Redeeming it on the zone host sets the normal gate session, so it
works with the preview zone on another registrable domain than the UI. An owner
link opens only the port it was made for, is listed under Links (kind
`owner`, "Opened from the dashboard") and audited (`tunnel_opened`); its token
is only ever in that one response and the tab's first navigation. Browsers can
send one navigation twice (a retry on a fresh connection); the same address
may therefore redeem a used owner link again within 10 seconds, and nobody
else can. Only the tunnel's own user gets Open: an admin looking at other
users' tunnels ("Show all users") gets Visit, which goes to the preview and its
normal sign-in; an admin who needs in can make an ordinary access link under
Links (as before, and audited as `link_created`). A `HEAD` request never
redeems a link.

Mint links with `POST /v1/tunnels/{id}/access-links` (or `tunnel link`).
The response's `url` points to
`https://<zone>/__access/{port}-{id}/{token}`. Links can be single-use or reusable until
expiry. Redeeming one grants a cookie session for every port of that tunnel;
revoking the link revokes the sessions derived from it. Mint single-use links
when a visitor clicks to open a preview so link scanners cannot consume them early.

Revocation and expiry also end what is already running. When a link is revoked,
the access mode or password changes, or the tunnel is deleted, gets a new token
or disconnects, every request and WebSocket still in progress on that tunnel
stops relaying at once, in either direction, and is rechecked (normally within
milliseconds; a recheck that cannot reach the database within 10 seconds counts
as lost). When a gate session expires, only the requests admitted with it are
rechecked, at that moment. The one exception is the CORS preflight a protected
tunnel lets through without a session (an `OPTIONS` stripped of cookies and
body): it holds no access to lose and is not watched.

A request admitted with a gate session keeps going if any session it presented
is still valid; one admitted while the tunnel was public keeps going only while
the tunnel stays public. The ones that lost their access end within moments,
whether or not the visitor is still reading: a response still streaming (SSE, a
long download, a chunked body) is aborted mid-body, so the visitor sees a broken
transfer rather than a complete one (an HTTP/1.0 client reading a response
without a length can tell only from the connection closing early); an upload is
cut and the origin connection closed, even if the origin stopped reading it; a
request still waiting for the origin gets a 401; a WebSocket is closed. A cut
exchange still counts against the tunnel's stream limit until the visitor's
connection lets go of it, as any slow visitor does. `tunnel_access_cuts_total`
on the metrics endpoint counts these cuts. A tunnel that reaches its own expiry
is ended the same way by the expiry sweep, within 15 seconds. Bytes already
handed to the connection before the revocation may still reach a slow reader
before it sees the failure; nothing the origin sends later does.

In link mode the 401 says only to open the preview from the link. The gate's
pages (sign-in, 401, errors) carry the Tunnel logo with a padlock as an
icon served from a fixed `/__tunnel/gate-icon-<hash>` path on every host
(cached for a year, never behind the gate), so a browser never asks a
preview for `/favicon.ico` before sign-in (that request would stop at the
gate anyway).

Sign-in lives only on the zone host: `/__access/...` for links and `/__login`
for passwords. These routes are absent on preview hosts, keeping preview service
workers away from access tokens and passwords. The gate cookie is Secure,
HttpOnly and Partitioned with SameSite=None. A session established in an iframe
belongs to that parent site's partition; a direct visit needs its own link.

`frame_ancestors` defaults to an empty list: previews may be framed only by their
own origin. List allowed HTTPS sites to permit other parents. Allowing any site
requires an explicit `setup --frame-ancestors '*'`.

Because every preview shares one site, the gate checks `Origin` on WebSocket
upgrades and state-changing requests that carry a gate session. It allows only
the tunnel's own preview hosts, sites listed in `frame_ancestors` (`*` does not
count), and requests without an `Origin` (non-browser clients). Top-level form
submissions from unrelated sites (for example an OAuth `form_post` callback) are
also allowed. Everything else, including other previews, gets a 403.

`POST /v1/tunnels/{id}/token` replaces the tunnel token and returns the new one
once. The old token can no longer connect, and a connection made with it is
closed with `replaced` (the client exits with code 4). Use it when the tunnel
moves to another host. Expired tunnels return 409.

Tunnel, client and service list endpoints accept `limit` (default 100, range 1–500) and
`cursor` for pagination. `GET /v1/tunnels` also takes `label` (exact match), and
rejects unknown query parameters. Pass the response's `next_cursor` as the next request's
`cursor`; `next_cursor` is omitted on the last page. Invalid parameters return 422.

### Logged-in machines

With the web UI on, `tunnel login https://<ui_host>` signs a machine in after
you approve it in the browser (see above). Without a browser,
`tunnel-server client add laptop` prints a one-time (15 min) login code:

```sh
tunnel login                # on the laptop; paste tnenr_…@tunnel.example.com
tunnel share 3000                 # a new background share; prints its id and a one-time link (1 h)
tunnel share 3000 --link-ttl 30m  # that one-time link works 30 min instead (capped to the tunnel's life)
tunnel share 5173 --to <id>       # add a port to that share
tunnel share 8080 --public        # another, independent share
tunnel status                     # every share on this machine
tunnel link <id> --reusable       # another link
tunnel links <id>                 # list the links; `tunnel unlink <link id>` revokes one
tunnel unshare <id>               # deletes that share's tunnel (`--all`: every share)
```

Each share has its own tunnel, daemon and folder, so several agents or projects
on one machine do not affect each other. Without a target, `link`, `links` and
`unshare` act only when the machine has exactly one share; with several they
list them (`unshare <port>` acts on the only share that has that port). A share
can also be named by its `--name` when only one has it.

`tunnel share --password` prints each preview's URL and, as `login_url` in
`--json`, the sign-in page to hand to people (the preview URL itself answers
non-browser clients with a 401). `tunnel status --json` adds the tunnel's
`mode` (`link`, `password` or `public`) and, in password mode, `username`
(never the password) and each port's `login_url`, when this machine's login
can read the tunnel. `share` also prints where the owner opens the preview signed
in (`open_url` in `--json`). A plain share outlives the command, for `--ttl` or
until `tunnel unshare`. `share --for=8h` ends by itself and `share --until-exit`
ends with the command (Ctrl-C, SIGTERM or SIGHUP). `share` prints the tunnel's
own lifetime (`Tunnel expires in 8h.`) separately from each one-time link's
(`works once, within 60 min`, or whatever `--link-ttl` asked for). `tunnel help
agent` prints the agent skill (`docs/agent/SKILL.md`).

`tunnel service install` (opt-in; `tunnel login` offers it once) brings
background shares back after a reboot and keeps them up after logout, on Linux
with lingering on; on macOS they come back when you log in. See the
[client README](crates/client/README.md#persistent-shares-and-the-user-service).

The login code is single-use and expires after 15 minutes. Enrollment exchanges
it for a long-lived `tncli_` client token saved locally; it lasts until the client
is deleted. A client token can manage only the tunnels it created and their
access links. It may own at most `limits.max_tunnels_per_client` tunnels
(default 20 live tunnels), and a member's machines together at most the
member's own quota; creation beyond this returns HTTP 429 with
`error.code: "tunnel_quota"`. Admin tokens are exempt. `GET /v1/server` tells
any caller where things live (API, control, gate and UI origins, the preview
host template) and its own limits, including whether it may create public
previews. `GET /v1/tunnels/{id}/access-links` lists a tunnel's links (the URLs
themselves are never stored). `client list` shows enrolled machines; `client delete <name>`
revokes the token, cancels pending codes and stops its tunnels. `tunnel logout`
revokes its own machine login and ends its tunnels via `DELETE /v1/login`,
then removes the local login. A 204 confirms revocation; a 401 means the login
was already invalid. If the server is offline, times out (within ten seconds),
or gives another answer, logout still removes the local login and says:
"The server did not confirm the revocation; the machine's login may still be
valid: remove it under Machines in the web UI", including the UI URL when known.

### Service credentials

Open **Users → Service credentials → Add service** in the web UI as an admin.
Choose a tunnel limit or leave **Unlimited** checked. Copy and store the
connection string when it appears. The same list lets you rotate the token or
delete the service.

The UI and CLI show a service credential once as
`tnsvc_<opaque-token>@<api-host>`. Paste the whole string into platforms that
accept a service connection string. When configuring the management API
directly, use `https://<api-host>` and send the bare `tnsvc_` token as the bearer
credential. The headless-machine `tnenr_` login code is a separate credential.

```sh
tunnel-server service add wssp                       # unlimited by default
tunnel-server service add ci --max-tunnels 200         # set a finite quota
tunnel-server service set ci --max-tunnels unlimited  # clear the quota
tunnel-server service rotate wssp
```

Pass `--token-file ./wssp.token` to `service add` or `service rotate` to write
the bare token to a new mode-0600 file instead of printing the connection string.

The admin API offers `POST /v1/services` with `name` and optional
`max_tunnels`, `GET /v1/services`, `PATCH /v1/services/{name}` with
`max_tunnels`, `POST /v1/services/{name}/token` (rotate), and
`DELETE /v1/services/{name}`. Create and rotate return the bare `token` once.
Use `max_tunnels: null` for unlimited or a number from 1 to 10000 for a finite
quota. Omission on create defaults to unlimited. On PATCH, send `null` to
clear a quota.

A service token can manage its own tunnels and their access links through
`/v1/tunnels` and `/v1/access-links`. A finite quota returns HTTP 429
`tunnel_quota` when reached. Lowering it keeps existing tunnels running.
Hand each host only its tunnel's `tntun_` token, and rotate that token when the
tunnel moves. Deleting the service revokes its token and stops its tunnels.

### Sandbox client

Inside a sandbox, `tunnel expose <port>` uses a tunnel token passed in `TUNNEL_TOKEN`. The [client README](crates/client/README.md) covers its commands, state, ICE helpers and exit codes.

## Development

```sh
cargo build --workspace
cargo test --workspace
```

The web UI (`crates/web`, Leptos rendered in the browser) is not a workspace
member and builds for `wasm32-unknown-unknown` only. A plain server build
serves a "UI not built" page; to embed the UI:

```sh
rustup target add wasm32-unknown-unknown
# wasm-bindgen must match the version in crates/web/Cargo.lock; wasm-opt (binaryen) is optional.
WASM_BINDGEN=/path/to/wasm-bindgen WASM_OPT=/path/to/wasm-opt crates/web/build.sh
cargo build --release -p tunnel-server --features ui
```

CI (`.github/workflows/web.yml`) installs the wasm-bindgen version from
`Cargo.lock` and a pinned, checksummed wasm-opt, and fails a build whose first
load exceeds 600 kB gzip. The UI's design tokens are copied from
the FlyCockpit template (`crates/web/UPSTREAM` records the commit); its
edge lines (the paddings every container shares) are in
[crates/web/README.md](crates/web/README.md#edge-lines).

### Workspace layout

```text
Cargo.toml                 workspace, shared dependency versions, release profile
install.sh                 curl | sh installer: download, verify, exec `setup`
crates/protocol/           wire messages, constants, mux (rust-yamux driver), WebSocket↔bytes bridge
crates/server/             tunnel-server (VPS)
  src/main.rs              CLI: serve | setup | token rotate | secret rotate|check | health-token | status | backup | restore | cert renew | admin | user | client | service
  src/ui/                  web UI host: /ui/api/* (accounts, sessions, TOTP, invites, admin), embedded assets
  src/ui/install.rs        the client's /install.sh and /install.ps1 on the UI host
  src/cli/                 non-interactive subcommands (`serve` wires everything together); setup/: interactive wizard (prompts, firewall, systemd)
  src/listener.rs          :443 (SNI peek → TURN over TLS, else TLS + hyper auto) and :80 redirect
  src/turn_relay/          built-in STUN/TURN relay (UDP/TCP 3478, TLS via 443), peer filter, limits; auth.rs: credentials, STUN checks
  src/edge/                visitor edge: lifecycle, gate, reserved paths; proxy.rs: forwarding, WebSockets
                           gate.rs gatehost.rs: gate cookie, sign-in (links, password) on the zone host
                           headers.rs: hop-by-hop, Origin/Location/Set-Cookie/CSP/iframe rewrites, the UI cookie name
                           inject.rs: streaming ICE <script> injection + CSP hash; pages.rs: status pages
  src/api/                 management API (axum, utoipa OpenAPI); device.rs: browser-approved machine login (RFC 8628)
  src/control.rs           sandbox control plane (/v1/connect → Yamux)
  src/registry.rs state.rs live connections, shared state and caches
  src/db/ jobs/            SQLite; background jobs: certificate renewal (acme) and the hourly purge
  src/accounts.rs role.rs  users, sessions, invites, devices and audit (SQL); account roles
  src/limits.rs traffic.rs per-user limits; traffic counters, monthly caps and their flush
  src/clients.rs services.rs  machine enrollment; service credentials
  src/tls.rs sni.rs ratelimit.rs   certificate store, ClientHello peek, rate limits
  src/ice.rs metrics.rs    TURN REST credentials, Prometheus text on 127.0.0.1:9464
  src/config/              config file; mode.rs: system vs rootless install layout and its checks; dns/: DNS providers
  src/files.rs util.rs     safe file writes and ownership; HTTP body helpers
  src/tokens.rs password.rs pepper.rs seal.rs  tokens, Argon2id, row-bound password and recovery-code seals, TOTP and CSRF keys from the server secret
crates/client/             tunnel-client (sandbox); see crates/client/README.md
crates/web/                web UI (Leptos CSR, wasm32); build.sh writes dist/ for the server's `ui` feature
docs/agent/SKILL.md        how AI agents share apps with tunnel (`tunnel help agent`)
packaging/homebrew/        formula generator used by the release workflow
```

## Documentation

- [`tunnel` client](crates/client/README.md): commands, logged-in machines, environment and exit codes

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for
development checks, contribution licensing and sign-off requirements.

## Security

Report vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/FlyCockpit/tunnel/security/advisories/new)
or by email to security@flycockpit.app.
See [SECURITY.md](SECURITY.md) for supported versions and scope.

## License

MIT. Copyright (c) 2026 FlyCockpit LLC. See [LICENSE](LICENSE).

Release binaries ship with `THIRD_PARTY_LICENSES.html` for dependency notices.
