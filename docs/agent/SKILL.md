---
name: tunnel
description: Share a local web app (dev server, preview) with a specific person through the user's Tunnel server, using the `tunnel` CLI. Use when the user asks to show, share or send a running local app, port or preview to someone, or to stop sharing it.
---

# Share an app with Tunnel

`tunnel` exposes ports of this machine at `https://<port>-<id>.<preview zone>`
on the user's own Tunnel server. Visitors need an **access link** unless the
user asked for something else.

- If a command says "not logged in", ask the user to run
  `tunnel login https://<their server>` and approve the machine in their
  browser. Do not try to log in yourself, and never ask for their password.
- Make sure the app is listening first (e.g. `curl -sI http://127.0.0.1:3000`).

Use plain `share` by default. It creates an independent background share that
outlives the agent and its shell:

```sh
tunnel share 3000 --name "Checkout redesign" --json
```

Record the `tunnel` id printed by this command. Always target that id in
`link`, `links`, `unlink --share`, and `unshare`. Never act on a share you did
not create. Each share has its own daemon; other agents can share independently.

Name what you share with `--name` (up to 80 characters). Names need not be
unique; the id is the reliable handle. Names are labels: the URL keeps its
random id. Do not put secrets or credentials in a name.

`--json` prints one object, including `tunnel`, `name`, `mode`, `expires_at`,
`links`, and, when the server supplies an HTTPS UI origin, `open_url`:

```json
{"tunnel":"ab12cd3efg","name":"Checkout redesign","mode":"link",
 "expires_at":1795400000,"open_url":"https://ui.example.com/tunnels#ab12cd3efg",
 "links":[{"port":3000,"url":"https://…","connected":true,"id":"lk…",
           "expires_at":1795370000,"single_use":true}]}
```

Send the owner to `open_url` (the text output calls it **Open it signed in**).
They sign in there to open and manage their share. Access links are for other
people: one per person, single-use, valid for 1 hour by default (`--link-ttl`
on the share, e.g. `--link-ttl 30m`), capped to the tunnel's remaining life.
Do not mint a new link for the owner. If `open_url` is absent, say that the
server did not provide its owner page.

## Lifetime

Background shares live for 8 hours by default. Use `--ttl 30m`, `--ttl 8h`,
or `--ttl 2d` when requested, within the account's limits. Use `--ttl never`
only when the human asks for an unlimited share and the account permits it.
`never_expires: true` identifies that result.

Use `--for` only when the human wants a share that ends by itself:

```sh
tunnel share 3000 --for=30m --json   # bare --for means 1h
```

It stays in the foreground, then unshares after that duration. Use
`--until-exit` only when the share should end with the command:

```sh
tunnel share 3000 --until-exit --ttl 8h --json
```

Both modes create their own share and unshare on Ctrl-C, SIGTERM, or SIGHUP.
`--for` and `--until-exit` are exclusive; `--for` and `--ttl` are exclusive.
`--until-exit` uses `--ttl` (8h by default; `never` is allowed when requested).
If the server expires the share, the foreground command ends normally.

To add ports, rename, or change access on your existing share:

```sh
tunnel share 5173 --to ab12cd3efg --name "API + UI" --json
```

`--to` cannot change lifetime, label or link lifetime and cannot use either
foreground mode.

## Visitors and links

```sh
tunnel link ab12cd3efg --label bob --json  # once, within 1 hour
tunnel link ab12cd3efg --port 5173 --ttl 30m --json
tunnel links ab12cd3efg --json             # ids, labels, use and expiry; no URLs
tunnel unlink <LINK-ID> --share ab12cd3efg  # revoke and end visits it allowed
tunnel unshare ab12cd3efg 5173             # remove one port
tunnel unshare ab12cd3efg                  # remove your share
```

Use reusable links only when requested. A used link requires a new link for
another visitor. Revoke a link sent to the wrong person.

Use `--public` only when the human explicitly requests public access. Public
previews may be refused by the server; do not work around that rule.

For a shared password, when requested:

```sh
TUNNEL_SHARE_PASSWORD=… tunnel share 3000 --password --name "Review" --json
```

The default username is `preview`; `--username` overrides it. Give visitors
the `login_url`, username and password. Give the owner `open_url`.
The gate redirects only page loads: `Sec-Fetch-Dest: document` (or
`iframe`/`frame`), or `Accept: text/html` without that header. Anything else
(curl, fetch, an agent) gets **401**, in password mode too. Its body names
`login_url`; a curl 401 does not mean the app is broken. HTTP Basic is not supported.

## How the app sees its origin

`tunnel` rewrites the public origin automatically, so the app keeps seeing a
normal local origin:

- requests reach the app with `Host: localhost:<port>`, and `Origin`/`Referer`
  pointing at this tunnel (`https://<port>-<id>.<zone>`) arrive as
  `http://localhost:<port>`;
- response `Location` and `Access-Control-Allow-Origin` values for
  `http://localhost:<port>` come back as the public URL;
- `Domain` attributes are stripped from `Set-Cookie`, so cookies stay host-only.

Run the app at its normal local origin (`http://localhost:<port>`) and do not
add a public-URL or base-URL mode for the share. Configure one only when the app
embeds absolute URLs in HTML or JSON response bodies, or relies on external
OAuth callbacks.

## Limits and troubleshooting

- `connected: false`: check that the app is running, then inspect `tunnel status --json`.
- `traffic_limited: true`: visitors see "Traffic limit reached". Tell the human;
  only an admin can raise the limit.
- HTTP 429 or 422 naming a live-tunnel, machine or lifetime limit: report what
  the server says and who can raise it. Never delete another share to make room.
- `status --json` lists all shares, including ended ones until a later new share
  prunes their local directories. It is safe to inspect.
- Errors go to stderr as `tunnel: …` with a non-zero exit code.
- Exit 3 means deleted, expired or rejected; exit 4 means replaced by another client.

`tunnel logout` revokes this machine's login with `DELETE /v1/login`, ends its
tunnels, and removes the local login. Only use it when asked. A 204 confirms
revocation; a 401 means the login was already invalid. Offline or on other
answers, the output says the server did not confirm revocation and the login
may still be valid. Remove the machine under Machines in the web UI to ensure
revocation (the output includes its URL when known).

## Rules

- Share only requested ports, never unrelated databases or admin panels.
- Links are credentials: keep them out of logs, commits, issues and unrelated chats.
- Never write passwords, TURN credentials or preview hostnames into source files.
- Do not change server settings or try other servers.
- Do not install the user service unless the human asks.
- Unshare your own share when the human is done; preserve a background share
  they asked to keep available after your shell ends.
