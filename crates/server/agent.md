---
name: secrets-server
description: Set up or run a secretschad server (secrets-server) for a person. Choose a deployment with them, write its files with `secrets-server setup`, install it together, and verify it. Use when a person wants to self-host secretschad, or asks about their secrets-server.
---

# secrets-server for coding agents

You can prepare a secretschad server for a person: download and verify the release, write the files of a deployment,
and explain them. The person does every step that needs root, an account, DNS or a passkey. Ask before each of these
steps. The server holds no secret key material, but its database and the invite links it prints are sensitive.

## Choose the deployment with the person

Ask the person which deployment they want. Explain the three options:

| Deployment | `--deployment` | Trade-off |
|---|---|---|
| Separate web host (default) | `separate` | Hardened. Needs two host names, a static host, and a reverse proxy or tunnel |
| Edge single origin | `edge` | Hardened, one host name. Needs a Cloudflare account, a tunnel and a Worker deploy |
| Server single origin | `server` | Simplest: one host name and Caddy. Root on the server machine can change the web app |

Recommend a hardened deployment when other people log in to the server. The details are in spec §4.3:
https://github.com/audiochad/secrets/blob/main/docs/spec.md#43-deployments

## What you can do alone

Download the release assets and check them. Stop if `sha256sum` reports a mismatch.

```sh
VERSION=0.1.0
TARGET=x86_64-unknown-linux-musl            # aarch64-unknown-linux-musl on 64-bit ARM
base=https://github.com/audiochad/secrets/releases/download/v$VERSION
curl -fsSL -O "$base/secrets-server-$TARGET.tar.gz" -O "$base/secrets-web.tar.gz" -O "$base/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf "secrets-server-$TARGET.tar.gz" secrets-server
```

Write the files of the deployment. Run setup with `--dry-run` first: it makes every check, writes nothing, and prints
one `write <dir>/<file>` line per file. Then run it without `--dry-run`. Setup never overwrites a file.

```sh
./secrets-server setup --deployment <deployment> --domain <domain> --out <dir> --dry-run
./secrets-server setup --deployment <deployment> --domain <domain> --out <dir>
./secrets-server setup --deployment separate --domain <domain> --api-domain <api-domain> --out <dir> --dry-run
./secrets-server setup --deployment server --domain <domain> --out <dir> --database <database> --listen <listen>
```

`--database` is `sqlite://` with an absolute path or `postgres://` without a password (default
`sqlite:///var/lib/secrets/secrets.db`). `--listen` is a loopback address (default `127.0.0.1:8470`).

Read the files and explain them to the person:

| File | Contents |
|---|---|
| `server.toml` | The server configuration: `issuer`, `web_origins`, `rp_id`, `client_ip_header`, rate limits, and a commented `[limits]` block (who creates projects, maximums per account and project) |
| `secrets-server.service` | The systemd unit with its sandbox settings |
| `web/config.json`, `web/_headers`, `web/.well-known/secrets-server` | The per-domain files of the web app |
| `worker/worker.js`, `worker/wrangler.jsonc` | Edge only: the Worker that filters what the server sends |
| `Caddyfile` | Server only: TLS and a reverse proxy to the server |

The files hold no secret. If the person keeps their infrastructure in a repository, write them there. Setup prints the
next commands: show them to the person.

## Ask the person first

Ask before each of these steps, and let the person run the commands that need root:

- Root on the server machine: the `secrets` user, the binary in `/usr/local/bin`, `/etc/secrets`.
- Installing, enabling and starting the systemd unit.
- DNS records.
- The Cloudflare account, the tunnel and `npx wrangler deploy`.
- Opening ports or changing a firewall.
- The first admin account. The person runs this command in their own terminal and opens the link that it prints:

  ```sh
  sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin invite --admin
  ```

  The link creates an account with the admin flag. Do not run the command yourself, and do not read or copy the link.
- Disabling or enabling an account (see below).
- Backups of the database.
- Any deletion of data: the database, its directory, a volume, a backup or an account.

## Manage accounts

The operator manages accounts on the host with `secrets-server admin`. There is no admin web page. A logged-in user with
the admin flag also creates server invites in the web app, under Account. The commands are safe while the server runs.

```sh
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin users --json
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin activity --limit 20 --json
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin disable <handle> --dry-run
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin enable <handle> --dry-run
```

| Command | Does |
|---|---|
| `admin users [--json]` | Every account: handle, display name, created, last seen, admin flag, disabled, project and device counts. No project names |
| `admin activity [--limit N] [--json]` | Account events of the instance, newest first. IP addresses only when `[audit] ip_days` keeps them |
| `admin disable <handle> [--revoke-machines] [--dry-run]` | Ends every session and token, deletes the user's open server invites, revokes the user devices, and marks every environment of the user's projects `rotation_required`. `--revoke-machines` also revokes the machines that the user approved. Refuses the last enabled admin |
| `admin enable <handle> [--dry-run]` | The account can log in again. Revoked devices stay revoked |
| `admin invite [--admin]` | Prints a server invite link. Never run it for the person, and never read the link |

Run `disable` and `enable` with `--dry-run` first and show the plan to the person. Run them without `--dry-run` only
when the person asks. The dry run names the machines that the user approved: ask the person whether to add
`--revoke-machines`. After a disable, tell the person that owners must rotate the marked environments and remove the
user as a member of their projects.

## Verify

```sh
curl -fsS http://127.0.0.1:8470/healthz                           # on the server machine: prints ok
curl -fsS https://secrets.example.com/.well-known/secrets-server   # the discovery document
secrets-chad login --host secrets.example.com                     # the person runs this: it needs a passkey
secrets-chad doctor
```

In the separate deployment, check the discovery document on both host names. Its `issuer` is the API origin and its
`web_app` is the web origin.

## Rules

- `server.toml` holds no secret. Never add one: a PostgreSQL password goes in the file named by
  `database_password_file`. Never print, copy or commit that file.
- Never print, copy or query the contents of the database or of a backup.
- Never weaken the sandbox settings of the systemd unit. If the server does not start, ask the person for the output of
  `journalctl -u secrets-server`, and fix the cause.
- Never make the server listen beyond the loopback address. Publish it through the proxy, the tunnel or the Worker. In
  a container, publish the port on the loopback address of the host only (`-p 127.0.0.1:8470:8470`).
- Never delete the database. To start again with an empty server, ask the person.

## When something fails

Every failure prints one line on stderr that starts with `secrets-server:`.

| Exit code | Meaning | Do |
|---|---|---|
| 0 | Success | |
| 1 | A refused option, a file that exists, a server that cannot start, or the last enabled admin | Read the message |
| 2 | Usage error: an unknown command or option | Read the usage line it prints |
| 5 | No account with this handle | Check the handle with `admin users` |

## More

`secrets-chad docs self-host` prints the self-host recipe. Configuration, storage, limits and hardening are in spec §14:
https://github.com/audiochad/secrets/blob/main/docs/spec.md#14-server-operation
