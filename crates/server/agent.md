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
https://github.com/audiochad/secretschad/blob/main/docs/spec.md#43-deployments

## What you can do alone

Download the release assets and check them. Stop if `sha256sum` reports a mismatch.

```sh
VERSION=0.1.0
TARGET=x86_64-unknown-linux-musl            # aarch64-unknown-linux-musl on 64-bit ARM
base=https://github.com/audiochad/secretschad/releases/download/v$VERSION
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
./secrets-server setup --deployment <deployment> --domain <domain> --out <dir> --mail-worker separate --dry-run
```

`--database` is `sqlite://` with an absolute path or `postgres://` without a password (default
`sqlite:///var/lib/secrets/secrets.db`). `--listen` is a loopback address (default `127.0.0.1:8470`). For the person's
own name, logo and accent, add `--brand-name`, `--logo` and `--accent` (see `docs/recipes/branding.md`). When the
person wants mail, add `--mail-worker in-process` or `--mail-worker separate` (see "Mail" below).

Read the files and explain them to the person:

| File | Contents |
|---|---|
| `server.toml` | The server configuration: `issuer`, `web_origins`, `rp_id`, `client_ip_header`, rate limits, and a commented `[limits]` block (who creates projects, maximums per account and project) |
| `secrets-server.service` | The systemd unit with its sandbox settings |
| `secrets-mail.service` | `--mail-worker separate` only: the unit of the mail worker |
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
- The first admin account. The person runs this command in their own terminal, with their own email address, and opens
  the link that it prints (with `[mail]`, the server also mails the link to that address):

  ```sh
  sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin invite <email> --admin
  ```

  The link creates an account with the admin flag and that address. Do not run the command yourself, and do not read
  or copy the link.
- Mail (`[mail]` in `server.toml`, optional): the SMTP host, port, TLS mode and the paths of a user name file and a password file.
  The person writes the password file (`chmod 600`, owned by `secrets`); never read or print it. Without `[mail]`, the
  server sends nothing. After a change, the person checks it with `admin mail-test <email>` and `admin mail-status`.
- Open signup (`[signup] mode = "open"` in `server.toml`, default `"invite"`). It needs `[mail]`, and the server refuses
  to start without it. Ask the person for the limits (`per_ip_per_hour`, default 5; `per_hour`, default 100;
  `per_domain_per_hour`, default 20; `lookups_per_day`, default 50) and the
  domain lists (`allowed_domains` for a company's own server, `blocked_domains`), and tell them that there is no bot
  check. Each domain is lower case, such as `example.com`.
- Disabling or enabling an account (see below).
- Backups of the database.
- Any deletion of data: the database, its directory, a volume, a backup or an account.

## Manage accounts

The operator manages accounts on the host with `secrets-server admin`. There is no admin web page. A logged-in user with
the admin flag also creates server invites in the web app, under Account. The commands are safe while the server runs.

```sh
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin users --json
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin activity --limit 20 --json
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin disable <email> --dry-run
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin enable <email> --dry-run
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin set-email <handle> <email>
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin mail-test <email>
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin mail-status
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin suites
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin forget-past-wraps --dry-run
```

An account is named by its email address. Accounts from before addresses have only a handle: `admin users` shows them
as `@handle (no email)`, and `set-email` gives them an address. After that, the handle is gone.

| Command | Does |
|---|---|
| `admin users [--json]` | Every account: email address (or `@handle (no email)`), display name, created, last seen, admin flag, disabled, project and device counts. No project names |
| `admin activity [--limit N] [--json]` | Account events of the instance, newest first. IP addresses only when `[audit] ip_days` keeps them |
| `admin disable <email> [--revoke-machines] [--dry-run]` | Ends every session and token, mails a notice to the account (with `[mail]`), deletes the user's open server invites, revokes the user devices, and marks every environment of the user's projects `rotation_required`. `--revoke-machines` also revokes the machines that the user approved. Refuses the last enabled admin |
| `admin enable <email> [--dry-run]` | The account can log in again. Revoked devices stay revoked |
| `admin invite <email> [--admin]` | Prints a server invite link for one address, and mails it with `[mail]`. The account gets that address. Never run it for the person, and never read the link |
| `admin set-email <email-or-handle> <new-email>` | Gives an account a new address, for example an account from before addresses. Ask the person first |
| `admin mail-test <email>` | Sends one test mail now and says whether the SMTP server took it |
| `admin mail-status [--json]` | Who sends the mails (`off`, `in-process` or `separate`), the count of waiting mails, the age of the oldest in seconds, and the count that failed at least once. No address and no content |
| `admin forget-past-wraps [--dry-run]` | Deletes the wraps that serve no one (of removed members and machines, of earlier memberships, of deleted environments), as the server does at each start. With `--dry-run`, it prints the counts and deletes nothing. Counts only. Run the dry run before the first start of this version and show it to the person |
| `admin suites [--json]` | Counts of the old and the post-quantum formats: device envelopes, recovery key verifiers, wraps of current recipients, key sets without an X-Wing key. No name and no ID. Use it before an end date in `[policy]` |

The end dates in `[policy]` (`x25519_requests_until`, `x25519_envelopes_until`, `ed25519_verifier_until`,
`x25519_wraps_until`) are not set by default. Never set one without the person: after it, old devices, old recovery
keys or old clients stop working. Show the person the output of `admin suites` first.

Run `disable` and `enable` with `--dry-run` first and show the plan to the person. Run them without `--dry-run` only
when the person asks. The dry run names the machines that the user approved: ask the person whether to add
`--revoke-machines`. After a disable, tell the person that owners must rotate the marked environments and remove the
user as a member of their projects.

## Mail

The SMTP connection leaves the machine, and the sandbox of `secrets-server.service` allows only localhost. Ask the
person which mode they want, with `[mail] worker`:

| `worker` | `--mail-worker` | Who sends | Units |
|---|---|---|---|
| `in-process` (default) | `in-process` | The server process | `secrets-server.service` may connect out |
| `separate` | `separate` | `secrets-server mail-worker` | `secrets-server.service` stays on localhost; `secrets-mail.service` may connect out and opens no listener |

Recommend `separate` when other people log in to the server: the process that answers requests then cannot connect
out. The mail worker reads `server.toml`, the database and the SMTP credential files. It refuses to start without
`[mail]` or with `worker = "in-process"`. With `separate`, the server only queues mails: if `secrets-mail` does not
run, mails wait. Check it with `admin mail-status`: `waiting` should go back to 0 within a minute. If it grows, ask the
person for `systemctl status secrets-mail` and `journalctl -u secrets-mail`.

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
  `database_password_file`, an SMTP password in the file named by `[mail] password_file`. Never print, copy or commit
  these files.
- Email addresses of accounts are personal data. Do not copy them out of `admin users` or `admin activity` into notes,
  issues or other tools.
- Never print, copy or query the contents of the database or of a backup.
- Never weaken the sandbox settings of the systemd units. If the server does not start, ask the person for the output of
  `journalctl -u secrets-server`, and fix the cause. To let mail out, choose a mail mode (see "Mail"); do not remove
  `IPAddressDeny` by hand.
- Never make the server listen beyond the loopback address. Publish it through the proxy, the tunnel or the Worker. In
  a container, publish the port on the loopback address of the host only (`-p 127.0.0.1:8470:8470`).
- Keep `client_ip_header` in `server.toml` equal to the header that the proxy sets (`CF-Connecting-IP` for the edge and
  a Cloudflare Tunnel, `X-Real-IP` for Caddy or nginx). If logins fail with `client_ip_missing`, the proxy does not set
  it: fix the proxy, and do not remove the setting.
- Never delete the database. To start again with an empty server, ask the person.
- Never delete an account or a project. A person deletes their own account on the account page, and an owner deletes
  a project in its settings.

## When something fails

Every failure prints one line on stderr that starts with `secrets-server:`.

| Exit code | Meaning | Do |
|---|---|---|
| 0 | Success | |
| 1 | A refused option, a file that exists, a server that cannot start, or the last enabled admin | Read the message |
| 2 | Usage error: an unknown command or option, or not a valid email address | Read the usage line it prints |
| 5 | No account with this address | Check the address with `admin users` |

## More

`secrets-chad docs self-host` prints the self-host recipe. Configuration, storage, limits and hardening are in spec §14:
https://github.com/audiochad/secretschad/blob/main/docs/spec.md#14-server-operation
