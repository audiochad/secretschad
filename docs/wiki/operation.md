# Operation

> **Summary:** how to deploy and run a secretschad server: the two origins, the three deployments, configuration, instance admin, mail, branding, storage and backups, limits, logging, hardening, and the capacity of one process.\
> **Key terms:** web origin, API origin, edge proxy, instance admin, admin CLI, server invite, signup mode, open signup, mail, notice, mail worker, discovery, setup, dry run, server agent guide, server.toml, serve_web_bundle, brand, brand.css, SQLite, PostgreSQL, backup, request log, one process per database.\
> **Related:** [Self-host recipe](../recipes/self-host.md) · [Data](data.md) · [Spec §14](../spec.md#14-server-operation)

A secretschad deployment is one `secrets-server` process, one database (SQLite or PostgreSQL), and a static web app. The
server holds no secret key material, so a deployment needs no key management service; the database holds only
ciphertext and metadata. Three deployments are supported. In the two hardened ones, the server cannot change the web app
or run code on its origin; the third serves both from the server machine. One process serves one database: secretschad scales up on one
machine and does not run several server processes against one database.

```mermaid
flowchart LR
    B[Browser] -->|static files| W[Web origin<br/>static host or CDN]
    B -->|HTTPS, DPoP| P[Proxy or tunnel]
    C[CLI, CI, agents] -->|HTTPS, DPoP| P
    P --> S[secrets-server<br/>127.0.0.1:8470]
    S --> D[(SQLite file<br/>or PostgreSQL)]
    D --> K[Backups]
    O[Operator on the host] -->|secrets-server admin| D
```

## Why one process

| Part | Reason it stays in one process |
|---|---|
| Log appends | SQLite serializes them through one writer connection |
| Write rate limit | `writes_per_minute` is a token bucket in memory |
| Audit of reads | Read events wait in a memory buffer and are stored once per second |
| Capacity | A small VM (1 vCPU, 1 GB RAM) serves hundreds of users; a bulk read answers in milliseconds |

PostgreSQL can be made highly available on its own, but the server does not coordinate several processes. authchad's
account limits are already counted in the database.

## Origins and discovery

| Origin | Serves | Example |
|---|---|---|
| Web origin | The static web app, `config.json` and the discovery document | `https://secrets.example.com` |
| API origin | The public listener | `https://secrets-api.example.com` |

A client given a host fetches `https://HOST/.well-known/secrets-server`. Both the web origin and the API origin serve the
same document. Prefer a single-level API name such as `secrets-api.example.com`: many CDN certificates cover one
subdomain level only.

## Three deployments

| | Separate web host (default) | Edge single origin | Server single origin |
|---|---|---|---|
| Hardened | Yes | Yes | No |
| Host names | `secrets.example.com` (web app), `secrets-api.example.com` (API) | `secrets.example.com` | `secrets.example.com` |
| Web app | A static host or CDN | An edge proxy, such as a Cloudflare Worker with static assets | A reverse proxy on the server machine |
| API paths | All paths of the API origin | `/v1/`, `/oauth/` and the `/.well-known/` documents | The same |
| `issuer` | `https://secrets-api.example.com` | `https://secrets.example.com` | `https://secrets.example.com` |
| `web_origins`, `rp_id` | `["https://secrets.example.com"]`, `secrets.example.com` | The same | The same |
| Root on the server machine | Cannot change the web app | Cannot change the web app or run code on its origin | Can change the web app |

A **hardened** deployment keeps the web app out of the server's control. Use one when other people log in to the
server. The edge single origin gives one host name and keeps that protection. Its edge proxy must filter every server
response by the rules in [spec §4.3](../spec.md#43-deployments): JSON or an empty body only, a short list of headers,
and a sandbox policy. A compromised server then has no way to run code on the web app's origin.

The server single origin suits a server for yourself or a small team that trusts the operator. In it, the server
machine also controls the web app's origin, so a compromised server can serve a page there and read what the web app
stored in the browser. `secrets-server setup` writes the files of each deployment, and the steps for all three are in
the [self-host recipe](../recipes/self-host.md); the reasons are in [decision 002](../decisions/002-deployments.md).

## Setup

`secrets-server setup --deployment separate|edge|server --domain NAME [--api-domain NAME] --out DIR` writes
`server.toml`, a hardened systemd unit, the web app's per-domain files (`config.json`, `_headers`, the discovery
document), and the front: a Cloudflare Worker project for the edge single origin, a Caddyfile for the server single
origin. It never overwrites a file and prints the next commands. The files come from pure functions in
`secrets-deploy` ([spec §14.7](../spec.md#147-setup)). With `--dry-run`, setup makes the same checks, writes nothing,
and prints one `write DIR/FILE` line per file. `--mail-worker in-process|separate` adds a commented `[mail]` block with
that `worker` and writes the units of that mode ([Mail](#mail)).

`secrets-server agent` prints the server agent guide: what a coding agent does alone, what it asks the person first,
how it verifies the server, and its rules. A test parses every command in the guide, so the guide follows the
arguments of the server.

| Deployment | `issuer` | `client_ip_header` | Web app |
|---|---|---|---|
| `separate` | `https://<api-domain>` | `X-Real-IP` | Any static host, with the headers of `_headers` |
| `edge` | `https://<domain>` | `CF-Connecting-IP` | The Worker's static assets |
| `server` | `https://<domain>` | `X-Real-IP` | The server, from `serve_web_bundle` |

With `serve_web_bundle`, the server reads the bundle into memory at startup and answers `GET` and `HEAD` for its files
outside the API paths, with the headers of its `_headers` file. It never lists a directory and refuses dot,
underscore, encoded and `..` paths. Restart the server after a change to the bundle.

The proxy sets the header of `client_ip_header` to the client address and replaces a value that the client sent. The
edge Worker passes the request headers on, so the `CF-Connecting-IP` that Cloudflare sets reaches the server through
the tunnel. The server uses the header for its own write limit, the audit log and the request log; authchad uses it for
the limits of the account API and its events. A request without a session that lacks the header gets `400
client_ip_missing`, so that one client cannot use up the limit of everyone. Make the server reachable only through the
proxy.

## Configuration

`/etc/secrets/server.toml`; every key can be overridden with `SECRETS_SERVER_<KEY>`.

```toml
public_listen = "127.0.0.1:8470"
database      = "sqlite:///var/lib/secrets/secrets.db"   # or "postgres:///secrets?host=/run/postgresql"
issuer        = "https://secrets-api.example.com"   # single origin: "https://secrets.example.com"
web_origins   = ["https://secrets.example.com"]
rp_id         = "secrets.example.com"               # default: the host of the first web origin
auth_path     = "/v1/auth"
client_ip_header = "X-Real-IP"          # one address set by the proxy; omit to use the socket address
serve_web_bundle = "/srv/secrets-web"   # server single origin only: the web bundle to serve outside the API

[rate_limits]
auth_per_minute   = 20
writes_per_minute = 600

[audit]
days    = 365
ip_days = 30                            # 0 stores no IP addresses

[limits]                                # 0: no limit; the defaults limit nothing
create_projects      = "everyone"       # or "admins"
projects_per_account = 0                # projects that the account owns
envs_per_project     = 0
members_per_project  = 0
machines_per_project = 0

[signup]                                # optional: see Signup below
mode            = "invite"              # or "open"; "open" needs [mail]
per_ip_per_hour = 5
per_hour        = 100
per_domain_per_hour = 20
lookups_per_day = 50
blocked_domains = []
allowed_domains = []

[policy]                                # optional: see Policy below
device_bound_passkeys = false
recovery_key_required = true
# max_proof_age_seconds = 2592000
# x25519_requests_until  = "2027-07-01T00:00:00Z"   # end dates, in UTC: see Policy below
# x25519_envelopes_until = "2027-07-01T00:00:00Z"
# ed25519_verifier_until = "2027-07-01T00:00:00Z"
# x25519_wraps_until     = "2027-07-01T00:00:00Z"

[mail]                                  # optional: see Mail below
worker        = "in-process"            # or "separate": secrets-server mail-worker sends
host          = "smtp.example.com"
port          = 465
tls           = "implicit"              # or "starttls"
username_file = "/etc/secrets/smtp-username"
password_file = "/etc/secrets/smtp-password"
from          = "secretschad <secrets@example.com>"
```

## Instance admin

The server has no admin listener and no admin web page. The operator runs `secrets-server admin` on the host, with the
server's configuration, against the database. These commands are safe while the server runs: they use the same store
code as the server, in transactions (SQLite in WAL mode, or PostgreSQL). A logged-in user with the admin flag also
creates and cancels server invites in the web app, under Account. An account is named by its email address in any
case; an account from before addresses also by its old handle, until it has an address.

| Command | Does |
|---|---|
| `secrets-server [--config PATH] admin invite EMAIL [--admin]` | Prints a server invite link for one address: one account with that address, valid 7 days. With `[mail]`, it also mails the link. `--admin` gives the account the admin flag |
| `secrets-server [--config PATH] admin users [--json]` | Lists every account: email address (or `@handle (no email)`), display name, created, last seen, admin flag, disabled, project count, device count. It names no project |
| `secrets-server [--config PATH] admin disable EMAIL [--revoke-machines] [--dry-run]` | Mails a notice (with `[mail]`), ends every session and token, deletes the user's open server invites, revokes the user devices, and marks every environment of the user's projects `rotation_required`, in one transaction. `--revoke-machines` also revokes the machine devices that the user approved. Refuses the last enabled admin |
| `secrets-server [--config PATH] admin enable EMAIL [--dry-run]` | Lets the account log in again. Revoked devices stay revoked |
| `secrets-server [--config PATH] admin activity [--limit N] [--json]` | Account events of the instance (logins, invites, disables, address changes), newest first. IP addresses only when `[audit] ip_days` keeps them |
| `secrets-server [--config PATH] admin set-email WHO EMAIL` | Gives an account a new address. `WHO` is its address, or its old handle while it has none |
| `secrets-server [--config PATH] admin mail-test EMAIL` | Sends one test mail now and says whether the SMTP server took it |
| `secrets-server [--config PATH] admin mail-status [--json]` | Reports the outbox: the mail mode (`off`, `in-process` or `separate`), the count of waiting mails, the age of the oldest in seconds, and the count that failed at least once. No address and no content |
| `secrets-server [--config PATH] admin forget-past-wraps [--dry-run]` | Deletes the wraps that serve no one, as the server does at each start, and prints the counts (wraps, projects, projects skipped). `--dry-run` deletes nothing. See [Wraps that serve no one](#wraps-that-serve-no-one) |
| `secrets-server [--config PATH] admin suites [--json]` | Counts the old and the post-quantum formats: device envelopes by suite, recovery key verifiers (composite or Ed25519 only), wraps of current recipients by suite, the `x25519` wraps that `rewrap` can replace now, and the key sets of current recipients without an X-Wing key. No name and no ID. See [End dates](#end-dates) |

`--dry-run` prints the plan and changes nothing. Exit codes: `0` success, `1` failure, `2` usage error or an invalid
address, `5` no account with this address. Without `--revoke-machines`, a machine device stays when its approver is disabled. The output counts
and names these machines. With `--revoke-machines`, the plan lists each machine with its projects and environments, and
the server marks those environments `rotation_required`. A disabled user stays a member of their projects. An owner
should remove them as a member, so that later rotations do not seal keys to their identity.

### Accounts from before addresses

Accounts made before email addresses have a handle and no address. They log in and use their projects, but nobody can
add them as a member. Give each one an address:

```sh
secrets-server --config /etc/secrets/server.toml admin users              # shows "@handle (no email)"
secrets-server --config /etc/secrets/server.toml admin set-email @handle person@example.com
```

With `[mail]`, the person can also add it on the account page, with a mailed code. The address replaces the handle.

## Signup

By default, only a server invite creates an account. `[signup] mode = "open"` lets anyone sign up who proves an address
with a mailed code. The code gives an invite for that address, valid 30 minutes, and logs no one in. Invites keep
working. The server refuses to start with `mode = "open"` and no `[mail]`.

- `per_ip_per_hour` (default 5; an IPv6 client counts by its /64), `per_hour` (default 100) and `per_domain_per_hour`
  (default 20) limit the signup codes per client, for the whole server and per domain; each is 1 to 10,000. The code
  limits per address apply too, with a `+tag` counted as the address.
- `lookups_per_day` (default 50, also in invite mode) limits how many addresses one account looks up a day when it
  adds members. That lookup is the one place that says whether an address has an account.
- With `client_ip_header` set, the proxy must set it: a request without a session that lacks it (a login, a signup
  code, a token request) gets `400 client_ip_missing`.
- `blocked_domains` refuses addresses of these domains. `allowed_domains`, if not empty, takes only addresses of its
  domains, for a company's own server. Both hold exact lower-case domains, each once, and no domain is in both.
- An address that has an account gets the same answer and an "account exists" mail without a code, so the answer
  tells nobody which addresses have accounts.
- People delete their own accounts on the account page, and export their data there or with `secrets-chad account
  export`. A deletion frees the address. It is refused while the account is the only owner of a project, and for the
  last enabled admin. Owners delete a project in its settings.
- There is no bot check yet. Watch `admin activity` and the mail volume after you turn open signup on.

## Policy

`[policy]` sets authchad's requirements for every account, on top of invite-only signup and key-bound sessions.

- `device_bound_passkeys = true` refuses passkeys that sync between devices (for example in a password manager). People
  then need a hardware key or a platform passkey that stays on one device.
- `recovery_key_required` (default `true`) makes every signup store a recovery key. The web app and the CLI always make
  one, so `false` changes nothing for people; it only lets other clients sign up without one.
- `max_proof_age_seconds` (60 to 7776000, default none) makes a session use the passkey again after that time.
- An unknown key, a wrong type or a value out of range refuses to start.

### End dates

Four keys of `[policy]` end an old format at a time in UTC, such as `"2027-07-01T00:00:00Z"`. None is set by default.
Before you set one, run `admin suites` and wait until its count is 0. After the date, the old format stops working
for the people who still have it.

| Key | From then on | Safe when |
|---|---|---|
| `x25519_requests_until` | authchad refuses a device request with an `x25519` key: a client from before authchad 0.5.0 cannot log in | Every client is updated |
| `x25519_envelopes_until` | authchad leaves out an `x25519` device envelope: the person approves the device again (`secrets-chad device upgrade`) | `device_envelopes_x25519` is 0 |
| `ed25519_verifier_until` | authchad refuses a recovery key verifier of Ed25519 only, also in a recovery | `recovery_verifiers_ed25519_only` is 0 |
| `x25519_wraps_until` | The server refuses a new `x25519` wrap to a key set with an X-Wing key (`400 x25519_ended`) | `key_sets_without_xwing` is 0 |

A key set without an X-Wing key still gets `x25519` wraps. `wraps_x25519_rewrappable` counts the old wraps that owners
can replace now with `secrets-chad rewrap`.

### Wraps that serve no one

A removal of a member, the end of a machine's grant, or the deletion of an environment deletes in the same
transaction every wrap that the verified log no longer gives: of the past recipient, of an earlier membership of a
member added again, and of the deleted environment. At each start, the server also deletes such wraps that an older
server kept, in the background after the listener opens, and writes one line of counts to standard error. A
project that fails is skipped until the next start; the server starts in every case. It needs no key and never deletes a wrap that the log
gives now. Before the first start of this version, run
`secrets-server admin forget-past-wraps --dry-run`: it prints the counts and deletes nothing. The database can keep the
old bytes until a vacuum: free pages of SQLite, dead row versions of PostgreSQL. Run `VACUUM` (SQLite, with the server
stopped, or with your replication tool's procedure) or let autovacuum run (PostgreSQL) to remove them.

## Mail

Mail is optional. Without `[mail]`, nothing is sent: an admin sends invite links, and only `admin set-email` changes an
address. With it, the server sends the invite link, the code for a new address, the signup code or "account exists" mail of
an open signup, and notices to the account's address: a
new device or machine approved, a device approved again (a new encryption key), a passkey added or removed, the recovery key used, the account disabled, added to a
project. `notices = [...]` in `[mail]` turns notices off one by one (default: all five). A mail never holds a secret value, a login link or a recovery
link.

- SMTP over TLS only: `tls = "implicit"` (port 465) or `"starttls"` (port 587, the default). No plaintext. The sender
  is authchad's (`auth-chad-mail` with `smtp`); a send stops after 40 seconds, before the outbox lease of a minute.
- The user name and the password are in the files named by `username_file` and `password_file` (mode `0600`, owned
  by the server's user), never in `server.toml`.
- Mails wait in the outbox of the account API and are sent within seconds of the change; a failed send is tried again
  each minute, five times. Check the settings with `admin mail-test you@example.com`.
- `worker` chooses the process that sends. `in-process` (the default): the server sends, and its unit may connect out.
  `separate`: `secrets-server [--config PATH] mail-worker` sends, in `secrets-mail.service`; the server only queues,
  and its unit stays on localhost. The mail worker opens no listener and does no other background work. Each send
  holds a lease row in the database, so several workers never send one mail twice.
- With `separate`, mails wait when the worker does not run. `admin mail-status` shows it: `waiting` above 0 for more
  than a minute means that no worker sends or that the SMTP server refuses.
- The templates are in `crates/server-app/mail/`: a text part and an HTML part with the secretschad look, no images.
  authchad's mail crate fills them (placeholders, HTML escaping); this repository keeps the words, the layout and the
  colors.
  `[brand]` changes the product name, the dot and the colors ([Branding](#branding)).

## Branding

A deployment can show its own product name, logo and colors. The web app reads a `brand` object in `config.json`
(`name`, `dot`, `logo`, `css`) and, with `css`, a `brand.css` that overrides the color tokens of `style.css`. The mails
read `[brand]` in `server.toml`: `name`, `dot` and the colors `ink`, `cream`, `page`, `soft`, `dash`, `lime`, `coral`
and `blue`, each `#rrggbb`. A mail has a text wordmark and no logo. `secrets-server setup --brand-name NAME --logo FILE
--accent '#rrggbb'` writes both sides together and checks the logo. The brand files are part of the web bundle, so in
the hardened deployments the server cannot change them. A brand must not make the page look like another service;
that is the operator's responsibility. The [branding recipe](../recipes/branding.md) has the steps, and
[spec §12.4](../spec.md#124-branding) the rules.

## Storage and backups

| Backend | URL | Backups |
|---|---|---|
| SQLite (default) | `sqlite:///path/to/secrets.db` | Any tool that copies a WAL database consistently, for example Litestream. The server runs no checkpoint or `VACUUM` of its own |
| PostgreSQL 15 or later | `postgres://…` (no password in the URL) | The operator's: `pg_dump` or WAL archiving |

- Migrations are embedded and run at startup in a transaction.
- authchad's account tables are in the same database, so a signup or a device approval is one transaction.
- A backup holds no plaintext secret and no usable credential. It shows the metadata listed in
  [what the server sees](concepts.md#what-the-server-sees).
- For PostgreSQL, prefer authentication without a password (a Unix socket with `peer`). Otherwise put the password in
  the file named by `database_password_file`.

## Limits

| Limit | Default |
|---|---|
| Account calls without a login, per address and minute | 20 (`auth_per_minute`), counted in the database |
| Writes through project routes, per address and minute | 600 (`writes_per_minute`) |
| Request time, idle keep-alive | 10 s, 60 s |
| Request body | 128 KiB; 1 MiB for bulk writes; 8 MiB for identity key replacement |
| Who creates projects | Everyone (`create_projects`); `"admins"` limits it to accounts with the admin flag |
| Projects an account owns; environments, members and machines per project | No limit (`[limits]`, 0 is no limit) |
| Secrets per environment | 1,000 |
| Value size | 64 KiB |

A change over a `[limits]` maximum gets `403 limit_reached` with the `limit` and `max` fields; a project from a
non-admin under `create_projects = "admins"` gets `403 projects_admins_only`. The server counts and commits in one
transaction, so two concurrent changes cannot both pass a maximum. A lower maximum never blocks a change that does not
make a count grow, so lowering one is safe. The CLI and the web app explain both refusals; a CLI dry run does not know
the limits. For other rules, an operator builds a binary with its own `Entitlements`
([interfaces](interfaces.md#entitlements)).

## Logging and metrics

- The server writes nothing about request content to its logs.
- The optional request log (`[request_log]`, off by default) writes one line per request with fields from a fixed set:
  time, method, route template, status, duration, actor, client address, request ID, body sizes.
- Tokens, proofs, envelopes, wraps, ciphertexts, IDs in paths and query strings are never logged.
- `GET /metrics` is planned. The public listener will not serve it.

## Process hardening

`setup` writes a systemd unit that runs the server as its own user with a strict sandbox: `NoNewPrivileges=yes`, `ProtectSystem=strict`,
`ReadWritePaths=/var/lib/secrets`, `PrivateTmp=yes`, `PrivateDevices=yes`, `IPAddressAllow=localhost`,
`IPAddressDeny=any`, `MemoryDenyWriteExecute=yes`, `SystemCallFilter=@system-service`, `LimitCORE=0`,
`MemoryMax=256M`. The full list is in [spec §14.6](../spec.md#146-process-hardening-recommended-systemd-settings).

The IP rules depend on the mail mode. Without `[mail]`, and with `worker = "separate"`, the server unit allows only
localhost. With `worker = "in-process"`, the server unit has no IP rules, so the server reaches the SMTP server. With
`separate`, `secrets-mail.service` has the same sandbox without the IP rules and runs `secrets-server mail-worker`.

### User devices from before store version 102

The identity key of a user device is sealed by authchad since store version 102. The update drops the old table
`device_envelopes`. An approved user device keeps its key and its device row, but has no envelope: on its next command
the CLI says "this device has no identity key from its approval: log in again". Run `secrets-chad logout` and
`secrets-chad login`, approve it in the web app, and revoke the old entry on the account page. Machines are not
affected: they never held the identity key, and their keys and grants stay.

### Update to authchad 0.5.0

The first start migrates authchad's tables from version 7 to 9 in one transaction (see [Data](data.md)). Nothing else
changes for existing accounts and devices, and nobody logs in again:

- A user device keeps its `x25519` envelope and works as before. `secrets-chad whoami` says to move it; `secrets-chad
  device upgrade` asks for one approval in the web app, and the device then has an `xwing` envelope. Update the server
  before the CLI: an older server refuses an `xwing` device request.
- A recovery key keeps working. Its verifier is Ed25519 only until the person types the key once on the account page
  (the web app says so at login), or uses it in a recovery.
- Machines are not affected.

## Releases

- Server and CLI share a version and are tagged `vX.Y.Z`.
- A release has `secrets-server` for `x86_64` and `aarch64` Linux, the CLI for each platform, the generic web bundle
  `secrets-web.tar.gz` and `SHA256SUMS` ([spec §15.4](../spec.md#154-releases)). No container image is published;
  the [self-host recipe](../recipes/self-host.md#run-the-server-in-a-container) has a Dockerfile.
- `cargo xtask web` writes the generic bundle to `target/web`. With `--issuer URL --web URL [--auth-path PATH]`, it
  also writes the per-domain files, as `setup` does.
- The release workflow then calls `.github/workflows/docs.yml`, which publishes the wiki to
  https://docs.secretschad.com with `scripts/wiki.py site`: the newest release at `/`, the newest release of each
  minor version at `/vX.Y.Z/`, with the theme of main. A pre-release counts in the minor version of its release, and a
  release replaces its pre-releases. `/` shows the newest stable release, or the newest pre-release when there is no
  stable release. After each release, check that the run passed and that the version menu shows the new version. To
  publish again by hand: `gh workflow run docs.yml`.

## Where the details are

- Configuration, storage, limits and logging: [spec §14](../spec.md#14-server-operation).
- Hostnames and the two deployments: [spec §4.2](../spec.md#42-hostnames-and-discovery) and [§4.3](../spec.md#43-deployments).
- The web app's headers and CSP: [spec §12.2](../spec.md#122-security-requirements).
