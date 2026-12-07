# Self-host

> **Summary:** run your own server from the release assets: download and verify them, write the files of a deployment with `secrets-server setup`, install, create the first account, and back up.\
> **Key terms:** release assets, `SHA256SUMS`, `secrets-server setup`, dry run, deployment, web bundle, edge Worker, container image, server agent guide.\
> **Related:** [Operation](../wiki/operation.md) · [Decision 002](../decisions/002-deployments.md) · [Spec §4.3](../spec.md#43-deployments) · [Spec §14](../spec.md#14-server-operation)

A deployment is one `secrets-server` process, one database and the web app. Each release has the server binary for
Linux and one generic web bundle. `secrets-server setup` writes everything that depends on your domain: `server.toml`,
a hardened systemd unit, the per-domain web files and the front for your deployment. It never overwrites a file and
prints the next commands. The examples use `secrets.example.com` for the web app and `secrets-api.example.com` for a
separate API host name.

## Choose a deployment

| Deployment | Host names | Front that `setup` writes | Root on the server machine |
|---|---|---|---|
| Separate web host (default, hardened) | `secrets.example.com` and `secrets-api.example.com` | None: use any static host and any reverse proxy or tunnel | Cannot change the web app |
| Edge single origin (hardened) | `secrets.example.com` | A Cloudflare Worker project | Cannot change the web app or run code on its origin |
| Server single origin | `secrets.example.com` | A Caddyfile; the server serves the web app | Can change the web app |

Use a hardened deployment when other people log in to the server. The reasons are in
[Operation](../wiki/operation.md#three-deployments).

## Download and verify the release

Run this on the server machine. Use `aarch64-unknown-linux-musl` on 64-bit ARM.

```sh
VERSION=0.1.0
TARGET=x86_64-unknown-linux-musl
base=https://github.com/audiochad/secretschad/releases/download/v$VERSION
curl -fsSL -O "$base/secrets-server-$TARGET.tar.gz" -O "$base/secrets-web.tar.gz" -O "$base/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf "secrets-server-$TARGET.tar.gz" secrets-server
```

Stop if `sha256sum` reports a mismatch. `secrets-web.tar.gz` has no domain in it: the web app reads `/config.json` at
run time, and `setup` writes that file.

## Write the files with setup

Check the options first with `--dry-run`. It makes every check of setup, writes nothing, and prints one line per file,
such as `write secrets-setup/server.toml`. It fails when the real run would fail, for example when a file exists.

```sh
./secrets-server setup --deployment edge --domain secrets.example.com --out secrets-setup --dry-run
```

Then run one of these three commands:

```sh
./secrets-server setup --deployment separate --domain secrets.example.com --api-domain secrets-api.example.com --out secrets-setup
./secrets-server setup --deployment edge --domain secrets.example.com --out secrets-setup
./secrets-server setup --deployment server --domain secrets.example.com --out secrets-setup
```

`--database URL` (default `sqlite:///var/lib/secrets/secrets.db`) and `--listen ADDR` (default `127.0.0.1:8470`,
loopback only) are optional. A PostgreSQL URL must not hold a password. `setup` refuses a domain that is not a
lower-case DNS name. To show your own name, logo and accent color, add the options of the
[branding recipe](branding.md).

| File in `secrets-setup/` | Contents |
|---|---|
| `server.toml` | `issuer`, `web_origins`, `rp_id` and `client_ip_header` for the deployment, the default rate limits, the request log off, and a commented `[limits]` block: uncomment it to let only admins create projects or to set maximums |
| `secrets-server.service` | The systemd unit with the hardening of [spec §14.6](../spec.md#146-process-hardening-recommended-systemd-settings) |
| `secrets-mail.service` | `--mail-worker separate` only: the unit of the mail worker ([Send mail](#send-mail-optional)) |
| `web/config.json`, `web/_headers`, `web/.well-known/secrets-server` | The per-domain files of the web app: the API URL, the page headers with the CSP, the discovery document |
| `worker/worker.js`, `worker/wrangler.jsonc` | Edge only: the Worker and its route, with the API paths first |
| `Caddyfile` | Server only: TLS and a reverse proxy to the server |

Add the generic bundle to the per-domain files, and install the server:

```sh
tar -xzf secrets-web.tar.gz -C secrets-setup/web
sudo useradd --system --home-dir /var/lib/secrets --shell /usr/sbin/nologin secrets
sudo install -m 0755 secrets-server /usr/local/bin/secrets-server
sudo install -d -m 0755 /etc/secrets
sudo install -m 0644 secrets-setup/server.toml /etc/secrets/server.toml
sudo install -m 0644 secrets-setup/secrets-server.service /etc/systemd/system/secrets-server.service
```

For the server single origin, copy the web app before the server starts. The server reads it at startup.

```sh
sudo install -d -m 0755 /srv/secrets-web
sudo cp -R secrets-setup/web/. /srv/secrets-web/
```

Start the server:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now secrets-server
```

## Publish the separate web host

1. Upload `secrets-setup/web` to a static host for `secrets.example.com`. Configure the host to send the headers of
   `web/_headers`. Many static hosts read that file directly.
2. Publish `127.0.0.1:8470` at `secrets-api.example.com` through a reverse proxy or an outbound tunnel. The proxy must
   set the header named by `client_ip_header` and replace a value that the client sent. `server.toml` uses `X-Real-IP`;
   change it to `CF-Connecting-IP` for a Cloudflare Tunnel. A login, signup or token request without the header gets
   `400 client_ip_missing`.

Both origins serve `/.well-known/secrets-server`: the static host from `web/`, the server from its own route.

## Publish the edge single origin

1. Publish `127.0.0.1:8470` to the edge with an outbound tunnel for `secrets.example.com`. Let its ingress accept only
   the API paths: `/v1/`, `/oauth/` and `/.well-known/`.
2. Deploy the Worker with its static assets from `secrets-setup/web`:

   ```sh
   cd secrets-setup/worker && npx wrangler deploy
   ```

The Worker runs on the route `secrets.example.com/*` with `run_worker_first` set to `/v1/*`, `/oauth/*` and
`/.well-known/*`. It serves the web app from its own storage, passes the API paths to the server, and applies the
[edge proxy rules](../spec.md#43-deployments). `workers_dev` and `preview_urls` are off, so the web app has no second
origin. The tunnel token on the server machine cannot change the Worker, its route or the DNS record. The Worker passes
the request headers on, so the server gets the `CF-Connecting-IP` header that Cloudflare sets (`client_ip_header` in
`server.toml`).

## Publish the server single origin

Add `secrets-setup/Caddyfile` to the Caddy configuration and reload Caddy. Caddy gets the certificate for
`secrets.example.com`, sets `X-Real-IP` and passes every path to the server. The server serves the web app from
`/srv/secrets-web` (`serve_web_bundle`) with the headers of its `_headers` file, and the API on the same listener.

## Create the first account

```sh
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin invite you@example.com --admin
```

Use your own email address: the account gets it. Open the printed link, register a passkey, and store the recovery key.
The invite is valid for 7 days and works once.

## Send mail (optional)

Without `[mail]`, the server sends nothing, and you send invite links yourself. To let the server mail invite links,
codes for new addresses and security notices, add an SMTP account to `/etc/secrets/server.toml`. TLS is required:

```toml
[mail]
worker        = "separate"              # or "in-process" (the default): see below
host          = "smtp.example.com"
port          = 465
tls           = "implicit"              # or "starttls" with port 587
username_file = "/etc/secrets/smtp-username"
password_file = "/etc/secrets/smtp-password"
from          = "secretschad <secrets@example.com>"
```

Write the password to `/etc/secrets/smtp-password` (owned by `secrets`, mode `0600`), restart the server, and check:

```sh
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin mail-test you@example.com
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin mail-status
```

### Choose who sends mail

The unit that `setup` writes without `--mail-worker` allows only localhost connections, so it blocks SMTP. Run setup
with `--mail-worker in-process` or `--mail-worker separate`; it writes the units and a commented `[mail]` block:

| `worker` | Who sends | Units |
|---|---|---|
| `in-process` | The server | `secrets-server.service` may connect out |
| `separate` | `secrets-server mail-worker` | `secrets-server.service` stays on localhost; `secrets-mail.service` sends and has no listener |

With `separate`, install and start the second unit after you fill in `[mail]`:

```sh
sudo install -m 0644 secrets-setup/secrets-mail.service /etc/systemd/system/secrets-mail.service
sudo systemctl daemon-reload
sudo systemctl enable --now secrets-mail
```

The server then only queues mails. If `secrets-mail` stops, mails wait: `admin mail-status` shows the count of waiting
mails and the age of the oldest. The count goes back to 0 within a minute when the worker runs.

## Enable open signup (optional)

By default, only an invite creates an account. To let anyone sign up with an email address, set up mail first, then
add this to `/etc/secrets/server.toml` and restart the server:

```toml
[signup]
mode            = "open"
per_ip_per_hour = 5                     # signup codes per client address and hour
per_hour        = 100                   # signup codes for the whole server per hour
per_domain_per_hour = 20                # signup codes for one domain per hour
allowed_domains = ["example.com"]       # optional: only these domains; leave it out for any domain
```

The server mails a code to each new address and refuses to start with `mode = "open"` and no `[mail]`. The login page
then links to `/signup`. `blocked_domains = ["example.org"]` refuses the addresses of a domain. There is no bot check:
watch `admin activity` after you turn it on.

## Manage accounts

Run the admin commands on the host, as the server's user, with the server's configuration. They are safe while the
server runs.

```sh
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin users
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin invite alex@example.com
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin disable alex@example.com --dry-run
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin disable alex@example.com
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin enable alex@example.com
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin set-email alex@example.com alex@example.org
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin activity --limit 20
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin suites   # before an end date in [policy]
sudo -u secrets /usr/local/bin/secrets-server --config /etc/secrets/server.toml admin forget-past-wraps --dry-run
```

`disable` ends the account's sessions and tokens, revokes its user devices, and marks every environment of its projects
for rotation. `enable` lets the account log in again; revoked devices stay revoked. `set-email` changes an account's
address; an account from before addresses (`@handle (no email)` in `users`) is named by its handle until then. An admin
also creates server invites in the web app, under Account. `suites` counts the old and the post-quantum formats, with
no name: run it before you set an end date ([End dates](../wiki/operation.md#end-dates)). See
[instance admin](../wiki/operation.md#instance-admin).

## Back up the database

- SQLite: use Litestream or another tool that copies a WAL database consistently.
- PostgreSQL: use `pg_dump` or WAL archiving.

A backup holds ciphertext and metadata only. See [storage and backups](../wiki/operation.md#storage-and-backups).

## Run the server in a container

No image is published. Build your own from this Dockerfile. It downloads the release binary, checks it against
`SHA256SUMS`, and copies it into an empty image that runs as a user without privileges.

```dockerfile
# syntax=docker/dockerfile:1
FROM alpine:3.22 AS fetch
ARG VERSION
ARG TARGETARCH
WORKDIR /fetch
RUN test -n "$VERSION" \
 && case "$TARGETARCH" in amd64) arch=x86_64 ;; arm64) arch=aarch64 ;; *) exit 1 ;; esac \
 && asset="secrets-server-$arch-unknown-linux-musl.tar.gz" \
 && base="https://github.com/audiochad/secretschad/releases/download/v$VERSION" \
 && wget -q "$base/$asset" "$base/SHA256SUMS" \
 && grep " $asset\$" SHA256SUMS | sha256sum -c - \
 && tar -xzf "$asset" secrets-server \
 && mkdir -p /data

FROM scratch
COPY --from=fetch /fetch/secrets-server /secrets-server
COPY --from=fetch --chown=10001:10001 /data /var/lib/secrets
USER 10001:10001
ENV SECRETS_SERVER_PUBLIC_LISTEN=0.0.0.0:8470
EXPOSE 8470
VOLUME /var/lib/secrets
ENTRYPOINT ["/secrets-server", "--config", "/etc/secrets/server.toml"]
```

Build the image, and run it with the `server.toml` from `setup`:

```sh
docker build --build-arg VERSION=0.1.0 -t secrets-server:0.1.0 .
docker run -d --name secrets-server --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges --memory 256m --pids-limit 64 \
  -p 127.0.0.1:8470:8470 \
  -v "$PWD/secrets-setup/server.toml:/etc/secrets/server.toml:ro" \
  -v secrets-data:/var/lib/secrets \
  secrets-server:0.1.0
docker exec secrets-server /secrets-server --config /etc/secrets/server.toml admin invite you@example.com --admin
```

- The root file system is read-only. The database is in the volume `secrets-data`.
- `SECRETS_SERVER_PUBLIC_LISTEN` makes the server listen on the container port. `-p 127.0.0.1:8470:8470` keeps the
  port on the loopback address of the host, for the proxy or tunnel.
- For the server single origin, also mount the web app: `-v "$PWD/secrets-setup/web:/srv/secrets-web:ro"`.
- The container replaces the systemd unit from `setup`.

## The edge Worker

`setup` writes this code to `worker/worker.js`. It accepts only the API paths, removes `Cookie`, does not follow
redirects, lets through only JSON or an empty body, keeps a short list of response headers, and adds a sandbox policy.

```js
const API = /^\/(v1\/|oauth\/|\.well-known\/(secrets-server|openid-configuration|oauth-authorization-server|oauth-protected-resource)(\/|$))/;
const JSON_TYPE = /^application\/([a-z0-9.+-]+\+)?json\s*(;|$)/i;
const KEEP = new Set([
  "content-type", "cache-control", "dpop-nonce", "www-authenticate", "x-request-id", "location", "retry-after",
  "vary", "access-control-allow-origin", "access-control-allow-methods", "access-control-allow-headers",
  "access-control-expose-headers", "access-control-max-age", "access-control-allow-credentials",
]);
const FIXED = {
  "content-security-policy": "sandbox; default-src 'none'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
  "cross-origin-resource-policy": "same-origin",
  "referrer-policy": "no-referrer",
  "strict-transport-security": "max-age=63072000",
};

function refuse(status, text) {
  return new Response(text, { status, headers: { ...FIXED, "content-type": "text/plain; charset=utf-8" } });
}

async function pass(res) {
  const type = res.headers.get("content-type");
  if (type !== null && !JSON_TYPE.test(type)) return refuse(502, "bad gateway\n");
  if (type === null && res.body !== null && (await res.arrayBuffer()).byteLength > 0) return refuse(502, "bad gateway\n");
  const headers = new Headers(FIXED);
  for (const [name, value] of res.headers) if (KEEP.has(name)) headers.set(name, value);
  const empty = type === null || [204, 205, 304].includes(res.status);
  return new Response(empty ? null : res.body, { status: res.status, headers });
}

export default {
  async fetch(request) {
    if (!API.test(new URL(request.url).pathname)) return refuse(404, "not found\n");
    const headers = new Headers(request.headers);
    headers.delete("cookie");
    return await pass(await fetch(new Request(request, { headers, redirect: "manual" })));
  },
};
```

## With a coding agent

`secrets-server agent` prints a guide for a coding agent that sets up or runs a server for a person. The guide lists
what the agent does alone: it downloads and verifies the release, runs `setup --dry-run` and then `setup`, and explains
the files. It also lists the steps that the agent asks the person to do: root on the server machine, the systemd unit,
DNS, the Cloudflare account, open ports, the first admin account, backups and any deletion of data.

```sh
./secrets-server agent
```

## Check the server from a client

```sh
secrets-chad login --host secrets.example.com
secrets-chad doctor
```

## Build from source

Contributors build the server with `cargo build --release -p secrets-server` and the generic web bundle with
`cargo xtask web` (needs `wasm-bindgen-cli` with the version in `Cargo.lock`). Then they continue with `setup`.

Spec: [§4.3](../spec.md#43-deployments), [§12.3](../spec.md#123-runtime-configuration), [§13](../spec.md#13-instance-admin), [§14](../spec.md#14-server-operation).
