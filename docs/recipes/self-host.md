# Self-host

> **Summary:** run your own server in one of the two deployments: build it, configure it, publish it, and create the first account.

Choose a deployment first ([Operation](../wiki/operation.md#two-deployments)):

- **Separate web host (default):** the web app on a static host at `secrets.example.com`, the API at
  `secrets-api.example.com`. Root on the server machine cannot change the web app.
- **Single origin:** both at `secrets.example.com`, behind one reverse proxy on the server machine. One host name and
  one certificate; root on the server machine can change the web app.

1. Build the server and the web bundle (Rust version in `rust-toolchain.toml`; the web bundle needs `wasm-bindgen-cli`
   with the version in `Cargo.lock`):

   ```sh
   cargo build --release -p secrets-server
   cargo xtask web --issuer https://secrets-api.example.com --web https://secrets.example.com   # writes target/web
   ```

   For the single origin, pass the same URL twice: `--issuer https://secrets.example.com --web https://secrets.example.com`.

2. Install `target/release/secrets-server` and write `/etc/secrets/server.toml` (see [Operation](../wiki/operation.md)
   for the keys). Set `issuer` to the API origin, or to `https://secrets.example.com` for the single origin. Run it under systemd as its own user with the hardening of
   [spec §14.6](../spec.md#146-process-hardening-recommended-systemd-settings). It listens on `127.0.0.1:8470`.
3. Publish the server and the web app. Set `client_ip_header` to the header your proxy sets.
   - **Separate web host:** publish the public listener at the API origin through a reverse proxy or an outbound
     tunnel. Serve `target/web` from the web origin on a static host, with the headers of its `_headers` file. Both
     origins must serve `/.well-known/secrets-server`.
   - **Single origin:** one reverse proxy serves `target/web` and passes the API paths to the server. With Caddy:

     ```caddyfile
     secrets.example.com {
         @api path /v1/* /oauth/* /.well-known/secrets-server
         reverse_proxy @api 127.0.0.1:8470 {
             header_up X-Real-IP {remote_host}
         }
         root * /srv/secrets-web
         file_server
         header {
             Content-Security-Policy "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
             Strict-Transport-Security "max-age=31536000"
             X-Content-Type-Options nosniff
             Referrer-Policy no-referrer
             Cross-Origin-Opener-Policy same-origin
         }
     }
     ```

     Copy the remaining headers from `target/web/_headers`. The server serving the bundle itself (`serve_web_bundle`)
     is planned.
5. Create the first account:

   ```sh
   sudo -u secrets secrets-server --config /etc/secrets/server.toml admin invite --admin
   ```

   Open the printed link, register a passkey, and store the recovery key.
6. Back up the database: Litestream or another WAL-aware tool for SQLite, `pg_dump` or WAL archiving for PostgreSQL.

Check it from a client: `secrets-chad login --host secrets.example.com`, then `secrets-chad doctor`.

Spec: [§4.3](../spec.md#43-deployments), [§13.2](../spec.md#132-bootstrap), [§14](../spec.md#14-server-operation).
