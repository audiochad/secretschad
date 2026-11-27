# Self-host

> **Summary:** run your own server in one of the three deployments: build it, configure it, publish it, and create the first account.

Choose a deployment first ([Operation](../wiki/operation.md#three-deployments)):

- **Separate web host (default, hardened):** the web app on a static host at `secrets.example.com`, the API at
  `secrets-api.example.com`. Root on the server machine cannot change the web app.
- **Edge single origin (hardened):** both at `secrets.example.com`. An edge proxy serves the web app and passes the API
  paths to the server, with filtered responses. One host name, and root on the server machine still cannot change the
  web app or run code on its origin.
- **Server single origin:** both at `secrets.example.com`, behind one reverse proxy on the server machine. Root on the
  server machine can change the web app.

1. Build the server and the web bundle (Rust version in `rust-toolchain.toml`; the web bundle needs `wasm-bindgen-cli`
   with the version in `Cargo.lock`):

   ```sh
   cargo build --release -p secrets-server
   cargo xtask web --issuer https://secrets-api.example.com --web https://secrets.example.com   # writes target/web
   ```

   For both single origins, pass the same URL twice: `--issuer https://secrets.example.com --web https://secrets.example.com`.

2. Install `target/release/secrets-server` and write `/etc/secrets/server.toml` (see [Operation](../wiki/operation.md)
   for the keys). Set `issuer` to the API origin, or to `https://secrets.example.com` for both single origins. Run it under systemd as its own user with the hardening of
   [spec §14.6](../spec.md#146-process-hardening-recommended-systemd-settings). It listens on `127.0.0.1:8470`.
3. Publish the server and the web app. Set `client_ip_header` to the header your proxy sets.
   - **Separate web host:** publish the public listener at the API origin through a reverse proxy or an outbound
     tunnel. Serve `target/web` from the web origin on a static host, with the headers of its `_headers` file. Both
     origins must serve `/.well-known/secrets-server`.
   - **Edge single origin:** publish the public listener to the edge only, for example with an outbound tunnel whose
     ingress accepts only the API paths. The edge proxy serves `target/web` from its own storage and applies the
     [edge proxy rules](../spec.md#43-deployments). With a Cloudflare Worker on a route for `secrets.example.com/*`,
     static assets from `target/web`, and `run_worker_first` set to `["/v1/*", "/oauth/*", "/.well-known/*"]`:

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

     The Worker runs only for the API paths and for paths that match no web app file. The static assets keep the
     headers of `target/web/_headers`. The tunnel token on the server machine cannot change the Worker, its route or
     the DNS record.
   - **Server single origin:** one reverse proxy serves `target/web` and passes the API paths to the server. With Caddy:

     ```caddyfile
     secrets.example.com {
         @api path /v1/* /oauth/* /.well-known/*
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
4. Create the first account:

   ```sh
   sudo -u secrets secrets-server --config /etc/secrets/server.toml admin invite --admin
   ```

   Open the printed link, register a passkey, and store the recovery key.
5. Back up the database: Litestream or another WAL-aware tool for SQLite, `pg_dump` or WAL archiving for PostgreSQL.

Check it from a client: `secrets-chad login --host secrets.example.com`, then `secrets-chad doctor`.

Spec: [§4.3](../spec.md#43-deployments), [§13.2](../spec.md#132-bootstrap), [§14](../spec.md#14-server-operation).
