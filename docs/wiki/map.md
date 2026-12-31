# Map

> **Summary:** how the repository and the Rust crates are laid out, which crate may depend on which, and where to make a change.\
> **Key terms:** crate, ports and adapters, use case, port, adapter, composition root, authchad, xtask.\
> **Related:** [Interfaces](interfaces.md) · [Data](data.md) · [AGENTS.md](../../AGENTS.md)

The repository is one Rust workspace. `secrets-core` holds all cryptography, encodings and log validation, and the
CLI, the web app and the server all use it. The server follows a ports-and-adapters layout: `secrets-server-app` holds
the use cases and the traits they need, the store and HTTP crates implement those traits, and `secrets-server` wires
them together. Accounts come from authchad, a separate repository pinned by commit in `Cargo.toml`.

```mermaid
flowchart TB
    subgraph clients [Clients]
        cli[secrets-cli: secrets-chad]
        web[secrets-web: Leptos, wasm]
        client[secrets-client]
    end
    subgraph server [Server]
        bin[secrets-server: wiring]
        http[secrets-server-http: routes]
        sqlite[secrets-store-sqlite]
        pg[secrets-store-postgres]
        app[secrets-server-app: use cases, ports]
    end
    api[secrets-api: wire types]
    core[secrets-core: crypto, formats, log]
    cli --> client
    web --> client
    client --> api
    client --> core
    bin --> http
    bin --> sqlite
    bin --> pg
    http --> app
    http --> api
    sqlite --> app
    pg --> app
    app --> core
```

## The repository

| Folder | Contents |
|---|---|
| `docs/spec.md` | The exact rules. Change it in the same pull request as the behavior |
| `docs/wiki/` | This wiki |
| `docs/recipes/` | One page per task |
| `docs/decisions/` | Decisions and their reasons |
| `docs/test-vectors/` | JSON vectors for every format; a compatible implementation passes them |
| `skills/secrets-chad/` | The guide for coding agents that use the CLI |
| `crates/` | The Rust crates |
| `action/`, `action.yml` | The GitHub Action that installs `secrets-chad` |
| `xtask/` | `cargo xtask test`, `cargo xtask ci`, the web bundle build, release helpers |
| `scripts/wiki.py` | Builds and checks this wiki |

## The crates

| Crate | Part | Job |
|---|---|---|
| `secrets-core` | shared | All cryptography, encodings, IDs, records, the project log and its validation. `no_std` with `alloc`, no I/O |
| `secrets-api` | shared | The JSON request and response types of the HTTP API |
| `secrets-client` | client | Everything a client checks and plans: discovery, login, pins, log verification, keys, records, changes. Generic over `Http`, `Clock` and `Draws`; runs on authchad's client |
| `secrets-cli` | client | The `secrets-chad` binary: commands, export and run, the sidecar (`serve`), files, GitHub, agent mode |
| `secrets-web` | client | The web app (Leptos, client-side rendered, wasm) |
| `secrets-server-app` | server | Use cases (`App`), policy functions, email addresses and the mail templates (`mail/`), and the ports they need (`Store`, `Random`, `AuditBuffer`, `MailTransport`). No I/O |
| `secrets-server-http` | server | The axum routes, authchad's account API at `/v1/auth` with this application's hooks (`Rules`), errors, limits, the request log, the web bundle of `serve_web_bundle` |
| `secrets-store-sqlite` | server | `Store` on SQLite (`rusqlite`, bundled) |
| `secrets-store-postgres` | server | `Store` on PostgreSQL (`tokio-postgres`) |
| `secrets-store-tests` | test | The `Store` conformance suite (`conformance!`), the in-memory `MemStore`, shared fixtures |
| `secrets-server` | server | The composition root: configuration, backend choice, real clock and randomness, the SMTP transport (authchad's `auth-chad-mail`), listeners, shutdown, `setup` |
| `secrets-deploy` | server | The files of a deployment: the web bundle's per-domain files, `server.toml`, the systemd unit, the edge Worker, the Caddyfile, the brand files and the logo check. No I/O |
| `secrets-test-vectors` | test | Generates and checks `docs/test-vectors/` |
| `xtask` | tool | CI checks for changed crates, the web bundle, release packaging |

## Dependency rules

1. Dependencies point inward: `secrets-server` → `secrets-server-http` and `secrets-store-*` → `secrets-server-app`
   → `secrets-core`.
2. Only `secrets-core` calls a cryptographic primitive.
3. `secrets-core` is `no_std` with `alloc` and does no I/O. Use cases in `secrets-server-app` do no I/O; every effect
   is a port.
4. Adapters hold no rules. Use cases know no HTTP and no SQL.
5. Account rules live in authchad. This repository adds projects, records and the hooks that join the two. A change to
   accounts goes to authchad.

## Where to make a change

| Change | Place |
|---|---|
| A format, a signature or a log rule | `crates/core/src`, the vectors in `crates/test-vectors`, and [spec §5–6](../spec.md#5-cryptography) |
| A rule the server enforces | `crates/server-app/src/policy.rs` or `app.rs` |
| A table or column | Both stores (`crates/store-sqlite/src/schema.sql`, `crates/store-postgres/src`: the schema, a step from the previous version, and a test on a database of that version) and the conformance suite |
| A mail or its words | `crates/server-app/mail/` (templates), `crates/server-app/src/mail.rs`, and [spec §14.8](../spec.md#148-mail) |
| Open signup, its limits and domain lists | `crates/server-app/src/signup.rs`, `[signup]` in `crates/server/src/config.rs`, `accounts` in `crates/server-http/src/auth.rs` (authchad's routes), and [spec §7.7](../spec.md#77-email-addresses) |
| Address change, account deletion or export | The hooks `commit_identifier`, `commit_delete` and `export_data` in `crates/server-http/src/auth.rs`, `crates/server-app/src/deletion.rs`, `Api::delete_account` and `Api::account_export` in `crates/client/src/accounts.rs`, and [spec §7.7–7.8](../spec.md#78-account-deletion-and-export) |
| The client IP header | `client_ip_header` in `crates/server/src/config.rs`, `accounts` in `crates/server-http/src/auth.rs`, `crates/server-http/src/ops.rs`, and [spec §14.1](../spec.md#141-configuration) |
| The brand of a deployment | `crates/core/src/brand.rs` (rules), `crates/api/src/brand.rs` (`config.json`), `crates/web/src/brand.rs`, `crates/deploy/src/brand.rs` (setup), `[brand]` in `crates/server/src/config.rs`, and [spec §12.4](../spec.md#124-branding) |
| A route | `crates/server-http/src/routes.rs`, the types in `crates/api`, and [spec §10](../spec.md#10-http-api) |
| Signup, device approval or revocation rules | The hooks in `crates/server-http/src/auth.rs` |
| A CLI command | `crates/cli/src/args.rs` and `commands.rs`, and [spec §11](../spec.md#11-cli) |
| What a client verifies | `crates/client/src` |
| A web page | `crates/web/src/pages` |

## Code rules

- Pure functions by default. Every side effect is a trait, injected by the caller, used through generics.
- Borrow before owning: `&str`, `&[u8]`, fixed-size arrays.
- No logging. No secret, key, token or ciphertext in an error message, `Debug` output or panic.
- Key material lives in `zeroize`-on-drop types.
- No `unsafe`, `unwrap`, `expect` or `panic!` outside tests.
- Every cryptographic format has test vectors.

## Tests

| Test | Covers |
|---|---|
| Test vectors | Every format in `secrets-core` |
| Property tests (`proptest`) | Parsers, encoders, the dotenv round trip, log validation |
| Conformance suite (`secrets_store_tests::conformance!`) | Every store |
| HTTP tests with real DPoP proofs, in memory | Every route |
| Client tests against the real router, in memory | `secrets-client` |
| CLI tests against a local server | `secrets-chad` |
| Browser tests (`node crates/web/e2e/run.mjs`) | The web app with a virtual passkey; not in CI yet |
| Compiled wiki snippets | Doctests of `secrets-server-app` |

`cargo xtask test` runs every test on this computer: Rust, the PostgreSQL store with a disposable container, doctests and
the browser.
`cargo xtask ci` runs formatting, clippy, tests and doctests for changed crates and their dependents, as CI does.
