# Contributor guide

If the folder `.private` exists, read `.private/README.md` before you start.

Read [docs/wiki/INDEX.md](docs/wiki/INDEX.md) first, then the wiki page and the part of `docs/spec.md` that you
change. The spec is the contract; change it in the same PR as any behavior change.

Product names: authchad and secretschad (no dash); the CLI binaries are `auth-chad` and `secrets-chad`.

## The wiki

- A change to a concept, a table, a flow, an interface (port, hook, client or CLI trait), a crate or the operation of
  the server updates the wiki page in the same pull request: `concepts`, `data`, `flows`, `interfaces`, `map` or
  `operation`. A change to a CLI command updates its recipe in `docs/recipes/`.
- Pages start with a header (summary, key terms, related), then a lead paragraph of at most five sentences that states
  what the page covers, then a picture where one helps. Sections have descriptive headings.
- Write plain technical English: short, direct sentences, precise terms, one term for one meaning. Avoid analogies,
  filler and contrast formulas ("not A but B", "A, not B"). New terms go in the glossary in `concepts.md`.
- Rust code on wiki pages compiles as doctests of `secrets-server-app` (`crates/server-app/src/lib.rs`). Pictures are
  Mermaid blocks.
- `docs/wiki/theme/tokens.css` and the fonts are copies of the design files (see `theme/SOURCE.txt`): do not edit them.
  `wiki.css` maps the tokens onto mdBook.
- `scripts/wiki.py check` must pass: every crate in `map.md`, every public trait in `interfaces.md`, every link valid.
  `scripts/wiki.py build` writes the site to `target/wiki`; `secrets-chad docs` embeds it when it exists at build time.

## Layout

- `crates/core`: `secrets-core`. All cryptography, encodings and validation. `no_std` + `alloc`, no I/O.
- `crates/api`: `secrets-api`, the JSON wire types shared by server, CLI and web.
- `crates/client`: `secrets-client`, everything a client checks and plans (log, keys, records, pins, login), on top of
  `auth-chad-client` (one transport, DPoP and tokens for every route), generic over its `Http`, `Clock` and `Draws`.
  Shared by the CLI and the web app (`auth-chad-client`'s `browser` feature). Its tests run the real router in memory.
- authchad (another repository, pinned by commit in `Cargo.toml`): accounts, passkeys, sessions, invites, devices, DPoP,
  identity envelopes, recovery, their tables and their HTTP routes. Change it there. This repository adds projects,
  records and the rules for them.
- `crates/server-app`: the server's application layer. Use cases (`App`) and the ports they need (`Store`, …), generic
  over the ports. Pure policy functions in `policy`. No I/O.
- `crates/store-tests`: the `Store` conformance suite (`conformance!` macro), the in-memory reference `MemStore`, and
  shared test fixtures.
- `crates/store-sqlite`: `Store` adapter for SQLite (`rusqlite`, bundled).
- `crates/store-postgres`: `Store` adapter for PostgreSQL (`tokio-postgres`). Its tests run when `SECRETS_TEST_PG`
  holds a connection URL to a disposable database (`cargo xtask test` and CI start one), and skip otherwise.
- `crates/server-http`: the HTTP adapter (axum): this application's routes, and authchad's account API (`auth-chad-axum`)
  mounted at `/v1/auth`, with this application's rules in its hooks (`Rules`). Errors are `{"error": code}`. Generic over a `Ports`
  bundle; tests drive the router in memory with real DPoP proofs.
- `crates/server`: `secrets-server`, the composition root: config (file + `SECRETS_SERVER_*`), backend choice, real
  clock and randomness, listener, graceful shutdown. Cargo features `sqlite` and `postgres` (both on by default).
- `crates/deploy`: `secrets-deploy`, the files of a deployment (`secrets-server setup`, `cargo xtask web`), as pure
  functions. The edge Worker and the Dockerfile are in `assets/`; tests keep the self-host recipe equal to them.
- `crates/cli`: the `secrets-chad` CLI, on top of `secrets-client`. Its tests run the real binary against a local server.
- `crates/web`: the web app (Leptos CSR).
- `crates/test-vectors`: generates and checks `docs/test-vectors/`.
- `xtask`: `cargo xtask ci` runs the checks for changed crates and their dependents, as CI does.

## Server architecture

Ports and adapters. Dependencies point inward: adapters (`server-http`, `store-*`) → `server-app` → `core`. A new
storage backend implements `Store` and runs `secrets_store_tests::conformance!` in its tests. Keep use cases free of
transport and database details; keep adapters free of rules.

## Code rules

- The files of this repository are public, also when you work in a private copy. Never name an application, a client, a
  person or a server that uses secretschad, or link to a private repository: not in a file, a commit message, a branch name, a
  pull request or an issue. Write "an application" and `example.com`. `scripts/check_public.py` finds personal folders and
  links to agent sessions.
- Pure functions by default. Every side effect (clock, randomness, storage, network, filesystem, environment, process)
  is a trait, injected by the caller.
- Static dispatch: take `impl Trait` or generic parameters. Use `dyn` only with a measured reason.
- Borrow instead of own: `&str`, `&[u8]`, fixed-size arrays. Allocate only when the result must outlive the input.
- No logging. No secret, key, token or ciphertext in any error message, `Debug` output or panic.
- Key material lives in `zeroize`-on-drop types.
- No `unsafe`, `unwrap`, `expect` or `panic!` outside tests.
- No comments that repeat the code. Comment only a non-obvious reason.
- Every cryptographic format has test vectors in `docs/test-vectors/`.

## Web bundle

`cargo xtask web [--issuer URL --web URL [--auth-path PATH]]` writes `target/web` (without the options: the generic bundle of a release) (needs `wasm-bindgen-cli` with the version in `Cargo.lock`).
`node crates/web/e2e/run.mjs` tests it in headless Chromium with a virtual passkey, the real server and the real CLI.
`cargo xtask test` runs it with a fast debug bundle in `target/web-test`. It is not in CI yet.

## Tests

- Tests are fast, independent and run in parallel (`cargo nextest run`). No shared state, no sleeps, no network, no
  fixed ports, no real clock or randomness: inject fakes.
- Property tests (`proptest`) for parsers and encoders.

## Checks

```sh
cargo xtask test        # every test: Rust, PostgreSQL store, doctests, browser (needs docker or podman, node, chromium)
cargo xtask ci          # fmt, then clippy (native + wasm), tests and doctests for changed crates and their dependents
cargo xtask ci --all    # every crate, plus cargo-deny
cargo xtask check secrets-core   # one crate
```

## Releases

A release changes the version in `Cargo.toml`, moves the lines of `CHANGELOG.md` under a heading with the version and the
date, and tags `vX.Y.Z` on main. The workflow `release` builds every file. Never upload a file from your own computer.

## Working on authchad at the same time

```sh
cargo --config patch.toml test    # patch.toml: [patch."https://github.com/audiochad/authchad"] with paths; do not commit it
```

## Transactions

`ProjectStore::commit` takes a `Batch`: project commits, authchad writes, a profile, device envelopes, rotation flags. All
or nothing. A flow of authchad returns writes; put them into the batch.
