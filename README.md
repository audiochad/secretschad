# secretschad

> **Programs get their secrets from a server that cannot read them.**

A self-hosted secrets manager for projects and the people and machines that run them. Clients encrypt and decrypt every
secret name and value; the server stores ciphertext, checks signatures, and cannot give anyone access. People log in
with passkeys; servers, CI jobs and coding agents use device keys with access to one environment.

**Status: before a first release.** The server, the CLI (`secrets-chad`) and the web app work and are tested. No
external security review has happened yet.

**Start here: [the wiki](docs/wiki/index.md).** It covers what secretschad is for and not for, the concepts, the crates, the
data, the flows and the interfaces, with commands and code on each page.

| You want | Go to |
|---|---|
| To understand it | [Concepts](docs/wiki/concepts.md) |
| To use the CLI or set up CI | [Recipes](docs/wiki/recipes.md) |
| To run a server | [Self-host](docs/recipes/self-host.md): release assets and `secrets-server setup`; [Operation](docs/wiki/operation.md) |
| To manage the accounts of a server | [Instance admin](docs/wiki/operation.md#instance-admin): `secrets-server admin` on the host |
| The exact rules | [docs/spec.md](docs/spec.md) |
| The reasons for a decision | [docs/decisions/](docs/decisions/README.md) |
| To work on this repository (agents too) | [AGENTS.md](AGENTS.md) |
| To use it from a coding agent | [skills/secrets-chad](skills/secrets-chad/SKILL.md) |
| To move secrets from AWS Secrets Manager | [Migrate](docs/recipes/migrate.md) |

```sh
secrets-chad -e shop/prod run -- ./deploy.sh     # a program with its secrets, and no .env file
secrets-chad docs --open                         # this wiki, offline
```

Accounts, passkeys, sessions, recovery and devices come from [authchad](https://github.com/audiochad/authchad),
mounted at `/v1/auth`.

## Development

Requires Rust (the version in `rust-toolchain.toml`), `cargo-nextest` and `cargo-deny`.

```sh
cargo xtask test         # every test (needs docker or podman, node, Chromium and wasm-bindgen-cli)
cargo xtask ci           # the checks of CI, for changed crates
scripts/wiki.py build    # the wiki in target/wiki (needs mdbook 0.5.4, npx and Chromium)
```

## License

[MIT](LICENSE), copyright audiochad.com.

The web app and the wiki include the fonts Geist Mono and Geist Pixel under the
[SIL Open Font License 1.1](crates/web/assets/geist-license.txt).
