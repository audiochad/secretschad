# secrets

> **Programs get their secrets from a server that cannot read them.**

A small, self-hostable secrets manager for projects and the people and machines that run them. Clients encrypt and decrypt.
The server keeps ciphertext, checks signatures, and cannot give anyone access.

| It is for | It is not for |
|---|---|
| Developers and small teams that run their own server | Credentials that the server makes or rotates: it would need admin rights and plaintext |
| Servers, CI and coding agents that need environment variables | Large files, or a personal password vault |
| People who do not want to trust the host, its backups or a CDN | High availability of the server, or federation |
| One role for a person in a whole project | Different roles for a person in each environment |

A purpose that needs the server to read a secret does not belong here.

- **End-to-end encrypted.** Clients encrypt and decrypt. The server, its backups, and any proxy or CDN in front of it
  see only ciphertext.
- **Passkeys for people, keypairs for devices.** People log in with passkeys. The CLI enrolls with the OAuth 2.0 Device
  Authorization Grant (RFC 8628) and holds a device key. No long-lived bearer tokens.
- **Projects you can share.** Users own projects, share them with other users, and approve devices for them in the
  browser. The instance admin manages accounts but cannot read secrets or approve devices.
- **Easy to use in deploys.** One CLI call runs a command with the secrets set, or writes them to a `.env` or `.json`
  file (or merges them into one).
- **Small to run.** One Rust binary, SQLite (Litestream-friendly), and a static web app.

## Status

Before a first release. The server, the CLI and the web app work and are tested. There was no external security review
yet. Read [`docs/spec.md`](docs/spec.md), or the pages in [`docs/wiki`](docs/wiki): open
[`data-flows.html`](docs/wiki/data-flows.html) in a browser to see what each flow sends.

Accounts, passkeys, sessions, recovery and devices come from [`auth-chad`](https://github.com/audiochad/auth-chad): the
server mounts its account API at `/v1/auth`.

## In GitHub Actions

```sh
secrets-chad machine create deploy -e shop/prod --github
```

It makes a key that reads `shop/prod` and nothing else, asks you to approve it, and stores it with `gh` as the secret
`SECRETS_DEVICE`. Then, in the workflow:

```yaml
steps:
  - uses: audiochad/secrets@v0.1.0-alpha.1
  - run: secrets-chad -e shop/prod run -- ./deploy.sh
    env:
      SECRETS_DEVICE: ${{ secrets.SECRETS_DEVICE }}
```

## For coding agents

[`skills/secrets-chad/SKILL.md`](skills/secrets-chad/SKILL.md): set up a project, add secrets and run programs with them,
without a value in the context. [`AGENTS.md`](AGENTS.md): work on this repository.

The project is `secrets` and the CLI is `secrets-chad`.

## Development

Requires Rust (the version in `rust-toolchain.toml`), `cargo-nextest` and `cargo-deny`.

```sh
cargo xtask ci
```

See [`AGENTS.md`](AGENTS.md) for the code rules.

## License

[MIT](LICENSE), copyright audiochad.com.

The web app includes the fonts Geist Mono and Geist Pixel under the
[SIL Open Font License 1.1](crates/web/assets/geist-license.txt).
