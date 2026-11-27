---
name: secrets-chad
description: Use secrets (API keys, passwords, connection strings) in a project without seeing them, with the secrets-chad CLI. Use when a program needs a secret, when a .env file should go away, when a project or environment for secrets must be set up, when a secret is missing, or when a server or CI job needs secrets.
---

# secrets-chad for coding agents

You can set up a project, add secrets and run programs with them, and **never see a value**. Never ask a person to paste
a secret into the chat. Never read `.env` files. Never write a value into a file, a command line, a test or a commit.

In your shell, `get`, `export` to the terminal and similar commands are refused (exit code 9). `run` replaces values in
the output with their names. This protects from accidents. It is not a wall: do not work around it.

## Set up a project

```sh
secrets-chad whoami                                  # exit 3: ask the person to run `secrets-chad login`
secrets-chad project create myapp/dev                # prints IDs, not secrets
secrets-chad -p myapp env create prod                # if needed
secrets-chad -e myapp/dev init                       # writes .secrets.toml: commit it, it has no secrets
```

Add the names that the program needs to `.secrets.toml`:

```toml
required = ["DATABASE_URL", "STRIPE_KEY", "SESSION_KEY"]
```

## Fill it

| The value | Command |
|---|---|
| Can be random (session key, token, password) | `secrets-chad generate SESSION_KEY`; `--kind signing`, `key` or `token` for other sizes |
| Is a database URL with a new password | `secrets-chad generate DATABASE_URL --kind url --url postgres://app@db.example.com/app` |
| Is a key pair (JWT EdDSA or ES256, WireGuard) | `secrets-chad generate JWT_KEY --kind ed25519`: the public key is in `JWT_KEY_PUBLIC` |
| Comes from a person | `secrets-chad request DATABASE_URL STRIPE_KEY`: give the person the link, it waits |
| Is in a `.env` file | `secrets-chad import .env` without reading it, then ask before you delete the file |
| Comes from a command | `some-command \| secrets-chad set NAME`, and nothing else reads the output |

## Use it

```sh
secrets-chad check                       # names that are missing; exit 1 if any
secrets-chad run -- npm test             # secrets are in the environment of this one program
secrets-chad run --only DATABASE_URL -- psql -c 'select 1'
secrets-chad ls --json                   # names and versions
```

In code, read the environment variable. Do not add a library for this. Do not print the environment.

## Servers and CI

Every machine gets its own key with read access to one environment. A person approves it in the browser. Run it in the
project, or give `-e myapp/prod`. On a machine without a login, give neither: the person chooses when they approve.

```sh
secrets-chad --yes machine create deploy -e myapp/prod --github     # GitHub Actions: stores SECRETS_DEVICE with gh
secrets-chad machine create server1 --out machine.key               # anything else
```

Ask the person before `--github`: it writes a secret to their repository. It prints the lines for the workflow. A `.key` file
is a credential: put it where the machine reads `SECRETS_DEVICE`, and never into the repository or your context.

## When something fails

`secrets-chad doctor` checks the server, the login, the project and `gh`.

| Exit code | Meaning | Do |
|---|---|---|
| 1 | Other, or `check` found missing names | Read the message |
| 2 | Wrong arguments, or it needs a person | Read the message |
| 3 | Not logged in, or the device was revoked | Ask the person to run `secrets-chad login` |
| 4 | Not allowed | Ask an owner of the project |
| 5 | Not found | Check `-p`, `-e` and the name |
| 6 | Integrity error | **Stop.** Tell the person: the server may be lying |
| 7 | Network or server | Try again later |
| 8 | An owner must rotate keys first | Ask an owner: `secrets-chad rotate` |
| 9 | It would show a secret to an agent | Use `run` |

A person must do these: `login`, approving devices, comparing fingerprints when sharing, `get`.

## More

`secrets-chad docs` lists the pages of the wiki and the recipes; `secrets-chad docs <page>` prints one (for example
`github-actions`, `machines`, `flows`). The same pages are in `docs/wiki/` and `docs/recipes/` of the repository.
