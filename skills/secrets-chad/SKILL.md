---
name: secrets-chad
description: Use secrets (API keys, passwords, connection strings) in a project without seeing them, with the secrets-chad CLI. Use when a program needs a secret, when a .env file should go away, when a project or environment for secrets must be set up, when a secret is missing, when a server or CI job needs secrets, or when secrets move from AWS Secrets Manager.
---

# secretschad for coding agents

You can set up a project, add secrets and run programs with them, and **never see a value**. Never ask a person to paste
a secret into the chat. Never read `.env` files. Never write a value into a file, a command line, a test or a commit.

In your shell, `get`, `export` to the terminal and similar commands are refused (exit code 9). `run` replaces values in
the output with their names. This protects from accidents. It is not a wall: do not work around it.

## Choose a host

A host is the server that keeps the secrets. Without one, every command exits 3 and lists three choices. The person
chooses; ask them which one:

| Choice | Command for the person |
|---|---|
| The hosted service | `secrets-chad login --host secretschad.com` |
| The server of their team | `secrets-chad login --host <host>` |
| Their own server | `secrets-server setup`, see `secrets-chad docs self-host` |

`login` needs a person: they approve the device in the browser and type a fingerprint. You cannot log in. In your shell,
`login` without `--host` exits 2.

A computer can be logged in to several hosts. The CLI takes the host from the first of these that has one:

1. `--host HOST`
2. `SECRETS_HOST`
3. `host` in `.secrets.toml`, which `init` writes
4. The default host: `secrets-chad default-host` prints it, `secrets-chad default-host HOST` sets it. The first `login`
   sets it when there is none.

`secrets.example.com`, `https://secrets.example.com/` and `SECRETS.example.com` are one host. A host with a path is
refused.

## Set up a project

```sh
secrets-chad whoami                                  # exit 3: ask the person to log in, see "Choose a host"
secrets-chad project create myapp/dev                # prints the project and environment IDs
secrets-chad -p myapp env create prod                # if needed
secrets-chad -e myapp/dev init                       # writes .secrets.toml: commit it
```

`.secrets.toml` holds the host, the project ID, the environment ID and the `required` names. It never holds a secret,
so commit it. Never put a value in it.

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
| Is in AWS Secrets Manager | `secrets-chad import --from aws:NAME`: see "Move from AWS Secrets Manager" |
| Comes from a command (a provider's CLI creates a token or key) | `some-command \| secrets-chad set NAME`, and nothing else reads the output: read `secrets-chad docs cli-credentials` first |

For example:

```sh
secrets-chad generate SESSION_KEY                    # stores a random value, prints no value
```

Never ask a person to paste a value that a command can create. To create a credential with another CLI, keep its
output in a shell variable in one command, check its shape with `jq -e`, and pipe each field into `set`; on failure print
only `jq -c keys`. To check that a stored credential works, run a request in `secrets-chad run` that prints only the
HTTP status (`secrets-chad docs verify`). Cloudflare R2 keys: `secrets-chad docs cloudflare-r2`.

## Dry runs

`--dry-run` makes every check of a command (login, permissions, names, conflicts, options), then prints the changes and
makes none. Each line is one change: `create NAME`, `replace NAME v3 -> v4`, `delete NAME`, `write .secrets.toml`,
`rotate myapp/prod`, `share alex@example.com writer`. `--json` prints the plan as JSON. It never prints a value. The exit code is 0
when the real command would pass every check that the CLI can make.

```sh
secrets-chad --dry-run import .env                   # what the import would create and replace
secrets-chad --dry-run rotate --all
```

Dry-run every change before you make it. When the plan is large (many secrets, a rotation, a removed member), show it to
the person and wait for their go. `login`, `machine create`, `request`, `run`, `serve` and `docs --open` refuse `--dry-run` with exit 2.

## Use it

```sh
secrets-chad check                       # names that are missing; exit 1 if any
secrets-chad run -- npm test             # secrets are in the environment of this one program
secrets-chad run --only DATABASE_URL -- psql -c 'select 1'
secrets-chad ls --json                   # names and versions
```

In code, read the environment variable. Do not add a library for this. Do not print the environment.
A `list` or `json` secret is JSON text in its variable: parse it with the language's JSON parser. `set NAME --type list`
(one item per line) or `--type json` stores one. When a program must see a rotated value without a restart, read
`secrets-chad docs runtime` first.

Never run `secrets-chad serve` (the sidecar). It answers any local process with values, and in your shell it exits 9.
When a program needs the sidecar, write the code that reads the socket, and give the person `secrets-chad docs sidecar`:
they set up the service with its own machine key.

## Move from AWS Secrets Manager

`import --from aws:` reads secrets with the `aws` CLI, which the person installed and logged in. A JSON secret gives one
secret per value; a plain string gives one secret named after the last part of its AWS name. It prints a mapping such as
`aws:prod/db.password -> PASSWORD v1`, and no value.

```sh
secrets-chad --dry-run import --from 'aws:myapp/prod/*' --region eu-west-1   # read AWS, print the mapping and the plan
secrets-chad import --from aws:myapp/prod/db --rename PASSWORD=DATABASE_PASSWORD
```

When two values give one name, rename one by its source as the mapping prints it:
`--rename aws:myapp/prod/db.password=DATABASE_PASSWORD`.

Nested JSON unpacks to `DB__HOST` from `aws:NAME.db.host` (`--separator` changes `__`); `--whole aws:NAME.KEY` keeps an object as one JSON value.

`secrets-chad docs migrate` has the whole migration: find where the program reads AWS, import, switch the program to
environment variables, replace IAM access with machine keys, and verify. Delete nothing in AWS: the person decides when.

## Servers and CI

Every machine gets its own key with read access to one environment. A person approves it in the browser. Run it in the
project, or give `-e myapp/prod`. On a machine without a login, give neither: the person chooses when they approve.

```sh
secrets-chad --yes machine create deploy -e myapp/prod --github     # GitHub Actions: stores SECRETS_DEVICE with gh
secrets-chad machine create server1 --out machine.key               # anything else
```

Ask the person before `--github`: it writes a secret to their repository. It prints the lines for the workflow. A `.key` file
is a credential: put it where the machine reads it (a `0600` file named by `SECRETS_DEVICE_FILE`, or `SECRETS_DEVICE`),
and never into the repository or your context.

## Your account

- `secrets-chad account export --out FILE` writes the data of the person's account as JSON: profile, devices and the
  machines the person approved, passkeys, projects with roles, and account events. It holds no secret value and no key, but it holds personal data:
  do not read the file into your context, and do not copy it anywhere.
- Never run `secrets-chad account delete` or `secrets-chad project delete`. Only a person deletes an account or a
  project. In your shell they exit 9.

## When something fails

`secrets-chad doctor` checks the server, the login, the project and `gh`.

| Exit code | Meaning | Do |
|---|---|---|
| 1 | Other, or `check` found missing names | Read the message |
| 2 | Wrong arguments, or it needs a person | Read the message |
| 3 | No host, not logged in, or the device was revoked | Ask the person to choose a host and log in |
| 4 | Not allowed | Ask an owner of the project |
| 5 | Not found | Check `-p`, `-e` and the name |
| 6 | Integrity error | **Stop.** Tell the person: the server may be lying |
| 7 | Network or server | Try again later |
| 8 | An owner must rotate keys first | Ask an owner: `secrets-chad rotate` |
| 9 | It would show a secret to an agent, or it is for a person only (`account delete`, `project delete`) | Use `run`, or ask the person |

A person must do these: `login`, approving devices, comparing fingerprints when adding a member, `get`, `account delete`, `project delete`.

## More

`secrets-chad docs` lists the pages of the wiki and the recipes; `secrets-chad docs <page>` prints one (for example
`github-actions`, `machines`, `migrate`, `flows`). The same pages are in `docs/wiki/` and `docs/recipes/` of the repository.
