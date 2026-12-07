# Start

> **Summary:** log in, create a project, add secrets and run a program with them.

You need a server and an account on it; an instance admin sends you a server invite link. Install `secrets-chad` from the
releases, or with the GitHub Action in CI.

## Choose a host

The host is the server that keeps your secrets. There are three choices:

| Choice | Command |
|---|---|
| The hosted service | `secrets-chad login --host secretschad.com` |
| The server of your team | `secrets-chad login --host <host>` |
| Your own server | `secrets-server setup`, see [self-host](self-host.md) |

`secrets-chad login` without `--host` asks for one at a terminal; Enter takes `secretschad.com`. The first login sets
the default host. `secrets-chad default-host` prints it, and `secrets-chad default-host HOST` changes it to another host
that you are logged in to. `--host`, `SECRETS_HOST` and `host` in `.secrets.toml` come before the default.

A host is a name with an optional port, or an `https://` origin: `secrets.example.com`, `https://secrets.example.com/`
and `SECRETS.example.com` are one host, and one login. `http://` works on `localhost` only, and is another host than
`https://`. A host with a path (`https://secrets.example.com/v1`) is refused.

## Set up a project

```sh
secrets-chad login --host secrets.example.com    # approve this device in the browser, then type the account identity fingerprint
secrets-chad whoami
secrets-chad project create shop/dev             # a project with its first environment
secrets-chad -p shop env create prod             # more environments
secrets-chad -e shop/dev init                    # writes .secrets.toml with IDs; commit it
```

The device keeps the identity fingerprint that you typed. Every later command refuses another identity key from the
server and exits with an integrity error.

Add the names your program needs to `.secrets.toml`, so `check` can find missing ones:

```toml
required = ["DATABASE_URL", "SESSION_KEY"]
```

## Fill and use secrets

```sh
secrets-chad generate SESSION_KEY                # a random password, never shown
secrets-chad generate JWT_SECRET --kind signing  # 64 random bytes for HS256
secrets-chad generate DATABASE_URL --kind url --url postgres://app@db.example.com/app
secrets-chad generate JWT_KEY --kind ed25519     # JWT_KEY and JWT_KEY_PUBLIC
printf %s "$VALUE" | secrets-chad set DATABASE_URL
printf 'a.example.com\nb.example.com\n' | secrets-chad set ALLOWED_HOSTS --type list   # ["a.example.com","b.example.com"]
secrets-chad set SERVICE_CONFIG --type json < config.json                            # a JSON value, checked before it is stored
secrets-chad import .env                         # every key of a file, in one request
secrets-chad check                               # exit 1 if a required name is missing
secrets-chad ls                                  # names, versions, times and types
secrets-chad get SERVICE_CONFIG --json           # {"name":…,"type":"json","value":{…}}
secrets-chad run -- ./server                     # values in this one process's environment
secrets-chad export --format env --out .env --merge
```

`secrets-chad generate --help` lists every kind. The web app has the same kinds under **Generate** when you add or edit a
secret.

`set NAME=VALUE` is refused: a value in a command line ends up in shell history and in `ps`.

Each secret has a type: `string` (the default), `list` or `json`. The program gets every type as text in its
environment; [fetch at run time](runtime.md) shows how to parse a list or a JSON value. `--type list` refuses an
empty line, and `--type json` refuses text that is not JSON or nests deeper than 32 levels. The web app has a type picker in the
editor.

## Move a device to X-Wing

A device that logged in before the server ran authchad 0.5.0 keeps your identity key in an X25519 envelope. It works,
but a copy of that envelope, taken today, opens with a future quantum computer. `secrets-chad whoami` says so. Move it
once:

```sh
secrets-chad device upgrade                      # approve this device again in the browser
```

The browser shows the device's name and a fingerprint: compare it with the one in the terminal, then approve with your
passkey. The device keeps its ID and its credential, and the command checks that it got the same identity key back.
A new login gets an X-Wing envelope from the start; for a device that has one, the command changes nothing.

## Rename a device

A device gets its name at login (`secrets-chad login --name NAME`). Give it another one later, so that the list tells
your devices apart:

```sh
secrets-chad device ls                           # ID, name, fingerprint
secrets-chad device rename laptop "work laptop"  # by its name, when only one device has it
secrets-chad device rename <device-id> phone     # or by its ID
```

The name has at most 64 characters, is not blank and has no control characters. A rename changes nothing else: the
device keeps its key, its access and its identity key, and no environment waits for a rotation. In the web app:
**Account**, **Devices**, **Rename**. A machine gets its name from the owners of its project:
`secrets-chad machine rename` ([machines](machines.md)).

## See changes before you make them

`--dry-run` makes every check of a command, prints one line per change, and changes nothing:

```sh
secrets-chad --dry-run import .env               # create DATABASE_URL, replace SESSION_KEY v3 -> v4, ...
secrets-chad --dry-run --json rotate             # the plan as JSON
```

A dry run does not know the limits of the server, such as a maximum of projects per account. The real command can
still be refused: it then names the limit and exits with code 4.

Secrets in AWS Secrets Manager move with `secrets-chad import --from aws:NAME` ([migrate](migrate.md)).

Spec: [§11 CLI](../spec.md#11-cli).
