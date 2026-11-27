# Start

> **Summary:** log in, create a project, add secrets and run a program with them.

You need a server and an account on it; an instance admin sends you an invite link. Install `secrets-chad` from the
releases, or with the GitHub Action in CI.

```sh
secrets-chad login --host secrets.example.com    # approve this device in the browser, then type the fingerprint
secrets-chad whoami
secrets-chad project create shop/dev             # a project with its first environment
secrets-chad -p shop env create prod             # more environments
secrets-chad -e shop/dev init                    # writes .secrets.toml with IDs; commit it
```

Add the names your program needs to `.secrets.toml`, so `check` can find missing ones:

```toml
required = ["DATABASE_URL", "SESSION_KEY"]
```

Fill and use them:

```sh
secrets-chad generate SESSION_KEY                # a random password, never shown
secrets-chad generate JWT_SECRET --kind signing  # 64 random bytes for HS256
secrets-chad generate DATABASE_URL --kind url --url postgres://app@db.example.com/app
secrets-chad generate JWT_KEY --kind ed25519     # JWT_KEY and JWT_KEY_PUBLIC
printf %s "$VALUE" | secrets-chad set DATABASE_URL
secrets-chad import .env                         # every key of a file, in one request
secrets-chad check                               # exit 1 if a required name is missing
secrets-chad ls
secrets-chad run -- ./server                     # values in this one process's environment
secrets-chad export --format env --out .env --merge
```

`secrets-chad generate --help` lists every kind. The web app has the same kinds under **Generate** when you add or edit a
secret.

`set NAME=VALUE` is refused: a value in a command line ends up in shell history and in `ps`.

Spec: [§11 CLI](../spec.md#11-cli).
