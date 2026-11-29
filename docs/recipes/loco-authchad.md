# Use with a Loco and authchad app

> **Summary:** keep the authchad master key, the database URL and the SMTP credentials of a Loco application in one environment, and start the application with them in development and in production.\
> **Key terms:** Loco, authchad, master key, `AUTH_CHAD_MASTER`, base64url, run, machine key, `SECRETS_DEVICE_FILE`, systemd unit, sidecar, operator task.\
> **Related:** [Start](start.md) · [Fetch at run time](runtime.md) · [Machines](machines.md) · [Run the sidecar](sidecar.md)

This recipe sets up the secrets of a [Loco](https://loco.rs) application that uses
[authchad](https://github.com/audiochad/auth-chad) for passkey accounts. The authchad Loco adapter reads its master key
from the environment variable `AUTH_CHAD_MASTER`: 32 random bytes, base64url without padding. secretschad generates
that key without showing it, and `secrets-chad run` gives it to the application with the other secrets. The examples use
the project `app` with the environments `dev` and `prod`.

## Create the project and the environments

```sh
secrets-chad project create app/dev              # the project with its first environment
secrets-chad -p app env create prod
secrets-chad -e app/dev init                     # writes .secrets.toml with IDs; commit it
```

Add the names that the application needs to `.secrets.toml`, so that `secrets-chad check` finds a missing one:

```toml
required = ["AUTH_CHAD_MASTER", "DATABASE_URL"]
```

## Generate the master key

```sh
secrets-chad -e app/dev generate AUTH_CHAD_MASTER --kind key --encoding base64url
secrets-chad -e app/prod generate AUTH_CHAD_MASTER --kind key --encoding base64url
```

The kind `key` makes 32 random bytes. `--encoding base64url` writes them as 43 characters of base64url without padding,
the format that the adapter decodes. Without `--encoding`, the kind `key` uses base64 with padding, and the
application refuses to start. Each environment gets its own key. The value is never shown.

## Keep the database URL and the SMTP credentials in the same environment

```sh
secrets-chad -e app/prod generate DATABASE_URL --kind url --url postgres://app@db.example.com/app
printf %s "$SMTP_PASSWORD" | secrets-chad -e app/prod set SMTP_PASSWORD
printf %s "$SMTP_USER" | secrets-chad -e app/prod set SMTP_USER
```

The Loco configuration reads them from the environment:

```yaml
database:
  uri: <%= get_env(name="DATABASE_URL") %>
mailer:
  smtp:
    enable: true
    host: smtp.example.com
    port: 465
    auth:
      user: <%= get_env(name="SMTP_USER") %>
      password: <%= get_env(name="SMTP_PASSWORD") %>
settings:
  auth_chad:
    namespace: app/v1
    issuer: https://app.example.com
    rp_id: app.example.com
    rp_name: App
    origins: ["https://app.example.com"]
```

Do not put the master key in the YAML file: `cargo loco doctor --config` prints the configuration.

## Develop with run

```sh
secrets-chad -e app/dev run -- cargo loco start
secrets-chad -e app/dev run -- cargo loco db migrate
secrets-chad -e app/dev run -- cargo test
```

`run` sets one environment variable per secret for this one process, and writes no value to disk. `db migrate` does not
need the master key; it needs `DATABASE_URL`.

## Run in production with a machine key

Give the server a machine key with read access to `app/prod`, and start the application with `run` in its systemd
unit:

```sh
secrets-chad machine create app-web1 -e app/prod --out app-web1.key     # on a computer with a login
sudo install -d -m 0700 /etc/app
sudo install -m 0600 app-web1.key /etc/app/machine.key
```

`app.service`:

```ini
[Unit]
Description=app
After=network-online.target
Wants=network-online.target

[Service]
User=app
LoadCredential=machine-key:/etc/app/machine.key
Environment=SECRETS_DEVICE_FILE=%d/machine-key
Environment=XDG_CONFIG_HOME=/var/lib/app
StateDirectory=app
ExecStart=/usr/local/bin/secrets-chad -e app/prod run -- /opt/app/app-cli start --environment production
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

`run` fetches and verifies the environment at each start, then replaces itself with the application. A changed value
takes effect at the next restart: `sudo systemctl restart app`. For a value that must change without a restart, the
application reads it from the sidecar, `secrets-chad serve` ([run the sidecar](sidecar.md)). The master key and the
database URL are read once at start, so `run` is enough for them.

## Keep the master key when the application mails links or codes

authchad derives its ceremony and link keys from the master key. A new master key ends open ceremonies, emailed codes
and signed links. With email recovery or email identity, a person with a mail in their inbox then
finds that it no longer works. Keep one key per environment, and do not run `generate AUTH_CHAD_MASTER --overwrite`
while such mails can be open. Sessions and passkeys stay valid after a new key.

## Run the operator tasks

The authchad Loco adapter adds operator tasks to the application's own CLI. They need the master key, so run them with
`run`, on a computer or machine with access to the environment:

| Command | Does |
|---|---|
| `secrets-chad -e app/prod run -- cargo loco task auth_chad:invite email:jane@example.com` | Prints an invite link for one account. `mail:true` queues the mail instead |
| `secrets-chad -e app/prod run -- cargo loco task auth_chad:users` | Lists the accounts: ID, identifier, creation time, state |
| `secrets-chad -e app/prod run -- cargo loco task auth_chad:disable email:jane@example.com dry_run:true` | Shows what a disable would do. Without `dry_run:true`, ends every session and revokes the devices |
| `secrets-chad -e app/prod run -- cargo loco task auth_chad:enable email:jane@example.com` | Lets the account log in again |
| `secrets-chad -e app/prod run -- cargo loco task auth_chad:doctor` | Checks the deployment from the outside |

On the server, call the built binary instead of `cargo loco`: `/opt/app/app-cli task auth_chad:users`.
