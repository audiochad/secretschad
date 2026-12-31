# Recipes

> **Summary:** one short page per task, from a first login to CI, machines, coding agents and your own server.\
> **Key terms:** recipe, login, host, project, machine device, SECRETS_DEVICE, run time, sidecar, type, GitHub Action, agent, credential, verify, R2, self-host, branding, migration.\
> **Related:** [Flows](flows.md) · [Operation](operation.md) · [agent skill](../../skills/secrets-chad/SKILL.md)

Each recipe shows the commands for one task. Find the task in the table, copy the commands, and adapt the names. The
[flows](flows.md) explain what each command sends, and the [spec](../spec.md) has the exact rules.

## The recipes

| You need | Recipe |
|---|---|
| A first login, a project, secrets and `run` | [start](../recipes/start.md) |
| A team: add members, remove them, rotate, audit | [members](../recipes/sharing.md) |
| A server or another program that reads one environment | [machines](../recipes/machines.md) |
| A program that reads secrets at run time: when to use `run`, `get` or the sidecar; its API; lists and JSON values | [runtime](../recipes/runtime.md) |
| The sidecar as a systemd service or a Docker Compose container | [sidecar](../recipes/sidecar.md) |
| A GitHub Actions workflow with secrets | [github-actions](../recipes/github-actions.md) |
| A coding agent that uses secrets without seeing them | [agents](../recipes/agents.md) |
| A coding agent that creates a credential with another CLI and stores it | [cli-credentials](../recipes/cli-credentials.md) |
| A check that a stored credential works and is limited, without reading it | [verify](../recipes/verify.md) |
| S3 keys for one Cloudflare R2 bucket | [cloudflare-r2](../recipes/cloudflare-r2.md) |
| Your own server | [self-host](../recipes/self-host.md) |
| Your own product name, logo and colors on your server | [branding](../recipes/branding.md) |
| Secrets that are in AWS Secrets Manager now | [migrate](../recipes/migrate.md) |
| A Loco application with authchad: the master key, the database URL, SMTP, production, operator tasks | [loco-authchad](../recipes/loco-authchad.md) |

## Common commands

| Task | Command |
|---|---|
| Check the setup | `secrets-chad doctor` |
| Show or set the default host | `secrets-chad default-host [HOST]` |
| See the changes of a command before you make them | `secrets-chad --dry-run COMMAND` (`--json` for scripts) |
| See who is logged in | `secrets-chad whoami` |
| List names, versions and types | `secrets-chad ls` (`--json` for scripts) |
| Store a list or a JSON value | `secrets-chad set NAME --type list` (one item per line on stdin), `secrets-chad set NAME --type json` |
| Read one value with its type | `secrets-chad get NAME --json` |
| Run with secrets | `secrets-chad run -- CMD` |
| Serve secrets to programs on this host | `secrets-chad serve --socket PATH [--group G]` |
| Write a file | `secrets-chad export --format env\|json\|docker --out FILE [--merge]` |
| Own account activity | `secrets-chad activity` |
| Own devices | `secrets-chad device ls`, `device revoke ID`, `device rename ID\|NAME NEW_NAME` ([start](../recipes/start.md#rename-a-device)) |
| Move this device to a post-quantum (X-Wing) envelope | `secrets-chad device upgrade` ([start](../recipes/start.md#move-a-device-to-x-wing)) |
| Download the data of your account (no secret values) | `secrets-chad account export --out FILE` |
| Delete your account (you confirm with your passkey in the browser) | `secrets-chad account delete` |
| Delete a project you own (you confirm in its settings) | `secrets-chad project delete NAME` |
| Read the docs offline | `secrets-chad docs`, `secrets-chad docs <page>`, `secrets-chad docs --open` |

## Exit codes

| Code | Meaning |
|---|---|
| 1 | Other error, or `check` found missing names |
| 2 | Wrong arguments, or a person must act |
| 3 | No host, not logged in, or the device was revoked |
| 4 | Not allowed |
| 5 | Not found |
| 6 | Integrity error: a signature or a check failed, and the server may be lying. Stop |
| 7 | Network or server error |
| 8 | An owner must rotate keys first |
| 9 | Refused for a coding agent, because it would show a secret or it is for a person only (`account delete`, `project delete`) |
