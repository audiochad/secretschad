# Coding agents

> **Summary:** let a coding agent set up and use secrets without a value in its context.

`secrets-chad agent` prints the guide for agents; the same text is in
[`skills/secrets-chad/SKILL.md`](../../skills/secrets-chad/SKILL.md). Install it as a skill, or point the agent at the
command.

When the CLI detects an agent (`SECRETS_AGENT=1`, or variables that known agents set):

| Command | Behavior |
|---|---|
| `get`, `export` to the terminal, `machine create` without `--out` or `--github` | Refused with exit code 9 |
| `run` | Replaces each value in the command's output with `[NAME]`, including its lines, JSON and base64 forms |
| `share` (add a member) | Refused: a person compares the fingerprint |

The agent can still fill secrets without seeing them:

```sh
secrets-chad generate SESSION_KEY
secrets-chad request DATABASE_URL STRIPE_KEY     # prints a link; a person enters the values in the browser
secrets-chad run -- npm test
```

When a provider's CLI creates the credential (an API token, S3 keys), pipe its output into `set`:
[store a credential from a CLI](cli-credentials.md), with [Cloudflare R2 keys](cloudflare-r2.md) as an example.
Then [verify](verify.md) that it works, still without reading it.

Before a change, the agent runs it with `--dry-run` and shows a large plan to the person:

```sh
secrets-chad --dry-run import .env               # create DATABASE_URL, replace SESSION_KEY v3 -> v4
```

Without a host, commands exit 3 and name the choices; a person logs in. To move secrets from AWS Secrets Manager, see
[migrate](migrate.md).

The masking prevents accidents; an agent that wants to can transform a value to get around it. The real boundary is
access: give the agent's machine a device with read access to one environment ([machines](machines.md)).

Spec: [§11.11](../spec.md#1111-coding-agents).
