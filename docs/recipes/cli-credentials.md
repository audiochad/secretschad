# Store a credential that another CLI creates

> **Summary:** for coding agents: create an API key or token with a provider's CLI and store it, with no value in the agent's context.\
> **Key terms:** pipe, shell variable, jq, derived value, trailing newline, environment.\
> **Related:** [Coding agents](agents.md) · [Verify a secret](verify.md) · [Cloudflare R2 keys](cloudflare-r2.md) · [§11.11](../spec.md#1111-coding-agents)

Many providers create a credential with a CLI command that prints it once, often in a JSON response. A coding agent
reads every line that a command prints, so the response must go into `secrets-chad set` and nowhere else. This recipe
keeps the response in a shell variable, checks its shape without printing it, and pipes each field into its own secret.
Do not ask a person to paste a value that a command can create.

## Before you start

- Log in to the provider's CLI with an account that can create the credential. A person does this when the login is
  interactive.
- Create the environment first, one environment per deployment target:

```sh
secrets-chad -p shop env ls
secrets-chad -p shop env create staging
```

## Run it as one command

A coding agent often starts a new shell for each command, so a shell variable does not survive to the next command.
Create the credential, store it and unset the variable in one command or one script. Turn on `pipefail`, so that an
error in any part of a pipe stops the script.

```sh
set -eu -o pipefail
out=$(provider keys create --name shop-staging --json)          # captured; nothing is printed
printf '%s' "$out" | jq -e '.id and .secret' >/dev/null \
  || { printf '%s' "$out" | jq -c keys; exit 1; }                # on failure, only the key names
printf '%s' "$out" | jq -j .id     | secrets-chad -e shop/staging set PROVIDER_KEY_ID
printf '%s' "$out" | jq -j .secret | secrets-chad -e shop/staging set PROVIDER_SECRET
unset out
secrets-chad -e shop/staging ls                                  # names and versions, no value
```

- `printf '%s'` is a shell builtin: the value is never in a process argument list. `echo "$out"` can change backslashes.
- When the shape check fails, print `jq -c keys` (the field names) or the HTTP status. Never print the raw output: an
  error response can hold the credential.
- When the command fails, its error message goes to stderr. Read it: a provider does not put a new credential in an
  error.

## Values that come from the response

A provider sometimes gives a value that the program must change before use. Do the change in the pipe, before
`secrets-chad set`:

| The program needs | Pipe |
|---|---|
| One field | `jq -j .field` |
| A field in a nested object | `jq -j .result.credentials.secret` |
| The SHA-256 of a field, in hex | `jq -j .value \| sha256sum \| cut -d' ' -f1 \| tr -d '\n'` |
| A field in base64 | `jq -j .value \| base64 -w0` |
| A connection URL from parts | `jq -j '"postgres://\(.user):\(.password)@\(.host)/app"'` |
| A JSON object | `jq -c .credentials \| secrets-chad set NAME --type json` |

`jq -j` writes no newline. `secrets-chad set` removes one trailing newline from stdin, and keeps every other character.
`sha256sum` prints the hash, two spaces and `-`, so `cut` keeps only the hash.

## Check the result

```sh
secrets-chad -e shop/staging ls                  # the names are there
secrets-chad -e shop/staging check               # every name in .secrets.toml is there
```

Then prove that the credential works, still without reading it: [verify](verify.md).

## When you replace a credential

Store the new credential, verify it, deploy, and then revoke the old one with the provider's CLI. `set` on an existing
name stores a new version; `secrets-chad ls` shows the version number.
