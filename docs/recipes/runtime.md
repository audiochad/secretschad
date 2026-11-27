# Fetch secrets at run time

> **Summary:** choose how a program gets its secrets: `run` at start, `get` from a script, or a sidecar (planned); read lists and JSON values.\
> **Key terms:** machine key, run, get, rotation, restart, type, list, JSON value, sidecar.\
> **Related:** [Machines](machines.md) · [Start](start.md) · [§11.4](../spec.md#114-secret-commands) · [§5.6](../spec.md#56-secret-names-and-values)

This recipe shows how a program on a server, in CI or in a script reads its secrets. Most programs read their
configuration once at start, and `secrets-chad run` covers them with no extra process. A script reads one value with
`secrets-chad get`. A program that must see a changed value without a restart needs a local process that fetches for
it: the sidecar, which is planned. Every way decrypts on the machine, with the machine's own key.

## Choose a way

| The program | Use |
|---|---|
| Reads its configuration once at start | `secrets-chad run -- PROGRAM` (the default; no sidecar) |
| Is a CI job, a cron job or a script | `secrets-chad run`, or `secrets-chad get NAME` for one value |
| Must pick up a changed value without a restart, fetches a large JSON secret when it needs it, or shares one machine key with other processes on the host | The sidecar, `secrets-chad serve` (**planned**, see [the sidecar](#the-sidecar-planned)) |

## Give the machine its own key

Each machine gets a machine key with read access to one environment. A person approves it once in the browser.

```sh
secrets-chad machine create web1 -e shop/prod --out web1.key     # on a computer with a login
```

Copy `web1.key` to the machine with mode `0600`. Give its content to the CLI in `SECRETS_DEVICE`, from a file that only
the service user can read. Never put the key in the repository. [Machines](machines.md) has the details and shows how
to revoke a key.

## Start the program with run

```sh
SECRETS_DEVICE="$(cat /etc/shop/web1.key)" secrets-chad -e shop/prod run -- ./server
```

`run` fetches and verifies the environment, sets one environment variable per secret, and replaces itself with the
program. No value is written to disk. `--only NAME,…` limits the variables, and `--prefix` adds a prefix to their
names. In a systemd unit, put the same command in `ExecStart=`.

## Read one value with get

```sh
export SECRETS_DEVICE="$(cat /etc/shop/web1.key)"
secrets-chad -e shop/prod get DATABASE_URL                # the value, with no newline when stdout is a pipe
secrets-chad -e shop/prod get SERVICE_CONFIG --json       # {"name":"SERVICE_CONFIG","type":"json","value":{…}}
```

`get NAME --json` prints the name, the type and the value. The value of a `list` or a `json` secret is the JSON array
or value itself, so a script can pass the output to `jq`:

```sh
secrets-chad -e shop/prod get ALLOWED_HOSTS --json | jq -r '.value[]'
```

Keep the output of `get` in memory. Do not write it to a log or a file.

## Pick up a changed value

A program that `run` started has the values of its start. After a person changes a value with `set`, `import` or the
web app, restart the program to give it the new value:

```sh
printf %s "$NEW_KEY" | secrets-chad -e shop/prod set STRIPE_KEY
sudo systemctl restart shop                               # ExecStart= runs secrets-chad run again
```

A key rotation (`secrets-chad rotate`) changes the environment key and leaves the values as they are, so a running
program needs no restart after it. A program that must use a changed value without a restart needs the sidecar.

## Read lists and JSON values

Each secret has a type: `string`, `list` or `json`. In the environment of the program, every type is text:

| Type | Text in the variable | Stored by |
|---|---|---|
| `string` | The value as given | `secrets-chad set NAME`, `generate` |
| `list` | A compact JSON array of strings, numbers and booleans: `["a.example.com","b.example.com"]` | `secrets-chad set NAME --type list`, `import` of an array |
| `json` | A JSON value as written: `{"region":"eu","retries":[1,2,4]}` | `secrets-chad set NAME --type json`, `import --whole` |

Parse a `list` or a `json` value with the JSON parser of the language:

```python
import json, os

hosts = json.loads(os.environ["ALLOWED_HOSTS"])      # a list of str, int, float and bool
config = json.loads(os.environ["SERVICE_CONFIG"])    # any JSON value
```

```js
const hosts = JSON.parse(process.env.ALLOWED_HOSTS);
const config = JSON.parse(process.env.SERVICE_CONFIG);
```

The CLI and the web app check the value on every write. A `list` item that is an object, an array or `null`, text that
is not JSON, and JSON that nests deeper than 32 levels are refused, so the program can rely on the form. `export
--format json` writes every value as a JSON string, also a `list` or a `json` value, because an export holds
environment variables. A client from before types cannot read a `list` or a `json` secret: it stops with an integrity
error. Update every CLI that reads the environment before you store one.

## The sidecar (planned)

`secrets-chad serve` is **planned**. It will run on the host next to the program, hold the machine key, fetch and
verify the environment, and give values to local processes on request. It covers a program that must see a changed
value without a restart, fetches a large JSON secret only when it needs it, or shares one machine key with other
processes on the host. Until it exists, use `run` and restart the program after a change.

## Why the server cannot return plaintext

The server never holds an environment key. It stores encrypted records and checks signatures, and it cannot decrypt a
name, a value or a type. An HTTP endpoint that returns a value in plaintext would need the key on the server, and then
a person who controls the server could read every secret. So the decryption runs on the machine: in the CLI, in a
process that `run` starts, or in the planned sidecar.

Spec: [§5.6 Secret names and values](../spec.md#56-secret-names-and-values), [§11 CLI](../spec.md#11-cli).
