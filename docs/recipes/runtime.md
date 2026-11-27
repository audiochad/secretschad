# Fetch secrets at run time

> **Summary:** choose how a program gets its secrets: `run` at start, `get` from a script, or the sidecar `secrets-chad serve`; read lists and JSON values.\
> **Key terms:** machine key, run, get, rotation, restart, type, list, JSON value, sidecar, Unix socket, TTL.\
> **Related:** [Machines](machines.md) · [Run the sidecar](sidecar.md) · [§11.4](../spec.md#114-secret-commands) · [§11.13](../spec.md#1113-serve) · [§5.6](../spec.md#56-secret-names-and-values)

This recipe shows how a program on a server, in CI or in a script reads its secrets. Most programs read their
configuration once at start, and `secrets-chad run` covers them with no extra process. A script reads one value with
`secrets-chad get`. A program that must see a changed value without a restart asks a local process that fetches for
it: the sidecar, `secrets-chad serve`. Every way decrypts on the machine, with the machine's own key.

## Choose a way

| The program | Use |
|---|---|
| Reads its configuration once at start | `secrets-chad run -- PROGRAM` (the default; no sidecar) |
| Is a CI job, a cron job or a script | `secrets-chad run`, or `secrets-chad get NAME` for one value |
| Must pick up a changed value without a restart, fetches a large JSON secret when it needs it, or shares one machine key with other processes on the host | The sidecar, `secrets-chad serve` (see [the sidecar](#the-sidecar)) |

## Give the machine its own key

Each machine gets a machine key with read access to one environment. A person approves it once in the browser.

```sh
secrets-chad machine create web1 -e shop/prod --out web1.key     # on a computer with a login
```

Copy `web1.key` to the machine with mode `0600`. Point `SECRETS_DEVICE_FILE` at it, or give its content in
`SECRETS_DEVICE`, from a file that only
the service user can read. Never put the key in the repository. [Machines](machines.md) has the details and shows how
to revoke a key.

## Start the program with run

```sh
SECRETS_DEVICE_FILE=/etc/shop/web1.key secrets-chad -e shop/prod run -- ./server
```

`run` fetches and verifies the environment, sets one environment variable per secret, and replaces itself with the
program. No value is written to disk. `--only NAME,…` limits the variables, and `--prefix` adds a prefix to their
names. In a systemd unit, put the same command in `ExecStart=`.

## Read one value with get

```sh
export SECRETS_DEVICE_FILE=/etc/shop/web1.key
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
program needs no restart after it. A program that must use a changed value without a restart reads it from the
sidecar.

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

## The sidecar

`secrets-chad serve` runs on the host next to the program. It holds the machine key, fetches and verifies one
environment the same way as `get`, and answers HTTP requests on a Unix socket. It has no TCP listener.

```sh
export SECRETS_DEVICE_FILE=/etc/shop/web1.key
secrets-chad -e shop/prod serve --socket /run/shop-secrets/secrets.sock --ttl 30 --group shop
```

| Option | Does |
|---|---|
| `--socket PATH` | The socket to create. Its directory must exist and belong to the user of the sidecar or to root. Only its owner may write to it, except in a directory of root with the sticky bit, such as `/tmp` |
| `--ttl SECONDS` | How old the values may be before a request fetches again: 5 to 3600, default 30 |
| `--group NAME` | Members of this group may connect too: a name or a numeric ID. The socket gets mode `0660` instead of `0600` |
| `-e PROJECT/ENV` | The environment, chosen as for other commands: `-e`, `SECRETS_ENV`, or `.secrets.toml` |

It runs in the foreground. `SIGTERM` or `SIGINT` removes the socket and exits with code 0. [Run the
sidecar](sidecar.md) has a systemd unit and a Docker Compose file.

### The API

Every route is a `GET`. A request has no body and its headers fit in 8 KiB. Each connection carries one request.

| Request | Answer |
|---|---|
| `GET /v1/secrets` | A JSON array of `{"name", "type", "version"}`, without values |
| `GET /v1/secrets/NAME` | The value as `text/plain; charset=utf-8`. A `list` or a `json` value is its JSON text |
| `GET /v1/secrets/NAME` with `Accept: application/json`, or `GET /v1/secrets/NAME?format=json` | `{"name", "type", "version", "value"}`. The value of a `list` or a `json` secret is the JSON array or value itself |
| `GET /healthz` | `ok` while the sidecar has verified values to serve |

Every answer has `Cache-Control: no-store`. The answer for one name also has `X-Secret-Version` and `X-Secret-Type`.
An error is JSON, such as `{"error":"not_found"}`:

| Status | Error | Cause |
|---|---|---|
| 400 | `bad_request` | A request body, or a query other than `format=json` |
| 404 | `not_found` | An unknown path, or no secret with this name |
| 403 | `peer_not_allowed` | The connecting process is neither the user of the sidecar nor in the group of `--group` |
| 405 | `method_not_allowed` | A method other than `GET` |
| 431 | | Request headers larger than 8 KiB |
| 503 | `unverified` | The first fetch has not finished |
| 503 | `unreachable` | The secrets server could not be reached for more than 10 TTLs |
| 503 | `integrity` | The last fetch failed verification |
| 503 | `revoked`, `no_access` | The device was revoked, or lost access to the environment. The sidecar exits |

### Read it with curl

```sh
curl --unix-socket /run/shop-secrets/secrets.sock http://localhost/v1/secrets
curl --unix-socket /run/shop-secrets/secrets.sock http://localhost/v1/secrets/DATABASE_URL
curl --unix-socket /run/shop-secrets/secrets.sock -H 'Accept: application/json' http://localhost/v1/secrets/SERVICE_CONFIG
```

The host name in the URL is ignored. Keep the answers in memory, and do not write them to a log or a file.

### Read it from code

Python, with the standard library:

```python
import http.client, json, socket

class SidecarConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect("/run/shop-secrets/secrets.sock")

def secret(name):
    conn = SidecarConnection("localhost")
    conn.request("GET", f"/v1/secrets/{name}", headers={"Accept": "application/json"})
    answer = conn.getresponse()
    if answer.status != 200:
        raise RuntimeError(f"sidecar answered {answer.status}")
    return json.loads(answer.read())["value"]
```

Node.js:

```js
const http = require("node:http");

function secret(name) {
  return new Promise((resolve, reject) => {
    const options = { socketPath: "/run/shop-secrets/secrets.sock", path: `/v1/secrets/${name}`,
                      headers: { Accept: "application/json" } };
    http.get(options, (res) => {
      let body = "";
      res.on("data", (chunk) => (body += chunk));
      res.on("end", () => (res.statusCode === 200 ? resolve(JSON.parse(body).value)
                                                   : reject(new Error(`sidecar answered ${res.statusCode}`))));
    }).on("error", reject);
  });
}
```

Ask the sidecar each time the program needs the value, or keep the value for a short time. The sidecar fetches from the
server at most once per TTL, so frequent requests cost no extra server requests.

### Security model

- **Who can connect.** The socket has mode `0600`, or `0660` with `--group`. On Linux and macOS, the sidecar also reads
  the user and group of each connecting process from the kernel (`SO_PEERCRED` on Linux, `getpeereid` on macOS). It
  accepts the user that runs the sidecar, and with `--group`, a process whose primary group is the group or a user that
  the user database lists as a member. It answers every other connection with `403 peer_not_allowed`. The group
  members are read from `/etc/group` and `/etc/passwd` at start. The kernel gives only the primary group of the
  process, so a group that the process gets in another way (`newgrp`, Compose `group_add`) does not count. Make the
  group the primary group of the program, or list its user in `/etc/group` before the sidecar starts.
- **What the cache holds.** The decrypted names and values of one environment, in memory that is cleared when it is
  freed. Nothing is written to disk except the pins in the configuration directory, which hold no value. A request
  after the TTL fetches again before it answers.
- **When the server cannot be reached.** The sidecar serves the last verified values for at most 10 TTLs, then answers
  503 `unreachable` until a fetch succeeds.
- **On an integrity error.** The sidecar drops the values and answers 503 `integrity` until a fetch verifies again.
- **On revocation.** When the server says that the device is revoked, the sidecar answers 503 `revoked`, removes the
  socket and exits with code 3. When the device lost its grant on the environment (`machine revoke`), it answers 503
  `no_access` and exits with the code of the failure, usually 5.
- **Who can read values.** Every process that can connect can read every secret of the environment. Give the
  sidecar its own machine key with read access to one environment. A coding agent cannot start the sidecar: `serve`
  exits with code 9 for an agent.

## Why the server cannot return plaintext

The server never holds an environment key. It stores encrypted records and checks signatures, and it cannot decrypt a
name, a value or a type. An HTTP endpoint that returns a value in plaintext would need the key on the server, and then
a person who controls the server could read every secret. So the decryption runs on the machine: in the CLI, in a
process that `run` starts, or in the sidecar.

Spec: [§5.6 Secret names and values](../spec.md#56-secret-names-and-values), [§11 CLI](../spec.md#11-cli).
