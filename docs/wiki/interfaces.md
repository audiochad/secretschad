# Interfaces

> **Summary:** the traits where the parts of secretschad meet: the server's ports, the hooks into authchad, the client's transport, and the CLI's adapters.\
> **Key terms:** port, Ports, Store, ProjectStore, Random, AuditBuffer, Entitlements, Limits, MailTransport, Rules, Hooks, Http, KeyDirectory, Gh, Aws, Opener, Monotonic.\
> **Related:** [Map](map.md) · [Data](data.md) · [AGENTS.md](../../AGENTS.md)

Every side effect in secretschad is a trait that the caller injects, used through generic parameters. On the server, the
use cases in `App<P: Ports>` name six ports: a store, a clock, a random source, an audit buffer, the entitlements and a mail transport. The stores and the
test fakes implement them. authchad's account API calls back into this application through its `Hooks` trait, which
`Rules` implements. Clients reach the server through authchad's `Http` trait, so the same client code runs in the CLI
and in the browser.

```mermaid
flowchart LR
    subgraph http [secrets-server-http]
        R[routes]
        H[Rules: authchad Hooks]
    end
    subgraph app [secrets-server-app]
        A["App, generic over Ports"]
    end
    S[(Store: SQLite, PostgreSQL, MemStore)]
    C[Clock + Random]
    B[AuditBuffer]
    E[Entitlements: Limits]
    M[MailTransport: SMTP, MemoryMail]
    R --> A
    H --> A
    A --> S
    A --> C
    A --> B
    A --> E
    A --> M
```

## Server ports

| Trait | Methods | Implemented by |
|---|---|---|
| `Ports` | Names the six types: `Store`, `Clock`, `Random`, `Audit`, `Entitlements`, `Mail` | `secrets-server`'s wiring; `MemPorts` in tests |
| `Store` | `Health` + `KeyStore` + `ProjectStore` + `ProfileStore` + `AuditStore` + authchad's `Reader` | Blanket: any type with all six |
| `Health` | `ping` | Both stores, `MemStore` |
| `KeyStore` | `keys` by fingerprint, `put_keys` (adds an X-Wing key to a stored key set that has none; never replaces one) | Both stores, `MemStore` |
| `ProjectStore` | Log entries, wraps, `wrap_slots` (by suite), records, `commit(Batch)`, `projects_for`, `projects` (all), `rotation_required` | Both stores, `MemStore` |
| `ProfileStore` | `profile`, `prune_expired` | Both stores, `MemStore` |
| `AuditStore` | `append_audit`, `audit` (one page), `prune_audit` | Both stores, `MemStore` |
| `Random` | `fill(buf)` | The OS random source; `SeqRandom` in tests |
| `AuditBuffer` | `push`, `take`, `restore`: read events wait in memory and are stored once per second | `MemoryAuditBuffer` |
| `Entitlements` | `limits` of an account; `check` of one `Ask` (default: the limits) | `Limits`, the `[limits]` of `server.toml` |
| `MailTransport` | `send(message)`: one message with a text and an HTML part; an error tries again later. authchad's `auth_chad_mail::Transport` | `ServerMail` in `secrets-server` (authchad's SMTP sender, TLS only, or off); `MemoryMail` in tests, which keeps the messages |

A new storage backend implements these traits and runs `secrets_store_tests::conformance!` in its tests.

```rust
use secrets_core::id::{Id, Project};
use secrets_server_app::{ProjectStore, StoreError};

async fn log_length<S: ProjectStore>(store: &S, project: &Id<Project>) -> Result<usize, StoreError> {
    Ok(store.log_entries(project).await?.len())
}
```

A test assembles the ports from fakes:

```rust
use std::sync::atomic::{AtomicU8, Ordering};

use secrets_core::ports::FixedClock;
use secrets_server_app::{Limits, MemoryAuditBuffer, MemoryMail, Ports, Random};
use secrets_store_tests::MemStore;

struct Counting(AtomicU8);

impl Random for Counting {
    fn fill(&self, buf: &mut [u8]) {
        buf.fill(self.0.fetch_add(1, Ordering::Relaxed)); // tests only
    }
}

struct TestPorts;

impl Ports for TestPorts {
    type Store = MemStore;
    type Clock = FixedClock;
    type Random = Counting;
    type Audit = MemoryAuditBuffer;
    type Entitlements = Limits;
    type Mail = MemoryMail;
}
```

`secrets_store_tests::fixtures::mem_app()` builds a whole `App` this way; `limited_app(limits)` sets the limits.

## Entitlements

`Entitlements` decides what an account may create. `App` asks it before each change that makes a counted number grow:
a new project, a new environment, a new member, a grant to a new machine, or a new owner. The `Ask` holds an account
ID, its admin flag, the project, the `Limit`, the counts before and after the change, and `creates` (the change
creates the project). It holds no secret content. `Ask.account` is:

| `Limit` | `Ask.account` |
|---|---|
| `ProjectsPerAccount` | The account that owns one project more: the creator of a new project (`creates`), or a user who becomes an owner of an existing one |
| `EnvsPerProject`, `MembersPerProject`, `MachinesPerProject` | The project's first current owner (`first_owner`): of the current owners, the one who became an owner first in the log |

The answer is `Ok(())` or a `Refusal`:

| `Refusal` | HTTP answer |
|---|---|
| `AdminsOnly` | `403 {"error":"projects_admins_only"}` |
| `Limit { limit, max }` | `403 {"error":"limit_reached","limit":"…","max":N}`, with `"user_id"` when a new owner other than the caller is over `projects_per_account` |
| `Denied(Denial)` | The status of the `Denial` (`403`, `402` or `429`) and `{"error":"<code>","message":"…","limit":"…"}`; `message` and `limit` only when set. `Limits` never answers it |

`limits` answers the `Limits` of one account; `GET /v1/me` shows them, so a client can hide what the account may not
do. `check` has a default body that applies those limits; an implementation overrides it to answer
`Refusal::Denied` for rules of its own. The count and the change are one commit: the log head guards the counts of a
project, and `Batch::projects_seen` guards the projects of each counted account
([spec §14.3](../spec.md#143-limits-and-abuse-controls)).

A `Denial` holds a `DenyStatus` (`Forbidden`, `PaymentRequired` or `TooManyRequests`), a code, an optional message
and an optional `Limit`. `Denial::new` answers `None` unless the code is 1 to 48 of `a`–`z`, `0`–`9` and `_`, and the
message is plain text of 1 to 200 characters with no control character and no space at either end. The HTTP layer
therefore sends only valid values. Clients show the message as plain text; without one, they say that the server
refused the change, with the code.

`Limits`, built from the `[limits]` section of `server.toml`, is the default implementation. An operator with other
rules writes another one in their own binary, which depends on these crates.

```rust
use std::borrow::Cow;

use secrets_core::id::{Id, User};
use secrets_server_app::{Ask, Denial, DenyStatus, Entitlements, Limits, Refusal, check};

/// During a maintenance freeze, nobody creates a project; the other limits stay the defaults.
struct Freeze {
    on: bool,
}

impl Entitlements for Freeze {
    async fn limits(&self, _: &Id<User>, _: bool) -> Limits {
        Limits::default()
    }

    async fn check(&self, ask: &Ask<'_>) -> Result<(), Refusal> {
        let message = Cow::Borrowed("New projects are possible again after the maintenance.");
        match Denial::new(DenyStatus::Forbidden, "frozen", Some(message), None) {
            Some(denial) if self.on && ask.creates => Err(Refusal::Denied(denial)),
            _ => check(&self.limits(ask.account, ask.admin).await, ask),
        }
    }
}
```

## Hooks into authchad

`Rules<P>` in `crates/server-http/src/auth.rs` implements authchad's `Hooks`. authchad decides the account step;
`Rules` adds this application's checks and rows to the same transaction.

| Hook | What secretschad does there |
|---|---|
| `commit_signup` | Reads the identity public keys from the signup's `app` field and stores the profile, with the address of the invite, with authchad's writes. An invite without an address creates nothing |
| `valid_names` | No identifier (a signup takes the invite's address), an email address, or an old handle; and a display name |
| `invite_data`, `may_invite` | `invite_data` refuses every invite of the account API: invites come from `POST /v1/invites` and the host. `may_invite` lets users with the admin flag list and cancel them |
| `find_account` | A recovery names the account by its address in any case, or by its old handle while it has none |
| `commit_recovery` | Adds the "recovery key used" notice to the commit of a recovery |
| `commit_identifier` | A new address from a mailed code (`me/identifier`): writes the display form to the profile with authchad's writes |
| `open_invite_data` | The data of the invite of an open signup: the address as written, the open flag, never the admin flag |
| `commit_delete` | An account deletion (`me/delete`): reads the signed leaves from the request's `app` field (`{projects}`), refuses an account without an address, the only owner of a project, the last enabled admin and leaves that are not one per project, then appends the leaves (which mark the environments for rotation) and deletes the profile with authchad's writes (which delete the envelopes) |
| `export_data` | The `app` part of an account export (`me/export`): `{email, display_name}` from the profile |
| `send` | Sends a queued mail: of this application (`Mail::App`), or a code mail of authchad's email flows (`Mail::Code`, `Mail::Known`, `Mail::Changed`). Renders this application's template and calls the `MailTransport` |
| `may_request_device`, `device_kind` | Checks the scope grammar and the device keys; the scope decides user or machine |
| `may_approve` | A machine request for a project is visible only to its owners |
| `commit_approve` | A user device: the sealed identity key, to the key of its data for the suite (a device approved again may have data from before X-Wing keys). A machine: the signed `device_grant` entries and wraps. With the "new device" notice, or the "device approved again" notice for a device approved again. One transaction |
| `commit_revoke`, `commit_undo` | Marks the user's environments `rotation_required`; authchad's writes delete the device envelopes |
| `commit_rename` | A rename on the account API (`PATCH /v1/auth/devices/{id}`): only the caller's own user devices; a machine is refused, because the owners of the project that approved it rename it (`PATCH /v1/projects/{p}/devices/{d}`, `App::rename_machine`, `renamed_here`) |
| `notice_address` | The address for authchad's passkey notice: the profile's address, with the `passkey` notice on |

The full contract of each hook is on authchad's [interfaces page](https://github.com/audiochad/auth-chad/blob/main/docs/wiki/interfaces.md#hooks).

## Other server traits

| Trait | Purpose |
|---|---|
| `Fail` | Turns an application failure into the `{"error": code}` answer of a route |
| `LogSink` | Receives the optional request log, one line per request; `NoLog` discards it |
| `Disk` | The files `secrets-server setup` writes: it reads the `--logo` file (at most a given size), checks that no output file exists, then creates each one new, or with `--dry-run` lists them; `StdDisk` in the binary, a map in tests |

## Shared traits in `secrets-core`

| Trait | Purpose |
|---|---|
| `Clock` | The current time, injected so tests are exact; `FixedClock` for tests |
| `KeyDirectory` | Public keys by fingerprint, so log validation can verify entries of past members; implemented for `[PublicKeys]` |
| `IdKind` | The type prefix of an ID (`usr_`, `prj_`, `env_`, `dev_`, `sec_`, `inv_`) |

## Client traits

`secrets-client` re-exports authchad's client traits, so one transport serves the account API and this application's
routes.

| Trait | You give | In the browser |
|---|---|---|
| `Http` | `send(request) -> response` | authchad's `browser::Fetch` |
| `Clock`, `Draws` | Time and random bytes | The system |

The CLI's `adapters.rs` implements them with `ureq` and the OS. Its TLS provider is rustls with `aws-lc-rs`, which
offers the hybrid key exchange X25519MLKEM768 first and X25519 as fallback. The server's SMTP sender (authchad's
`auth-chad-mail`) does the same: the server installs no process-wide rustls provider, so `lettre` takes `aws-lc-rs`.
The PostgreSQL store gives `tokio-postgres-rustls` a configuration with its own `tls_provider` (`aws-lc-rs`, the same
group order). Tests run the real router in memory through the same
traits.

## CLI adapters

| Trait | Purpose | Real implementation |
|---|---|---|
| `Gh` | Runs the GitHub CLI with input on stdin, for `machine create --github` | `SystemGh` |
| `Aws` | Runs the AWS CLI and returns its output in memory that is cleared, for `import --from aws:` | `SystemAws` |
| `Opener` | Opens an address in the person's browser | `SystemBrowser` |
| `Monotonic` | A monotonic clock in milliseconds, for the TTL of `serve` | `Since` |

`serve` gets its fetch as a closure, so the cache rules in `serve.rs` are pure functions of the time and the result of
each fetch.

Every change to the server or to a local file goes through `Effects` (`effects.rs`). The CLI's `Client` keeps its `Api`
private, so a command cannot send a change past it. With `--dry-run`, `Effects` records each change and makes none.

## Where the details are

- The ports and the `Batch` type: `crates/server-app/src/ports.rs`.
- The hooks: `crates/server-http/src/auth.rs`.
- The client API: `crates/client/src/lib.rs`, and authchad's [client recipe](https://github.com/audiochad/auth-chad/blob/main/docs/recipes/client.md).
