# Interfaces

> **Summary:** the traits where the parts of secretschad meet: the server's ports, the hooks into auth-chad, the client's transport, and the CLI's adapters.\
> **Key terms:** port, Ports, Store, ProjectStore, Random, AuditBuffer, Entitlements, Limits, MailTransport, Rules, Hooks, Http, KeyDirectory, Gh, Aws, Opener, Monotonic.\
> **Related:** [Map](map.md) · [Data](data.md) · [AGENTS.md](../../AGENTS.md)

Every side effect in secretschad is a trait that the caller injects, used through generic parameters. On the server, the
use cases in `App<P: Ports>` name six ports: a store, a clock, a random source, an audit buffer, the entitlements and a mail transport. The stores and the
test fakes implement them. auth-chad's account API calls back into this application through its `Hooks` trait, which
`Rules` implements. Clients reach the server through auth-chad's `Http` trait, so the same client code runs in the CLI
and in the browser.

```mermaid
flowchart LR
    subgraph http [secrets-server-http]
        R[routes]
        H[Rules: auth-chad Hooks]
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
| `Store` | `Health` + `KeyStore` + `ProjectStore` + `ProfileStore` + `AuditStore` + auth-chad's `Reader` | Blanket: any type with all six |
| `Health` | `ping` | Both stores, `MemStore` |
| `KeyStore` | `keys` by fingerprint, `put_keys` | Both stores, `MemStore` |
| `ProjectStore` | Log entries, wraps, records, `commit(Batch)`, `projects_for`, `rotation_required` | Both stores, `MemStore` |
| `ProfileStore` | `profile`, `device_envelope`, `prune_expired` | Both stores, `MemStore` |
| `AuditStore` | `append_audit`, `audit` (one page), `prune_audit` | Both stores, `MemStore` |
| `Random` | `fill(buf)` | The OS random source; `SeqRandom` in tests |
| `AuditBuffer` | `push`, `take`, `restore`: read events wait in memory and are stored once per second | `MemoryAuditBuffer` |
| `Entitlements` | `limits` of an account; `check` of one `Ask` (default: the limits) | `Limits`, the `[limits]` of `server.toml` |
| `MailTransport` | `send(message)`: one message with a text and an HTML part; an error tries again later | `Smtp` (lettre, TLS only) and `ServerMail::Off` in `secrets-server`; `MemoryMail` in tests, which keeps the messages |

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
| `PaymentRequired { limit }` | `402 {"error":"payment_required","limit":"…"}`; `Limits` never answers it |

`limits` answers the `Limits` of one account; `GET /v1/me` shows them, so a client can hide what the account may not
do. `check` has a default body that applies those limits; an implementation overrides it to answer
`PaymentRequired`. The count and the change are one commit: the log head guards the counts of a project, and
`Batch::projects_seen` guards the projects of each counted account ([spec §14.3](../spec.md#143-limits-and-abuse-controls)).

`Limits`, built from the `[limits]` section of `server.toml`, is the default implementation. An operator who charges
for the service writes another one in their own binary, which depends on these crates. Payment code stays out of this
repository.

```rust
use secrets_core::id::{Id, User};
use secrets_server_app::{Ask, Entitlements, Limit, Limits, Refusal};

/// Accounts on the free plan have one project; more need a payment.
struct Plans;

impl Entitlements for Plans {
    async fn limits(&self, _: &Id<User>, _: bool) -> Limits {
        Limits { projects_per_account: 1, ..Limits::default() }
    }

    async fn check(&self, ask: &Ask<'_>) -> Result<(), Refusal> {
        let max = self.limits(ask.account, ask.admin).await.max(ask.limit);
        if ask.limit == Limit::ProjectsPerAccount && max != 0 && ask.after > max {
            return Err(Refusal::PaymentRequired { limit: ask.limit });
        }
        Ok(())
    }
}
```

## Hooks into auth-chad

`Rules<P>` in `crates/server-http/src/auth.rs` implements auth-chad's `Hooks`. auth-chad decides the account step;
`Rules` adds this application's checks and rows to the same transaction.

| Hook | What secretschad does there |
|---|---|
| `commit_signup` | Reads the identity public keys from the signup's `app` field and stores the profile, with the address of the invite, with auth-chad's writes. An invite without an address creates nothing |
| `valid_names` | No identifier (a signup takes the invite's address), an email address, or an old handle; and a display name |
| `invite_data`, `may_invite` | `invite_data` refuses every invite of the account API: invites come from `POST /v1/invites` and the host. `may_invite` lets users with the admin flag list and cancel them |
| `find_account` | A recovery names the account by its address in any case, or by its old handle while it has none |
| `commit_recovery` | Adds the "recovery key used" notice to the commit of a recovery |
| `send` | Sends a queued mail of this application (`Mail::App`): renders the template and calls the `MailTransport` |
| `may_request_device`, `device_kind` | Checks the scope grammar and the device keys; the scope decides user or machine |
| `may_approve` | A machine request for a project is visible only to its owners |
| `commit_approve` | A user device: the sealed identity key. A machine: the signed `device_grant` entries and wraps. With the "new device" notice. One transaction |
| `commit_revoke`, `commit_undo` | Deletes envelopes and marks the user's environments `rotation_required` |

The full contract of each hook is on auth-chad's [interfaces page](https://github.com/audiochad/auth-chad/blob/main/docs/wiki/interfaces.md#hooks).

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

`secrets-client` re-exports auth-chad's client traits, so one transport serves the account API and this application's
routes.

| Trait | You give | In the browser |
|---|---|---|
| `Http` | `send(request) -> response` | auth-chad's `browser::Fetch` |
| `Clock`, `Draws` | Time and random bytes | The system |

The CLI's `adapters.rs` implements them with `ureq` and the OS. Tests run the real router in memory through the same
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
- The client API: `crates/client/src/lib.rs`, and auth-chad's [client recipe](https://github.com/audiochad/auth-chad/blob/main/docs/recipes/client.md).
