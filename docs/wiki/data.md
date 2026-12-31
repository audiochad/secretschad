# Data

> **Summary:** the tables the server keeps, the signed objects that clients exchange, and the local files of the CLI.\
> **Key terms:** log entry, record, wrap, envelope, public keys, project access, rotation required, profile, audit, Batch, Commit.\
> **Related:** [Flows](flows.md) · [Interfaces](interfaces.md) · [Spec §14.2](../spec.md#142-storage)

The server stores three kinds of data. Signed objects (log entries and secret records) are stored as JSON text, exactly
as the client sent them, so every reader can verify the signatures. Encrypted keys (wraps) are
opaque bytes that only their recipient can open. Index tables (project access, latest versions, rotation marks) let the
server answer and enforce rules without reading any secret. Account tables come from authchad, with the prefix `auth_`,
in the same database.

```mermaid
erDiagram
    projects ||--o{ log_entries : "seq 1..head"
    projects ||--o{ wraps : "env, epoch, recipient"
    projects ||--o{ records : "env, secret, version"
    projects ||--o{ secrets : "latest version per secret"
    projects ||--o{ project_access : "who can see it"
    projects ||--o{ rotation_required : "envs waiting"
    public_keys ||--o{ log_entries : "pinned by fingerprint"
```

## The tables

### Projects

| Table | One row is | Notes |
|---|---|---|
| `projects` | A project | The ID and the current log head (`head`), which serializes appends |
| `log_entries` | One signed log entry | Primary key `(project, seq)`; the entry JSON with its signature |
| `public_keys` | A public key set | Keyed by fingerprint, so a client can verify entries of past members. `xwing`: the X-Wing key and its binding (1,280 bytes), or null for a key set from before X-Wing; set once, never replaced |
| `wraps` | An environment key sealed to one member or machine | `(project, env, epoch, kind, recipient)`; `suite` (`x25519` or `xwing`) and the HPKE output: 80 bytes (`x25519`) or 1,168 bytes (`xwing`). A re-wrap replaces an `x25519` row with an `xwing` row in place. A removal deletes the rows that the log no longer gives |
| `records` | One signed version of one secret | `(project, env, secret, version)`; the record JSON |
| `secrets` | The latest version of a secret | With `name_hmac`, unique per environment, deleted secrets included |
| `project_access` | A user or machine that can see a project | Derived from the log; answers `404` for everyone else |
| `rotation_required` | An environment that waits for a rotation | Writes to it are refused until an owner rotates |

### People and devices

| Table | One row is | Notes |
|---|---|---|
| `profiles` | What this application knows about a user | Display name, identity fingerprint, admin flag, email address as written (`email`, null for an account from before addresses; schema version 101). Deleted with the account (`Batch::delete_profile`), which the store refuses while the user can still see a project |
| `audit` | An audit event | Time, actor, device, IP address, action, project, environment, secret, number. No names or values |
| `auth_*` | Accounts, passkeys, sessions, tokens, devices, invites, events, the outbox of mails | authchad's tables. `auth_users.identifier` is the lookup key of the account's address (an old handle until the account has one); `auth_invites.identifier` the invited address; see authchad's [data page](https://github.com/audiochad/authchad/blob/main/docs/wiki/data.md) |

The SQLite schema is in `crates/store-sqlite/src/schema.sql`. PostgreSQL has the same tables in the `secrets` schema.
A database of schema version 100 gets the `profiles.email` column at the first start of version 101; its rows stay.
authchad's tables have their own version in `auth_meta`, and authchad's migration runs at each start in the same
transaction as this application's (`auth_chad_sqlite::migrate`, `auth_chad_postgres::migrate`). Version 9 (authchad
0.5.0) adds `auth_device_requests.enc_suite`, `auth_envelopes.suite` (existing device rows marked `x25519`), and
`auth_recovery_keys.mldsa` and `mldsa_added` (null: a verifier of Ed25519 only). Version 10 (authchad
0.9.0) adds `auth_sessions.method` (existing sessions: `passkey`) and `auth_identities.revoked`, and replaces two indexes
of `auth_tokens` with one.

## Signed objects

A **log entry** changes access. Its signature covers the JCS form of the entry, and its hash links to the previous
entry.

```json
{
  "project_id": "prj_…", "seq": 12, "prev_hash": "…",
  "type": "member_add",
  "body": { "user_id": "usr_…", "identity_fpr": "…", "role": "writer" },
  "author": "usr_…", "created_at": "2026-11-23T20:14:00Z", "sig": "…"
}
```

| Entry type | Changes | Author |
|---|---|---|
| `genesis` | Creates the project and binds its ID to the creator | Any user |
| `member_add`, `member_role`, `member_remove` | Members and roles | Owner; a member may remove itself |
| `member_rekey` | A member's identity key | The member, signed with the old key |
| `env_create`, `env_rename`, `env_delete` | Environments | Owner |
| `device_grant`, `device_ungrant` | Machine access to one environment | Owner |
| `rotate` | A new epoch, with the key commitment | Owner |
| `project_rename` | The project name | Owner |

A **record** is one version of one secret. The name and the value are encrypted separately, so a client can list names
without downloading values.

| Field | Readable by the server | Purpose |
|---|---|---|
| `project_id`, `env_id`, `secret_id`, `version`, `epoch` | Yes | Where the record belongs and which key opens it |
| `name_hmac` | Yes, as a hash | Finds a secret by name without revealing the name |
| `name_nonce`, `name_ciphertext` | No | The encrypted name |
| `nonce`, `ciphertext` | No | The encrypted value; empty for a delete |
| `log_seq` | Yes | The log head the writer verified; fixes the writer's role |
| `prev_record_hash` | Yes | Chains the versions of one secret |
| `writer`, `created_at`, `sig` | Yes | Who wrote it, when, and the signature |

The type of a value (`string`, `list` or `json`) is in no field. It selects the domain of the value's AAD, so only a
client that opens the value learns it. A `string` record has the same form as every record written before types
([spec §5.6](../spec.md#56-secret-names-and-values)).

## Types in the server

| Type | Holds | Created by |
|---|---|---|
| `Principal` | A user or a device, as the actor or recipient of something | The HTTP layer, from authchad's proof |
| `Caller` | authchad's `Authenticated` proof and the client address | `secrets-server-http`, per request |
| `Actor` | The principal, its device and its address, for the audit log | `App`, from a `Caller` |
| `Commit` | One project's change: entries, wraps, re-wraps (`replaced`), wrap slots to delete (`dropped`), records, access changes, rotations, audit rows | A use case in `App` |
| `Batch` | One transaction: project commits, authchad writes (outbox mails and envelopes among them), a profile, a new address, rotation marks | A use case, or an authchad hook |
| `Wrap` | An environment key sealed to one principal | Clients; checked by `policy` |
| `Profile` | Display name, fingerprint, admin flag | Signup |
| `AuditEvent` | One audit row | `App` |

`ProjectStore::commit` stores a whole `Batch`, or nothing. A signup, a device approval or a rotation is therefore one
transaction across authchad's tables and this application's tables.

## Local state of the CLI

| File | Contents |
|---|---|
| `$XDG_CONFIG_HOME/secrets-chad/config.toml` | Default host; per host (canonical form, spec §11.1), the issuer and the device ID |
| `…/state/<issuer-hash>/pins.json` | Pinned fingerprints, verified log heads, highest seen versions |
| `…/devices/<device-id>.key` | The device key, mode `0600` in a `0700` folder |
| `.secrets.toml` in a project | Host, project ID, environment ID, `required` names. No secret; commit it |

The CLI keeps no copy of secret values or environment keys on disk.

## Where the details are

- Records, names and values: [spec §5.6](../spec.md#56-secret-names-and-values) and `crates/core/src/record.rs`.
- Log entries: [spec §6](../spec.md#6-the-project-log) and `crates/core/src/log.rs`.
- Storage requirements and both backends: [spec §14.2](../spec.md#142-storage).
- The audit log: [spec §10.3](../spec.md#103-audit-log).
