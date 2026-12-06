# Concepts

> **Summary:** the model behind secretschad in seven ideas, what the server can and cannot see, and the vocabulary of the code and the spec.\
> **Key terms:** project, environment, member, email address, machine device, project log, environment key, epoch, wrap, record, type, fingerprint, rotation.\
> **Related:** [Data](data.md) · [Flows](flows.md) · [Spec §2](../spec.md#2-concepts-and-terms)

A **project** holds **environments** (for example `dev` and `prod`), and each environment holds named **secrets**.
Each environment has a symmetric **environment key**, and clients encrypt every secret name and value with keys derived
from it. The environment key reaches each reader as a **wrap**: a copy encrypted to that reader's public key. Who may
read is defined by the **project log**, a hash chain of entries that owners sign with their identity keys. Clients
verify the whole log before they trust a key, a member or a secret.

```mermaid
flowchart TB
    L[Project log: signed by owners] -->|defines| R[Members, machine grants, environments, epochs]
    R -->|one wrap per reader| K[Environment key, per epoch]
    K -->|derives| V[Value key, name key, name lookup key]
    V -->|encrypt| S[Secret records: signed by the writer]
```

## The seven ideas

### 1. Clients encrypt, the server stores

All cryptography is in `secrets-core`, which the CLI, the web app and the server share. The server never holds a
private key of a user, device or environment, and it has no secret configuration. It stores ciphertext and public keys,
checks signatures and log rules, and refuses what the rules forbid.

### 2. Owners sign access

Adding a member, granting a machine and rotating a key are log entries signed by an owner. The server validates every
entry, and so does every client. A server that inserts an entry of its own cannot produce a valid signature, so clients
reject the log with an integrity error (exit code 6).

### 3. One key per environment and epoch

An environment key is 32 random bytes. A **rotation** creates the next **epoch** with a new key, re-encrypts the latest
version of every secret, and wraps the new key to every remaining reader. Each `rotate` entry carries a
**key commitment**, so a client can check that a wrapped key is the one the owner signed.

### 4. Removal forces rotation

Removing a member, revoking a machine grant or revoking a user device removes a reader. The same request must rotate
every environment that reader could open. When no owner is present (a member leaves, a user revokes a device), the
server marks the environments `rotation_required` and refuses writes to them until an owner rotates. A rotation does
not change the values themselves: a removed reader may have copied them.

### 5. Writers sign records

Each version of a secret is a **record** signed by its writer, with the hash of the previous version and the log head
the writer verified. A reader checks the signature, the writer's role at that log head, the chain and the version
before it decrypts. The server cannot forge or swap a value.

### 6. People have identity keys, devices have device keys

A person's **identity key** signs log entries and opens wraps. The server stores it only in encrypted **envelopes**,
one per passkey (opened with the passkey's PRF output), one for the recovery key, and one per approved user device. A
**device key** stays on its device: a user device acts as its user, and a **machine device** has grants on specific
environments only.

### 7. Clients remember what they verified

A client caches the highest log head and secret versions it has verified. If the server later returns a shorter log, a
different history or an older version, the client stops. A client with no cached state cannot detect a server that hides
the newest entries.

## What the server sees

A copy of the database shows the same as the server.

| Readable by the server | Not readable by the server |
|---|---|
| Users' email addresses and display names | Secret names |
| Project and environment names | Secret values |
| Members and their roles; machine devices and their grants | Environment keys |
| Device names, public keys, IP addresses, times | Identity keys, device keys, recovery keys |
| Number of secrets, their sizes and versions | Passkey private keys and PRF output |
| The audit log | |

Whoever controls the web app's files can steal keys from people who use the web app during that time. For this reason
the web app should be served from a host other than the API server; see [Operation](operation.md).

## Where the details are

- The threat model, adversary by adversary: [spec §3](../spec.md#3-threat-model).
- The formats and the cryptography: [spec §5](../spec.md#5-cryptography) and `docs/test-vectors/`.
- The log entries and their validation: [spec §6](../spec.md#6-the-project-log), `crates/core/src/log.rs`.
- Accounts, passkeys and sessions: authchad's [concepts](https://github.com/audiochad/auth-chad/blob/main/docs/wiki/concepts.md).

## Fingerprints in code

A fingerprint is the first 20 bytes of a SHA-256 hash of a public key pair, shown as 8 groups of 4 characters. People
compare fingerprints to detect a server that substitutes a key.

```rust
use secrets_core::fingerprint::Fingerprint;

fn same_person(sig_pub: &[u8; 32], enc_pub: &[u8; 32], shown_elsewhere: &str) -> bool {
    Fingerprint::of(sig_pub, enc_pub).matches_text(shown_elsewhere) // "7KQ2-M9XA-…", case and dashes ignored
}
```

## Glossary

| Term | Meaning | In the code |
|---|---|---|
| **Instance** | One deployment of the server, with its own users | `secrets-server` |
| **User** | A person with an account; logs in with passkeys | `Id<User>`, `usr_…` |
| **Instance admin** | A flag on a user account. An admin creates server invites in the web app. It gives no project rights; with `create_projects = "admins"`, only admins create projects | `Profile::admin` |
| **Admin CLI** | `secrets-server admin`: the commands that the operator runs on the host to invite, list, disable and enable accounts and to read instance activity | `crates/server/src/admin.rs`, `App::set_access` |
| **Server invite** | A link that creates one account on the server, with the email address it was made for. It works once, for 7 days, and gives no project access | `host_invite`, `App::invite`, `POST /v1/invites` |
| **Email address** | The identifier of an account: how owners add a member, and where notices go. Never a login factor and never a recovery path | `email::parse`, `Profile::email` |
| **Lookup key** | An address in lower case: the account identifier, unique, used for every lookup | `Address::key`, `User::identifier` (authchad) |
| **Display form** | An address as written, with a lower-case domain: shown and mailed to | `Address::display` |
| **Email code** | Six digits mailed to a new address. It proves the address once and logs no one in | authchad's `me/identifier/start` and `me/identifier`, the hook `commit_identifier` |
| **Signup mode** | Who may create an account: `invite` (the default) or `open`. Invites work in both modes | `SignupMode`, `[signup] mode` |
| **Open signup** | Signup without an invite: a mailed signup code proves an address and gives a 30-minute invite for it. Needs `[mail]` | authchad's `signup/code/start` and `signup/code`, `SignupSettings::open`, the hook `open_invite_data` |
| **Signup code** | Six digits mailed to an address that asks to sign up. An address with an account gets an "account exists" mail instead, with the same answer | `Mail::SignupCode`, `Mail::AccountExists` |
| **Account deletion** | A person deletes their account after a fresh passkey check and the typed address. It leaves every project and frees the address; the only owner of a project is refused | authchad's `POST {auth}/me/delete`, the hook `commit_delete`, `App::commit_delete` |
| **Project deletion** | An owner deletes a project after a fresh passkey check and the typed name. Its log, wraps, records and audit rows go; members and machines lose access | `App::delete_project`, `DELETE /v1/projects/{p}` |
| **Client bucket** | What abuse limits count per client: an IPv4 address or an IPv6 /64 | authchad's `shared::ip_bucket` |
| **Account export** | The account's data as JSON: profile, devices, passkeys, projects and roles, events. No keys and no secret values | authchad's `GET {auth}/me/export`, the hook `export_data`, `AccountExport`, `secrets-chad account export` |
| **Client IP header** | The header in which the proxy in front of the server puts the client address (`client_ip_header`). The server and authchad read it; a request without a session that lacks it is refused | `client_ip_header`, `Auth::with_client_ip_header` |
| **Notice** | A mail to an account about a security event: device approved, device approved again, recovery key used, account disabled, added to a project | `Notice`, `Mail` |
| **Outbox** | authchad's table of work after a commit; it holds the queued mails until they are sent | `Outbox`, `mail::queue` |
| **Mail worker** | The process that sends the queued mails: the server (`[mail] worker = "in-process"`) or `secrets-server mail-worker` (`"separate"`). Each send holds a lease row, so one mail goes out once | `deliver`, `mail_worker`, `App::mail_status` |
| **Disabled account** | An account that cannot log in. Disabling ends its sessions and tokens and revokes its user devices | `User::disabled` (authchad) |
| **Limits** | Who creates projects, and maximums for the projects an account owns and the environments, members and machines of a project. 0 is no limit | `Limits`, `[limits]` in `server.toml` |
| **Brand** | The product name, dot, logo and colors that a deployment shows. The web app reads them from `config.json` and `brand.css`, the mails from `[brand]` of `server.toml`; the default is secretschad | `WebBrand`, `Brand`, `[brand]` |
| **Entitlements** | The server port that decides what an account may create; `Limits` is the default | `Entitlements`, `Refusal` |
| **Project** | A named container of environments, owned by one or more users | `Id<Project>`, `prj_…` |
| **Environment** | A named set of secrets in a project, with its own key | `Id<Env>`, `env_…` |
| **Secret** | A named UTF-8 value in an environment, with a type and a version history | `Id<Secret>`, `sec_…` |
| **Type** | What a value holds: `string` (any text), `list` (a JSON array of strings, numbers and booleans) or `json` (a JSON value). Encrypted with the value; every type is text in the environment | `SecretType`, `TypedValue` |
| **Member** | A user with a role in a project: `owner`, `writer` or `reader`. An owner adds an existing account by its exact email address | `Member`, `Role` |
| **User device** | A CLI login that acts as its user and holds the user's identity key | `DeviceOwner::User` |
| **Machine device** | A device with grants on specific environments only, for servers, CI and agents | `DeviceOwner::Machine` |
| **Grant** | Permission for a machine device to `read` or `read-write` one environment | `device_grant`, `Access` |
| **Sidecar** | `secrets-chad serve`: a local process that holds a machine key and gives the values of one environment to programs on the host over a Unix socket, with a cache of one TTL | `serve.rs`, `sidecar.rs` |
| **Project log** | The hash-chained, owner-signed entries that define a project's access | `SignedEntry`, `ProjectState` |
| **Log head** | The sequence number and hash of the newest verified entry | `Head` |
| **Identity key** | A user's long-term Ed25519, X25519 and X-Wing keys | `PublicKeys` |
| **Envelope** | The identity private key, encrypted for one passkey, the recovery key or one user device | authchad's `Envelope` (passkey, recovery key) and `DeviceEnvelope` (user device) |
| **Device envelope suite** | The HPKE KEM of a user device's envelope: `xwing` (the X-Wing key of the device key set) for new devices, `x25519` for devices approved before authchad 0.5.0 | authchad's `DeviceSuite`, `Session::envelope` |
| **Move to X-Wing** | A user device with an `x25519` envelope asks to be approved again with its X-Wing key (`secrets-chad device upgrade`). It keeps its ID, key and credential; the new envelope replaces the old one | `Api::begin_move`, authchad's `request_device_again` |
| **Composite recovery verifier** | The public keys that check a recovery key: ML-DSA-65 and Ed25519, both signatures needed. An older verifier has Ed25519 only until the person types the key once | authchad's `recovery::Verifier`, `RecoveryStatus::key_composite` |
| **Device key** | A device's Ed25519, X25519 and X-Wing keys. The Ed25519 key also signs DPoP proofs | `KeyPair` |
| **Hybrid key exchange** | The TLS key exchange X25519MLKEM768: X25519 and ML-KEM-768 together. A recorded session stays secret while one of the two is unbroken. The CLI and the server's PostgreSQL connection offer it first | `tls_provider` in `crates/cli/src/adapters.rs` and `crates/store-postgres/src/lib.rs` |
| **X-Wing key** | A hybrid encryption key (ML-KEM-768 and X25519) that keeps wraps closed to a future quantum computer. Derived from the key pair secret; the Ed25519 key signs it (the binding) | `XWingKey`, `XWingSecret` |
| **Suite** | The HPKE KEM of a key or a wrap: `xwing` for new keys, `x25519` for keys and wraps from before X-Wing | `Suite` |
| **Re-wrap** | An owner seals the key of an earlier epoch again with `xwing` for a recipient with an X-Wing key; the server replaces the `x25519` wrap of that slot. No key, record or log entry changes | `plan::rewrap`, `App::rewrap`, `secrets-chad rewrap` |
| **Wrap slot** | Where a wrap is: an environment, an epoch and a recipient | `WrapSlot`, `WrapSlotDto` |
| **Entitled slot** | A wrap slot that the verified log gives now: the epochs of a member's current membership, or of a machine's current grant, in a live environment. A removal ends the earlier ones. The server deletes every other wrap with the removal, and at each start those that an older server kept | `log::entitled_slots`, `policy::unentitled`, `Commit::dropped`, `App::forget_past_wraps` |
| **End date** | A time in `[policy]` from which the server refuses an old format: `x25519` device requests and envelopes, recovery key verifiers of Ed25519 only, new `x25519` wraps to a key set with an X-Wing key. None is set by default | `PolicySettings`, `admin suites` |
| **Device credential** | A device key, its server and, for a user device, the identity fingerprint checked at login, in one string, `sdc1_…`, for `SECRETS_DEVICE` | `DeviceCredential` |
| **Environment key** | The 32-byte key of one environment and epoch | `EnvKey` |
| **Epoch** | The version number of an environment key | `epoch` |
| **Wrap** | An environment key encrypted to one member or machine with HPKE, in the suite of the recipient's key | `Wrap`, `EnvKeyWrap` |
| **Key commitment** | A hash of the environment key in the signed `rotate` entry | `key_commitment` |
| **Record** | One signed version of one secret: encrypted name and value, chain hash, log head | `Record` |
| **Name lookup hash** | An HMAC of the secret name, so the server can find a name it cannot read | `name_hmac` |
| **Rotation** | A new epoch for an environment, with every latest record re-encrypted | `rotate` entry |
| **Rotation required** | A mark on an environment after a removal without an owner; writes stop until rotation | `rotation_required` |
| **Fingerprint** | A short hash of a public key pair, for comparison by people | `Fingerprint` |
| **Pin** | A fingerprint that a client stored at first use and compares later. An X-Wing pin keeps the hash of a key set's X-Wing key, which the key set must then always have | `Pins` |
| **Recovery key** | A 32-byte key the person stores, which opens the recovery envelope | authchad's e2ee recovery |
| **Workspace** | A verified project with the environment keys the caller can open | `Workspace` |
| **Web bundle** | The static files of the web app. A release has one generic bundle; a deployment adds `config.json`, `_headers` and the discovery document | `secrets_deploy::web_files`, `WebBundle` |
| **Setup** | `secrets-server setup`: writes the files of one deployment for one domain. With `--dry-run`, it makes the same checks and lists the files without writing them | `secrets_deploy::setup` |
| **Server agent guide** | The text that `secrets-server agent` prints for a coding agent that sets up or runs a server for a person | `crates/server/agent.md` |
| **Host key** | The canonical form of a host, under which the CLI saves and finds a login: lower case, without `https://`, the default port and a trailing `/`; `http://` stays (localhost only). A host with a path is refused | `secrets_client::api::host_key` |
