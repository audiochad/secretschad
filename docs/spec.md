# secretschad: specification

- **Status:** draft 1, 2026-11-23. The implementation is in progress.
- **Audience:** implementers of this repo, reviewers, and anyone who wants to write a compatible client or server.
- **Names:** the product is secretschad (repository `audiochad/secretschad`) and the CLI is `secrets-chad`. The protocol uses `secrets` in the server binary
  (`secrets-server`), environment variables (`SECRETS_*`), the project file (`.secrets.toml`), the well-known path
  (`/.well-known/secrets-server`) and the domain-separation strings (`secrets/v1/...`).

Parts marked **planned** do not exist yet.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as described in RFC 2119 and RFC 8174.

## Contents

1. [Goals and non-goals](#1-goals-and-non-goals)
2. [Concepts and terms](#2-concepts-and-terms)
3. [Threat model](#3-threat-model)
4. [Architecture](#4-architecture)
5. [Cryptography](#5-cryptography)
6. [The project log](#6-the-project-log)
7. [Identity and authentication](#7-identity-and-authentication) (email addresses: [§7.7](#77-email-addresses), account deletion and export: [§7.8](#78-account-deletion-and-export))
8. [Authorization](#8-authorization)
9. [Key lifecycle: members, approval, removal, rotation, project deletion, re-wrap](#9-key-lifecycle)
10. [HTTP API](#10-http-api)
11. [CLI](#11-cli)
12. [Web app](#12-web-app)
13. [Instance admin](#13-instance-admin)
14. [Server operation](#14-server-operation) (mail: [§14.8](#148-mail))
15. [Repository, build and release](#15-repository-build-and-release)
16. [Conformance and testing](#16-conformance-and-testing)
17. [Milestones](#17-milestones)

---

## 1. Goals and non-goals

### Purpose

**Programs get their secrets from a server that cannot read them.** People share projects, machines get only the
environments that an owner gave them, and the server can neither read a secret nor give access. A feature that needs the
server to read a secret does not belong here.

### Goals

1. **End-to-end encryption.** Only clients (CLI, web app) see plaintext secret values. The server, its database, its
   backups, the host's root user, and any reverse proxy or CDN in front of the server see ciphertext only.
2. **Server cannot grant access.** Adding a member or a device to a project needs a signature from a project owner. A
   malicious server cannot add itself as a reader.
3. **Multi-user.** People have accounts, own projects, add other people as members, and approve devices for them.
4. **Separation of operator and owner.** The instance admin manages accounts and the instance from the host. The admin cannot read
   secrets, approve devices, or join projects unless an owner adds them like any other user.
5. **Standard auth flows.** The CLI uses the OAuth 2.0 Device Authorization Grant (RFC 8628). Access tokens are
   sender-constrained with DPoP (RFC 9449). Machines get tokens with JWT bearer assertions (RFC 7523). People log in
   with passkeys (WebAuthn Level 3).
6. **Easy to use in deploys.** One CLI call runs a command with secrets in its environment, or writes them to a `.env`
   or JSON file, or merges them into an existing file.
7. **Self-hostable.** One server binary, an embedded SQLite database or a PostgreSQL server, a static web app. Any client can point at any compliant server.
8. **Open protocol.** This spec is precise enough for an independent compatible implementation. The reference
   implementation (this repo) is the source of truth where the two disagree, until the spec is fixed.
9. **Small and fast.** A small VM (1 vCPU, 1 GB RAM) serves hundreds of users. A bulk read of an environment
   answers in single-digit milliseconds on the server.

### Non-goals (v1)

- Credentials that the server makes or rotates (database users, cloud STS credentials). The server would need admin rights
  at the other system, and would see each credential. A client can make a value and store it, as any other value.
- Secret values larger than 64 KiB, or binary files. (Encode them as base64 text if you must.)
- Hiding project names, environment names, users' email addresses and display names, or the number and sizes of secrets from the server. (Secret
  names and values are encrypted; see [§5.6](#56-secret-names-and-values).)
- Protection against a client that is compromised while it holds keys.
- Federation between servers. A user account belongs to one server.
- Workload identity federation (for example CI OIDC tokens). CI uses an exported machine-device credential
  ([§7.6](#76-device-credential-storage)).
- Secret references (a value that points at another secret). Each value is plain text.
- High availability. One server process per database. (PostgreSQL can be made highly available on its own, but the
  server does not coordinate several processes.)

---

## 2. Concepts and terms

| Term | Meaning |
|---|---|
| **Instance** | One deployment of the server, with its own users. |
| **User** | A person with an account on an instance. Logs in with passkeys. |
| **Instance admin** | A flag on a user account that allows server invites in the web app. Not a project role. Instance management is the `secrets-server admin` CLI on the host ([§13](#13-instance-admin)). |
| **Server invite** | A single-use link that creates one account on the instance, valid 7 days. It gives no project access. |
| **Project** | A named container of environments, owned by one or more users. |
| **Environment** | A named set of secrets inside a project, for example `dev` or `prod`. Each environment has its own key. |
| **Secret** | A named value (UTF-8 text) in an environment, with a version history. |
| **Member** | A user with a role on a project: `owner`, `writer` or `reader`. An owner adds an existing account as a member by its exact email address. |
| **Device** | A client keypair registered with the server. A **user device** acts as its user. A **machine device** has grants on specific environments only. |
| **Browser session** | A short-lived, DPoP-bound session created by a passkey login in the web app. |
| **Grant** | Permission for a machine device to `read` or `read-write` one environment. |
| **Identity key** | A user's long-term key pair (signing + encryption). |
| **Environment key (EK)** | The symmetric key that encrypts an environment's secrets. Versioned by **epoch**. |
| **Project log** | A hash-chained list of owner-signed entries that defines a project's members, devices, grants, environments and key epochs. See [§6](#6-the-project-log). |
| **Fingerprint** | A short, human-comparable hash of a public key set. |

---

## 3. Threat model

### Assets

1. Secret values (plaintext).
2. Environment keys, identity private keys, device private keys.
3. The integrity of who has access (membership, devices, grants).
4. Secret value integrity (a client gets the value a legitimate writer wrote).

### Adversaries and what the design guarantees

| Adversary | Can | Cannot (guaranteed by design) |
|---|---|---|
| **Stolen database or backup** (database files or dump, backup replica in object storage, disk snapshot) | Read metadata: users' email addresses and display names, project and environment names, secret IDs and counts, version counts, ciphertext sizes, timestamps, public keys, audit log. | Read any secret name or value, or any private key. Use any credential (tokens are stored hashed; device auth needs private keys the server never has). |
| **Network or CDN** (TLS-terminating proxy, tunnel provider) | See the same metadata as above, in transit. Drop or delay requests. | Read secret values. Replay requests (DPoP proofs are bound to method, URL, time, token, and a server nonce). |
| **Malicious or compromised server** (root on the host) | Everything above. Refuse service. Withhold new versions from a client that has not seen them (freeze). Serve stale data to a client with no local state. Offer a wrong public key for a user being added as a member (mitigated by fingerprints, see below). | Read secret values. Add a member, device or grant (needs an owner signature). Forge or alter a secret value (needs a writer signature). Roll back a client that has seen a newer state (detected by the client's cached log head and versions). |
| **Compromised web app hosting** (whoever can change the JS/WASM served to browsers) | Steal keys from users who log in, sign up or approve a device while the hosting is compromised. | Read anything through a user who does not open the web app in that time. Every user opens it: to sign up, and for each new device. This is why the hardened deployments keep the web app out of the API server's control; see [§4.3](#43-deployments). |
| **Removed member or revoked device** | Keep any plaintext and keys it already had. | Read anything written after its removal (removal forces key rotation, see [§9.4](#94-removal-and-mandatory-rotation)). Authenticate. |
| **Other users of the instance** | See user display names and identity fingerprints of users they share projects with. | See anything in projects they are not members of. |
| **Instance admin** | Disable users and devices (denial of service), see instance-wide metadata, read the database (same as a stolen database). | Read secret values. Grant access. |
| **Phishing of device approval** (an attacker starts a device flow and tricks an owner into approving it) | Get approved if the owner ignores the warnings. | Get approved silently. The approval page shows the device name, IP address, client and requested access, and the owner must type or confirm the user code. See [§7.4](#74-cli-and-machines-device-authorization-grant-rfc-8628). |

### Explicit limitations

- **Endpoints are trusted.** A compromised laptop, CI runner or app host reveals what it can decrypt.
- **Quantum computers ("harvest now, decrypt later").** An `xwing` wrap ([§5.5](#55-environment-keys)) stays closed
  to a future quantum computer, and so does a device envelope of suite `xwing` ([§5.4](#54-identity-key-protection)).
  An `x25519` wrap, a key set without an X-Wing key, and a device envelope of suite `x25519` (a user device approved
  before authchad 0.5.0 and not moved, which carries the identity secret, and with it the X-Wing seed) do not. A server
  can omit the X-Wing key of a key set only for a client that never saw it
  ([§5.7](#57-verification-rules-for-clients)); that client then makes an `x25519` wrap. Signatures are Ed25519, except
  the recovery verifier, which is the composite of ML-DSA-65 and Ed25519 once the person typed the recovery key with a
  current client. An owner can seal the `x25519` wraps of earlier epochs again with `xwing`
  ([§9.8](#98-re-wrap-earlier-epochs)); a copy of an `x25519` wrap taken before that stays open to the attack. The TLS
  of the CLI, of the server's mail and of the server's PostgreSQL connection offer the hybrid key exchange
  X25519MLKEM768. See
  [decision 005](decisions/005-xwing-wraps.md) and authchad's decision 006.
- **Public key substitution at first contact.** When an owner shares a project with a user for the first time, the
  server supplies that user's public keys. A malicious server could supply its own. Clients pin a user's keys after
  first use (TOFU) and show the fingerprint; owners who care compare fingerprints out of band. Device approval is not
  affected: the user code ties the approval to the device that started the flow, and the device's key fingerprint is
  shown on both sides.
- **Freeze for fresh clients.** A client with no cached state cannot detect that the server hides the newest log
  entries or secret versions.
- **Some metadata is not secret.** Project names, environment names, membership, devices, counts, sizes and times are
  visible to the server.

---

## 4. Architecture

### 4.1 Components

```
┌──────────────┐  HTTPS (DPoP)   ┌─────────────────────────┐
│ CLI          │────────────────▶│ secrets-server          │
│(secrets-chad)│                 │  public listener        │──▶ storage: SQLite or PostgreSQL ──▶ backups
└──────────────┘                 │                         │              ▲
┌──────────────┐  HTTPS (DPoP)   │                         │              │
│ Web app      │────────────────▶│                         │              │
│ (static WASM)│                 └─────────────────────────┘              │
└──────────────┘                                                          │
       ▲ served by any static host        ┌──────────────────────────────┐ │
       │                                  │ secrets-server admin (CLI)   │─┘
     browser                              │ run by the operator on host  │
                                          └──────────────────────────────┘
```

- **`secrets-core`** (Rust library, compiles to native and `wasm32-unknown-unknown`): all cryptography, encodings,
  project log validation, request signing. The CLI, the web app and the server use the same crate.
- **`secrets-server`** (Rust binary): HTTP API, WebAuthn verification, OAuth endpoints, storage, and the admin CLI
  (`secrets-server admin`, [§13](#13-instance-admin)). The
  storage backend is SQLite or PostgreSQL, chosen at build time (cargo features) and at run time (`database` URL); see
  [§14.2](#142-storage). It
  stores ciphertext, public keys and signed records, and validates signatures and rules. It never needs a private key
  of any user, device or environment, and it has no secret configuration of its own (see [§14.5](#145-server-secrets)).
- **`secrets-chad`** (Rust binary, the CLI): login, device enrollment, read/write, export, run, owner actions.
- **Web app** (Leptos, client-side rendered, compiled to WASM): login, projects, members, approvals, rotation, server
  invites for admins. A static
  bundle. It runs all cryptography locally through `secrets-core`.
- **Admin CLI**: `secrets-server admin`, run by the operator on the host against the database. The server has no admin
  listener and no admin web page.

### 4.2 Hostnames and discovery

A deployment has two origins:

| Origin | Serves | Example |
|---|---|---|
| **Web origin** | The static web app, and the discovery document | `https://secrets.example.com` |
| **API origin** | The public listener | `https://secrets-api.example.com` |

The web origin and the API origin MAY be the same: see the single-origin deployments in [§4.3](#43-deployments).

**Discovery.** A client given a host `H` fetches `https://H/.well-known/secrets-server`. The document is JSON:

```json
{
  "issuer": "https://secrets-api.example.com",
  "api_base": "https://secrets-api.example.com/v1",
  "auth_path": "/v1/auth",
  "web_app": "https://secrets.example.com",
  "device_authorization_endpoint": "https://secrets-api.example.com/oauth/device_authorization",
  "token_endpoint": "https://secrets-api.example.com/oauth/token",
  "verification_uri": "https://secrets.example.com/device",
  "protocol_versions": ["1"],
  "dpop_signing_alg_values_supported": ["ES256", "EdDSA"],
  "server_version": "0.1.0"
}
```

- Both the web origin and the API origin MUST serve this document with the same content.
- A client MUST use HTTPS, except for `localhost`, `127.0.0.1` and `::1` with an explicit `http://` host (development).
- A client MUST reject a document that does not list a protocol version it supports.
- A client stores the `issuer` with its login. Every token and every key is scoped to an issuer.
- `auth_path` is where the account API is, below the issuer; a document without it means `/v1/auth`.

### 4.3 Deployments

Three deployments are supported. They differ in who serves the web app and who controls the web app's origin. In the
two **hardened** deployments, root on the server machine cannot change the web app and cannot run code on its origin.
The **separate web host** is the default. The **server single origin** is the simplest to run and gives up that
protection ([§3](#3-threat-model), compromised web app hosting).

| | Separate web host (default) | Edge single origin | Server single origin |
|---|---|---|---|
| Hardened | Yes | Yes | No |
| Host names | Web app and API on two host names | One host name | One host name |
| Web app | A static host or CDN | An edge proxy (a CDN with edge code) serves it from its own storage | A reverse proxy on the server machine |
| API | All paths of the API origin | The edge proxy passes the API paths to the server, under the rules below | The reverse proxy passes the API paths to the server |
| `issuer` | `https://secrets-api.example.com` | `https://secrets.example.com` | `https://secrets.example.com` |
| `web_origins`, `rp_id` | `["https://secrets.example.com"]`, `secrets.example.com` | The same | The same |
| Root on the server machine | Cannot change the web app | Cannot change the web app or run code on its origin | Can change the web app and serve pages on its origin |

The API paths are `/v1/`, `/oauth/`, `/.well-known/secrets-server`, `/.well-known/openid-configuration`,
`/.well-known/oauth-authorization-server` and `/.well-known/oauth-protected-resource`. In both single-origin
deployments, the issuer and the web origin are the same URL. In the server single origin, the server serves the web
bundle itself on the public listener (`serve_web_bundle`, [§14.1](#141-configuration)), and the reverse proxy passes
every path to it.

**Edge proxy rules.** In the edge single origin, the server shares an origin with the web app. A response from the
server is the only thing it can put on that origin. The edge proxy MUST apply these rules, so that a compromised server
cannot run code there:

1. The edge proxy serves the web app from its own storage. Only requests for the API paths reach the server. A request
   for any other path that is not a web app file gets `404` from the edge proxy.
2. A server response passes only with an empty body, or with a `Content-Type` of `application/json` or
   `application/*+json`. Any other response becomes `502`.
3. Only these response headers pass from the server: `Content-Type`, `Cache-Control`, `DPoP-Nonce`,
   `WWW-Authenticate`, `X-Request-Id`, `Location`, `Retry-After`, `Vary` and the CORS response headers. The edge proxy
   drops all others, in particular `Set-Cookie`, `Clear-Site-Data`, `Refresh`, `Link` and `Service-Worker-Allowed`.
4. The edge proxy adds `Content-Security-Policy: sandbox; default-src 'none'; frame-ancestors 'none'`,
   `X-Content-Type-Options: nosniff` and `Cross-Origin-Resource-Policy: same-origin` to every server response.
5. The edge proxy does not follow redirects from the server. It passes them to the client.
6. The edge proxy removes `Cookie` from requests to the server.
7. The server machine holds no credential that can change the edge proxy, its code, its routes or the DNS records of
   the origin. A tunnel token that only connects the server to the edge proxy is allowed.

With these rules, each response from a compromised server is inert on the origin:

| What the server returns | Result |
|---|---|
| An HTML page or a script | Refused by rule 2. Without it, the sandbox policy runs the page in an opaque origin with scripts off |
| JSON that a page loads as a script | The browser refuses it: `nosniff` requires a JavaScript type, and the web app loads only its own files |
| A cookie, or an order to clear the site's storage | Dropped by rule 3. Clearing storage would remove the keys that the web app pinned ([§5.7](#57-verification-rules-for-clients)) |
| A service worker | A service worker needs a page on the origin that runs a script to register it. No server response can run a script |
| A changed web app file | Impossible: the web app paths never reach the server |

What remains is the same as in the separate web host: the server can return false data, which clients detect by the
verification rules ([§5.7](#57-verification-rules-for-clients)); it can refuse service; and it can send an OAuth
redirect to another site. Whoever controls the edge proxy account controls the web app, as the static host does in the
default.

The rest of this section applies to all three:

- `secrets-server` runs under systemd as its own user on a small VM. The public listener binds `127.0.0.1`; a reverse
  proxy or an outbound tunnel publishes it at the API origin.
- The operator runs the admin CLI (`secrets-server admin`) on the host. No admin interface is published.
- The web app is a release bundle from this repo, with the deployment's `config.json` and discovery document added
  ([§12.3](#123-runtime-configuration)). In the default deployment a static host or CDN serves it at the web origin.
- Storage is the embedded SQLite backend, and a SQLite replication tool (for example Litestream) copies the database
  to object storage. A deployment that already runs PostgreSQL can use it instead, with its own backups
  ([§14.2](#142-storage)).

Two reasons to keep the web app out of the API server's control:

1. Root on the API host cannot change the code that runs in users' browsers.
2. The API host stays a dumb store with no influence over key handling.

In the separate web host, prefer a single-level API hostname such as `secrets-api.example.com` over
`api.secrets.example.com`: many CDNs' default wildcard certificates cover one subdomain level only.

---

## 5. Cryptography

All cryptography lives in `secrets-core`. No other crate may call a cryptographic primitive directly.

### 5.1 Primitives

| Purpose | Primitive | Rust crate (planned) |
|---|---|---|
| Signatures | Ed25519 (RFC 8032), strict verification (reject non-canonical and small-order keys) | `ed25519-dalek` |
| Recovery verifier (authchad) | The composite of ML-DSA-65 (FIPS 204, pure, empty context) and Ed25519, both over the same message; authchad's code, not `secrets-core` | `ml-dsa` `=0.1.2` (through authchad) |
| Public-key encryption ("wrapping") | HPKE (RFC 9180), mode `base`, `HKDF-SHA256`, `ChaCha20Poly1305`, with one of two KEMs, named by a **suite**: `xwing` = X-Wing (ML-KEM-768 + X25519, KEM ID `0x647a`, draft-connolly-cfrg-xwing-kem-11 and draft-ietf-hpke-pq-05, checked against their vectors; the recipient refuses an all-zero X25519 shared secret, [§5.9](#59-hpke-profile)), `x25519` = `DHKEM(X25519, HKDF-SHA256)` | `hpke` `=0.15.2`, feature `mlkem` (`XWingRejectNonContrib`) |
| Symmetric encryption | XChaCha20-Poly1305, 24-byte random nonce | `chacha20poly1305` |
| Key derivation | HKDF-SHA256 (RFC 5869) | `hkdf`, `sha2` |
| Keyed hash (name lookup) | HMAC-SHA256 (RFC 2104) | `hmac`, `sha2` |
| Hash | SHA-256 | `sha2` |
| Constant-time comparison | — | `subtle` |
| Randomness | OS CSPRNG (`getrandom`; WebCrypto `getRandomValues` in WASM) | `getrandom`, `rand_core` |
| Memory hygiene | Zero secrets on drop | `zeroize`, `secrecy` |

No other algorithms are allowed in protocol version 1. A new algorithm needs a new protocol version, or a new suite
name that a client which does not know it refuses (fails closed), as `xwing` ([decision 005](decisions/005-xwing-wraps.md)).
The X-Wing drafts can still change: the version of `hpke` is pinned, and the official vectors of the drafts
(`docs/test-vectors/official/`) are checked again against the RFC when it is published.

### 5.2 Encodings

- **Binary in JSON:** base64url without padding (RFC 4648 §5).
- **Signed JSON:** the JSON Canonicalization Scheme (JCS, RFC 8785). A signature covers
  `"secrets/v1/sig/" || <purpose> || 0x00 || JCS(object)`, where the object excludes the `sig` field.
- **Associated data (AAD) and HPKE `info`:** a domain string followed by length-prefixed fields:
  `domain || for each field: u32_be(len(field)) || field`. Fields are UTF-8 strings or raw bytes as listed.
- **IDs:** 128-bit random values, encoded big-endian as 26 lower-case Crockford base32 characters (the first is `0`–`7`), with a type prefix: `usr_`, `prj_`,
  `env_`, `dev_`, `sec_`, `inv_`. Example: `prj_01jd8k3x9w7q2m5n4p6r8t0v2y`.

### 5.3 Key types

| Key | Material | Where the private part lives |
|---|---|---|
| **Identity key** (per user) | Ed25519 signing key + X25519 encryption key + X-Wing encryption key | Wrapped on the server (see [§5.4](#54-identity-key-protection)); unwrapped in the web app memory and in user devices. |
| **Device key** (per device) | Ed25519 signing key (also the DPoP key) + X25519 encryption key + X-Wing encryption key | On the device only: a `0600` file, a CI secret, or the OS keyring (**planned**). Never sent anywhere. |
| **Browser DPoP key** (per browser session) | Ed25519 | WASM memory, and encrypted in IndexedDB ([§7.3](#73-people-passkeys-webauthn)), deleted at logout or expiry. |
| **Environment key (EK)** | 32 random bytes, one per (environment, epoch) | Wrapped to each recipient with HPKE. |
| **Recovery key** (per user) | 32 random bytes | Shown once to the user (to store in a password manager or on paper). |

**X-Wing key.** The X-Wing key pair of a key set is derived from its 64-byte secret (`ed25519_seed || x25519_priv`,
the identity secret of [§5.4](#54-identity-key-protection), or the two private keys of a device key):
`xwing_seed = HKDF-SHA256(ikm = secret, salt = none, info = "secrets/v1/xwing-seed")`, 32 bytes, the X-Wing private
key (its seed form). The public key is 1,216 bytes. The key set's Ed25519 key signs it (the **binding**): purpose
`enc-key`, body `{"enc_key": <X-Wing public key, base64url>, "suite": "xwing"}`. A client or server accepts an X-Wing
key only with a valid binding by the Ed25519 key of the same key set. A public key set in JSON is
`{"sig_pub", "enc_pub", "xwing": {"key", "binding"}}`; a key set made before X-Wing has no `xwing` member.

**Fingerprint** of a public key set: `SHA-256("secrets/v1/fpr" || ed25519_pub || x25519_pub)`, first 20 bytes,
shown as 8 groups of 4 upper-case Crockford base32 characters (`7KQ2-M9XA-…`), most significant bits first. Clients MUST show fingerprints in exactly this form so
people can compare them across clients. The fingerprint does not cover the X-Wing key; the binding ties it to the
Ed25519 key that the fingerprint covers.

### 5.4 Identity key protection

The server stores the identity private keys (`ed25519_priv || x25519_priv`, 64 bytes) once per unlock method, in a
**key envelope**:

```
envelope = { kid, method, salt (32 B), nonce (24 B), ciphertext (64 B), tag (16 B) }
wrapping_key = HKDF-SHA256(ikm = unlock_secret, salt = salt, info = AAD("secrets/v1/identity-wrap", user_id))
ciphertext = XChaCha20-Poly1305(wrapping_key, nonce, identity_priv, aad = AAD("secrets/v1/identity", user_id, kid, method))
```

Unlock methods:

1. **Passkey PRF.** `unlock_secret` is the output of the WebAuthn `prf` extension (`hmac-secret` on CTAP2
   authenticators), evaluated with the fixed input `secrets/v1/passkey-prf` (22 ASCII bytes). Each credential has its
   own PRF secret, so the output is different for each passkey, and the random envelope salt makes each wrapping key
   different. A fixed input lets any browser get the PRF output in the login assertion. One envelope per registered
   passkey.
   - The web app MUST NOT send PRF output to the server. (It appears in `clientExtensionResults`, which the client
     controls; the web app strips it before it sends the assertion.)
   - Registration requires an authenticator that supports PRF. If the authenticator does not return PRF output, the
     web app refuses the registration and explains why.
2. **Recovery key.** `unlock_secret` is the 32-byte recovery key. One envelope. The recovery key also gives the key that
   proves a recovery (authchad's `recovery_signer` and `recovery_mldsa_signer`): the server keeps their public keys,
   the **recovery verifier**, and replaces it with the envelope. The verifier is the composite of ML-DSA-65 (FIPS 204)
   and Ed25519: a proof needs both signatures over the same message (authchad spec 06). A verifier from before has
   Ed25519 only; it becomes the composite when the person types the recovery key in a recovery or in the upgrade
   ([§7.3](#73-people-passkeys-webauthn)), and a composite verifier is never replaced by one of Ed25519 only. The recovery key is shown to the user
   once, at signup, as 56 upper-case Crockford base32 characters in 14 groups of 4, joined by `-`: 52 characters for
   the key, then 4 for a checksum (the first 2 bytes of SHA-256 of the key). Each part is encoded most significant bit
   first and padded with zero bits. A client that reads a recovery key ignores case, `-` and white space, reads `O` as
   `0` and `I`/`L` as `1`, and rejects a wrong length, non-zero padding bits or a wrong checksum. The user can replace it later from the web app (new envelope, old one deleted).
3. **User device.** When a user device is approved, the approving client seals the identity secret (the 64 bytes of
   the identity key pair, the same secret that the passkey and recovery envelopes hold) to the device with authchad's
   device envelope (authchad spec 12, "User devices"): HPKE base mode, HKDF-SHA256 and ChaCha20-Poly1305, `info`
   binding the namespace `secrets/v1`, the user (its text form, `usr_…`) and the device ID. The envelope names its
   **suite**: `xwing` seals to the X-Wing key of the device key set ([§5.3](#53-key-types)) with KEM X-Wing (`0x647a`,
   non-contributory X25519 results refused); `x25519` seals to the device's X25519 key with DHKEM(X25519,
   HKDF-SHA256). A new user device asks for `xwing`. A device approved before authchad 0.5.0 has an `x25519` envelope;
   it keeps working, and moves to `xwing` when the person approves it again ([§7.4](#74-cli-and-machines-device-authorization-grant-rfc-8628)).
   authchad stores one envelope per user device in the approval's commit, replaces it in the commit of an approval
   again, and deletes it when the device is revoked.

If a user loses all passkeys, the recovery key and all user devices, the identity key is lost. See
[§9.6](#96-account-reset).

### 5.5 Environment keys

- An owner's client creates EK epoch 1 when it creates an environment, and a new epoch on every rotation.
- The EK is sealed with HPKE to every recipient:
  - each project member (to the member's identity key), and
  - each machine device with a grant on that environment (to the device key).
- **Suite.** A writer seals with suite `xwing` to a key set that has an X-Wing key, and with `x25519` (to the X25519
  key) only to a key set without one. A reader opens both suites. A wrap in JSON is `{"suite": "x25519" | "xwing",
  "sealed": <base64url>}` next to its `env_id`, `epoch` and `recipient`; a wrap without `suite` is `x25519`. A client
  that does not know a suite refuses the wrap.
- `info = AAD("secrets/v1/ek-wrap", project_id, env_id, u32_be(epoch), recipient_id)`.
- Every HPKE wrap in this spec uses single-shot base mode with empty AAD (the context is in `info`) and is encoded as
  `enc || ciphertext || tag (16 B)`, the RFC 9180 single-shot output. `enc` is 32 bytes in suite `x25519` and 1,120
  bytes in suite `xwing`. An EK wrap is 80 bytes (`x25519`) or 1,168 bytes (`xwing`); an identity key sealed to a
  device (authchad's envelope) is 112 bytes (`x25519`) or 1,200 bytes (`xwing`).
- **Key commitment.** HPKE base mode does not authenticate the sender, so a wrap alone proves nothing about who made
  the key: the server could seal a key of its own to a member. Every `rotate` entry therefore carries
  `key_commitment = HKDF-SHA256(ikm = EK, salt = none, info = AAD("secrets/v1/ek-commit", project_id, env_id,
  u32_be(epoch)))`, 32 bytes in base64url, signed by the owner with the entry. A client MUST check every EK it unwraps
  against the commitment in the verified log before it uses the key to read or write.
- An owner can replace the `x25519` wraps of earlier epochs with `xwing` wraps ([§9.8](#98-re-wrap-earlier-epochs)).
  A rotation wraps only the new epoch.
- A recipient gets wraps for the epochs from its join epoch onward. History before a recipient joined stays unreadable
  to it, by design.
- User devices do not get their own EK wraps: they hold the user's identity key and use the member wraps.

### 5.6 Secret names and values

Secret names and values are both encrypted. The server sees a stable random `secret_id` and a keyed hash of the name,
never the name itself.

**Subkeys.** For each environment epoch, clients derive three subkeys from the EK:

```
subkey(purpose) = HKDF-SHA256(ikm = EK[epoch], salt = empty,
                              info = AAD("secrets/v1/ek-subkey", purpose, env_id, u32_be(epoch)))
value_key = subkey("value")      name_key = subkey("name")      name_mac_key = subkey("name-mac")
```

**Name lookup hash.** `name_hmac = HMAC-SHA256(name_mac_key, utf8_name)` (32 bytes). The server keeps a unique index
on `(env_id, name_hmac)` over all secrets, deleted ones included. Writing a name whose `name_hmac` matches a deleted
secret adds a new version to that secret (same `secret_id`). The hash depends on the epoch, so a rotation recomputes it
for every secret (see [§9.4](#94-removal-and-mandatory-rotation)).

**Encryption.**

```
name_nonce = 24 random bytes
name_ciphertext = XChaCha20-Poly1305(name_key, name_nonce, utf8_name,
                    aad = AAD("secrets/v1/name", project_id, env_id, secret_id, u64_be(version), u32_be(epoch)))
nonce = 24 random bytes
ciphertext = XChaCha20-Poly1305(value_key, nonce, utf8_value,
                    aad = AAD(value_domain(type), project_id, env_id, secret_id, u64_be(version), u32_be(epoch)))
```

Names and values are encrypted separately, so a client can list names without downloading values.

**Types.** Each value has a type: `string`, `list` or `json`. Every value is UTF-8 text, so `run` and `export` pass
every type as text. The type selects the domain of the value AAD:

| Type | `value_domain(type)` | Value text |
|---|---|---|
| `string` | `secrets/v1/value` | Any text. |
| `list` | `secrets/v1/value/list` | A JSON array whose items are strings, numbers or booleans, stored as compact JSON text (white space outside strings removed; numbers and strings keep their exact text). |
| `json` | `secrets/v1/value/json` | Any JSON value (RFC 8259) that nests at most 32 arrays and objects, stored as written. |

- The type is in no field of the record. A client finds it by trial decryption: it opens the value with the `string`
  domain, then `list`, then `json`, and the first one whose tag verifies gives the type. The AEAD tag binds the type to
  the record and to the writer's signature, and the server cannot learn it: the ciphertext of each type has the same
  form and length.
- A `string` record has the form of every record written before types existed. Every earlier record is a `string`
  record, with the same bytes, signature and hash.
- A client validates the value of its type before it writes (on every write: `set`, `import`, the web app,
  re-encryption on rotation) and after it decrypts. A `list` or `json` value that fails validation after decryption
  is an integrity error.
- A client that does not know types opens a value with the `string` domain only. A `list` or `json` record fails
  that decryption, so such a client reports an integrity error for the environment and shows no value; it fails
  closed. The CLI before types prints `INTEGRITY ERROR: a secret does not verify` and exits `6`. Update every client
  of a project before anyone writes a `list` or `json` value there.
- A future type gets a new domain. A client that does not know it fails closed in the same way.

Each stored version is a **secret record**, signed by its writer:

```json
{
  "project_id": "prj_…", "env_id": "env_…", "secret_id": "sec_…",
  "version": 7, "epoch": 2,
  "name_hmac": "…", "name_nonce": "…", "name_ciphertext": "…",
  "nonce": "…", "ciphertext": "…",
  "deleted": false,
  "log_seq": 12,                     // the project log head the writer verified
  "prev_record_hash": "…",          // SHA-256 of JCS of version 6's record, or null for version 1
  "created_at": "2026-11-23T20:14:00Z",
  "writer": { "kind": "user", "id": "usr_…" },   // or { "kind": "device", "id": "dev_…" }
  "sig": "…"                         // Ed25519 by the writer's identity key or device key, purpose "record"
}
```

- `name_ciphertext` and `ciphertext` are the AEAD output with the 16-byte tag appended. `name_hmac`, the nonces,
  ciphertexts, `prev_record_hash` and `sig` are base64url. `created_at` is RFC 3339 UTC with whole seconds
  (`2026-11-23T20:14:00Z`). `version` and `log_seq` are integers below 2^53.
- The record hash is `SHA-256(JCS(record))`, over the whole record including `sig`.
- A delete is a record with `deleted: true`, empty `nonce` and `ciphertext`, and the name still encrypted (so owners
  can see and restore deleted names).
- On rotation (see [§9.5](#95-rotation)), the rotating owner re-encrypts the latest record of every secret, deleted
  ones included, under the new epoch, as a new version with a new `name_hmac`. Old versions keep their old epoch.
- Values are UTF-8 text, at most 65,536 bytes, for every type.
- Names match `^[A-Za-z_][A-Za-z0-9_]{0,127}$` (portable environment variable names).

### 5.7 Verification rules for clients

A client that reads a secret record MUST check, before it uses the value:

1. The signature is valid for the writer's key.
2. The writer had write access to the environment at the time of the record, according to the verified project log
   (an `owner` or `writer` member, or a machine device with a `read-write` grant). The record's `log_seq` field
   (the log head the writer saw) fixes "at the time". In the state after entry `log_seq`:
   - the writer's pinned fingerprint matches the key that signed the record,
   - the environment exists, its current epoch equals the record's `epoch`, and no rotation is pending or required
     for it (a removal entry or a leave makes an environment read-only until its `rotate` entry).
3. `prev_record_hash` matches the previous version the client has, if it has one.
4. The version is not lower than a version the client cached before (rollback detection).
5. Decryption of the name and the value with the AADs above succeeds, and a `list` or `json` value is valid for its
   type.
6. `name_hmac` equals `HMAC-SHA256(name_mac_key, decrypted name)`, and no two secrets in the environment decrypt to the
   same name.

If any check fails, the client MUST stop and report an integrity error. It MUST NOT fall back to an unverified value.

**X-Wing pins.** A client that receives a key set with a valid X-Wing key (project keys, `GET /v1/users/{email}`)
stores the SHA-256 of that X-Wing key with the fingerprint. It MUST refuse, with an integrity error, a later key set
with that fingerprint that has no X-Wing key or another one, so that it never makes an `x25519` wrap to it. It takes
its own key set from its key pair, not from the server. An approver MUST refuse a machine device request without a
valid X-Wing key. A client sends the X-Wing key of its own key set with `PUT /v1/me/keys` when the server has none:
at the start of a session (`xwing: false` in `GET /v1/me` or `GET /v1/me/keys`) and when a project's keys lack it. A
`404` or `405` from an older server changes nothing.

### 5.8 Memory hygiene

- Private keys, EKs and plaintext values live in `zeroize`-on-drop types.
- The CLI SHOULD call `mlock` on key buffers where the OS allows it, and disable core dumps for its own process
  (`prctl(PR_SET_DUMPABLE, 0)` on Linux).
- No client or server writes a secret value, private key or token to a log.

### 5.9 HPKE profile

This section gives each value that an interoperable implementation of an EK wrap ([§5.5](#55-environment-keys))
needs. The code is `secrets_core::wrap` (`seal_with`, `open_with`) and `secrets_core::envelope` (`env_key_info`).

| Item | Suite `x25519` | Suite `xwing` |
|---|---|---|
| Specification | RFC 9180 | RFC 9180 with draft-ietf-hpke-pq-05 and draft-connolly-cfrg-xwing-kem-11 |
| Mode | `mode_base` (`0x00`) | `mode_base` (`0x00`) |
| KEM | DHKEM(X25519, HKDF-SHA256), `0x0020` | X-Wing (MLKEM768-X25519), `0x647a` |
| KDF | HKDF-SHA256, `0x0001` | HKDF-SHA256, `0x0001` |
| AEAD | ChaCha20Poly1305, `0x0003` | ChaCha20Poly1305, `0x0003` |
| Recipient public key | X25519 key of the key set, 32 bytes | X-Wing key of the key set, 1,216 bytes ([§5.3](#53-key-types)) |
| Recipient private key | X25519 private key, 32 bytes | X-Wing seed, 32 bytes ([§5.3](#53-key-types)) |
| `enc` | 32 bytes | 1,120 bytes |

- **API.** The single-shot API of RFC 9180 §6.1: `SealBase(pkR, info, aad, pt)` and `OpenBase(enc, skR, info, aad,
  ct)`. Each wrap uses one context for one message, so the sequence number is always 0 and the nonce is
  `base_nonce`. The secret export interface is not used.
- **`info`.** `AAD("secrets/v1/ek-wrap", project_id, env_id, u32_be(epoch), recipient_id)`, with the encoding of
  [§5.2](#52-encodings). `project_id`, `env_id` and `recipient_id` are the text forms of the IDs (`prj_…`, `env_…`,
  `usr_…` or `dev_…`) as UTF-8 bytes. The code is `env_key_info` in `crates/core/src/envelope.rs`.
- **`aad`.** Always empty (zero bytes). All context is in `info`.
- **Non-contributory X25519 (suite `xwing`).** The recipient refuses an `enc` whose X25519 part (its last 32 bytes)
  gives an all-zero X25519 shared secret, for example a low-order point (`XWingRejectNonContrib`). The open then fails
  as a wrong key does. The sender does not check the X25519 part of the recipient's public key; the binding signature
  ([§5.3](#53-key-types)) covers that key.
- **`pt`.** The 32-byte EK.
- **Wire bytes.** `enc || ciphertext || tag`, where `ciphertext || tag` is the `ct` of RFC 9180 and `tag` is the last
  16 bytes. A reader splits the bytes at the `enc` length of the suite. In JSON the bytes are base64url
  ([§5.5](#55-environment-keys)). A wrap is 80 bytes (`x25519`) or 1,168 bytes (`xwing`).
- **Conformance tests** (`official_vectors` in `crates/core/src/wrap.rs`). The tests run `seal_with` and `open_with`
  on encryption 0 of each vector below, with the vector's `ikmE` as randomness and the vector's AAD, and compare `enc`,
  ciphertext and tag byte for byte. They also run `seal`, `open`, `seal_xwing` and `open_xwing` on the vector's keys
  and `info`, and compare their ciphertext and tag with ChaCha20Poly1305 under the vector's `key` and `base_nonce` and
  an empty AAD.
- **Known answers of the public functions** (`pinned_wraps_of_both_suites` in `crates/core/src/envelope.rs`).
  `wrap_env_key` and `wrap_env_key_x25519`, with fixed keys and fixed randomness, give the `enc`, ciphertext and tag
  of `docs/test-vectors/envelopes.json` in both suites, and their `info` equals the bytes of this section, written out
  by hand.
- **Refusal of non-contributory X25519** (`open_xwing_refuses_a_non_contributory_x25519_part`). For four low-order
  X25519 points, a wrap that plain X-Wing opens is refused by `open_xwing`.

| Suite | Source | File |
|---|---|---|
| `x25519` | RFC 9180 Appendix A.2.1 (base mode); from the CFRG `test-vectors.json` at commit `b1f7cb0` | `docs/test-vectors/official/rfc9180-x25519.json` |
| `xwing` | draft-ietf-hpke-pq-05 Appendix A.5 (HPKE); draft-connolly-cfrg-xwing-kem-11 (KEM) | `docs/test-vectors/official/xwing-hpke-pq.json` |

Each file gives its source URL, and the X25519 file gives the SHA-256 of its sources. RFC 9180 prints the X25519
private keys before the clamping of RFC 7748; the tests compare them after the clamping.

---

## 6. The project log

The project log is how clients know, without trusting the server, who has access to a project.

### 6.1 Entries

Each entry:

```json
{
  "project_id": "prj_…",
  "seq": 12,
  "prev_hash": "…",                 // SHA-256 of JCS of entry 11 (including its sig); null for seq 1
  "type": "member_add",
  "body": { … },
  "author": "usr_…",
  "created_at": "2026-11-23T20:14:00Z",
  "sig": "…"                         // Ed25519 by the author's identity key, purpose "log"
}
```

Entry types and bodies:

| Type | Body | Who may author |
|---|---|---|
| `genesis` | `project_name`, creator `user_id`, creator `identity_fpr`, `nonce` (32 random bytes) | Any user (creates the project) |
| `member_add` | `user_id`, `identity_fpr`, `role` | Owner |
| `member_role` | `user_id`, `role` | Owner (an owner may not demote the last owner) |
| `member_remove` | `user_id`, `devices` (absent if empty), `rotations` (see below) | Owner (another member); or the member itself (leave). Never the last owner. |
| `member_rekey` | `user_id`, `identity_fpr`, `rotations` | The member itself, signed with the old identity key ([§9.6](#96-account-reset)) |
| `env_create` | `env_id`, `env_name` | Owner |
| `env_rename` | `env_id`, `env_name` | Owner |
| `env_delete` | `env_id` | Owner |
| `device_grant` | `device_id`, `device_fpr`, `env_id`, `access` (`read` / `read-write`) | Owner |
| `device_ungrant` | `device_id`, `env_id`, `rotations` | Owner |
| `rotate` | `env_id`, `epoch`, `reason` (`create` / `manual` / `removal`), `key_commitment` | Owner |
| `project_rename` | `project_name` | Owner |

Field encodings: fingerprints (`identity_fpr`, `device_fpr`) are the 20 fingerprint bytes in base64url; `prev_hash` is
base64url; `project_name` and `env_name` match `^[a-z0-9][a-z0-9_-]{0,63}$`; `created_at` is whole-second UTC
(`YYYY-MM-DDTHH:MM:SSZ`). The entry hash is `SHA-256(JCS(entry including sig))`.

**The project ID is bound to its first owner:** `project_id` is the first 16 bytes of
`SHA-256(AAD("secrets/v1/project-id", user_id, identity_fpr, nonce))` over the genesis fields (`identity_fpr` and
`nonce` as raw bytes). The server and every client MUST check it. A server can therefore not invent a log for a project
ID that a client got from a source it trusts (a project file, a flag, a device scope). It can still list an invented
project under a familiar *name*, so clients MUST store and use IDs after the first lookup.

`rotations` lists `{env_id, epoch}` for each environment the removed party could read, in the order the environments
were created, each with the epoch after the current one:

- An owner removes another member: every environment that is not deleted.
- `device_ungrant`: that environment.
- A member leaves: `rotations` is empty. The leaving member cannot rotate for the others, so every environment becomes
  `rotation_required` until an owner appends a `manual` rotation for it (see [§9.4](#94-removal-and-mandatory-rotation)).

`devices` lists the machine devices that lose every grant in this project together with the member, each once, each with a
grant. A member who leaves lists none. An empty list is absent from the signed JSON.

A removal entry with non-empty `rotations` must be followed directly, in the same request, by one `rotate` entry per
listed rotation, in the same order, with `reason: "removal"`, by the same author. An `env_create` must be followed
directly by its `rotate` entry with `epoch: 1` and `reason: "create"`. No other entry may come between them.

### 6.2 Validation

The server and every client validate the log from `genesis`:

1. `seq` starts at 1 and increases by 1. `prev_hash` matches.
2. The signature is valid for the author's identity key, as pinned by `genesis` or a `member_add`.
3. The author had the required role in the state after entry `seq - 1`.
4. The body is consistent with that state (no duplicate member, no grant on a deleted environment, epochs increase by
   1, a project always has at least one owner).
   - Environment IDs are never reused, and names are unique among environments that are not deleted.
   - A device's grants in one project all pin the same `device_fpr`.
   - A rename or role change must change something. `env_delete` ends every grant on that environment.
5. The rotation rules in [§6.1](#61-entries) hold. A log (or a batch of new entries) that ends while rotations are
   still due is invalid.

A removed member's old entries stay valid: the client verifies each entry with the key whose fingerprint was pinned at
the time, which it fetches with `GET /v1/projects/{p}/keys` and checks against the fingerprint.

The server rejects an invalid entry. A client that sees an invalid log stops with an integrity error.

### 6.3 Client state and rollback detection

- A client caches, per project, the highest `(seq, entry_hash)` it has verified.
- When the server returns a log, the client checks that it contains the cached entry with the same hash, and that
  it is not shorter. Otherwise the client reports a fork or rollback and stops.
- The log is small (tens to hundreds of entries), so clients fetch it whole and incrementally (`?after_seq=`).

### 6.4 Identity key pinning

- `member_add` pins the member's identity fingerprint. It changes only with a
  `member_rekey` that the old identity key signs, or with a `member_remove` and a new `member_add`
  (see [§9.6](#96-account-reset)). A client that sees a `member_rekey` of another member after its cached log head MUST
  warn the user and show the new fingerprint.
- When an owner adds a user, the owner's client fetches the user's public keys from the server, shows the fingerprint,
  and pins it in the entry. If the client has seen this user before (in another project, or cached), it MUST warn
  loudly when the fingerprint differs.

---

## 7. Identity and authentication

### 7.1 Overview

| Client | How it gets an access token | Token binding |
|---|---|---|
| Web app | Passkey login → browser session | DPoP, browser Ed25519 key |
| User device (CLI on a laptop) | Device grant once; then JWT bearer assertions | DPoP, device Ed25519 key |
| Machine device (server, CI) | Device grant once; then JWT bearer assertions | DPoP, device Ed25519 key |

- **Accounts, sessions, invites, devices and tokens are authchad** (its specification, profile `AC1`), with namespace
  `secrets/v1`, signup by invite only at the account API (open signup gives an invite too, [§7.7](#77-email-addresses)), key-bound sessions only, end-to-end encryption (its spec 12), and the limits of this
  section. Its account API is mounted below `/v1/auth` (the server's `auth_path`, written `{auth}` here) and its OAuth
  endpoints at `/oauth/*`. This document has what is different or added: the rules of this application are its hooks.
  authchad knows nothing of projects or secrets.
- IDs in the account API are base64url of their 16 bytes. This application's own routes and its signed log use the
  `usr_…`/`dev_…` text of the same bytes. Clients map between the two.
- **Access tokens** are opaque, 32 random bytes, valid 15 minutes. The server stores only their
  SHA-256 hash. Every access token is DPoP-bound (`cnf.jkt` semantics, RFC 9449); a request with a token and no valid
  proof is rejected.
- **There are no refresh tokens.** A device proves possession of its device key to get a new access token (RFC 7523,
  [§7.5](#75-token-renewal-jwt-bearer-assertions-rfc-7523)). Revoking a device ends all its access within 15 minutes,
  or at once for new token requests. A CI job needs one secret (the device key), not a rotating token.

### 7.2 DPoP

The server implements RFC 9449 with these choices:

- Algorithms `EdDSA` (Ed25519) and `ES256`. The key fixes the algorithm. The JWK thumbprint (RFC 7638) identifies it. A
  device's key is Ed25519, because it also signs records.
- Proofs MUST include `jti`, `htm`, `htu`, `iat`, and `ath` when an access token is present. A proof without an access
  token MUST NOT carry `ath`.
- The header has `typ` = `dpop+jwt`, `alg` and a public `jwk`; a `jwk` with a private member (`d`) is rejected. `jti` is 1–64 characters (clients use 16 random bytes in base64url). A proof is at most
  4096 bytes.
- The server requires a **server nonce** (`DPoP-Nonce`). Nonces rotate every 5 minutes; the server accepts the current
  and previous nonce. A request with a missing or old nonce gets `401` with `use_dpop_nonce` and a fresh nonce; clients
  retry once.
- `iat` must be within ±60 seconds of server time. The server rejects a reused `jti` within the nonce window.
- `htu` is compared exactly, without query and fragment (RFC 9449 §4.3), to the public URL the server is configured
  with plus the request path (not to the `Host` header), because the server sits behind a proxy.

### 7.3 People: passkeys (WebAuthn)

- **Relying party ID:** the web origin's host (for example `secrets.example.com`). The server verifies the origin
  against its configured web origin(s).
- **Signup** is by invite only (see [§13](#13-instance-admin)). Flow:
  1. The user opens the invite link in the web app and chooses a display name. The account gets the email address that
     the invite names ([§7.7](#77-email-addresses)); the signup sends no identifier.
  2. The web app creates a passkey with `residentKey: required`, `userVerification: required`, and the `prf`
     extension. If the create response has no PRF output, it runs one `get` to evaluate PRF, started by a new user
     gesture: some browsers refuse a second passkey prompt without one.
  3. The web app generates the identity key and the recovery key, builds two envelopes (passkey PRF, recovery key), and
     sends them with the recovery verifier (`recovery_verifier`, Ed25519, and `recovery_verifier_mldsa`, ML-DSA-65) and
     the attestation (`POST {auth}/signup/finish`, field `e2ee`). The public
     keys of the identity key are in the signup's `app` field: `{"identity": {"sig_pub", "enc_pub", "xwing"}}`
     ([§5.3](#53-key-types)). The server stores
     the profile (display name, email address, fingerprint, and the admin flag of a host's admin invite) in the same
     commit. A signup with an invite that names no address (an invite from before addresses) is refused at
     `signup/start` (`400 invalid_request`), before the passkey step; the web app says to ask an admin for a new invite.
     Attestation format `none` is accepted.
  4. The web app shows the recovery key once, as 14 numbered groups, with copy, download (`.txt`) and print. The user
     confirms that they saved it by entering the whole key; the web app reads it with the rules of a recovery key
     ([§5.4](#54-identity-key-protection)) and says whether it is too short or long, has a wrong character, has a typo (checksum) or is another key.
- **Login:**
  1. The web app creates a browser DPoP key, then asks for a discoverable-credential assertion with
     `userVerification: required` and PRF evaluation (`prf.eval`) with the fixed input of
     [§5.4](#54-identity-key-protection). One prompt signs and gives the PRF output.
  2. The server verifies the assertion and returns a **browser session**: an access token bound to the browser DPoP
     key, the user's envelope for that credential, and the user's public data.
  3. The web app unwraps the identity key in memory.
- **Credential algorithms and attestation:** the server offers ES256 (`-7`), EdDSA (`-8`) and RS256 (`-257`) in
  `pubKeyCredParams` and accepts attestation format `none` only. It follows WebAuthn Level 3 §7.1 and §7.2 with this
  policy:
  - UP and UV are required. BS without BE is rejected.
  - `crossOrigin: true` and any `topOrigin` are rejected. The origin must match exactly.
  - The credential public key has exactly the required COSE parameters. Duplicate or optional parameters are rejected.
  - The signature counter starts at the registered value. It must increase when either side is non-zero.
  - Authenticator data has no trailing bytes. Extension data, if present, is one CBOR map. An assertion carries no
    attested credential data.
  - Client data that is not valid UTF-8 is rejected (stricter than WebAuthn, which replaces invalid sequences).
  - The WebAuthn user handle is the 16 raw bytes of the user ID. `login/finish` MUST carry it (`user_handle`), and it
    MUST match the owner of the credential.
- **Ceremonies are stateless:** `…/start` returns an opaque `ceremony` token (a MAC over the challenge, its kind and
  expiry, valid 5 minutes) that the client sends back to `…/finish`. Each challenge is accepted once.
- **Envelope key IDs:** a passkey envelope uses `kid` = base64url of the credential ID; the recovery envelope uses
  `kid` = `recovery` ([§5.4](#54-identity-key-protection)). The user text in the envelope's AAD is the `usr_…` form of
  the user ID.
- **Login response** (`POST {auth}/login/finish`): the user, the session, the access token, and the envelope of the
  passkey that signed.
- **Browser session lifetime:** access token 15 minutes, renewable with `POST {auth}/session` (the current token in
  `Authorization` and a DPoP proof over it; the token may already be expired) for up to 1 hour idle and 12 hours
  absolute. After that, the user logs in again with a passkey.
- **Keeping the identity key across page reloads:** the web app stores the identity private key, the browser DPoP key
  and the session token in IndexedDB, encrypted with a non-extractable WebCrypto AES-GCM key, for the life of the
  browser session. It MUST delete them at logout, and when it finds that the session ended.
  The encryption protects a copy of the browser profile that does not include the non-extractable key. It does not
  protect against a script that runs on the web origin: such a script can read the stored keys and use them until the
  session ends (the token and the DPoP key), and later (the identity key). A non-extractable WebCrypto DPoP key would
  not change this, because the same script can read the identity key, which is worth more. The defence against such
  a script is the CSP and the absence of third-party code ([§12.2](#122-security-requirements)). After a suspected
  compromise, the user replaces the identity key ([§9.6](#96-account-reset)).
- **Fresh login:** adding or removing a passkey, setting the recovery key and approving a device need a passkey assertion
  that is at most 15 minutes old. Otherwise the answer is `401 step_up_required`, and the client asks for the passkey
  with `POST {auth}/step-up/start` and `/finish`, for a named action. A device can never do these things.
- **More passkeys:** a logged-in user can add passkeys (each with its own PRF envelope) and remove them, as long as one
  passkey remains. A new passkey's user name is the account's email address; an account without one adds an address
  first.
- **Recovery** (authchad's recovery with the key, end-to-end): `POST {auth}/recovery/key/start` with the account's
  email address (any case; the old handle for an account that has no address yet) returns the options of a new passkey
  and the recovery envelope (for an unknown address, a decoy of the same shape, the same each time). The web app opens the envelope with the recovery key, signs the challenge with both
  signers of the recovery key (`signature`, Ed25519; `signature_mldsa` and `verifier_mldsa`, ML-DSA-65), and finishes
  (`/recovery/key/finish`) with the new passkey and its envelope. A verifier of Ed25519 only becomes the composite in
  the same commit. The account is then on hold
  (72 hours): an older passkey can undo the recovery, and the recovery key cannot change. Recovery by email or by an
  owner is refused: it cannot restore the identity key.
- **New recovery key:** `PUT {auth}/recovery/key` with `verifier` (Ed25519), `verifier_mldsa` (ML-DSA-65) and the new
  recovery envelope, after a passkey use in the last 15 minutes.
- **Recovery status:** `GET {auth}/recovery` returns `has_key`, `key_composite` and `hold_until`. Accounts from before the recovery
  verifier have a recovery envelope but no verifier (`has_key` is false): the web app and the CLI tell such a user to make
  a new recovery key. The web app shows a hold on every page.
- **Recovery key upgrade:** when `key_composite` is false, the web app says so at login and asks the person on the
  account page to type the recovery key once. It runs `POST {auth}/recovery/key/upgrade/start` (a challenge) and
  `/finish` with both signatures and the ML-DSA-65 public key, after a passkey use in the last 15 minutes. The stored
  Ed25519 key checks that it is the same recovery key; the key does not change.

### 7.4 CLI and machines: Device Authorization Grant (RFC 8628)

All device enrollment uses RFC 8628, with extension parameters for the device's keys. One flow serves user devices
and machine devices.

**Step 1: device authorization request** (`POST /oauth/device_authorization`,
`application/x-www-form-urlencoded`):

| Parameter | Value |
|---|---|
| `scope` | `user` for a user device. `env:<project_id>/<env_id>:read` / `:read-write` (space-separated, all in one project, at most 20) for a machine device. `machine` for a machine device whose approver chooses the project, the environments and the access |
| `device_name` | A label chosen by the user, for example `alice-laptop` or `shop-prod-web` (1–64 chars) |
| `data` | JSON: `{"enc_key": <X25519 public key, base64url>, "client_info": <CLI name, version, OS and architecture, at most 128 characters, for example "secrets-chad/0.1.0 linux-aarch64">, "xwing": {"key", "binding"}}` ([§5.3](#53-key-types); absent from devices made before X-Wing). It stays below authchad's limit of 2,048 bytes. An approval refuses a device whose binding is not valid for its Ed25519 key |
| `enc_key` | A user device only: its key for authchad's device envelope. With `enc_suite=xwing`, the X-Wing key of the data (`xwing.key`); with `x25519` or without `enc_suite` (a client from before), the X25519 key of the data. An approval refuses a new user device whose `enc_key` is not that key |
| `enc_suite` | A user device only: `xwing` (a client of this version) or `x25519` |
| `device_id` | Only to move an approved user device to `xwing` (authchad's `request_device_again`): its own ID. The DPoP proof is of its key, `scope` is `user` and `enc_suite` is `xwing`. authchad keeps the device's stored name and data |

The request MUST carry a DPoP proof made with the device's Ed25519 signing key: that key is the device key. A request
with another scope or data is refused with `invalid_scope`. An approval of a device whose key is not Ed25519 is refused.

**Step 1 response** (RFC 8628 §3.2):

```json
{
  "device_code": "…",                       // 32 random bytes, base64url; stored hashed
  "user_code": "WDJB-MJHT",                 // 8 chars, RFC 8628 §6.1 alphabet BCDFGHJKLMNPQRSTVWXZ
  "verification_uri": "https://secrets.example.com/device",
  "verification_uri_complete": "https://secrets.example.com/device?user_code=WDJB-MJHT",
  "expires_in": 600,
  "interval": 5,
  "device_id": "…"                          // base64url
}
```

The server assigns the `device_id` at this step; the approving owner signs it into `device_grant` entries. The DPoP
nonce rules of [§7.2](#72-dpop) apply to both OAuth endpoints; a missing or stale nonce returns
`400 {"error": "use_dpop_nonce"}` with a fresh `DPoP-Nonce` header (RFC 9449 §8).

The CLI prints the URI, the user code, and the device fingerprint. It MUST NOT treat `verification_uri_complete` as a
substitute for showing the code (RFC 8628 §3.3.1). If a person looks at the terminal, it also shows
`verification_uri_complete` as a QR code, and opens it in the browser unless `--no-browser` is given, the session is
remote (SSH) or there is no desktop. It does both only if that link is `<web_app>/device?user_code=<user_code>`, with the
`web_app` of the discovery document: a server must not make the CLI open another address.

**Step 2: user interaction** (in the web app at `verification_uri`):

1. The user logs in with a passkey (if not already logged in) and enters or confirms the user code.
2. The web app fetches the pending request (`GET {auth}/device/{user_code}`: `device`, `name`, `public_key`,
   `enc_key`, `enc_suite`, `again`, `scope`, `data`, `ip`, `created`) and shows: device name, device fingerprint, requested scope
   (project and environment names, access level), the requester's IP address, `client_info`, and the time of the
   request. The device fingerprint is the one of the device key set ([§5.3](#53-key-types)), which covers the X-Wing
   key through its binding. For a request **again** (`again` true, a move to `xwing`) the stored data can be from
   before X-Wing keys, so the fingerprint is authchad's over the device key and the X-Wing key (`fingerprint_of`:
   SHA-256 of the canonical JWK and the key, first 10 bytes, 5 groups of 4 hex digits); `secrets-chad device upgrade`
   shows the same.
3. The page shows a warning: *"Approve only if you started this on a device you control, just now."*
4. The user clicks **Approve** or **Deny**.
   - **User device (`scope=user`):** any logged-in user may approve, for their own account. For a new device the
     client checks that `enc_key` is the key of the data for `enc_suite` (the X-Wing key with a valid binding, or the
     X25519 key). It refuses `x25519` when the data has a valid X-Wing binding: the fingerprint does not cover the
     suite, so a server could otherwise ask for a weaker envelope. A client from before X-Wing keys has no binding and
     still gets `x25519`. For a request again it checks that the suite is `xwing` and the key has 1,216 bytes, and,
     when the stored data has an X-Wing key, that `enc_key` is that key. The server's hook applies the same rules. It seals the
     identity secret to `enc_key` in that suite (see [§5.4](#54-identity-key-protection)), and sends the envelope with
     the approval. authchad replaces the envelope of a device approved again in the same commit; the device keeps its
     ID, its key and its credential file.
   - **Machine device (`scope=machine`):** the approver first chooses one project that they own, at least one of its
     environments, and the access. Anyone who is logged in and has the user code can see or deny the request, as for a
     user device. The rest is the same as below.
   - **Machine device (`scope=env:…`):** the approver MUST be an owner of the project. The web app appends one signed
     `device_grant` log entry per environment, and seals the current EK of each environment to the device key
     (suite `xwing` when the data has a valid X-Wing key, [§5.5](#55-environment-keys)).
     The server checks the approver's role and the log entries.
5. After the approval of a new user device, the page shows the account identity fingerprint under the label
   *Account identity fingerprint*, and tells the user to type it into the terminal (see the identity check in Step 3).
   It differs from the device fingerprint of item 2. After any other approval (a machine, or a user device approved again) the page tells the user to go
   back to the terminal, which finishes without a question.

**Step 3: device access token request** (`POST /oauth/token`, polled every `interval` seconds):

```
grant_type=urn:ietf:params:oauth:grant-type:device_code
device_code=…
```

with a DPoP proof made with the device key. Responses follow RFC 8628 §3.5:
`authorization_pending`, `slow_down` (the client adds 5 seconds to its interval), `access_denied`, `expired_token`.
On success:

```json
{
  "access_token": "…",
  "token_type": "DPoP",
  "expires_in": 900,
  "scope": "user",                 // the requested scope
  "device_id": "…",                // base64url
  "user": "…",                     // user devices: the user, base64url
  "envelope": { "suite": "xwing", "enc": "…", "ciphertext": "…", "tag": "…" }   // user devices: sealed to enc_key
}
```

A user device opens `envelope` with the private key of its suite: the X-Wing seed or the X25519 key of its key set
(an envelope without `suite` is `x25519`). The CLI says that a device with an `x25519` envelope should move
(`secrets-chad whoami`, `secrets-chad device upgrade`). Each later token answer (§7.5) has it again, so a device
that runs again opens it from its new token. The envelope that holds the identity key is not authenticated: the server
could seal an identity of its own. A client MUST therefore make the user enter the identity fingerprint that the
approving browser shows, and compare it, before it stores anything. No flag skips this. A device that asked for
`xwing` refuses its first envelope in another suite. The device credential keeps the identity fingerprint that the
user checked ([§7.6](#76-device-credential-storage)), and every later session refuses an envelope whose identity key
has another fingerprint (an integrity error). A stored credential from before this rule has no fingerprint: the CLI
adds the one of its next session (trust on first use) and writes the credential again. A credential from
`SECRETS_DEVICE` or a file without a fingerprint is checked by no one; log in again to get one. Machine devices have
no envelope: their key pair is their identity, so the rule does not apply. The device then fetches
`GET /v1/me/keys`: `device_id`, `device_name`, `user_id` (user devices) and `xwing` (whether the server has the X-Wing
key of the caller's key set, [§5.7](#57-verification-rules-for-clients)). A user device without an envelope, for
example one approved before store version 102, is told to log in again.
A machine device lists its projects with `GET /v1/projects` and fetches its EK wraps per project.

The approval API used by the web app is authchad's, with this application's rules in its hooks:

- `GET {auth}/device/{user_code}`, as above. For a machine scope with a project, only an owner of the project sees it;
  anyone else gets `403`.
- `POST {auth}/device/{user_code}/approve` with `{"app": {"kind":"user"}, "envelope": {…}}` (authchad's field) or
  `{"app": {"kind":"machine","entries":[…],"wraps":[…]}}`. The scope decides the kind of the device. The machine
  entries MUST be exactly one `device_grant` per requested environment, in scope order, with the request's `device_id`,
  fingerprint and access. For an unassigned request they MUST be 1 to 20 `device_grant` entries of one project, with the
  request's `device_id` and fingerprint. The server commits them, the wraps, the device and the approval in one
  transaction. A refusal of the entries or wraps has the codes of the project routes, for example `integrity_error` or
  `wraps_mismatch`.
- `POST {auth}/device/{user_code}/deny`.
- A request that is no longer pending returns `404` (or `409 conflict` if it changed during the call).

**Abuse limits (RFC 8628 §5):**

- User code entry: at most 5 failed attempts per browser session per 10 minutes, and 50 per IP per hour.
- A device code is single use and expires after 10 minutes.
- Device authorization requests: at most 10 per IP per hour.

### 7.5 Token renewal: JWT bearer assertions (RFC 7523)

A registered device gets a new access token with:

```
POST /oauth/token
grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
assertion=<JWT>
```

- `iss` and `sub` are the device ID as base64url of its 16 bytes. The JWT is signed with the device's Ed25519 key. Header: `alg` = `EdDSA`, `typ` = `JWT` or absent, no `jwk`.
  Claims: `iss` and `sub` = `device_id`, `aud` = the token endpoint URL (a string, or an array that contains it),
  `iat`, `exp`, `jti` (1–64 characters).
- The server accepts it when `iat < exp <= iat + 300`, `iat <= now + 60` and `now < exp`.
- The request carries a DPoP proof with the same key. The issued token is bound to it.
- The server rejects the request if the device is revoked, its user is disabled, or the `jti` was used before.
- Response as in step 3, without `device_code` semantics.

### 7.6 Device credential storage

| Client | Storage |
|---|---|
| CLI on a desktop OS (**planned**; today: as on a server) | OS keyring (macOS Keychain, Windows Credential Manager, Secret Service on Linux) through the `keyring` crate. Keyed by `issuer` + `device_id`. |
| CLI on a server (no keyring) | A file, default `$XDG_CONFIG_HOME/secrets-chad/devices/<device-id>.key`, mode `0600`, owner-only directory `0700`. The CLI refuses a file with looser permissions. |
| CI | A single environment variable `SECRETS_DEVICE` holding an exported device credential (see [§11.7](#117-machine-and-device-commands)). |

A **device credential** export is `sdc1_` followed by base64url of the JCS JSON
`{issuer, device_id, sig_priv, enc_priv, identity_fpr?}`. `identity_fpr` (base64url, 20 bytes) is the identity
fingerprint that the user checked at login, for a user device only; a credential without it is from before the rule
in [§7.4](#74-cli-and-machines-device-authorization-grant-rfc-8628). It is a secret; the CLI warns before printing it.

### 7.7 Email addresses

An email address identifies an account ([decision 004](decisions/004-email-identity.md)). It is a contact and a
lookup key only: it MUST NOT log anyone in and MUST NOT recover an account. Login is a passkey ([§7.3](#73-people-passkeys-webauthn));
recovery is the recovery key.

- **Validation:** after trimming, ASCII only (`400 invalid_request`, admin CLI exit `2`); one `@`; a local part of 1 to 64 bytes that does not start or end with `.`; a
  domain with at least one `.`, no empty label, no label that starts or ends with `-`; at most 254 bytes in all; no
  white space, control character or one of `< > ( ) [ ] , ; : " \`. An internationalized domain is given in its
  punycode form (`xn--…`). Non-ASCII addresses are refused because Unicode case folding maps some characters to ASCII
  ones (the Kelvin sign `K` folds to `k`): the key of one address could be another's.
- **Forms:** the **display form** is the trimmed address with a lower-case domain; the profile keeps it, mail goes to
  it, and the web app and the CLI show it. The **lookup key** is the display form in lower case; it is the account's
  identifier in the account API and is unique. Lookups and uniqueness ignore ASCII case, also in the local part.
- **Proof at signup:** a server invite names one address ([§13](#13-instance-admin)). The account from it gets that
  address; the admin who invites vouches for it. With `[mail]` ([§14.8](#148-mail)) the server mails the link to the
  address.
- **Signup modes:** `[signup] mode` in `server.toml` ([§14.1](#141-configuration)) is `"invite"` (the default) or
  `"open"`. Invites work in both modes. `"open"` needs `[mail]`: the server refuses to start without it. `GET
  /v1/signup` answers `{open}`.
- **Open signup:** authchad's routes run it, only in the `"open"` mode. `POST {auth}/signup/code/start` `{address}` (no
  session) mails a six-digit code to the address and returns `{state, minutes}`. `POST {auth}/signup/code` `{state,
  code}` returns `{invite, minutes}`: the token of a server invite for that address, without the admin flag, valid 30
  minutes. The person then signs up with it at `{auth}/signup/start`,
  as with any server invite, and creates a passkey. The code proves the address only and logs no one in. Codes follow
  the rules of a change by code below: an HMAC under the ceremony key, single use, 10 minutes, a wrong code uses up the
  state (`400 wrong_code`), and a used, expired or forged state is `400 ceremony`. The limits per address are shared
  with address changes (see **Code limits** below). Each start also counts against `[signup] per_ip_per_hour`,
  `per_hour` and `per_domain_per_hour` ([§14.3](#143-limits-and-abuse-controls)). When `client_ip_header` is set and a
  start lacks it, the server answers `400 client_ip_missing`, as on every route without a session ([§14.1](#141-configuration)).
  An address whose domain `[signup]` refuses is `403 domain_refused`. In invite mode, both routes answer `403
  signup_closed`.
- **No enumeration at signup:** for an address that has an account, `{auth}/signup/code/start` gives the same answer and
  counts the same limits. The mail to that address says that an account exists and how to log in, and holds no code.
  Every code for such a state is `400 wrong_code`.
- **Change by code:** authchad's routes run it, only with `[mail]` (without it, both routes answer `404 not_found`).
  `POST {auth}/me/identifier/start` `{address}` (a person's session with a passkey use in the last 15 minutes, else
  `401 step_up_required`) mails a six-digit code to the new address and returns `{state, minutes}`. `POST
  {auth}/me/identifier` `{state, code}` sets the address and returns `{identifier}`, the lookup key. The server's hook
  writes the display form to the profile in the same transaction. The old address gets a notice without a link. The code is an HMAC of the account, the new address and
a random challenge under the server's ceremony key. It is kept only in the
  outbox entry of its mail until that mail is sent, and then removed; the server keeps no other copy. The
  `state` is MAC-protected, names the account and the address, and expires after 10 minutes. A state works once: a
  wrong code (`400 wrong_code`) uses it up, and a used, expired or forged state is `400 ceremony`. The limits are
  those of **Code limits** below, and at most 2 codes per minute and 10 in any 24 hours per account. For an address of
  another account, the answer and the counted limits are the same as for a free address. That address gets a notice
  that another account tried to use it, without a code, and every code for that state is `400 wrong_code`. The code
  proves the address and logs no one in.
- **Code limits** (signup and address change together): for one address, at most 2 codes per minute (`429
  rate_limited`); at most 10 in any 24 hours from one client bucket, and 30 from all clients (`429 too_many_codes`).
  After 5 wrong codes for one address from one client bucket in 24 hours, that bucket gets no code for that address for
  24 hours (`429 too_many_codes`). A client bucket is an IPv4 address, or the /64 prefix of an IPv6 address. For these
  counts only, a `+tag` in the local part counts as the address (`jane+1@example.com` counts as `jane@example.com`); the
  account keeps the address as written. The trade-off: a client that controls many buckets can still use up the 30
  codes of an address for a day, which delays a signup or an address change for that address; it cannot log in, read
  anything, or learn whether the address has an account.
- **Change by the host:** `secrets-server admin set-email <address-or-handle> <new-address>` ([§13.1](#131-admin-cli)),
  for a server without mail and for accounts from before addresses.
- **Lookups:** `GET /v1/users/{email}` matches the lookup key exactly: no prefix, no listing. At most 30 per minute and
  `[signup] lookups_per_day` (default 50, in both signup modes) per 24 hours per account; misses count too (`429
  rate_limited`). This is the remaining exposure: an exact lookup when adding a member must say whether the address has
  an account, so an account can test that many addresses a day. With open signup, anyone can get an account, and
  `per_ip_per_hour` limits how many accounts one client makes. Every other route answers the same for an address with
  or without an account. Members of a project see each other's address (`GET /v1/projects/{p}/people`); a person who is not a member
  sees only the account that they asked for by its exact address.
- **Accounts from before addresses** keep their old handle as identifier until they get an address. They log in and
  use their projects, and a recovery finds them by the handle, but nobody can add them as a member. The web app asks
  them for an address. `admin set-email` replaces the handle. A later release removes the handle paths, and refuses to
  start while an account has no address.

### 7.8 Account deletion and export

**Deletion.** A person deletes their own account in the web app (Account, **Delete account**). `GET /v1/me/delete`
answers `{sole_owner, projects}`: every project of the account, and the projects where it is the only owner, with their
names. `POST {auth}/me/delete` `{confirm, app: {projects}}` deletes the account: authchad checks the session and
`confirm`, and the server's hook (`commit_delete`) checks the rest and adds its writes. `app.projects` holds the signed
leaves, because authchad signs nothing for this application. The server requires:

- a person's session whose passkey was used in the last 15 minutes, else `401 step_up_required` (the client runs a
  step-up and repeats the request). A device has no passkey, so it can never delete an account;
- `confirm`, the account's address as the person typed it (case and spaces do not matter), else `400 unconfirmed`. An
  account from before addresses types its handle; the clients remove a leading `@`. An account without an identifier
  is refused with `400 unconfirmed`;
- no project where the account is the only owner, else `409 sole_owner`. The person deletes each such project
  ([§9.7](#97-delete-a-project)) or makes another member an owner of it first;
- that the account is not the last enabled admin, else `409 last_admin` (the rule of `admin disable`);
- one change per project of the account, exactly: a `member_remove` of the caller, signed by the caller, without
  `rotations` or `devices` (a leave, [§9.4](#94-removal-and-mandatory-rotation)). A project missing or added is `409
  projects_changed`; another entry is `400 integrity_error`. A body without `app.projects` is `400 invalid_request`.
  The body can be as large as the bulk limit of this application's routes (1 MiB).

In one transaction the server appends each leave, which marks every live environment of the project `rotation_required`
in its log, and deletes the account row, its sessions, tokens, user devices and their identity envelopes, passkeys,
recovery key and recoveries, identity envelopes, OAuth grants, API keys, open server invites that it created, its
account events and its profile. It writes one account event `account_delete` with the account ID and no address or IP
address. The address is free afterwards: an invite or an open signup can create a new account with it. Machine devices
that the person approved stay, as after a removal ([§9.4](#94-removal-and-mandatory-rotation)). The EK wraps sealed to
the old identity key stay in the projects' history; later epochs are not sealed to it. A project log keeps the old user
ID in its signed entries.

`secrets-chad account delete` checks the projects (exit `1` with their names when the account is the only owner of one),
asks a person at a terminal to type the address (exit `2` without one), and prints the account page of the web app,
where the person confirms with a passkey. A coding agent is refused with exit `9`.

**Export.** `GET {auth}/me/export` (a person's session from a first-party client) answers what authchad knows about the
account: `identifier`, `created`, `devices` (`name`, `machine`, `created`, `revoked`: the user devices and the machines
that the account approved), `passkeys` (`created`, `last_used`, `syncs`) and `events` (`time`, `action`, `target`,
`ip`, newest first, at most 10,000). The server's hook (`export_data`) adds `app`: `{email, display_name}` from the
profile. `secrets-chad account export --out FILE` (mode `0600`) and the web app's **Download my data** read it, add
the projects from the verified logs, and write the same JSON document, `format` `secretschad-account-export/2`:
`profile` (`email`, `display_name`, `created`), `devices`, `passkeys`, `projects` (`project_id`, `name` and `role`, read
from the verified log of each project), `events` and `exported`. It holds no key, no fingerprint, no secret name and no secret
value: `export` writes the values of an environment ([§11.5](#115-export)).

---

## 8. Authorization

### 8.1 Project roles

| Action | Owner | Writer | Reader | Machine device `read-write` | Machine device `read` |
|---|---|---|---|---|---|
| Read secrets | all envs | all envs | all envs | granted envs | granted envs |
| Write and delete secrets | ✓ | ✓ | — | granted envs | — |
| See secret history | ✓ | ✓ | ✓ | granted envs, from grant epoch | granted envs, from grant epoch |
| Create, rename, delete environments | ✓ | — | — | — | — |
| Add or remove members, change roles | ✓ | — | — | — | — |
| Approve and revoke machine devices | ✓ | — | — | — | — |
| Rotate keys | ✓ | — | — | — | — |
| See the project audit log | ✓ | — | — | — | — |
| Leave the project | ✓ (not the last owner) | ✓ | ✓ | — | — |

- A user device has exactly its user's rights. A browser session also.
- Adding a member requires an account on the instance. Owners find users by their exact email address
  ([§7.7](#77-email-addresses)); there is no user directory.

### 8.2 Instance admin

The admin flag is a property of a normal user account. In the web app it gives access to server invites
(see [§13](#13-instance-admin)). It gives no project rights, and the public API uses the admin flag for server invites
only. The other admin actions are the `secrets-server admin` CLI on the host, which needs access to the server's
configuration and database.

### 8.3 Quotas (defaults, configurable per instance and per user by the admin)

| Item | Default |
|---|---|
| Projects owned per account | No limit; `[limits]` sets one ([§14.3](#143-limits-and-abuse-controls)) |
| Environments per project | No limit; `[limits]` sets one |
| Secrets per environment | 1,000 |
| Versions kept per secret | 100 (older versions are pruned; the record chain restarts with `prev_record_hash` of the oldest kept record allowed to dangle) |
| Value size | 64 KiB |
| Members per project | No limit; `[limits]` sets one |
| Machines per project | No limit; `[limits]` sets one |
| Devices per user | 50 |
| Request body | 1 MiB (bulk writes), 8 MiB (identity key replacement), 128 KiB otherwise |

---

## 9. Key lifecycle

### 9.1 Create a project

The creator's client generates `project_id`, writes `genesis`, `env_create` for the first environment (default name
`default`), and a `rotate` entry with epoch 1, and seals EK epoch 1 to the creator. The server stores all of it in one
transaction.

### 9.2 Add a member

The person needs an account on the instance first: a server invite creates one ([§13](#13-instance-admin)).

1. The owner enters the user's email address. If no enabled account has this address, the client says so: "No account
   with the email address … on this server", and that a person without an account needs an invite for their address.
   The client fetches the user's public keys and shows the display name, the address and the fingerprint (with a TOFU
   warning if it differs from a cached one).
2. The client appends `member_add` and seals the current EK of every environment to the new member.
3. The server stores the entry and the wraps in one transaction, with a notice mail to the new member's address
   ([§14.8](#148-mail)).

### 9.3 Approve a device

See [§7.4](#74-cli-and-machines-device-authorization-grant-rfc-8628). An owner can also add a grant to an existing
machine device (`device_grant` + EK wrap), for another environment or another project they own (**planned** in the web
app and the CLI). A device can have grants in several projects; an owner of each project approves its own grants.

A machine has one name for every project. Only an owner of the project that approved it renames it, so that an owner of
another project cannot sign a grant for a machine whose ID and fingerprint they saw and then rename it everywhere:

- A machine that asked for a project (`env:<project>/…` scope) was approved there. That project renames it while it has
  a grant for the machine's key fingerprint.
- A machine that asked for none (`machine` scope) was approved in the project where its approver signed its first
  grant. A project renames it while it has a grant for the machine's key fingerprint that its approver signed.

The rename commits with the project head that the owner check read, so a concurrent change of the log, such as a
demotion of the owner, makes it fail (`409 log_changed`).

### 9.4 Removal and mandatory rotation

Removing a member, revoking a grant, revoking a user device, or deleting a machine device removes a reader. Every such
change MUST rotate the keys it affects, **in the same request**:

1. The owner's client generates a new EK epoch for each affected environment.
2. It re-encrypts the latest record of every secret in those environments under the new epoch, as new versions signed
   by the owner.
3. It seals the new EKs to every remaining recipient.
4. It appends the removal entry (with `rotations`) and the `rotate` entries.
5. The server commits all of it in one transaction, or nothing.

A machine device does not follow the person who approved it: it keeps its grants until an owner ends them. A removed owner
can therefore still hold the key of a machine. So when an owner removes a member, the client MUST show the machine devices
of the project with the owner who signed each grant (the `author` of the `device_grant` entry), and let the owner choose
which to end in the same `member_remove` (`devices`). It preselects those that the removed member approved. Device names
come from the server and are not signed; the client shows the fingerprint too. The machine list of a project marks a grant
whose author is no longer an owner.

Affected environments:

| Removal | Rotated |
|---|---|
| Member removed or left | All environments of the project |
| Machine device grant revoked | That environment |
| Machine device deleted | Every environment it had a grant on (across projects, one request per project) |
| User device revoked | All environments of all projects the user is a member of. The device held the user's identity key, so clients tell the user to replace it (see [§9.6](#96-account-reset)). |

The server enforces this: it rejects a removal entry without the matching rotation.

**Wraps that serve no one.** A removal ends the entitlement ([§9.8](#98-re-wrap-earlier-epochs)): the log gives a
member the epochs of its current membership only, and a machine those of its current grant. When a change removes a
member (or a member leaves), ends a grant (`device_ungrant`, or the `devices` of a `member_remove`) or deletes an
environment, the server deletes in the same transaction every stored wrap, of any suite, whose slot `(environment,
epoch, recipient)` the verified log no longer gives, and every wrap of a deleted environment. A member removed and
added again keeps no wrap of its earlier membership. A wrap that the log gives in a live environment is never deleted.
These wraps serve no one, and an `x25519` one stays open to a future quantum computer
([decision 005](decisions/005-xwing-wraps.md)). A copy made before the removal stays with whoever made it; the rotation
protects the values written after it.

At each start, the server deletes the wraps that serve no one and that a server from before this rule kept. It runs
once, in the background, after the listener opens, so requests do not wait. It needs no key. For each project it replays the verified log, computes the same set, and
deletes it in one transaction that carries the log head it read. A log that changed in between makes the transaction
fail, a log that does not verify is not read, and a failed read or write of the store ends only that project: such a
project is skipped until the next start, and the server starts in every case. The server writes
one line with counts only (wraps deleted, projects, projects skipped) to standard error when it deleted or skipped
something. `secrets-server admin forget-past-wraps --dry-run` prints the same counts and deletes nothing
([§13.1](#131-admin-cli)). As with a re-wrap, the database can keep the old bytes for a time: free pages of SQLite and
dead row versions of PostgreSQL until a vacuum.

**Removals the owner cannot do at once.** Three cases have no owner client at hand:

- The instance admin disables a user (`secrets-server admin disable`, [§13](#13-instance-admin)). The server deletes the
  open server invites that the user created. With `--revoke-machines`, it also revokes the machine devices that the
  user approved and marks every environment they have a grant on. The user stays a member of their projects. An owner
  should remove them as a member, so that later rotations do not seal keys to their identity.
- A user revokes one of their own devices, but they are not the owner of every project the user is a member of.
- A member leaves a project (a `member_remove` they author, with empty `rotations`). An account deletion leaves every
  project this way ([§7.8](#78-account-deletion-and-export)).

`DELETE {auth}/devices/{id}` revokes one of the caller's user devices (a machine is refused: it ends through its
projects). In one transaction the server marks the device revoked, deletes its tokens and its identity envelope, and
marks every environment of every project of that user `rotation_required`. Clients read them with
`GET /v1/projects/{p}/pending`. A commit that rotates an environment clears its mark. Every request
checks that its device is not revoked and that its user is not disabled.

In those cases the server cuts access at once: it revokes tokens and refuses new ones. It then marks every affected
environment `rotation_required`, and the web app and CLI show this to the owners until an owner completes the
rotation. While it is pending, the server refuses new writes to those environments (reads continue), so no new secret
is encrypted under a key that a removed party holds.

The client also tells the user that **rotating keys does not change the secret values**. A removed party may have
copied values. The UI lists the secrets the removed party could read, so owners can change them at the source
(for example, roll an API key at the provider).

### 9.5 Rotation

An owner can rotate an environment at any time (`secrets-chad rotate`, or the web app). This is the same procedure as in
[§9.4](#94-removal-and-mandatory-rotation) with `reason: "manual"`.

### 9.6 Account reset

**Replacing the identity key** (a user device was compromised, and the user still has a passkey):

1. The user logs in with a passkey in the browser. The client generates a new identity key and a new recovery key, and
   the user saves the recovery key.
2. The client asks for a challenge (`POST /v1/me/identity/start`, which answers WebAuthn request options) and signs it
   with the passkey, with the PRF extension.
3. For every project of the user, the client builds one change:
   - a `member_rekey` entry with the new fingerprint, signed with the **old** identity key;
   - if the user is an owner: a `rotate` entry with reason `removal` for every live environment, signed with the
     **new** key, with the new wraps and the re-encrypted records. `rotations` lists them, as for `member_remove`;
   - if the user is not an owner: no rotations. The entry makes every live environment `rotation_required`;
   - a new wrap, sealed to the new key (suite `xwing`), for every EK wrap that the user holds, old epochs included.
4. The request carries the passkey assertion (`ceremony`, `credential`), the new public keys, a signature with the
   **new** key over `{"challenge": <base64url challenge>, "user_id": …}` (purpose `identity-proof`), the two new
   envelopes, the new recovery verifier, and the changes.
5. In one transaction the server checks and appends every change, replaces the user's wraps and fingerprint, stores the
   envelopes and the recovery verifier, deletes the user's other passkeys and other sessions, and revokes all user
   devices. The transaction changes the version of the user, so a login, a new passkey or a device approval at the same
   moment does not survive: one of the two requests is refused with `409`. If the changes do not
   cover exactly the user's projects, it refuses with `projects_changed`. It accepts `member_rekey` in no other request.

After the `member_rekey`, the old key can sign nothing in that project, and the old key opens no EK of a later epoch.
Records that the old key wrote before stay valid. The old key signs the change itself, so until then a thief with the old
key and control of the server can replace the key first, as they can sign any other entry.

**A user who lost every passkey and the recovery key** has no old key to sign with:

1. The admin starts a reset (**planned**). The user signs up again through a reset invite for the same email address.
2. Each owner of each affected project compares the new fingerprint and re-adds the user (`member_remove` with rotation,
   then `member_add` with the new fingerprint). If the user is the only owner of a project, that project is lost. The UI
   says so before the reset starts.

### 9.7 Delete a project

An owner deletes a project in the web app (the project's **Settings**, **Delete the project**). `DELETE
/v1/projects/{p}` `{confirm}` needs a person's session whose passkey was used in the last 15 minutes (else `401
step_up_required`), an owner of the project (else `403 forbidden`; a non-member gets `404`), and `confirm`, the
project's name exactly (else `400 unconfirmed`). In one transaction the server deletes the project's log (with the
grants of machines in it), EK wraps, records, access rows, rotation marks and audit rows, and the pending device
requests that name the project. It writes one account event `project_delete` for the owner, with the project ID and no
name. The deletion carries the log head that it read: an entry appended in between makes the commit fail with `409
log_changed`, and the owner tries again.

Other members and machines lose access at once: the project is no longer in their list, and its routes answer `404`.
Values that members exported or copied, and the verified log heads in their clients, stay theirs. Machine devices stay,
with no grant in the project.

`secrets-chad project delete NAME` checks that the caller owns the project, asks a person at a terminal to type the
name (exit `2` without one), and prints the project's settings page, where the person confirms with a passkey. A
coding agent is refused with exit `9`.

### 9.8 Re-wrap earlier epochs

A rotation seals only the new epoch. The wraps of earlier epochs stay in the suite that they were made in, so an
`x25519` wrap made before its recipient had an X-Wing key stays open to a future quantum computer
([decision 005](decisions/005-xwing-wraps.md)). A re-wrap replaces such wraps with `xwing` wraps of the same key. It
changes no key, no record and no log entry.

1. An owner's client asks for the slots (`GET /v1/projects/{p}/rewraps`). The server lists each `(env_id, epoch,
   recipient)` whose wrap is `x25519`, for a current recipient (a member, or a machine with a grant on that
   environment) in a live environment. The server deletes the wraps that the log no longer gives
   ([§9.4](#94-removal-and-mandatory-rotation)), so it stores none to list.
2. The client checks each slot against the verified log. The log must give that recipient the key of that epoch: a
   member gets the current epoch of every environment when it is added and every later epoch while it is a member; a
   machine the same for the environments of its grants. A removal ends this: a member removed and added again, or a
   machine whose grant ended and was given again, gets only the epochs from its new membership or grant. A slot that
   the log does not give, or of someone who is not a current recipient, is an integrity error. So a server cannot make
   an owner give a recipient a key from before it joined, or from an earlier membership.
3. For each slot whose recipient's pinned key set has an X-Wing key with a valid binding
   ([§5.7](#57-verification-rules-for-clients)), and whose key the owner holds (checked against the commitment of the
   log), the client seals the key with suite `xwing`. It leaves the other slots as they are and says how many.
4. The client sends the wraps with `POST /v1/projects/{p}/rewraps` and `If-Match: "log:<seq>"`, in requests of at
   most 256 KiB of wraps (an `xwing` wrap is about 1.7 KB of JSON; the body limit is 1 MiB). Each request commits on
   its own. After a failure, the client plans again: the server lists only the slots that are still `x25519`. The server checks that
   the caller is an owner and holds a wrap of each epoch, that each wrap is `xwing`, fills a listed slot once, and is
   for a recipient whose key set has an X-Wing key. Otherwise it answers `400 wraps_mismatch` or `403 forbidden`. In
   one transaction it replaces the sealed bytes and the suite of each slot whose wrap is still `x25519`; if one is not,
   it stores nothing and answers `409 conflict`.

The server cannot check what an `xwing` wrap holds. The recipient checks the key against the commitment of the log
before it uses it ([§5.5](#55-environment-keys)), as for every wrap. An owner who sends a wrong key makes that epoch
unreadable to that recipient; an owner can do the same with any rotation.

A re-wrap protects the stored data from then on. A copy of an `x25519` wrap made before it (a backup, a copy of the
database, recorded traffic) stays open to the attack. The database can keep the old bytes for a time after the
update: free pages of SQLite and dead row versions of PostgreSQL until a vacuum. Clients from before this change read
`xwing` wraps only if they know the suite ([decision 005](decisions/005-xwing-wraps.md)).

`secrets-chad rewrap` does this for the project of `-p` (owners). It says how many wraps it replaced and how many stay
`x25519`. The web app does the same steps: a project page shows its owners how many listed wraps they can replace now
(the recipient has an X-Wing key and the owner holds the key of that epoch), and a button replaces them. After a `409`,
a `412` or a `400 wraps_mismatch`, both open the project again and plan again, at most two times (`Api::rewrap_retrying`). A recipient without an X-Wing key gets one when it runs a current client, which publishes it; run
`rewrap` again after that.

---

## 10. HTTP API

### 10.1 Conventions

- Base path `/v1`. JSON request and response bodies (`application/json`), except OAuth endpoints, which use
  `application/x-www-form-urlencoded` requests as RFC 6749 requires.
- Auth: `Authorization: DPoP <access_token>` and a `DPoP` proof header on every request except discovery, health, the
  WebAuthn ceremony starts, and the device authorization request (which carries a proof but no token). The account
  API authenticates every route, this application's own routes included.
- Errors: one shape on every route, the account API's: a status and `application/json` `{"error": "<code>"}`, with a
  field for some codes (`head`, `secret_id`, `limit`, `max`). OAuth endpoints use the RFC 6749 error format, which has the same field.
- Writes that change the project log carry the client's expected log head: `If-Match: "log:<seq>"`. A mismatch returns
  `412` with the current head (`head` field); the client refetches and retries. A missing `If-Match` returns `428`.
- Error codes:

  | Status | `code` | Meaning |
  |---|---|---|
  | 400 | `invalid_request` | Malformed JSON, query or header, or a refused request of the account API |
  | 400 | `integrity_error` | A signature, log rule or record check failed |
  | 400 | `wraps_mismatch` | Key wraps missing for a recipient, or given for someone who is not one |
  | 400 | `x25519_ended` | A new `x25519` wrap to a key set with an X-Wing key, after `[policy] x25519_wraps_until` ([§14.1](#141-configuration)) |
  | 400 | `records_mismatch` | A rotation did not re-encrypt exactly the latest record of every secret |
  | 400 | `unconfirmed` | The typed address or project name does not match ([§7.8](#78-account-deletion-and-export), [§9.7](#97-delete-a-project)) |
  | 400 | `client_ip_missing` | `client_ip_header` is set and a request without a session lacks it ([§14.1](#141-configuration)) |
  | 401 | `unauthenticated`, `invalid_dpop_proof`, `use_dpop_nonce`, `step_up_required` | With a `WWW-Authenticate: DPoP …` challenge |
  | 403 | `forbidden` | Authenticated, but the role or grant does not allow it |
  | 402, 403, 429 | the operator's code | A refusal of an operator's own entitlements (`Denied`): `{"error": code}` with an optional `message` (plain text) and `limit`. The default never answers it ([§14.8](#148-entitlements)) |
  | 403 | `limit_reached` | The change would go over a limit of the server (`limit` and `max` fields), for example `{"error":"limit_reached","limit":"projects_per_account","max":3}`. A `user_id` field names another account that would own too many projects ([§14.3](#143-limits-and-abuse-controls)) |
  | 403 | `projects_admins_only` | `create_projects = "admins"` and the caller is not an admin |
  | 404 | `not_found` | Also returned for projects the caller cannot see, so existence does not leak |
  | 409 | `log_changed` | The log changed during the request; retry |
  | 409 | `version_conflict` | `version` is not latest + 1 |
  | 409 | `rotation_required` | An owner must rotate the environment before it can be written |
  | 409 | `projects_changed` | The request does not cover exactly the user's projects ([§9.6](#96-account-reset), [§7.8](#78-account-deletion-and-export)) |
  | 409 | `sole_owner` | An account deletion while the account is the only owner of a project ([§7.8](#78-account-deletion-and-export)) |
  | 409 | `last_admin` | An account deletion of the last enabled admin ([§7.8](#78-account-deletion-and-export)) |
  | 409 | `conflict` | The state changed during the request, for example a device request that was decided |
  | 409 | `name_exists` | A secret with this `name_hmac` exists (`secret_id` field) |
  | 412 | `log_head_mismatch` | `If-Match` does not match the log head (`head` field) |
  | 413 | `payload_too_large` | Body over the limit |
  | 428 | `precondition_required` | `If-Match` missing on a log write |
  | 429 | `rate_limited` | Too many requests; see `Retry-After` |
  | 503 | `backend` | Storage is unavailable |

  The account API has more codes, with the statuses of authchad (for example `403 on_hold`, `409 last_passkey`,
  `400 passkey_refused`). A refusal through a hook of the account API (a machine approval, an address change, an
  account deletion) has the code only: authchad gives its hooks no other fields.

- Every response carries a fresh `DPoP-Nonce`. A request without a valid nonce gets `use_dpop_nonce`, and the client
  retries once.
- Lists are paginated with `?limit=` (max 500) and an opaque `?cursor=`.
- Every response has `Cache-Control: no-store`.
- CORS: the API allows the configured web origin(s) only, without credentials (there are no cookies), with the
  `Authorization`, `DPoP`, `Content-Type` and `If-Match` request headers and the `DPoP-Nonce` response header exposed.

### 10.2 Endpoints

Discovery, health and OAuth:

| Method and path | Purpose |
|---|---|
| `GET /.well-known/secrets-server` | Discovery ([§4.2](#42-hostnames-and-discovery)) |
| `GET /healthz` | `200` when the database answers |
| `POST /oauth/device_authorization` | RFC 8628 step 1 |
| `POST /oauth/token` | RFC 8628 device code grant, RFC 7523 JWT bearer grant |
| `POST /oauth/revoke` | Revoke the current access token (RFC 7009) |

authchad's OAuth router also serves its metadata (`/.well-known/oauth-authorization-server`,
`/.well-known/oauth-protected-resource`, `/.well-known/openid-configuration`, `/oauth/jwks`) and the routes for connected
apps (`/oauth/authorize`, `/oauth/par`, `/oauth/register`, and `{auth}/consent`, `{auth}/apps`). This application
registers no connected app and has dynamic registration off, so these routes give no access. Its own routes accept
first-party callers only.

The account API (authchad, below `{auth}`, by default `/v1/auth`). Bodies and answers are those of authchad; what
this application adds:

| Method and path | Purpose |
|---|---|
| `POST {auth}/signup/start`, `/signup/finish` | Signup with a server invite, or with the invite of an open signup ([§7.7](#77-email-addresses)). Needs a display name; the identifier comes from the invite's email address (a different one is `403`). `finish` carries the envelopes, the recovery verifier and, in `app`, the identity public keys |
| `POST {auth}/login/start`, `/login/finish` | Passkey login; the answer has the passkey's envelope |
| `GET/POST/DELETE {auth}/session` | The session; renewal; logout |
| `POST {auth}/step-up/start`, `/step-up/finish` | A new passkey assertion in a session, for a named action |
| `GET/DELETE {auth}/sessions`, `DELETE {auth}/sessions/{id}` | List the sessions (with the passkey that opened each), end all, end one |
| `GET/POST {auth}/passkeys`, `POST {auth}/passkeys/start`, `DELETE {auth}/passkeys/{id}` | Passkeys and their envelopes |
| `GET {auth}/recovery`, `PUT {auth}/recovery/key`, `POST {auth}/recovery/key/start`, `/finish`, `POST {auth}/recovery/key/upgrade/start`, `/finish`, `POST {auth}/recovery/undo` | Recovery status, a new recovery key, recovery with it, the composite verifier for an old key, undo ([§7.3](#73-people-passkeys-webauthn)) |
| `GET {auth}/invites`, `GET/DELETE {auth}/invites/{id}` | Server invites, for users with the admin flag: each with its address (`identifier`). `GET` with a token checks it. `POST {auth}/invites` is refused (`403`): invites come from `POST /v1/invites` |
| `GET {auth}/events?before=` | Own account activity ([§10.3](#103-audit-log)) |
| `POST {auth}/me/identifier/start`, `POST {auth}/me/identifier` | A new email address, proved by a mailed code ([§7.7](#77-email-addresses)); a person's session with a recent passkey use only. Only with `[mail]` |
| `POST {auth}/signup/code/start`, `POST {auth}/signup/code` | Open signup: a mailed code proves an address and gives an invite for it ([§7.7](#77-email-addresses)). No session. Only in the `"open"` mode |
| `POST {auth}/me/delete` | `{confirm, app: {projects}}`: delete the account, with a signed leave of every project ([§7.8](#78-account-deletion-and-export)) |
| `GET {auth}/me/export` | The account's data, with the profile in `app` ([§7.8](#78-account-deletion-and-export)) |
| `GET {auth}/device/{user_code}`, `POST …/approve`, `POST …/deny` | Device approval ([§7.4](#74-cli-and-machines-device-authorization-grant-rfc-8628)) |
| `GET {auth}/devices?kind=user`, `DELETE {auth}/devices/{id}` | Own devices; revoking a user device triggers [§9.4](#94-removal-and-mandatory-rotation) |
| `PATCH {auth}/devices/{id}` | `{name}`: rename one of the caller's user devices; stored without the spaces around it, not blank, at most 64 characters, no control, format or separator characters (`400 invalid_request`). A machine that the caller approved is `403` (an owner of its approving project renames it, [§9.3](#93-approve-a-device)); a device that the caller did not approve is `404`. No rotation. `204` |

This application's account routes:

| Method and path | Purpose |
|---|---|
| `GET /v1/me` | Profile (user ID, email address or `null`, display name), admin flag, `mail` (whether the server sends mail), and `limits`: `create_projects` (may this account create projects) and the four maximums of [§14.3](#143-limits-and-abuse-controls) (0: no limit), and `xwing` (whether the server has the X-Wing key of the identity key) |
| `GET /v1/signup` | `{open}`: whether open signup is on. No session |
| `GET /v1/me/delete` | The projects that a deletion leaves and those that block it ([§7.8](#78-account-deletion-and-export)) |
| `POST /v1/invites` | `{email}`: a server invite for one address, for users with the admin flag; never an admin invite. Answers `{email, link, expires, mailed}`; with `[mail]`, the server mails the link. An address that has an account is `409 duplicate` |
| `GET /v1/me/keys` | For a device: its device and user IDs, and `xwing` (whether the server has the X-Wing key of the caller's key set) |
| `PUT /v1/me/keys` | The caller's own public key set (`sig_pub`, `enc_pub`, `xwing`) with its X-Wing key: the identity key of a user, or the device key of a machine. `400` without a valid X-Wing binding, `403` for another fingerprint. The server stores the X-Wing key once and never replaces it ([§5.3](#53-key-types)). `204` |
| `POST /v1/me/identity/start`, `POST /v1/me/identity` | Replace the identity key ([§9.6](#96-account-reset)); browser session and passkey only |
| `GET /v1/users/{email}` | Public keys, display name and address of the enabled account with exactly this address (percent-encoded), to add a member. `404` otherwise; at most 30 per minute per account ([§7.7](#77-email-addresses)) |

Projects:

| Method and path | Purpose |
|---|---|
| `GET /v1/projects` | Projects the caller can see |
| `POST /v1/projects` | Create (genesis + first environment + EK wrap) |
| `DELETE /v1/projects/{p}` | `{confirm}`: delete the project (owners, fresh passkey, [§9.7](#97-delete-a-project)) |
| `GET /v1/projects/{p}/log?after_seq=` | Project log |
| `POST /v1/projects/{p}/log` | Append entries, with the EK wraps and re-encrypted records they need, in one transaction (member add/remove/role, env create/rename/delete, device grant/ungrant, rotate) |
| `GET /v1/projects/{p}/keys` | Every public key set the log pins (members, past members, devices), to verify the log |
| `GET /v1/projects/{p}/people` | User ID, email address and display name of members and past members (users only). Names only: the log pins the keys |
| `GET /v1/projects/{p}/wraps?env=` | EK wraps for the caller |
| `GET /v1/projects/{p}/rewraps` | `{slots: [{env_id, epoch, recipient}]}`: the `x25519` wraps of current recipients in live environments (owners, [§9.8](#98-re-wrap-earlier-epochs)) |
| `POST /v1/projects/{p}/rewraps` | `{wraps}` with `If-Match`: `xwing` wraps, each in place of the `x25519` wrap of its slot. `204`; the log does not change (owners, [§9.8](#98-re-wrap-earlier-epochs)) |
| `GET /v1/projects/{p}/devices` | Machine devices with grants: ID, name, fingerprint (owners) |
| `PATCH /v1/projects/{p}/devices/{d}` | `{name}`: rename a machine from the project that approved it (owners, [§9.3](#93-approve-a-device)); the name rules of `PATCH {auth}/devices/{id}`. Any other machine, and a caller who is not a member, is `404`; a member who is not an owner is `403`. The name is on the server only: the log pins the fingerprint. `204` |
| `GET /v1/projects/{p}/audit?cursor=` | Audit log (owners) |
| `GET /v1/projects/{p}/pending` | Environments that wait for a rotation (members) |

Secrets:

| Method and path | Purpose |
|---|---|
| `GET /v1/projects/{p}/envs/{e}/secrets` | Latest record of every secret (with ciphertext): the bulk read for `run` and `export` |
| `GET /v1/projects/{p}/envs/{e}/secrets?values=0` | Latest records without `nonce` and `ciphertext`: encrypted names, versions, writers, times |
| `GET /v1/projects/{p}/envs/{e}/secrets?name_hmac=…` | Latest record of the secret with that name hash (`404` if none) |
| `GET /v1/projects/{p}/envs/{e}/secrets/{s}` | Latest record |
| `GET /v1/projects/{p}/envs/{e}/secrets/{s}/versions` | History (records) |
| `GET /v1/projects/{p}/envs/{e}/secrets/{s}/records/{version}` | One version |
| `PUT /v1/projects/{p}/envs/{e}/secrets` | Write one or more records atomically (import, multi-set). A new secret has `version` 1 and a client-generated `secret_id`; otherwise `version` must be latest+1, else `409`. A new secret whose `name_hmac` already exists also gets `409`, with the existing `secret_id`. |

Path parameters `{p}`, `{e}` and `{s}` are IDs. Clients resolve project and environment names to IDs from the verified
log, and secret names to IDs through `name_hmac` or a full listing.

### 10.3 Audit log

The server records, without names or values: time, actor (user or machine device), device (none for a browser session),
IP address, action, project, environment, `secret_id`, and a number (the log `seq` of an entry, or the version of a
written secret). It does not record the user agent: a client can send any text there.

- **Changes:** one row per log entry (the action is the entry type) and one `secret_write` row per written record, in the
  same transaction as the change. Re-encrypted records of a rotation get no row of their own. A re-wrap
  ([§9.8](#98-re-wrap-earlier-epochs)) writes one `rewrap` row per environment, with the number of wraps it replaced.
- **Reads:** one `secret_read` row per request that returns records. `secret_id` is set when the request names one secret.
  The server keeps these rows in memory and stores them at least once per second and at shutdown. A crash can lose the
  last second of reads, but never a change. When the rows cannot be stored and the memory buffer (16,384 rows) is
  full, the server answers reads with `503`: it does not serve what it cannot record.
- **Account:** authchad's events, one row per account action, in the same transaction as the action: `signup`, `login`
  (passkey), `logout`, `step_up`, `recovered`, `recovery_key_set`, `passkey_add`, `passkey_remove`, `session_end`,
  `device_approve`, `device_deny`, `device_login` (the approved device collects its first token), `device_revoke`,
  `invite_create`, `invite_cancel`, `disable`, `enable` (by the admin CLI), and this application's `identity_replace`. Approve, deny and revoke rows name the
  target device (`target`, base64url). These rows belong to no project. A machine device's approval is also the
  `device_grant` row of its project, with the approver's IP address.
- **Retention:** rows 365 days, IP addresses 30 days, by default (`[audit]` in the server config). `ip_days = 0` stores no
  IP addresses.
- `GET /v1/projects/{p}/audit` returns up to 100 rows, newest first, to owners: `{"events": […], "next": <cursor>}`. `next`
  is null on the last page. Clients show environment and secret names by decrypting them.
- `GET {auth}/events` returns the caller's own account rows, up to 100, newest first: `id`, `time`, `action`,
  `target`, `ip`, `device`. `?before=<id>` gives the next page. Machine devices cannot read it.
- The audit log is the server's statement: it is not signed, and a malicious server can change it. The project log
  ([§6](#6-the-project-log)) is the signed record of changes.

The operator reads instance-level entries (logins, invites, disables) with `secrets-server admin activity`
([§13](#13-instance-admin)).

---

## 11. CLI

Binary name: `secrets-chad`. Rust, single static binary per platform.

The CLI connects to the server over TLS with rustls and the `aws-lc-rs` provider. It checks the certificate against the
Web PKI roots. Its key exchange groups, in order of preference, are X25519MLKEM768 (the hybrid key exchange: X25519 with
ML-KEM-768), X25519, P-256 and P-384. With a server that supports X25519MLKEM768, a recorded session stays secret
against a later quantum computer that breaks X25519. With other servers, the CLI uses X25519 or a NIST curve.

### 11.1 Host resolution

The CLI resolves the server in this order (first match wins):

1. `--host <host>` flag.
2. `SECRETS_HOST` environment variable.
3. `host` in the nearest `.secrets.toml` (searched from the current directory up to the filesystem root).
4. The default host in the user config (`$XDG_CONFIG_HOME/secrets-chad/config.toml`). The first `login` sets it when
   none is set; `secrets-chad default-host HOST` sets it to a host that the CLI is logged in to. A `logout` from the
   default host clears it.

There is no built-in default host. With no host, every command that needs one exits `3` and names three choices: the
hosted service (`secrets-chad login --host secretschad.com`), a team's server (`secrets-chad login --host <host>`), or
an own server (`secrets-server setup` and the self-host recipe). The CLI can hold logins to several hosts at once.

A host is a host name with an optional port (`secrets.example.com`, `secrets.example.com:8443`), an `https://` origin,
or an `http://` origin on `localhost`, `127.0.0.1` or `[::1]`. A path, query, fragment or user is refused with exit
`2`. The CLI saves and finds a login under the canonical form of the host: lower case, without `https://`, without the
default port (`443`, or `80` for `http://`) and without a trailing `/`. `https://Secrets.example.com/` and
`secrets.example.com` therefore name one login. `http://` stays in the canonical form (`http://localhost:8470`), so a
local server over http is another host than one over https. The default host and the `host` that `init` writes are
canonical. A login that an earlier version saved under another spelling is found under the canonical form.

### 11.2 Project file

`secrets-chad init` writes `.secrets.toml` in the current directory. It contains no secret and is safe to commit:

```toml
host = "secrets.example.com"
project = "prj_01jd8k3x9w7q2m5n4p6r8t0v2y"   # IDs, not names, so renames do not break it
env = "env_01jd8k4b2c3d4e5f6g7h8j9k0m"       # default environment
```

`--project` and `--env` flags (names or IDs) override the file. `--env shop/prod` gives both: names have no `/`. `SECRETS_ENV`
can have both too. A project from `--env` or `SECRETS_ENV` and one from an option of the same or a higher rank is an error.
A project name resolves among the projects the caller can see; if two match, the CLI fails and asks for the ID
(`@owner-handle/name` is **planned**). Environment names are unique within a
project. The environment variables `SECRETS_PROJECT` and
`SECRETS_ENV` sit between the flags and the file.

### 11.3 Account and device commands

| Command | Does |
|---|---|
| `secrets-chad login [--host H] [--name N] [--no-browser]` | Device grant with `scope=user` ([§7.4](#74-cli-and-machines-device-authorization-grant-rfc-8628)). Stores the device key in a `0600` file (in the keyring: **planned**). Without a host, it asks a person at a terminal, with `secretschad.com` as the answer for Enter; when stdin is not a TTY, or for a coding agent, it exits `2`. |
| `secrets-chad default-host [HOST]` | Prints the default host (exit `3` if none), or sets it. A host that the CLI is not logged in to is refused with exit `3` and the `login` command. |
| `secrets-chad logout [--host H]` | Revokes this user device (with the rotation it requires, see [§9.4](#94-removal-and-mandatory-rotation)) and deletes local keys. `--local` deletes local keys only. |
| `secrets-chad whoami` | Host, user and email address, device, fingerprints. |
| `secrets-chad account export --out FILE` | Writes the account's data as JSON, without keys or secret values ([§7.8](#78-account-deletion-and-export)). |
| `secrets-chad account delete` | Checks the projects and the typed address, then prints the account page, where the person confirms the deletion with a passkey ([§7.8](#78-account-deletion-and-export)). Refused for a coding agent (exit `9`). |
| `secrets-chad fingerprint [EMAIL]` (**planned**) | Show own or another user's identity fingerprint, and whether it is pinned. |

### 11.4 Secret commands

| Command | Does |
|---|---|
| `secrets-chad init` | Write `.secrets.toml` for the project and environment of `-p` and `-e` (an interactive choice is **planned**). |
| `secrets-chad ls` | Names, versions, time and type. With `--json`: `name`, `type`, `version`, `changed`. |
| `secrets-chad get NAME` | Print the value to stdout (no trailing newline added when stdout is not a TTY). A `list` or `json` value prints as its JSON text. With `--json`: `{"name":…,"type":…,"value":…}`, where the value of a `list` or `json` is the JSON array or value itself and a `string` is a JSON string. |
| `secrets-chad set NAME [--type string\|list\|json]` | Read a value of the type (default `string`). A `string` comes from a hidden prompt, or from stdin when stdin is not a TTY. `secrets-chad set NAME=VALUE` is refused (values in argv leak to shell history and `ps`), unless `--allow-argv` (**planned**). |
| `secrets-chad set NAME --type list` | Read one item per line from stdin (not a TTY) and store a `list` of strings. The final newline and a `\r` at the end of a line are removed. An empty line is refused with its line number; empty stdin gives `[]`. |
| `secrets-chad set NAME --type json` | Read a JSON value from stdin (not a TTY), validate it and store a `json` value as written (without the final newline). |
| `secrets-chad rm NAME` | Delete (tombstone). |
| `secrets-chad history NAME` (**planned**) | Versions, writers, times. `--show` decrypts. |
| `secrets-chad import FILE [--format env\|json] [--overwrite]` | Write all keys from a file in one atomic request. Without `--overwrite`, existing names are skipped and listed. A JSON file follows [JSON values](#json-values), and takes `--rename`, `--separator` and `--whole`. |
| `secrets-chad import --from aws:SOURCE [--rename OLD=NEW]… [--separator SEP] [--whole PATH]… [--overwrite] [--region R] [--profile P]` | Write the secrets of AWS Secrets Manager in one atomic request. See [Import from AWS](#import-from-aws-secrets-manager). |
| `secrets-chad export ...` | See [§11.5](#115-export). |
| `secrets-chad run [--] CMD ARGS...` | See [§11.6](#116-run). |
| `secrets-chad serve --socket PATH [--ttl S] [--group G]` | See [§11.13](#1113-serve). |

#### Import from AWS Secrets Manager

The CLI runs the `aws` CLI as a child process (no AWS SDK), with `--output=json`, and `--region` and `--profile` when
given. The person installs and logs in the `aws` CLI.

- `aws:NAME` reads one secret with `secretsmanager get-secret-value`; `aws:"NAME"` takes the name as a JSON string, the
  form that source paths use. `aws:PREFIX*` (for example `aws:shop/prod/*`)
  lists the secrets whose names start with `PREFIX` with `secretsmanager list-secrets` and a `name` filter, page by
  page, and reads each.
- `NAME` is the `Name` in the answer of `get-secret-value`, also when the source is an ARN. A `SecretString` that is a
  JSON object unpacks as in [JSON values](#json-values), with sources `aws:NAME.KEY`. Any other `SecretString` gives
  one secret from `aws:NAME`, named after the part of `NAME` after the last `/`.
- A `SecretBinary` is refused by source name before anything is written. More than 1000 pages of `list-secrets` is an
  error.
- The CLI prints one line per value, `SOURCE -> NAME vN`, with ` (list)` or ` (json)` for those types, and `skipped`
  or `unchanged` when it writes nothing; with `--json`, one object per value, with its `type`. A value is `unchanged`
  when its text and its type are the same. It never prints a value. Values from the child process stay in memory that is
  cleared on drop. The JSON parser copies escaped text into its own buffers, which are not cleared.
- An error of the `aws` CLI is shown with its standard error, which holds no value. `ResourceNotFoundException` gives
  exit `5`, a denied access `4`, missing or expired credentials `3`, a missing `aws` CLI `2`.

#### JSON values

`import --format json` and `import --from aws:` turn a JSON object into secrets with one function. The rules:

| Value at a path | Result |
|---|---|
| A string | One `string` secret with the string. |
| A number or a boolean | One `string` secret with its JSON text as written in the input: `5432`, `1.50`, `true`. |
| `null` | Refused. |
| An array of strings, numbers and booleans | One `list` secret with the compact JSON text of the array: `["a",1.50]`. An empty array gives `[]`. |
| An array that holds an object, an array or `null` | Refused. |
| An object | Unpacks: each key is one more part of the path. An empty object is refused. |
| An object named by `--whole PATH` | One `json` secret with the compact JSON text of the object. |

- A source path is the source of the JSON text, then the keys: `aws:NAME.db.host` for AWS, `FILE:db.host` for a file
  (`FILE` as given on the command line). The first key follows `.` for AWS and `:` for a file; each next key follows
  `.`. A key that is one or more of `[A-Za-z0-9_-]` stands as is; any other key is written as a JSON string:
  `aws:NAME."a.b"`, `FILE:""`. An AWS secret name that is one or more of `[A-Za-z0-9_/-]` stands as is; any other
  name is written as a JSON string. So `aws:"a.b".key` is the key `key` of the secret `a.b`, and `aws:a.b` is the key
  `b` of the secret `a`. The mapping, `--rename` and `--whole` use this form.
- The keys of the path are joined with the separator, `__` by default. `--separator SEP` takes one or more of
  `[A-Za-z0-9_]`; any other value is refused with exit `2`.
- From AWS, letters in each key become upper case and every character outside `[A-Za-z0-9]` becomes `_`:
  `{"db":{"host":…}}` gives `DB__HOST`. A name that starts with a digit gets a `_` before it.
- From a file, keys keep their case as written: `{"db":{"host":…}}` gives `db__host`. A name that is not valid
  (`[A-Za-z_][A-Za-z0-9_]*`) is refused with its source path and exit `2`; a source rename fixes it:
  `--rename FILE:api-key=API_KEY`.
- `--rename OLD=NEW` renames: OLD is a source path at any depth or a name that the import makes. Every rename applies
  once to the original names, a source rename before a name rename. Two renames of one OLD, a rename that matches
  nothing, an invalid name, and two values with one name are refused; the error names both source paths.
- `--whole PATH` is repeatable. A `--whole` that names no object of the import, or is given twice, is refused. For AWS,
  `--whole aws:NAME` keeps the whole JSON text of one secret.
- A path has at most 8 keys; a deeper object is refused unless `--whole` keeps it. One import makes at most 1000
  secrets; more is refused with the count. A key given twice in one object is refused.
- Every refusal has exit `2` and names the source path. The import is all or nothing: a refusal writes nothing.

### 11.5 Export

```
secrets-chad export [--project P] [--env E] --format env|json|docker [--out FILE] [--merge] [--only NAME,...] [--prefix PFX]
```

- Without `--out`, export writes to stdout.
- With `--out`, the CLI writes to a temporary file in the same directory with mode `0600`, calls `fsync`, and renames it
  over `FILE` (atomic replace). It keeps `FILE`'s owner and group when it can, and sets the mode to `0600` unless
  `--mode` says otherwise (**planned**).
- `--only` limits the export to the listed names. `--prefix` adds a prefix to every key in the output.
- **`--merge`** (requires `--out`) reads the existing file and:
  - replaces the value of every key that is also in the export, in place (same line position);
  - keeps every other key, comment and blank line as it is;
  - appends exported keys that are not in the file at the end, after a comment line
    `# added by secrets-chad <ISO-8601 time>`;
  - for JSON, the file must contain one object; keys keep their order, new keys are appended, other values are kept.
  - If the file does not exist, `--merge` behaves like a plain write.
- Exit status is non-zero, and the file is untouched, if any record fails verification ([§5.7](#57-verification-rules-for-clients)).

**`env` format** (works with common dotenv libraries, Docker Compose `env_file`, and systemd `EnvironmentFile=`):

- One `KEY="value"` per line, keys sorted by name.
- Inside the double quotes, these characters are escaped: `\` as `\\`, `"` as `\"`, newline as `\n`, carriage return
  as `\r`, `$` as `\$` (so no consumer expands variables).
- The parser for `--merge` and `import` accepts unquoted values, single-quoted values (literal), double-quoted values
  with the escapes above, `export KEY=…` prefixes, and `#` comments. It rejects lines it cannot parse, with the line
  number.

**`json` format:** one JSON object `{"KEY": "value", …}`, keys sorted, two-space indent, trailing newline. Every
value is a JSON string, also for a `list` or `json` secret (its JSON text as a string), because an export holds
environment variables.

**`docker` format** (for `docker run --env-file`, which does not support quotes): `KEY=value` with the raw value. The
export fails if a value contains a newline.

Example deploy step:

```sh
SECRETS_DEVICE="$DEPLOY_DEVICE" secrets-chad export --host secrets.example.com \
  --project shop --env prod --format env --out /opt/apps/shop/.env --merge
```

### 11.6 Run

`secrets-chad run [--project P] [--env E] [--only …] [--prefix …] [--no-override] -- CMD ARGS...`

- Fetches and verifies the environment, sets the variables, and replaces itself with `CMD` (`execvp` on Unix; spawn and
  forward exit code and signals on Windows). No plaintext touches the disk.
- By default secret values override variables already in the environment. `--no-override` keeps existing variables.

### 11.7 Machine and device commands

| Command | Does |
|---|---|
| `secrets-chad machine create NAME [--env P/E[,E2]] [--access read\|read-write] [--no-browser] [--github[=OWNER/REPO] [--github-env NAME] \| --out FILE]` | Machine device grant. With names, the CLI looks them up, and needs a login. With IDs (also from `.secrets.toml`), it needs none. With neither, the approver chooses. Prints the user code and fingerprint, waits for an owner to approve, then prints what the machine can use. Stores the credential in `--out`, gives it to GitHub, or prints it (in the keyring: **planned**). |
| `secrets-chad device export` (**planned**) | Print the current machine device credential as `sdc1_…` for a CI secret. Asks for confirmation; refuses when stdout is a TTY unless `--yes`. |
| `secrets-chad device ls` / `revoke ID` | Own user devices; revoke one, with the rotation it requires. |
| `secrets-chad device rename ID\|NAME NEW_NAME` | Renames one of the own live user devices, found by its ID or by its name when only one has it. The new name loses the spaces around it. No rotation. |
| `secrets-chad device upgrade [--no-browser]` | Moves this user device from an `x25519` to an `xwing` envelope: a device grant again (`device_id`, [§7.4](#74-cli-and-machines-device-authorization-grant-rfc-8628)) that a person approves in the browser. It shows authchad's fingerprint over the device key and the X-Wing key, and checks after the approval that the new envelope holds the same identity key. A device with an `xwing` envelope already, or a machine, changes nothing. |
| `secrets-chad machine ls` / `revoke NAME\|ID` | Owner: machine devices of the project; revoke one in the environment of `--env`, or in the whole project, with rotation. |
| `secrets-chad machine rename NAME\|ID NEW_NAME` | Owner: renames a machine of the project. No rotation. |
| `secrets-chad machine grant ID --env E [--access …]` (**planned**) | Owner: add a grant to an existing machine device. |

When `SECRETS_DEVICE` is set, the CLI uses that credential and ignores the device files.
`SECRETS_DEVICE_FILE` names a file that holds the credential instead, for systemd `LoadCredential=` and container
secrets; every command that reads `SECRETS_DEVICE` reads it. The CLI reads the file into memory that is cleared.

- Both variables set: exit `2`.
- On Unix, a file that others can read or write, or that its group can write (`mode & 0o027 != 0`), is refused with
  exit `2` and the hint `chmod 600`. `0600`, `0400`, `0640` and `0440` are accepted.
- A file that cannot be read: exit `2`.
- A path that is not a regular file, such as a FIFO or a directory: exit `2`. The CLI checks the path before it opens
  it, and the open file again.
- `run`, and every program that the CLI starts (`gh`, `aws`, the browser), gets neither variable.

`machine create --github` uses the GitHub CLI `gh` (installed and logged in by the person):

1. Before it asks the server for anything, it checks that `gh` can store secrets in the repository and, with
   `--github-env`, in that GitHub environment. It names the repository, says if `SECRETS_DEVICE` exists there, and asks.
2. After the approval, it gives the credential to `gh secret set SECRETS_DEVICE` on standard input. The credential is in no
   argument, file or output. If `gh` fails, the key is gone, and the CLI says how to revoke the machine.
3. It prints the lines for the workflow.

`secrets-chad doctor` checks the server, the login, the chosen project with its log, and `gh`. Exit code `1` if one of the
first three fails. A missing `gh` is a note, because only `--github` needs it.

### 11.8 Owner commands

| Command | Does |
|---|---|
| `secrets-chad project create NAME[/ENV]` / `ls` / `rename` (**planned**) | Projects. |
| `secrets-chad project delete NAME` | Checks ownership and the typed name, then prints the project's settings page, where the owner confirms with a passkey ([§9.7](#97-delete-a-project)). Refused for a coding agent (exit `9`). |
| `secrets-chad env create NAME` / `ls` / `rename`, `rm` (**planned**) | Environments. |
| `secrets-chad share EMAIL --role owner\|writer\|reader` | Add a member to the project by the exact email address of their account ([§9.2](#92-add-a-member)). An address with no account exits with `5` and says to check the address, and that a person without an account needs an invite for it, which an admin creates in the web app. |
| `secrets-chad unshare EMAIL [--revoke MACHINE[,M2] \| --keep-machines]` | Remove a member from the project, with rotation. At a terminal, it shows the machines and asks which to revoke too. Otherwise it refuses if the member approved machines and neither option is given. |
| `secrets-chad approve USER_CODE` | Prints where to approve: a device has no passkey, so it cannot approve another one. |
| `secrets-chad generate NAME [--kind KIND] [--length N] [--encoding E] [--format F] [--url TEMPLATE] [--overwrite]` | Creates a random value or key pair and stores it without showing it ([kinds](#generated-values)). |
| `secrets-chad request NAME… [--no-wait] [--timeout S]` | Prints a web app link where a person enters the values, and waits for them. |
| `secrets-chad check [NAME…] [--json]` | Which names are missing: these, or `required` in `.secrets.toml`. Exit code 1 if any is. |
| `secrets-chad agent` | Prints the guide for coding agents ([§11.11](#1111-coding-agents)). |
| `secrets-chad rotate [--env E \| --all]` | Rotate keys, and complete pending required rotations. |
| `secrets-chad rewrap` | Seal the `x25519` wraps of earlier epochs again with `xwing`, for each recipient with an X-Wing key ([§9.8](#98-re-wrap-earlier-epochs)). |
| `secrets-chad activity [--limit N]` | Own account activity, newest first, one tab-separated line per row: time, acting device, IP address, action, target device. |
| `secrets-chad audit [--limit N]` | Project audit log, newest first, one tab-separated line per row: time, actor, device, IP address, action, environment, secret, number. Showing secret names fetches them, which is itself a recorded read. |
| `secrets-chad verify` | Fetch and verify the whole project log and every latest record; print the result. |

#### Generated values

The client makes every generated value with the OS CSPRNG, in the CLI or in the web app's **Generate** control. The
server receives only the encrypted value. A key pair stores the private key as `NAME` and the public key as
`NAME_PUBLIC`, in one write. An option that does not apply to the kind is a usage error.

| Kind | Value | Options |
|---|---|---|
| `password` (default) | Letters and digits, 32 characters | `--length` 16–1024 characters |
| `token` | 32 random bytes, base64url without padding | `--length` 16–1024 bytes, `--encoding` |
| `signing` | 64 random bytes, base64url without padding. For HMAC (JWT HS256/HS512), webhook and cookie signatures | `--length` 32–1024 bytes, `--encoding` |
| `key` | 32 random bytes, base64. For AES-256 or ChaCha20 | `--encoding` |
| `url` | The template with a new `password` inserted as its password: `scheme://user@host…` becomes `scheme://user:PASSWORD@host…`. A template with a password is refused | `--url` (required), `--length` |
| `ed25519` | Ed25519 key pair: PKCS #8 and SPKI PEM, or JWK (RFC 8037) | `--format pem\|jwk` |
| `p256` | P-256 key pair: PKCS #8 (with the public key) and SPKI PEM, or JWK | `--format pem\|jwk` |
| `wireguard` | X25519 key pair, base64, private key clamped | |
| `totp` | 20 random bytes, base32 without padding (RFC 4648) | |
| `rails-master-key` | 16 random bytes, hex | |
| `rails-secret-key-base` | 64 random bytes, hex | |
| `laravel` | `base64:` and 32 random bytes in base64 | |
| `django` | 50 characters from `a-z0-9!@#$%^&*(-_=+)` | |
| `phoenix` | 64 random bytes in base64 without padding, cut to 64 characters | |

`--encoding` is `base64url` (no padding), `base64` (with padding) or `hex` (lower case). Characters are drawn without
bias by rejection sampling.

### 11.9 Output and exit codes

- Human output by default; `--json` gives machine-readable output for `ls`, `get`, `check`, `project ls`, `env ls`,
  `import --from` and `--dry-run` plans (other commands: **planned**).
- Exit codes: `0` success, `1` generic error, `2` usage error, `3` no host, not logged in or device revoked, `4` permission
  denied (also a limit of the server: `limit_reached`, `projects_admins_only`, and a refusal of
  an operator's entitlements; the message names the limit, or is the server's own message), `5` not found, `6` integrity error (verification failed, possible rollback or fork), `7` network or server
  error, `8` rotation required (writes refused).
- Every command is non-interactive when stdin is not a TTY or `--yes` is given; it fails instead of prompting.
- The CLI never prints a secret value unless the command's purpose is to print it (`get`, `export` to stdout).

### 11.10 Local state

`$XDG_CONFIG_HOME/secrets-chad/` (on macOS `~/Library/Application Support/secrets-chad/`, on Windows `%APPDATA%\secrets-chad\`):

- `config.toml`: default host, per-host issuer and device ID.
- `state/<issuer-hash>/pins.json`: pinned user fingerprints, X-Wing pins ([§5.7](#57-verification-rules-for-clients)),
  verified log heads, highest seen secret versions.
- `devices/<device-id>.key`: device key files, mode `0600`.

No local cache of secret values or EKs on disk. `serve` keeps the values of one environment in memory
([§11.13](#1113-serve)).

### 11.11 Coding agents

A coding agent runs commands and reads their output, so a value that a command prints is in the agent's context, and often
at a third party. The CLI detects an agent by `SECRETS_AGENT` (`1` or `0`), or by variables that known agents set. Then:

- `get`, `export` to stdout, `serve` and `machine create` without `--out` or `--github` are refused with exit code 9.
- `run` replaces each value in the output of the command with `[NAME]`: the value, each of its lines, and its JSON and
  base64 forms, from 6 characters on, also across write boundaries. `--mask` does the same for a person. The exit code is
  the command's.
- `share` (add a member) is refused: a person compares the fingerprint.
- `account delete` and `project delete` are refused with exit code 9: only a person deletes an account or a project.

An agent that wants to can defeat this: it can run a program that transforms a value. It prevents accidents. The
boundary is access: give an agent's machine a device with read access to one environment.

`skills/secrets-chad/SKILL.md` is the guide for agents.

### 11.12 Dry run

`--dry-run` is a global option. A command that changes the server or a local file makes all its reads and checks
(login, permissions, names, conflicts, options), then prints a plan and changes nothing. It sends no change to the
server, writes no file and asks no question. Each line of the plan is one change:

| Line | Change |
|---|---|
| `create NAME`, `replace NAME vN -> vN+1`, `delete NAME` | A secret. ` (list)` or ` (json)` follows a new secret of that type, and a replace that changes the type: `replace NAME v3 -> v4 (list)` |
| `create project NAME`, `create env PROJECT/ENV` | A project or an environment |
| `rotate PROJECT/ENV` | A key rotation |
| `share EMAIL ROLE`, `unshare EMAIL` | A member |
| `revoke machine NAME PROJECT/ENV`, `revoke device ID` | A machine grant or a user device |
| `write PATH`, `remove PATH` | A local file (`init`, `export --out`, `logout`) |
| `set default-host HOST` | The default host |

With `--json`, the plan is `{"dry_run": true, "changes": [{"action": …, "target": …}, …]}`, with `"type"` where the line
shows one. A plan never holds a value.
The exit code is `0` when the real command would pass every check that the CLI can make; the server can still refuse
it, for example after a concurrent change. The CLI does not know the limits of the server
([§14.3](#143-limits-and-abuse-controls)), so a dry run does not check them.

- Commands that only read (`ls`, `get`, `check`, `export` to stdout, `whoami`, `activity`, `audit`, `verify`, `doctor`,
  `docs`, `agent`, `approve`, the `ls` subcommands) run as usual.
- `login`, `machine create`, `request`, `run`, `serve` and `docs --open` refuse `--dry-run` with exit `2`: the first two
  register a device on the server, `request` waits for a person, `run` starts a program whose effects the CLI cannot
  know, `serve` runs until it is stopped and gives values to other programs, and `docs --open` writes the wiki to a
  folder.
- `import --from aws:` reads AWS, and `import --from aws:` and `import --format json` print the mapping before the
  plan.

Every change goes through one boundary in the CLI: the session type keeps the API client private, and local files are
written through the same boundary.

### 11.13 Serve

`secrets-chad serve --socket PATH [-e PROJECT/ENV] [--ttl SECONDS] [--group GROUP]` is a sidecar: a foreground process
that gives the values of one environment to programs on the same host, over HTTP/1.1 on a Unix domain socket. It
authenticates like `run`: with `SECRETS_DEVICE`, `SECRETS_DEVICE_FILE` or the stored device of the host, normally a
machine key. The
environment is chosen as for other commands ([§11.2](#112-project-file)).

**Platforms.** Unix only. On a system without Unix domain sockets, `serve` exits `2`. It never listens on TCP.

**Refusals.** `serve` refuses `--dry-run` (exit `2`) and a coding agent (exit `9`, [§11.11](#1111-coding-agents)).
`--ttl` outside 5–3600 is a usage error (exit `2`).

**Socket.**

- The parent directory of `PATH` must exist and belong to the effective user of `serve` or to root. Its group and
  others must not be able to write to it, unless root owns it and it has the sticky bit (such as `/tmp`). Otherwise
  `serve` exits `2`.
- If `PATH` exists and is a socket that accepts a connection, `serve` exits `2`. A socket that refuses connections is
  left from an earlier run: `serve` replaces it. Any other file at `PATH`, a symbolic link too, is never changed:
  `serve` exits `2`.
- `serve` creates a directory with mode `0700` in the parent directory, binds the socket in it, sets its mode and
  group there, and renames it to `PATH`. It never changes the mode or group through `PATH`. The directory is removed
  on every path out of this step.
- The socket gets mode `0600`. With `--group GROUP` (a name, or a numeric ID), its group becomes `GROUP` and its mode
  `0660`. The process must be allowed to give the socket to the group.
- On exit, `serve` removes the socket.

**Peers.** For each connection, `serve` reads the user and group of the connecting process from the kernel, with
`SO_PEERCRED` on Linux and `getpeereid` on macOS (through tokio, without `unsafe` code). It accepts the effective user of
`serve`, read from the kernel at start, and with `--group`: a process whose primary group is `GROUP`, or a user that the
user database lists in `GROUP`, by `/etc/group` (supplementary members) and `/etc/passwd` (primary group), read once at
start. The kernel reports only the primary group of the peer. A supplementary group that the user database does not
list at start does not count. Any other connection gets `403 peer_not_allowed` and no value. The socket mode is a
second check.

**HTTP.**

| Request | Answer |
|---|---|
| `GET /v1/secrets` | `200`, `application/json`: an array of `{"name", "type", "version"}`, sorted by name. No values |
| `GET /v1/secrets/NAME` | `200`, `text/plain; charset=utf-8`: the value. A `list` or a `json` value is its JSON text |
| `GET /v1/secrets/NAME` with `Accept: application/json`, or with the query `format=json` | `200`, `application/json`: `{"name", "type", "version", "value"}`. The value of a `list` or a `json` is the JSON array or value itself, a `string` is a JSON string |
| `GET /healthz` | `200`, `ok` while values may be served |

- Every answer has `Cache-Control: no-store`. An answer for one name has `X-Secret-Version` and `X-Secret-Type`.
- Errors are `{"error": code}`: `403 peer_not_allowed` for a peer that the peer check refuses, `404 not_found` for an unknown path or name (a `NAME` that is not a valid name is
  unknown), `405 method_not_allowed` with `Allow: GET` for another method on a known path, `400 bad_request` for a
  request body (`Content-Length` other than `0`, or `Transfer-Encoding`) or a query other than `format=json`.
- Limits: request headers at most 8 KiB (larger: `431`), headers within 5 seconds, 20 seconds per connection, one
  request per connection, at most 64 connections at a time (more are closed).

**Cache.** Times come from a monotonic clock.

- `serve` fetches, verifies and decrypts the environment like `get`, at start and then when a request comes and the
  last fetch is at least one TTL old (default 30 s). The request waits for the fetch, at most 10 seconds. One fetch runs
  at a time; requests during a fetch wait for it. Each fetch opens a new session.
- Values live in memory that is cleared when it is freed, also the body of each answer. Copies in the kernel's socket
  buffers are not cleared.
- Network or server error (exit-code class `7`): the last verified values stay in use for at most 10 TTLs after their
  fetch; then `503 unreachable`. Before the first successful fetch: `503 unverified`.
- Integrity error (class `6`): the values are dropped; `503 integrity` until a fetch verifies.
- Revocation (class `3`): `503 revoked`, then `serve` removes the socket and exits `3`. A device without access to the
  environment (class `4` or `5`, for example after `machine revoke`) gives `503 no_access` and exits with that code.
  Any other failure gives `503 stopped` and exits with its code, for example `8` (rotation required) or `1`. Requests
  that wait for the fetch get the `503`; the process waits at most 2 seconds for open connections. Classes `6` and `7`
  never stop `serve`.

**Signals.** `SIGTERM` and `SIGINT` stop accepting connections, wait at most 2 seconds for open ones, remove the socket
and exit `0`.

---

## 12. Web app

Leptos, client-side rendered, built with Trunk to a static bundle (HTML, WASM, JS glue, CSS). No server-side
rendering, no third-party scripts, fonts or analytics.

### 12.1 Screens

1. **Signup** from a server invite, with recovery key display and confirmation. With open signup, `/signup` without an
   invite asks for an address and the mailed code first, and the login card links to it; an invite-only server says so
   on that page. The page says before the passkey that the recovery key is the only way back.
2. **Login** with passkey; **recovery** with the recovery key.
3. **Projects**: list, create; per project: environments, secrets (names, types, versions, reveal and copy on demand,
   edit with a type picker: a text field for `string`, an item editor for `list`, a text field validated on save for
   `json`; history), members (**Add member** by exact email address, change role, remove; an address with no account shows "No account
   with the address … on this server" in place, and admins get a link to the server invites), machine devices (grants, revoke), audit log, pending
   rotations, project log viewer with fingerprints, and for owners **Delete the project** in Settings (typed name,
   passkey; [§9.7](#97-delete-a-project)). Without `limits.create_projects` from `GET /v1/me`, the projects
   screen has no "New project" action. A refusal of a limit shows next to the action that met it.
4. **Device approval** at `/device` ([§7.4](#74-cli-and-machines-device-authorization-grant-rfc-8628)).
5. **Account**: passkeys (the one of this session marked), recovery key (status, a missing key, a hold after a recovery,
   replace), email address (add or change it with a mailed code when the server sends mail; otherwise the page says
   that an admin sets it; an account without an address is asked for one), sessions (end one), own devices, own
   fingerprint, activity, account reset, **Download my data** and **Delete account**
   ([§7.8](#78-account-deletion-and-export)). For a user with the admin flag:
   **Invite people to this server** (create, list and cancel server invites). A user without a recovery key, or on hold, sees it on every page.

### 12.2 Security requirements

- Content Security Policy:
  `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; font-src 'self'; img-src 'self' data:;
  connect-src <api origin>; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`.
  The build MUST NOT use inline scripts (Trunk's loader is emitted as a file, not inline).
- Headers: `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `Cross-Origin-Opener-Policy: same-origin`, `Permissions-Policy` denying everything not used, and
  `Cache-Control: public, no-cache, no-transform`, so that a CDN does not change the page. Static hosts set these
  from the `_headers` file shipped in the bundle.
- Subresource Integrity on every script and stylesheet the HTML references.
- Revealed values are hidden again after 30 seconds and on tab blur. Copy-to-clipboard starts the clipboard write in
  the click handler (Safari and mobile browsers allow it only there), with `document.execCommand("copy")` as the
  fallback, and the button says whether the copy worked. It clears the clipboard after 30 seconds only where the
  browser allows that without a click or a prompt (the page holds the `clipboard-write` permission and has the focus).
- The identity key and EKs exist only in WASM memory (and the encrypted IndexedDB copy of [§7.3](#73-people-passkeys-webauthn)).

### 12.3 Runtime configuration

The bundle is generic. At startup it loads `/config.json` from its own origin:

```json
{ "api_base": "https://secrets-api.example.com/v1", "auth_path": "/v1/auth", "issuer": "https://secrets-api.example.com" }
```

A deployment adds `config.json`, `/.well-known/secrets-server`, and `_headers` with the CSP `connect-src` value to the
generic bundle before it publishes it. `secrets-server setup` ([§14.7](#147-setup)) and `cargo xtask web --issuer URL
--web URL [--auth-path PATH]` write these files with the same code. Each release publishes the bundle as a `.tar.gz` with its SHA-256, so a deployment can prove which code it
serves.

`config.json` can also hold a `brand` object ([§12.4](#124-branding)). The page reads the other fields as before.

### 12.4 Branding

A deployment can show its own product name, logo and colors in the web app and in the mails. Without any of the
settings below, both show secretschad.

**Web app.** The `brand` object of `config.json` has four optional fields:

```json
{ "brand": { "name": "Example Vault", "dot": false, "logo": "/brand/logo.svg", "css": true } }
```

| Field | Meaning | Rule |
|---|---|---|
| `name` | The product name in the `<title>` and the header wordmark | 1 to 40 characters, no control character, no `<` or `>`, no space at either end |
| `dot` | Whether the wordmark ends with the accent dot | Boolean, default `true` |
| `logo` | A path of the web app that replaces the key icon in the header | `/` and then letters, digits, `-`, `_`, `.` and `/`, ending in `.svg` or `.png`; no `.` or `..` segment |
| `css` | Whether the page loads `/brand.css` after `style.css` | Boolean, default `false` |

An unknown field, or a field that breaks its rule, makes the page ignore the whole `brand` object. Without `css`, the
page requests no `/brand.css`, and without `logo`, no logo, so a deployment without brand files causes no failed
request. The page fetches `config.json` once for the brand and shows no wordmark until it has it.

`/brand.css` overrides color tokens of `style.css` on `:root`. The tokens are `--ink`, `--cream`, `--lime`,
`--coral`, `--blue`, `--page`, `--card`, `--field`, `--text`, `--soft`, `--line`, `--edge`, `--dash` and `--dot`.
`--lime` is the accent: the primary buttons, the code boxes and the dot in the dark theme. `--dot` is the dot in the
light theme. The dark theme sets `--page`, `--card`, `--field`, `--text`, `--soft`, `--line`, `--edge` and `--dash`
again with more specific selectors, so a `brand.css` that changes them for the dark theme repeats those selectors.
`brand.css` changes only these tokens; other rules are not supported and can break with any release.

The CSP stays the same: `img-src 'self' data:` and `style-src 'self'` allow only files of the web app's origin, so the
logo and `brand.css` are files of the bundle. An `<img>` element shows the logo: the browser runs no script and loads
no other resource in an SVG image.

**Mails.** The optional `[brand]` section of `server.toml` ([§14.1](#141-configuration)) sets the product name, the dot
and the colors of the mail templates ([§14.8](#148-mail)):

```toml
[brand]
name  = "Example Vault"   # same rule as the web app's name; default "secretschad"
dot   = false             # default true
ink   = "#1a1917"         # text, borders and shadows
cream = "#f9f3e5"         # the card and the text of the button
page  = "#ede5d8"         # the background
soft  = "#5c584e"         # secondary text
dash  = "#b5ac99"         # the dashed rule
lime  = "#d5f33d"         # the box of a mailed code
coral = "#fd7450"
blue  = "#3855cb"         # the dot and the button
```

Each color is `#rrggbb` and nothing else. An unknown key, a bad color or a bad name stops the server at startup with
one line on stderr. The wordmark of a mail is text: a mail has no logo image, because mail clients block remote images
and the server attaches none. Every value is HTML-escaped as before.

**Security.** The brand files (`config.json`, `brand.css`, the logo) are files of the web bundle. In the two hardened
deployments ([§4.3](#43-deployments)) root on the server machine therefore cannot change the brand, as it cannot change
the rest of the page. A brand must not make the page look like another service; that is the operator's
responsibility.

---

## 13. Instance admin

The server has no admin listener and no admin web page. Instance admin has two tools:

- **The admin CLI** on the host: `secrets-server [--config PATH] admin …`. It reads the server's configuration and works
  on the database directly, with the same store code as the server. Whoever can run it can read the database: it needs
  no passkey.
- **The web app's server invites**, for a logged-in user with the admin flag (`POST /v1/invites`, `{auth}/invites`).

### 13.1 Admin CLI

| Command | Does |
|---|---|
| `admin invite EMAIL [--admin]` | Creates a server invite for one address (valid 7 days, single use) and prints the signup link `<web origin>/signup?invite=<token>`, then whether it was mailed. The account it creates gets that address ([§7.7](#77-email-addresses)). With `[mail]`, the server mails the link to the address. With `--admin`, the account has the admin flag. Only this command creates such invites. An address that has an account is refused. |
| `admin users [--json]` | Lists every account by address: email address (or `@handle (no email)` for an account from before addresses; JSON has `email` and `handle`), display name, created, last seen (the newest account event other than `disable`, `enable` and `device_revoke`, which a disable writes), admin flag, disabled, project count, and count of user devices that are not revoked. It names no project. |
| `admin disable EMAIL [--revoke-machines] [--dry-run]` | In one transaction: marks the account disabled, queues a notice to its address (with `[mail]`), ends its sessions, tokens, grants and API keys, deletes the open server invites it created, revokes its user devices and deletes their identity envelopes, and marks every environment of every project of the user `rotation_required` ([§9.4](#94-removal-and-mandatory-rotation)). With `--revoke-machines`, it also revokes every machine device that the user approved and marks the environments of their grants. A second transaction then revokes a user device or marks an environment that was added between the reads and the first commit. Refuses to disable the last enabled admin. An account that is disabled already is not changed. |
| `admin enable EMAIL [--dry-run]` | Clears the disabled mark: the user can log in with a passkey again. Revoked devices stay revoked; the user approves new ones. |
| `admin activity [--limit N] [--json]` | Instance-level account events (logins, invites, disables, device approvals and revocations), newest first, default 50, at most 1,000: time, the account's address (or `@handle`), action, and the IP address only when `[audit] ip_days` is not `0`. No project, environment or secret appears. |
| `admin set-email WHO EMAIL` | Gives the account `WHO` (its address, or its old handle while it has none) the address `EMAIL`, in one transaction with an `email_set` event. For a server without `[mail]` and for the migration of accounts from before addresses. An address of another account is refused (exit `1`); an invalid address exits `2`. |
| `admin mail-test EMAIL` | Sends one test mail now, without the outbox, and says whether the SMTP server took it. Without `[mail]` it exits `1`. |
| `admin forget-past-wraps [--dry-run]` | Deletes the wraps that serve no one ([§9.4](#94-removal-and-mandatory-rotation)), as the server does at each start, and prints the counts: wraps, projects, projects skipped. With `--dry-run` it deletes nothing. Run the dry run before the first start of a version with this rule. Counts only. |
| `admin suites [--json]` | Counts of the old and the post-quantum formats, so that the operator knows when an end date of `[policy]` is safe ([§14.1](#141-configuration)): user devices that are not revoked by the suite of their device envelope (`xwing`, `x25519`, none), recovery key verifiers (composite, Ed25519 only), the wraps that the verified log gives now by suite, the `x25519` wraps that `secrets-chad rewrap` can replace now (a recipient with an X-Wing key), the key sets of current recipients without an X-Wing key, and the projects whose log does not verify. Counts only: no name, address, project or ID. |

An account (`WHO`, `EMAIL` of `disable` and `enable`) is named by its address in any case. While an account has no
address yet, its old handle also names it (with or without `@`); once it has an address, the handle names nothing.

- The commands are safe while the server runs: SQLite runs in WAL mode with a busy timeout, and PostgreSQL in
  transactions. A change is one transaction, or nothing.
- `--dry-run` makes every read and check, prints the plan and changes nothing, as `setup --dry-run` does.
- A machine device does not follow the person who approved it ([§9.4](#94-removal-and-mandatory-rotation)): without
  `--revoke-machines`, disabling that person leaves it, and the output names each such machine. `--dry-run` lists each
  machine that `--revoke-machines` revokes, with its project and environments.
- A disabled user stays a member of their projects. An owner should remove them as a member, so that later rotations do
  not seal keys to their identity. The output says so.
- Text output is one tab-separated line per row. `--json` prints one JSON array.
- Exit codes: `0` success, `1` failure (configuration, database, the last enabled admin, an address of another account,
  mail), `2` usage error or an invalid address, `5` no account with this address.

### 13.2 Server invites in the web app

The account page of a user with the admin flag has the card **Invite people to this server**: create an invite for one
email address, list (with each address) and cancel server invites (single use, 7 days). The server stores a hash of the
token, so it shows a link once; with `[mail]` it also mails the link to the address. An invite from the API never gives
the admin flag. A signup that started stops when its invite is cancelled.

### 13.3 Planned admin actions

| Action | Notes |
|---|---|
| Delete a user | Only when the user is in no project, or after a 30-day disable. |
| Start a reset invite for a user who lost all passkeys | [§9.6](#96-account-reset). |
| Set quotas (instance defaults, per user) | |
| Show server version, storage backend, database size, replication status | Replication status from Litestream's metrics, if configured (SQLite only). |

No admin tool can approve devices, add members, read secret names, or see envelopes, wraps or records.

---

## 14. Server operation

### 14.1 Configuration

TOML file (default `/etc/secrets/server.toml`), every key overridable with `SECRETS_SERVER_<KEY>` environment
variables:

```toml
public_listen = "127.0.0.1:8470"
database      = "sqlite:///var/lib/secrets/secrets.db"   # or "postgres:///secrets?host=/run/postgresql"
database_password_file = ""             # PostgreSQL password auth only; see §14.5

issuer        = "https://secrets-api.example.com"   # public URL of the API; used for htu and aud checks
web_origins   = ["https://secrets.example.com"]     # CORS and WebAuthn origins
rp_id         = "secrets.example.com"   # default: host of the first web origin; must cover every web origin
auth_path     = "/v1/auth"              # where the account API is; not a path of the other routes

client_ip_header = "X-Real-IP"          # one address, set by the proxy (not a list); omit to use the socket address
serve_web_bundle = ""                   # a web bundle directory to serve from the public listener (server single origin, §4.3)

[rate_limits]                           # see §14.3
auth_per_minute   = 20
writes_per_minute = 600

[audit]                                 # see §10.3
days    = 365
ip_days = 30                            # 0: store no IP addresses

[limits]                                # see §14.3; 0: no limit
create_projects      = "everyone"       # or "admins"
projects_per_account = 0                # projects that the account owns
envs_per_project     = 0                # environments that are not deleted
members_per_project  = 0
machines_per_project = 0                # machine devices with a grant in the project

[request_log]                           # see §14.4
enabled = false
format  = "json"                        # "json" or "logfmt"
fields  = ["time", "method", "route", "status", "duration_ms", "actor"]

[signup]                                # who may create an account. See §7.7
mode            = "invite"              # or "open": a mailed code proves the address; needs [mail]
per_ip_per_hour = 5                     # signup codes per client address and hour
per_hour        = 100                   # signup codes for the whole server per hour
per_domain_per_hour = 20                # signup codes for the addresses of one domain per hour
lookups_per_day = 50                    # lookups by address per account per day, in both modes
blocked_domains = []                    # lower-case domains that cannot sign up
allowed_domains = []                    # if not empty: only these domains sign up

[policy]                                # authchad's requirements, on top of invite-only signup and key-bound sessions
device_bound_passkeys = false           # true: refuse passkeys that can sync between devices
recovery_key_required = true            # a signup stores a recovery key and its envelope of the identity key
max_proof_age_seconds = 2592000         # optional: the oldest passkey use a session may have (60 to 7776000); default none
x25519_requests_until  = "2027-07-01T00:00:00Z"   # optional end dates, in UTC; default none. See below
x25519_envelopes_until = "2027-07-01T00:00:00Z"
ed25519_verifier_until = "2027-07-01T00:00:00Z"
x25519_wraps_until     = "2027-07-01T00:00:00Z"

[brand]                                 # optional: the product name and colors of the mails. See §12.4
name = "secretschad"
dot  = true

[mail]                                  # optional; without it, the server sends nothing. See §14.8
worker        = "in-process"            # who sends: "in-process" (default, the server) or "separate" (secrets-server mail-worker)
host          = "smtp.example.com"
port          = 465                     # default 587
tls           = "implicit"              # "implicit" (TLS from the first byte) or "starttls" (default); never plaintext
username_file = "/etc/secrets/smtp-username"   # with password_file, or neither; mode 0600
password_file = "/etc/secrets/smtp-password"   # mode 0600; never the password here
from          = "secretschad <secrets@example.com>"
reply_to      = ""                      # optional mailbox
notices       = ["device", "recovery", "disabled", "member", "passkey"]   # default: all
```

`[policy]` maps onto authchad's `Policy`. Its keys are strict: an unknown key or a wrong type refuses to start, and
`max_proof_age_seconds` outside 60 to 7776000 is refused. `recovery_key_required = false` lets a signup leave out the
recovery key; the web app and the CLI still make one at signup, so the flow for people stays the same. A login whose
passkey use is older than `max_proof_age_seconds` must use the passkey again (`step_up_required`).

**End dates.** Four keys of `[policy]` end an old format at a time in UTC, written `YYYY-MM-DDTHH:MM:SSZ` (a string,
or a TOML date-time with `Z`). None is set by default. Another form, an offset, or a date that does not exist refuses
to start. From that time on:

| Key | Refuses | Where | Safe when (`admin suites`) |
|---|---|---|---|
| `x25519_requests_until` | A device request with an `x25519` encryption key (`400 invalid_request`): a client from before authchad 0.5.0 cannot log in | authchad's `Policy::x25519_requests_until` | Every client is updated |
| `x25519_envelopes_until` | An `x25519` device envelope in a token answer: the device cannot open the identity key until the person approves it again (`secrets-chad device upgrade`) | authchad's `Policy::x25519_envelopes_until` | `device_envelopes_x25519` is 0 |
| `ed25519_verifier_until` | A recovery key verifier of Ed25519 only: a new one, and a stored one in a recovery (the upgrade route still takes it) | authchad's `Config::ed25519_verifier_until` | `recovery_verifiers_ed25519_only` is 0 |
| `x25519_wraps_until` | A new `x25519` wrap to a recipient whose key set has an X-Wing key (`400 x25519_ended`), in every request that stores wraps | this server ([decision 005](decisions/005-xwing-wraps.md)) | `key_sets_without_xwing` is 0: every recipient ran a current client |

A key set without an X-Wing key still gets `x25519` wraps after `x25519_wraps_until`. Existing wraps stay; owners
replace them with `secrets-chad rewrap` (`wraps_x25519_rewrappable`). The environment variables do not set these keys: as for every key of a `[section]`, only
the top-level keys have a `SECRETS_SERVER_*` variable.

`client_ip_header` names the header in which the proxy in front of the server puts the client address: `X-Real-IP`
for Caddy or nginx, `CF-Connecting-IP` behind Cloudflare (a Tunnel, or the edge Worker, which passes the request
headers on). The header must hold exactly one address; a list is never trusted. The server must be reachable only
through that proxy, and the proxy must replace a value that the client sent. The server reads it for its own routes
(the write limit, the audit log and the request log), and authchad reads it for the account API
(`Auth::with_client_ip_header`): its rate limits, signup code limits and events. A request without a session that lacks
the header is refused with `400 client_ip_missing`, because counting such requests in one bucket would let one client
use up the limit of everyone. A request with a session that lacks it is served, with no address. Without
`client_ip_header`, the server uses the address of the connection.

With `serve_web_bundle` set, the server reads the directory into memory at startup and answers `GET` and `HEAD` for
its files on every path outside the API, with the headers of the bundle's `_headers` file (patterns `/*`, `/dir/*` or
an exact path). `/dir` and `/dir/` serve `dir/index.html`. It never lists a directory and never serves a path with a
segment that starts with `.` or `_`, an encoded character, or `..`. It refuses to start when the directory has no
`index.html` or `_headers`, a link, a file of an unknown type, a file on an API path, or more than 64 MiB. Other
methods and unknown paths reach the API, which answers `404`.

### 14.2 Storage

The protocol does not depend on a database engine. A storage backend MUST provide:

1. **Atomic transactions over many rows.** A log append commits its entries, EK wraps, re-encrypted records and audit
   rows together, or nothing ([§9.4](#94-removal-and-mandatory-rotation)). A batch secret write is atomic.
2. **Serialized appends per project.** Two concurrent appends to one project's log cannot both commit the same `seq`.
   The losing request gets `409` and retries on the new head.
3. **Uniqueness:** `(project_id, seq)` for log entries, `(env_id, secret_id, version)` for records,
   `(env_id, name_hmac)` for the latest record of each live secret, the account identifier (the address's lookup key),
   and every token, device-code and
   user-code hash. A violated constraint maps to `409` (or to a new random value, for server-generated codes).
4. **Durability** of a commit before the server answers.
5. **Read-your-writes** for a client that reads after its own write.

Every backend passes the same conformance test suite.

Backends in this repo:

| Backend | Cargo feature | `database` URL | Notes |
|---|---|---|---|
| SQLite (default) | `sqlite` | `sqlite:///path/to/secrets.db` | Bundled through `rusqlite`; one file. |
| PostgreSQL | `postgres` | `postgres://…` (libpq-style URL, no password in it) | Through `tokio-postgres`, TLS through rustls. PostgreSQL 15 or later. |

A release binary includes both. The server refuses to start if the URL scheme names a backend it was built without.

**SQLite:**

- Pragmas: `journal_mode=WAL`, `synchronous=FULL`, `foreign_keys=ON`, `busy_timeout=5000`.
- The server does not run `wal_checkpoint(TRUNCATE)` or `VACUUM` on its own, so a replication tool can manage
  checkpoints.
- One writer connection behind a single task, which serializes appends; a pool of read connections (default 4). All
  SQLite calls run on blocking threads.
- Backups: any tool that copies a SQLite WAL database consistently. Litestream is one such tool.

**PostgreSQL:**

- A connection pool (default 8). Log appends lock the project row (`SELECT … FOR UPDATE`) and run at
  `READ COMMITTED`; the uniqueness constraints are the final guard.
- TLS: for a host that is not a Unix socket or loopback, the default (`sslmode=prefer`) becomes `require`, with the
  certificate checked against the bundled Mozilla roots. It never falls back to plaintext. `sslmode=disable` turns
  TLS off explicitly. Private certificate authorities are not supported yet. The TLS provider is `aws-lc-rs` with the
  key exchange groups of the CLI ([§11](#11-cli)): X25519MLKEM768 first, then X25519, P-256 and P-384. The connection
  carries records, wraps and envelopes, so a recorded connection to a server with X25519MLKEM768 stays secret against
  a later quantum computer.
- The server needs a database it owns (it creates its tables in the `secrets` schema).
- Backups are the operator's job (for example `pg_dump`, or WAL archiving).

**Both:**

- Account tables are those of authchad, with the prefix `auth_`, in the same database. A change that needs both, such as
  a signup, a device approval or a new identity key, is one transaction. The server runs authchad's background work
  every 5 seconds: it removes expired tokens, challenges, invites, marks and limits.
- At startup, in the background after the listener opens, the server deletes the wraps that serve no one and that it kept before
  ([§9.4](#94-removal-and-mandatory-rotation)). The mail worker does not; `admin forget-past-wraps` does it on demand.
- Migrations are embedded per backend and run at startup in a transaction. The schema version is stored in the
  database (`PRAGMA user_version` for SQLite, a `schema_version` table for PostgreSQL).
- Backups and dumps contain no plaintext secrets and no credentials (see [§3](#3-threat-model)).

### 14.3 Limits and abuse controls

- Request body limits as in [§8.3](#83-quotas-defaults-configurable-per-instance-and-per-user-by-the-admin).
- `rate_limits.auth_per_minute` (default 20): calls of the account API without a login (login, signup, recovery,
  invite checks, device authorization and token requests), per client address and minute, counted in the database for
  every server process. The lookup of user codes has the same limit per user. Over the limit: `429 rate_limited`.
- `rate_limits.writes_per_minute` (default 600): changes through this application's own routes, per address (token
  bucket, in memory). Over the limit: `429 rate_limited` with `Retry-After`.
- `[signup]` (open signup, [§7.7](#77-email-addresses)): `per_ip_per_hour` (default 5) signup codes per client bucket
  (an IPv4 address or an IPv6 /64) and hour, `per_hour` (default 100) for the whole server, and `per_domain_per_hour`
  (default 20) for the addresses of one domain, counted in the database (rows of the account API's limits table that
  expire after an hour). `lookups_per_day` (default 50) limits the lookups by address of one account in 24 hours, in
  both modes. Each is 1 to 10,000; over a limit: `429 rate_limited`. The client address is
  counted also when `[audit] ip_days = 0`, as a hash in that table for one hour. `blocked_domains` and
  `allowed_domains` hold lower-case domains (at most 1,000 each, each once, none in both); the domain of an address must
  match exactly. A bot check before the code is sent (a proof of work or a challenge service) is future work.
- Timeouts: 10 s per request, 60 s idle keep-alive.
- `[limits]`: who creates projects, and maximums for the projects an account owns and for the environments, members
  and machines of a project. The defaults limit nothing. Unknown keys and other values are refused at startup.
  - `create_projects = "admins"`: only accounts with the admin flag create projects. Others get
    `403 projects_admins_only`.
  - A maximum counts the state after the change. The server refuses a change that makes a count grow past its maximum
    with `403 limit_reached` and the `limit` and `max` fields. A change that does not make a count grow passes, so a
    lower maximum never blocks renames, removals or rotations.
  - `projects_per_account` counts the projects that an account owns. A user who becomes an owner of an existing project
    (`member_add` or `member_role` with the role `owner`) owns one project more, so that change is counted for that
    user. Over the maximum: `403 limit_reached` with `user_id`; clients say "<address> already owns the maximum number of
    projects". `create_projects` concerns new projects only.
  - The count is exact: it replays the log of each project that the account sees. A project whose log does not replay
    blocks project creation, and new ownership, for that account with `400 integrity_error`.
  - The count and the change are one commit. Changes to one project are serialized by the log head, so two concurrent
    changes cannot both pass a project maximum. A new project, or a change that makes a user an owner, carries the
    number of projects that each counted account saw when it was counted; the store locks the account (SQLite: the single writer; PostgreSQL: its profile row,
    `SELECT … FOR UPDATE`, at `READ COMMITTED`; a missing profile row refuses the commit) and refuses the commit if
    the number changed. The server then counts
    again, up to three times.
  - The CLI cannot know these limits in a dry run ([§11.12](#1112-dry-run)): a dry run passes, and the real run can be
    refused.

### 14.4 Logging and metrics

- The server writes nothing to its logs about request content. The only log output is the optional **request log**:
  one structured line per request, written to stdout.
- The request log is **off by default** (`request_log.enabled = false`).
- `request_log.format` is `json` (one object per line) or `logfmt`.
- `request_log.fields` selects the fields and their order, from this fixed set only:

  | Field | Value |
  |---|---|
  | `time` | RFC 3339 UTC time the request started |
  | `method` | HTTP method |
  | `route` | Route template, for example `/v1/projects/{p}/envs/{e}/secrets` (never the concrete path) |
  | `status` | HTTP status code |
  | `duration_ms` | Time to the response, in milliseconds |
  | `actor` | Actor ID (`usr_…`, `dev_…`) or `-` |
  | `client_ip` | Client IP address (from `client_ip_header` or the socket) |
  | `request_id` | A random ID per request, also sent as the `X-Request-Id` response header |
  | `bytes_in`, `bytes_out` | Body sizes |

- No configuration can add other fields. Tokens, DPoP proofs, envelopes, wraps, ciphertexts, secret IDs, project or
  environment IDs, query strings and WebAuthn payloads are never logged.
- `GET /metrics` (Prometheus text format) is **planned**. The public listener will not serve it.

### 14.5 Server secrets

The server needs no secret key material: tokens and device codes are stored as SHA-256 hashes, and WebAuthn and
DPoP verification use public keys. The only sensitive files are the database (metadata) and the server invite links that
`secrets-server admin invite` prints. A deployment needs no KMS or secret store for the server.

The one exception is a PostgreSQL password. Prefer authentication without one (a Unix socket with `peer`
authentication, or a client certificate). With password authentication, put the password in a file named by
`database_password_file` (mode `0600`), never in the `database` URL or the environment. An SMTP password goes in the
files named by `[mail] username_file` and `password_file` (mode `0600`), never in `server.toml`. Both are
credentials: some providers use an access key as the user name.

### 14.6 Process hardening (recommended systemd settings)

`User=` a dedicated user, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/secrets`,
`ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`,
`ProtectControlGroups=yes`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `IPAddressAllow=localhost`,
`IPAddressDeny=any`, `MemoryDenyWriteExecute=yes`, `LockPersonality=yes`, `SystemCallFilter=@system-service`,
`LimitCORE=0`, `MemoryMax=256M`. `secrets-server setup` writes a unit with these settings ([§14.7](#147-setup)).

The IP rules depend on the mail mode ([§14.8](#148-mail)), because the SMTP connection leaves the machine:

| Mail | `secrets-server.service` | `secrets-mail.service` |
|---|---|---|
| No `[mail]` | `IPAddressAllow=localhost`, `IPAddressDeny=any` | None |
| `worker = "in-process"` | No `IPAddressAllow` or `IPAddressDeny`: the server connects to the SMTP server | None |
| `worker = "separate"` | `IPAddressAllow=localhost`, `IPAddressDeny=any` | The same settings without `IPAddressAllow` and `IPAddressDeny`, with `PrivateNetwork=no`; runs `secrets-server mail-worker` as the same user |

`separate` keeps the process that answers requests on localhost. Only the mail worker, which opens no listener,
connects out.

### 14.7 Setup

`secrets-server setup --deployment separate|edge|server --domain NAME [--api-domain NAME] --out DIR [--database URL]
[--listen ADDR] [--brand-name NAME] [--logo FILE] [--accent #RRGGBB] [--mail-worker in-process|separate] [--dry-run]` writes the files of a deployment ([§4.3](#43-deployments)) into `DIR` and prints the next commands:

| File | Contents |
|---|---|
| `server.toml` | `issuer` (`https://<api-domain>` for `separate`, `https://<domain>` otherwise), `web_origins = ["https://<domain>"]`, `rp_id = "<domain>"`, `client_ip_header` (`CF-Connecting-IP` for `edge`, `X-Real-IP` otherwise), `serve_web_bundle = "/srv/secrets-web"` for `server` |
| `secrets-server.service` | A systemd unit with the settings of [§14.6](#146-process-hardening-recommended-systemd-settings); `ReadWritePaths` is the SQLite database's directory. Without `--mail-worker` and with `--mail-worker separate` it has `IPAddressAllow=localhost` and `IPAddressDeny=any`; with `--mail-worker in-process` it has neither |
| `secrets-mail.service` | `--mail-worker separate` only: the unit of `secrets-server mail-worker`, with the settings of §14.6 without the IP rules, `PrivateNetwork=no`, ordered after `secrets-server.service` |
| `web/config.json`, `web/_headers`, `web/.well-known/secrets-server` | The per-domain files of [§12.3](#123-runtime-configuration) |
| `worker/worker.js`, `worker/wrangler.jsonc` | `edge` only: a Worker that applies the edge proxy rules, on the route `<domain>/*` with `run_worker_first` for `/v1/*`, `/oauth/*` and `/.well-known/*`, and no `workers.dev` or preview origin |
| `Caddyfile` | `server` only: a site for `<domain>` that sets `X-Real-IP` and passes every path to the server |
| `web/brand.css` | `--accent` only: `:root { --lime: <accent>; }` |
| `web/brand/logo.svg` or `web/brand/logo.png` | `--logo` only: a copy of the file |

`--api-domain` is required for `separate`, refused otherwise, and differs from `--domain`. Both are lower-case DNS
names with at least two labels. `--database` is `sqlite://` with an absolute path or `postgres://` without a password
(default `sqlite:///var/lib/secrets/secrets.db`). `--listen` is a loopback address (default `127.0.0.1:8470`). Setup
refuses to run when any of the files exists, and writes nothing then.

The brand options ([§12.4](#124-branding)) write the web app's `brand` object and the `[brand]` section together.
`--brand-name` sets `brand.name` in `config.json` and `name` in `[brand]`. `--accent` (`#rrggbb`) writes
`web/brand.css` with the accent as `--lime`, sets `brand.css` in `config.json` and `lime` in `[brand]`. `--logo` copies
a `.svg` or `.png` file of at most 100 KiB to `web/brand/` and sets `brand.logo`. A PNG file must start with the PNG
signature. An SVG file must be UTF-8 with an `<svg` element and must not contain `<script`, an `on…=` attribute, an
`href` or `url(` that does not start with `#`, `<!DOCTYPE`, `<!ENTITY`, `<foreignObject`, `<iframe`, `<embed`,
`<object`, `<?xml-stylesheet`, `@import`, `javascript:`, `data:` or a numeric character reference. Setup refuses such a
file and never changes it. Without brand options, `server.toml` has a commented `[brand]` example.

`--mail-worker in-process|separate` writes a commented `[mail]` block with that `worker` value into `server.toml`, and
the units of that mode. The next commands then include the steps for mail: fill in `[mail]`, restart the server, start
`secrets-mail` (`separate` only), and check with `admin mail-test` and `admin mail-status`. Without `--mail-worker`,
`server.toml` has no `[mail]` block and the server unit allows only localhost.

With `--dry-run`, setup makes every check of a real run and writes nothing. It prints one line `write DIR/FILE` per
file instead of the next commands, and fails with the same message and exit code as the real run.

`secrets-server agent` prints the guide for a coding agent that sets up or runs a server for a person
(`crates/server/agent.md`). It covers the choice of deployment, the steps the agent does alone, the steps it asks the
person to do first, verification, the rules and the exit codes. The server exits with `0` on success and `1` on any
failure, with one line on stderr.

### 14.8 Mail

Mail is optional. Without `[mail]`, the server queues and sends nothing: an admin sends invite links, and only the host
changes an address ([§7.7](#77-email-addresses)). With it, the server connects to one SMTP server over TLS: implicit TLS
or STARTTLS, with the certificate checked against the Web PKI roots; plaintext is refused, and so is a STARTTLS server
that does not offer TLS. Each socket operation has a timeout of 20 seconds, and a whole send ends after 40 seconds. The `from` mailbox is `name <address>` or an address. At
start, a `[mail]` that is not valid stops the server (exit `1`).

**Delivery.** A mail is an entry in the outbox of the account API, written in the commit of the change it tells about
(kind `secrets.<mail>`, the recipient, and JSON data with the time). The code mails of authchad's routes (address
change and open signup) have authchad's kinds (`email_code`, `email_known`, `email_changed`); the server renders them
with its own templates when it sends them. A mail worker sends waiting entries every 5
seconds; a failed send waits a minute, at most five attempts. The invite link and the code are kept
only in the outbox entry until it is sent, and then removed (also after the last failed attempt). Until then, a reader
of the database could use an unsent invite link, as with the recovery links of the account API. A send holds a lease of
a minute, longer than its whole timeout, so an entry is not sent twice. The lease is a row in the database: any number
of processes can send from the same outbox, and one entry goes to one of them. `admin mail-test` sends at once, from
the admin process, without the outbox.

**Mail worker.** `[mail] worker` chooses the process that sends:

| Work | `in-process` (default) | `separate` |
|---|---|---|
| Queue mails (in the commit of each change) | Server | Server |
| Send waiting mails | Server | `secrets-server mail-worker` |
| Remove expired rows of the account API, run its other background work | Server | Server |
| Store and prune audit rows | Server | Server |

With `separate`, the server process never sends mail and does not read the SMTP credential files.
`secrets-server [--config PATH] mail-worker` reads the same `server.toml`, opens the database, and reads `[mail]` and
the credential files. It opens no listener. It sends waiting mails every 5 seconds until `SIGTERM` or `SIGINT`, and
finishes a send that started before it stops. It exits `1` without `[mail]` or with `worker = "in-process"`. SQLite
(WAL) and PostgreSQL both serve the server and the mail worker at once. Several mail workers can run; the leases keep
each mail to one send.

**Status.** With `separate`, mails wait when no mail worker runs. `secrets-server admin mail-status [--json]` reports
the outbox: the mode (`off`, `in-process` or `separate`), the count of waiting mails, the age of the oldest in seconds,
and the count of waiting mails that failed at least once. It prints no address and no content. A count that stays
above 0 for more than a minute means that no worker sends or that the SMTP server refuses.

| Mail | To | When | Can be turned off |
|---|---|---|---|
| Server invite | The invited address | `admin invite`, `POST /v1/invites` | No |
| Email code | The new address | `POST {auth}/me/identifier/start` | No |
| Address taken | The address | `POST {auth}/me/identifier/start`, for an address of another account: someone tried to use it, no code | No |
| Address changed | The old address | `POST {auth}/me/identifier`: the account now has another address, shortened (`a…@example.org`); no link | No |
| Signup code | The address | `POST {auth}/signup/code/start`, for an address without an account | No |
| Account exists | The address | `POST {auth}/signup/code/start`, for an address with an account: how to log in, no code | No |
| New device approved | The account | A user device or a machine is approved | `device` |
| Device approved again | The account | A user device is approved again (`secrets-chad device upgrade`): its identity key is sealed to a new encryption key. It names the device and replaces the new-device mail | `device` |
| Recovery key used | The account | A recovery with the recovery key | `recovery` |
| Account disabled | The account | `admin disable` | `disabled` |
| Added to a project | The new member | `member_add`: who added them, the project's name, the role | `member` |
| Test | The given address | `admin mail-test` | No |

A notice goes to the account's address; an account without one gets none. A mail MUST NOT contain a secret name or
value, a login link or a recovery link. The only link is the invite link, besides the server's origin.

**Templates.** Each mail has a subject, a plain-text part and an HTML part. The templates are files in
`crates/server-app/mail/`: one content file per mail (subject, title, body, action label, "not you" text) and the
layouts. A pure function fills the placeholders in one pass and escapes each value for HTML. The HTML part uses a table
layout with inline styles only: no image, no remote asset, no script, no tracking. Every mail names the server's host
and origin, says what happened and when (UTC), says what to do if it was not the recipient, and ends with a footer that
names the server and says that secretschad never mails a secret value, a login link or a recovery link. The brand
(product name, wordmark with its dot, colors, font stack) is one `Brand` value with the secretschad defaults.

---

### 14.8 Entitlements

The server asks an `Entitlements` implementation before each change that makes a count of §14.3 grow: a new project,
environment, member, machine grant, or owner. It passes an account ID and its admin flag, the limit, and the counts
before and after the change. The account is:

- for `projects_per_account`: the account that owns one project more, the creator of a new project or a user who
  becomes an owner of an existing one;
- for `envs_per_project`, `members_per_project` and `machines_per_project`: the project's first current owner (of the
  current owners, the one who became an owner first in the log), whoever makes the change.
 The server needs no secret content for this. The default implementation is the `[limits]` section.
An operator with other rules builds a server binary with another implementation. It can refuse a change with its own
refusal: a status of `403`, `402` or `429`, a code of 1 to 48 characters `a`–`z`, `0`–`9` and `_`, an optional
message (plain text, at most 200 characters, no control character) and an optional limit. The answer is
`{"error": code, "message": …, "limit": …}`. A client shows the message as plain text; without one, it says
"This server refused the change: <code>." The interface is in `docs/wiki/interfaces.md`.

## 15. Repository, build and release

### 15.1 Layout

```
Cargo.toml                 # workspace
crates/
  core/                    # secrets-core: crypto, encodings, log validation, DPoP (no I/O)
  api/                     # secrets-api: HTTP request and response types shared by server, CLI and web (no I/O)
  server-app/              # application layer: use cases and the ports they need (Store, Clock, Rng, …); no I/O
  store-tests/             # conformance test suite that every Store adapter runs
  store-sqlite/            # Store adapter: SQLite
  store-postgres/          # Store adapter: PostgreSQL
  server-http/             # HTTP adapter: routes, extractors, DPoP and auth middleware, error mapping
  deploy/                  # secrets-deploy: the files of a deployment (setup, web bundle), no I/O
  server/                  # secrets-server: composition root (config, wiring, listeners, binary)
  cli/                     # secrets (CLI)
  web/                     # Leptos web app (wasm32)
  test-vectors/            # generator and checker for docs/test-vectors/
docs/
  spec.md                  # this document
  test-vectors/            # JSON test vectors for every format in §5 and §6
xtask/                     # build helpers (web bundle, release packaging)
```

The server follows a ports-and-adapters (hexagonal) layout. Dependencies point inward only:
`server` → `server-http`, `store-*` → `server-app` → `core`. The application layer defines the ports as traits, and
the adapters implement them. Use cases are generic over the ports (static dispatch), so tests run them against
in-memory fakes without HTTP or a database.

### 15.2 Toolchain and dependencies

- Stable Rust, MSRV pinned in `rust-toolchain.toml` and `Cargo.toml` (`rust-version`).
- `#![forbid(unsafe_code)]` in `core`, `cli` and `web`; `server` allows `unsafe` only through dependencies.
- Planned dependencies: `axum`, `tokio`, `tower`, `tower-http`, `rusqlite` (bundled), `tokio-postgres`, `rustls`,
  `auth-chad` (accounts, passkeys, sessions, devices), `serde`,
  `serde_json`, `tracing`, `clap`, `ureq` (rustls with `aws-lc-rs`, for the hybrid key exchange of
  [§11](#11-cli)), `tokio-postgres-rustls` (with the same `aws-lc-rs` provider), `keyring`, `leptos`, `lettre` through authchad's mail crate (SMTP with rustls,
  `webpki-roots` and `ring` only, for [§14.8](#148-mail)), crypto crates from
  [§5.1](#51-primitives). Any new dependency needs a reason in the PR.
- `cargo-deny` checks licenses (permissive only: MIT, Apache-2.0, BSD, ISC, Zlib, Unicode, CC0, BSL-1.0, CDLA-Permissive-2.0), advisories and duplicate versions.

### 15.3 CI (GitHub Actions)

On every PR: `cargo fmt --check`, `cargo clippy -D warnings`, tests on Linux and macOS, the WASM build, `cargo deny`,
test vector check, and an end-to-end test (server + CLI + headless browser for the web app).

### 15.4 Releases

- Tagged `vX.Y.Z` (SemVer). Server and CLI share a version.
- Release artifacts: CLI binaries for `x86_64`/`aarch64` Linux (musl, static) and macOS (`x86_64` Windows planned);
  server binaries for `x86_64`/`aarch64` Linux (musl, static); one generic web bundle `secrets-web.tar.gz` without
  per-domain files; `SHA256SUMS`; signatures with GitHub artifact attestations
  (SLSA provenance).
- An install script and a Homebrew tap for the CLI.
- The protocol version (`1`) changes only for breaking protocol changes. A server supports the current and previous
  protocol version.

---

## 16. Conformance and testing

- **Test vectors** in `docs/test-vectors/` for: fingerprints, AAD encoding, identity envelopes, EK subkeys, name hashes and name encryption, EK wraps in both suites (with fixed
  HPKE ephemeral keys and X-Wing encapsulation randomness), the X-Wing seed, public key and binding, secret records (one of each type), log entries and chains (valid and each kind of invalid), DPoP proofs, JWT
  assertions, and `env` format escaping and merge cases. A compatible implementation passes all of them.
  `docs/test-vectors/official/` holds the official vectors that the HPKE and X-Wing use is checked against: the X-Wing
  KEM vectors of draft-connolly-cfrg-xwing-kem-11 and the HPKE vector of MLKEM768-X25519, HKDF-SHA256 and
  ChaCha20Poly1305 of draft-ietf-hpke-pq-05 (Appendix A.5), and the HPKE vector of DHKEM(X25519, HKDF-SHA256),
  HKDF-SHA256 and ChaCha20Poly1305 of RFC 9180 (Appendix A.2.1), each with its source URL
  ([§5.9](#59-hpke-profile)).
- **Property tests** (`proptest`) for the dotenv parser and writer (round trip) and for log validation.
- **Adversarial server tests:** a test harness that plays a malicious server (swaps keys, reorders or drops log
  entries, rolls back versions, swaps ciphertexts between names) and checks the CLI stops with exit code `6`.
- **Fuzzing** (`cargo-fuzz`) of every parser that reads untrusted input: dotenv, JSON bodies, log entries, DPoP
  proofs, WebAuthn payloads.
- **External review** of `secrets-core` before 1.0.

---

## 17. Milestones

| Milestone | Content | Done when |
|---|---|---|
| **M0 Spec** | This document, reviewed. | The maintainers approve it. |
| **M1 Core** | `secrets-core` with all formats, log validation, DPoP; test vectors. | Test vectors pass on native and WASM. |
| **M2 Server** | Storage (SQLite and PostgreSQL), OAuth device grant, JWT bearer, DPoP, projects, log, secrets, audit. WebAuthn signup and login. | API integration tests pass; both storage backends pass the conformance suite. |
| **M3 CLI** | login, init, ls/get/set/rm/history, import, export (all formats, merge), run, device enroll/export, approve, share, rotate. | End-to-end test: two users, one machine device, removal with rotation. |
| **M4 Web app** | Signup, login, recovery, projects, members, approvals, rotation, account. | Headless end-to-end test passes; CSP has no violations. |
| **M5 Admin** | Admin CLI (invite, users, disable/enable, activity), server invites in the web app, reset, quotas, metrics. | Manual test on a staging instance. |
| **M6 Release** | Release pipeline, install script, Homebrew tap, self-hosting guide with a sample deployment. | `v0.1.0` tagged; a staging instance runs from release artifacts with backups and a tested restore. |
