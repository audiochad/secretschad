# Flows

> **Summary:** what each flow sends, who can read each item, and what the server checks: requests, signup, open signup, login, devices, machines in CI, projects, members, secrets, removal, revocation, recovery, account deletion and export.\
> **Key terms:** DPoP, envelope, device grant, user code, wrap, record, rotation, rotation required, recovery hold, integrity error, signup code, leave.\
> **Related:** [Data](data.md) · [Concepts](concepts.md) · [Spec §7](../spec.md#7-identity-and-authentication) · [Spec §9](../spec.md#9-key-lifecycle)

Every request carries an access token and a DPoP proof made with the client's private key, and authchad checks both
before a route runs. Account flows (signup, login, device approval, recovery) are authchad's routes at `/v1/auth`,
with this application's rules in its hooks. Project flows send signed log entries, wraps and records that the client
built; the server validates them and stores them in one transaction. Clients verify everything they read before they
use it, and stop with an integrity error if a check fails.

Each flow below lists what travels. **Readable** items the server can read. **Sealed** items pass through the server,
which cannot open them. **Local** items never leave the client.

## Every request

```mermaid
sequenceDiagram
    participant C as Client
    participant A as authchad layer
    participant R as Route
    participant DB as Database
    C->>A: access token + DPoP proof (method, URL, time, server nonce, token hash)
    A->>DB: token hash, device not revoked, user not disabled, proof not reused
    alt valid
        A->>R: Caller (user or device, address)
        R->>DB: role in the project (from the verified log)
        R-->>C: answer, with a fresh DPoP-Nonce
    else invalid
        A-->>C: 401 with {"error": code}
    end
```

- The access token is 32 random bytes, valid 15 minutes; the server stores its hash. It is useless without the private
  key that signs the proofs.
- There are no refresh tokens. A device signs a JWT assertion with its device key to get a new token (RFC 7523).
- A project the caller cannot see answers `404`, so its existence does not leak.

## Signup

An instance admin creates a server invite for one email address; the server keeps only its hash, shows the link once,
and mails it to the address when it sends mail. The account gets that address. The new user creates every key in their
own browser.

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as Server
    B->>S: signup/start (invite token, display name)
    Note over S: the identifier is the invite's address
    S-->>B: challenge (5 minutes)
    Note over B,S: browser creates passkey, identity key, recovery key
    B->>S: signup/finish: public keys, recovery verifier, two envelopes
    S->>S: commit_signup: one transaction
    S-->>B: session
```

| Item | Readable | Sealed | Local |
|---|---|---|---|
| Invite token | As a hash | | |
| Email address, display name, public keys | Yes | | |
| Identity private key | | In two envelopes | In the browser |
| PRF output of the passkey, recovery key | | | Yes |

### Open signup

With `[signup] mode = "open"` and `[mail]`, a person without an invite proves an address with a mailed code. The code
gives an invite for that address, valid 30 minutes, and the signup above continues with it. The code logs no one in.
authchad's routes run the flow (`Auth::with_open_signup`); the server gives them its limits and domain lists, and the
data of the invite through the hook `open_invite_data`.

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as Server
    participant M as Mailbox
    B->>S: POST {auth}/signup/code/start (address)
    S->>S: limits per client address, per server and per address, and the domain lists
    S->>M: signup code, or "an account exists" without a code
    S-->>B: state (MAC, 10 minutes): the same for both mails
    B->>S: POST {auth}/signup/code (state, code)
    S->>S: one commit: state used, invite for the address (30 minutes)
    S-->>B: invite token
    B->>S: signup/start (invite token, display name)
```

- The answer to `{auth}/signup/code/start` is the same for an address with an account. That address gets a mail that says so
  and holds no code; every code for its state is wrong.
- A state works once, and a wrong code uses it up. The limits per address are those of an address change.
- The invite of an open signup never gives the admin flag, and the admin's invite list leaves it out.

## Login in the browser

One passkey prompt signs the challenge and returns the PRF output that opens the identity key.

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as Server
    S-->>B: challenge
    Note over B,S: passkey signs, gives PRF output
    B->>S: assertion + proof of the session key
    S-->>B: access token bound to the session key, identity key sealed by this passkey
    Note over B,S: browser opens the identity key
```

The browser keeps the identity key, the session key and the token in IndexedDB, encrypted with a non-extractable
WebCrypto key, until logout: at most 1 hour idle and 12 hours in total.

## Device login (user device)

`secrets-chad login`. The laptop can then do what its user can.

```mermaid
sequenceDiagram
    participant D as CLI
    participant S as Server
    participant B as Person's browser
    Note over D,S: CLI creates device keys (file, 0600)
    D->>S: device_authorization (name, public keys, client info, DPoP proof)
    S-->>D: user code, device code
    D->>B: link + user code + device fingerprint
    B->>S: approve after a fresh passkey prompt, with the identity key sealed to the device
    D->>S: token (device code, DPoP proof)
    S-->>D: access token, sealed identity key
    Note over D,B: person types the identity fingerprint
```

- The approval page shows the device name, device fingerprint, requested scope, IP address and client. The person
  compares the device fingerprint with the terminal.
- After the approval, the page shows the account identity fingerprint, under that label, and the terminal asks for it.
  It differs from the device fingerprint. After the approval of a machine or of a device approved again, the page
  shows no fingerprint: the terminal finishes on its own.
- The device sends its X-Wing key to authchad (`enc_suite=xwing`), and the browser seals the identity key to it: the
  envelope stays closed to a future quantum computer. The fingerprint covers the X-Wing key through its binding.
- The sealed identity key is not authenticated, so the CLI makes the person type the identity fingerprint from the
  browser before it stores anything. No flag skips this.
- The fingerprint does not cover the suite. So the browser refuses `x25519` for a device whose data has an X-Wing key,
  and the CLI refuses a first envelope that is not `xwing`.
- The device credential keeps the identity fingerprint that the person typed (`identity_fpr`). Every later session
  refuses an envelope with another identity key: the server could seal one of its own. A stored credential from
  before gets the fingerprint of its next session.

### Move a device to X-Wing

A user device approved before authchad 0.5.0 keeps its identity key in an `x25519` envelope. It still works, and
`secrets-chad whoami` says to move it. `secrets-chad device upgrade` asks to be approved again
(`request_device_again`, with the device's own ID and DPoP key):

```mermaid
sequenceDiagram
    participant D as CLI (old device)
    participant S as Server
    participant B as Person's browser
    D->>S: device_authorization (device_id, X-Wing key, enc_suite=xwing, DPoP proof)
    S-->>D: user code, device code
    D->>B: link + user code + fingerprint over device key and X-Wing key
    B->>S: approve again: identity key sealed to the X-Wing key
    Note over S: one commit replaces the x25519 envelope
    D->>S: token (device code, DPoP proof)
    S-->>D: access token, xwing envelope
    Note over D: checks that it holds the same identity key
```

- authchad keeps the stored name and data of the device, which can be from before X-Wing keys. So the page shows
  authchad's fingerprint over the device key and the X-Wing key, and the CLI shows the same.
- The device keeps its ID, its key and its credential file; nothing changes in the projects.

## Machine device

`secrets-chad machine create NAME`. The machine can open the chosen environments and nothing else.

1. The CLI creates device keys and requests approval, with environments (`env:<project>/<env>:read`) or without
   (`machine`).
2. An owner opens the link, chooses the project, environments and access if the request names none, and approves after
   a fresh passkey prompt.
3. The owner's browser signs one `device_grant` entry per environment and wraps each current environment key to the
   machine. The server stores the entries, the wraps, the device and the approval in one transaction.
4. The machine collects its token and wraps. It receives no identity key.

### A machine in a GitHub Actions job

```mermaid
sequenceDiagram
    participant L as Your laptop
    participant G as GitHub
    participant R as Runner
    participant S as Server
    L->>S: machine create deploy -e shop/prod --github
    Note over L,S: you approve in the browser
    L->>G: gh secret set SECRETS_DEVICE (credential on stdin, no file)
    G->>R: SECRETS_DEVICE for the deploy step
    R->>S: JWT assertion signed with the device key
    S-->>R: token, shop/prod key sealed to the machine, encrypted records
    Note over R,S: runner decrypts, starts deploy.sh
```

An owner ends it with `secrets-chad machine revoke deploy` or on the Machines page. The environment rotates, and the
next job fails.

## Create a project

The creator's client generates the `genesis`, `env_create` and `rotate` entries and environment key epoch 1, and wraps
the key to the creator. The project ID is a hash of the creator's user ID, identity fingerprint and a random nonce, so
the server cannot invent a log for an ID that a client got from a trusted source.

## Add a member

The person needs an account on the server first. An owner adds the account by its exact email address.

```mermaid
sequenceDiagram
    participant A as Owner A
    participant S as Server
    participant B as User B
    A->>S: GET /v1/users/{email}
    S-->>A: B's public keys, display name, address and fingerprint
    Note over A,B: A and B compare the fingerprint by another channel
    A->>S: signed member_add (B, fingerprint, role) + every current key wrapped to B
    S-->>B: with mail: "you were added to the project" notice
    B->>S: on the next visit: log, wraps, records
    Note over S,B: B verifies the log and every record
```

The first fingerprint comparison is the only protection against a server that substitutes B's key. Clients pin the
fingerprint and warn when it changes. B can read versions from the current epoch on; history from before B joined stays
unreadable to B.

## Write and read a secret

1. The writer's client checks the value against its type (`string`, `list` or `json`), derives the subkeys of the
   current epoch, encrypts the name and the value (the type selects the domain of the value AAD), and signs the record
   with the log head it verified.
2. The server checks the signature, the writer's role, the version (latest + 1) and the name lookup hash, and writes an
   audit row.
3. A reader's client checks the signature, the writer's role at `log_seq`, the chain hash and the version, then
   decrypts, compares the name lookup hash, and gets the type from the AAD domain that opens the value.

```rust
use secrets_core::keys::PublicKeys;
use secrets_core::log::{replay, Head, SignedEntry};

fn verified_head(entries: &[SignedEntry], keys: &[PublicKeys], cached: Option<&Head>) -> Result<Head, secrets_core::Error> {
    let state = replay(entries, keys)?; // every signature, role and rule from genesis
    if let Some(head) = cached {
        state.check_checkpoint(head)?; // the log still contains what this client saw before
    }
    Ok(state.head())
}
```

## Remove a member

Owner A removes B. Everything is one request.

```mermaid
flowchart LR
    A["A's client: new key per environment,<br/>re-encrypt every latest record"] --> M["A chooses machines to end<br/>(those B approved are preselected)"]
    M --> E["Signed member_remove with rotations<br/>+ rotate entries + new wraps + records"]
    E --> S[["Server: one transaction"]]
    S --> G["B sees 404 for the project"]
```

The client lists the secrets B could read, so A can change them at their source (for example, roll an API key at the
provider). Encryption cannot take back what B already read.

| After the removal | Result |
|---|---|
| B's browser and CLI | The project answers `404`. B's identity key opens no new wrap |
| B's other projects | No change |
| Secrets B wrote | Stay valid |
| Machines B approved as an owner | Preselected, so they end in the same request; A can keep some |
| Machines A approved that B operates | Keep working unless A ends them in the removal |
| Values B copied | B still has them; change them at the source |
| Old environment keys B kept | Open only old ciphertext, which B would also need to obtain |
| B leaves without an owner | Writes stop until an owner rotates; machines keep working, and the Machines page marks those B approved |

## Revoke a device

| Case | What happens |
|---|---|
| A user revokes a user device | The server ends its tokens, deletes its identity envelope (authchad's), and marks every environment of the user's projects `rotation_required`. Reads continue; writes wait for an owner's rotation |
| An owner revokes a machine | One request removes the grant and rotates that environment |
| A member is removed, a grant ends, or an environment is deleted | The same transaction deletes every wrap that the log no longer gives, of any suite: a removal ends the entitlement |
| A laptop is stolen | It held the identity key, so the user also replaces the identity key with a passkey. This re-keys every project log and ends all other passkeys, sessions and user devices |

## Re-wrap earlier epochs

A rotation seals only the new epoch, so wraps of earlier epochs keep their suite. Owner A replaces the `x25519` wraps
of earlier epochs with `xwing` wraps for each recipient that has an X-Wing key (`secrets-chad rewrap`, or the button on
the project page of the web app, spec §9.8). Both run `plan_rewrap` and `rewrap_retrying` of `secrets-client`, which plans again after a `409`, a `412` or a `400 wraps_mismatch`.

```mermaid
flowchart LR
    L["GET rewraps: x25519 slots<br/>of current recipients"] --> C["A's client: each slot must be<br/>one the verified log gives"]
    C --> W["Seal the epoch key again, xwing,<br/>to the pinned X-Wing key"]
    W --> S[["Server: one transaction<br/>replaces each x25519 wrap"]]
```

| Check | Where | Result |
|---|---|---|
| A slot the log does not give (an epoch before the recipient joined, or of an earlier membership) | Client | Integrity error: the server cannot make A give out history |
| A recipient without an X-Wing key, or an epoch A does not hold | Client | The slot stays `x25519`; the client counts it |
| Not an owner, no wrap of that epoch | Server | `403 forbidden` |
| Not `xwing`, a slot not listed or given twice, no X-Wing key on the server | Server | `400 wraps_mismatch` |
| The wrap is no longer `x25519` | Server | `409 conflict`, nothing stored |

## Recover an account

When all passkeys are lost and the recovery key is not:

1. The browser asks by email address. The server returns a challenge and the recovery envelope; for an unknown
   address it returns a decoy of the same shape.
2. The browser opens the envelope with the recovery key, signs the challenge with both signers of the recovery key
   (ML-DSA-65 and Ed25519), and registers a new passkey with its own envelope. A verifier of Ed25519 only becomes the
   composite in the same commit.
3. The account is on hold for 72 hours: an older passkey can undo the recovery, and the identity key cannot be replaced.

Recovery by email or by an owner is refused, because it cannot restore the identity key. With mail, the account's
address gets a "recovery key used" notice.

A signup and a new recovery key send the composite verifier. For an account from before (`key_composite` false), the
web app says so at login, and the account page asks the person to type the recovery key once: a fresh passkey use,
then `recovery/key/upgrade/start` and `/finish` with both signatures. The key stays the same.

## Email addresses

An address identifies an account and is where the server sends notices. It never logs anyone in and never recovers an
account ([decision 004](../decisions/004-email-identity.md)).

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as Server
    participant O as Outbox worker
    participant M as New mailbox
    B->>S: POST {auth}/me/identifier/start (new address)
    S->>S: one commit: outbox entry with the code, event email_code
    S-->>B: state (MAC, 10 minutes)
    O->>M: mail with the six-digit code
    B->>S: POST {auth}/me/identifier (state, code)
    S->>S: hook commit_identifier, one commit: state used, identifier = lookup key, profile address, event email_change
```

- The display form keeps the local part as written and lower-cases the domain; the lookup key is all lower case.
  Lookups and uniqueness use the key.
- A state works once: a wrong code uses it up. Two codes per minute per account and per address, 10 a day per account
  and per address, and none for a day for an address after 5 wrong codes.
- Addresses are ASCII only; an internationalized domain is given as `xn--…`.
- authchad's routes run the change (`Auth::with_email_identity`). The hook `commit_identifier` adds the display form to
  the profile in the same commit.
- Without `[mail]`, the routes answer `404`, and the account page says that an admin sets the address: `secrets-server
  admin set-email`.
- An account from before addresses keeps its handle as identifier until it gets an address. It logs in and uses its
  projects, but nobody can add it as a member, and the account page asks it for an address.
- Notices go through the outbox of the account API in the commit of the change: a new device or machine approved, a
  device approved again (a new encryption key), the recovery key used, the account disabled, added to a project.

## Delete an account

A person deletes their own account on the account page. The browser reads `GET /v1/me/delete`: the projects that the
account leaves, and the projects where it is the only owner. Those block the deletion until another member is an owner.

1. The person types their address. The browser signs a `member_remove` of itself for every project (a leave, without
   rotations) and sends the address and, in the `app` field, the leaves to authchad's `POST {auth}/me/delete`.
2. authchad needs a passkey used in the last 15 minutes (otherwise the browser runs a step-up and sends again) and the
   typed address. It decides its own writes and calls the hook `commit_delete`.
3. The hook refuses an account without an address, the only owner of a project (`409 sole_owner`), the last enabled
   admin (`409 last_admin`), and leaves that are not exactly one per project.
4. In one transaction, the server appends each leave, which marks every live environment of the project for rotation,
   and deletes the account, its sessions, tokens, user devices, passkeys, recovery key, envelopes, events, open invites
   and profile. One `account_delete` event stays, with no address or IP address. The address is free again.

`secrets-chad account delete` makes the same checks and sends the person to the account page: a device has no passkey.
The last enabled admin cannot delete their account.

## Delete a project

An owner types the project's name in its settings and confirms with a passkey used in the last 15 minutes. `DELETE
/v1/projects/{p}` carries the name; the server deletes the log (with its machine grants), wraps, records, access rows,
rotation marks, audit rows and the pending device requests for the project, in one transaction that checks the log head
it read. Members and machines stop seeing the project. `secrets-chad project delete NAME` checks and sends the owner to
the settings page.
`secrets-chad account export --out FILE` and **Download my data** write the account's data as JSON, without keys or
secret values. They read authchad's `GET {auth}/me/export` (devices, passkeys, events, and the profile from the hook
`export_data`) and add the projects from the verified logs.

## Known gaps

None of these lets the server read a secret.

- The removal dialog in the web app asks "Remove and rotate?" and does not yet list the values to change at their
  source, which the spec requires.
- The invite token is in the query string (`?invite=`), so the web host can see it in a request log.
- An instance admin cannot yet start a reset; it is in the spec.
- A user device approved before authchad 0.5.0 keeps an `x25519` envelope until the person moves it
  (`secrets-chad device upgrade`). The end dates of `x25519` device requests and envelopes are settings that are not
  set by default (`[policy] x25519_requests_until`, `x25519_envelopes_until`; [Operation](operation.md#end-dates)).
- A recovery key verifier of Ed25519 only stays until the person types the key once, or until
  `[policy] ed25519_verifier_until`, which is not set by default.
- Wraps of past epochs stay `x25519` until an owner runs `secrets-chad rewrap`, and so do wraps to a key set until its
  client starts a session with this version and publishes its X-Wing key. `[policy] x25519_wraps_until` (not set by
  default) refuses new `x25519` wraps to a key set with an X-Wing key. A client accepts a key set without an X-Wing key
  at first contact ([decision 005](../decisions/005-xwing-wraps.md)).

## Where the details are

- Authentication, DPoP and device approval: [spec §7](../spec.md#7-identity-and-authentication).
- Members, removal, rotation and account reset: [spec §9](../spec.md#9-key-lifecycle).
- Every route and code: [spec §10](../spec.md#10-http-api).
- authchad's account flows: authchad's [flows page](https://github.com/audiochad/auth-chad/blob/main/docs/wiki/flows.md).
  The emailed codes (a new address, open signup), account deletion and the disable of `admin disable` are authchad's
  flows; this application adds its mails, its batch (profile, project leaves, rotation marks) and its
  refusals (last admin, only owner).
