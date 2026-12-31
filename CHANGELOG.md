# Changelog

## Unreleased

**This repository started again on 2026-12-31 with new commit IDs.** 0.1.0-alpha.14 is its first release, and older releases
are gone. A workflow with `audiochad/secretschad@v0.1.0-alpha.13` or older must use `@v0.1.0-alpha.14`.

**authchad 0.17.0** (before: 0.8.2). The server moves authchad's tables from schema version 9 to 10 at its first start:
copy the database first, because an older server refuses version 10. Nobody has to log in again.

- A browser page or CLI that was idle for more than 15 minutes renews its session. The server's cleanup deleted the
  expired token that the renewal needs, so the person had to log in again.
- The notice that an address already has an account goes to the stored address, and not to the spelling of the request.
- The client sends a request, with its token and proof, only to the server's own origin.
- Passwords, email links, sign-in at other providers, tenants and machine approval without a passkey stay off.

**Security: nothing added at the same moment survives a replacement of the identity key** (spec §9.6). The replacement
ends the other passkeys, sessions and user devices of the account. A login, a new passkey or a device approval that ran
at the same time could stay. Now one of the two requests is refused with `409`. authchad 0.8.2 has
the same fix for the undo of a recovery. Update every server.

**An approval while the device polls** works. The device's poll and the person's approval change the same row of
authchad, so an approval at that moment could fail with `409 conflict` ("Someone else changed this"), or the login of
the device could fail. authchad 0.8.1 decides again after such a poll, and this server gives it the code that it needs
for that.

**Rename a device** (spec §10.2, §11.7). `secrets-chad device rename ID|NAME NEW_NAME` renames one of your user devices,
found by its ID or by its name when only one live device has it; the web app has **Rename** in **Account**, **Devices**,
with an inline field, Save and Cancel. `secrets-chad machine rename NAME|ID NEW_NAME` renames a machine of the project
for its owners. A name is not blank, has at most 64 characters and no control characters; the spaces around it go. A
rename changes nothing else and needs no rotation. The server uses authchad's new `PATCH {auth}/devices/{id}` for user
devices (the hook `commit_rename` refuses machines) and adds `PATCH /v1/projects/{p}/devices/{d}` for machines
(owners of the project that approved the machine). The account activity shows "Device renamed". CORS allows `PATCH`. The authchad crates are pinned to the
commit of the authchad pull request (`rev`) until its release.

**Web app on phones** (spec §7.4, §12.2). Copy buttons start the clipboard write in the click handler, so Safari and
mobile browsers allow it, with `document.execCommand("copy")` as the fallback; the button says "Copied" or
"Failed", and buttons whose label changes keep one width, so the row does not move. The clipboard is emptied after 30 seconds only where the browser allows that without a click or a prompt. The
login, signup and recovery pages are one framed card with the lock picture inside it (beside the form on a wide
screen, a band above it on a narrow one), without the tagline, so a phone shows the whole card without scrolling. The device approval page lists the device name as
its first fact. After the approval of a new user device it shows the fingerprint under the label "Account identity
fingerprint" and says that the terminal asks for it; after other approvals it says that the terminal finishes on its
own. The CLI asks for the "Account identity fingerprint from the browser".

**Every spelling of a host finds its login** (spec §11.1). The CLI saved and found a login under the host as written,
so `--host https://secrets.example.com` did not find a login made with `--host secrets.example.com`. It now uses the
host key (`secrets_client::api::host_key`): lower case, without `https://`, the default port and a trailing `/`.
`http://` on localhost stays its own host. A host with a path is refused with exit 2. Logins saved under another
spelling are found without a migration.

**Wraps that serve no one are deleted** (spec §9.4, decision 005 point 6). A removal ends the entitlement
(`log::entitled_slots`, moved from `secrets-client` into `secrets-core`). A change that removes a member (or a member
who leaves), ends a machine's grant or deletes an environment deletes, in the same transaction, every wrap whose slot
`(env, epoch, recipient)` the verified log no longer gives, of any suite, and every wrap of a deleted environment
(`Commit::dropped`, `policy::unentitled`). A member added again keeps only the wraps of its new membership. At each
start, in the background after the listener opens, the server deletes such wraps that an older server kept (`App::forget_past_wraps`):
it replays each verified log, commits on the log head that it read, and writes one line of counts to standard error.
**`secrets-server admin forget-past-wraps [--dry-run]`** prints the same counts; run the dry run before the first
start. It needs no key. SQLite keeps the old bytes in free pages and PostgreSQL in dead row versions until a vacuum.
New `ProjectStore::projects`. No store migration. `plan::rewrap_ready` takes the log entries and counts
only the slots that the log gives; the web app calls the new `Api::rewrap_ready`.

**End dates, not set by default** (spec §14.1). `[policy]` takes `x25519_requests_until`, `x25519_envelopes_until`
and `ed25519_verifier_until` (authchad's `Policy` and `Config` end dates) and `x25519_wraps_until`: from then on, the
server refuses a new `x25519` wrap to a key set with an X-Wing key with `400 x25519_ended` (decision 005 point 5). A
date is `YYYY-MM-DDTHH:MM:SSZ`. **`secrets-server admin suites [--json]`** prints counts only (device envelopes by
suite, recovery verifiers composite or Ed25519 only, wraps of current recipients by suite, re-wrappable `x25519`
wraps, key sets without an X-Wing key), so that an operator can see when a date is safe.

### Breaking

**authchad 0.5.0** (was 0.3.0): post-quantum device envelopes and recovery key verifiers (authchad decision 006).
authchad's tables move from version 7 to 9 at the first start (`device_requests.enc_suite`, `envelopes.suite` with
existing device envelopes marked `x25519`, `recovery_keys.mldsa` and `mldsa_added`). Nobody logs in again; existing
devices and recovery keys keep working. **Update the server before the CLI:** an older server refuses the `xwing`
device request of a new `secrets-chad login`.

- **User device envelopes with X-Wing.** A new user device sends the X-Wing key of its key set to authchad
  (`enc_suite=xwing`), and the approving browser seals the identity key to it. The approval checks that this key is
  the X-Wing key of the device's data, which its Ed25519 key signed, so the fingerprint covers it. A device opens an
  `xwing` or an `x25519` envelope with the key of its suite; `Session::envelope` names it.
- **No downgrade of a new device.** The fingerprint does not cover the suite, so the approver refuses `x25519` for
  a device whose data has a valid X-Wing binding, and a request again must send the stored X-Wing key when there is
  one. The server's hook applies the same rules. `secrets-chad login` refuses a first envelope that is not `xwing`
  (`Api::first_user_session`).
- **Identity pin on the device.** The device credential keeps the identity fingerprint that the person checked at
  login (`identity_fpr`, optional in `sdc1_`; `DeviceCredential::identity` and `pin`). Every session refuses an
  envelope with another identity key, which a server could seal itself. A stored credential from before gets the
  fingerprint of its next session (trust on first use); one in `SECRETS_DEVICE` without it is not checked until the
  device logs in again. Machines have no envelope, so the rule does not apply to them.
- **`secrets-chad device upgrade`** moves a device with an `x25519` envelope (authchad's `request_device_again`):
  the person approves it again in the web app, which shows authchad's fingerprint over the device key and the X-Wing
  key (the stored data of an older device has no X-Wing key). The device keeps its ID and credential, and the command
  checks that the new envelope holds the same identity key. `secrets-chad whoami` tells an old device to move.
  `secrets-client`: `Api::begin_move`, `PendingLogin::fingerprint` is a `String`, `DeviceRequest::again`, and
  `approve_user_device` no longer takes the public keys.
- **Composite recovery verifier** (ML-DSA-65 and Ed25519). The signup, a new recovery key (`PUT {auth}/recovery/key`
  with `verifier_mldsa`) and an identity replacement (`recovery_verifier_mldsa`) send it; a recovery sends the ML-DSA
  part and upgrades an old verifier in the same commit. For an old verifier (`key_composite` false in `GET
  {auth}/recovery`), the web app says so at login and the account page asks the person to type the key once
  (`Api::upgrade_recovery_key`, authchad's `recovery/key/upgrade/*`). The identity replacement follows authchad's rule:
  a composite verifier is never replaced by one of Ed25519 only.
- **Hybrid post-quantum TLS for mail:** authchad's SMTP sender uses rustls with `aws-lc-rs` and offers X25519MLKEM768
  first.
- Test vectors: `identity_to_device_xwing` in `envelopes.json`; the `x25519` vector is unchanged.
- Also in authchad 0.4.0: the TypeScript client, `seal_data`, the Loco task `after_restore`; nothing that this
  repository uses changed.

**Environment keys are sealed with X-Wing** ([decision 005](docs/decisions/005-xwing-wraps.md)). Every key pair has an
X-Wing key (ML-KEM-768 and X25519), derived from its secret and signed by its Ed25519 key. New identities and new
devices publish it (`xwing` in public keys and device data), and every wrap to such a key uses suite `xwing` (1,168
bytes). Wraps name their suite (`suite`, `x25519` when absent); existing wraps and keys keep working. The store moves to
version 103 (`public_keys.xwing`, `wraps.suite`). **Update every client before the server:** a client from before this
change cannot open an `xwing` wrap and fails closed. `hpke` is pinned to `=0.15.2` with its `mlkem` feature. A
client publishes the X-Wing key of an existing identity or machine with the new `PUT /v1/me/keys` at the start of a
session (every CLI command, the sidecar, the web sign-in) and when it loads a project, if the server has none
(`xwing` in `GET /v1/me` and `GET /v1/me/keys`). Clients pin each X-Wing key they see (`pins.json` gains `xwing`) and refuse that key set later without it, so a
server cannot force an `x25519` wrap to it; an approver refuses a machine device request without an X-Wing key.

**Earlier epochs move to X-Wing** (`secrets-chad rewrap`, spec §9.8). An owner seals the keys of earlier epochs
again with `xwing` for each member and machine with an X-Wing key, and the server replaces their `x25519` wraps in one
transaction. New routes `GET` and `POST /v1/projects/{p}/rewraps`, a `rewrap` audit row per environment,
`ProjectStore::wrap_slots`, `Commit::replaced`, `plan::rewrap` and `plan::entitled_slots`. The client checks every
listed slot against the log, so a server cannot make an owner give a key from before a recipient joined. No store
migration.

**Re-wrap in the web app.** A project page shows its owners how many key wraps of earlier epochs they can move to
X-Wing now, with a button that runs the steps of `secrets-chad rewrap`: the same plan and checks, requests in chunks,
and a new plan after a `409` or `412` (at most two times). The page shows the progress and how many wraps it
replaced and how many stay `x25519`. Other members see nothing. `secrets-chad rewrap` also plans again after a `409`,
a `412` or a `400 wraps_mismatch` (another owner replaced a wrap first). If the list of wraps fails, the page shows no
notice; after a failure of the re-wrap, it says so and counts what is left. `secrets-client`: `Api::rewraps` (the listed slots), `Api::rewrap_reporting` (`rewrap_in_chunks` with a
count after each request), `Api::rewrap_retrying` (the send and the new plans, shared by the CLI and the web app,
`REWRAP_RETRIES`, `Rewrapped`) and `plan::rewrap_ready`.

**Fixed: a `secrets-deploy` test failed in `cargo test --workspace`.** `secrets-chad` turns on the `preserve_order`
feature of `serde_json`, and Cargo unifies features across one build, so the order of the keys in `config.json` and
`.well-known/secrets-server` depended on which crates were in the build. Structs now write these files, with one key
order in every build: `config.json` keeps the sorted order (the fields of `WebBrand` are now in the order of their
names), and `.well-known/secrets-server` has the order of `Discovery`. So the key order of the discovery document
changed for some builds (those without the CLI, such as `cargo build -p secrets-server`); it parses to the same
content.

**An approval again sends its own notice.** A user device approved again (`secrets-chad device upgrade`) gets the mail
"Device approved again" (`Mail::DeviceKey`, `secrets.device_key`): the device holds the identity key under a new
encryption key now. It no longer gets the new-device mail. Both use the `device` notice setting.

**Hybrid post-quantum TLS to PostgreSQL.** The PostgreSQL store uses rustls with `aws-lc-rs` and the group order of the
CLI (X25519MLKEM768, X25519, P-256, P-384); `tokio-postgres-rustls` no longer enables `ring`.

**Official X-Wing and HPKE-PQ vectors.** `docs/test-vectors/official/xwing-hpke-pq.json` holds the X-Wing KEM vectors
of draft-connolly-cfrg-xwing-kem-11 and the HPKE vector of MLKEM768-X25519, HKDF-SHA256, ChaCha20Poly1305
(draft-ietf-hpke-pq-05, A.5). `secrets-core` checks its X-Wing keys and its `hpke` configuration against them.

**HPKE conformance on official vectors.** The tests run our own `seal_with` and `open_with` (now with an `aad`
parameter; the public functions give an empty AAD, so the API and the wire do not change) on encryption 0 of the
HPKE-PQ vector (A.5) and of the RFC 9180 vector of the `x25519` suite (A.2.1, new file
`docs/test-vectors/official/rfc9180-x25519.json`). `enc`, ciphertext and tag equal the vectors byte for byte. Spec
§5.9 gives the HPKE profile; decision 005 says how to follow the drafts to their RFCs. New tests pin the bytes of
`wrap_env_key` in both suites with a hand-written `info`, and check that `open_xwing` refuses a wrap with a low-order
X25519 part that plain X-Wing opens.

**User device envelopes are authchad's.** The approving client seals the identity key to a user device with
authchad's device envelope (HPKE, authchad spec 12), and authchad stores it, returns it in each token answer, and
deletes it when the device is revoked. secretschad's own `device_envelopes` table, `seal_identity_to_device`,
`open_identity_on_device` and the `envelope` of `GET /v1/me/keys` are gone. A user device request sends its X25519
key twice: in its data, as before, and to authchad (`enc_key`); an approval refuses two different keys. The store moves
to version 102 and drops the old table: **user devices approved before must log in again** (`secrets-chad logout`, then
`secrets-chad login`; see [Operation](docs/wiki/operation.md#user-devices-from-before-store-version-102)). Machines are
not affected. An older `secrets-chad` cannot open its identity key with this server: update it first.

- authchad is pinned to the head of authchad's PR for device sealing (`rev`), with its `e2ee` feature, until that
  commit is tagged.
- A new notice, `passkey`: authchad queues it when a passkey is added or removed, to the profile's address
  (`notices` default: all five).

The address change, open signup, account deletion and account export moved to the built-in routes of authchad's
account API, below `auth_path` (default `/v1/auth`). The old routes are gone:

| Old route | New route |
|---|---|
| `POST /v1/me/email/start` `{email}` | `POST /v1/auth/me/identifier/start` `{address}` |
| `POST /v1/me/email` `{state, code}` | `POST /v1/auth/me/identifier` `{state, code}` |
| `POST /v1/signup/code/start` `{email}` | `POST /v1/auth/signup/code/start` `{address}` |
| `POST /v1/signup/code` `{state, code}` | `POST /v1/auth/signup/code` `{state, code}` |
| `POST /v1/me/delete` `{confirm, projects}` | `POST /v1/auth/me/delete` `{confirm, app: {projects}}` |
| Several reads of the account API | `GET /v1/auth/me/export` |

`GET /v1/me/delete` and `GET /v1/signup` stay. An older `secrets-chad` or web bundle cannot change the address, sign up
with a code, delete the account or export it until it is updated. Everything else works with it.

- Without `[mail]`, the address change routes answer `404 not_found` (before: `409 mail_off`).
- The account export has the format `secretschad-account-export/2`. `devices` lists the machines that the account
  approved too (`machine: true`), and `events` have `time`, `action`, `target` and `ip`.
- With `client_ip_header` set, authchad reads the header too. Every request without a session (login, signup, recovery,
  device authorization, token requests) that lacks it gets `400 client_ip_missing`. Before, only a signup code start
  was refused, and the account API counted such requests under the address of the proxy. Check that the proxy sets the
  header before you update: Cloudflare sets `CF-Connecting-IP`, and the edge Worker passes it on.
