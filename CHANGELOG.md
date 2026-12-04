# Changelog

## Unreleased

### Breaking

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
