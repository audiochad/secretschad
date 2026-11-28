# Changelog

## Unreleased

### Breaking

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
