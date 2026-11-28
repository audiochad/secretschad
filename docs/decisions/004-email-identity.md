# 004 Email identity

> **Summary:** why an email address identifies an account, why it never logs anyone in, how an address is proved, what the server mails, and how open signup, account deletion and export work.\
> **Key terms:** address, lookup key, invite for an address, code, `[mail]`, notice, outbox, open signup, signup code, account deletion, account export.\
> **Related:** [Concepts](../wiki/concepts.md) · [Flows](../wiki/flows.md#email-addresses) · [Operation](../wiki/operation.md#mail) · [Spec §7.7](../spec.md#77-email-addresses) · [Spec §14.8](../spec.md#148-mail) · [001](001-accounts-on-auth-chad.md)

**Date:** 2026-11-27. **State:** in force. It replaces the handles of [001](001-accounts-on-auth-chad.md).

## Decided

- **The address identifies an account.** It replaces the handle. A display name stays, for showing people. An owner
  adds a member by the exact address (`secrets-chad share alice@example.com --role writer`, or "Add member" in the web
  app), and still compares the fingerprint.
- **The address is a contact and a lookup key only.** It is never a login factor and never a recovery path: no magic
  links, no recovery by email. Login stays a passkey; recovery stays the recovery key.
- **One form for matching, one for display.** The server trims an address and lower-cases its domain: that is the
  display form, kept as written in the profile. The lookup key is the whole display form in lower case: lookups and
  uniqueness ignore case, also in the local part. Mail goes to the display form.
- **Strict, simple validation:** ASCII only (an internationalized domain in its `xn--` form, because Unicode case
  folding maps some characters to ASCII ones, such as the Kelvin sign to `k`), one `@`, a local part of 1 to 64 bytes, a domain with a dot and no empty or
  hyphen-edged label, at most 254 bytes, no space, control or quoting character.
- **Proof of an address.**
  - By default, signup is by invite only. An admin creates an invite **for one address** (`secrets-server admin invite
    alice@example.com [--admin]`, or the web invite card). The account from that invite gets that address: the admin
    vouches for it. With `[mail]`, the server mails the link to the address; without it, the admin sends the link.
  - A person changes their own address on the account page: the server mails a six-digit code to the new address
    (needs `[mail]`). The code proves the address and logs no one in. An address of another account gets the same
    answer, and its owner gets a notice that someone tried to use it, without a code. It works once, for 10 minutes; a wrong code uses
    it up. It is derived from the server's key and a random challenge, and kept only in the outbox entry of its mail
    until that mail is sent, then removed. Two codes per minute per account and per address; 10 per account and 10
    per address in 24 hours; after 5 wrong codes for an address in 24 hours, none for that address for 24 hours.
  - Without `[mail]`, only the host changes an address: `secrets-server admin set-email <current> <new>`.
- **Lookups** are exact, by the lookup key, 30 per minute and 50 per day per account (`[signup] lookups_per_day`), with
  no listing and no prefix search. This is the one place that says whether an address has an account: adding a member
  needs it. An account can test that many addresses a day; with open signup, accounts are cheap, so the signup limits
  per client bound how many accounts one client makes. Every other route answers the same either way. Members
  of a project see each other's address; others see only what they typed.
- **`[mail]`** in `server.toml` is optional; without it, nothing is ever sent. SMTP with TLS only (implicit TLS or
  STARTTLS; plaintext is refused), a password file instead of an inline password, a `from` mailbox, an optional
  `reply_to`, and `notices` to turn notices off one by one. The client is the `lettre` crate with SMTP, rustls,
  `webpki-roots` and `ring` only: no native TLS, no sendmail, no file transport.
- **Mail goes through the outbox of auth-chad.** A mail is an outbox entry in the commit of the change it tells about;
  the worker of the account API sends it, retries a failed send after a minute, five times at most, and removes a sent
  entry. A whole send ends after 40 seconds, below the lease of one minute, so a mail is not sent twice. An invite
  link or a code is in the outbox only until its mail is sent; until then a reader of the database could use an unsent
  invite link, as with auth-chad's recovery links.
- **What is mailed:** the server invite (the only link), the email change code, the signup code or the "account
  exists" mail of an open signup, and security notices to the account's
  address: a new device or machine approved, the recovery key used, the account disabled by the host, added to a
  project (by whom, the project's name and role). `admin mail-test` sends one test mail at once. A mail never holds a
  secret value, a login link or a recovery link.
- **Templates** are files in `crates/server-app/mail/`, filled by a small pure function: placeholders, HTML escaping,
  one pass. Each mail has a plain-text part and an HTML part with inline styles and a table layout: the secretschad
  wordmark as text with the blue dot, the cream card with a hard black border and an offset shadow, a monospace font
  stack, the server's host, the time, "Not you?" advice and a footer that names the server. No image, no remote asset,
  no tracking, and no link except the invite link and the server's origin. The brand values are one `Brand` struct
  with the secretschad defaults.

## Accounts from before addresses

The handle of an old account stays in the account's identifier until it gets an address. Such an account logs in and
uses its projects, and can be found for a recovery with its handle, but nobody can add it as a member. The account
page asks it for an address (by code, with `[mail]`); the host gives one with `admin set-email <handle> <email>`. That
replaces the handle in the identifier: there is no separate handle column to remove. `admin users` shows the old
accounts as `@handle (no email)`. Once every account has an address, the handle paths (`by_name` for a word without
`@`, and `valid_handle`) are removed in a later release; that release refuses to start while an account still has no
address. Invites from before addresses name no address; a signup with one is refused at `signup/start`, before the
passkey step ("This invite is from before email addresses. Ask an admin for a new invite.").

## Why

- People know each other's email addresses, not handles chosen on one server. An exact address is what an owner
  already has when they want to share a project.
- An address is a weak secret holder: whoever controls the mailbox would control the account. secretschad's keys are
  end-to-end encrypted, so a mailbox must never open an account or its keys.
- An admin who invites a person already knows their address; vouching for it at invite time proves it without a code.

## Refused

| Refused | Reason |
|---|---|
| Login or recovery by email | A mailbox would open the keys; spec §6.6 |
| Fuzzy or prefix lookups, a directory | They would list the accounts of a server |
| A template engine crate | A pure placeholder function with escaping is enough and has no dependency |
| Remote images, a logo image, tracking pixels | Mail clients block them; they leak when a mail is read |
| Plaintext SMTP | It sends the password and the codes in the clear |

## Open signup (built)

Open signup is built, without the bot check. `[signup] mode = "open"` in `server.toml` turns it on; the default is
`"invite"`. The mode is a key of `[signup]`, because a TOML file cannot hold both a key `signup` and a table
`[signup]`.

- It requires `[mail]`: the server refuses to start with `mode = "open"` and no `[mail]`. A signup starts with an
  address, and the server mails a six-digit code to it. The code works as for an address change: single use, 10
  minutes, a wrong code uses it up, and the limits per address are shared with address changes.
- The code proves the address and logs no one in. It gives the token of a server invite for that address, valid 30
  minutes, without the admin flag. The person creates the passkey with that invite, through the same signup of the
  account API as every invite. The account API stays invite-only, and the account gets the proved address.
- An address that has an account gets the same answer, and a mail that says an account exists and how to log in. That
  mail has no code, so every code for it is wrong. The answer tells nobody whether an address has an account.
- Invites keep working in open mode.
- Rate limits: `[signup] per_ip_per_hour` (default 5, an IPv6 client counted by its /64), `per_hour` (default 100) and
  `per_domain_per_hour` (default 20), counted in the limits table of the account API, besides the code limits per
  address. A `+tag` counts as the address for these limits. With `client_ip_header` set, a start without the header is
  refused (`400 client_ip_missing`).
- Targeted blocking: wrong codes and the daily count of an address are per address and client bucket (10 codes, 5 wrong
  codes), with a hard cap of 30 codes a day for the address. A client with many buckets can still use up those 30 and
  delay a signup or an address change by a day. It learns nothing and opens nothing.
- Reserved domains: `[signup] blocked_domains` refuses addresses of these domains, and `allowed_domains`, if set, takes
  only addresses of its domains (for a company's own server). The lists hold exact lower-case domains. There is no
  built-in list of reserved local parts.
- Self-service deletion: on the account page, after a fresh passkey check and the typed address. The deletion signs a
  leave of every project and is refused while the account is the only owner of a project; the refusal names those
  projects; the person deletes them (owners delete a project in its settings) or adds another owner. The last enabled
  admin cannot delete their account. It frees the address. `secrets-chad account delete` checks the same and sends the person to the account
  page, because a device has no passkey. Agents are refused.
- Export: `secrets-chad account export --out FILE` and **Download my data** write one JSON document with the profile,
  devices, passkeys, projects and roles, and the account's events. It holds no key and no secret value.
- Recovery expectations stay: the recovery key is the only way back; the signup page says so before the passkey.
- Entitlements stay config-based (`[limits]`, issue #47); there are no plans or payments for an account.
- Not built: an optional bot check (a proof of work or a challenge service) before the code is sent.

## Not now

| Not now | What can change it |
|---|---|
| Brand values from the configuration | A self-hoster who wants their own name and colors in mails |
| A notice to the old address when an address changes | A request for it; the account page and the activity list show the change |
| Several addresses per account | A need for more than one contact address |
