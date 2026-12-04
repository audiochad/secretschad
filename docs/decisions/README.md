# Decisions

> **Summary:** what we decided, and why, one short page each. The wiki explains how things work; these pages keep the reasons.\
> **Key terms:** decision, reason, refused, not now.\
> **Related:** [wiki](../wiki/index.md) · [spec](../spec.md)

Each page has the date, what was decided, why, and what it rules out. A new decision gets the next number. A decision
that changes gets a new page that names the old one.

| No. | Decision | Date |
|---|---|---|
| [001](001-accounts-on-auth-chad.md) | Accounts, passkeys, sessions and devices come from authchad | 2026-11-26 |
| [002](002-deployments.md) | Three deployments; a hardened one by default | 2026-11-23 |
| [003](003-one-process.md) | One server process per database; no high availability in the server | 2026-11-23 |
| [004](004-email-identity.md) | An email address identifies an account, never logs in; invites for an address, codes, `[mail]` | 2026-11-27 |
| [005](005-xwing-wraps.md) | Environment key wraps use the hybrid KEM X-Wing; keys and wraps name their suite | 2026-12-03 |
