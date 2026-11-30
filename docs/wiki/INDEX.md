# secretschad wiki index

For coding agents and search. One line for each page: what it answers, and its key terms. Read the page you need, not
all of them. Exact rules are in `docs/spec.md`; task commands are in `docs/recipes/`.

- [index.md](index.md): what secretschad is, what it is for and not for, where to start. Terms: end-to-end encryption, project, environment, machine device, status.
- [concepts.md](concepts.md): the model in seven ideas, what the server sees, the glossary. Terms: project log, environment key, epoch, wrap, record, rotation, fingerprint, pin, envelope.
- [map.md](map.md): repository and crate layout, dependency rules, where to change things, code rules, tests. Terms: ports and adapters, use case, composition root, authchad.
- [data.md](data.md): every table, log entries and records field by field, server types, CLI local files. Terms: Batch, Commit, Principal, Caller, Actor, project_access, rotation_required.
- [flows.md](flows.md): requests, signup, login, device and machine approval, GitHub Actions, members, secrets, removal, revocation, recovery, email addresses, known gaps. Terms: DPoP, user code, device grant, integrity error, hold.
- [interfaces.md](interfaces.md): traits: Ports, Store, Health, KeyStore, ProjectStore, ProfileStore, AuditStore, Random, AuditBuffer, MailTransport, Fail, LogSink, Clock, KeyDirectory, IdKind, Http, Draws, Gh, Opener; authchad hooks in Rules.
- [operation.md](operation.md): deployment, origins, configuration, instance admin, accounts from before addresses, mail, branding, storage and backups, limits, logging, hardening, why one process. Terms: web origin, API origin, admin CLI, server.toml, [mail], notice, [brand], brand.css.
- [recipes.md](recipes.md): the task index, common commands, exit codes. Run-time access, the sidecar API, lists and JSON values: `../recipes/runtime.md`; the sidecar as a systemd service or a container: `../recipes/sidecar.md`; a server's own name, logo and colors: `../recipes/branding.md`; a Loco application with authchad (master key, database URL, SMTP, operator tasks): `../recipes/loco-authchad.md`; a credential that an agent creates with another CLI: `../recipes/cli-credentials.md`; a check of a credential without reading it: `../recipes/verify.md`; Cloudflare R2 keys: `../recipes/cloudflare-r2.md`.
- [../decisions/README.md](../decisions/README.md): decisions and their reasons.
- [../spec.md](../spec.md): the normative spec.

Build the site: `scripts/wiki.py build` (output in `target/wiki`). Check it: `scripts/wiki.py check`.
From the CLI: `secrets-chad docs`, `secrets-chad docs <page>`, `secrets-chad docs --open`.
