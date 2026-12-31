# 005 X-Wing for environment key wraps

> **Summary:** environment keys are sealed with the hybrid KEM X-Wing (ML-KEM-768 and X25519), so that a copy of a
> wrap taken today stays closed to a future quantum computer. Each key set and each wrap names its suite; readers open
> both suites, writers make X-Wing wraps.\
> **Key terms:** wrap, environment key, suite, X-Wing, ML-KEM-768, X25519, harvest now, decrypt later, binding
> signature, end date.\
> **Related:** [Spec §5](../spec.md#5-cryptography) · [Concepts](../wiki/concepts.md) · [Data](../wiki/data.md) ·
> authchad decision 006 (hybrid device envelope)

**Date:** 2026-12-03. **State:** in force for new keys and for re-wrapped earlier epochs; the server deletes the wraps
that serve no one; the end date of new `x25519` wraps is a setting (`[policy] x25519_wraps_until`, spec §14.1) that
is not set by default.

## Decided

- **A second wrap suite, `xwing`.** HPKE (RFC 9180) base mode, KEM X-Wing (`0x647a`), HKDF-SHA256 and
  ChaCha20-Poly1305. The `info` (`secrets/v1/ek-wrap`, project, environment, epoch, recipient) and the empty AAD do
  not change. A wrap is `enc (1,120 B) || ciphertext (32 B) || tag (16 B)`, 1,168 bytes.
- **Non-contributory X25519 results are refused** by the recipient at decapsulation (`XWingRejectNonContrib` in the
  `hpke` crate), the behavior that CFRG chose for the X-Wing standard. The sender does not check the X25519 part of
  the public key; the binding signature covers that key.
- **The X-Wing key comes from the key pair secret.** `seed = HKDF-SHA256(ikm = sig_seed || x25519_priv, salt = none,
  info = "secrets/v1/xwing-seed")`, the 32-byte X-Wing seed. The identity secret (64 bytes) and the device key file do
  not change. Every key pair that exists has an X-Wing key, and its holder can compute it.
- **A binding signature, not a new fingerprint.** The key set's Ed25519 key signs the X-Wing public key (purpose
  `enc-key`, body `{"enc_key": <base64url>, "suite": "xwing"}`). A reader accepts the X-Wing key only with a valid
  binding. The fingerprint stays `SHA-256("secrets/v1/fpr" || ed25519_pub || x25519_pub)`.
- **A suite tag on keys and wraps.** A public key set carries an optional `xwing` member (`key`, `binding`). A wrap
  carries `suite`: `x25519` or `xwing`; a wrap without `suite` is `x25519`. The stores keep the suite in a column.
- **Readers open both suites. Writers seal with `xwing`** whenever the recipient's key set has an X-Wing key, and with
  `x25519` only for a key set from before X-Wing.
- **Clients pin the X-Wing key.** A client that sees a key set with a valid X-Wing key keeps the SHA-256 of that key
  with the fingerprint. From then on it refuses that key set without the same X-Wing key (an integrity error), so it
  never makes an `x25519` wrap to it. A client takes its own X-Wing key from its key pair, never from the server, and
  a new machine device must send its X-Wing key in the device request.
- **Existing keys publish their X-Wing key.** `PUT /v1/me/keys` takes the caller's own key set with its X-Wing key.
  The server checks the fingerprint (the account's identity key, or the machine's device key) and the binding, and
  stores the X-Wing key once. `GET /v1/me` and `GET /v1/me/keys` answer `xwing`, whether the server has it. A client
  calls the route when a session starts (CLI command, sidecar, web sign-in) and when it loads a project, each time
  only if the server has no X-Wing key for it.
- **The protocol version stays `1`.** The suite name tells old and new wraps apart. The protocol is alpha.
- **Our own test vectors, and the drafts' vectors.** `docs/test-vectors/envelopes.json` holds our wraps. The tests
  also run the X-Wing KEM vectors of draft-connolly-cfrg-xwing-kem-11 and the HPKE vector of our suite
  (draft-ietf-hpke-pq-05, Appendix A.5) from `docs/test-vectors/official/`. Check them again when the RFCs are
  published.
- **Pin the library.** `hpke = "=0.15.2"` with the feature `mlkem` (it brings `ml-kem` 0.3 and `x-wing` 0.1.1).

## Why

Every secret value is encrypted under an environment key, and the server stores every environment key as wraps. Today
a wrap is HPKE with DHKEM(X25519). A person who copies the database, a backup or the traffic today can open every wrap,
and with them every secret value of every epoch, once a quantum computer can solve X25519. The attack needs no quantum
computer now, so the risk exists now ("harvest now, decrypt later").

X-Wing combines ML-KEM-768 (FIPS 203) and X25519. An attacker must break both: a flaw in ML-KEM leaves X25519, and a
quantum computer leaves ML-KEM. Its combiner hashes both shared secrets with the X25519 ciphertext and public key, so
this repository needs no combiner of its own.

The derived seed keeps the change small. The identity secret is 64 random bytes, and HKDF-SHA256 gives an independent
32-byte seed from it. The identity envelopes (passkey, recovery key, user device) keep their size and their test
vectors, and no client needs a new secret to get an X-Wing key.

The binding signature keeps every pin and every log entry valid. Log entries name keys by fingerprint, and clients pin
fingerprints. A new fingerprint that covers the X-Wing key would change the fingerprint of every person and machine and
need a `member_rekey` for each. The signature gives the same assurance as a fingerprint over the key while Ed25519 is
secure: a server that offers its own X-Wing key for a pinned fingerprint cannot sign it. To forge a binding, an
attacker must break Ed25519 with a quantum computer and then actively give the forged key to a writer. That is a
future, active attack, and it does not help "harvest now, decrypt later": a wrap recorded today is sealed to the real
X-Wing key. When signatures move to ML-DSA, the binding moves with them. authchad's device envelope covers its X-Wing
key with its fingerprint instead, because there every device is new.

The pin closes a downgrade. Without it, a server could leave out the X-Wing key of a key set, and a writer would make
an `x25519` wrap that a quantum computer opens later. With it, a server can do that only to a client that never saw
the X-Wing key of that key set: the first contact, as for the fingerprint.

## Moving existing data

1. **Existing data keeps working.** Stored `x25519` wraps open as before. A key set without an X-Wing key gets
   `x25519` wraps. A server from before this change ignores the new members; a client from before this change cannot
   read an `xwing` wrap and fails closed, so update clients before the server stores X-Wing keys.
2. **New keys get X-Wing.** A new identity (signup, key replacement) and a new device send their X-Wing key with the
   binding. Every wrap to them is `xwing`, and a key replacement re-wraps every epoch that the user holds to the new
   key, so all of that user's wraps move to `xwing`.
3. **Existing keys publish their X-Wing key.** A client of this version publishes the X-Wing key of its identity or
   machine key with `PUT /v1/me/keys` at the start of a session, if the server has none. A user in no project and a
   machine publish this way too. The server adds it to
   `public_keys` once and never replaces it. The next rotation wraps the new epoch to it with `xwing`.
4. **Re-wrap earlier epochs.** A rotation wraps the new epoch to every recipient's current suite. An owner re-wraps
   the environment keys of earlier epochs to recipients that have an X-Wing key (`secrets-chad rewrap`,
   [spec §9.8](../spec.md#98-re-wrap-earlier-epochs)): the server replaces each `x25519` wrap with the `xwing` wrap in
   one commit. A copy of an `x25519` wrap made before the re-wrap stays open to the attack.
5. **An end date.** `[policy] x25519_wraps_until` ([spec §14.1](../spec.md#141-configuration)): from then on, a
   server refuses a new `x25519` wrap to a key set that has an X-Wing key (`400 x25519_ended`). It is not set by
   default. `secrets-server admin suites` counts the key sets of current recipients without an X-Wing key; at 0, every
   recipient ran a current client, and the date is safe. A later decision refuses `x25519` wraps and key sets without
   an X-Wing key.
6. **Wraps that serve no one go.** A removal ends the entitlement, so a wrap of a slot that the log no longer gives (a
   removed member, a machine whose grant ended, an earlier membership of a member added again) or of a deleted
   environment serves no one, and an `x25519` one stays open to the attack. The server deletes them in the
   transaction of the removal, and at each start for the wraps that an older server kept, from the verified log
   ([spec §9.4](../spec.md#94-removal-and-mandatory-rotation)). `secrets-server admin forget-past-wraps --dry-run`
   counts them first.

## What it does not cover

- **Signatures** (log entries, records, the binding itself, DPoP proofs, passkeys). A recorded signature cannot be
  forged after the fact; signatures move to ML-DSA in later steps, as in authchad decision 006.
- **The device envelope of authchad**, which brings the identity secret to a user device. A copy of it gives the
  identity secret, and with it the X-Wing seed. authchad's decision 006 moves it to X-Wing (authchad 0.5.0). A user
  device from before moves when the person approves it again (`secrets-chad device upgrade`). This decision covers
  the other path to a secret: the wraps of environment keys. The stored wraps hold every secret value, so they are the
  larger exposure of the two.
- **TLS.** Hybrid key exchange on the connections is a separate check of the edge, the origin and the clients. The
  CLI and the PostgreSQL connection of the server offer X25519MLKEM768 first.
- **A downgrade at first contact.** A client that never saw the X-Wing key of a key set accepts that key set without
  one, as it accepts a fingerprint at first use. The end date closes this.
- **Pins on one client only.** Pins stay on the client (`pins.json`, browser storage). Another client, or a cleared
  browser, starts again at first contact.

## Draft tracking

X-Wing (draft-connolly-cfrg-xwing-kem-11) and HPKE-PQ (draft-ietf-hpke-pq-05) are drafts. The KEM ID `0x647a`, the
combiner and the encodings can change before the RFCs are published. The suite `xwing` means the construction of these
two drafts, as `hpke = "=0.15.2"` implements it, and the tests in
[spec §5.9](../spec.md#59-hpke-profile) prove it on the drafts' vectors.

When each RFC is published:

1. Get its final test vectors and put them in `docs/test-vectors/official/` with the source URL and a hash.
2. Run our `seal_with` and `open_with` on them, as for the drafts' vectors.
3. If the KEM ID, the construction or a vector changes, add a new suite tag (for example `xwing2`) with its own
   vectors. Do not change `xwing` in place: stored `xwing` wraps must still open.
4. If nothing changes, update the draft names in the spec and in this decision to the RFC numbers.

## Refused

| Refused | Reason |
|---|---|
| Pure ML-KEM-768 (`0x0041`) | The hybrid keeps the protection of X25519 while ML-KEM is new |
| A new fingerprint over the X-Wing key | Every pin and log entry would change, and every member would need a `member_rekey` |
| A new random X-Wing seed in the identity secret | The identity envelopes of authchad and their test vectors would change size, and existing keys would need a new secret |
| A protocol version 2 | The suite tag lets old and new wraps live in one project; an old client fails closed on a new wrap |
