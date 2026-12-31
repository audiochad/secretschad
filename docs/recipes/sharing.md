# Members and rotation

> **Summary:** add a member to a project by email address, remove them, and rotate keys. A member needs an account on the server first.

```sh
secrets-chad -p shop share alex@example.com --role writer   # compare the fingerprint with alex by another channel
secrets-chad -p shop unshare alex@example.com               # removes alex and rotates every environment
secrets-chad -e shop/prod rotate                 # a new key for one environment
secrets-chad -p shop rotate --all                # every environment, and every pending rotation
secrets-chad -p shop rewrap                      # owners: earlier epochs' x25519 key wraps to X-Wing
secrets-chad -p shop verify                      # check the whole log and every latest record
secrets-chad -p shop audit --limit 50            # owners: who read and wrote what
```

- Roles: `owner` (everything), `writer` (read and write secrets), `reader` (read secrets).
- Use the exact address of their account; case does not matter. An address with no account fails with exit code 5: "No
  account with the email address alex@example.com on this server." Check the address. A person without an account
  needs an invite for their address: an admin creates one in the web app, under Account.
- `share` adds a member and shows their fingerprint. The first comparison is the only protection against a server that
  substitutes a key; later the client warns when a pinned fingerprint changes.
- `unshare` shows the project's machines with the owner who approved each, and asks which to revoke too. Without a
  terminal it refuses when the member approved machines, unless `--revoke` or `--keep-machines` is given.
- After a removal, change the values the person could read at their source. A rotation stops future reads only.
- Exit code 8 means an owner must rotate first: a member left or a device was revoked.
- `rewrap` seals the keys of earlier epochs again with X-Wing for each member and machine that has an X-Wing key,
  and the server replaces their `x25519` wraps. It says how many stay `x25519`: a recipient gets an X-Wing key when it
  runs a current client, so run `rewrap` again later. When the project changes during the command, it plans again
  (at most two times). A copy of an old wrap made before stays open to a future quantum
  computer.
- `secrets-chad project delete shop` (owners) deletes the project for every member and machine; you confirm in its
  settings in the web app with your passkey. Copies and exports that members made stay theirs.

Wiki: [Remove a member](../wiki/flows.md#remove-a-member). Spec: [§9](../spec.md#9-key-lifecycle).
