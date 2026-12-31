# Machines

> **Summary:** give a server or another program read access to one environment, and end it.

A machine device has its own key and grants on specific environments. A person approves it once in the browser; it
never receives anyone's identity key.

```sh
secrets-chad machine create web1 -e shop/prod --out web1.key            # read access to shop/prod
secrets-chad machine create worker -e shop/prod --access read-write --out worker.key
secrets-chad machine create box1 --out box1.key                         # the approver chooses the environments
```

Copy the key file to the machine (mode `0600`). Point `SECRETS_DEVICE_FILE` at the file, or give its content in
`SECRETS_DEVICE`.
Then, on the machine:

```sh
secrets-chad -e shop/prod run -- ./server
secrets-chad -e shop/prod export --format env --out /opt/apps/shop/.env --merge
```

End it:

```sh
secrets-chad -p shop machine ls
secrets-chad -e shop/prod machine revoke web1    # removes the grant and rotates shop/prod
```

Rename it (owners of the project that approved it; the signed log keeps its fingerprint, the name is on the server only):

```sh
secrets-chad -p shop machine rename web1 web-eu-1    # by its name or its ID
```

- With IDs (from `.secrets.toml`), `machine create` needs no login on the computer that runs it.
- A machine keeps its grants when the person who approved it leaves; see [members and rotation](sharing.md).
- How a program on the machine reads secrets, picks up a rotated value, and parses lists and JSON values:
  [fetch at run time](runtime.md). Several programs on one host can share one machine key through the sidecar:
  [run the sidecar](sidecar.md).

Wiki: [Machine device](../wiki/flows.md#machine-device). Spec: [§7.4](../spec.md#74-cli-and-machines-device-authorization-grant-rfc-8628).
