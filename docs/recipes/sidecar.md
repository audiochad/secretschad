# Run the sidecar

> **Summary:** run `secrets-chad serve` as a systemd service or as a container next to the program, with the machine key given to the sidecar only.\
> **Key terms:** sidecar, machine key, systemd unit, `LoadCredential=`, `RuntimeDirectory=`, socket group, Docker Compose, Docker secret.\
> **Related:** [Fetch at run time](runtime.md#the-sidecar) · [Machines](machines.md) · [Spec §11.13](../spec.md#1113-serve)

This recipe runs the sidecar for the environment `shop/prod` and a program that runs as another user. The sidecar runs
as its own user and holds the machine key. The program can connect to the socket, and it never sees the key. The
[runtime recipe](runtime.md#the-sidecar) describes the API and the security model.

## Make a machine key

```sh
secrets-chad machine create shop-sidecar -e shop/prod --out machine.key     # on a computer with a login
```

Give the key read access to one environment. Each sidecar gets its own key, so that one revocation ends one sidecar.

## Run it with systemd

The unit runs the sidecar as the user `secrets-sidecar` with the group `shop-secrets`. The program's user is a member
of `shop-secrets` in `/etc/group`, so it can open the socket and nothing else of the sidecar.

```sh
sudo groupadd --system shop-secrets
sudo useradd --system --gid shop-secrets --no-create-home --shell /usr/sbin/nologin secrets-sidecar
sudo usermod --append --groups shop-secrets shop                 # the user of the program
sudo install -d -m 0700 /etc/secrets-sidecar
sudo install -m 0600 machine.key /etc/secrets-sidecar/machine.key
sudo install -m 0755 secrets-chad /usr/local/bin/secrets-chad
sudo install -m 0644 secrets-sidecar.service /etc/systemd/system/secrets-sidecar.service
sudo systemctl daemon-reload
sudo systemctl enable --now secrets-sidecar
```

`secrets-sidecar.service`:

```ini
[Unit]
Description=secretschad sidecar for shop/prod
After=network-online.target
Wants=network-online.target

[Service]
User=secrets-sidecar
Group=shop-secrets
LoadCredential=machine-key:/etc/secrets-sidecar/machine.key
Environment=SECRETS_DEVICE_FILE=%d/machine-key
Environment=SECRETS_ENV=shop/prod
Environment=XDG_CONFIG_HOME=/var/lib/secrets-sidecar
ExecStart=/usr/local/bin/secrets-chad serve --socket /run/secrets-sidecar/secrets.sock --group shop-secrets
Restart=on-failure
RestartPreventExitStatus=2 3 4 5 8 9
StateDirectory=secrets-sidecar
StateDirectoryMode=0700
RuntimeDirectory=secrets-sidecar
RuntimeDirectoryMode=0750
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
CapabilityBoundingSet=
MemoryDenyWriteExecute=yes
LockPersonality=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
LimitCORE=0
MemoryMax=128M

[Install]
WantedBy=multi-user.target
```

- `LoadCredential=` copies the key, which only root can read, to a directory that only this service can read (`%d`).
  `SECRETS_DEVICE_FILE` points the CLI at that copy. The key is in no file that the program can read, and no shell
  runs.
- `RuntimeDirectory=` makes `/run/secrets-sidecar` with mode `0750`, owned by `secrets-sidecar`, and removes it when
  the service stops. Only the sidecar can write to it, so `serve` accepts it. The socket in it has mode `0660` and the
  group `shop-secrets`.
- `StateDirectory=` keeps the pins in `/var/lib/secrets-sidecar`, so that a restart still detects a rollback of the
  server. It holds no value.
- `RestartPreventExitStatus=` lists the exit codes that a restart cannot fix. systemd restarts the sidecar after any
  other failure, such as a generic error (1).
- The hardening is the same as for the server unit. The sidecar needs DNS and an outgoing HTTPS connection to the
  secrets server, so the unit allows `AF_INET` and `AF_INET6`. To limit the addresses, add `IPAddressAllow=` with the
  addresses of the secrets server and of the DNS resolver, and `IPAddressDeny=any`.

The sidecar exits with these codes. A network error (7) and an integrity error (6) never stop it: it answers 503 until
a fetch succeeds.

| Code | Cause | Restart |
|---|---|---|
| 0 | `SIGTERM` or `SIGINT` | No |
| 1 | A generic error, such as a socket that cannot be created | Yes |
| 2 | A usage error: a bad option, an unsafe socket directory, another server on the socket, a bad key file | No |
| 3 | The device is revoked | No |
| 4, 5 | The machine lost its grant on the environment, or the environment is gone | No |
| 8 | The environment needs a key rotation | No |
| 9 | A coding agent started it | No |

The sidecar accepts a process whose primary group is `shop-secrets`, and a user that `/etc/group` lists in
`shop-secrets` when the sidecar starts. It reads only the primary group of a connecting process from the kernel. A
process that gets the group in another way, such as `newgrp`, or a user added to the group after the start, gets
`403 {"error":"peer_not_allowed"}`. Restart the sidecar after a change of the group, or run the program with
`shop-secrets` as its primary group.

Check it as the program's user:

```sh
sudo -u shop curl --unix-socket /run/secrets-sidecar/secrets.sock http://localhost/healthz
```

## Run it with Docker Compose

The sidecar runs in its own container. The two containers share one volume, which holds only the socket. The machine
key is a Docker secret of the sidecar container. The program's container has no key.

`sidecar.Dockerfile` downloads the release CLI, checks it against `SHA256SUMS`, and puts it in an empty image with no
shell. `SECRETS_DEVICE_FILE` points at the Docker secret:

```dockerfile
# syntax=docker/dockerfile:1
FROM alpine:3.22 AS fetch
ARG VERSION
ARG TARGETARCH
WORKDIR /fetch
RUN test -n "$VERSION" \
 && case "$TARGETARCH" in amd64) arch=x86_64 ;; arm64) arch=aarch64 ;; *) exit 1 ;; esac \
 && asset="secrets-chad-$arch-unknown-linux-musl.tar.gz" \
 && base="https://github.com/audiochad/secretschad/releases/download/v$VERSION" \
 && wget -q "$base/$asset" "$base/SHA256SUMS" \
 && grep " $asset\$" SHA256SUMS | sha256sum -c - \
 && tar -xzf "$asset" secrets-chad \
 && mkdir -m 0700 state \
 && mkdir -m 0750 socket

FROM scratch
COPY --from=fetch /fetch/secrets-chad /secrets-chad
COPY --from=fetch --chown=10001:10001 /fetch/state /var/lib/secrets-sidecar
COPY --from=fetch --chown=10001:10001 /fetch/socket /run/secrets-sidecar
USER 10001:10001
ENV XDG_CONFIG_HOME=/var/lib/secrets-sidecar
ENV SECRETS_DEVICE_FILE=/run/secrets/machine_key
VOLUME /var/lib/secrets-sidecar /run/secrets-sidecar
ENTRYPOINT ["/secrets-chad", "serve", "--socket", "/run/secrets-sidecar/secrets.sock", "--group", "10001"]
```

`compose.yaml`:

```yaml
services:
  secrets:
    build:
      context: .
      dockerfile: sidecar.Dockerfile
      args:
        VERSION: 0.1.0
    environment:
      SECRETS_ENV: shop/prod
    secrets:
      - machine_key
    volumes:
      - secrets-socket:/run/secrets-sidecar
      - secrets-state:/var/lib/secrets-sidecar
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    restart: on-failure

  app:
    image: shop:latest
    user: "10002:10001"
    depends_on: [secrets]
    environment:
      SECRETS_SOCKET: /run/secrets-sidecar/secrets.sock
    volumes:
      - secrets-socket:/run/secrets-sidecar:ro

secrets:
  machine_key:
    file: ./machine.key

volumes:
  secrets-socket:
  secrets-state:
```

```sh
sudo chown 10001 machine.key && sudo chmod 0400 machine.key   # only the user of the sidecar container reads it
docker compose up -d --build
```

- The sidecar runs as user 10001 with a read-only root file system and no capabilities. Its pins are in the volume
  `secrets-state`.
- The program runs with the primary group 10001, the group of the socket (`--group 10001`). The sidecar image has no
  `/etc/group`, so the primary group is the only group that it sees. A group from `group_add` gets `403`. Change the
  image and the user of `app` to those of your program; it reads `SECRETS_SOCKET` to find the socket.
- Compose mounts a file secret with the owner and mode of the file on the host, so the file must belong to user
  10001. The CLI refuses a key file that others can read, or that its group can write.
- Start the sidecar first: the socket volume takes its owner and mode from the sidecar image when it is created. It is
  owned by user 10001 with mode `0750`, so only the sidecar can write to it, and `serve` accepts it.
- No image is published. Build your own, with the `VERSION` of a release.

Spec: [§11.13 Serve](../spec.md#1113-serve).
