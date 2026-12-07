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
