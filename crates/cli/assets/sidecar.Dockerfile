# syntax=docker/dockerfile:1
FROM alpine:3.22 AS fetch
ARG VERSION
ARG TARGETARCH
WORKDIR /fetch
RUN test -n "$VERSION" \
 && case "$TARGETARCH" in amd64) arch=x86_64 ;; arm64) arch=aarch64 ;; *) exit 1 ;; esac \
 && asset="secrets-chad-$arch-unknown-linux-musl.tar.gz" \
 && base="https://github.com/audiochad/secrets/releases/download/v$VERSION" \
 && wget -q "$base/$asset" "$base/SHA256SUMS" \
 && grep " $asset\$" SHA256SUMS | sha256sum -c - \
 && tar -xzf "$asset" secrets-chad

FROM alpine:3.22
COPY --from=fetch /fetch/secrets-chad /usr/local/bin/secrets-chad
RUN install -d -o 10001 -g 10001 -m 0700 /var/lib/secrets-sidecar \
 && install -d -o 10001 -g 10001 -m 0750 /run/secrets-sidecar
USER 10001:10001
ENV XDG_CONFIG_HOME=/var/lib/secrets-sidecar
VOLUME /var/lib/secrets-sidecar /run/secrets-sidecar
ENTRYPOINT ["/bin/sh", "-c", "export SECRETS_DEVICE=\"$(cat /run/secrets/machine_key)\" && exec secrets-chad serve --socket /run/secrets-sidecar/secrets.sock --group 10001"]
