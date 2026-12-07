# syntax=docker/dockerfile:1
FROM alpine:3.22 AS fetch
ARG VERSION
ARG TARGETARCH
WORKDIR /fetch
RUN test -n "$VERSION" \
 && case "$TARGETARCH" in amd64) arch=x86_64 ;; arm64) arch=aarch64 ;; *) exit 1 ;; esac \
 && asset="secrets-server-$arch-unknown-linux-musl.tar.gz" \
 && base="https://github.com/audiochad/secretschad/releases/download/v$VERSION" \
 && wget -q "$base/$asset" "$base/SHA256SUMS" \
 && grep " $asset\$" SHA256SUMS | sha256sum -c - \
 && tar -xzf "$asset" secrets-server \
 && mkdir -p /data

FROM scratch
COPY --from=fetch /fetch/secrets-server /secrets-server
COPY --from=fetch --chown=10001:10001 /data /var/lib/secrets
USER 10001:10001
ENV SECRETS_SERVER_PUBLIC_LISTEN=0.0.0.0:8470
EXPOSE 8470
VOLUME /var/lib/secrets
ENTRYPOINT ["/secrets-server", "--config", "/etc/secrets/server.toml"]
