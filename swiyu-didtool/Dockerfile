# syntax=docker/dockerfile:1.7
#
# Build context: the workspace root, not this directory.
# Build with:  docker build -f swiyu-didtool/Dockerfile -t didtool .

FROM rust:1-alpine3.20 AS builder

RUN apk add --no-cache musl-dev

WORKDIR /build

# Cargo loads the entire workspace before building any single member, so every
# member listed in the root Cargo.toml must be present even though we only build
# swiyu-didtool.
COPY Cargo.toml Cargo.lock ./
COPY swiyu-core swiyu-core
COPY swiyu-registries swiyu-registries
COPY swiyu-didtool swiyu-didtool

# Cache the cargo registry and target dir across builds. Cache mounts are
# not persisted into image layers, so the binary is copied out of the
# cached target dir before the RUN step ends.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --release -p swiyu-didtool && \
    cp target/release/didtool /usr/local/bin/didtool

FROM alpine:3.20

LABEL org.opencontainers.image.title="didtool" \
      org.opencontainers.image.description="SWIYU did:tdw / did:webvh CLI" \
      org.opencontainers.image.source="https://github.com/Gubaer/swiyu-rs" \
      org.opencontainers.image.licenses="MIT"

RUN addgroup -S didtool && adduser -S -G didtool didtool

COPY --from=builder /usr/local/bin/didtool /usr/local/bin/didtool

ENV DIDTOOL_KEYSTORE=/data/keys \
    DIDTOOL_TOKEN_CACHE=/data/tokens.json \
    SWIYU_IDENTIFIER_REGISTRY_URL=https://identifier-reg-api.trust-infra.swiyu-int.admin.ch \
    SWIYU_TRUST_REGISTRY_URL=https://trust-reg.trust-infra.swiyu-int.admin.ch \
    SWIYU_TRUST_REGISTRY_API_URL=https://trust-reg-api.trust-infra.swiyu-int.admin.ch \
    SWIYU_TRUST_ISSUER_DID=did:webvh:QmdVPcfEJgvQAJKEjaTWAhskT1kc59KZQiXNenqHBB7iH5:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:4c131dc4-ced1-454b-bbd4-9401c7512e37

RUN mkdir -p /data/keys && chown -R didtool:didtool /data

USER didtool
WORKDIR /data
VOLUME ["/data"]

ENTRYPOINT ["didtool"]
CMD ["--help"]
