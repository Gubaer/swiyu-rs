# syntax=docker/dockerfile:1
#
# Build context: the workspace root, not this directory.
# Build with:  docker build -f swiyu-cli/Dockerfile -t swiyu-cli .

FROM rust:1-alpine3.25 AS builder

RUN apk add --no-cache musl-dev

WORKDIR /build

# Cargo loads the entire workspace before building any single member, so every
# member listed in the root Cargo.toml must be present even though we only build
# swiyu-cli.
COPY Cargo.toml Cargo.lock ./
COPY swiyu-core swiyu-core
COPY swiyu-registries swiyu-registries
COPY swiyu-cli swiyu-cli

# Cache the cargo registry and target dir across builds. Cache mounts are
# not persisted into image layers, so the binary is copied out of the
# cached target dir before the RUN step ends.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --release --locked -p swiyu-cli && \
    cp target/release/swiyu-cli /usr/local/bin/swiyu-cli

FROM alpine:3.25

LABEL org.opencontainers.image.title="swiyu-cli" \
      org.opencontainers.image.description="SWIYU did:webvh CLI" \
      org.opencontainers.image.source="https://github.com/Gubaer/swiyu-rs" \
      org.opencontainers.image.licenses="MIT"

RUN addgroup -S swiyu-cli && adduser -S -G swiyu-cli swiyu-cli

COPY --from=builder /usr/local/bin/swiyu-cli /usr/local/bin/swiyu-cli

ENV SWIYU_CLI_KEYSTORE=/data/keys \
    SWIYU_CLI_TOKEN_CACHE=/data/tokens.json \
    SWIYU_IDENTIFIER_REGISTRY_URL=https://identifier-reg-api.trust-infra.swiyu-int.admin.ch \
    SWIYU_TRUST_REGISTRY_URL=https://trust-reg.trust-infra.swiyu-int.admin.ch \
    SWIYU_TRUST_REGISTRY_API_URL=https://trust-reg-api.trust-infra.swiyu-int.admin.ch \
    SWIYU_TRUST_ISSUER_DID=did:webvh:QmdVPcfEJgvQAJKEjaTWAhskT1kc59KZQiXNenqHBB7iH5:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:4c131dc4-ced1-454b-bbd4-9401c7512e37 \
    SWIYU_TRANSPARENCY_ISSUER_DID=did:webvh:QmNTHuhETA3u2ypoujoaEMaZGKf5HpPwkV6ktfgzu7JzMp:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:5e5de412-0e7d-4982-a0ed-bd55a0f25a04

RUN mkdir -p /data/keys && chown -R swiyu-cli:swiyu-cli /data

USER swiyu-cli
WORKDIR /data
VOLUME ["/data"]

ENTRYPOINT ["swiyu-cli"]
CMD ["--help"]
