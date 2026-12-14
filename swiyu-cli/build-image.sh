#!/usr/bin/env bash
# Build the swiyu-cli Docker image.
# Local tags: swiyu-cli:swiyu-beta and swiyu-cli:<version>-swiyu-beta
# With --push, also tags as <REGISTRY>/swiyu-cli:... and pushes both.
#   REGISTRY defaults to ghcr.io/gubaer; override via env var if needed.
# Other arguments are forwarded to `docker build` (e.g. --no-cache).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

VERSION="$(grep -m1 '^version' "${SCRIPT_DIR}/Cargo.toml" \
    | sed -E 's/^version *= *"([^"]+)".*/\1/')"

REGISTRY="${REGISTRY:-ghcr.io/gubaer}"

PUSH=0
DOCKER_ARGS=()
for arg in "$@"; do
    case "$arg" in
        --push) PUSH=1 ;;
        *) DOCKER_ARGS+=("$arg") ;;
    esac
done

TAGS=(
    -t "swiyu-cli:swiyu-beta"
    -t "swiyu-cli:${VERSION}-swiyu-beta"
)

if [[ "${PUSH}" -eq 1 ]]; then
    TAGS+=(
        -t "${REGISTRY}/swiyu-cli:swiyu-beta"
        -t "${REGISTRY}/swiyu-cli:${VERSION}-swiyu-beta"
    )
fi

cd "${REPO_ROOT}"
docker build \
    -f swiyu-cli/Dockerfile \
    "${TAGS[@]}" \
    "${DOCKER_ARGS[@]+"${DOCKER_ARGS[@]}"}" \
    .

if [[ "${PUSH}" -eq 1 ]]; then
    docker push "${REGISTRY}/swiyu-cli:swiyu-beta"
    docker push "${REGISTRY}/swiyu-cli:${VERSION}-swiyu-beta"
fi
