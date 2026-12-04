#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "${ROOT_DIR}"

VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n 1)"
[[ -n "${VERSION}" && "${VERSION}" =~ ^[0-9A-Za-z.+~-]+$ ]] || {
  echo "Unable to read a safe package version" >&2
  exit 1
}
TARGET="${TARGET:-}"
BINARY="${PREBUILT_BINARY:-}"
ARCH="$(uname -m)"
OUTPUT_DIR="dist/macos"
STAGING_DIR="${OUTPUT_DIR}/package-root"
SCRIPTS_DIR="${OUTPUT_DIR}/scripts"

if [[ -z "${BINARY}" ]]; then
  if [[ -n "${TARGET}" ]]; then
    rustup target add "${TARGET}" >/dev/null
    cargo build --locked --release --target "${TARGET}"
    BINARY="target/${TARGET}/release/sadapp-host-agent"
  else
    cargo build --locked --release
    BINARY="target/release/sadapp-host-agent"
  fi
fi

[[ -x "${BINARY}" ]] || {
  echo "Built binary is missing: ${BINARY}" >&2
  exit 1
}

rm -rf "${STAGING_DIR}" "${SCRIPTS_DIR}"
mkdir -p \
  "${STAGING_DIR}/usr/local/bin" \
  "${STAGING_DIR}/usr/local/libexec" \
  "${STAGING_DIR}/Library/LaunchDaemons" \
  "${SCRIPTS_DIR}"
install -m 0755 "${BINARY}" "${STAGING_DIR}/usr/local/bin/sadapp-host-agent"
install -m 0755 packaging/unix/sadapp-host-agent-run \
  "${STAGING_DIR}/usr/local/libexec/sadapp-host-agent-run"
install -m 0644 packaging/macos/org.sadapp.host-agent.plist \
  "${STAGING_DIR}/Library/LaunchDaemons/org.sadapp.host-agent.plist"
install -m 0755 packaging/macos/postinstall "${SCRIPTS_DIR}/postinstall"
mkdir -p "${OUTPUT_DIR}"

pkgbuild \
  --identifier org.sadapp.host-agent \
  --version "${VERSION}" \
  --root "${STAGING_DIR}" \
  --scripts "${SCRIPTS_DIR}" \
  --install-location / \
  "${OUTPUT_DIR}/sadapp-host-agent-${VERSION}-macos-${ARCH}.pkg"
