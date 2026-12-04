#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "${ROOT_DIR}"

for command_name in cargo pkg; do
  command -v "${command_name}" >/dev/null 2>&1 || {
    echo "${command_name} is required" >&2
    exit 1
  }
done

VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n 1)"
[[ -n "${VERSION}" && "${VERSION}" =~ ^[0-9A-Za-z.+~-]+$ ]] || {
  echo "Unable to read a safe package version" >&2
  exit 1
}
TARGET="${TARGET:-}"
BINARY="${PREBUILT_BINARY:-}"
OUTPUT_DIR="dist/freebsd"
STAGING_DIR="${OUTPUT_DIR}/package-root"
MANIFEST="${OUTPUT_DIR}/+MANIFEST"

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

rm -rf "${STAGING_DIR}"
mkdir -p \
  "${STAGING_DIR}/usr/local/bin" \
  "${STAGING_DIR}/usr/local/libexec" \
  "${STAGING_DIR}/usr/local/etc/rc.d" \
  "${OUTPUT_DIR}"
install -m 0755 "${BINARY}" "${STAGING_DIR}/usr/local/bin/sadapp-host-agent"
install -m 0755 packaging/unix/sadapp-host-agent-run \
  "${STAGING_DIR}/usr/local/libexec/sadapp-host-agent-run"
install -m 0755 packaging/freebsd/rc.d/sadapp_host_agent \
  "${STAGING_DIR}/usr/local/etc/rc.d/sadapp_host_agent"

cat > "${MANIFEST}" <<EOF
{
  "name": "sadapp-host-agent",
  "version": "${VERSION}",
  "origin": "sysutils/sadapp-host-agent",
  "comment": "Sadapp host monitoring agent",
  "desc": "Experimental Sadapp Host Agent package scaffold.",
  "maintainer": "SadApp <support@sadapp.org>",
  "www": "https://sadapp.org",
  "prefix": "/usr/local"
}
EOF

pkg create -r "${STAGING_DIR}" -M "${MANIFEST}" -o "${OUTPUT_DIR}"
