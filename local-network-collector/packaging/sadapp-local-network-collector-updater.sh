#!/bin/sh
set -eu

STATE_DIR="${STATE_DIR:-/var/lib/sadapp-local-network-collector}"
REQUEST="$STATE_DIR/upgrade-request.json"
STATUS="$STATE_DIR/upgrade-status.json"
CONFIG=/etc/default/sadapp-local-network-collector
PACKAGE=sadapp-local-network-collector
DEB_URL=https://deb.sadapp.org
RPM_URL=https://rpm.sadapp.org
FINGERPRINT=D1B7FC190D023F05C27C8AF3267463E5D478CA78

[ -r "$REQUEST" ] || exit 0
enabled_setting="$(sed -nE 's/^REMOTE_UPDATES_ENABLED[[:space:]]*=[[:space:]]*([^[:space:]]+).*$/\1/p' "$CONFIG" | tail -n 1 | tr '[:upper:]' '[:lower:]')"
case "$enabled_setting" in
  1|true|yes|on) ;;
  *) rm -f "$REQUEST"; exit 0 ;;
esac

write_status() {
  state=$1
  version=$2
  channel=$3
  message=$4
  timestamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '{"state":"%s","targetVersion":"%s","channel":"%s","message":"%s","updatedAt":"%s"}\n' \
    "$state" "$version" "$channel" "$message" "$timestamp" > "$STATUS.next"
  chmod 0644 "$STATUS.next"
  mv -f "$STATUS.next" "$STATUS"
}

fail_status() {
  write_status FAILED "$1" "$2" "$3"
  rm -f "$REQUEST"
  exit 1
}

# This is deliberately parsed without eval. Values are bounded to characters that
# are safe as a single package version and cannot select a URL or shell fragment.
target="$(sed -n 's/.*"targetVersion":"\([^"]*\)".*/\1/p' "$REQUEST")"
channel="$(sed -n 's/.*"channel":"\([^"]*\)".*/\1/p' "$REQUEST")"
expected_sha256="$(sed -n 's/.*"packageSha256":"\([^"]*\)".*/\1/p' "$REQUEST")"
case "$target" in
  ''|*[!A-Za-z0-9.+:~-]*) rm -f "$REQUEST"; exit 0 ;;
esac
[ "${#target}" -le 80 ] || { rm -f "$REQUEST"; exit 0; }
case "$channel" in stable|canary) ;; *) rm -f "$REQUEST"; exit 0 ;; esac
case "$expected_sha256" in
  *[!0-9a-f]*|'') rm -f "$REQUEST"; exit 0 ;;
esac
[ "${#expected_sha256}" -eq 64 ] || { rm -f "$REQUEST"; exit 0; }

write_status RUNNING "$target" "$channel" "Verifying the signed package repository"
work_dir="$(mktemp -d)"
trap 'rm -rf "$work_dir"' EXIT
if [ -r /etc/apt/sources.list.d/sadapp.list ] && command -v apt-get >/dev/null 2>&1; then
  grep -Fq "signed-by=/usr/share/keyrings/sadapp-archive-keyring.gpg" /etc/apt/sources.list.d/sadapp.list || {
    fail_status "$target" "$channel" "APT source trust configuration is invalid"
  }
  grep -Fq "$DEB_URL $channel main" /etc/apt/sources.list.d/sadapp.list || {
    fail_status "$target" "$channel" "APT source channel does not match"
  }
  actual_fingerprint="$(gpg --show-keys --with-colons /usr/share/keyrings/sadapp-archive-keyring.gpg 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')"
  [ "$actual_fingerprint" = "$FINGERPRINT" ] || {
    fail_status "$target" "$channel" "APT signing key fingerprint mismatch"
  }
  export DEBIAN_FRONTEND=noninteractive
  apt_source=/etc/apt/sources.list.d/sadapp.list
  apt-get -o "Dir::Etc::sourcelist=$apt_source" -o 'Dir::Etc::sourceparts=-' update ||
    fail_status "$target" "$channel" "SadApp APT metadata verification failed"
  (cd "$work_dir" &&
    apt-get -o "Dir::Etc::sourcelist=$apt_source" -o 'Dir::Etc::sourceparts=-' download "$PACKAGE=$target") ||
    fail_status "$target" "$channel" "SadApp package download failed"
  set -- "$work_dir"/"$PACKAGE"_*.deb
  [ "$#" -eq 1 ] && [ -f "$1" ] ||
    fail_status "$target" "$channel" "SadApp package artifact was not unique"
  artifact="$1"
  [ "$(sha256sum "$artifact" | awk '{print $1}')" = "$expected_sha256" ] ||
    fail_status "$target" "$channel" "SadApp package digest mismatch"
  [ "$(dpkg-deb -f "$artifact" Package)" = "$PACKAGE" ] &&
    [ "$(dpkg-deb -f "$artifact" Version)" = "$target" ] ||
    fail_status "$target" "$channel" "SadApp package identity mismatch"
  if apt-get -o "Dir::Etc::sourcelist=$apt_source" -o 'Dir::Etc::sourceparts=-' \
    --no-download install --only-upgrade -y "$artifact"; then
    write_status SUCCEEDED "$target" "$channel" "Package manager verified and installed the signed package"
    rm -f "$REQUEST"
    exit 0
  fi
elif { command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; } &&
  [ -r /etc/yum.repos.d/sadapp-local-network-collector.repo ]; then
  repo=/etc/yum.repos.d/sadapp-local-network-collector.repo
  grep -Eq '^gpgcheck=1$' "$repo" && grep -Eq '^repo_gpgcheck=1$' "$repo" &&
    grep -Fq "$RPM_URL/$channel" "$repo" || {
      fail_status "$target" "$channel" "RPM repository trust configuration is invalid"
    }
  actual_fingerprint="$(gpg --show-keys --with-colons /etc/pki/rpm-gpg/sadapp-archive-keyring.asc 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')"
  [ "$actual_fingerprint" = "$FINGERPRINT" ] || {
    fail_status "$target" "$channel" "RPM signing key fingerprint mismatch"
  }
  manager=dnf
  command -v dnf >/dev/null 2>&1 || manager=yum
  repo_id="$(sed -n 's/^\[\([^]]*\)\]$/\1/p' "$repo" | head -n 1)"
  [ -n "$repo_id" ] || fail_status "$target" "$channel" "SadApp RPM repository ID is missing"
  "$manager" --disablerepo='*' --enablerepo="$repo_id" --refresh --downloadonly --downloaddir="$work_dir" install -y "$PACKAGE-$target" ||
    fail_status "$target" "$channel" "SadApp package download failed"
  set -- "$work_dir"/"$PACKAGE"-"$target".*.rpm
  [ "$#" -eq 1 ] && [ -f "$1" ] ||
    fail_status "$target" "$channel" "SadApp package artifact was not unique"
  artifact="$1"
  [ "$(sha256sum "$artifact" | awk '{print $1}')" = "$expected_sha256" ] ||
    fail_status "$target" "$channel" "SadApp package digest mismatch"
  [ "$(rpm -qp --qf '%{NAME} %{VERSION}-%{RELEASE}' "$artifact")" = "$PACKAGE $target" ] ||
    fail_status "$target" "$channel" "SadApp package identity mismatch"
  if "$manager" --disablerepo='*' install -y "$artifact"; then
    write_status SUCCEEDED "$target" "$channel" "Package manager verified and installed the signed package"
    rm -f "$REQUEST"
    exit 0
  fi
else
  fail_status "$target" "$channel" "Signed package repository configuration was not found"
fi

fail_status "$target" "$channel" "Package manager rejected the requested version"
