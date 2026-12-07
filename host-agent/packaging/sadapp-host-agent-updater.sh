#!/usr/bin/env bash
set -euo pipefail

STATE_DIR=/var/lib/sadapp-host-agent
REQUEST="$STATE_DIR/update-request.json"
STATUS="$STATE_DIR/update-status.json"
CONFIG=/etc/default/sadapp-host-agent
PACKAGE=sadapp-host-agent
DEB_URL=https://deb.sadapp.org
RPM_URL=https://rpm.sadapp.org
FINGERPRINT=D1B7FC190D023F05C27C8AF3267463E5D478CA78
MAX_REQUEST_BYTES=2048
DOWNLOAD_DIR="$STATE_DIR/update-download"

request_id=
target_version=
channel=
package_sha256=

parse_request_file() {
  local file="$1" bytes
  [[ -f "$file" && -r "$file" ]] || return 1
  bytes="$(wc -c < "$file")"
  [[ "$bytes" -le "$MAX_REQUEST_BYTES" ]] || return 1
  [[ "$(wc -l < "$file")" -eq 0 ]] || return 1
  LC_ALL=C grep -Eq \
    '^\{"schemaVersion":1,"requestId":"[A-Za-z0-9._:-]{1,128}","targetVersion":"[0-9][A-Za-z0-9.+:~-]{0,79}","channel":"(stable|canary)","packageSha256":"[0-9a-f]{64}"\}$' \
    "$file" || return 1
  request_id="$(sed -nE 's/^\{"schemaVersion":1,"requestId":"([^"]*)".*$/\1/p' "$file")"
  target_version="$(sed -nE 's/.*"targetVersion":"([^"]*)".*$/\1/p' "$file")"
  channel="$(sed -nE 's/.*"channel":"([^"]*)","packageSha256":.*\}$/\1/p' "$file")"
  package_sha256="$(sed -nE 's/.*"packageSha256":"([^"]*)"\}$/\1/p' "$file")"
  [[ -n "$request_id" && -n "$target_version" && -n "$package_sha256" ]] || return 1
}

if [[ "${1:-}" == "--validate-request-file" ]]; then
  [[ "$#" -eq 2 ]] || exit 2
  parse_request_file "$2" || exit 1
  printf '%s\n%s\n%s\n%s\n' "$request_id" "$target_version" "$channel" "$package_sha256"
  exit 0
fi
[[ "$#" -eq 0 ]] || exit 2

write_status() {
  local state="$1" message="$2" timestamp
  timestamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '{"state":"%s","requestId":"%s","targetVersion":"%s","channel":"%s","message":"%s","updatedAt":"%s"}\n' \
    "$state" "$request_id" "$target_version" "$channel" "$message" "$timestamp" > "$STATUS.next"
  chmod 0600 "$STATUS.next"
  mv -f "$STATUS.next" "$STATUS"
}

fail_status() {
  write_status FAILED "$1"
  rm -f "$REQUEST"
  exit 1
}

[[ -r "$REQUEST" ]] || exit 0
enabled_setting="$(
  sed -nE 's/^API_REMOTE_UPDATES_ENABLED[[:space:]]*=[[:space:]]*([^[:space:]]+).*$/\1/p' "$CONFIG" |
    tail -n 1 |
    tr '[:upper:]' '[:lower:]'
)"
[[ "$enabled_setting" =~ ^(1|true|yes|on)$ ]] || {
  rm -f "$REQUEST"
  exit 0
}
parse_request_file "$REQUEST" || {
  rm -f "$REQUEST"
  request_id=
  target_version=
  channel=
  package_sha256=
  write_status FAILED "Remote update request was rejected"
  exit 1
}

write_status RUNNING "Verifying the fixed signed package repository"

if command -v apt-get >/dev/null 2>&1 &&
  [[ -r /etc/apt/sources.list.d/sadapp.list ]]; then
  grep -Fxq \
    "deb [signed-by=/usr/share/keyrings/sadapp-archive-keyring.gpg] $DEB_URL $channel main" \
    /etc/apt/sources.list.d/sadapp.list ||
    fail_status "APT repository trust configuration is invalid"
  actual_fingerprint="$(
    gpg --show-keys --with-colons /usr/share/keyrings/sadapp-archive-keyring.gpg 2>/dev/null |
      awk -F: '$1 == "fpr" { print $10; exit }'
  )"
  [[ "$actual_fingerprint" == "$FINGERPRINT" ]] ||
    fail_status "APT signing key fingerprint mismatch"

  rm -rf "$DOWNLOAD_DIR"
  install -d -m 0700 "$DOWNLOAD_DIR" "$DOWNLOAD_DIR/lists" "$DOWNLOAD_DIR/archives"
  trap 'rm -rf "$DOWNLOAD_DIR"' EXIT
  isolated_source="$DOWNLOAD_DIR/sadapp.list"
  printf 'deb [signed-by=/usr/share/keyrings/sadapp-archive-keyring.gpg] %s %s main\n' \
    "$DEB_URL" "$channel" > "$isolated_source"
  chmod 0600 "$isolated_source"
  apt_options=(
    "-o" "Dir::Etc::sourcelist=$isolated_source"
    "-o" "Dir::Etc::sourceparts=-"
    "-o" "Dir::State::lists=$DOWNLOAD_DIR/lists"
    "-o" "Dir::Cache=$DOWNLOAD_DIR"
    "-o" "Dir::Cache::archives=$DOWNLOAD_DIR/archives"
  )
  export DEBIAN_FRONTEND=noninteractive
  apt-get "${apt_options[@]}" update ||
    fail_status "APT repository metadata verification failed"
  (
    cd "$DOWNLOAD_DIR/archives"
    apt-get "${apt_options[@]}" download "$PACKAGE=$target_version"
  ) ||
    fail_status "APT download of the exact package version failed"
  mapfile -d '' packages < <(find "$DOWNLOAD_DIR/archives" -maxdepth 1 -type f -name '*.deb' -print0)
  [[ "${#packages[@]}" -eq 1 ]] ||
    fail_status "APT download did not produce exactly one package artifact"
  artifact="${packages[0]}"
  [[ "$(sha256sum "$artifact" | awk '{print $1}')" == "$package_sha256" ]] ||
    fail_status "APT package SHA-256 mismatch"
  [[ "$(dpkg-deb -f "$artifact" Package)" == "$PACKAGE" ]] ||
    fail_status "APT package identity mismatch"
  [[ "$(dpkg-deb -f "$artifact" Version)" == "$target_version" ]] ||
    fail_status "APT package version mismatch"
  if apt-get "${apt_options[@]}" install --only-upgrade -y -- "$artifact"; then
    write_status SUCCEEDED "Package manager verified and installed the signed package"
    rm -f "$REQUEST"
    exit 0
  fi
elif { command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; } &&
  [[ -r /etc/yum.repos.d/sadapp.repo ]]; then
  repo=/etc/yum.repos.d/sadapp.repo
  grep -Eq '^enabled=1$' "$repo" &&
    grep -Eq '^gpgcheck=1$' "$repo" &&
    grep -Eq '^repo_gpgcheck=1$' "$repo" &&
    grep -Fxq "baseurl=$RPM_URL/$channel" "$repo" &&
    grep -Fxq 'gpgkey=file:///etc/pki/rpm-gpg/sadapp-archive-keyring.asc' "$repo" ||
    fail_status "RPM repository trust configuration is invalid"
  actual_fingerprint="$(
    gpg --show-keys --with-colons /etc/pki/rpm-gpg/sadapp-archive-keyring.asc 2>/dev/null |
      awk -F: '$1 == "fpr" { print $10; exit }'
  )"
  [[ "$actual_fingerprint" == "$FINGERPRINT" ]] ||
    fail_status "RPM signing key fingerprint mismatch"
  rpm -q gpg-pubkey --qf '%{VERSION}\n' |
    grep -Fqi "${FINGERPRINT: -8}" ||
    fail_status "RPM signing key is not trusted by the package database"
  manager=dnf
  command -v dnf >/dev/null 2>&1 || manager=yum
  rm -rf "$DOWNLOAD_DIR"
  install -d -m 0700 "$DOWNLOAD_DIR" "$DOWNLOAD_DIR/repos"
  trap 'rm -rf "$DOWNLOAD_DIR"' EXIT
  repo_id="sadapp-$channel"
  isolated_repo="$DOWNLOAD_DIR/repos/sadapp.repo"
  printf '[%s]\nname=SadApp Host Agent (%s)\nbaseurl=%s/%s\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/sadapp-archive-keyring.asc\n' \
    "$repo_id" "$channel" "$RPM_URL" "$channel" > "$isolated_repo"
  chmod 0600 "$isolated_repo"
  download_args=(
    "--setopt=reposdir=$DOWNLOAD_DIR/repos"
    --disablerepo='*'
    --enablerepo="$repo_id"
    --refresh
    --downloadonly
    --downloaddir="$DOWNLOAD_DIR"
    -y
    "$PACKAGE-$target_version"
  )
  "$manager" "${download_args[@]}" ||
    fail_status "RPM download of the exact package version failed"
  mapfile -d '' packages < <(find "$DOWNLOAD_DIR" -maxdepth 1 -type f -name '*.rpm' -print0)
  [[ "${#packages[@]}" -eq 1 ]] ||
    fail_status "RPM download did not produce exactly one package artifact"
  artifact="${packages[0]}"
  [[ "$(sha256sum "$artifact" | awk '{print $1}')" == "$package_sha256" ]] ||
    fail_status "RPM package SHA-256 mismatch"
  rpm_identity="$(rpm -qp --qf '%{NAME}\n%{VERSION}-%{RELEASE}\n' "$artifact")"
  [[ "$(sed -n '1p' <<<"$rpm_identity")" == "$PACKAGE" ]] ||
    fail_status "RPM package identity mismatch"
  [[ "$(sed -n '2p' <<<"$rpm_identity")" == "$target_version" ]] ||
    fail_status "RPM package version mismatch"
  if "$manager" --disablerepo='*' install -y -- "$artifact"; then
    write_status SUCCEEDED "Package manager verified and installed the signed package"
    rm -f "$REQUEST"
    exit 0
  fi
else
  fail_status "Fixed signed package repository configuration was not found"
fi

fail_status "Package manager rejected the requested version"
