#!/bin/sh
set -eu

install -d -m 0700 /var/lib/sadapp-host-agent

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload
  systemctl enable sadapp-host-agent.service >/dev/null
  systemctl enable --now sadapp-host-agent-updater.timer >/dev/null
  if systemctl is-active --quiet sadapp-host-agent.service; then
    systemctl restart sadapp-host-agent.service
  fi
fi