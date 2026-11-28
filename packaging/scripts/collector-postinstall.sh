#!/bin/sh
set -e
if command -v sysctl >/dev/null 2>&1 && [ -f /etc/sysctl.d/99-conntrack-collector.conf ]; then
  sysctl -p /etc/sysctl.d/99-conntrack-collector.conf >/dev/null 2>&1 || true
fi
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  if systemctl is-active --quiet conntrack-collector.service; then
    systemctl restart conntrack-collector.service >/dev/null 2>&1 || true
  fi
fi
