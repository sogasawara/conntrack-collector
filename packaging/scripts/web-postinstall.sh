#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  if systemctl is-active --quiet conntrack-collector-web.service; then
    systemctl restart conntrack-collector-web.service >/dev/null 2>&1 || true
  fi
fi
# The service needs two admin-provided files and will refuse to start without
# them, so say so at install time rather than leaving it to a failed start.
missing=""
[ -e /etc/conntrack-collector/web.json ] || missing="$missing /etc/conntrack-collector/web.json"
[ -e /etc/conntrack-collector/clickhouse.env ] || missing="$missing /etc/conntrack-collector/clickhouse.env"
if [ -n "$missing" ]; then
  echo "conntrack-collector-web: create these before starting the service:$missing"
  echo "  templates: /etc/conntrack-collector/web.example.json and"
  echo "  /usr/share/doc/conntrack-collector-web/clickhouse.env.example"
  echo "  (set a sign-in method in web.json; see /usr/share/doc/conntrack-collector-web/README.md)"
fi
