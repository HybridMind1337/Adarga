#!/bin/sh
set -eu

# On full removal (not upgrade), stop the service and flush Adarga-owned firewall rules.
if [ "${1:-}" = "remove" ] || [ "${1:-}" = "0" ]; then
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl stop adarga.service 2>/dev/null || true
    systemctl disable adarga.service 2>/dev/null || true
  fi
  if command -v adarga >/dev/null 2>&1; then
    adarga uninstall 2>/dev/null || true
  fi
fi
