#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Removes CS365 Sarab. Logs and configuration are kept unless you pass --purge.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo." >&2; exit 1; }
if command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then
  systemctl disable --now sarab 2>/dev/null || true
fi
rm -f /etc/systemd/system/sarab.service /usr/local/bin/sarab /etc/logrotate.d/sarab
rm -rf /opt/sarab
command -v systemctl >/dev/null && [ -d /run/systemd/system ] && systemctl daemon-reload || true
if [ "${1:-}" = "--purge" ]; then
  rm -rf /etc/sarab /var/lib/sarab /var/log/sarab
  id sarab >/dev/null 2>&1 && userdel sarab || true
  echo "Sarab removed, including configuration and logs."
else
  echo "Sarab removed. Kept: /etc/sarab, /var/lib/sarab, /var/log/sarab (use --purge to delete them)."
fi
