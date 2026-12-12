#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
#
# CS365 Sarab installer for Ubuntu Server 22.04 / 24.04.
#   sudo bash install.sh            install and start
#   sudo bash install.sh --tls      also open an HTTPS fake door on 8443 with a self-signed certificate
#   sudo bash install.sh --firewall also close the fake doors to isolated attackers with nftables (optional)
#   sudo bash install.sh --no-start install files only (used in containers and CI)
set -euo pipefail

TLS=0; START=1; FIREWALL=0
for arg in "$@"; do
  case "$arg" in
    --tls) TLS=1 ;;
    --firewall) FIREWALL=1 ;;
    --no-start) START=0 ;;
    -h|--help) sed -n '5,10p' "$0"; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

say() { printf '\n\033[1;36m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Run with sudo: sudo bash install.sh"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -d "$HERE/sarab" ] || die "Run this script from inside the cs365-sarab folder."

. /etc/os-release 2>/dev/null || true
[ "${ID:-}" = "ubuntu" ] || echo "Note: this installer is written for Ubuntu. Detected: ${PRETTY_NAME:-unknown}. Continuing."
command -v python3 >/dev/null || die "python3 is missing. Run: sudo apt-get install -y python3"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || die "Python 3.9 or newer is required."

say "Creating the 'sarab' system user (no login, no home)"
id sarab >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin sarab

say "Installing program files to /opt/sarab"
install -d -m 0755 /opt/sarab
rm -rf /opt/sarab/sarab
cp -r "$HERE/sarab" /opt/sarab/sarab
find /opt/sarab -name '__pycache__' -type d -prune -exec rm -rf {} +
chown -R root:root /opt/sarab
chmod -R go-w /opt/sarab
cat > /usr/local/bin/sarab <<'WRAP'
#!/bin/sh
PYTHONPATH=/opt/sarab exec /usr/bin/env python3 -m sarab "$@"
WRAP
chmod 0755 /usr/local/bin/sarab

say "Creating data and log folders"
install -d -m 0750 -o sarab -g sarab /var/lib/sarab /var/log/sarab
install -d -m 0750 -o root -g sarab /etc/sarab

if [ ! -f /etc/sarab/sarab.conf ]; then
  say "Writing /etc/sarab/sarab.conf"
  install -m 0640 -o root -g sarab "$HERE/config/sarab.conf.example" /etc/sarab/sarab.conf
  sed -i "s/^name = .*/name = sarab-$(hostname -s 2>/dev/null || echo 01)/" /etc/sarab/sarab.conf
else
  say "Keeping your existing /etc/sarab/sarab.conf"
fi

if [ "$TLS" -eq 1 ] && [ ! -f /etc/sarab/tls.key ]; then
  command -v openssl >/dev/null || die "--tls needs openssl. Run: sudo apt-get install -y openssl"
  say "Creating a self-signed certificate for the HTTPS fake door"
  openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=portal.internal" \
    -keyout /etc/sarab/tls.key -out /etc/sarab/tls.crt >/dev/null 2>&1
  chown root:sarab /etc/sarab/tls.key /etc/sarab/tls.crt
  chmod 0640 /etc/sarab/tls.key /etc/sarab/tls.crt
  sed -i -e 's#^tls_ports =.*#tls_ports = 8443#' -e 's#^tls_cert =.*#tls_cert = /etc/sarab/tls.crt#' \
         -e 's#^tls_key =.*#tls_key = /etc/sarab/tls.key#' /etc/sarab/sarab.conf
fi

say "Checking the configuration"
sarab --config /etc/sarab/sarab.conf check

say "Running the self-test (local only, takes a few seconds)"
if command -v runuser >/dev/null; then
  runuser -u sarab -- /usr/local/bin/sarab selftest
else
  sarab selftest
fi

if [ -d /etc/logrotate.d ]; then
  install -m 0644 "$HERE/packaging/sarab.logrotate" /etc/logrotate.d/sarab
fi

if [ "$START" -eq 1 ] && command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then
  say "Installing and starting the service"
  install -m 0644 "$HERE/packaging/sarab.service" /etc/systemd/system/sarab.service
  systemctl daemon-reload
  systemctl enable sarab
  systemctl restart sarab   # restart, not just start, so an upgrade runs the new code
  sleep 2
  systemctl --no-pager --lines=12 status sarab || true
else
  install -d /etc/systemd/system 2>/dev/null && install -m 0644 "$HERE/packaging/sarab.service" /etc/systemd/system/sarab.service || true
  say "Service not started (no systemd here or --no-start). Start by hand with: sarab --config /etc/sarab/sarab.conf run"
fi

if [ "$FIREWALL" -eq 1 ]; then
  say "Optional hard block: closing the fake doors to isolated addresses with nftables (table inet sarab)"
  command -v nft >/dev/null || { apt-get install -y nftables >/dev/null 2>&1 || die "--firewall needs nftables. Run: sudo apt-get install -y nftables"; }
  for unit in sarab-firewall.service sarab-firewall.path sarab-firewall.timer; do
    install -m 0644 "$HERE/integrations/nftables/$unit" "/etc/systemd/system/$unit"
  done
  sarab --config /etc/sarab/sarab.conf firewall
  if [ "$START" -eq 1 ] && command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl enable --now sarab-firewall.path sarab-firewall.timer
  fi
fi

cat <<'DONE'

CS365 Sarab is installed.

  1. Open the fake doors to the internet (example with ufw):
       sudo ufw allow 8080/tcp && sudo ufw allow 2222/tcp && sudo ufw allow 2323/tcp
       sudo ufw allow 6379/tcp && sudo ufw allow 502/tcp
  2. Tell Sarab what you really run and where to send alerts:
       sudo nano /etc/sarab/sarab.conf      then      sudo systemctl restart sarab
  3. See every defence fire (local only, safe):
       sarab demo                           narrated, add --lang ar or --lang both
       sarab simulate ai-swarm              a simulated AI attack on THIS installed copy
  4. Watch it:
       sudo journalctl -u sarab -f          live alerts
       sudo sarab report                    plain-language summary
       sudo sarab blocklist                 addresses isolated right now
       ssh -L 8844:127.0.0.1:8844 you@this-server     then open http://127.0.0.1:8844 on your laptop

  Never run Sarab on a server that holds real data. Give it its own small machine.
DONE
