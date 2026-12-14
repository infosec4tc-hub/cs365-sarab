#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
#
# CS365 Sarab Community Edition installer for Ubuntu Server 22.04 / 24.04.
#   sudo bash install.sh            install and start
#   sudo bash install.sh --tls      also open an HTTPS fake door on 8443 with a self-signed certificate
#   sudo bash install.sh --no-start install files only (used in containers and CI)
#   sudo bash install.sh --public sarab.example.com
#                                   open the dashboard at https://sarab.example.com behind a login
#                                   (the installer also asks this question when run in a terminal)
set -euo pipefail

TLS=0; START=1; PUBLIC=""; ASK=1
while [ $# -gt 0 ]; do
  case "$1" in
    --tls) TLS=1 ;;
    --no-start) START=0 ;;
    --public) shift; PUBLIC="${1:-}"; [ -n "$PUBLIC" ] || { echo "--public needs a domain name" >&2; exit 2; } ;;
    --public=*) PUBLIC="${1#--public=}" ;;
    --no-questions) ASK=0 ;;
    -h|--help) sed -n '5,12p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
  shift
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
  # v0.8.2: named after this machine, like the certificate a real server's admin would make, not a fixed name
  # every copy of Sarab shares. Set SARAB_TLS_NAME to use another name.
  TLS_NAME="${SARAB_TLS_NAME:-$(hostname -f 2>/dev/null || hostname)}"
  TLS_NAME="$(printf '%s' "$TLS_NAME" | tr -cd 'A-Za-z0-9.-' | cut -c1-63)"
  [ -n "$TLS_NAME" ] || TLS_NAME="localhost"
  openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=$TLS_NAME" -addext "subjectAltName=DNS:$TLS_NAME" \
    -keyout /etc/sarab/tls.key -out /etc/sarab/tls.crt >/dev/null 2>&1
  chown root:sarab /etc/sarab/tls.key /etc/sarab/tls.crt
  chmod 0640 /etc/sarab/tls.key /etc/sarab/tls.crt
  sed -i -e 's#^tls_ports =.*#tls_ports = 8443#' -e 's#^tls_cert =.*#tls_cert = /etc/sarab/tls.crt#' \
         -e 's#^tls_key =.*#tls_key = /etc/sarab/tls.key#' /etc/sarab/sarab.conf
fi

# ------------------------------------------------------------------ dashboard on the internet (optional)
CONF=/etc/sarab/sarab.conf
current_public="$(sed -n 's/^public_host *= *//p' "$CONF" | head -1 | tr -d ' ')"
if [ -z "$PUBLIC" ] && [ -z "$current_public" ] && [ "$ASK" -eq 1 ] && [ -t 0 ]; then
  printf '\nOpen the dashboard on the internet with HTTPS and a login? (needs a domain name) [y/N] '
  read -r answer || answer=""
  case "$answer" in
    y|Y|yes|YES) printf 'Domain name for the dashboard, for example sarab.example.com: '; read -r PUBLIC || PUBLIC="" ;;
  esac
fi
PUBLIC="$(printf '%s' "$PUBLIC" | tr 'A-Z' 'a-z' | sed 's#^https\?://##; s#/.*##; s#\.$##')"
if [ -n "$PUBLIC" ]; then
  printf '%s' "$PUBLIC" | grep -Eq '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$' || die "'$PUBLIC' is not a domain name."
  say "Opening the dashboard at https://$PUBLIC"
  if grep -q '^public_host' "$CONF"; then
    sed -i "s#^public_host *=.*#public_host = $PUBLIC#" "$CONF"
  else
    sed -i "/^\[dashboard\]/a public_host = $PUBLIC" "$CONF"
  fi
  command -v ss >/dev/null || apt-get install -y -qq iproute2 >/dev/null 2>&1 || true
  if ! { sarab --config "$CONF" check 2>/dev/null || true; } | grep -q 'login set for'; then
    if [ -t 0 ]; then
      echo "Choose the dashboard login. The password is stored only as a salted hash."
      until sarab --config "$CONF" dashboard-login; do echo "Let's try that again."; done
    else
      echo "No terminal to ask for a password. Set the login later with: sudo sarab dashboard-login"
    fi
  fi
  busy443="$(ss -Hltnp 'sport = :443' 2>/dev/null | head -1 || true)"
  busy80="$(ss -Hltnp 'sport = :80' 2>/dev/null | head -1 || true)"
  caddy_owned=0
  { [ -z "$busy443" ] || printf '%s' "$busy443" | grep -q '"caddy"'; } && caddy_owned=1
  if [ "$caddy_owned" -eq 1 ] && { [ -z "$busy80" ] || printf '%s' "$busy80" | grep -q '"caddy"'; }; then
    if ! command -v caddy >/dev/null; then
      say "Installing Caddy (HTTPS with a free, auto-renewed certificate)"
      apt-get update -qq && apt-get install -y -qq caddy >/dev/null || die "Could not install Caddy. Install it, then run this again."
    fi
    install -d /etc/caddy
    touch /etc/caddy/Caddyfile
    if grep -q '^:80 {' /etc/caddy/Caddyfile && grep -q 'file_server' /etc/caddy/Caddyfile && ! grep -q 'sarab' /etc/caddy/Caddyfile; then
      : > /etc/caddy/Caddyfile   # the package's welcome page only: replace it
    fi
    sed -i '/# BEGIN CS365 Sarab dashboard/,/# END CS365 Sarab dashboard/d' /etc/caddy/Caddyfile
    cat >> /etc/caddy/Caddyfile <<CADDY
# BEGIN CS365 Sarab dashboard
$PUBLIC {
	encode gzip
	reverse_proxy 127.0.0.1:8844
}
# END CS365 Sarab dashboard
CADDY
    caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null 2>&1 || die "The Caddy configuration did not validate: see /etc/caddy/Caddyfile"
    if command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then
      systemctl enable caddy >/dev/null 2>&1 || true
      systemctl reload caddy 2>/dev/null || systemctl restart caddy
    fi
    PROXY_NOTE="Caddy serves https://$PUBLIC and gets its certificate as soon as the DNS record points here."
  else
    PROXY_NOTE="Ports 80/443 are already used by another web server, so Caddy was not installed.
     Add this site to that web server (Caddy example; for nginx use proxy_pass http://127.0.0.1:8844
     with proxy_set_header Host \$host and X-Forwarded-For):
         $PUBLIC {
             reverse_proxy 127.0.0.1:8844
         }
     If that proxy runs in Docker, add the Docker bridge address to [dashboard] bind and trusted_proxies.
     See docs/install-ubuntu.md, section \"Open the dashboard on a domain\"."
  fi
  SERVER_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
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

cat <<'DONE'

CS365 Sarab is installed.

  1. Open the fake doors to the internet (example with ufw):
       sudo ufw allow 8080/tcp && sudo ufw allow 2222/tcp && sudo ufw allow 2323/tcp
       sudo ufw allow 6379/tcp
       for p in 21 25 445 3306 3389 9200; do sudo ufw allow $p/tcp; done
  2. Tell Sarab what you really run and where to send alerts:
       sudo nano /etc/sarab/sarab.conf      then      sudo systemctl restart sarab
  3. See every defence fire (local only, safe):
       sarab demo                           narrated, add --lang ar or --lang both
       sarab simulate ai-swarm              a simulated AI attack on THIS installed copy
  4. Watch it:
       sudo journalctl -u sarab -f          live alerts
       sudo sarab report                    plain-language summary
       ssh -L 8844:127.0.0.1:8844 you@this-server     then open http://127.0.0.1:8844 on your laptop

  Never run Sarab on a server that holds real data. Give it its own small machine.
DONE

if [ -n "$PUBLIC" ]; then
  cat <<PUB
  Dashboard on the internet:
     https://$PUBLIC   (sign in with the login you just chose)
     DNS: add an A record for $PUBLIC pointing to ${SERVER_IP:-the public IP of this server}.
          On Cloudflare, set it to "DNS only" (grey cloud) so the certificate can be issued.
     $PROXY_NOTE
     Change the password in the dashboard (Settings) or reset it with: sudo sarab dashboard-login
PUB
fi
