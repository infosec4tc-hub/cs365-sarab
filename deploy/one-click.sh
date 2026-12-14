#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
#
# One-click CS365 Sarab on a fresh Ubuntu 22.04 / 24.04 cloud server.
#   curl -fsSL https://raw.githubusercontent.com/infosec4tc-hub/cs365-sarab/main/deploy/one-click.sh | sudo bash
#   sudo PUBLIC=sarab.example.com bash one-click.sh     also open the dashboard at https://sarab.example.com
#   sudo REPO=<your licensed repository URL> bash one-click.sh   install the paid edition you are licensed for
# It installs git, clones Sarab to /opt/cs365-sarab-src and runs install.sh without questions.
# It never opens firewall ports by itself: open the fake doors in your cloud firewall afterwards (see docs/one-click-deploy.md).
set -euo pipefail
REPO="${REPO:-https://github.com/infosec4tc-hub/cs365-sarab.git}"
BRANCH="${BRANCH:-main}"
DEST="${DEST:-/opt/cs365-sarab-src}"
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo." >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive
command -v git >/dev/null || { apt-get update -q && apt-get install -y -q git python3; }
if [ -d "$DEST/.git" ]; then
  git -C "$DEST" fetch -q origin "$BRANCH" && git -C "$DEST" checkout -q "$BRANCH" && git -C "$DEST" reset -q --hard "origin/$BRANCH"
else
  git clone -q --branch "$BRANCH" "$REPO" "$DEST"
fi
ARGS=(--no-questions)
[ -n "${PUBLIC:-}" ] && ARGS+=(--public "$PUBLIC")
bash "$DEST/install.sh" "${ARGS[@]}"
echo
echo "CS365 Sarab is running. Check it with: sudo sarab check"
[ -n "${PUBLIC:-}" ] && echo "Dashboard: https://$PUBLIC  Choose its login first, on this server: sudo sarab dashboard-login"
echo "Next: open the fake-door ports in your cloud firewall, then set up Telegram alerts (docs/one-click-deploy.md)."
