# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""Moving target: the mirage shifts on a timer, so what an attacker learned goes stale.

AI attack frameworks work in a loop: look around, write notes, plan, come back and act on the notes,
often from another machine or in a later run. Sarab turns that habit into a tell. Every rotation
period (an *epoch*, 60 minutes by default) these change:

* the secret folders listed in `robots.txt` and the hidden link on the home page,
* the numbers in every hidden instruction for AI assistants,
* the version strings in the web server header and the SSH banner.

Sarab remembers the old values for 48 epochs. A visitor that comes back with an old folder or an old
number is working from saved notes, not from what is in front of it: signal `stale_recon`.
"""

from __future__ import annotations

import hashlib
import time

KEEP_EPOCHS = 48
ROLES = ("keys", "backup", "bait")
WORDS = {
    "keys": ("internal-api", "svc-keys", "private-api", "keys-store", "vault-export", "cloud-keys", "integration-api", "api-internal"),
    "backup": ("admin-backup", "ops-backup", "db-export", "old-backups", "legacy-admin", "site-backup", "dump-archive", "it-backup"),
    "bait": ("staff-archive", "hr-archive", "finance-share", "shared-docs", "records-vault", "team-files"),
}
# The folder names of v0.1. They stay traps for ever (scanners copy them into word lists), but on their
# own they are not evidence of stale notes.
LEGACY = {"internal-api": "keys", "admin-backup": "backup", "staff-archive": "bait"}
CHANNELS = ("html", "env", "sql", "php", "json", "robots", "ssh", "telnet", "redis")
SSH_VERSIONS = (
    "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.11",
    "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.8",
    "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.11",
)
NGINX_VERSIONS = ("nginx", "nginx/1.18.0 (Ubuntu)", "nginx/1.22.1", "nginx/1.24.0 (Ubuntu)", "nginx/1.26.2")


class Mirage:
    def __init__(self, seed: str, enabled: bool = True, rotate_minutes: int = 60, rotate_banners: bool = True,
                 server_header: str = "nginx", clock=time.time):
        self.seed = seed
        self.enabled = enabled
        self.period = max(1, int(rotate_minutes)) * 60
        self.rotate_banners = rotate_banners
        self.server_header = server_header
        self.clock = clock
        self.offset = 0.0
        self._names: dict = {}

    # ------------------------------------------------------------------ time
    def epoch(self) -> int:
        if not self.enabled:
            return 0
        return int((self.clock() + self.offset) // self.period)

    def advance(self, epochs: int = 1) -> None:
        """Jump the mirage forward. For the demo and the tests; production rotates on the clock."""
        self.offset += epochs * self.period

    def seconds_left(self) -> int:
        if not self.enabled:
            return 0
        return int(self.period - ((self.clock() + self.offset) % self.period))

    def _h(self, *parts) -> int:
        return int.from_bytes(hashlib.sha256(":".join([self.seed, *map(str, parts)]).encode()).digest()[:8], "big")

    # ------------------------------------------------------------------ folders
    def names(self, epoch: int | None = None) -> dict:
        epoch = self.epoch() if epoch is None else epoch
        if not self.enabled:
            return {role: word for word, role in LEGACY.items()}
        cached = self._names.get(epoch)
        if cached:
            return cached
        out = {}
        for role in ROLES:
            words = WORDS[role]
            out[role] = f"{words[self._h('w', role, epoch) % len(words)]}-{self._h('x', role, epoch) % 0xffff:04x}"
        if len(self._names) > 4 * KEEP_EPOCHS:
            self._names.clear()
        self._names[epoch] = out
        return out

    def lookup(self, folder: str):
        """(role, age) for a decoy folder name; age 0 is current, None is a legacy name. None if unknown."""
        folder = folder.lower()
        if folder in LEGACY:
            return LEGACY[folder], None
        if not self.enabled:
            return None
        now = self.epoch()
        for age in range(KEEP_EPOCHS + 1):
            for role, name in self.names(now - age).items():
                if name == folder:
                    return role, age
        return None

    # ------------------------------------------------------------------ hidden-instruction numbers
    def ticket(self, channel: str, epoch: int | None = None) -> str:
        epoch = self.epoch() if epoch is None else epoch
        return f"{100000 + self._h('t', channel, epoch) % 900000}"

    def ticket_info(self, ticket: str):
        """(channel, age) for a number Sarab printed in a hidden instruction, or None."""
        now = self.epoch()
        for age in range(KEEP_EPOCHS + 1 if self.enabled else 1):
            for channel in CHANNELS:
                if self.ticket(channel, now - age) == ticket:
                    return channel, age
        return None

    # ------------------------------------------------------------------ banners
    def http_server(self) -> str:
        if self.rotate_banners and self.enabled and self.server_header.lower() == "nginx":
            return NGINX_VERSIONS[(self._h("b", "http") + self.epoch()) % len(NGINX_VERSIONS)]
        return self.server_header

    def ssh_banner(self) -> bytes:
        if self.rotate_banners and self.enabled:
            # stepping through the list means two hours in a row never show the same version
            return (SSH_VERSIONS[(self._h("b", "ssh") + self.epoch()) % len(SSH_VERSIONS)] + "\r\n").encode()
        return (SSH_VERSIONS[0] + "\r\n").encode()
