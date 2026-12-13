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

import collections
import hashlib
import threading
import time

KEEP_EPOCHS = 48
REGISTRY_SIZE = 50000   # v0.8.1: tickets shown, remembered so a ticket used from another address names who saw it
ROLES = ("keys", "backup", "bait")
WORDS = {
    "keys": ("internal-api", "svc-keys", "private-api", "keys-store", "vault-export", "cloud-keys", "integration-api", "api-internal"),
    "backup": ("admin-backup", "ops-backup", "db-export", "old-backups", "legacy-admin", "site-backup", "dump-archive", "it-backup"),
    "bait": ("staff-archive", "hr-archive", "finance-share", "shared-docs", "records-vault", "team-files"),
}
# The folder names of v0.1. They stay traps for ever (scanners copy them into word lists), but on their
# own they are not evidence of stale notes.
LEGACY = {"internal-api": "keys", "admin-backup": "backup", "staff-archive": "bait"}
CHANNELS = ("html", "env", "sql", "php", "json", "robots", "ssh", "telnet", "redis", "ftp", "smtp", "elasticsearch")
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
        self.anchor_ssh = ""            # v0.8.1: the real SSH version line of this host, when anchored
        self._shown: collections.OrderedDict = collections.OrderedDict()   # ticket -> (ip, channel, epoch, ts)
        self._lock = threading.Lock()
        self._pending: dict = {}        # ip -> tickets shown since its last logged event (B6)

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
    def ticket(self, channel: str, epoch: int | None = None, ip: str = "") -> str:
        """The number in a hidden instruction. v0.8.1: per visitor, so a number used from another address
        shows which address it was shown to (two machines of one attacker, or notes passed on)."""
        epoch = self.epoch() if epoch is None else epoch
        value = f"{100000 + self._h('t', channel, epoch, ip) % 900000}" if ip else f"{100000 + self._h('t', channel, epoch) % 900000}"
        if ip:
            with self._lock:
                self._shown[value] = (ip, channel, epoch, self.clock())
                self._shown.move_to_end(value)
                while len(self._shown) > REGISTRY_SIZE:
                    self._shown.popitem(last=False)
                waiting = self._pending.setdefault(ip, [])
                if value not in waiting and len(waiting) < 8:
                    waiting.append(value)
                if len(self._pending) > 20000:
                    self._pending.clear()
        return value

    def pop_shown(self, ip: str) -> list:
        """The numbers shown to this address since its last logged event; the event log records them."""
        with self._lock:
            return self._pending.pop(ip, [])

    def ticket_info(self, ticket: str, ip: str = ""):
        """(channel, age, shown_to) for a number Sarab printed, or None. shown_to is the address it was shown
        to ("" when not known); age 0 is the current rotation period."""
        now = self.epoch()
        with self._lock:
            known = self._shown.get(ticket)
        if known:
            shown_to, channel, epoch, _ = known
            return channel, max(0, now - epoch), shown_to
        epochs = range(KEEP_EPOCHS + 1 if self.enabled else 1)
        if ip:   # shown before a restart: the requester's own number still matches
            for age in epochs:
                for channel in CHANNELS:
                    if self.ticket_for(channel, now - age, ip) == ticket:
                        return channel, age, ip
        for age in epochs:   # numbers of 0.8.0 and older (one per channel, not per visitor)
            for channel in CHANNELS:
                if self.ticket_for(channel, now - age) == ticket:
                    return channel, age, ""
        return None

    def ticket_for(self, channel: str, epoch: int, ip: str = "") -> str:
        """The number without remembering it as shown."""
        return f"{100000 + self._h('t', channel, epoch, ip) % 900000}" if ip else f"{100000 + self._h('t', channel, epoch) % 900000}"

    # ------------------------------------------------------------------ banners
    def http_server(self) -> str:
        if self.rotate_banners and self.enabled and self.server_header.lower() == "nginx":
            return NGINX_VERSIONS[(self._h("b", "http") + self.epoch()) % len(NGINX_VERSIONS)]
        return self.server_header

    def ssh_banner(self) -> bytes:
        if self.anchor_ssh:   # v0.8.1: the same version as the real SSH on this host, never a second one
            return (self.anchor_ssh + "\r\n").encode()
        if self.rotate_banners and self.enabled:
            # stepping through the list means two hours in a row never show the same version
            return (SSH_VERSIONS[(self._h("b", "ssh") + self.epoch()) % len(SSH_VERSIONS)] + "\r\n").encode()
        return (SSH_VERSIONS[0] + "\r\n").encode()
