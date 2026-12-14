# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""Dashboard login: password hashing, sessions and a lockout for repeated wrong passwords.

The password is never stored, only a PBKDF2-SHA256 hash (600 000 rounds, random salt) in a small file that the
service user can read but not change: ``<login name>:pbkdf2_sha256$<rounds>$<salt>$<hash>``. Write it with
``sudo sarab dashboard-login``. A session ends after a set time without activity (30 minutes unless changed in
Settings) and after 12 hours at most. Sessions are kept in ``<data_dir>/dashboard-sessions.json`` (mode 0600, only
a hash of each token), so restarting or updating Sarab does not sign anyone out.

The signed-in operator can also change the password from the dashboard Settings page. The service cannot write
the root-owned file, so that new hash goes to ``<data_dir>/dashboard-password.login`` (mode 0600), which wins
over the first file. ``sudo sarab dashboard-login`` on the server is the reset: it writes the first file again and
removes the dashboard-set one, so a forgotten password is never a lock-out.
"""

from __future__ import annotations

import base64
import json
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import time

ROUNDS = 600_000
SESSION_SECONDS = 12 * 3600          # longest a session can last, whatever the activity
IDLE_MINUTES = 30                    # default: signed out after this long without activity
MAX_SESSIONS = 200
FAIL_WINDOW = 600        # wrong passwords are counted over 10 minutes
FAIL_LIMIT = 5           # per address
GLOBAL_FAIL_LIMIT = 30   # all addresses together: from here every attempt is slowed down (never refused)
LOCK_SECONDS = 900
MAX_DELAY = 10.0         # longest wait before a password is checked
MAX_TRACKED = 5000       # addresses with wrong passwords remembered at once
NAME_OK = re.compile(r"[A-Za-z0-9._@-]{1,64}")


def hash_password(password: str, rounds: int = ROUNDS) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds)
    b64 = lambda raw: base64.b64encode(raw).decode("ascii")
    return f"pbkdf2_sha256${rounds}${b64(salt)}${b64(digest)}"


def check_password(password: str, stored: str) -> bool:
    try:
        scheme, rounds, salt, digest = stored.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        got = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), base64.b64decode(salt), int(rounds))
        return hmac.compare_digest(got, base64.b64decode(digest))
    except (ValueError, TypeError):
        return False


def read_login(path: str):
    """(name, hash) from the login file, or None when there is no usable file."""
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#") and ":" in line:
                    name, stored = line.split(":", 1)
                    if NAME_OK.fullmatch(name) and stored.startswith("pbkdf2_sha256$"):
                        return name, stored
    except OSError:
        pass
    return None


def write_login(path: str, name: str, password: str, group_id: int | None = None, mode: int = 0o640) -> None:
    """Write the login file atomically: owner root (or whoever runs this), readable by the service group only."""
    if not NAME_OK.fullmatch(name):
        raise ValueError("login name: letters, digits and . _ @ - only, up to 64 characters")
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("# CS365 Sarab dashboard login. Reset it with: sudo sarab dashboard-login\n")
        fh.write(f"{name}:{hash_password(password)}\n")
    os.chmod(tmp, mode)
    if group_id is not None:
        try:
            os.chown(tmp, -1, group_id)
        except OSError:
            pass
    os.replace(tmp, path)


def client_address(peer: str, headers: dict, trusted) -> str:
    """The visitor's address. X-Forwarded-For is believed only from a trusted reverse proxy."""
    try:
        peer_ip = ipaddress.ip_address(peer)
    except ValueError:
        return peer
    if any(peer_ip in net for net in trusted):
        hops = [h.strip() for h in headers.get("x-forwarded-for", "").split(",") if h.strip()]
        for hop in reversed(hops):
            try:
                ip = ipaddress.ip_address(hop)
            except ValueError:
                break
            if not any(ip in net for net in trusted):
                return str(ip)
    return str(peer_ip)


class Gate:
    """Sessions and the wrong-password lockout. Everything is in memory.

    v0.8.2 (M2): the lockout is per address only. Wrong passwords from many addresses together slow every
    attempt down instead of refusing everyone, so nobody can lock the owner out. Addresses for which `exempt`
    is true ([trust] ignore_ips) are never locked out, only slowed down."""

    def __init__(self, login_path: str, override_path: str = "", store_path: str = "", idle_minutes: int = IDLE_MINUTES,
                 exempt=None):
        self.exempt = exempt or (lambda who: False)
        self.login_path = login_path
        self.override_path = override_path
        self.store_path = store_path
        self.idle_seconds = max(5, min(720, int(idle_minutes))) * 60
        self.sessions: dict[str, list] = {}      # sha256(token) -> [idle deadline, absolute deadline]
        self._saved_at = 0.0
        self._load()
        self.fails: dict[str, list[float]] = {}
        self.locked: dict[str, float] = {}
        self.global_fails: list[float] = []

    def login(self):
        main = read_login(self.login_path)
        if main is None:
            return None          # no login set (or removed with --remove): a dashboard-set password alone never counts
        if self.override_path:
            return read_login(self.override_path) or main
        return main

    def _fail(self, who: str, now: float) -> None:
        if who not in self.fails and len(self.fails) >= MAX_TRACKED:
            self.fails.pop(next(iter(self.fails)))
        self.fails.setdefault(who, []).append(now)
        self.global_fails.append(now)
        del self.global_fails[:-1000]
        if len(self.fails[who]) >= FAIL_LIMIT and not self.exempt(who):
            self.locked[who] = now + LOCK_SECONDS
            print(f"sarab: dashboard login locked for {who} after {FAIL_LIMIT} wrong passwords", flush=True)

    def delay(self, who: str) -> float:
        """Seconds to wait before checking a password from this address: grows with its own wrong passwords,
        and a little with everyone's when many addresses guess at once."""
        now = time.time()
        self._prune(now)
        own = len(self.fails.get(who, ()))
        wait = 0.0 if own == 0 else min(MAX_DELAY, 0.5 * 2 ** (own - 1))
        if len(self.global_fails) >= GLOBAL_FAIL_LIMIT:
            wait += min(MAX_DELAY / 2, 0.1 * (len(self.global_fails) - GLOBAL_FAIL_LIMIT + 10))
        return min(MAX_DELAY, wait)

    @staticmethod
    def _key(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def set_idle_minutes(self, minutes: int) -> None:
        self.idle_seconds = max(5, min(720, int(minutes))) * 60

    def _load(self) -> None:
        if not self.store_path:
            return
        try:
            with open(self.store_path, encoding="utf-8") as fh:
                data = json.load(fh)
            now = time.time()
            self.sessions = {k: [float(v[0]), float(v[1])] for k, v in data.items()
                             if re.fullmatch(r"[0-9a-f]{64}", k) and float(v[0]) > now and float(v[1]) > now}
        except (OSError, ValueError, TypeError, IndexError, AttributeError):
            self.sessions = {}

    def _save(self, now: float) -> None:
        self._saved_at = now
        if not self.store_path:
            return
        tmp = self.store_path + ".tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self.sessions, fh)
            os.replace(tmp, self.store_path)
        except OSError:
            pass

    def _new_session(self, now: float) -> str:
        self._prune(now)
        if len(self.sessions) >= MAX_SESSIONS:
            oldest = min(self.sessions, key=lambda k: self.sessions[k][0])
            del self.sessions[oldest]
        token = secrets.token_urlsafe(32)
        self.sessions[self._key(token)] = [now + self.idle_seconds, now + SESSION_SECONDS]
        self._save(now)
        return token

    def change_password(self, who: str, current: str, new: str, again: str):
        """Change the password from the dashboard. Returns (code, new session token or None).

        code: ok, locked, wrong (current password), mismatch, short, same, unavailable, failed.
        On success every other session is signed out and the caller gets a fresh session.
        """
        now = time.time()
        if self.is_locked(who):
            return "locked", None
        login = self.login()
        if login is None or not self.override_path:
            return "unavailable", None
        if not check_password(current, login[1]):
            self._fail(who, now)
            return ("locked" if self.is_locked(who) else "wrong"), None
        self.fails.pop(who, None)
        if new != again:
            return "mismatch", None
        if len(new) < 10:
            return "short", None
        if new == current:
            return "same", None
        try:
            write_login(self.override_path, login[0], new, None, 0o600)
        except OSError:
            return "failed", None
        self.sessions.clear()
        self._save(now)
        return "ok", self._new_session(now)

    def enabled(self) -> bool:
        return self.login() is not None

    def _prune(self, now: float) -> None:
        self.sessions = {k: v for k, v in self.sessions.items() if v[0] > now and v[1] > now}
        self.global_fails = [t for t in self.global_fails if now - t < FAIL_WINDOW]
        for key in list(self.fails):
            self.fails[key] = [t for t in self.fails[key] if now - t < FAIL_WINDOW]
            if not self.fails[key]:
                del self.fails[key]
        for key in [k for k, until in self.locked.items() if until <= now]:
            del self.locked[key]

    def is_locked(self, who: str) -> bool:
        now = time.time()
        self._prune(now)
        return who in self.locked and not self.exempt(who)

    def attempt(self, who: str, name: str, password: str):
        """Return a new session token on success, else None. Always spends the same hashing time."""
        now = time.time()
        if self.is_locked(who):
            return None
        login = self.login()
        stored = login[1] if login else hash_password("x", 1000)
        pass_ok = check_password(password, stored)
        name_ok = login is not None and hmac.compare_digest(name.strip().lower().encode(), login[0].lower().encode())
        if not (pass_ok and name_ok):
            self._fail(who, now)
            reason = "wrong login name" if not name_ok else "wrong password"
            print(f"sarab: dashboard sign-in failed from {who}: {reason}", flush=True)
            return None
        self.fails.pop(who, None)
        return self._new_session(now)

    def valid(self, cookie_header: str) -> bool:
        token = ""
        for part in cookie_header.split(";"):
            key, _, value = part.strip().partition("=")
            if key == "sarab_session":
                token = value
        if not token:
            return False
        now = time.time()
        entry = self.sessions.get(self._key(token))
        if not entry or entry[0] <= now or entry[1] <= now:
            return False
        entry[0] = now + self.idle_seconds          # activity keeps the session alive
        if now - self._saved_at > 60:
            self._save(now)
        return True

    def logout(self, cookie_header: str) -> None:
        for part in cookie_header.split(";"):
            key, _, value = part.strip().partition("=")
            if key == "sarab_session":
                self.sessions.pop(self._key(value), None)
        self._save(time.time())
