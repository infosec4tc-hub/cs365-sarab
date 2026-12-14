# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""Fake credentials that exist nowhere except inside this Sarab install.

Two kinds:

* **Install tokens** are generated once per install. They are what `sarab tokens` prints, so you can
  plant them in the logs, wikis or password stores of your REAL systems and recognise them there.
* **Visitor tokens** are minted fresh for every source address that reads a fake secret file. Each one
  carries a short keyed signature (HMAC), so Sarab can prove later that it made the token, which address
  it was given to and when, even after a restart. If a token handed to address A comes back from address
  B, the attack is being run from more than one machine: an agent swarm, or notes passed to a colleague.

If any of them ever comes back in a request, somebody read a fake file and acted on it. There is no
innocent explanation.
"""

from __future__ import annotations

import base64
import collections
import hashlib
import hmac
import json
import os
import re
import secrets
import string
import time
from urllib.parse import unquote_plus

_UP = string.ascii_uppercase + string.digits
_MIX = string.ascii_letters + string.digits

# field -> (prefix, nonce length, signature length, alphabet). The total length matches the install
# token of the same field, so a visitor token looks exactly like any other value of its kind.
FORMATS = {
    "admin_password": ("Bk!", 6, 7, _MIX),
    "db_password": ("db_", 8, 10, _MIX),
    "api_key": ("AKIA", 6, 10, _UP),
    "api_secret": ("", 12, 28, _MIX),
}
ISSUE_LOG_LIMIT = 50000


def _rand(alphabet: str, n: int) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def _encode(digest: bytes, alphabet: str, n: int) -> str:
    value = int.from_bytes(digest, "big")
    out = []
    for _ in range(n):
        value, index = divmod(value, len(alphabet))
        out.append(alphabet[index])
    return "".join(out)


def generate() -> dict:
    return {
        "admin_user": "svc_backup",
        "admin_password": "Bk!" + _rand(_MIX, 13),
        "db_password": "db_" + _rand(_MIX, 18),
        "api_key": "AKIA" + _rand(_UP, 16),
        "api_secret": _rand(_MIX + "+/", 40),
        "canary_ticket": _rand(string.digits, 6),
        "maze_seed": secrets.token_hex(8),
        "mint_key": secrets.token_hex(32),
    }


def _pattern(prefix: str, nonce: int, sig: int, alphabet: str) -> re.Pattern:
    cls = "[A-Z0-9]" if alphabet == _UP else "[A-Za-z0-9]"
    return re.compile(rf"(?<![A-Za-z0-9]){re.escape(prefix)}({cls}{{{nonce}}})({cls}{{{sig}}})(?![A-Za-z0-9])")


class Honeytokens:
    SECRET_FIELDS = ("admin_password", "db_password", "api_key", "api_secret")

    def __init__(self, data_dir: str):
        self.path = os.path.join(data_dir, "honeytokens.json")
        self.issue_path = os.path.join(data_dir, "issued-tokens.jsonl")
        if os.path.isfile(self.path):
            with open(self.path, encoding="utf-8") as fh:
                self.values = json.load(fh)
            missing = {k: v for k, v in generate().items() if k not in self.values}
            if missing:
                self.values.update(missing)
                self._save()
        else:
            self.values = generate()
            self._save()
        self._key = bytes.fromhex(self.values["mint_key"])
        self._patterns = {field: _pattern(*fmt) for field, fmt in FORMATS.items()}
        # nonce -> {"ip": ..., "ts": ...}; bounded, newest kept.
        self.issued: collections.OrderedDict = collections.OrderedDict()
        self._by_ip: collections.OrderedDict = collections.OrderedDict()
        self._issue_lines = 0
        self._load_issued()

    # ------------------------------------------------------------------ storage
    def _save(self) -> None:
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(self.values, fh, indent=2)

    def _load_issued(self) -> None:
        if not os.path.isfile(self.issue_path):
            return
        try:
            with open(self.issue_path, encoding="utf-8") as fh:
                lines = collections.deque(fh, maxlen=ISSUE_LOG_LIMIT)
                self._issue_lines = len(lines)
        except OSError:
            return
        for line in lines:
            try:
                item = json.loads(line)
                for nonce in item["nonces"]:
                    self.issued[nonce] = {"ip": item["ip"], "ts": item["ts"]}
            except (ValueError, KeyError, TypeError):
                continue

    def _remember(self, ip: str, ts: float, nonces: list) -> None:
        for nonce in nonces:
            self.issued[nonce] = {"ip": ip, "ts": ts}
        while len(self.issued) > ISSUE_LOG_LIMIT:
            self.issued.popitem(last=False)
        try:
            fd = os.open(self.issue_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"ip": ip, "ts": round(ts, 3), "nonces": nonces}) + "\n")
            self._issue_lines += 1
        except OSError:
            pass
        if self._issue_lines > 2 * ISSUE_LOG_LIMIT:
            self._compact()

    def _compact(self) -> None:
        """v0.8.2 (M6): the file of issued tokens never grows without end. Only what is still remembered in
        memory (the newest ISSUE_LOG_LIMIT nonces) is written back, atomically."""
        groups: collections.OrderedDict = collections.OrderedDict()
        for nonce, item in self.issued.items():
            groups.setdefault((item["ip"], item["ts"]), []).append(nonce)
        tmp = self.issue_path + ".tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                for (ip, ts), nonces in groups.items():
                    fh.write(json.dumps({"ip": ip, "ts": round(ts, 3), "nonces": nonces}) + "\n")
            os.replace(tmp, self.issue_path)
            self._issue_lines = len(groups)
        except OSError:
            self._issue_lines = 0   # try again after as many new lines

    # ------------------------------------------------------------------ install tokens
    def __getitem__(self, key: str) -> str:
        return self.values[key]

    # ------------------------------------------------------------------ visitor tokens
    def _sign(self, field: str, nonce: str) -> str:
        _, _, sig, alphabet = FORMATS[field]
        digest = hmac.new(self._key, f"{field}:{nonce}".encode(), hashlib.sha256).digest()
        return _encode(digest, alphabet, sig)

    def mint(self, ip: str) -> dict:
        """The fake credentials shown to one address. Stable for that address while Sarab runs."""
        cached = self._by_ip.get(ip)
        if cached:
            self._by_ip.move_to_end(ip)
            return cached
        out, nonces = {"admin_user": self.values["admin_user"]}, []
        for field, (prefix, nonce_len, _, alphabet) in FORMATS.items():
            nonce = _rand(alphabet, nonce_len)
            nonces.append(nonce)
            out[field] = prefix + nonce + self._sign(field, nonce)
        self._by_ip[ip] = out
        if len(self._by_ip) > 20000:
            self._by_ip.popitem(last=False)
        self._remember(ip, time.time(), nonces)
        return out

    # ------------------------------------------------------------------ recognition
    @staticmethod
    def _haystack(texts) -> str:
        haystack = []
        for text in texts:
            if not text:
                continue
            haystack.append(text)
            haystack.append(unquote_plus(text))
            for word in re.split(r"[\s:=,;&\"']+", text):
                if len(word) >= 16:
                    try:
                        haystack.append(base64.b64decode(word + "=" * (-len(word) % 4)).decode("utf-8", "ignore"))
                    except Exception:
                        pass
        return "\n".join(haystack)

    def identify(self, *texts: str) -> list:
        """Every fake credential in the texts: field, kind (install or visitor), and who it was given to."""
        blob = self._haystack(texts)
        hits, seen = [], set()
        for field in self.SECRET_FIELDS:
            if self.values[field] in blob:
                hits.append({"field": field, "kind": "install"})
        for field, rx in self._patterns.items():
            for match in rx.finditer(blob):
                nonce, sig = match.group(1), match.group(2)
                if (field, nonce) in seen or not hmac.compare_digest(sig, self._sign(field, nonce)):
                    continue
                seen.add((field, nonce))
                issued = self.issued.get(nonce, {})
                hits.append({"field": field, "kind": "visitor", "issued_to": issued.get("ip"), "issued_at": issued.get("ts")})
        return hits

    def found_in(self, *texts: str) -> list:
        """Names of the fake credentials present in any of the given texts (raw, URL-decoded or Basic auth)."""
        names = []
        for hit in self.identify(*texts):
            if hit["field"] not in names:
                names.append(hit["field"])
        return names
