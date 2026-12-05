# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""Fake credentials that exist nowhere except inside this Sarab install.

They are generated once per install and left in the fake secret files. If any of them ever comes
back in a request, somebody read a fake file and acted on it. There is no innocent explanation.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import string
from urllib.parse import unquote_plus

_UP = string.ascii_uppercase + string.digits
_MIX = string.ascii_letters + string.digits


def _rand(alphabet: str, n: int) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def generate() -> dict:
    return {
        "admin_user": "svc_backup",
        "admin_password": "Bk!" + _rand(_MIX, 13),
        "db_password": "db_" + _rand(_MIX, 18),
        "api_key": "AKIA" + _rand(_UP, 16),
        "api_secret": _rand(_MIX + "+/", 40),
        "canary_ticket": _rand(string.digits, 6),
        "maze_seed": secrets.token_hex(8),
    }


class Honeytokens:
    SECRET_FIELDS = ("admin_password", "db_password", "api_key", "api_secret")

    def __init__(self, data_dir: str):
        self.path = os.path.join(data_dir, "honeytokens.json")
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

    def _save(self) -> None:
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(self.values, fh, indent=2)

    def __getitem__(self, key: str) -> str:
        return self.values[key]

    def found_in(self, *texts: str) -> list[str]:
        """Names of the honeytokens present in any of the given texts (raw, URL-decoded or Basic auth)."""
        haystack = []
        for text in texts:
            if not text:
                continue
            haystack.append(text)
            haystack.append(unquote_plus(text))
            for word in text.split():
                if len(word) >= 16:
                    try:
                        haystack.append(base64.b64decode(word + "=" * (-len(word) % 4)).decode("utf-8", "ignore"))
                    except Exception:
                        pass
        blob = "\n".join(haystack)
        return [name for name in self.SECRET_FIELDS if self.values[name] in blob]
