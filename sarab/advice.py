# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""Turns "which fake door was touched" into "what to check first on your real systems"."""

from __future__ import annotations

import json
import os
import re

_DATA = os.path.join(os.path.dirname(__file__), "data", "families.json")


class Families:
    def __init__(self, path: str | None = None):
        with open(path or _DATA, encoding="utf-8") as fh:
            self.items = json.load(fh)["families"]
        for item in self.items:
            item["_re"] = [re.compile(p, re.I) for p in item.get("patterns", [])]
        self.by_key = {item["key"]: item for item in self.items}

    def for_path(self, path: str) -> str | None:
        for item in self.items:
            if any(rx.search(path) for rx in item["_re"]):
                return item["key"]
        return None

    def for_door(self, door: str) -> str | None:
        for item in self.items:
            if door in item.get("doors", []):
                return item["key"]
        return None

    def in_inventory(self, key: str, inventory: list[str]) -> bool:
        item = self.by_key.get(key)
        return bool(item) and any(alias in inventory for alias in item["aliases"])

    def describe(self, key: str, lang: str) -> tuple[str, str]:
        item = self.by_key[key]
        return item[f"title_{lang}"], item[f"advice_{lang}"]
