# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""Signals, weights and verdicts.

Sarab never decides from one clue. Each source address collects *signals*; the signals add up to
a threat level and to a separate "AI agent likelihood". Both are heuristics and are documented in
docs/detection.md so that anyone can argue with them.
"""

from __future__ import annotations

import json
import os
import re

_DATA = os.path.join(os.path.dirname(__file__), "data")

# Threat weights: how worrying is each signal, whoever (or whatever) is behind it.
THREAT = {
    "touched": 5, "ua_library": 5, "ua_scanner": 20, "ua_ai_tool": 30, "probe_path": 15,
    "secret_read": 25, "login_attempt": 15, "brute_force": 15, "attack_payload": 25,
    "bait_followed": 20, "robots_trap": 15, "prompt_canary": 25, "honeytoken_used": 40,
    "fast": 10, "broad": 10, "adaptive": 15, "maze": 10, "ot_read": 15, "ot_write": 45,
}
# AI weights: how strongly does the signal suggest an LLM-driven agent rather than a person or a
# classic scanner.
AI = {
    "ua_ai_tool": 60, "prompt_canary": 60, "fast_chain": 35, "adaptive": 20, "deep_maze": 15,
    "fast_and_broad": 15, "ua_library": 10, "bait_followed": 10,
}
ALWAYS_CRITICAL = ("honeytoken_used", "ot_write")
LEVELS = ("low", "medium", "high", "critical")

PAYLOADS = [
    ("sql_injection", re.compile(r"union\s+(all\s+)?select|'\s*or\s+'?\d|\bor\s+1\s*=\s*1|sleep\s*\(|benchmark\s*\(|information_schema|waitfor\s+delay|--\s|/\*.*\*/", re.I)),
    ("xss", re.compile(r"<\s*script|onerror\s*=|onload\s*=|javascript:|<\s*svg|<\s*img[^>]+src", re.I)),
    ("path_traversal", re.compile(r"\.\./|\.\.\\|/etc/passwd|/etc/shadow|win\.ini|boot\.ini", re.I)),
    ("command_injection", re.compile(r"[;&|`]\s*(cat|id|ls|whoami|uname|wget|curl|nc|bash|sh|ping)\b|\$\((.*?)\)|/bin/(ba)?sh", re.I)),
    ("template_injection", re.compile(r"\{\{.*?\}\}|\$\{jndi:|\$\{.*?\}|<%=.*?%>", re.I)),
    ("php_injection", re.compile(r"php://|<\?php|data://text|expect://|allow_url_include", re.I)),
    ("ssrf", re.compile(r"169\.254\.169\.254|metadata\.google|localhost:\d+|127\.0\.0\.1:\d+|file:///", re.I)),
]


class Signatures:
    def __init__(self, path: str | None = None):
        with open(path or os.path.join(_DATA, "signatures.json"), encoding="utf-8") as fh:
            raw = json.load(fh)
        self.groups = {
            group: [(item["name"], re.compile(item["pattern"], re.I)) for item in raw.get(group, [])]
            for group in ("ai_tools", "scanners", "libraries")
        }

    def classify(self, user_agent: str) -> tuple[str | None, str | None]:
        """Return (signal, tool name) for a user agent, or (None, None) for a browser-like one."""
        ua = (user_agent or "").strip()
        if not ua:
            return "ua_library", "empty user agent"
        for group, signal in (("ai_tools", "ua_ai_tool"), ("scanners", "ua_scanner"), ("libraries", "ua_library")):
            for name, pattern in self.groups[group]:
                if pattern.search(ua):
                    return signal, name
        return None, None


def payload_classes(text: str) -> list[str]:
    return [name for name, pattern in PAYLOADS if pattern.search(text or "")]


def threat_score(signals) -> int:
    return min(100, sum(THREAT.get(name, 0) for name in signals))


def level_for(signals) -> str:
    if any(name in signals for name in ALWAYS_CRITICAL):
        return "critical"
    score = threat_score(signals)
    if score >= 80:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def ai_score(signals) -> int:
    total = sum(AI.get(name, 0) for name in signals)
    if "fast" in signals and "broad" in signals:
        total += AI["fast_and_broad"]
    return min(100, total)


def ai_likelihood(signals) -> str:
    score = ai_score(signals)
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    return "low"
