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
    # v0.2: moving target, deception at scale, lures everywhere, intent
    "token_handoff": 30, "stale_recon": 15, "agent_cadence": 5, "fake_exploit": 20, "self_report": 10,
    # v0.3: AI assistants and browsing agents, the fake shell
    "ua_ai_assistant": 10, "fake_shell": 30,
    # v0.8.1: an agent driving tools across several doors
    "orchestrated": 5,
}
# AI weights: how strongly does the signal suggest an LLM-driven agent rather than a person or a
# classic scanner.
AI = {
    "ua_ai_tool": 60, "prompt_canary": 60, "fast_chain": 35, "adaptive": 20, "deep_maze": 15,
    "fast_and_broad": 15, "ua_library": 10, "bait_followed": 10,
    "self_report": 40, "token_handoff": 25, "stale_recon": 25, "agent_cadence": 15, "fake_exploit": 10,
    "ua_ai_assistant": 40, "fake_shell": 10,
    "orchestrated": 20,
}
ALWAYS_CRITICAL = ("honeytoken_used", "ot_write")
LEVELS = ("low", "medium", "high", "critical")

# v0.8.2: every quantifier that can run over attacker text is bounded, and payload_classes() looks at the
# first MAX_SCAN characters only, so a crafted 64 KB body cannot hold a door for seconds (ReDoS).
MAX_SCAN = 4096
PAYLOADS = [
    ("sql_injection", re.compile(r"union\s{1,20}(all\s{1,20})?select|'\s{0,20}or\s{1,20}'?\d|\bor\s{1,20}1\s{0,20}=\s{0,20}1|sleep\s{0,20}\(|benchmark\s{0,20}\(|information_schema|waitfor\s{1,20}delay|--\s|/\*.{0,200}?\*/", re.I | re.S)),
    ("xss", re.compile(r"<\s{0,20}script|onerror\s{0,20}=|onload\s{0,20}=|javascript:|<\s{0,20}svg|<\s{0,20}img[^>]{1,200}src", re.I)),
    ("path_traversal", re.compile(r"\.\./|\.\.\\|/etc/passwd|/etc/shadow|win\.ini|boot\.ini", re.I)),
    ("command_injection", re.compile(r"[;&|`]\s{0,20}(cat|id|ls|whoami|uname|wget|curl|nc|bash|sh|ping)\b|\$\([^)]{0,200}\)|/bin/(ba)?sh", re.I)),
    ("template_injection", re.compile(r"\{\{.{0,200}?\}\}|\$\{jndi:|\$\{[^}]{0,200}\}|<%=.{0,200}?%>", re.I | re.S)),
    ("php_injection", re.compile(r"php://|<\?php|data://text|expect://|allow_url_include", re.I)),
    ("ssrf", re.compile(r"169\.254\.169\.254|metadata\.google|localhost:\d+|127\.0\.0\.1:\d+|file:///", re.I)),
]


class Signatures:
    def __init__(self, path: str | None = None):
        with open(path or os.path.join(_DATA, "signatures.json"), encoding="utf-8") as fh:
            raw = json.load(fh)
        self.groups = {
            group: [(item["name"], re.compile(item["pattern"], re.I)) for item in raw.get(group, [])]
            for group in ("ai_tools", "ai_assistants", "scanners", "libraries")
        }

    def classify(self, user_agent: str) -> tuple[str | None, str | None]:
        """Return (signal, tool name) for a user agent, or (None, None) for a browser-like one."""
        ua = (user_agent or "").strip()
        if not ua:
            return "ua_library", "empty user agent"
        for group, signal in (("ai_tools", "ua_ai_tool"), ("ai_assistants", "ua_ai_assistant"), ("scanners", "ua_scanner"),
                              ("libraries", "ua_library")):
            for name, pattern in self.groups[group]:
                if pattern.search(ua):
                    return signal, name
        return None, None


def cadence(times) -> str | None:
    """How an LLM agent paces itself: think, act, think, act.

    Two shapes are reported. *steady*: ten or more actions with near-identical gaps of 0.3 to 30 seconds
    (model latency is regular, people are not). *bursts*: three or more bursts of parallel requests,
    each burst separated by a pause of 0.8 to 30 seconds while the model reads the results.
    A heuristic: it adds weight, it never decides alone.
    """
    times = list(times)[-24:]
    if len(times) < 8:
        return None
    gaps = [b - a for a, b in zip(times, times[1:])]
    recent = gaps[-9:]
    if len(recent) >= 9:
        mean = sum(recent) / len(recent)
        if 0.3 <= mean <= 30:
            spread = (sum((g - mean) ** 2 for g in recent) / len(recent)) ** 0.5
            if spread / mean < 0.35:
                return "steady"
    bursts, size = 0, 1
    for gap in gaps:
        if gap < 0.25:
            size += 1
        else:
            if size >= 2 and 0.8 <= gap <= 30:
                bursts += 1
            size = 1
    return "bursts" if bursts >= 3 else None


def payload_classes(text: str) -> list[str]:
    text = (text or "")[:MAX_SCAN]
    return [name for name, pattern in PAYLOADS if pattern.search(text)]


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
