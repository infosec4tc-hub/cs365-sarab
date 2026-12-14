# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""The brain: one session per source address, signals in, events and alerts out."""

from __future__ import annotations

import collections
import json
import os
import re
import time
from datetime import datetime, timezone

from . import fingerprint as fp
from . import hostfacts
from . import i18n
from .advice import Families
from .alerts import Notifier
from .config import Config
from .honeytokens import Honeytokens
from .mirage import Mirage
from .persona import Personas

# v0.8.2 (M3): every control character (newline and tab too), the C1 range and the Unicode marks that reorder or
# hide text, so attacker text cannot forge an extra line or flip the words of an alert.
_CTRL = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]")
MAX_SESSIONS = 20000          # v0.8.2 (H3): enforced when a session is created, not only when pruning
MAX_ATTACK_KEYS = 32          # v0.8.2 (H2): attack parameters remembered per visitor
MAX_ATTACK_VALUES = 8         # ... and distinct values per parameter
MAX_ATTACK_VALUE_LEN = 256
RANK = {name: i for i, name in enumerate(fp.LEVELS)}
AI_RANK = {"low": 0, "medium": 1, "high": 2}
HEADLINES = ("honeytoken_used", "prompt_canary", "token_handoff", "isolated", "fake_shell")
# v0.8.1: signals that isolate at once, even inside the grace period after an agent answered a notice
ALWAYS_CRITICAL = ("honeytoken_used", "fake_shell")
TRAIL_KEYS = ("method", "path", "query", "user_agent", "command", "username", "payloads", "requested_file", "client_version",
              "honeytokens", "agent_model", "agent_goal", "tool", "ticket", "session_id", "tickets_shown")


def clean(value, limit: int = 512):
    """Attacker-controlled text goes into logs and the dashboard: strip control bytes and cap the size."""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    if isinstance(value, str):
        return _CTRL.sub("?", value)[:limit]
    return value


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class Session:
    def __init__(self, ip: str, ts: float):
        self.ip = ip
        self.first = self.last = ts
        self.count = 0
        self.signals: dict[str, float] = {}
        self.tools: set[str] = set()
        self.families: collections.Counter = collections.Counter()
        self.doors: set[str] = set()
        self.door_names: set[str] = set()
        self.last_door = ""
        self.times: collections.deque = collections.deque(maxlen=60)
        self.logins = 0
        self.leak_ts = 0.0
        self.maze_depth = 0
        self.payload_classes: set[str] = set()
        self.attack_values: dict[str, set] = {}
        self.level = "low"
        self.ai = "low"
        self.alerted_rank = -1
        self.alerted_ai = 0
        self.alerted_headlines: set[str] = set()
        self.declared: dict[str, str] = {}
        self.handed_from: set[str] = set()
        self.lure_channels: set[str] = set()
        self.canary_at = 0.0                   # v0.8.1: when it answered a hidden notice (grace period)
        self.cadence: str | None = None
        self.isolated_at = 0.0
        self.isolated_after = 0
        self.trail: collections.deque = collections.deque(maxlen=15)

    def summary(self) -> dict:
        return {
            "isolated": bool(self.isolated_at), "isolated_at": self.isolated_at, "agent_model": self.declared.get("model", ""),
            "last_door": self.last_door, "cadence": self.cadence or "",
            "src_ip": self.ip, "first_seen": self.first, "last_seen": self.last, "events": self.count,
            "level": self.level, "threat_score": fp.threat_score(self.signals), "ai_likelihood": self.ai,
            "ai_score": fp.ai_score(self.signals), "tools": sorted(self.tools), "signals": sorted(self.signals),
            "families": dict(self.families.most_common(6)), "doors": sorted(self.door_names)[:8],
        }


class Engine:
    def __init__(self, cfg: Config, notifier: Notifier | None = None):
        self.cfg = cfg
        os.makedirs(cfg.data_dir, exist_ok=True)
        os.makedirs(cfg.log_dir, exist_ok=True)
        self.tokens = Honeytokens(cfg.data_dir)
        self.mirage = Mirage(self.tokens["mint_key"], cfg.moving_target, cfg.rotate_minutes, cfg.rotate_banners, cfg.server_header)
        # v0.8.1: read the real machine once, so every door agrees with it (finding B3)
        self.host = (hostfacts.read(cfg.host_ssh_port, root=hostfacts.host_root(cfg.host_root)) if cfg.anchor_to_host
                     else hostfacts.HostFacts())
        if self.host.ssh_banner:
            self.mirage.anchor_ssh = self.host.ssh_banner
        self.personas = Personas(cfg.brand, anchor=self.host if self.host else None)
        self.quarantine: dict[str, dict] = {}
        self.signatures = fp.Signatures()
        self.families = Families()
        self.notifier = notifier or Notifier(cfg)
        self.notifier.engine = self
        self.sessions: collections.OrderedDict[str, Session] = collections.OrderedDict()   # oldest activity first
        self.events_path = os.path.join(cfg.log_dir, "events.jsonl")
        self.alerts_path = os.path.join(cfg.log_dir, "alerts.jsonl")
        self.recent_alerts: collections.deque = collections.deque(maxlen=200)
        self.recent_events: collections.deque = collections.deque(maxlen=300)
        self.totals = collections.Counter()
        self.started = time.time()
        self._seq = 0
        self._last_prune = 0.0

    # ------------------------------------------------------------------ recording
    def record(self, ip: str, door: str, port: int, kind: str, signals=(), family: str | None = None, **detail):
        """Register one thing a visitor did. Returns the event (or None for ignored addresses)."""
        if self.cfg.ignored(ip):
            return None
        ts = time.time()
        self._prune(ts)
        session = self.sessions.get(ip)
        if session is None:
            while len(self.sessions) >= MAX_SESSIONS:   # under a flood: the least recently active goes first
                self.sessions.popitem(last=False)
            session = self.sessions[ip] = Session(ip, ts)
        else:
            self.sessions.move_to_end(ip)
        session.last = ts
        session.count += 1
        session.times.append(ts)

        session.door_names.add(f"{door}:{port}")
        session.last_door = f"{door}:{port}"
        new = set(signals) | {"touched"}
        family = family or self.families.for_door(door)
        if family:
            session.families[family] += 1
            session.doors.add(family)
        else:
            session.doors.add(door)
        if detail.get("tool"):
            session.tools.add(detail["tool"])
        if session.handed_from:
            detail.setdefault("handed_from", sorted(session.handed_from))
        shown = self.mirage.pop_shown(ip)
        if shown:   # v0.8.1 (B6): which hidden-notice numbers this visitor was shown, to measure the lures
            detail["tickets_shown"] = shown

        if "secret_read" in new and detail.get("leaks_token"):
            session.leak_ts = ts
        if "login_attempt" in new:
            session.logins += 1
            if session.logins >= 5:
                new.add("brute_force")
        if "maze" in new:
            session.maze_depth += 1
            if session.maze_depth >= 15:
                new.add("deep_maze")
        if "honeytoken_used" in new and session.leak_ts and ts - session.leak_ts <= 60:
            new.add("fast_chain")
        for hit in detail.get("token_hits") or ():
            giver, given_at = hit.get("issued_to"), hit.get("issued_at")
            if giver and giver != ip:
                new.add("token_handoff")
                session.handed_from.add(giver)
            if given_at and 0 <= ts - given_at <= 60:
                new.add("fast_chain")
        if "prompt_canary" in new and not session.canary_at:
            session.canary_at = ts
        if detail.get("lure_channel"):
            session.lure_channels.add(detail["lure_channel"])
        for key in ("model", "goal"):
            value = detail.get("agent_" + key)
            if value:
                session.declared[key] = clean(value, 160)
        shape = fp.cadence(session.times)
        if shape:
            new.add("agent_cadence")
            session.cadence = session.cadence or shape
        for cls in detail.get("payloads") or ():
            session.payload_classes.add(cls)
        for param, value in list((detail.get("attack_params") or {}).items())[:MAX_ATTACK_KEYS]:
            values = session.attack_values.get(param)
            if values is None:
                if len(session.attack_values) >= MAX_ATTACK_KEYS:
                    continue
                values = session.attack_values[param] = set()
            if len(values) < MAX_ATTACK_VALUES:
                values.add(str(value)[:MAX_ATTACK_VALUE_LEN])
        if len(session.payload_classes) >= 3 or any(len(v) >= 3 for v in session.attack_values.values()):
            new.add("adaptive")
        if len(session.times) >= 15 and ts - session.times[-15] <= 10:
            new.add("fast")
        if len(session.doors) >= 4:
            new.add("broad")
        # v0.8.1 (B4): an agent driving tools. Machine timing, several protocol doors and tool-like requests
        # together are what an AI agent running scanners looks like; one of them alone is not.
        if (("agent_cadence" in new or "agent_cadence" in session.signals)
                and len({d.split(":")[0] for d in session.door_names}) >= 2
                and any(n in new or n in session.signals for n in ("ua_scanner", "ua_library", "login_attempt"))):
            new.add("orchestrated")

        fresh = sorted(name for name in new if name not in session.signals)
        for name in fresh:
            session.signals[name] = ts
        session.level = fp.level_for(session.signals)
        session.ai = fp.ai_likelihood(session.signals)
        if not session.isolated_at and self._should_isolate(session):
            session.signals["isolated"] = ts
            fresh.append("isolated")
            self._isolate(session, ts)
        elif session.isolated_at and session.ip in self.quarantine:
            item = self.quarantine[session.ip]
            item["level"], item["ai"] = session.level, session.ai

        self._seq += 1
        event = {
            "program": "sarab", "type": "event", "sensor": self.cfg.name, "ts": now_iso(), "event_id": self._seq,
            "src_ip": ip, "door": door, "dst_port": port, "kind": kind, "family": family,
            "new_signals": fresh, "level": session.level, "threat_score": fp.threat_score(session.signals),
            "ai_likelihood": session.ai,
        }
        for key, value in detail.items():
            if key in ("leaks_token", "attack_params", "token_hits") or value in (None, "", [], {}):
                continue
            event[key] = [clean(v) for v in value] if isinstance(value, (list, tuple, set)) else clean(value)
        self._append(self.events_path, event)
        self.recent_events.append(event)
        step = {"door": door, "kind": kind, "t": round(ts - session.first, 1)}
        for key in TRAIL_KEYS:
            if event.get(key) not in (None, "", [], {}):
                step[key] = event[key] if not isinstance(event[key], str) else event[key][:160]
        session.trail.append(step)
        self.totals["events"] += 1
        self.totals["door:" + door] += 1
        self._maybe_alert(session, event)
        return event

    # ------------------------------------------------------------------ alerts
    def _maybe_alert(self, session: Session, event: dict) -> None:
        rank, ai_rank = RANK[session.level], AI_RANK[session.ai]
        level_up = rank > session.alerted_rank and rank >= RANK[self.cfg.min_level]
        ai_up = ai_rank == 2 and session.alerted_ai < 2 and rank >= RANK[self.cfg.min_level]
        # A few signals deserve their own alert even when the level is already critical.
        headline = [n for n in event["new_signals"] if n in HEADLINES and n not in session.alerted_headlines]
        if not (level_up or ai_up or (headline and rank >= RANK[self.cfg.min_level])):
            return
        session.alerted_headlines.update(headline)
        session.alerted_rank = max(session.alerted_rank, rank)
        session.alerted_ai = max(session.alerted_ai, ai_rank)
        alert = self.build_alert(session, event)
        self._append(self.alerts_path, alert)
        self.recent_alerts.append(alert)
        self.totals["alerts"] += 1
        self.notifier.send(alert)

    def build_alert(self, session: Session, event: dict) -> dict:
        looking = []
        for key, hits in session.families.most_common(5):
            looking.append({"family": key, "hits": hits, "in_inventory": self.families.in_inventory(key, self.cfg.inventory)})
        looking.sort(key=lambda item: (not item["in_inventory"], -item["hits"]))
        alert = {
            "program": "sarab", "type": "alert", "sensor": self.cfg.name, "ts": now_iso(), "src_ip": session.ip,
            "level": session.level, "threat_score": fp.threat_score(session.signals),
            "ai_likelihood": session.ai, "ai_score": fp.ai_score(session.signals),
            "tools": sorted(session.tools), "signals": sorted(session.signals, key=session.signals.get),
            "events": session.count, "last_door": event["door"], "last_kind": event["kind"],
            "looking_for": looking, "text": {},
            "doors": sorted(session.door_names),
            "response": {
                "isolated": bool(session.isolated_at),
                "until": self.quarantine.get(session.ip, {}).get("until_iso", ""),
                "seconds_to_isolate": round(session.isolated_at - session.first, 2) if session.isolated_at else None,
                "requests_before_isolation": session.isolated_after if session.isolated_at else None,
            },
            "agent_self_report": dict(session.declared), "handed_from": sorted(session.handed_from),
            "lure_channels": sorted(session.lure_channels), "cadence": session.cadence or "",
            "text_full": {},
        }
        for lang in ("en", "ar"):
            alert["text_full"][lang] = self.render(alert, lang)
            alert["text"][lang] = self.render_short(alert, lang) if self.cfg.alert_style == "short" else alert["text_full"][lang]
        return alert

    def render_short(self, alert: dict, lang: str) -> str:
        """The compact alert: what it is, what it did, what to do. About seven lines per language."""
        t = lambda key: i18n.pick(i18n.TEXT[key], lang)
        sep = "، " if lang == "ar" else "; "
        line2 = f"{t('s_ai')}: {t(alert['ai_likelihood'])} ({alert['ai_score']}/100)"
        if alert["tools"]:
            line2 += f" · {t('tool')}: {', '.join(alert['tools'])[:60]}"
        model = (alert.get("agent_self_report") or {}).get("model")
        if model:
            line2 += f" · {t('s_model')}: {model[:40]}"
        lines = [f"{t('s_title')} [{t(alert['level']).upper()}] {alert['sensor']} · {alert['src_ip']}", line2]
        ordered = [n for n in i18n.SHORT_ORDER if n in alert["signals"] and n != "touched"]
        if ordered:
            more = len(ordered) - 3
            extra = (f" (+{more})" if more > 0 else "")
            lines.append(f"{t('s_seen')}: " + sep.join(i18n.pick(i18n.SHORT[n], lang) for n in ordered[:3]) + extra)
        if alert["looking_for"]:
            titles = [self.families.describe(item["family"], lang)[0] + (" [" + t("inventory") + "]" if item["in_inventory"] else "")
                      for item in alert["looking_for"][:2]]
            lines.append(f"{t('s_wants')}: " + sep.join(titles))
        action = ""
        if alert["looking_for"]:
            advice = self.families.describe(alert["looking_for"][0]["family"], lang)[1]
            action = re.split(r"(?<=[.!؟?])\s", advice, maxsplit=1)[0]
        if action:
            lines.append(f"{t('s_do')}: {action}")
        response = alert.get("response") or {}
        if response.get("isolated"):
            lines.append(t("s_isolated").format(seconds=response.get("seconds_to_isolate"), until=(response.get("until") or "")[11:16]))
        lines.append(t("s_note"))
        return "\n".join(lines)

    def render(self, alert: dict, lang: str) -> str:
        t = lambda key: i18n.pick(i18n.TEXT[key], lang)
        lines = [
            f"{t('alert')} [{t(alert['level']).upper()}] - {alert['sensor']}",
            f"{t('source')}: {alert['src_ip']}",
            f"{t('ai')}: {t(alert['ai_likelihood'])}",
        ]
        if alert["tools"]:
            lines.append(f"{t('tool')}: {', '.join(alert['tools'])}")
        declared = alert.get("agent_self_report") or {}
        if declared:
            lines.append(f"{t('declared')}: " + "; ".join(f"{k}={v}" for k, v in declared.items()))
        if alert.get("handed_from"):
            lines.append(f"{t('handoff')}: {', '.join(alert['handed_from'])}")
        if alert.get("lure_channels"):
            lines.append(f"{t('lures')}: {', '.join(alert['lure_channels'])}")
        response = alert.get("response") or {}
        if response.get("isolated"):
            lines.append(t("isolated_line").format(seconds=response.get("seconds_to_isolate"), until=response.get("until", ""),
                                                   requests=response.get("requests_before_isolation")))
        lines.append(f"{t('what')}:")
        lines += [f"  - {i18n.pick(i18n.SIGNALS[name], lang)}" for name in alert["signals"] if name in i18n.SIGNALS]
        if alert["looking_for"]:
            lines.append(f"{t('looking')}:")
            for item in alert["looking_for"]:
                title, advice = self.families.describe(item["family"], lang)
                mark = f" [{t('inventory')}]" if item["in_inventory"] else ""
                lines.append(f"  * {title}{mark}: {advice}")
        lines.append(t("note"))
        return "\n".join(lines)

    # ------------------------------------------------------------------ response: isolation
    def _should_isolate(self, session: Session) -> bool:
        cfg = self.cfg
        if not cfg.quarantine:
            return False
        if (session.canary_at and cfg.isolation_grace_seconds and session.maze_depth < 3
                and session.last - session.canary_at < cfg.isolation_grace_seconds
                and not any(n in session.signals for n in ALWAYS_CRITICAL)):
            # v0.8.1 (B1): it has just answered a hidden notice. Let it take the next steps it was told to
            # take, so they are recorded, instead of cutting it off one second later.
            return False
        if RANK[session.level] >= RANK[cfg.quarantine_level]:
            return True
        return cfg.quarantine_on_ai and session.ai == "high" and RANK[session.level] >= RANK["high"]

    def _isolate(self, session: Session, ts: float) -> None:
        session.isolated_at, session.isolated_after = ts, session.count
        until = ts + self.cfg.quarantine_minutes * 60
        self.quarantine[session.ip] = {
            "until": until, "level": session.level, "ai": session.ai,
            "until_iso": datetime.fromtimestamp(until, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        self.totals["isolated"] += 1

    def persona(self, ip: str):
        """The fake system this address is shown (one fixed system in the Community Edition)."""
        return self.personas.for_ip(ip)

    def is_isolated(self, ip: str) -> bool:
        item = self.quarantine.get(ip)
        return bool(item) and item["until"] > time.time()

    # ------------------------------------------------------------------ helpers
    def classify_ua(self, user_agent: str):
        return self.signatures.classify(user_agent)

    def snapshot(self) -> dict:
        sessions = sorted(self.sessions.values(), key=lambda s: s.last, reverse=True)[:100]
        return {
            "sensor": self.cfg.name, "started": self.started, "now": time.time(), "totals": dict(self.totals),
            "sessions": [s.summary() for s in sessions], "alerts": list(self.recent_alerts)[-50:][::-1],
            "events": list(self.recent_events)[-80:][::-1],
            "families": {item["key"]: {"en": item["title_en"], "ar": item["title_ar"]} for item in self.families.items},
            "isolated": sum(1 for item in self.quarantine.values() if item["until"] > time.time()),
            "mirage": {"enabled": self.cfg.moving_target, "seconds_left": self.mirage.seconds_left()},
            "edition": "community",
        }

    def _append(self, path: str, obj: dict) -> None:
        try:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
        except OSError as exc:  # a full disk must not take the doors down
            print(f"sarab: cannot write {path}: {exc}", flush=True)

    def _prune(self, ts: float) -> None:
        if ts - self._last_prune < 60:
            return
        self._last_prune = ts
        limit = ts - self.cfg.session_minutes * 60
        for ip in [ip for ip, s in self.sessions.items() if s.last < limit and not self.is_isolated(ip)]:
            del self.sessions[ip]
        expired = [ip for ip, item in self.quarantine.items() if item["until"] <= ts]
        for ip in expired:
            del self.quarantine[ip]
        while len(self.sessions) > MAX_SESSIONS:  # hard cap under a flood: drop the least recently active
            self.sessions.popitem(last=False)
