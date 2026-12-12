# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""The brain: one session per source address, signals in, events and alerts out."""

from __future__ import annotations

import collections
import ipaddress
import json
import os
import re
import time
from datetime import datetime, timezone

from . import fingerprint as fp
from . import i18n
from .advice import Families
from .alerts import Notifier
from .config import Config
from .honeytokens import Honeytokens
from .mirage import Mirage

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
RANK = {name: i for i, name in enumerate(fp.LEVELS)}
AI_RANK = {"low": 0, "medium": 1, "high": 2}
HEADLINES = ("honeytoken_used", "ot_write", "prompt_canary", "token_handoff", "isolated")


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
        self.cadence: str | None = None
        self.isolated_at = 0.0
        self.isolated_after = 0

    def summary(self) -> dict:
        return {
            "isolated": bool(self.isolated_at), "agent_model": self.declared.get("model", ""),
            "src_ip": self.ip, "first_seen": self.first, "last_seen": self.last, "events": self.count,
            "level": self.level, "threat_score": fp.threat_score(self.signals), "ai_likelihood": self.ai,
            "ai_score": fp.ai_score(self.signals), "tools": sorted(self.tools), "signals": sorted(self.signals),
            "families": dict(self.families.most_common(6)),
        }


class Engine:
    def __init__(self, cfg: Config, notifier: Notifier | None = None):
        self.cfg = cfg
        os.makedirs(cfg.data_dir, exist_ok=True)
        os.makedirs(cfg.log_dir, exist_ok=True)
        self.tokens = Honeytokens(cfg.data_dir)
        self.mirage = Mirage(self.tokens["mint_key"], cfg.moving_target, cfg.rotate_minutes, cfg.rotate_banners, cfg.server_header)
        self.quarantine: dict[str, dict] = {}
        self.signatures = fp.Signatures()
        self.families = Families()
        self.notifier = notifier or Notifier(cfg)
        self.sessions: dict[str, Session] = {}
        self.events_path = os.path.join(cfg.log_dir, "events.jsonl")
        self.alerts_path = os.path.join(cfg.log_dir, "alerts.jsonl")
        self.recent_alerts: collections.deque = collections.deque(maxlen=200)
        self.recent_events: collections.deque = collections.deque(maxlen=300)
        self.totals = collections.Counter()
        self.started = time.time()
        self._seq = 0
        self._last_prune = 0.0
        self._load_blocklist()

    # ------------------------------------------------------------------ recording
    def record(self, ip: str, door: str, port: int, kind: str, signals=(), family: str | None = None, **detail):
        """Register one thing a visitor did. Returns the event (or None for ignored addresses)."""
        if self.cfg.ignored(ip):
            return None
        ts = time.time()
        self._prune(ts)
        session = self.sessions.get(ip)
        if session is None:
            session = self.sessions[ip] = Session(ip, ts)
        session.last = ts
        session.count += 1
        session.times.append(ts)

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
        for param, value in (detail.get("attack_params") or {}).items():
            session.attack_values.setdefault(param, set()).add(value)
        if len(session.payload_classes) >= 3 or any(len(v) >= 3 for v in session.attack_values.values()):
            new.add("adaptive")
        if len(session.times) >= 15 and ts - session.times[-15] <= 10:
            new.add("fast")
        if len(session.doors) >= 4:
            new.add("broad")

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
            if (item["level"], item["ai"]) != (session.level, session.ai):   # keep the block list line current
                item["level"], item["ai"] = session.level, session.ai
                self.write_blocklist()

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
            "response": {
                "isolated": bool(session.isolated_at),
                "until": self.quarantine.get(session.ip, {}).get("until_iso", ""),
                "seconds_to_isolate": round(session.isolated_at - session.first, 2) if session.isolated_at else None,
                "requests_before_isolation": session.isolated_after if session.isolated_at else None,
            },
            "agent_self_report": dict(session.declared), "handed_from": sorted(session.handed_from),
            "lure_channels": sorted(session.lure_channels), "cadence": session.cadence or "",
        }
        for lang in ("en", "ar"):
            alert["text"][lang] = self.render(alert, lang)
        return alert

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
        self.write_blocklist()

    def _load_blocklist(self) -> None:
        """Isolation survives a restart: still-valid lines of the block list are taken back."""
        try:
            with open(self.cfg.blocklist_path, encoding="utf-8") as fh:
                lines = fh.read().splitlines()
        except OSError:
            return
        now = time.time()
        for line in lines:
            if line.startswith("#") or not line.strip():
                continue
            ip, _, rest = line.partition("#")
            fields = dict(part.split("=", 1) for part in rest.split() if "=" in part)
            try:
                ipaddress.ip_address(ip.strip())
                until = datetime.strptime(fields.get("until", ""), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
            except ValueError:
                continue
            if until > now:
                self.quarantine[ip.strip()] = {"until": until, "level": fields.get("level", "critical"),
                                               "ai": fields.get("ai", "low"), "until_iso": fields["until"]}

    def is_isolated(self, ip: str) -> bool:
        item = self.quarantine.get(ip)
        return bool(item) and item["until"] > time.time()

    def write_blocklist(self) -> None:
        """One address per line, with a comment. Firewalls, Wazuh or a cron job can read it."""
        now = time.time()
        lines = [
            "# CS365 Sarab block list. Addresses isolated after attacking fake doors. Regenerated automatically.",
            f"# sensor={self.cfg.name} updated={datetime.fromtimestamp(now, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        ]
        for ip, item in sorted(self.quarantine.items()):
            if item["until"] > now:
                lines.append(f"{ip}  # until={item['until_iso']} level={item['level']} ai={item['ai']}")
        path = self.cfg.blocklist_path
        try:
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
            os.replace(tmp, path)
        except OSError as exc:
            print(f"sarab: cannot write block list {path}: {exc}", flush=True)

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
        if expired:
            self.write_blocklist()
        if len(self.sessions) > 20000:  # hard cap under a flood: drop the oldest
            for ip, _ in sorted(self.sessions.items(), key=lambda kv: kv[1].last)[:5000]:
                del self.sessions[ip]
