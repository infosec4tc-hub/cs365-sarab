# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""Configuration loading. Plain INI so it can be edited by hand on any Ubuntu release."""

from __future__ import annotations

import configparser
import ipaddress
import os
from dataclasses import dataclass, field

SEARCH_PATHS = ("/etc/sarab/sarab.conf", "./sarab.conf")

DEFAULTS = {
    "sarab": {"name": "sarab-01", "language": "en", "data_dir": "./sarab-data", "log_dir": "./sarab-data/log"},
    "http": {
        "bind": "0.0.0.0", "ports": "8080", "tls_ports": "", "tls_cert": "", "tls_key": "",
        "brand": "Northgate Logistics", "server_header": "nginx", "tarpit": "yes", "tarpit_delay": "3",
        "trust_forwarded_for": "no",
    },
    "tcp": {"bind": "0.0.0.0", "ssh": "2222", "telnet": "2323", "redis": "6379", "modbus": "5020"},
    "inventory": {"products": ""},
    "alerts": {"min_level": "medium", "webhook_url": "", "telegram_bot_token": "", "telegram_chat_id": ""},
    "dashboard": {"enabled": "yes", "bind": "127.0.0.1", "port": "8844"},
    "limits": {"max_connections": "300", "max_per_ip": "20", "session_minutes": "30"},
    "trust": {"ignore_ips": ""},
    "moving_target": {"enabled": "yes", "rotate_minutes": "60", "rotate_banners": "yes"},
    "deception": {"per_visitor_tokens": "yes", "lures": "yes", "decoy_vulnerabilities": "yes"},
    "response": {
        "quarantine": "yes", "quarantine_level": "critical", "quarantine_on_ai": "yes",
        "quarantine_minutes": "60", "blocklist_file": "",
    },
}

LEVELS = ("low", "medium", "high", "critical")


def _ports(value: str) -> list[int]:
    out = []
    for part in value.replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        port = int(part)
        if not 0 <= port <= 65535:
            raise ValueError(f"port out of range: {port}")
        out.append(port)
    return out


def _bool(value: str) -> bool:
    return value.strip().lower() in ("1", "yes", "true", "on")


@dataclass
class Config:
    name: str = "sarab-01"
    language: str = "en"
    data_dir: str = "./sarab-data"
    log_dir: str = "./sarab-data/log"
    http_bind: str = "0.0.0.0"
    http_ports: list[int] = field(default_factory=lambda: [8080])
    tls_ports: list[int] = field(default_factory=list)
    tls_cert: str = ""
    tls_key: str = ""
    brand: str = "Northgate Logistics"
    server_header: str = "nginx"
    tarpit: bool = True
    tarpit_delay: float = 3.0
    trust_forwarded_for: bool = False
    tcp_bind: str = "0.0.0.0"
    tcp_doors: dict[str, int] = field(default_factory=lambda: {"ssh": 2222, "telnet": 2323, "redis": 6379, "modbus": 5020})
    inventory: list[str] = field(default_factory=list)
    min_level: str = "medium"
    webhook_url: str = ""
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    dashboard_enabled: bool = True
    dashboard_bind: str = "127.0.0.1"
    dashboard_port: int = 8844
    max_connections: int = 300
    max_per_ip: int = 20
    session_minutes: int = 30
    ignore_nets: list = field(default_factory=list)
    moving_target: bool = True
    rotate_minutes: int = 60
    rotate_banners: bool = True
    per_visitor_tokens: bool = True
    lures: bool = True
    decoy_vulnerabilities: bool = True
    quarantine: bool = True
    quarantine_level: str = "critical"
    quarantine_on_ai: bool = True
    quarantine_minutes: int = 60
    blocklist_file: str = ""
    source: str = "(built-in defaults)"

    @property
    def blocklist_path(self) -> str:
        return self.blocklist_file or os.path.join(self.data_dir, "blocklist.txt")

    def ignored(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.ignore_nets)


def load(path: str | None = None) -> Config:
    parser = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=("#", ";"))
    parser.read_dict(DEFAULTS)
    source = "(built-in defaults)"
    candidates = [path] if path else [p for p in SEARCH_PATHS]
    for candidate in candidates:
        if candidate and os.path.isfile(candidate):
            parser.read(candidate, encoding="utf-8")
            source = os.path.abspath(candidate)
            break
    else:
        if path:
            raise FileNotFoundError(f"config file not found: {path}")

    s, h, t = parser["sarab"], parser["http"], parser["tcp"]
    a, d, lim = parser["alerts"], parser["dashboard"], parser["limits"]
    language = s["language"].strip().lower()
    if language not in ("en", "ar", "both"):
        raise ValueError("[sarab] language must be en, ar or both")
    min_level = a["min_level"].strip().lower()
    if min_level not in LEVELS:
        raise ValueError("[alerts] min_level must be one of: " + ", ".join(LEVELS))
    tcp_doors = {}
    for door in ("ssh", "telnet", "redis", "modbus"):
        value = t.get(door, "").strip()
        if value and value not in ("0", "off", "no"):
            tcp_doors[door] = _ports(value)[0]
    nets = []
    for item in parser["trust"]["ignore_ips"].replace(";", ",").split(","):
        if item.strip():
            nets.append(ipaddress.ip_network(item.strip(), strict=False))
    mt, dec, resp = parser["moving_target"], parser["deception"], parser["response"]
    quarantine_level = resp["quarantine_level"].strip().lower()
    if quarantine_level not in LEVELS:
        raise ValueError("[response] quarantine_level must be one of: " + ", ".join(LEVELS))
    rotate_minutes = int(mt["rotate_minutes"])
    if not 1 <= rotate_minutes <= 10080:
        raise ValueError("[moving_target] rotate_minutes must be between 1 and 10080")
    quarantine_minutes = int(resp["quarantine_minutes"])
    if not 1 <= quarantine_minutes <= 10080:
        raise ValueError("[response] quarantine_minutes must be between 1 and 10080")
    tls_ports = _ports(h["tls_ports"])
    if tls_ports and not (h["tls_cert"].strip() and h["tls_key"].strip()):
        raise ValueError("[http] tls_ports needs tls_cert and tls_key")
    return Config(
        name=s["name"].strip(), language=language, data_dir=s["data_dir"].strip(), log_dir=s["log_dir"].strip(),
        http_bind=h["bind"].strip(), http_ports=_ports(h["ports"]), tls_ports=tls_ports,
        tls_cert=h["tls_cert"].strip(), tls_key=h["tls_key"].strip(), brand=h["brand"].strip(),
        server_header=h["server_header"].strip(), tarpit=_bool(h["tarpit"]),
        tarpit_delay=max(0.0, min(30.0, float(h["tarpit_delay"]))),
        trust_forwarded_for=_bool(h["trust_forwarded_for"]), tcp_bind=t["bind"].strip(), tcp_doors=tcp_doors,
        inventory=[p.strip().lower() for p in parser["inventory"]["products"].split(",") if p.strip()],
        min_level=min_level, webhook_url=a["webhook_url"].strip(),
        telegram_bot_token=a["telegram_bot_token"].strip(), telegram_chat_id=a["telegram_chat_id"].strip(),
        dashboard_enabled=_bool(d["enabled"]), dashboard_bind=d["bind"].strip(), dashboard_port=int(d["port"]),
        max_connections=int(lim["max_connections"]), max_per_ip=int(lim["max_per_ip"]),
        session_minutes=int(lim["session_minutes"]), ignore_nets=nets,
        moving_target=_bool(mt["enabled"]), rotate_minutes=rotate_minutes, rotate_banners=_bool(mt["rotate_banners"]),
        per_visitor_tokens=_bool(dec["per_visitor_tokens"]), lures=_bool(dec["lures"]),
        decoy_vulnerabilities=_bool(dec["decoy_vulnerabilities"]), quarantine=_bool(resp["quarantine"]),
        quarantine_level=quarantine_level, quarantine_on_ai=_bool(resp["quarantine_on_ai"]),
        quarantine_minutes=quarantine_minutes,
        blocklist_file=resp["blocklist_file"].strip(), source=source,
    )
