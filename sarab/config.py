# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""Configuration loading. Plain INI so it can be edited by hand on any Ubuntu release.

Community Edition: sections and keys that belong to the licensed full edition (for example an old [ai] or
[network] section) are simply ignored, so a configuration file from the full edition still loads.
"""

from __future__ import annotations

import configparser
import ipaddress
import os
import re
from dataclasses import dataclass, field

SEARCH_PATHS = ("/etc/sarab/sarab.conf", "./sarab.conf")

DEFAULTS = {
    "sarab": {"name": "sarab-01", "language": "en", "data_dir": "./sarab-data", "log_dir": "./sarab-data/log"},
    "http": {
        "bind": "0.0.0.0", "ports": "8080", "tls_ports": "", "tls_cert": "", "tls_key": "",
        "brand": "Northgate Logistics", "server_header": "nginx", "tarpit": "yes", "tarpit_delay": "3",
        "trust_forwarded_for": "no",
        # v0.8.2: X-Forwarded-For is believed only when the connection comes from one of these proxies
        "trusted_proxies": "127.0.0.1, ::1",
    },
    "tcp": {"bind": "0.0.0.0", "ssh": "2222", "telnet": "2323", "redis": "6379",
            "ftp": "0", "smtp": "0", "mysql": "0", "rdp": "0", "smb": "0", "elasticsearch": "0"},
    "inventory": {"products": ""},
    "alerts": {"min_level": "medium", "webhook_url": "", "telegram_bot_token": "", "telegram_chat_id": "", "style": "short", "telegram_max_per_hour": "20"},
    "dashboard": {
        "enabled": "yes", "bind": "127.0.0.1", "port": "8844",
        # v0.4: open the dashboard on a domain through an HTTPS reverse proxy, behind a login
        "public_host": "", "login_file": "", "trusted_proxies": "127.0.0.1, ::1",
        # minutes without activity before the dashboard signs you out (5 to 720); also in Settings
        "idle_minutes": "30",
    },
    "limits": {"max_connections": "300", "max_per_ip": "20", "session_minutes": "30"},
    "trust": {"ignore_ips": ""},
    "moving_target": {"enabled": "yes", "rotate_minutes": "60", "rotate_banners": "yes"},
    "deception": {
        "per_visitor_tokens": "yes", "lures": "yes", "decoy_vulnerabilities": "yes",
        # v0.8.1: every door agrees with the real machine (OS, kernel, SSH version), for every visitor
        "anchor_to_host": "yes", "host_ssh_port": "22",
        # v0.8.2: where the host's /etc is (in a container: the host's files mounted read-only). Empty = / or
        # the SARAB_HOST_ROOT environment variable
        "host_root": "",
        # v0.8.2: the notice line before the SSH version line. auto = off when anchored to the host (a real
        # OpenSSH never sends one), on otherwise. yes or no to choose.
        "ssh_preamble": "auto",
        # v0.8.1: where the hidden notices for AI agents are shown: all, or a list such as html, env, robots
        "lure_channels": "all",
    },
    "response": {
        "quarantine": "yes", "quarantine_level": "critical", "quarantine_on_ai": "no", "quarantine_minutes": "60",
        # v0.8.1: what an isolated address meets. contain: slow fake answers on every door (it does not learn
        # it was caught). silent: the doors stop answering.
        "isolation_mode": "contain",
        # v0.8.1: a visitor that has just answered a hidden notice is not isolated for this many seconds,
        # unless it does something always-critical, so its next steps are recorded
        "isolation_grace_seconds": "120",
    },
}

# What the dashboard Settings page may change. It writes them to <data_dir>/settings.conf, which is read
# after the main file, so nothing in /etc has to be writable by the service.
OVERLAY_KEYS = {
    "alerts": ("min_level", "webhook_url", "telegram_bot_token", "telegram_chat_id", "style"),
    "response": ("quarantine", "quarantine_minutes", "quarantine_on_ai", "isolation_mode"),
    "trust": ("ignore_ips",),
    "dashboard": ("idle_minutes",),
}
SETTINGS_FILE = "settings.conf"
LOGIN_FILE = "dashboard.login"
TCP_DOORS = ("ssh", "telnet", "redis", "ftp", "smtp", "mysql", "rdp", "smb", "elasticsearch")
ISOLATION_MODES = ("contain", "silent")
LURE_CHANNELS = ("html", "env", "sql", "php", "json", "robots", "ssh", "telnet", "redis", "ftp", "smtp", "elasticsearch")
LOGIN_OVERRIDE_FILE = "dashboard-password.login"   # set from the dashboard; sudo sarab dashboard-login removes it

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
    http_trusted_proxies: list = field(default_factory=lambda: [ipaddress.ip_network("127.0.0.1/32"), ipaddress.ip_network("::1/128")])
    tcp_bind: str = "0.0.0.0"
    tcp_doors: dict[str, int] = field(default_factory=lambda: {"ssh": 2222, "telnet": 2323, "redis": 6379})
    inventory: list[str] = field(default_factory=list)
    min_level: str = "medium"
    webhook_url: str = ""
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    telegram_max_per_hour: int = 20
    dashboard_enabled: bool = True
    dashboard_bind: str = "127.0.0.1"
    dashboard_port: int = 8844
    dashboard_public_host: str = ""
    dashboard_login_file: str = ""
    dashboard_idle_minutes: int = 30
    dashboard_trusted_proxies: list = field(default_factory=lambda: [ipaddress.ip_network("127.0.0.1/32"), ipaddress.ip_network("::1/128")])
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
    anchor_to_host: bool = True
    host_ssh_port: int = 22
    host_root: str = ""
    ssh_preamble: str = "auto"
    lure_channels: tuple = LURE_CHANNELS
    quarantine: bool = True
    quarantine_level: str = "critical"
    quarantine_on_ai: bool = False
    quarantine_minutes: int = 60
    isolation_mode: str = "contain"
    isolation_grace_seconds: int = 120
    alert_style: str = "short"
    source: str = "(built-in defaults)"
    overlay: str = ""

    @property
    def settings_path(self) -> str:
        return os.path.join(self.data_dir, SETTINGS_FILE)

    @property
    def dashboard_login_path(self) -> str:
        """The login file: next to the configuration file (root-owned), else in the data folder."""
        if self.dashboard_login_file:
            return self.dashboard_login_file
        if os.path.isfile(self.source):
            return os.path.join(os.path.dirname(os.path.abspath(self.source)), LOGIN_FILE)
        return os.path.join(self.data_dir, LOGIN_FILE)

    @property
    def dashboard_login_override_path(self) -> str:
        return os.path.join(self.data_dir, LOGIN_OVERRIDE_FILE)

    def ignored(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.ignore_nets)

    def lure_on(self, channel: str) -> bool:
        return self.lures and channel in self.lure_channels

    def ssh_preamble_on(self) -> bool:
        """The notice line before the SSH version line (v0.8.2): off by default when anchored to the host."""
        if self.ssh_preamble == "auto":
            return not self.anchor_to_host and self.lure_on("ssh")
        return self.ssh_preamble == "yes" and self.lure_on("ssh")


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
    overlay = read_overlay(os.path.join(parser["sarab"]["data_dir"].strip(), SETTINGS_FILE))
    for section, values in overlay.items():
        for key, value in values.items():
            parser[section][key] = value

    s, h, t = parser["sarab"], parser["http"], parser["tcp"]
    a, d, lim = parser["alerts"], parser["dashboard"], parser["limits"]
    language = s["language"].strip().lower()
    if language not in ("en", "ar", "both"):
        raise ValueError("[sarab] language must be en, ar or both")
    min_level = a["min_level"].strip().lower()
    if min_level not in LEVELS:
        raise ValueError("[alerts] min_level must be one of: " + ", ".join(LEVELS))
    tcp_doors = {}
    for door in TCP_DOORS:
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
    isolation_mode = resp["isolation_mode"].strip().lower()
    if isolation_mode not in ISOLATION_MODES:
        raise ValueError("[response] isolation_mode must be contain or silent")
    grace = int(resp["isolation_grace_seconds"] or 0)
    if not 0 <= grace <= 3600:
        raise ValueError("[response] isolation_grace_seconds must be between 0 and 3600")
    raw_channels = dec["lure_channels"].strip().lower()
    if raw_channels in ("", "all", "yes"):
        lure_channels = LURE_CHANNELS
    elif raw_channels in ("none", "no", "off"):
        lure_channels = ()
    else:
        lure_channels = tuple(c.strip() for c in raw_channels.replace(";", ",").split(",") if c.strip())
        unknown = [c for c in lure_channels if c not in LURE_CHANNELS]
        if unknown:
            raise ValueError("[deception] lure_channels: unknown channel " + ", ".join(unknown) + " (use " + ", ".join(LURE_CHANNELS) + ")")
    host_ssh_port = int(dec["host_ssh_port"] or 0)
    if not 0 <= host_ssh_port <= 65535:
        raise ValueError("[deception] host_ssh_port must be between 0 and 65535")
    ssh_preamble = dec["ssh_preamble"].strip().lower() or "auto"
    ssh_preamble = {"on": "yes", "true": "yes", "1": "yes", "off": "no", "false": "no", "0": "no"}.get(ssh_preamble, ssh_preamble)
    if ssh_preamble not in ("auto", "yes", "no"):
        raise ValueError("[deception] ssh_preamble must be auto, yes or no")
    host_root = dec["host_root"].strip()
    if host_root and not os.path.isabs(host_root):
        raise ValueError("[deception] host_root must be an absolute path, for example /host")
    http_proxies = []
    for item in h["trusted_proxies"].replace(";", ",").split(","):
        if item.strip():
            http_proxies.append(ipaddress.ip_network(item.strip(), strict=False))
    style = a["style"].strip().lower()
    if style not in ("short", "full"):
        raise ValueError("[alerts] style must be short or full")
    public_host = d["public_host"].strip().lower().rstrip(".")
    if public_host and not re.fullmatch(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", public_host):
        raise ValueError("[dashboard] public_host must be a domain name such as sarab.example.com")
    proxies = []
    for item in d["trusted_proxies"].replace(";", ",").split(","):
        if item.strip():
            proxies.append(ipaddress.ip_network(item.strip(), strict=False))
    for item in d["bind"].split(","):
        ipaddress.ip_address(item.strip())  # ValueError: each bind must be an IP address
    tls_ports = _ports(h["tls_ports"])
    if tls_ports and not (h["tls_cert"].strip() and h["tls_key"].strip()):
        raise ValueError("[http] tls_ports needs tls_cert and tls_key")
    return Config(
        name=s["name"].strip(), language=language, data_dir=s["data_dir"].strip(), log_dir=s["log_dir"].strip(),
        http_bind=h["bind"].strip(), http_ports=_ports(h["ports"]), tls_ports=tls_ports,
        tls_cert=h["tls_cert"].strip(), tls_key=h["tls_key"].strip(), brand=h["brand"].strip(),
        server_header=h["server_header"].strip(), tarpit=_bool(h["tarpit"]),
        tarpit_delay=max(0.0, min(30.0, float(h["tarpit_delay"]))),
        trust_forwarded_for=_bool(h["trust_forwarded_for"]), http_trusted_proxies=http_proxies, tcp_bind=t["bind"].strip(), tcp_doors=tcp_doors,
        inventory=[p.strip().lower() for p in parser["inventory"]["products"].split(",") if p.strip()],
        min_level=min_level, webhook_url=a["webhook_url"].strip(),
        telegram_bot_token=a["telegram_bot_token"].strip(), telegram_chat_id=a["telegram_chat_id"].strip(), telegram_max_per_hour=max(1, min(1000, int(a["telegram_max_per_hour"]))),
        dashboard_enabled=_bool(d["enabled"]), dashboard_bind=d["bind"].strip(), dashboard_port=int(d["port"]),
        dashboard_public_host=public_host, dashboard_login_file=d["login_file"].strip(), dashboard_idle_minutes=max(5, min(720, int(d["idle_minutes"]))), dashboard_trusted_proxies=proxies,
        max_connections=int(lim["max_connections"]), max_per_ip=int(lim["max_per_ip"]),
        session_minutes=int(lim["session_minutes"]), ignore_nets=nets,
        moving_target=_bool(mt["enabled"]), rotate_minutes=rotate_minutes, rotate_banners=_bool(mt["rotate_banners"]),
        per_visitor_tokens=_bool(dec["per_visitor_tokens"]), lures=_bool(dec["lures"]),
        decoy_vulnerabilities=_bool(dec["decoy_vulnerabilities"]),
        anchor_to_host=_bool(dec["anchor_to_host"]), host_ssh_port=host_ssh_port, lure_channels=lure_channels,
        host_root=host_root, ssh_preamble=ssh_preamble,
        isolation_mode=isolation_mode, isolation_grace_seconds=grace,
        quarantine=_bool(resp["quarantine"]),
        quarantine_level=quarantine_level, quarantine_on_ai=_bool(resp["quarantine_on_ai"]),
        quarantine_minutes=quarantine_minutes,
        alert_style=style,
        source=source, overlay=os.path.abspath(os.path.join(s["data_dir"].strip(), SETTINGS_FILE)) if overlay else "",
    )


def read_overlay(path: str) -> dict:
    """The dashboard's saved settings. Only the keys in OVERLAY_KEYS are taken; anything else is ignored."""
    if not os.path.isfile(path):
        return {}
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read(path, encoding="utf-8")
    except (configparser.Error, OSError, UnicodeDecodeError):
        return {}
    out = {}
    for section, keys in OVERLAY_KEYS.items():
        if parser.has_section(section):
            values = {k: parser[section][k] for k in keys if k in parser[section]}
            if values:
                out[section] = values
    return out


def write_overlay(path: str, values: dict) -> None:
    """Save dashboard settings (section -> key -> value), owner-only, atomically."""
    current = read_overlay(path)
    for section, items in values.items():
        allowed = OVERLAY_KEYS.get(section, ())
        for key, value in items.items():
            if key in allowed:
                current.setdefault(section, {})[key] = str(value).replace("\n", " ").replace("\r", " ").strip()
    parser = configparser.ConfigParser(interpolation=None)
    for section, items in current.items():
        parser[section] = items
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("# Saved by the CS365 Sarab dashboard. Read after the main configuration file.\n")
        parser.write(fh)
    os.replace(tmp, path)
