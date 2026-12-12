# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""Optional hard block: copy Sarab's block list into an nftables set on this machine.

Sarab itself runs without root and only writes the block list file. This module is run by root, from the
optional units in integrations/nftables, each time that file changes. It rebuilds one table of its own,
`inet sarab`, in a single atomic nft transaction, so it never touches any other firewall rule.

It never blocks loopback, link-local, multicast or unspecified addresses, nor anything in [trust] ignore_ips.
It only closes Sarab's own fake-door ports to those addresses, so it can never cut your real SSH session
or anything else on this machine. Each address leaves the set by itself when its isolation time ends.
"""

from __future__ import annotations

import ipaddress
import shutil
import subprocess
import time
from datetime import datetime, timezone

TABLE = "sarab"


def read_blocklist(path: str, cfg=None, now: float | None = None) -> list[tuple[str, int]]:
    """[(address, seconds left)] for every still-valid, safe-to-block line."""
    now = time.time() if now is None else now
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return []
    out, seen = [], set()
    for line in lines:
        if not line.strip() or line.startswith("#"):
            continue
        address, _, rest = line.partition("#")
        fields = dict(part.split("=", 1) for part in rest.split() if "=" in part)
        try:
            ip = ipaddress.ip_address(address.strip())
            until = datetime.strptime(fields.get("until", ""), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
        left = int(until - now)
        if left <= 0 or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            continue
        if cfg is not None and cfg.ignored(str(ip)):
            continue
        if str(ip) not in seen:
            seen.add(str(ip))
            out.append((str(ip), left))
    return out


def door_ports(cfg) -> list[int]:
    ports = set(cfg.http_ports) | set(cfg.tls_ports) | {p for p in cfg.tcp_doors.values() if p}
    return sorted(p for p in ports if 0 < p < 65536)


def ruleset(entries: list[tuple[str, int]], ports: list[int]) -> str:
    """One nft transaction: create-or-keep the table, delete it, define it again with the current set."""
    if not ports:
        raise ValueError("no fake-door ports to protect")
    plist = ", ".join(str(p) for p in ports)
    v4 = [f"{ip} timeout {left}s" for ip, left in entries if ":" not in ip]
    v6 = [f"{ip} timeout {left}s" for ip, left in entries if ":" in ip]
    lines = [
        f"add table inet {TABLE}",
        f"delete table inet {TABLE}",
        f"table inet {TABLE} {{",
        "  set isolated4 {",
        "    type ipv4_addr; flags timeout;",
    ]
    if v4:
        lines.append("    elements = { " + ", ".join(v4) + " }")
    lines += ["  }", "  set isolated6 {", "    type ipv6_addr; flags timeout;"]
    if v6:
        lines.append("    elements = { " + ", ".join(v6) + " }")
    lines += [
        "  }",
        "  chain input {",
        "    type filter hook input priority filter - 5; policy accept;",
        f"    ip saddr @isolated4 tcp dport {{ {plist} }} counter drop",
        f"    ip6 saddr @isolated6 tcp dport {{ {plist} }} counter drop",
        "  }",
        "}",
    ]
    return "\n".join(lines) + "\n"


def sync(path: str, cfg, dry_run: bool = False) -> tuple[int, str]:
    entries = read_blocklist(path, cfg)
    script = ruleset(entries, door_ports(cfg))
    if dry_run:
        return len(entries), script
    nft = shutil.which("nft")
    if not nft:
        raise RuntimeError("nft is not installed. Run: sudo apt-get install -y nftables")
    result = subprocess.run([nft, "-f", "-"], input=script, text=True, capture_output=True, timeout=30)
    if result.returncode != 0:
        raise RuntimeError("nft refused the rules: " + (result.stderr or result.stdout).strip())
    return len(entries), script


def remove() -> None:
    nft = shutil.which("nft")
    if nft:
        subprocess.run([nft, "delete", "table", "inet", TABLE], capture_output=True, timeout=30)
