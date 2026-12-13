# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""The fake company every attacker meets (Community Edition).

The Community Edition shows every visitor one consistent fake system: the same operating system, banners,
host name and portal. The licensed full edition gives each attacker its own believable machine instead,
so attack tools and AI agents cannot learn one signature.
Nothing here is a real product or company: the names are invented.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

DEFAULT_BRAND = "Brenwick Distribution"


@dataclass(frozen=True)
class Persona:
    os_key: str = "ubuntu22"
    os_name: str = "Ubuntu 22.04.4 LTS"
    kernel: str = "5.15.0-112-generic"
    hostname: str = "portal-app-01"
    ssh_banner: str = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"
    http_server: str = "nginx"
    telnet_key: str = "linux"
    telnet_banner: str = "\r\nUbuntu 22.04.4 LTS\r\n"
    telnet_user: str = "login: "
    telnet_pass: str = "Password: "
    telnet_fail: str = "\r\nLogin incorrect\r\n"
    brand: str = DEFAULT_BRAND
    theme: tuple = ("#17324d", "#17548a")
    redis_version: str = "7.0.15"
    latency: float = 0.0
    lure_variant: int = 0
    lure_place: int = 0
    ftp_banner: str = "220 (vsFTPd 3.0.3)"
    smtp_banner: str = "mail.corp.local ESMTP Postfix"
    mail_domain: str = "corp.local"
    mysql_version: str = "8.0.36-0ubuntu0.22.04.1"
    windows: str = "Windows Server 2019"
    windows_build: str = "10.0.17763"
    smb_dialect: int = 0x0311
    netbios: str = "PORTAL-APP-01"
    guid: bytes = b"\x5a\x31\x8e\x02\x6c\x44\x4b\x19\x9d\x0e\x21\x7f\xa3\x55\x10\xc8"
    es_version: str = "7.17.18"
    es_cluster: str = "prod-search"
    es_node: str = "es-node-1"
    es_indices: tuple = ("customers", "orders", "invoices")


class Personas:
    """Returns the one fixed persona for every source address.

    v0.8.1: when host facts are given (sarab.hostfacts.HostFacts), the operating system, kernel and SSH version
    match the real machine, so every door tells the same story as the real services (finding B3).
    """

    def __init__(self, brand: str = "", anchor=None):
        persona = Persona(brand=brand or DEFAULT_BRAND)
        if anchor:
            changes = {}
            if anchor.os_name:
                changes.update(os_key=anchor.os_key or persona.os_key, os_name=anchor.os_name,
                               telnet_banner=f"\r\n{anchor.os_name}\r\n")
            if anchor.kernel:
                changes["kernel"] = anchor.kernel
            if anchor.ssh_banner:
                changes["ssh_banner"] = anchor.ssh_banner
            persona = replace(persona, **changes)
        self._persona = persona

    def for_ip(self, ip: str) -> Persona:
        return self._persona
