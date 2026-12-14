# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""The fake company every attacker meets (Community Edition).

The Community Edition shows every visitor one consistent fake system: the same operating system, banners,
host name and portal. The licensed full edition gives each attacker its own believable machine instead,
so attack tools and AI agents cannot learn one signature.
Nothing here is a real product or company: the names are invented.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, replace

DEFAULT_BRAND = "Brenwick Distribution"

# v0.8.2 (M5d): when the doors are anchored to the real host, the server software shown is the one that
# distribution ships, at its own version strings: no 22.04 package next to a 24.04 SSH on the same address.
# os_key -> (MySQL/MariaDB version, SMTP banner, FTP banner, Redis version, SSH version line, web server)
OS_SOFTWARE = {
    "ubuntu24": ("8.0.41-0ubuntu0.24.04.1", "{host} ESMTP Postfix (Ubuntu)", "220 (vsFTPd 3.0.5)", "7.0.15",
                 "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.8", "nginx/1.24.0 (Ubuntu)"),
    "ubuntu22": ("8.0.40-0ubuntu0.22.04.1", "{host} ESMTP Postfix (Ubuntu)", "220 (vsFTPd 3.0.5)", "6.0.16",
                 "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.11", "nginx/1.18.0 (Ubuntu)"),
    "ubuntu20": ("8.0.39-0ubuntu0.20.04.1", "{host} ESMTP Postfix (Ubuntu)", "220 (vsFTPd 3.0.3)", "5.0.7",
                 "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.11", "nginx/1.18.0 (Ubuntu)"),
    "debian12": ("10.11.6-MariaDB-0+deb12u1", "{host} ESMTP Postfix (Debian/GNU)", "220 (vsFTPd 3.0.3)", "7.0.15",
                 "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", "nginx/1.22.1"),
    "debian11": ("10.5.26-MariaDB-0+deb11u2", "{host} ESMTP Postfix (Debian/GNU)", "220 (vsFTPd 3.0.3)", "6.0.16",
                 "SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3", "nginx/1.18.0"),
    "rocky9": ("8.0.36", "{host} ESMTP Postfix", "220 (vsFTPd 3.0.5)", "6.2.7", "SSH-2.0-OpenSSH_8.7", "nginx/1.20.1"),
    "alma8": ("8.0.36", "{host} ESMTP Postfix", "220 (vsFTPd 3.0.3)", "5.0.3", "SSH-2.0-OpenSSH_8.0", "nginx/1.14.1"),
}


def software_for(os_key: str, os_name: str = "") -> tuple:
    """(mysql, smtp, ftp, redis, ssh, web) that fit this operating system, also for a release not in the table.
    ssh and web are empty when not known."""
    if os_key in OS_SOFTWARE:
        return OS_SOFTWARE[os_key]
    version = next((w for w in os_name.split() if w[:1].isdigit()), "")
    if os_key.startswith("ubuntu") and version.count(".") >= 1:
        release = ".".join(version.split(".")[:2])
        return (f"8.0.41-0ubuntu0.{release}.1", "{host} ESMTP Postfix (Ubuntu)", "220 (vsFTPd 3.0.5)", "7.0.15", "", "nginx")
    if os_key.startswith("debian"):
        major = "".join(ch for ch in os_key if ch.isdigit()) or "12"
        return (f"10.11.6-MariaDB-0+deb{major}u1", "{host} ESMTP Postfix (Debian/GNU)", "220 (vsFTPd 3.0.3)", "7.0.15", "", "nginx")
    return ("8.0.39", "{host} ESMTP Postfix", "220 (vsFTPd 3.0.5)", "7.0.15", "", "nginx")


def live_banner(banner: str) -> str:
    """Fill the clock into a banner when it is sent (v0.8.2, M5g): the current time, in UTC, with its offset."""
    if "{date}" in banner or "{time}" in banner:
        now = time.gmtime()
        banner = banner.replace("{date}", time.strftime("%a, %d %b %Y %H:%M:%S +0000", now)).replace("{time}", time.strftime("%H:%M", now))
    return banner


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
    v0.8.2: also the host name, the Telnet login, and the mail, database, file-transfer, Redis and web server
    software at the versions that distribution ships (M5d, M5n).
    """

    def __init__(self, brand: str = "", anchor=None):
        persona = Persona(brand=brand or DEFAULT_BRAND)
        if anchor:
            changes = {}
            hostname = getattr(anchor, "hostname", "") or persona.hostname
            short = hostname.split(".")[0]
            changes.update(hostname=hostname, netbios=hostname.upper().replace("-", "").replace(".", "")[:15])
            if anchor.os_name:
                mysql, smtp, ftp, redis, ssh, web = software_for(anchor.os_key, anchor.os_name)
                fqdn = hostname if "." in hostname else f"{hostname}.{persona.mail_domain}"
                changes.update(os_key=anchor.os_key or persona.os_key, os_name=anchor.os_name,
                               telnet_banner=f"\r\n{anchor.os_name}\r\n", telnet_user=f"{short} login: ",
                               mysql_version=mysql, redis_version=redis, ftp_banner=ftp,
                               smtp_banner=smtp.format(host=fqdn), mail_domain=fqdn.split(".", 1)[1],
                               http_server=web or persona.http_server)
                if ssh:
                    changes["ssh_banner"] = ssh
            if anchor.kernel:
                changes["kernel"] = anchor.kernel
            if anchor.ssh_banner:
                changes["ssh_banner"] = anchor.ssh_banner
            persona = replace(persona, **changes)
        self._persona = persona

    def for_ip(self, ip: str) -> Persona:
        return self._persona
