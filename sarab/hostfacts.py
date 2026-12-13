# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""Host anchoring (v0.8.1): make the fake doors agree with the real machine they share an address with.

A port scan sees everything on one IP address together. If the real SSH on port 22 says
`OpenSSH_9.6p1 Ubuntu-3ubuntu13.20` and Sarab's SSH door on port 2222 says `...13.5`, two patch levels of
one package on one host give the trap away. The penetration test of 13 December 2026 found exactly that.

At start Sarab reads, once and read-only:

* the operating system name and version from /etc/os-release,
* the kernel release,
* the version line the real SSH server sends on this machine (a plain TCP connect to 127.0.0.1, no login).

The doors then use these values, the same for every visitor. Set [deception] anchor_to_host = no to turn
this off, for example when Sarab runs alone on its own address.
"""

from __future__ import annotations

import platform
import re
import socket
from dataclasses import dataclass

_SSH_LINE = re.compile(r"^SSH-2\.0-[\x21-\x7e]{1,120}( [\x20-\x7e]{1,80})?$")


@dataclass(frozen=True)
class HostFacts:
    os_key: str = ""        # such as ubuntu24, debian12, rocky9
    os_name: str = ""       # such as Ubuntu 24.04.1 LTS
    kernel: str = ""        # such as 6.8.0-45-generic
    ssh_banner: str = ""    # such as SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20

    def __bool__(self) -> bool:
        return bool(self.os_name or self.ssh_banner)


def read_os_release(path: str = "/etc/os-release") -> tuple[str, str]:
    """(os_key, pretty name) from os-release, or ("", "") when it cannot be read."""
    fields = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                key, sep, value = line.strip().partition("=")
                if sep:
                    fields[key] = value.strip().strip('"')
    except OSError:
        return "", ""
    pretty = re.sub(r"[^\x20-\x7e]", "", fields.get("PRETTY_NAME", ""))[:80]
    ident = re.sub(r"[^a-z0-9]", "", fields.get("ID", "").lower())
    major = re.sub(r"[^0-9]", "", fields.get("VERSION_ID", "").split(".")[0])
    return (ident + major if ident else ""), pretty


def read_ssh_banner(port: int = 22, host: str = "127.0.0.1", timeout: float = 1.5) -> str:
    """The version line of the real SSH server, or "" if none answers. Sends nothing, logs in to nothing."""
    if not port:
        return ""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            data = b""
            while b"\n" not in data and len(data) < 1024:
                chunk = sock.recv(256)
                if not chunk:
                    break
                data += chunk
    except OSError:
        return ""
    for line in data.decode("latin-1").splitlines():
        line = line.strip()
        if _SSH_LINE.match(line):
            return line
    return ""


def read(ssh_port: int = 22, os_release: str = "/etc/os-release") -> HostFacts:
    os_key, os_name = read_os_release(os_release)
    kernel = re.sub(r"[^\x21-\x7e]", "", platform.release())[:64]
    return HostFacts(os_key=os_key, os_name=os_name, kernel=kernel, ssh_banner=read_ssh_banner(ssh_port))
