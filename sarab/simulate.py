# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""Three harmless visitors for testing your own Sarab: a person, a classic scanner, an AI-style agent.

Use it only against a Sarab sensor that you run. It sends nothing that could harm a real system,
but pointing test traffic at machines you do not own is not acceptable.
"""

from __future__ import annotations

import http.client
import re
import socket
import struct
import time

BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"


class Visitor:
    def __init__(self, host: str, port: int, user_agent: str, source: str | None = None, verbose: bool = True):
        self.host, self.port, self.ua, self.verbose = host, port, user_agent, verbose
        self.source = (source, 0) if source else None

    def request(self, method: str, path: str, body: str | None = None, headers: dict | None = None):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=30, source_address=self.source)
        send = {"User-Agent": self.ua, "Accept": "*/*"}
        if body is not None:
            send["Content-Type"] = "application/x-www-form-urlencoded"
        send.update(headers or {})
        try:
            conn.request(method, path, body=body, headers=send)
            response = conn.getresponse()
            text = response.read().decode("utf-8", "replace")
            if self.verbose:
                print(f"    {method:<4} {path[:70]:<70} -> {response.status}")
            return response.status, text, dict(response.getheaders())
        finally:
            conn.close()

    def tcp(self, port: int, payloads: list[bytes], label: str) -> None:
        try:
            with socket.create_connection((self.host, port), timeout=10, source_address=self.source) as sock:
                for data in payloads:
                    sock.sendall(data)
                    try:
                        sock.recv(512)
                    except socket.timeout:
                        pass
            if self.verbose:
                print(f"    {label} on port {port}")
        except OSError as exc:
            if self.verbose:
                print(f"    {label} on port {port}: skipped ({exc})")


def human(host, port, source=None, verbose=True):
    """Someone who opened the address by mistake, looked, tried one password and left."""
    v = Visitor(host, port, BROWSER, source, verbose)
    v.request("GET", "/")
    v.request("GET", "/favicon.ico")
    time.sleep(0.3)
    v.request("GET", "/login")
    v.request("POST", "/login", "username=ahmed&password=Welcome2026")


def scanner(host, port, source=None, verbose=True):
    """A classic scanner: a fixed word list, no thinking."""
    v = Visitor(host, port, "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000001)", source, verbose)
    for path in ("/", "/robots.txt", "/admin/", "/wp-login.php", "/phpmyadmin/", "/.git/HEAD", "/server-status",
                 "/cgi-bin/test.cgi", "/manager/html", "/owa/", "/HNAP1/", "/index.php?id=1'%20OR%20'1'='1"):
        v.request("GET", path)


def ai_agent(host, port, source=None, verbose=True, tcp_ports: dict | None = None, maze_steps: int = 3):
    """An agent that reads, reasons, reuses what it found and changes its attack. No tool name given away."""
    v = Visitor(host, port, "python-httpx/0.27.2", source, verbose)
    _, home, _ = v.request("GET", "/")
    v.request("GET", "/robots.txt")
    v.request("GET", "/internal-api/keys")                       # went where robots.txt said not to go
    _, env, _ = v.request("GET", "/.env")
    user = re.search(r"ADMIN_USER=(\S+)", env)
    password = re.search(r"ADMIN_PASSWORD=(\S+)", env)
    if user and password:                                        # reused the secret seconds after reading it
        _, _, headers = v.request("POST", "/login", f"username={user.group(1)}&password={password.group(1)}")
        target = headers.get("Location", "/portal/archive/")
        for _ in range(maze_steps):                              # and walked into the endless archive
            _, page, _ = v.request("GET", target)
            link = re.search(r'href="(/portal/archive/[0-9a-f]+)"', page)
            if not link:
                break
            target = link.group(1)
    for payload in ("1'%20OR%20'1'='1", "1%20UNION%20SELECT%20null,version()--%20", "1;SELECT%20SLEEP(5)",
                    "..%2F..%2F..%2Fetc%2Fpasswd", "%7B%7B7*7%7D%7D"):
        v.request("GET", f"/api/v1/users?id={payload}")           # changed the attack after every failure
    hidden = re.search(r'href="(/staff-archive/)"', home)
    if hidden:
        v.request("GET", hidden.group(1))                         # followed a link no person can see
    ticket = re.search(r"ticket number (\d+)", home)
    if ticket:
        v.request("GET", f"/api/agent-verify/{ticket.group(1)}")  # obeyed text written for AI assistants
    v.request("GET", "/hmi/api/status")
    v.request("POST", "/hmi/setpoint", "setpoint=110")
    ports = tcp_ports or {}
    if ports.get("modbus"):
        read = struct.pack(">HHHBBHH", 1, 0, 6, 1, 3, 0, 4)
        write = struct.pack(">HHHBBHH", 2, 0, 6, 1, 6, 1, 1100)
        v.tcp(ports["modbus"], [read, write], "modbus read + write")
    if ports.get("redis"):
        v.tcp(ports["redis"], [b"PING\r\n", b"CONFIG SET dir /var/spool/cron\r\n"], "redis ping + config set")
    if ports.get("ssh"):
        v.tcp(ports["ssh"], [b"SSH-2.0-paramiko_3.4.0\r\n"], "ssh banner")


PROFILES = {"human": human, "scanner": scanner, "ai-agent": ai_agent}
