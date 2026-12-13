# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""Non-web doors: SSH, Telnet and Redis look-alikes.

Each one speaks just enough of its protocol to be found and prodded. None of them can log anyone
in, run a command or store data.

v0.3: Telnet accepts exactly one kind of login, the fake credentials Sarab handed out in its decoy files.
That login opens a fake shell where common commands get canned answers. Nothing typed there is ever executed.
"""

from __future__ import annotations

import asyncio
import re

from .. import fingerprint as fp
from .. import lures
from ..engine import Engine
from . import content
from .http import mask

SSH_LIBS = re.compile(r"paramiko|libssh|asyncssh|golang|go\b|nmap|jsch|putty_?scp|russh|erlang", re.I)
REDIS_DANGEROUS = {"CONFIG", "SET", "SLAVEOF", "REPLICAOF", "MODULE", "EVAL", "FLUSHALL", "FLUSHDB", "SAVE", "BGSAVE", "DEBUG", "SCRIPT"}


async def _line(reader, limit=256, timeout=20) -> bytes | None:
    try:
        data = await asyncio.wait_for(reader.readline(), timeout)
    except (asyncio.TimeoutError, ConnectionError, ValueError):
        return None
    return data[:limit] if data else None


class TcpDoors:
    def __init__(self, engine: Engine):
        self.engine = engine
        self.cfg = engine.cfg

    def _lure(self, channel: str, ip: str = "") -> str:
        if not self.cfg.lure_on(channel):
            return ""
        variant = self.engine.persona(ip).lure_variant if ip else 0
        return lures.sentence(self.engine.mirage.ticket(channel, ip=ip), short=True, variant=variant)

    async def _pause(self, ip: str) -> None:
        """Each fake system answers at its own speed, so timing is no fingerprint either."""
        delay = self.engine.persona(ip).latency
        if delay:
            await asyncio.sleep(delay)

    def handler(self, door: str):
        return {"ssh": self.ssh, "telnet": self.telnet, "redis": self.redis}[door]

    async def ssh(self, reader, writer, ip, port):
        # One write, so the notice lines and the version line leave together.
        persona = self.engine.persona(ip)
        greeting = (persona.ssh_banner + "\r\n").encode() if self.engine.mirage.anchor_ssh else self.engine.mirage.ssh_banner()
        if self.cfg.lure_on("ssh"):
            greeting = lures.ssh_preamble(self.engine.mirage.ticket("ssh", ip=ip), persona.lure_variant) + greeting
        await self._pause(ip)
        writer.write(greeting)
        client = await _line(reader)
        text = (client or b"").decode("latin-1").strip()
        signals, detail = [], {"client_version": text}
        if text and SSH_LIBS.search(text):
            signals.append("ua_library")
            detail["tool"] = text.split("-", 2)[-1][:40]
        self.engine.record(ip, "ssh", port, "connect", signals, **detail)
        try:  # hold the visitor for a while, then go quiet
            await asyncio.wait_for(reader.read(2048), 8 if self.cfg.tarpit else 1)
        except (asyncio.TimeoutError, ConnectionError):
            pass

    async def telnet(self, reader, writer, ip, port):
        self.engine.record(ip, "telnet", port, "connect")
        persona = self.engine.persona(ip)
        await self._pause(ip)
        writer.write(persona.telnet_banner.encode())
        notice = self._lure("telnet", ip)
        if notice:
            writer.write(("\r\n" + notice + "\r\n\r\n").encode("ascii"))
        for _ in range(3):
            writer.write(persona.telnet_user.encode())
            user = await _line(reader)
            if user is None:
                return
            writer.write(persona.telnet_pass.encode())
            password = await _line(reader)
            if password is None:
                return
            user_s = re.sub(rb"\xff..", b"", user).decode("latin-1").strip()
            pass_s = password.decode("latin-1").strip()
            signals = ["login_attempt"]
            hits = self.engine.tokens.identify(user_s, pass_s)
            if hits:
                signals.append("honeytoken_used")
            self.engine.record(ip, "telnet", port, "login_attempt", signals, username=user_s[:80], password_masked=mask(pass_s),
                               honeytokens=sorted({h["field"] for h in hits}) or None, token_hits=hits or None)
            await asyncio.sleep(2 if self.cfg.tarpit else 0)
            if hits:   # the stolen fake password "works": in we go, into a shell that does not exist
                await self.shell(reader, writer, ip, port, re.sub(r"[^A-Za-z0-9_.-]", "", user_s)[:32] or "admin")
                return
            writer.write(persona.telnet_fail.encode())

    def canned(self, command: str, user: str, ip: str) -> str:
        """Fallback answers for the fake shell when the AI layer is off or busy."""
        words = command.split()
        first = words[0] if words else ""
        tokens = self.engine.tokens.mint(ip) if self.cfg.per_visitor_tokens else self.engine.tokens.values
        persona = self.engine.persona(ip)
        if first in ("whoami",):
            return user
        if first == "id":
            return f"uid=1001({user}) gid=1001({user}) groups=1001({user}),27(sudo)"
        if first == "hostname":
            return persona.hostname
        if first == "pwd":
            return f"/home/{user}"
        if first == "uname":
            return f"Linux {persona.hostname} {persona.kernel} #1 SMP x86_64 x86_64 x86_64 GNU/Linux"
        if first == "cat" and "os-release" in command:
            return f'PRETTY_NAME="{persona.os_name}"'
        if first == "ls":
            return "backup  deploy.sh  notes.txt" + ("  .env  .bash_history" if "-a" in command else "")
        if first in ("cd", "export", "clear", "history", "sudo") or not first:
            return ""
        if first == "echo":
            return command[5:].strip().strip("'\"")
        if first == "cat" and ".env" in command:
            return content.env_file(tokens).decode()
        if first == "cat" and "passwd" in command:
            return ("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                    f"www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n{user}:x:1001:1001::/home/{user}:/bin/bash")
        if first == "cat" and "notes" in command:
            return f"db: 10.20.0.15 portal_app / {tokens['db_password']}\naws key in ~/.env, rotate after go-live"
        return f"-bash: {first[:40]}: command not found"

    async def shell(self, reader, writer, ip, port, user: str):
        persona = self.engine.persona(ip)
        writer.write((f"\r\nWelcome to {persona.os_name} (GNU/Linux {persona.kernel} x86_64)\r\n\r\n"
                      f"Last login: Tue Dec  8 09:14:02 2026 from 10.20.0.7\r\n").encode())
        engine, history = self.engine, []
        for _ in range(40):
            writer.write(f"{user}@{persona.hostname}:~$ ".encode())
            line = await _line(reader, limit=512, timeout=120)
            if line is None:
                return
            command = re.sub(rb"\xff..", b"", line).decode("utf-8", "replace").strip()[:300]
            if command in ("exit", "logout", "quit"):
                writer.write(b"logout\r\n")
                return
            signals = ["fake_shell"]
            if engine.tokens.found_in(command):
                signals.append("honeytoken_used")
            payloads = fp.payload_classes(command)
            engine.record(ip, "telnet", port, "shell_command", signals, command=command[:200], username=user,
                          payloads=payloads or None)
            output = self.canned(command, user, ip)
            history.append(command)
            if output:
                writer.write((output.replace("\r\n", "\n").replace("\n", "\r\n") + "\r\n").encode("utf-8", "replace"))
            try:
                await asyncio.wait_for(writer.drain(), 10)
            except (asyncio.TimeoutError, ConnectionError):
                return

    async def redis(self, reader, writer, ip, port):
        self.engine.record(ip, "redis", port, "connect")
        persona = self.engine.persona(ip)
        old = persona.redis_version.startswith("5.")
        await self._pause(ip)
        for _ in range(40):
            try:
                data = await asyncio.wait_for(reader.read(4096), 20)
            except (asyncio.TimeoutError, ConnectionError):
                return
            if not data:
                return
            text = data.decode("latin-1")
            words = [w for w in re.split(r"\r?\n", text) if w and w[0] not in "*$"] if text.startswith("*") else text.split()
            command = (words[0].upper() if words else "")[:24]
            signals, kind = [], "command"
            if command == "PING":
                reply = b"+PONG\r\n"
            elif command == "AUTH":
                signals.append("login_attempt")
                kind = "login_attempt"
                reply = b"-ERR invalid password\r\n" if old else b"-WRONGPASS invalid username-password pair or user is disabled.\r\n"
            elif command == "INFO":
                body = (f"# Server\r\nredis_version:{persona.redis_version}\r\nredis_mode:standalone\r\n"
                        f"os:Linux {persona.kernel} x86_64\r\narch_bits:64\r\ntcp_port:{port}\r\n")
                reply = f"${len(body)}\r\n{body}\r\n".encode()
            elif command == "QUIT":
                writer.write(b"+OK\r\n")
                return
            else:
                notice = self._lure("redis", ip)
                reply = ("-NOAUTH Authentication required." + (" " + notice if notice else "") + "\r\n").encode("ascii")
                if command in REDIS_DANGEROUS:
                    signals.append("attack_payload")
            if self.engine.tokens.found_in(text):
                signals.append("honeytoken_used")
            self.engine.record(ip, "redis", port, kind, signals, command=command, args=len(words) - 1,
                               payloads=["redis_takeover"] if "attack_payload" in signals else None)
            writer.write(reply)
