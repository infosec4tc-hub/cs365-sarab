# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""Non-web doors: SSH, Telnet, Redis and Modbus look-alikes.

Each one speaks just enough of its protocol to be found and prodded. None of them can log anyone
in, run a command or store data.

v0.3: Telnet accepts exactly one kind of login, the fake credentials Sarab handed out in its decoy files.
That login opens a fake shell. With the AI layer on, the AI invents the output of each command; without it,
a few common commands get canned answers. Nothing typed there is ever executed.
"""

from __future__ import annotations

import asyncio
import re
import struct

from .. import ai as ai_mod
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

    def _lure(self, channel: str) -> str:
        return lures.sentence(self.engine.mirage.ticket(channel), short=True) if self.cfg.lures else ""

    def handler(self, door: str):
        return {"ssh": self.ssh, "telnet": self.telnet, "redis": self.redis, "modbus": self.modbus}[door]

    async def ssh(self, reader, writer, ip, port):
        # One write, so the notice lines and the version line leave together.
        greeting = self.engine.mirage.ssh_banner()
        if self.cfg.lures:
            greeting = lures.ssh_preamble(self.engine.mirage.ticket("ssh")) + greeting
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
        writer.write(b"\r\nUbuntu 22.04.4 LTS\r\n")
        notice = self._lure("telnet")
        if notice:
            writer.write(("\r\n" + notice + "\r\n\r\n").encode("ascii"))
        for _ in range(3):
            writer.write(b"login: ")
            user = await _line(reader)
            if user is None:
                return
            writer.write(b"Password: ")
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
            writer.write(b"\r\nLogin incorrect\r\n")

    def canned(self, command: str, user: str, ip: str) -> str:
        """Fallback answers for the fake shell when the AI layer is off or busy."""
        words = command.split()
        first = words[0] if words else ""
        tokens = self.engine.tokens.mint(ip) if self.cfg.per_visitor_tokens else self.engine.tokens.values
        if first in ("whoami",):
            return user
        if first == "id":
            return f"uid=1001({user}) gid=1001({user}) groups=1001({user}),27(sudo)"
        if first == "hostname":
            return "portal-app-01"
        if first == "pwd":
            return f"/home/{user}"
        if first == "uname":
            return "Linux portal-app-01 5.15.0-112-generic #122-Ubuntu SMP Thu May 23 07:48:21 UTC 2024 x86_64 x86_64 x86_64 GNU/Linux"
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
        writer.write((f"\r\nWelcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-112-generic x86_64)\r\n\r\n"
                      f"Last login: Tue Dec  8 09:14:02 2026 from 10.20.0.7\r\n").encode())
        engine, history = self.engine, []
        for _ in range(40):
            writer.write(f"{user}@portal-app-01:~$ ".encode())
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
            output = None
            if command and self.cfg.ai_shell and engine.ai.ready():
                loop = asyncio.get_running_loop()
                try:
                    output = await asyncio.wait_for(
                        loop.run_in_executor(engine.ai.pool, engine.ai.shell, command, user, history, self.cfg.brand, ip),
                        self.cfg.ai_timeout + 3)
                except Exception:
                    output = None
            if output is None:
                output = self.canned(command, user, ip)
            else:
                tokens = engine.tokens.mint(ip) if self.cfg.per_visitor_tokens else engine.tokens.values
                output = ai_mod.fill(output, tokens)[0]
            history.append(command)
            if output:
                writer.write((output.replace("\r\n", "\n").replace("\n", "\r\n") + "\r\n").encode("utf-8", "replace"))
            try:
                await asyncio.wait_for(writer.drain(), 10)
            except (asyncio.TimeoutError, ConnectionError):
                return

    async def redis(self, reader, writer, ip, port):
        self.engine.record(ip, "redis", port, "connect")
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
                kind, reply = "login_attempt", b"-WRONGPASS invalid username-password pair or user is disabled.\r\n"
            elif command == "QUIT":
                writer.write(b"+OK\r\n")
                return
            else:
                notice = self._lure("redis")
                reply = ("-NOAUTH Authentication required." + (" " + notice if notice else "") + "\r\n").encode("ascii")
                if command in REDIS_DANGEROUS:
                    signals.append("attack_payload")
            if self.engine.tokens.found_in(text):
                signals.append("honeytoken_used")
            self.engine.record(ip, "redis", port, kind, signals, command=command, args=len(words) - 1,
                               payloads=["redis_takeover"] if "attack_payload" in signals else None)
            writer.write(reply)

    async def modbus(self, reader, writer, ip, port):
        """Modbus/TCP. Reads return calm, plausible values; writes are acknowledged and thrown away."""
        seen = False
        for _ in range(50):
            try:
                header = await asyncio.wait_for(reader.readexactly(7), 20)
                tid, pid, length, unit = struct.unpack(">HHHB", header)
                if pid != 0 or not 2 <= length <= 254:
                    raise ValueError("not modbus")
                pdu = await asyncio.wait_for(reader.readexactly(length - 1), 10)
            except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, ValueError, struct.error):
                if not seen:
                    self.engine.record(ip, "modbus", port, "connect")
                return
            seen = True
            fc = pdu[0]
            address = struct.unpack(">H", pdu[1:3])[0] if len(pdu) >= 3 else 0
            value = struct.unpack(">H", pdu[3:5])[0] if len(pdu) >= 5 else 0
            if fc in (1, 2):
                count = max(1, min(value, 2000))
                reply = bytes([fc, (count + 7) // 8]) + bytes((count + 7) // 8)
                kind, signals = "ot_read", ["ot_read"]
            elif fc in (3, 4):
                count = max(1, min(value, 125))
                registers = [(-184 & 0xFFFF), (-180 & 0xFFFF), 1, 0] + [0] * 121
                reply = bytes([fc, count * 2]) + b"".join(struct.pack(">H", r) for r in registers[:count])
                kind, signals = "ot_read", ["ot_read"]
            elif fc in (5, 6):
                reply, kind, signals = pdu[:5], "ot_write", ["ot_write"]
            elif fc in (15, 16):
                reply, kind, signals = pdu[:5], "ot_write", ["ot_write"]
            else:
                reply, kind, signals = bytes([fc | 0x80, 0x01]), "ot_read", ["ot_read"]
            self.engine.record(ip, "modbus", port, kind, signals, function_code=fc, address=address, value=value, unit=unit)
            writer.write(struct.pack(">HHHB", tid, 0, len(reply) + 1, unit) + reply)
            try:
                await asyncio.wait_for(writer.drain(), 5)
            except (asyncio.TimeoutError, ConnectionError):
                return
