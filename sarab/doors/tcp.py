# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""Non-web doors: SSH, Telnet, Redis and Modbus look-alikes.

Each one speaks just enough of its protocol to be found and prodded. None of them can log anyone
in, run a command or store data.
"""

from __future__ import annotations

import asyncio
import re
import struct

from .. import lures
from ..engine import Engine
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
            if self.engine.tokens.found_in(user_s, pass_s):
                signals.append("honeytoken_used")
            self.engine.record(ip, "telnet", port, "login_attempt", signals, username=user_s[:80], password_masked=mask(pass_s))
            await asyncio.sleep(2 if self.cfg.tarpit else 0)
            writer.write(b"\r\nLogin incorrect\r\n")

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
