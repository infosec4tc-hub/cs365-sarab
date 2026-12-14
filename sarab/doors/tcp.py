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
import hashlib
import os
import re
import struct
import time

from .. import fingerprint as fp
from .. import lures
from ..engine import Engine
from . import content
from .http import mask

SSH_LIBS = re.compile(r"paramiko|libssh|asyncssh|golang|go\b|nmap|jsch|putty_?scp|russh|erlang", re.I)
REDIS_MAX_COMMANDS = 16      # v0.8.2: commands answered from one read (pipelining), each with its own reply
REDIS_DANGEROUS = {"CONFIG", "SET", "SLAVEOF", "REPLICAOF", "MODULE", "EVAL", "FLUSHALL", "FLUSHDB", "SAVE", "BGSAVE", "DEBUG", "SCRIPT"}


# v0.8.2 (M5l): after the version exchange a real OpenSSH server sends its KEXINIT. These are the algorithm lists
# of OpenSSH 9.x (and, without the post-quantum and strict-kex names, of older 8.x releases).
SSH_KEX_9 = ("sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,"
             "ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,"
             "diffie-hellman-group18-sha512,diffie-hellman-group14-sha256,ext-info-s,kex-strict-s-v00@openssh.com")
SSH_KEX_8 = ("curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,"
             "diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,"
             "diffie-hellman-group14-sha256")
SSH_HOSTKEY = "rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519"
SSH_CIPHERS = "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com"
SSH_MACS = ("umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,"
            "hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1")


def ssh_kexinit(banner: str) -> bytes:
    """One SSH_MSG_KEXINIT binary packet (RFC 4253 section 7.1), unencrypted, as OpenSSH sends it."""
    version = re.search(r"OpenSSH_(\d+)\.(\d+)", banner or "")
    major, minor = (int(version.group(1)), int(version.group(2))) if version else (9, 6)
    if (major, minor) >= (9, 5):
        kex = SSH_KEX_9
    elif (major, minor) >= (8, 9):
        kex = SSH_KEX_9.replace(",kex-strict-s-v00@openssh.com", "")
    else:
        kex = SSH_KEX_8 + ",ext-info-s"
    name_list = lambda text: struct.pack(">I", len(text)) + text.encode()
    payload = (bytes([20]) + os.urandom(16) + name_list(kex) + name_list(SSH_HOSTKEY) + name_list(SSH_CIPHERS) * 2
               + name_list(SSH_MACS) * 2 + name_list("none,zlib@openssh.com") * 2 + name_list("") * 2 + b"\x00" + b"\x00" * 4)
    padding = 8 - (len(payload) + 5) % 8
    if padding < 4:
        padding += 8
    return struct.pack(">IB", len(payload) + padding + 1, padding) + payload + os.urandom(padding)


async def _line(reader, limit=256, timeout=20) -> bytes | None:
    try:
        data = await asyncio.wait_for(reader.readline(), timeout)
    except (asyncio.TimeoutError, ConnectionError, ValueError):
        return None
    return data[:limit] if data else None


def redis_commands(buffer: bytes) -> tuple[list, bytes]:
    """Split what a client sent into Redis commands: RESP arrays or inline lines. Returns (commands, rest),
    where rest is an incomplete command still waiting for more bytes."""
    commands, i = [], 0
    while i < len(buffer) and len(commands) < 64:
        if buffer[i:i + 1] == b"*":
            end = buffer.find(b"\r\n", i)
            if end < 0:
                break
            try:
                count = max(0, min(int(buffer[i + 1:end]), 64))
            except ValueError:
                return commands, b""
            j, words = end + 2, []
            for _ in range(count):
                if buffer[j:j + 1] != b"$":
                    break
                stop = buffer.find(b"\r\n", j)
                if stop < 0:
                    return commands, buffer[i:]
                try:
                    size = max(0, min(int(buffer[j + 1:stop]), 8192))
                except ValueError:
                    return commands, b""
                if len(buffer) < stop + 2 + size + 2:
                    return commands, buffer[i:]
                words.append(buffer[stop + 2:stop + 2 + size].decode("latin-1"))
                j = stop + 2 + size + 2
            if len(words) < count:
                return commands, buffer[i:] if j >= len(buffer) else b""
            commands.append(words)
            i = j
        else:
            end = buffer.find(b"\n", i)
            if end < 0:
                break
            line = buffer[i:end].decode("latin-1").strip()
            if line:
                commands.append(line.split())
            i = end + 1
    return commands, buffer[i:]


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
        # One write, so the notice lines (when switched on) and the version line leave together.
        persona = self.engine.persona(ip)
        anchored = bool(self.engine.host) or bool(self.engine.mirage.anchor_ssh)
        banner = persona.ssh_banner if anchored else self.engine.mirage.ssh_banner().decode().strip()
        greeting = (banner + "\r\n").encode()
        if self.cfg.ssh_preamble_on():
            # v0.8.2 (M5l): off by default when anchored, because a real OpenSSH never sends a line before its
            # version and that alone gives the door away. [deception] ssh_preamble = yes turns it back on.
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
        if not text.startswith("SSH-"):
            writer.write(b"Invalid SSH identification string.\r\n")   # what OpenSSH answers to anything else
            return
        writer.write(ssh_kexinit(banner))   # the key exchange starts as on a real server, then times out
        try:  # hold the visitor for a while, then go quiet, like a server whose login grace time ran out
            await asyncio.wait_for(reader.read(4096), 8 if self.cfg.tarpit else 1)
            await asyncio.wait_for(reader.read(4096), 8 if self.cfg.tarpit else 1)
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
            return content.uname_a(persona.hostname, persona.kernel) if "-a" in command else "Linux"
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

    def last_login(self, persona, user: str, ip: str) -> str:
        """v0.8.2 (M5f): a plausible previous login for this machine and user: a few hours to two weeks ago,
        from an address of the office network. Stable for the persona, different for every machine."""
        h = int.from_bytes(hashlib.sha256(f"{self.engine.tokens['mint_key']}:lastlog:{persona.hostname}:{user}:{ip}".encode()).digest()[:8], "big")
        day = 86400
        when = time.time() - (3 * 3600 + h % (14 * day))
        when -= when % day - (8 * 3600 + (h >> 20) % (10 * 3600))   # office hours on that day
        stamp = time.gmtime(min(when, time.time() - 600))
        source = f"10.{(h >> 8) % 60}.{(h >> 16) % 250}.{2 + (h >> 24) % 250}"
        return f"Last login: {time.strftime('%a %b', stamp)} {stamp.tm_mday:2d} {time.strftime('%H:%M:%S %Y', stamp)} from {source}"

    async def shell(self, reader, writer, ip, port, user: str):
        persona = self.engine.persona(ip)
        writer.write((f"\r\nWelcome to {persona.os_name} (GNU/Linux {persona.kernel} x86_64)\r\n\r\n"
                      f"{self.last_login(persona, user, ip)}\r\n").encode())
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
        """A Redis server with requirepass set (v0.8.2, M5e): nothing but AUTH works before a login, PING and
        INFO included, as on a real protected server. Pipelined commands each get their own reply."""
        self.engine.record(ip, "redis", port, "connect")
        persona = self.engine.persona(ip)
        old = persona.redis_version.startswith("5.")
        await self._pause(ip)
        buffer, handled = b"", 0
        while handled < 40:
            try:
                data = await asyncio.wait_for(reader.read(4096), 20)
            except (asyncio.TimeoutError, ConnectionError):
                return
            if not data:
                return
            buffer = (buffer + data)[-16384:]
            commands, buffer = redis_commands(buffer)
            replies = []
            for words in commands[:REDIS_MAX_COMMANDS]:
                handled += 1
                reply, stop = self._redis_reply(ip, port, words, old)
                replies.append(reply)
                if stop:
                    writer.write(b"".join(replies))
                    return
            if replies:
                writer.write(b"".join(replies))

    def _redis_reply(self, ip, port, words: list, old: bool) -> tuple[bytes, bool]:
        command = (words[0].upper() if words else "")[:24]
        text = " ".join(words)[:2048]
        signals, kind, stop = [], "command", False
        if command == "AUTH":
            signals.append("login_attempt")
            kind = "login_attempt"
            reply = b"-ERR invalid password\r\n" if old else b"-WRONGPASS invalid username-password pair or user is disabled.\r\n"
        elif command == "QUIT":
            reply, stop = b"+OK\r\n", True
        elif command in ("PING", "INFO", "HELLO"):
            reply = b"-NOAUTH Authentication required.\r\n"
        else:
            notice = self._lure("redis", ip)
            reply = ("-NOAUTH Authentication required." + (" " + notice if notice else "") + "\r\n").encode("ascii")
            if command in REDIS_DANGEROUS:
                signals.append("attack_payload")
        if self.engine.tokens.found_in(text):
            signals.append("honeytoken_used")
        self.engine.record(ip, "redis", port, kind, signals, command=command, args=max(0, len(words) - 1),
                           payloads=["redis_takeover"] if "attack_payload" in signals else None)
        return reply, stop
