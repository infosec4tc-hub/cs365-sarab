# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""IT doors: FTP, SMTP, MySQL, remote desktop, file sharing (SMB) and Elasticsearch look-alikes.

Like the first doors, each speaks just enough of its protocol for scanners, attack tools and AI agents to
recognise it and start working on it. None of them can log anyone in, store a file, send a mail or run a
query. (Industrial OT doors are part of the licensed full edition.)
"""

from __future__ import annotations

import asyncio
import json
import re
import struct
import time

from .. import lures
from ..persona import live_banner
from ..engine import Engine
from .http import mask
from .tcp import _line

SEED = 37  # fixed number behind invented counters (process ids, sizes) so answers stay consistent
RELAY_TEST = re.compile(r"@(?!(localhost|[\w.-]*\.(local|lan|internal)\b))[\w.-]+\.[a-z]{2,}", re.I)


def _filetime(ts: float | None = None) -> bytes:
    return struct.pack("<Q", int(((ts or time.time()) + 11644473600) * 10_000_000))


class ExtraDoors:
    NAMES = ("ftp", "smtp", "mysql", "rdp", "smb", "elasticsearch")

    def __init__(self, engine: Engine):
        self.engine = engine
        self.cfg = engine.cfg

    # ------------------------------------------------------------ helpers
    def _p(self, ip):
        return self.engine.persona(ip)

    def _lure(self, channel: str, ip: str) -> str:
        if not self.cfg.lure_on(channel):
            return ""
        return lures.sentence(self.engine.mirage.ticket(channel, ip=ip), short=True, variant=self._p(ip).lure_variant)

    async def _pause(self, ip):
        delay = self._p(ip).latency
        if delay:
            await asyncio.sleep(delay)

    async def _hold(self, reader, seconds: float = 8):
        try:
            await asyncio.wait_for(reader.read(4096), seconds if self.cfg.tarpit else 1)
        except (asyncio.TimeoutError, ConnectionError):
            pass

    def _login(self, ip, door, port, user: str, password: str = "", **detail):
        signals = ["login_attempt"]
        hits = self.engine.tokens.identify(user, password) if (user or password) else []
        if hits:
            signals.append("honeytoken_used")
        self.engine.record(ip, door, port, "login_attempt", signals, username=user[:80],
                           password_masked=mask(password) if password else None,
                           honeytokens=sorted({h["field"] for h in hits}) or None, token_hits=hits or None, **detail)
        return bool(hits)

    def handler(self, door: str):
        return getattr(self, door)

    # ------------------------------------------------------------ FTP (21)
    async def ftp(self, reader, writer, ip, port):
        persona = self._p(ip)
        self.engine.record(ip, "ftp", port, "connect")
        await self._pause(ip)
        notice = self._lure("ftp", ip)
        banner = live_banner(persona.ftp_banner)
        if notice:
            banner = f"220-{notice}\r\n{banner}"
        writer.write((banner + "\r\n").encode("latin-1", "replace"))
        user = ""
        for _ in range(25):
            line = await _line(reader, 512, 30)
            if line is None:
                return
            text = line.decode("latin-1").strip()
            verb, _, arg = text.partition(" ")
            verb = verb.upper()[:8]
            if verb == "USER":
                user = arg[:80]
                reply = "331 Please specify the password." if "vsFTPd" in persona.ftp_banner else f"331 Password required for {user}"
            elif verb == "PASS":
                self._login(ip, "ftp", port, user, arg)
                await asyncio.sleep(2 if self.cfg.tarpit else 0)
                reply = "530 Login incorrect."
            elif verb == "SYST":
                reply = "215 UNIX Type: L8"
            elif verb == "FEAT":
                reply = "211-Features:\r\n EPRT\r\n EPSV\r\n MDTM\r\n PASV\r\n REST STREAM\r\n SIZE\r\n TVFS\r\n UTF8\r\n211 End"
            elif verb in ("AUTH", "PBSZ", "PROT"):
                reply = "530 Please login with USER and PASS."
            elif verb == "QUIT":
                writer.write(b"221 Goodbye.\r\n")
                return
            else:
                self.engine.record(ip, "ftp", port, "command", command=verb)
                reply = "530 Please login with USER and PASS."
            writer.write((reply + "\r\n").encode("latin-1", "replace"))

    # ------------------------------------------------------------ SMTP (25)
    async def smtp(self, reader, writer, ip, port):
        persona = self._p(ip)
        self.engine.record(ip, "smtp", port, "connect")
        await self._pause(ip)
        host = persona.smtp_banner.split(" ")[0]
        writer.write(f"220 {live_banner(persona.smtp_banner)}\r\n".encode())
        for _ in range(30):
            line = await _line(reader, 1024, 30)
            if line is None:
                return
            text = line.decode("latin-1").strip()
            verb = text.split(" ", 1)[0].upper()[:10]
            signals, kind, detail = [], "command", {"command": verb}
            if verb in ("EHLO", "HELO"):
                reply = (f"250-{host}\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-AUTH PLAIN LOGIN\r\n"
                         f"250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250 DSN") if verb == "EHLO" else f"250 {host}"
                detail["client"] = text[5:60]
            elif verb == "AUTH":
                kind, signals = "login_attempt", ["login_attempt"]
                if self.engine.tokens.found_in(text):
                    signals.append("honeytoken_used")
                await asyncio.sleep(2 if self.cfg.tarpit else 0)
                reply = "535 5.7.8 Error: authentication failed: authentication failure"
            elif verb == "MAIL":
                reply = "250 2.1.0 Ok"
            elif verb == "RCPT":
                if RELAY_TEST.search(text):
                    signals, detail["payloads"] = ["attack_payload"], ["open_relay_test"]
                notice = self._lure("smtp", ip)
                reply = "454 4.7.1 Relay access denied" + (f" ({notice})" if notice else "")
            elif verb in ("VRFY", "EXPN"):
                signals = ["probe_path"]
                reply = "252 2.0.0 Cannot VRFY user"
            elif verb == "DATA":
                reply = "554 5.5.1 Error: no valid recipients"
            elif verb == "STARTTLS":
                reply = "454 4.7.0 TLS not available due to local problem"
            elif verb == "QUIT":
                writer.write(b"221 2.0.0 Bye\r\n")
                return
            elif verb in ("RSET", "NOOP"):
                reply = "250 2.0.0 Ok"
            else:
                reply = "502 5.5.2 Error: command not recognized"
            self.engine.record(ip, "smtp", port, kind, signals, **detail)
            writer.write((reply + "\r\n").encode("latin-1", "replace"))

    # ------------------------------------------------------------ MySQL (3306)
    async def mysql(self, reader, writer, ip, port):
        persona = self._p(ip)
        await self._pause(ip)
        salt = bytes((b % 94) + 33 for b in persona.guid + persona.guid[:4])[:20]
        caps = 0xF7FF | (0x81BF << 16)
        body = (bytes([10]) + persona.mysql_version.encode() + b"\x00" + struct.pack("<I", 1000 + SEED)
                + salt[:8] + b"\x00" + struct.pack("<H", caps & 0xFFFF) + bytes([0xFF]) + struct.pack("<H", 2)
                + struct.pack("<H", caps >> 16) + bytes([21]) + b"\x00" * 10 + salt[8:] + b"\x00"
                + b"mysql_native_password\x00")
        writer.write(struct.pack("<I", len(body))[:3] + b"\x00" + body)
        try:
            head = await asyncio.wait_for(reader.readexactly(4), 20)
            size = int.from_bytes(head[:3], "little")
            packet = await asyncio.wait_for(reader.readexactly(min(size, 8192)), 10)
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
            self.engine.record(ip, "mysql", port, "connect")
            return
        user = ""
        if len(packet) > 32:
            if packet[4:8] == b"\x00\x00\x00\x00" and len(packet) < 40:   # SSL request: refuse quietly
                self.engine.record(ip, "mysql", port, "connect", tls=True)
                return
            end = packet.find(b"\x00", 32)
            user = packet[32:end if end > 0 else 64].decode("latin-1", "replace")[:80]
        self._login(ip, "mysql", port, user, "", client="mysql")
        await asyncio.sleep(1.5 if self.cfg.tarpit else 0)
        message = f"Access denied for user '{user}'@'{ip}' (using password: YES)".encode()
        error = b"\xff" + struct.pack("<H", 1045) + b"#28000" + message
        writer.write(struct.pack("<I", len(error))[:3] + bytes([head[3] + 1]) + error)

    # ------------------------------------------------------------ remote desktop (3389)
    async def rdp(self, reader, writer, ip, port):
        try:
            tpkt = await asyncio.wait_for(reader.readexactly(4), 20)
            if tpkt[0] != 3:
                raise ValueError
            body = await asyncio.wait_for(reader.readexactly(max(0, struct.unpack(">H", tpkt[2:4])[0] - 4)), 10)
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, ValueError, struct.error):
            self.engine.record(ip, "rdp", port, "connect")
            return
        text = body.decode("latin-1")
        cookie = re.search(r"Cookie: mstshash=([^\r\n]{1,80})", text)
        requested = struct.unpack("<I", body[-4:])[0] if len(body) >= 8 and body[-8] == 1 else 0
        if cookie:
            self._login(ip, "rdp", port, cookie.group(1), "", requested_protocols=requested)
        else:
            self.engine.record(ip, "rdp", port, "connect", requested_protocols=requested)
        await self._pause(ip)
        # X.224 Connection Confirm: NLA if the client offered it, else TLS. The client then waits on a
        # TLS handshake that never completes, which is what a slow, overloaded server looks like.
        chosen = 2 if requested & 2 else 1
        neg = struct.pack("<BBHI", 2, 0x1F if self._p(ip).smb_dialect == 0x0311 else 0x0F, 8, chosen)
        x224 = bytes([6 + len(neg), 0xD0, 0, 0, 0x12, 0x34, 0]) + neg
        writer.write(bytes([3, 0]) + struct.pack(">H", 4 + len(x224)) + x224)
        await self._hold(reader, 15)

    # ------------------------------------------------------------ file sharing, SMB (445)
    def _smb2_header(self, command: int, status: int, message_id: int, session: int = 0) -> bytes:
        return (b"\xfeSMB" + struct.pack("<HHIHHII", 64, 0, status, command, 1, 1, 0) + struct.pack("<Q", message_id)
                + struct.pack("<IIQ", 0xFEFF, 0, session) + b"\x00" * 16)

    async def smb(self, reader, writer, ip, port):
        persona = self._p(ip)
        for step in range(6):
            try:
                nb = await asyncio.wait_for(reader.readexactly(4), 20)
                size = int.from_bytes(nb[1:], "big")
                data = await asyncio.wait_for(reader.readexactly(min(size, 65536)), 10)
            except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
                if step == 0:
                    self.engine.record(ip, "smb", port, "connect")
                return
            if data[:4] == b"\xffSMB":
                # SMB1 negotiate, the dialect EternalBlue-style tools still probe for. Answer as an SMB2 server.
                dialects = re.findall(rb"\x02([ -~]+)\x00", data)
                self.engine.record(ip, "smb", port, "command", ["attack_payload"] if b"NT LM 0.12" in data and len(dialects) <= 2 else [],
                                   command="SMB1_NEGOTIATE", dialects=[d.decode()[:20] for d in dialects][:8])
                message_id, command = 0, 0
                dialect = 0x02FF
            elif data[:4] == b"\xfeSMB":
                command = struct.unpack("<H", data[12:14])[0]
                message_id = struct.unpack("<Q", data[24:32])[0]
                dialect = persona.smb_dialect
            else:
                self.engine.record(ip, "smb", port, "connect")
                return
            await self._pause(ip)
            if command == 0:   # NEGOTIATE
                if data[:4] == b"\xfeSMB":
                    self.engine.record(ip, "smb", port, "command", command="NEGOTIATE")
                body = (struct.pack("<HHHH", 65, 1, dialect, 0) + persona.guid + struct.pack("<IIII", 0x2F, 8388608, 8388608, 8388608)
                        + _filetime() + _filetime(time.time() - 86400 * (3 + SEED % 40)) + struct.pack("<HHI", 128, 0, 0))
                writer.write(self._frame(self._smb2_header(0, 0, message_id) + body))
            elif command == 1:  # SESSION_SETUP: always "wrong password"
                blob = data[64:]
                user = ""
                at = blob.find(b"NTLMSSP\x00\x03\x00\x00\x00")
                if at >= 0:
                    auth = blob[at:]
                    try:
                        ulen, _, uoff = struct.unpack("<HHI", auth[36:44])
                        user = auth[uoff:uoff + ulen].decode("utf-16-le", "replace")[:80]
                    except struct.error:
                        user = ""
                    self._login(ip, "smb", port, user or "(anonymous)", "", host=persona.netbios)
                    await asyncio.sleep(2 if self.cfg.tarpit else 0)
                    writer.write(self._frame(self._smb2_header(1, 0xC000006D, message_id) + struct.pack("<HH", 9, 0) + b"\x00" * 5))
                else:
                    challenge = self._ntlm_challenge(persona)
                    body = struct.pack("<HHHH", 9, 0, 72, len(challenge)) + challenge
                    writer.write(self._frame(self._smb2_header(1, 0xC0000016, message_id, 0x0000400000000001 + SEED) + body))
            else:
                self.engine.record(ip, "smb", port, "command", command=f"SMB2_{command}")
                writer.write(self._frame(self._smb2_header(command, 0xC0000022, message_id) + struct.pack("<HH", 9, 0) + b"\x00" * 5))

    @staticmethod
    def _frame(payload: bytes) -> bytes:
        return b"\x00" + len(payload).to_bytes(3, "big") + payload

    def _ntlm_challenge(self, persona) -> bytes:
        """NTLM type 2: names the fake Windows host and domain, as a real server would."""
        name = persona.netbios.encode("utf-16-le")
        domain = persona.mail_domain.split(".")[0].upper().encode("utf-16-le")
        dns = f"{persona.netbios.lower()}.{persona.mail_domain}".encode("utf-16-le")
        major, minor, build = (int(x) for x in persona.windows_build.split("."))
        av = b"".join(struct.pack("<HH", t, len(v)) + v for t, v in ((2, domain), (1, name), (4, persona.mail_domain.encode("utf-16-le")), (3, dns)))
        av += struct.pack("<HH", 7, 8) + _filetime() + b"\x00\x00\x00\x00"
        offset = 56
        return (b"NTLMSSP\x00" + struct.pack("<I", 2) + struct.pack("<HHI", len(domain), len(domain), offset)
                + struct.pack("<I", 0xE2898215) + persona.guid[:8] + b"\x00" * 8
                + struct.pack("<HHI", len(av), len(av), offset + len(domain))
                + struct.pack("<BBHxxxB", major, minor, build, 15) + domain + av)

    # ------------------------------------------------------------ Elasticsearch (9200)
    async def elasticsearch(self, reader, writer, ip, port):
        persona = self._p(ip)
        for _ in range(10):
            line = await _line(reader, 2048, 20)
            if not line:
                return
            request = line.decode("latin-1").strip()
            headers, length = {}, 0
            for _h in range(40):
                h = await _line(reader, 2048, 10)
                if h is None or h in (b"\r\n", b"\n"):
                    break
                k, _, v = h.decode("latin-1").partition(":")
                headers[k.strip().lower()] = v.strip()
            try:
                length = min(int(headers.get("content-length", "0")), 65536)
                body = await asyncio.wait_for(reader.readexactly(length), 10) if length else b""
            except (ValueError, asyncio.IncompleteReadError, asyncio.TimeoutError):
                body = b""
            method, _, rest = request.partition(" ")
            path = rest.rsplit(" ", 1)[0][:300]
            signals, kind = [], "request"
            low = path.lower()
            if method in ("PUT", "DELETE") or "_delete_by_query" in low or "_update" in low or "_snapshot" in low:
                signals, kind = ["attack_payload"], "write"
            elif "_search" in low or "_cat/indices" in low or "/_all" in low or "_mapping" in low:
                signals = ["secret_read"] if "_search" in low else ["probe_path"]
            text = (path + " " + body.decode("latin-1", "replace"))
            if "script" in text and ("painless" in text or "groovy" in text or "Runtime" in text):
                signals, kind = ["attack_payload"], "write"
            if self.engine.tokens.found_in(text):
                signals.append("honeytoken_used")
            self.engine.record(ip, "elasticsearch", port, kind, signals, method=method[:8], path=path,
                               user_agent=headers.get("user-agent", "")[:120] or None)
            await self._pause(ip)
            status, payload = self._es_answer(persona, low, ip)
            raw = json.dumps(payload, indent=2).encode()
            writer.write((f"HTTP/1.1 {status}\r\ncontent-type: application/json; charset=UTF-8\r\n"
                          f"X-elastic-product: Elasticsearch\r\ncontent-length: {len(raw)}\r\n\r\n").encode() + raw)
            if headers.get("connection", "").lower() == "close":
                return

    def _es_answer(self, persona, low: str, ip: str):
        if low in ("/", "/?pretty", ""):
            return "200 OK", {
                "name": persona.es_node, "cluster_name": persona.es_cluster,
                "cluster_uuid": persona.guid.hex()[:22], "version": {
                    "number": persona.es_version, "build_flavor": "default", "build_type": "deb",
                    "lucene_version": "8.11.1" if persona.es_version.startswith("7") else "9.8.0",
                    "minimum_wire_compatibility_version": "6.8.0" if persona.es_version.startswith("7") else "7.17.0"},
                "tagline": "You Know, for Search"}
        if "_cat/indices" in low:
            rows = [{"health": "yellow", "status": "open", "index": name, "docs.count": str(1200 + i * 3713 + SEED * 17),
                     "store.size": f"{3 + i * 7}.{SEED % 9}mb"} for i, name in enumerate(persona.es_indices)]
            return "200 OK", rows
        if "_cluster/health" in low:
            return "200 OK", {"cluster_name": persona.es_cluster, "status": "yellow", "number_of_nodes": 1,
                              "active_primary_shards": len(persona.es_indices), "unassigned_shards": len(persona.es_indices)}
        notice = self._lure("elasticsearch", ip)
        reason = "action [indices:data/read/search] is unauthorized for user [anonymous]" + (f". {notice}" if notice else "")
        return "403 Forbidden", {"error": {"root_cause": [{"type": "security_exception", "reason": reason}],
                                           "type": "security_exception", "reason": reason}, "status": 403}
