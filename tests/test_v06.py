# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""v0.6: six more IT fake doors (FTP, SMTP, MySQL, RDP, SMB, Elasticsearch)."""

import socket
import struct
import tempfile
import time
import unittest

from sarab import config
from sarab.cli import Background, selftest_config

NEW_TCP = ("ftp", "smtp", "mysql", "rdp", "smb", "elasticsearch")


def connect(port, source="127.0.0.1"):
    s = socket.create_connection(("127.0.0.1", port), timeout=5, source_address=(source, 0))
    return s


def recv_until(s, marker: bytes, limit=8192):
    data = b""
    while marker not in data and len(data) < limit:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


class NewDoors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cfg = selftest_config(cls.tmp.name)
        cfg.tcp_doors.update({name: 0 for name in NEW_TCP})
        cfg.tarpit = False
        cls.bg = Background(cfg)
        cls.server = cls.bg.__enter__()
        cls.engine = cls.server.engine

    @classmethod
    def tearDownClass(cls):
        cls.bg.__exit__(None, None, None)
        cls.tmp.cleanup()

    def port(self, name):
        return self.server.bound[name][0]

    def events(self, door, source):
        time.sleep(0.3)
        return [e for e in self.engine.recent_events if e["door"] == door and e["src_ip"] == source]

    def test_all_six_listen(self):
        for name in NEW_TCP:
            self.assertTrue(self.server.bound.get(name), name)

    def test_config_reads_new_doors(self):
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write("[tcp]\nftp = 21\nsmb = 445\nrdp = 0\n")
        cfg = config.load(fh.name)
        self.assertEqual(cfg.tcp_doors["ftp"], 21)
        self.assertEqual(cfg.tcp_doors["smb"], 445)
        self.assertNotIn("rdp", cfg.tcp_doors)

    def test_ftp_login_is_refused_and_recorded(self):
        src = "127.0.0.41"
        with connect(self.port("ftp"), src) as s:
            banner = b""
            while not any(line.startswith(b"220 ") for line in banner.split(b"\r\n")[:-1]):
                chunk = s.recv(4096)
                self.assertTrue(chunk)
                banner += chunk
            s.sendall(b"USER admin\r\n")
            self.assertIn(b"331", recv_until(s, b"\r\n"))
            s.sendall(b"PASS hunter2\r\n")
            self.assertIn(b"530", recv_until(s, b"\r\n"))
        self.assertTrue(any(e["kind"] == "login_attempt" for e in self.events("ftp", src)))

    def test_smtp_relay_test_is_an_attack(self):
        src = "127.0.0.42"
        with connect(self.port("smtp"), src) as s:
            self.assertTrue(recv_until(s, b"\r\n").startswith(b"220 "))
            s.sendall(b"EHLO test\r\n")
            self.assertIn(b"250 DSN", recv_until(s, b"250 DSN"))
            s.sendall(b"MAIL FROM:<a@example.org>\r\n")
            recv_until(s, b"\r\n")
            s.sendall(b"RCPT TO:<victim@example.com>\r\n")
            self.assertIn(b"454", recv_until(s, b"\r\n"))
        self.assertTrue(any(e.get("payloads") == ["open_relay_test"] for e in self.events("smtp", src)))

    def test_mysql_handshake_and_denied(self):
        src = "127.0.0.43"
        with connect(self.port("mysql"), src) as s:
            head = s.recv(4)
            size = int.from_bytes(head[:3], "little")
            body = b""
            while len(body) < size:
                body += s.recv(size - len(body))
            self.assertEqual(body[0], 10)
            version = body[1:body.index(b"\x00", 1)].decode()
            self.assertEqual(version, self.engine.persona(src).mysql_version)
            login = struct.pack("<IIB", 0x000FA685, 16777216, 33) + b"\x00" * 23 + b"root\x00" + b"\x14" + b"x" * 20
            s.sendall(struct.pack("<I", len(login))[:3] + b"\x01" + login)
            reply = s.recv(512)
            self.assertIn(b"Access denied for user 'root'", reply)
        self.assertTrue(any(e.get("username") == "root" for e in self.events("mysql", src)))

    def test_rdp_confirms_and_takes_the_cookie(self):
        src = "127.0.0.44"
        cookie = b"Cookie: mstshash=administrator\r\n"
        x224 = bytes([6 + len(cookie) + 8, 0xE0, 0, 0, 0, 0, 0]) + cookie + struct.pack("<BBHI", 1, 0, 8, 3)
        with connect(self.port("rdp"), src) as s:
            s.sendall(bytes([3, 0]) + struct.pack(">H", 4 + len(x224)) + x224)
            reply = s.recv(64)
            self.assertEqual(reply[0], 3)
            self.assertEqual(reply[5], 0xD0)
        self.assertTrue(any(e.get("username") == "administrator" for e in self.events("rdp", src)))

    def test_smb_negotiate_answers_as_smb2(self):
        src = "127.0.0.45"
        header = b"\xfeSMB" + struct.pack("<HHIHHII", 64, 0, 0, 0, 0, 0, 0) + struct.pack("<Q", 1) + b"\x00" * 24
        body = struct.pack("<HHHHI", 36, 2, 1, 0, 0) + b"\x00" * 24 + struct.pack("<HH", 0x0210, 0x0311)
        payload = header + body
        with connect(self.port("smb"), src) as s:
            s.sendall(b"\x00" + len(payload).to_bytes(3, "big") + payload)
            reply = s.recv(4096)
        self.assertEqual(reply[4:8], b"\xfeSMB")
        dialect = struct.unpack("<H", reply[4 + 64 + 4:4 + 64 + 6])[0]
        self.assertEqual(dialect, self.engine.persona(src).smb_dialect)
        self.assertTrue(self.events("smb", src))

    def test_elasticsearch_banner_and_write_attack(self):
        src = "127.0.0.46"
        with connect(self.port("elasticsearch"), src) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            data = recv_until(s, b"}\n}") if False else recv_until(s, b"You Know, for Search")
            self.assertIn(self.engine.persona(src).es_version.encode(), data)
        with connect(self.port("elasticsearch"), src) as s:
            s.sendall(b"DELETE /customers HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            self.assertIn(b"403", recv_until(s, b"\"status\": 403"))
        self.assertTrue(any(e["kind"] == "write" for e in self.events("elasticsearch", src)))

    def test_attackers_meet_one_consistent_server(self):
        banners = set()
        for i in range(60, 64):
            with connect(self.port("smtp"), f"127.0.0.{i}") as s:
                banners.add(recv_until(s, b"\r\n"))
        self.assertEqual(len(banners), 1)


if __name__ == "__main__":
    unittest.main()
