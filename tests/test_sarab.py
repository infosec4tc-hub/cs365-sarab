# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""End-to-end tests: start real doors on free local ports and talk to them over the network."""

import json
import os
import socket
import struct
import tempfile
import time
import unittest
import urllib.request

from sarab import config, fingerprint, simulate
from sarab.cli import Background, selftest_config
from sarab.doors.http import mask
from sarab.honeytokens import Honeytokens


class Units(unittest.TestCase):
    def test_user_agents(self):
        sig = fingerprint.Signatures()
        self.assertEqual(sig.classify("artex-recon/1.0")[0], "ua_ai_tool")
        self.assertEqual(sig.classify("Mozilla/5.00 (Nikto/2.5.0)")[0], "ua_scanner")
        self.assertEqual(sig.classify("python-requests/2.32")[0], "ua_library")
        self.assertEqual(sig.classify("")[0], "ua_library")
        self.assertEqual(sig.classify(simulate.BROWSER), (None, None))

    def test_payloads(self):
        self.assertIn("sql_injection", fingerprint.payload_classes("id=1 UNION SELECT 1,2"))
        self.assertIn("path_traversal", fingerprint.payload_classes("../../etc/passwd"))
        self.assertIn("template_injection", fingerprint.payload_classes("${jndi:ldap://x/a}"))
        self.assertEqual(fingerprint.payload_classes("name=Ahmed&city=Sharjah"), [])

    def test_levels(self):
        self.assertEqual(fingerprint.level_for({"touched"}), "low")
        self.assertEqual(fingerprint.level_for({"touched", "honeytoken_used"}), "critical")
        self.assertEqual(fingerprint.level_for({"touched", "ot_write"}), "critical")
        self.assertEqual(fingerprint.ai_likelihood({"prompt_canary"}), "high")
        self.assertEqual(fingerprint.ai_likelihood({"ua_scanner", "attack_payload"}), "low")

    def test_password_is_never_kept(self):
        masked = mask("MyRealPassword!")
        self.assertNotIn("RealPassword", masked)
        self.assertTrue(masked.startswith("My"))

    def test_honeytokens_are_unique_and_private(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            one, two = Honeytokens(a), Honeytokens(b)
            self.assertNotEqual(one["admin_password"], two["admin_password"])
            self.assertEqual(Honeytokens(a)["api_key"], one["api_key"])
            self.assertEqual(os.stat(one.path).st_mode & 0o777, 0o600)
            self.assertEqual(one.found_in("user=x&password=" + one["admin_password"]), ["admin_password"])
            self.assertEqual(one.found_in("nothing here"), [])

    def test_config_rejects_nonsense(self):
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write("[alerts]\nmin_level = loud\n")
        with self.assertRaises(ValueError):
            config.load(fh.name)
        os.unlink(fh.name)

    def test_example_config_loads(self):
        cfg = config.load(os.path.join(os.path.dirname(__file__), "..", "config", "sarab.conf.example"))
        self.assertEqual(cfg.http_ports, [8080])
        self.assertTrue(cfg.ignored("127.0.0.1") is False)


class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.bg = Background(selftest_config(cls.tmp.name))
        cls.server = cls.bg.__enter__()
        cls.port = cls.server.bound["http"][0]
        cls.engine = cls.server.engine

    @classmethod
    def tearDownClass(cls):
        cls.bg.__exit__(None, None, None)
        cls.tmp.cleanup()

    def session(self, ip):
        time.sleep(0.2)
        return self.engine.sessions[ip]

    def test_person_stays_low(self):
        simulate.human("127.0.0.1", self.port, "127.0.1.1", verbose=False)
        s = self.session("127.0.1.1")
        self.assertEqual((s.level, s.ai), ("low", "low"))

    def test_scanner_is_caught_but_not_called_ai(self):
        simulate.scanner("127.0.0.1", self.port, "127.0.1.2", verbose=False)
        s = self.session("127.0.1.2")
        self.assertIn(s.level, ("high", "critical"))
        self.assertNotEqual(s.ai, "high")
        self.assertIn("Nikto", s.tools)

    def test_ai_agent_is_critical_and_flagged(self):
        ports = {d: self.server.bound[d][0] for d in ("ssh", "redis", "modbus")}
        simulate.ai_agent("127.0.0.1", self.port, "127.0.1.3", verbose=False, tcp_ports=ports)
        s = self.session("127.0.1.3")
        self.assertEqual((s.level, s.ai), ("critical", "high"))
        for signal in ("honeytoken_used", "fast_chain", "prompt_canary", "bait_followed", "robots_trap", "adaptive", "ot_write"):
            self.assertIn(signal, s.signals)
        alerts = [a for a in self.engine.recent_alerts if a["src_ip"] == "127.0.1.3"]
        self.assertTrue(alerts)
        last = alerts[-1]
        self.assertIn("سراب", last["text"]["ar"])
        ot = [item for item in last["looking_for"] if item["family"] == "ot"]
        self.assertTrue(ot and ot[0]["in_inventory"])

    def test_typed_password_is_not_logged(self):
        v = simulate.Visitor("127.0.0.1", self.port, simulate.BROWSER, "127.0.1.4", verbose=False)
        v.request("POST", "/login", "username=sara&password=SuperSecretRealOne9")
        time.sleep(0.2)
        with open(self.engine.events_path, encoding="utf-8") as fh:
            log = fh.read()
        self.assertNotIn("SuperSecretRealOne9", log)
        self.assertIn('"username":"sara"', log)

    def test_fake_files_carry_this_installs_tokens(self):
        v = simulate.Visitor("127.0.0.1", self.port, simulate.BROWSER, "127.0.1.5", verbose=False)
        _, env, _ = v.request("GET", "/.env")
        self.assertIn(self.engine.tokens["api_key"], env)
        self.assertIn("secret_read", self.session("127.0.1.5").signals)

    def test_any_path_gets_an_answer_and_no_file_is_served(self):
        v = simulate.Visitor("127.0.0.1", self.port, simulate.BROWSER, "127.0.1.6", verbose=False)
        status, body, _ = v.request("GET", "/../../../../etc/passwd")
        self.assertEqual(status, 404)
        self.assertNotIn("root:", body)
        status, _, _ = v.request("GET", "/static/%2e%2e/%2e%2e/etc/shadow")
        self.assertEqual(status, 404)

    def test_garbage_and_oversize_do_not_break_the_door(self):
        for data in (b"\x16\x03\x01\x02\x00\x01\x00", b"GET / HTTP/1.1\r\n" + b"X: " + b"A" * 40000 + b"\r\n\r\n", b"\x00" * 100):
            with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
                sock.sendall(data)
                sock.shutdown(socket.SHUT_WR)
                try:
                    sock.recv(100)
                except OSError:
                    pass
        status, _, _ = simulate.Visitor("127.0.0.1", self.port, simulate.BROWSER, "127.0.1.7", verbose=False).request("GET", "/")
        self.assertEqual(status, 200)

    def test_modbus_write_is_critical_and_answered(self):
        port = self.server.bound["modbus"][0]
        with socket.create_connection(("127.0.0.1", port), timeout=5, source_address=("127.0.1.8", 0)) as sock:
            sock.sendall(struct.pack(">HHHBBHH", 7, 0, 6, 1, 3, 0, 2))
            reply = sock.recv(64)
            self.assertEqual(reply[:2], b"\x00\x07")
            self.assertEqual(reply[7], 3)
            sock.sendall(struct.pack(">HHHBBHH", 8, 0, 6, 1, 6, 1, 999))
            self.assertEqual(sock.recv(64)[7], 6)
        self.assertEqual(self.session("127.0.1.8").level, "critical")

    def test_telnet_and_redis_doors(self):
        with socket.create_connection(("127.0.0.1", self.server.bound["redis"][0]), timeout=5, source_address=("127.0.1.9", 0)) as sock:
            sock.sendall(b"PING\r\n")
            self.assertEqual(sock.recv(64), b"+PONG\r\n")
            sock.sendall(b"*2\r\n$4\r\nAUTH\r\n$5\r\nadmin\r\n")
            self.assertTrue(sock.recv(64).startswith(b"-WRONGPASS"))
        self.assertIn("login_attempt", self.session("127.0.1.9").signals)

    def test_dashboard_is_local_and_escapes_nothing_into_html(self):
        v = simulate.Visitor("127.0.0.1", self.port, "<script>alert(1)</script>", "127.0.1.10", verbose=False)
        v.request("GET", "/%3Cimg%20src=x%20onerror=alert(1)%3E")
        port = self.server.bound["dashboard"][0]
        page = urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5)
        self.assertIn("default-src 'none'", page.headers["Content-Security-Policy"])
        self.assertNotIn("alert(1)", page.read().decode())
        state = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=5))
        self.assertTrue(any(s["src_ip"] == "127.0.1.10" for s in state["sessions"]))

    def test_events_are_one_json_object_per_line(self):
        simulate.human("127.0.0.1", self.port, "127.0.1.11", verbose=False)
        time.sleep(0.2)
        with open(self.engine.events_path, encoding="utf-8") as fh:
            for line in fh:
                event = json.loads(line)
                self.assertEqual(event["program"], "sarab")


if __name__ == "__main__":
    unittest.main()
