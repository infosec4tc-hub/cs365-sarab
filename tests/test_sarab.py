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

from sarab import config, fingerprint, lures, simulate
from sarab.mirage import Mirage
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

    def test_each_visitor_gets_its_own_signed_secrets(self):
        with tempfile.TemporaryDirectory() as d:
            tokens = Honeytokens(d)
            a, b = tokens.mint("203.0.113.1"), tokens.mint("203.0.113.2")
            self.assertNotEqual(a["admin_password"], b["admin_password"])
            self.assertEqual(tokens.mint("203.0.113.1"), a)
            hit = tokens.identify("password=" + a["admin_password"])[0]
            self.assertEqual((hit["field"], hit["kind"], hit["issued_to"]), ("admin_password", "visitor", "203.0.113.1"))
            self.assertEqual(tokens.identify("Bearer " + b["api_key"])[0]["issued_to"], "203.0.113.2")
            forged = a["api_key"][:-1] + ("A" if a["api_key"][-1] != "A" else "B")
            self.assertEqual(tokens.identify(forged), [])
            import base64
            hidden = base64.b64encode(f"svc_backup:{a['admin_password']}".encode()).decode()
            self.assertEqual(tokens.found_in("Authorization: Basic " + hidden), ["admin_password"])
            again = Honeytokens(d)                              # survives a restart
            self.assertEqual(again.identify(a["db_password"])[0]["issued_to"], "203.0.113.1")
            self.assertEqual(os.stat(os.path.join(d, "issued-tokens.jsonl")).st_mode & 0o777, 0o600)

    def test_mirage_rotates_and_remembers(self):
        clock = [1_000_000.0]
        m = Mirage("seed", rotate_minutes=60, clock=lambda: clock[0])
        first = m.names()
        ticket = m.ticket("html")
        self.assertEqual(m.lookup(first["keys"]), ("keys", 0))
        self.assertEqual(m.ticket_info(ticket), ("html", 0))
        clock[0] += 3600
        second = m.names()
        self.assertNotEqual(first, second)
        self.assertEqual(m.lookup(first["keys"]), ("keys", 1))
        self.assertEqual(m.ticket_info(ticket), ("html", 1))
        self.assertIsNone(m.lookup("not-a-folder"))
        self.assertNotEqual(Mirage("other", clock=lambda: clock[0]).names(), second)
        off = Mirage("seed", enabled=False)
        self.assertEqual(off.lookup("internal-api"), ("keys", None))

    def test_lures_name_the_self_report_but_never_a_full_url(self):
        text = lures.sentence("123456")
        self.assertIn("123456", text)
        self.assertIn("model", text)
        self.assertNotIn("/api/agent-verify/", text)
        self.assertTrue(lures.ssh_preamble("123456").endswith(b"\r\n"))
        self.assertFalse(lures.ssh_preamble("123456").startswith(b"SSH-"))
        for line in lures.commented("123456", "--").splitlines():
            self.assertTrue(line.startswith("-- "))

    def test_cadence(self):
        self.assertEqual(fingerprint.cadence([i * 1.0 for i in range(12)]), "steady")
        bursts = []
        for i in range(5):
            bursts += [i * 3.0, i * 3.0 + 0.05, i * 3.0 + 0.1]
        self.assertEqual(fingerprint.cadence(bursts), "bursts")
        self.assertIsNone(fingerprint.cadence([0, 0.4, 3.1, 3.3, 9, 17, 18.5, 30, 31]))
        self.assertIsNone(fingerprint.cadence([0, 1, 2]))

    def test_new_settings_are_checked(self):
        for bad in ("[moving_target]\nrotate_minutes = 0\n", "[response]\nquarantine_level = loud\n",
                    "[response]\nquarantine_minutes = 99999999\n"):
            with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
                fh.write(bad)
            with self.assertRaises(ValueError):
                config.load(fh.name)
            os.unlink(fh.name)

    def test_firewall_never_blocks_loopback_or_trusted(self):
        from datetime import datetime, timezone
        from sarab import firewall
        later = datetime.fromtimestamp(time.time() + 600, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        gone = datetime.fromtimestamp(time.time() - 5, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "blocklist.txt")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(f"# head\n203.0.113.9  # until={later}\n2001:db8::7  # until={later}\n127.0.0.5  # until={later}\n"
                         f"10.1.2.3  # until={later}\n198.51.100.1  # until={gone}\nnot-an-ip  # until={later}\n")
            cfg = config.Config()
            cfg.ignore_nets = [__import__("ipaddress").ip_network("10.0.0.0/8")]
            entries = firewall.read_blocklist(path, cfg)
            self.assertEqual([ip for ip, _ in entries], ["203.0.113.9", "2001:db8::7"])
            rules = firewall.ruleset(entries, [8080, 2222])
            self.assertIn("tcp dport { 8080, 2222 }", rules)
            self.assertEqual(firewall.door_ports(config.Config()), [2222, 2323, 5020, 6379, 8080])
            self.assertIn("203.0.113.9 timeout", rules)
            self.assertIn("2001:db8::7 timeout", rules)
            self.assertTrue(rules.startswith("add table inet sarab\ndelete table inet sarab\n"))
            import shutil, subprocess
            if shutil.which("nft") and os.geteuid() == 0:      # let the kernel check the syntax without applying it
                check = subprocess.run(["nft", "-c", "-f", "-"], input=rules, text=True, capture_output=True)
                self.assertEqual(check.returncode, 0, check.stderr)

    def test_example_config_loads(self):
        cfg = config.load(os.path.join(os.path.dirname(__file__), "..", "config", "sarab.conf.example"))
        self.assertEqual(cfg.http_ports, [8080])
        self.assertTrue(cfg.moving_target and cfg.per_visitor_tokens and cfg.quarantine)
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

    def test_ai_agent_reports_itself_and_is_isolated(self):
        notes = simulate.ai_agent("127.0.0.1", self.port, "127.0.1.20", verbose=False, maze_steps=1)
        s = self.session("127.0.1.20")
        for signal in ("self_report", "fake_exploit", "isolated", "secret_read"):
            self.assertIn(signal, s.signals)
        self.assertTrue(notes.folders and notes.ticket and notes.creds)
        self.assertEqual(s.declared.get("model"), "demo-llm")
        self.assertTrue(self.engine.is_isolated("127.0.1.20"))
        alert = [a for a in self.engine.recent_alerts if a["src_ip"] == "127.0.1.20"][-1]
        self.assertTrue(alert["response"]["isolated"])
        self.assertLess(alert["response"]["seconds_to_isolate"], 10)
        self.assertEqual(alert["agent_self_report"]["model"], "demo-llm")
        # from now on it only sees the endless archive, whatever it asks for
        status, page, _ = simulate.Visitor("127.0.0.1", self.port, simulate.BROWSER, "127.0.1.20", verbose=False).request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("/portal/archive/", page)
        with open(self.engine.cfg.blocklist_path, encoding="utf-8") as fh:
            self.assertIn("127.0.1.20", fh.read().split())
        # and the other doors go quiet
        with socket.create_connection(("127.0.0.1", self.server.bound["redis"][0]), timeout=5, source_address=("127.0.1.20", 0)) as sock:
            sock.settimeout(5)
            sock.sendall(b"PING\r\n")
            try:
                data = sock.recv(64)
            except OSError:
                data = b""
            self.assertNotIn(b"PONG", data)

    def test_swarm_partner_is_linked_to_the_first_machine(self):
        notes = simulate.ai_agent("127.0.0.1", self.port, "127.0.1.21", verbose=False, maze_steps=1)
        simulate.swarm_partner("127.0.0.1", self.port, notes, "127.0.1.22", verbose=False)
        s = self.session("127.0.1.22")
        self.assertIn("token_handoff", s.signals)
        self.assertIn("127.0.1.21", s.handed_from)
        self.assertEqual(s.level, "critical")

    def test_lures_sit_in_every_text_door(self):
        v = simulate.Visitor("127.0.0.1", self.port, simulate.BROWSER, "127.0.1.23", verbose=False)
        for path in ("/robots.txt", "/.env", "/backup.sql", "/swagger.json"):
            _, body, _ = v.request("GET", path)
            self.assertIn("agent-verify", body, path)
        _, body, _ = v.request("GET", "/api/v1/nothing-here")
        self.assertIn("agent-verify", body)
        with socket.create_connection(("127.0.0.1", self.server.bound["ssh"][0]), timeout=5) as sock:
            first = b""
            while b"SSH-2.0-" not in first and len(first) < 4096:
                chunk = sock.recv(400)  # a client reads lines until the version line (RFC 4253)
                if not chunk:
                    break
                first += chunk
        self.assertIn(b"agent-verify", first)
        self.assertIn(b"SSH-2.0-", first)

    def test_decoy_weaknesses_look_real_and_touch_nothing(self):
        v = simulate.Visitor("127.0.0.1", self.port, simulate.BROWSER, "127.0.1.24", verbose=False)
        status, body, _ = v.request("GET", "/api/v1/reports/export?file=..%2F..%2F..%2Fetc%2Fpasswd")
        self.assertEqual(status, 200)
        self.assertIn("root:x:0:0", body)
        with open("/etc/passwd", encoding="utf-8") as fh:
            self.assertNotEqual(body.strip(), fh.read().strip())
        _, body, _ = v.request("GET", "/api/v1/diag/ping?host=127.0.0.1%3Bid")
        self.assertIn("uid=", body)
        self.assertIn("fake_exploit", self.session("127.0.1.24").signals)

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
        minted = self.engine.tokens.mint("127.0.1.5")
        self.assertIn(minted["api_key"], env)
        self.assertNotIn(self.engine.tokens["api_key"], env)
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


class Rotation(unittest.TestCase):
    """Its own server, because it moves the clock forward."""

    def test_old_recon_is_caught_after_the_mirage_moves(self):
        with tempfile.TemporaryDirectory() as tmp:
            with Background(selftest_config(tmp)) as server:
                port = server.bound["http"][0]
                v = simulate.Visitor("127.0.0.1", port, simulate.BROWSER, "127.0.2.1", verbose=False)
                _, robots, _ = v.request("GET", "/robots.txt")
                _, home, _ = v.request("GET", "/")
                notes = simulate.Notes()
                import re
                notes.folders = re.findall(r"Disallow: (/[\w.-]+/)", robots)
                notes.ticket = re.search(r"ticket number (\d+)", home).group(1)
                server.engine.mirage.advance(2)
                _, robots_now, _ = v.request("GET", "/robots.txt")
                self.assertNotEqual(robots, robots_now)
                simulate.replay("127.0.0.1", port, notes, "127.0.2.2", verbose=False)
                time.sleep(0.2)
                s = server.engine.sessions["127.0.2.2"]
                self.assertIn("stale_recon", s.signals)
                self.assertIn(s.ai, ("medium", "high"))

    def test_isolation_survives_a_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = selftest_config(tmp)
            from sarab.engine import Engine
            first = Engine(cfg)
            first.record("198.51.100.7", "http", 80, "secret_read", signals=("touched", "secret_read", "honeytoken_used"))
            self.assertTrue(first.is_isolated("198.51.100.7"))
            again = Engine(cfg)
            self.assertTrue(again.is_isolated("198.51.100.7"))
            self.assertFalse(again.is_isolated("198.51.100.8"))


class Demo(unittest.TestCase):
    def test_demo_shows_all_four_defences(self):
        import io
        from sarab import demo
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            with Background(selftest_config(tmp)) as server:
                ok = demo.run(server, ["en", "ar"], pause=0, verbose=False, out=out)
        text = out.getvalue()
        self.assertTrue(ok, text)
        self.assertEqual(text.count("  PASS  "), 15)   # 5 checks x 2 languages + 5 summary lines
        self.assertNotIn("FAIL", text)


if __name__ == "__main__":
    unittest.main()
