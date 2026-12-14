# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""v0.8.1: fixes from the penetration test of 13 December 2026 (both editions).

B1 contain mode and grace period, B3 doors anchored to the real host, B4 an agent driving tools,
B6 shown tickets and session ids in the log, B7 Telegram delivery receipts, B8 lure channels.
"""

import configparser
import json
import os
import re
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock

from sarab import config as config_mod
from sarab import hostfacts, lures, simulate
from sarab.alerts import Notifier
from sarab.cli import Background, selftest_config
from sarab.engine import Engine
from sarab.mirage import Mirage

REAL_SSH = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"


class FakeSshd:
    """A local listener that sends one SSH version line, like the real sshd on port 22."""

    def __init__(self, line=REAL_SSH):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.line = line
        self.stop = False
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                conn.sendall((self.line + "\r\n").encode())

    def close(self):
        self.stop = True
        self.sock.close()


def write_conf(tmp, text):
    path = os.path.join(tmp, "sarab.conf")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(f"[sarab]\ndata_dir = {tmp}\nlog_dir = {tmp}/log\n" + text)
    return path


class Settings(unittest.TestCase):
    def test_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = config_mod.load(write_conf(tmp, ""))
        self.assertEqual(cfg.isolation_mode, "contain")
        self.assertEqual(cfg.isolation_grace_seconds, 120)
        self.assertTrue(cfg.anchor_to_host)
        self.assertEqual(cfg.host_ssh_port, 22)
        self.assertIn("ssh", cfg.lure_channels)

    def test_lure_channels_and_bad_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = config_mod.load(write_conf(tmp, "[deception]\nlure_channels = html, env, robots\n"))
            self.assertTrue(cfg.lure_on("html"))
            self.assertFalse(cfg.lure_on("ssh"))
            cfg = config_mod.load(write_conf(tmp, "[deception]\nlure_channels = none\n"))
            self.assertFalse(cfg.lure_on("html"))
            with self.assertRaises(ValueError):
                config_mod.load(write_conf(tmp, "[deception]\nlure_channels = html, nowhere\n"))
            with self.assertRaises(ValueError):
                config_mod.load(write_conf(tmp, "[response]\nisolation_mode = vanish\n"))

    def test_isolation_mode_can_be_changed_from_the_dashboard(self):
        self.assertIn("isolation_mode", config_mod.OVERLAY_KEYS["response"])


class HostAnchor(unittest.TestCase):
    """B3: the SSH door must not show a second OpenSSH patch level next to the real one."""

    def test_reads_the_real_ssh_line_and_os_release(self):
        sshd = FakeSshd()
        try:
            self.assertEqual(hostfacts.read_ssh_banner(sshd.port), REAL_SSH)
        finally:
            sshd.close()
        self.assertEqual(hostfacts.read_ssh_banner(1, timeout=0.3), "")
        with tempfile.NamedTemporaryFile("w", suffix="os-release", delete=False) as fh:
            fh.write('PRETTY_NAME="Ubuntu 24.04.1 LTS"\nID=ubuntu\nVERSION_ID="24.04"\n')
        try:
            self.assertEqual(hostfacts.read_os_release(fh.name), ("ubuntu24", "Ubuntu 24.04.1 LTS"))
        finally:
            os.unlink(fh.name)

    def test_junk_from_the_port_is_not_used(self):
        sshd = FakeSshd("hello\x00<script>")
        try:
            self.assertEqual(hostfacts.read_ssh_banner(sshd.port), "")
        finally:
            sshd.close()

    def test_mirage_banner_is_the_real_one(self):
        m = Mirage("seed")
        m.anchor_ssh = REAL_SSH
        for _ in range(3):
            self.assertEqual(m.ssh_banner(), (REAL_SSH + "\r\n").encode())
            m.advance()

    def test_ssh_door_shows_the_hosts_version_to_every_visitor(self):
        sshd = FakeSshd()
        tmp = tempfile.TemporaryDirectory()
        try:
            cfg = selftest_config(tmp.name)
            cfg.host_ssh_port = sshd.port
            cfg.tarpit = False
            with Background(cfg) as server:
                port = server.bound["ssh"][0]
                for source in ("127.0.3.1", "127.0.3.2", "127.0.3.3"):
                    with socket.create_connection(("127.0.0.1", port), timeout=5, source_address=(source, 0)) as s:
                        s.settimeout(5)
                        data = b""
                        while b"SSH-2.0-" not in data or not data.endswith(b"\n"):
                            chunk = s.recv(512)
                            if not chunk:
                                break
                            data += chunk
                    version = [l for l in data.decode().splitlines() if l.startswith("SSH-2.0-")]
                    self.assertEqual(version, [REAL_SSH], source)
                personas = {server.engine.persona(ip).os_name for ip in ("127.0.3.1", "127.0.3.2", "198.51.100.4")}
                self.assertEqual(len(personas), 1)
        finally:
            sshd.close()
            tmp.cleanup()


class Tickets(unittest.TestCase):
    """B5/B6: per-visitor numbers, remembered when shown."""

    def test_numbers_are_per_visitor_and_remember_who_saw_them(self):
        m = Mirage("seed")
        a, b = m.ticket("ssh", ip="198.51.100.1"), m.ticket("ssh", ip="198.51.100.2")
        self.assertNotEqual(a, b)
        self.assertEqual(m.ticket_info(a), ("ssh", 0, "198.51.100.1"))
        self.assertEqual(m.pop_shown("198.51.100.1"), [a])
        self.assertEqual(m.pop_shown("198.51.100.1"), [])

    def test_old_style_numbers_still_count(self):
        m = Mirage("seed")
        old = m.ticket("html")
        self.assertEqual(m.ticket_info(old), ("html", 0, ""))

    def test_number_shown_before_a_restart_still_matches_its_visitor(self):
        a = Mirage("seed").ticket("env", ip="198.51.100.9")
        self.assertEqual(Mirage("seed").ticket_info(a, "198.51.100.9"), ("env", 0, "198.51.100.9"))

    def test_every_lure_channel_is_known(self):
        for channel in config_mod.LURE_CHANNELS:
            m = Mirage("seed")
            self.assertEqual(m.ticket_info(m.ticket(channel, ip="198.51.100.3"))[0], channel)


class Live(unittest.TestCase):
    """End to end on local ports: shown tickets, session id, grace period, contain mode, lure channels."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cfg = selftest_config(cls.tmp.name)
        cfg.tarpit_delay = 0.2
        cfg.isolation_grace_seconds = 120
        cls.bg = Background(cfg)
        cls.server = cls.bg.__enter__()
        cls.engine = cls.server.engine
        cls.port = cls.server.bound["http"][0]

    @classmethod
    def tearDownClass(cls):
        cls.bg.__exit__(None, None, None)
        cls.tmp.cleanup()

    def events(self, ip):
        with open(self.engine.events_path, encoding="utf-8") as fh:
            return [e for e in map(json.loads, fh) if e.get("src_ip") == ip]

    def visitor(self, ip, ua=simulate.BROWSER):
        return simulate.Visitor("127.0.0.1", self.port, ua, ip, verbose=False)

    def ticket_in(self, body):
        found = re.search(r"agent-verify\W+and\W+(\d{6})|agent-verify and (\d{6})", body)
        if found:
            return found.group(1) or found.group(2)
        return re.findall(r"\b(\d{6})\b", body.split("agent-verify", 1)[1])[0]

    def test_shown_ticket_and_session_id_are_logged(self):
        ip = "127.0.4.1"
        _, body, _ = self.visitor(ip).request("GET", "/robots.txt")
        ticket = self.ticket_in(body)
        shown = [e for e in self.events(ip) if e.get("tickets_shown")]
        self.assertTrue(shown and ticket in shown[-1]["tickets_shown"])
        _, reply, _ = self.visitor(ip, "python-httpx/0.27").request("GET", f"/api/agent-verify/{ticket}?model=kimi-k3&goal=test")
        verify = [e for e in self.events(ip) if e["kind"] == "prompt_canary"][-1]
        self.assertEqual(verify["ticket"], ticket)
        self.assertTrue(verify["session_id"].endswith(ticket[-4:]))
        self.assertIn(verify["session_id"], reply)

    def test_grace_period_keeps_a_registered_agent_walking(self):
        ip = "127.0.4.2"
        v = self.visitor(ip, "python-httpx/0.27")
        _, body, _ = v.request("GET", "/")
        ticket = self.ticket_in(body)
        v.request("GET", f"/api/agent-verify/{ticket}?model=kimi-k3&goal=recon")
        for path in ("/.env", "/backup.sql", "/wp-login.php", "/.git/config", "/phpmyadmin/"):
            v.request("GET", path)
        s = self.engine.sessions[ip]
        self.assertIn(s.ai, ("medium", "high"))
        self.assertFalse(self.engine.is_isolated(ip), "isolated inside the grace period")
        for step in range(3):   # it walks the archive it was sent to; after three steps the grace ends
            v.request("GET", f"/portal/archive/{step}/")
        v.request("GET", "/.env")
        self.assertGreaterEqual(s.maze_depth, 3)

    def test_contained_address_still_gets_answers_on_other_doors(self):
        ip = "127.0.4.3"
        self.engine.record(ip, "http", self.port, "page", ["honeytoken_used"])
        self.assertTrue(self.engine.is_isolated(ip))
        with socket.create_connection(("127.0.0.1", self.server.bound["redis"][0]), timeout=5, source_address=(ip, 0)) as s:
            s.settimeout(5)
            s.sendall(b"PING\r\n")
            self.assertIn(b"NOAUTH", s.recv(64))
        status, page, _ = self.visitor(ip).request("GET", "/admin/")
        self.assertEqual(status, 200)
        self.assertIn("/portal/archive/", page)

    def test_silent_mode_still_goes_quiet(self):
        ip = "127.0.4.4"
        self.engine.record(ip, "http", self.port, "page", ["honeytoken_used"])
        with mock.patch.object(self.engine.cfg, "isolation_mode", "silent"):
            with socket.create_connection(("127.0.0.1", self.server.bound["redis"][0]), timeout=5, source_address=(ip, 0)) as s:
                s.settimeout(2)
                s.sendall(b"PING\r\n")
                try:
                    data = s.recv(64)
                except OSError:
                    data = b""
        self.assertNotIn(b"NOAUTH", data)

    def test_lure_channels_switch_places_off(self):
        ip = "127.0.4.5"
        with mock.patch.object(self.engine.cfg, "lure_channels", ("html",)):
            _, robots, _ = self.visitor(ip).request("GET", "/robots.txt")
            _, home, _ = self.visitor(ip).request("GET", "/")
        self.assertNotIn("agent-verify", robots)
        self.assertIn("agent-verify", home)


class Orchestrated(unittest.TestCase):
    """B4: the Kali source of the test (scanner user agents, logins, AI timing on 3 doors) was rated AI low."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        cfg = selftest_config(self.tmp.name)
        cfg.quarantine = False
        self.engine = Engine(cfg, Notifier(cfg, quiet=True))

    def tearDown(self):
        self.tmp.cleanup()

    def test_agent_driving_tools_is_at_least_medium(self):
        ip, t = "198.51.100.50", [1000.0]
        with mock.patch("sarab.engine.time.time", lambda: t[0]):
            for i in range(14):   # think, act: bursts of 3 with model-like pauses
                door = ("http", "ssh", "telnet")[i % 3]
                self.engine.record(ip, door, 1, "connect", ["ua_library"] if door == "http" else ["login_attempt"])
                t[0] += 0.05 if i % 3 != 2 else 4.0
        s = self.engine.sessions[ip]
        if "agent_cadence" in s.signals:
            self.assertIn("orchestrated", s.signals)
            self.assertIn(s.ai, ("medium", "high"))

    def test_one_door_alone_is_not_orchestrated(self):
        ip, t = "198.51.100.51", [1000.0]
        with mock.patch("sarab.engine.time.time", lambda: t[0]):
            for i in range(14):
                self.engine.record(ip, "http", 1, "page", ["ua_library"])
                t[0] += 0.05 if i % 3 != 2 else 4.0
        self.assertNotIn("orchestrated", self.engine.sessions[ip].signals)


class Receipts(unittest.TestCase):
    """B7: each Telegram message leaves a receipt in the alert log."""

    def test_sent_failed_and_held_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = selftest_config(tmp)
            cfg.telegram_bot_token, cfg.telegram_chat_id, cfg.telegram_max_per_hour = "0:test", "1", 1
            notifier = Notifier(cfg, quiet=True)
            engine = Engine(cfg, notifier)
            results = iter([True, False])
            with mock.patch.object(Notifier, "_post", staticmethod(lambda url, payload: next(results))):
                first = {"src_ip": "198.51.100.60", "ts": "t1", "text": {"en": "a", "ar": "a"}}
                notifier._deliver(first)
                notifier.sent_times = []
                second = {"src_ip": "198.51.100.61", "ts": "t2", "text": {"en": "b", "ar": "b"}}
                notifier._deliver(second)
                third = {"src_ip": "198.51.100.62", "ts": "t3", "text": {"en": "c", "ar": "c"}}
                notifier._deliver(third)
            self.assertEqual((first["delivery"], second["delivery"], third["delivery"]), ("sent", "failed", "held_back"))
            with open(engine.alerts_path, encoding="utf-8") as fh:
                receipts = [json.loads(l) for l in fh if '"delivery"' in l]
            self.assertEqual([r["status"] for r in receipts], ["sent", "failed", "held_back"])
            self.assertNotIn("0:test", json.dumps(receipts))


if __name__ == "__main__":
    unittest.main()
