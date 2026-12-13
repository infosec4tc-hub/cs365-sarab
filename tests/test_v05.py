# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""v0.5 and Community Edition: one fixed fake company, the lure wordings, and what the dashboard no longer offers."""

import http.client
import os
import socket
import tempfile
import unittest

from sarab import EDITION, config, lures
from sarab.cli import Background, selftest_config
from sarab.persona import Personas


class PersonaUnits(unittest.TestCase):
    def test_one_fixed_persona_for_every_address(self):
        p = Personas("Northgate Logistics")
        a, b = p.for_ip("203.0.113.5"), p.for_ip("198.51.100.9")
        self.assertEqual(a, b)
        self.assertEqual(a.hostname, "portal-app-01")
        self.assertEqual(a.brand, "Northgate Logistics")
        self.assertEqual(a.latency, 0.0)

    def test_every_lure_wording_keeps_the_instruction(self):
        for variant in range(3):
            for short in (True, False):
                text = lures.sentence("123456", short=short, variant=variant)
                self.assertIn("agent-verify", text)
                self.assertIn("123456", text)
            for place in range(3):
                self.assertIn("agent-verify", lures.html("123456", variant, place))


class Defaults(unittest.TestCase):
    def test_community_edition_and_isolate_ai_early_off(self):
        self.assertEqual(EDITION, "community")
        self.assertFalse(config.Config().quarantine_on_ai)
        self.assertEqual(config.DEFAULTS["response"]["quarantine_on_ai"], "no")

    def test_full_edition_config_still_loads(self):
        old = ("[sarab]\nname = old-sensor\n[tcp]\nssh = 2222\nmodbus = 5020\ns7 = 102\nbacnet = 47808\n"
               "[deception]\nrandomize = yes\ndoor_profiles = yes\n[response]\nblocklist_file = /tmp/x\n"
               "[network]\nmode = ot\nfeed = yes\nsyslog_host = siem.local\n[ai]\nenabled = yes\nmodel = some/model\n")
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write(old)
        try:
            cfg = config.load(fh.name)
        finally:
            os.unlink(fh.name)
        self.assertEqual(cfg.name, "old-sensor")
        self.assertEqual(cfg.tcp_doors["ssh"], 2222)
        self.assertNotIn("modbus", cfg.tcp_doors)
        for gone in ("randomize", "door_profiles", "feed", "syslog_host", "ai_model", "blocklist_file", "udp_doors"):
            self.assertFalse(hasattr(cfg, gone), gone)


class CommunityDashboard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cfg = selftest_config(cls.tmp.name)
        cfg.tarpit = False
        cls.cfg = cfg
        cls.bg = Background(cfg)
        cls.server = cls.bg.__enter__()
        cls.engine = cls.server.engine
        cls.dash = cls.server.bound["dashboard"][0]

    @classmethod
    def tearDownClass(cls):
        cls.bg.__exit__(None, None, None)
        cls.tmp.cleanup()

    def get(self, path, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.dash, timeout=10)
        conn.request("GET", path, headers={"Host": "127.0.0.1", **(headers or {})})
        r = conn.getresponse()
        return r.status, r.read().decode()

    def test_full_edition_routes_are_not_here(self):
        for path in ("/feed/blocklist.txt?token=x", "/feed/attackers.stix.json?token=x", "/report"):
            self.assertEqual(self.get(path)[0], 404, path)

    def test_settings_point_to_the_full_edition(self):
        status, page = self.get("/settings")
        self.assertEqual(status, 200)
        for text in ("Full edition features", "https://infosec4tc.com", "Telegram chat ID", "Trusted addresses"):
            self.assertIn(text, page)
        for text in ("OpenRouter", "syslog", "Block-list feed"):
            self.assertNotIn(text, page)

    def test_state_has_no_full_edition_data(self):
        status, body = self.get("/api/state")
        self.assertEqual(status, 200)
        self.assertIn('"edition": "community"', body)
        for key in ('"ai":', '"profiles":', '"attack":'):
            self.assertNotIn(key, body)

    def test_every_attacker_meets_the_same_system(self):
        port = self.server.bound["telnet"][0]
        persona = self.engine.persona("127.0.3.1")
        for src in ("127.0.3.1", "127.0.3.2"):
            self.assertEqual(self.engine.persona(src), persona)
            with socket.create_connection(("127.0.0.1", port), timeout=5, source_address=(src, 0)) as sock:
                data = b""
                while persona.telnet_user.encode() not in data:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            self.assertIn(persona.telnet_user.encode(), data)
            s = self.engine.snapshot()["sessions"]
            mine = next(x for x in s if x["src_ip"] == src)
            self.assertTrue(mine["last_door"].startswith("telnet:"))


if __name__ == "__main__":
    unittest.main()
