"""v0.8.2: fixes from the penetration test of 0.8.1 (Community Edition)."""
import http.client
import os
import socket
import struct
import tempfile
import time
import unittest
from unittest import mock

from sarab import auth, dashboard, engine as engine_mod, fingerprint, hostfacts
from sarab.cli import Background, selftest_config
from sarab.doors import content, http as http_door, tcp
from sarab.engine import Engine, clean
from sarab.honeytokens import Honeytokens
from sarab.persona import Personas, live_banner, software_for


def get(port, path, source, headers=None, raw=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15, source_address=(source, 0))
    conn.request("GET", path, headers=headers or {})
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    return resp.status, dict((k.lower(), v) for k, v in resp.getheaders()), body


class Offline(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    # H1
    def test_h1_pathological_bodies_classify_fast(self):
        bodies = ["{{" + "a" * 65536, "${" + "{" * 65536, "<" + " " * 65536 + "img", "/*" + "*" * 65536,
                  "' or " * 13000, "../" * 21000 + "etc/passwd", "$(" * 32000, "a" * 65536 + "<script>"]
        for body in bodies:
            start = time.perf_counter()
            fingerprint.payload_classes(body)
            self.assertLess(time.perf_counter() - start, 1.0, body[:10])
        self.assertIn("path_traversal", fingerprint.payload_classes("../../etc/passwd"))
        self.assertIn("template_injection", fingerprint.payload_classes("{{7*7}}"))

    # H2
    def test_h2_attack_values_are_capped(self):
        eng = Engine(selftest_config(self.tmp.name))
        params = {f"p{i}": "x" * 5000 for i in range(200)}
        for n in range(20):
            eng.record("127.9.1.1", "http", 80, "page", [], attack_params={k: v + str(n) for k, v in params.items()})
        values = eng.sessions["127.9.1.1"].attack_values
        self.assertLessEqual(len(values), engine_mod.MAX_ATTACK_KEYS)
        self.assertTrue(all(len(v) <= engine_mod.MAX_ATTACK_VALUES for v in values.values()))
        self.assertTrue(all(len(x) <= engine_mod.MAX_ATTACK_VALUE_LEN for v in values.values() for x in v))
        self.assertEqual(http_door.MAX_ATTACK_PARAMS, 20)

    # H3: the visitor cap
    def test_h3_session_cap_holds_at_creation(self):
        eng = Engine(selftest_config(self.tmp.name))
        with mock.patch.object(engine_mod, "MAX_SESSIONS", 50):
            for i in range(120):
                eng.record(f"127.9.3.{i}", "http", 80, "page", [])
                self.assertLessEqual(len(eng.sessions), 50)
        self.assertIn("127.9.3.119", eng.sessions)
        self.assertNotIn("127.9.3.0", eng.sessions)

    # M1
    def test_m1_forwarded_for_only_from_trusted_proxies(self):
        headers = {"x-forwarded-for": "203.0.113.9"}
        cfg = selftest_config(self.tmp.name)
        trusted = cfg.http_trusted_proxies
        self.assertEqual(auth.client_address("198.51.100.7", headers, trusted), "198.51.100.7")
        self.assertEqual(auth.client_address("127.0.0.1", headers, trusted), "203.0.113.9")
        doors = http_door.HttpDoors.__new__(http_door.HttpDoors)
        doors.cfg = cfg
        self.assertEqual(doors.forwarded_for("198.51.100.7", headers), "198.51.100.7")
        self.assertEqual(doors.forwarded_for("127.0.0.1", headers), "203.0.113.9")
        self.assertEqual(doors.forwarded_for("127.0.0.1", {"x-forwarded-for": "fe80::1%eth0"}), "127.0.0.1")

    # M2
    def test_m2_lockout_is_per_address_and_never_for_the_owner(self):
        gate = auth.Gate(os.path.join(self.tmp.name, "none"), exempt=lambda who: who == "10.0.0.1")
        now = time.time()
        for i in range(400):
            gate._fail(f"198.51.100.{i % 200}", now)
        for _ in range(20):
            gate._fail("203.0.113.5", now)
            gate._fail("10.0.0.1", now)
        self.assertTrue(gate.is_locked("203.0.113.5"))
        self.assertFalse(gate.is_locked("10.0.0.1"))          # admin / ignored address: slowed, never locked
        self.assertFalse(gate.is_locked("192.0.2.44"))        # a fresh address is not refused because of others
        self.assertGreater(gate.delay("203.0.113.5"), gate.delay("192.0.2.44"))
        self.assertLessEqual(gate.delay("203.0.113.5"), auth.MAX_DELAY)

    # M3
    def test_m3_clean_removes_control_and_direction_characters(self):
        dirty = "ok\nline\r\x1b[31m\x85‮evil​⁦x﻿"
        out = clean(dirty)
        for ch in "\n\r\x1b\x85‮​⁦﻿":
            self.assertNotIn(ch, out)
        self.assertTrue(out.startswith("ok?line"))

    # M4
    def test_m4_local_means_the_peer_not_the_host_header(self):
        self.assertTrue(dashboard.local_peer("127.0.0.1"))
        self.assertTrue(dashboard.local_peer("::1"))
        self.assertFalse(dashboard.local_peer("192.0.2.10"))
        cfg = selftest_config(self.tmp.name)
        self.assertFalse(dashboard.needs_login(cfg))
        cfg.dashboard_bind = "0.0.0.0"
        self.assertTrue(dashboard.needs_login(cfg))

    def test_m4_open_dashboard_on_a_network_address_is_refused(self):
        cfg = selftest_config(self.tmp.name)
        cfg.dashboard_bind = "0.0.0.0"
        cfg.dashboard_login_file = os.path.join(self.tmp.name, "no-login")
        with Background(cfg) as server:
            self.assertNotIn("dashboard", server.bound)
            self.assertTrue(server.bound["http"])                   # the doors still run
            self.assertTrue(any("dashboard" in f for f in server.failed))

    # M5
    def test_m5_anchored_persona_matches_the_host(self):
        anchor = hostfacts.HostFacts(os_key="ubuntu24", os_name="Ubuntu 24.04.1 LTS", kernel="6.8.0-49-generic",
                                     ssh_banner="", hostname="web-07")
        p = Personas("Brand", anchor=anchor).for_ip("198.51.100.1")
        self.assertEqual(p.hostname, "web-07")
        self.assertIn("24.04", p.mysql_version)
        self.assertIn("OpenSSH_9.6p1", p.ssh_banner)
        self.assertNotIn("22.04", p.mysql_version + p.smtp_banner + p.ftp_banner + p.ssh_banner)
        self.assertIn("Ubuntu 24.04", p.telnet_banner)
        self.assertEqual(p.telnet_user, "web-07 login: ")
        self.assertEqual(p.redis_version, software_for("ubuntu24")[3])
        self.assertIn("(Ubuntu)", p.http_server)

    def test_m5_live_smtp_date(self):
        banner = live_banner("mx ESMTP Exim 4.96 {date}")
        self.assertIn(time.strftime("%d %b %Y", time.gmtime()), banner)
        self.assertTrue(banner.endswith("+0000"))

    def test_m5_error_page_matches_server(self):
        self.assertIn(b"<center>nginx/1.24.0 (Ubuntu)</center>", content.error_page(400, "nginx/1.24.0 (Ubuntu)"))
        self.assertIn(b"<address>Apache/2.4.58 (Ubuntu)", content.error_page(404, "Apache/2.4.58 (Ubuntu)"))

    def test_m5_cookie_is_random_and_realistic(self):
        a, b = http_door.session_cookie("portal"), http_door.session_cookie("portal")
        self.assertTrue(a.startswith("PHPSESSID="))
        self.assertNotEqual(a, b)
        self.assertTrue(http_door.session_cookie("cms").startswith("wordpress_logged_in_"))

    def test_m5_uname_and_ping_use_the_persona(self):
        self.assertIn("web-07 6.8.0-49-generic #49-Ubuntu", content.uname_a("web-07", "6.8.0-49-generic"))
        out = content.ping_output("1.1.1.1; uname -a", True, "web-07", "6.8.0-49-generic").decode()
        self.assertIn("web-07", out)
        self.assertNotIn("portal-01", out)

    def test_m5_redis_pipeline_parsing(self):
        cmds, rest = tcp.redis_commands(b"*1\r\n$4\r\nPING\r\n*1\r\n$4\r\nINFO\r\nAUTH x\r\n*2\r\n$3\r\nGET")
        self.assertEqual([str(c[0]).upper() for c in cmds], ["PING", "INFO", "AUTH"])
        self.assertTrue(rest.startswith(b"*2"))

    def test_m5_kexinit_is_a_valid_packet(self):
        packet = tcp.ssh_kexinit("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5")
        length, padding = struct.unpack(">IB", packet[:5])
        self.assertEqual(length + 4, len(packet))
        self.assertEqual(len(packet) % 8, 0)
        self.assertGreaterEqual(padding, 4)
        self.assertEqual(packet[5], 20)
        self.assertIn(b"curve25519-sha256", packet)

    def test_m5_host_root_for_containers(self):
        root = self.tmp.name
        os.makedirs(os.path.join(root, "etc"))
        with open(os.path.join(root, "etc/os-release"), "w") as fh:
            fh.write('ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n')
        with open(os.path.join(root, "etc/hostname"), "w") as fh:
            fh.write("files-02\n")
        facts = hostfacts.read(ssh_port=1, root=root)
        self.assertEqual((facts.os_key, facts.hostname), ("debian12", "files-02"))
        with mock.patch.dict(os.environ, {hostfacts.HOST_ROOT_ENV: root}):
            self.assertEqual(hostfacts.host_root(""), root)
        self.assertEqual(hostfacts.host_root("/x"), "/x")

    def test_m5_ssh_preamble_setting(self):
        cfg = selftest_config(self.tmp.name)
        self.assertFalse(cfg.ssh_preamble_on())      # anchored: a real OpenSSH sends no line before its version
        cfg.anchor_to_host = False
        self.assertEqual(cfg.ssh_preamble_on(), cfg.lure_on("ssh"))
        cfg.ssh_preamble = "no"
        self.assertFalse(cfg.ssh_preamble_on())

    # M6
    def test_m6_issued_token_file_is_compacted(self):
        tokens = Honeytokens(self.tmp.name)
        with mock.patch("sarab.honeytokens.ISSUE_LOG_LIMIT", 10):
            for i in range(60):
                tokens._remember(f"198.51.100.{i}", time.time(), [f"n{i}"])
        with open(tokens.issue_path, encoding="utf-8") as fh:
            self.assertLessEqual(len(fh.readlines()), 21)
        self.assertIn("n59", tokens.issued)


class Live(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cfg = selftest_config(cls.tmp.name)
        cfg.tarpit = False
        cls.bg = Background(cfg)
        cls.server = cls.bg.__enter__()
        cls.engine = cls.server.engine
        cls.port = cls.server.bound["http"][0]

    @classmethod
    def tearDownClass(cls):
        cls.bg.__exit__(None, None, None)
        cls.tmp.cleanup()

    def test_m1_untrusted_forwarded_for_is_ignored(self):
        with mock.patch.object(self.engine.cfg, "trust_forwarded_for", True):
            get(self.port, "/", "127.0.5.1", {"X-Forwarded-For": "203.0.113.77"})
        # the selftest peer 127.0.5.1 is not a trusted proxy (only 127.0.0.1 and ::1 are)
        self.assertIn("127.0.5.1", self.engine.sessions)
        self.assertNotIn("203.0.113.77", self.engine.sessions)

    def test_m5_bad_request_page_names_the_same_server(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=5, source_address=("127.0.5.2", 0)) as s:
            s.sendall(b"GARBAGE\r\n\r\n")
            reply = s.recv(4096)
        self.assertTrue(reply.startswith(b"HTTP/1.1 400"))
        server = self.server.http.server_for("127.0.5.2")
        self.assertIn(b"<title>400 Bad Request</title>", reply)
        self.assertIn(("Server: " + server).encode(), reply)
        self.assertIn(server.encode(), reply.split(b"\r\n\r\n", 1)[1])

    def test_m5j_isolated_visitor_gets_ordinary_files(self):
        ip = "127.0.5.3"
        self.engine.record(ip, "http", self.port, "page", ["honeytoken_used"])
        self.assertTrue(self.engine.is_isolated(ip))
        status, _, body = get(self.port, "/robots.txt", ip)
        self.assertEqual(status, 200)
        self.assertIn(b"User-agent", body)
        self.assertEqual(get(self.port, "/favicon.ico", ip)[0], 204)
        self.assertEqual(get(self.port, "/static/app.js", ip)[0], 404)

    def test_m5e_redis_wants_auth_and_answers_each_command(self):
        with socket.create_connection(("127.0.0.1", self.server.bound["redis"][0]), timeout=5, source_address=("127.0.5.4", 0)) as s:
            s.sendall(b"*1\r\n$4\r\nPING\r\n*1\r\n$4\r\nINFO\r\n")
            data = b""
            while data.count(b"\r\n") < 2:
                chunk = s.recv(256)
                if not chunk:
                    break
                data += chunk
        self.assertEqual(data.count(b"-NOAUTH"), 2)

    def test_m5l_ssh_sends_kexinit_after_the_client_version(self):
        with socket.create_connection(("127.0.0.1", self.server.bound["ssh"][0]), timeout=5, source_address=("127.0.5.5", 0)) as s:
            first = s.recv(400)
            self.assertTrue(first.startswith(b"SSH-2.0-"))   # anchored: no line before the version
            s.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
            data = b""
            while len(data) < 6:
                chunk = s.recv(2048)
                if not chunk:
                    break
                data += chunk
        self.assertEqual(data[5], 20)

    def test_m5f_last_login_differs_between_machines(self):
        doors = self.server.tcp
        a = doors.last_login(self.engine.persona("127.0.5.6"), "root", "127.0.5.6")
        b = doors.last_login(self.engine.persona("127.0.5.6"), "admin", "127.0.5.7")
        self.assertTrue(a.startswith("Last login: "))
        self.assertNotEqual(a, b)

    def test_csrf_token_is_bound_to_the_session(self):
        dash = self.server.dashboard
        token = dash.form_token("session-a")
        self.assertTrue(dash.token_ok({"csrf": token}, {"cookie": "sarab_session=session-a"}, True))
        self.assertFalse(dash.token_ok({"csrf": token}, {"cookie": "sarab_session=session-b"}, True))
        self.assertFalse(dash.token_ok({"csrf": dash.form_token()}, {"cookie": "sarab_session=session-a"}, True))


if __name__ == "__main__":
    unittest.main()
