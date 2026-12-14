# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""The dashboard on a public domain: login, sessions, lockout, host and origin checks. Local only."""

import http.client
import ipaddress
import os
import re
import tempfile
import unittest
import urllib.parse

from sarab import auth
from sarab.cli import Background, selftest_config

HOST = "sarab.example.com"
PASSWORD = "correct horse battery"


class Units(unittest.TestCase):
    def test_hash_roundtrip_and_salt(self):
        a, b = auth.hash_password(PASSWORD, 1000), auth.hash_password(PASSWORD, 1000)
        self.assertNotEqual(a, b)
        self.assertTrue(auth.check_password(PASSWORD, a))
        self.assertFalse(auth.check_password("wrong", a))
        self.assertFalse(auth.check_password(PASSWORD, "garbage"))

    def test_forwarded_for_only_from_trusted_proxy(self):
        trusted = [ipaddress.ip_network("172.16.0.0/12")]
        headers = {"x-forwarded-for": "1.2.3.4, 198.51.100.7"}
        self.assertEqual(auth.client_address("172.19.0.5", headers, trusted), "198.51.100.7")
        self.assertEqual(auth.client_address("203.0.113.9", headers, trusted), "203.0.113.9")


class PublicDashboard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cfg = selftest_config(cls.tmp.name)
        cfg.tarpit = False
        cfg.dashboard_public_host = HOST
        cfg.dashboard_login_file = os.path.join(cls.tmp.name, "dashboard.login")
        cls.cfg = cfg
        cls.bg = Background(cfg)
        cls.server = cls.bg.__enter__()
        cls.dash = cls.server.bound["dashboard"][0]

    @classmethod
    def tearDownClass(cls):
        cls.bg.__exit__(None, None, None)
        cls.tmp.cleanup()

    def req(self, method, path, host=HOST, fields=None, cookie=None, origin=None, xff=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.dash, timeout=10)
        headers = {"Host": host}
        body = None
        if fields is not None:
            body = urllib.parse.urlencode(fields)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if cookie:
            headers["Cookie"] = cookie
        if origin:
            headers["Origin"] = origin
        if xff:
            headers["X-Forwarded-For"] = xff
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        return resp.status, dict((k.lower(), v) for k, v in resp.getheaders()), resp.read().decode()

    def csrf(self, cookie=None):
        """The form token: the sign-in page's, or (with a session cookie) the one bound to that session."""
        _, _, page = self.req("GET", "/settings" if cookie else "/login", cookie=cookie)
        return re.search(r'name="csrf" value="([^"]+)"', page).group(1)

    def test_1_public_refused_without_login(self):
        if os.path.exists(self.cfg.dashboard_login_file):
            os.remove(self.cfg.dashboard_login_file)
        status, _, body = self.req("GET", "/")
        self.assertEqual(status, 503)
        self.assertIn("dashboard-login", body)
        status, _, _ = self.req("GET", "/", host="evil.example")
        self.assertEqual(status, 421)

    def test_2_login_flow(self):
        auth.write_login(self.cfg.dashboard_login_file, "admin", PASSWORD)
        self.assertEqual(os.stat(self.cfg.dashboard_login_file).st_mode & 0o777, 0o640)
        with open(self.cfg.dashboard_login_file) as fh:
            self.assertNotIn(PASSWORD, fh.read())
        status, headers, _ = self.req("GET", "/")
        self.assertEqual(status, 303)
        self.assertTrue(headers["location"].startswith("login"))
        self.assertEqual(self.req("GET", "/api/state")[0], 401)
        self.assertEqual(self.req("GET", "/", host=f"127.0.0.1:{self.dash}")[0], 303)   # local needs the login too
        csrf = self.csrf()
        status, _, page = self.req("POST", "/login", fields={"csrf": csrf, "user": "admin", "password": "nope"}, xff="198.51.100.1")
        self.assertIn("Wrong login", page)
        status, _, page = self.req("POST", "/login", fields={"csrf": "x", "user": "admin", "password": PASSWORD})
        self.assertIn("expired", page)
        status, _, page = self.req("POST", "/login", fields={"csrf": csrf, "user": "admin", "password": PASSWORD},
                                   origin="https://evil.example")
        self.assertIn("expired", page)
        status, headers, _ = self.req("POST", "/login", fields={"csrf": csrf, "user": " Admin ", "password": PASSWORD},
                                      origin=f"https://{HOST}")   # the login name ignores case and spaces
        self.assertEqual(status, 303)
        cookie = headers["set-cookie"]
        for flag in ("HttpOnly", "SameSite=Strict", "Secure"):
            self.assertIn(flag, cookie)
        session = cookie.split(";")[0]
        self.assertIn("strict-transport-security", headers)
        status, _, page = self.req("GET", "/", cookie=session)
        self.assertEqual(status, 200)
        self.assertIn('href="/logout"', page)
        self.assertEqual(self.req("GET", "/api/state", cookie=session)[0], 200)
        self.assertEqual(self.req("GET", "/settings", cookie=session)[0], 200)
        # v0.8.2: the sign-in page's token is not valid for a signed-in form; the session's own token is
        status, _, _ = self.req("POST", "/logout", fields={"csrf": csrf}, cookie=session)
        self.assertEqual(status, 200)
        self.assertEqual(self.req("GET", "/api/state", cookie=session)[0], 200)
        status, _, _ = self.req("POST", "/logout", fields={"csrf": self.csrf(session)}, cookie=session)
        self.assertEqual(status, 303)
        self.assertEqual(self.req("GET", "/api/state", cookie=session)[0], 401)

    def test_3_lockout_after_wrong_passwords(self):
        auth.write_login(self.cfg.dashboard_login_file, "admin", PASSWORD)
        csrf = self.csrf()
        for _ in range(auth.FAIL_LIMIT):
            self.req("POST", "/login", fields={"csrf": csrf, "user": "admin", "password": "guess"})
        status, headers, page = self.req("POST", "/login", fields={"csrf": csrf, "user": "admin", "password": PASSWORD})
        self.assertIn("Too many", page)
        self.assertNotIn("set-cookie", headers)


    def test_4_change_password_from_settings(self):
        self.server.dashboard.gate.locked.clear()
        self.server.dashboard.gate.fails.clear()
        self.server.dashboard.gate.global_fails.clear()
        auth.write_login(self.cfg.dashboard_login_file, "admin", PASSWORD)
        override = self.cfg.dashboard_login_override_path
        if os.path.exists(override):
            os.remove(override)
        csrf = self.csrf()
        _, headers, _ = self.req("POST", "/login", fields={"csrf": csrf, "user": "admin", "password": PASSWORD}, xff="198.51.100.20")
        session = headers["set-cookie"].split(";")[0]
        login_csrf, csrf = csrf, self.csrf(session)
        status, _, page = self.req("GET", "/settings", cookie=session)
        self.assertIn('action="/settings/password"', page)
        new = "a brand new passphrase"
        # not signed in, bad token, wrong current, mismatch, short: nothing changes
        self.assertEqual(self.req("POST", "/settings/password", fields={"csrf": csrf, "current": PASSWORD, "new": new, "again": new})[0], 401)
        _, _, page = self.req("POST", "/settings/password", cookie=session, fields={"csrf": "x", "current": PASSWORD, "new": new, "again": new})
        self.assertIn("expired", page)
        _, _, page = self.req("POST", "/settings/password", cookie=session, origin="https://evil.example",
                              fields={"csrf": csrf, "current": PASSWORD, "new": new, "again": new})
        self.assertIn("expired", page)
        _, _, page = self.req("POST", "/settings/password", cookie=session, fields={"csrf": csrf, "current": "nope", "new": new, "again": new})
        self.assertIn("current password is wrong", page)
        _, _, page = self.req("POST", "/settings/password", cookie=session, fields={"csrf": csrf, "current": PASSWORD, "new": new, "again": new + "x"})
        self.assertIn("different", page)
        _, _, page = self.req("POST", "/settings/password", cookie=session, fields={"csrf": csrf, "current": PASSWORD, "new": "short", "again": "short"})
        self.assertIn("at least 10", page)
        self.assertFalse(os.path.exists(override))
        # a second session, then the change: it signs the others out and keeps this one signed in
        _, headers, _ = self.req("POST", "/login", fields={"csrf": login_csrf, "user": "admin", "password": PASSWORD})
        other = headers["set-cookie"].split(";")[0]
        _, _, page = self.req("POST", "/settings/password", cookie=other, fields={"csrf": csrf, "current": PASSWORD, "new": new, "again": new})
        self.assertIn("expired", page)   # a token is bound to its own session
        status, headers, page = self.req("POST", "/settings/password", cookie=session, origin=f"https://{HOST}",
                                         fields={"csrf": csrf, "current": PASSWORD, "new": new, "again": new})
        self.assertIn("Password changed", page)
        fresh = headers["set-cookie"].split(";")[0]
        self.assertIn("Secure", headers["set-cookie"])
        self.assertEqual(os.stat(override).st_mode & 0o777, 0o600)
        with open(override) as fh:
            self.assertNotIn(new, fh.read())
        self.assertEqual(self.req("GET", "/api/state", cookie=other)[0], 401)
        self.assertEqual(self.req("GET", "/api/state", cookie=session)[0], 401)
        self.assertEqual(self.req("GET", "/api/state", cookie=fresh)[0], 200)
        # old password no longer works, the new one does
        _, _, page = self.req("POST", "/login", fields={"csrf": login_csrf, "user": "admin", "password": PASSWORD}, xff="198.51.100.21")
        self.assertIn("Wrong login", page)
        self.assertEqual(self.req("POST", "/login", fields={"csrf": login_csrf, "user": "admin", "password": new})[0], 303)
        # the server-side reset (sudo sarab dashboard-login) writes the first file and removes the dashboard one
        from sarab import cli
        import io, contextlib, sys
        args = type("A", (), {"config": self.cfg.source, "remove": False, "name": "admin", "password_stdin": True})()
        old_load, cli._load = cli._load, (lambda _a: self.cfg)
        old_stdin, sys.stdin = sys.stdin, io.StringIO(PASSWORD + "\n")
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.cmd_dashboard_login(args), 0)
        finally:
            cli._load, sys.stdin = old_load, old_stdin
        self.assertFalse(os.path.exists(override))
        self.assertEqual(self.req("POST", "/login", fields={"csrf": login_csrf, "user": "admin", "password": PASSWORD})[0], 303)

    def test_5_dashboard_password_alone_never_enables_login(self):
        gate = auth.Gate(os.path.join(self.tmp.name, "none.login"), self.cfg.dashboard_login_override_path)
        auth.write_login(self.cfg.dashboard_login_override_path, "admin", PASSWORD, None, 0o600)
        self.assertFalse(gate.enabled())
        os.remove(self.cfg.dashboard_login_override_path)


if __name__ == "__main__":
    unittest.main()


class FormSecret(unittest.TestCase):
    def test_form_token_survives_restart(self):
        from sarab.dashboard import load_form_secret
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "dashboard-form.secret")
            first = load_form_secret(path)
            self.assertEqual(load_form_secret(path), first)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            with open(path, "w") as fh:
                fh.write("short")
            self.assertNotEqual(load_form_secret(path), "short")


class Sessions(unittest.TestCase):
    def test_sessions_survive_restart_and_idle_out(self):
        import tempfile, time as _t
        with tempfile.TemporaryDirectory() as tmp:
            store = os.path.join(tmp, "s.json")
            g = auth.Gate(os.path.join(tmp, "none.login"), "", store, 30)
            token = g._new_session(_t.time())
            self.assertTrue(g.valid("sarab_session=" + token))
            self.assertEqual(oct(os.stat(store).st_mode & 0o777), "0o600")
            self.assertNotIn(token, open(store).read())          # only a hash is kept
            g2 = auth.Gate(os.path.join(tmp, "none.login"), "", store, 30)
            self.assertTrue(g2.valid("sarab_session=" + token))   # a restart keeps the session
            g2.sessions[g2._key(token)][0] = _t.time() - 1        # idle time passed
            self.assertFalse(g2.valid("sarab_session=" + token))
            g2.logout("sarab_session=" + token)

