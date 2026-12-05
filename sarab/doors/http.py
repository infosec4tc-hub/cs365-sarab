# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""The web doors: one tiny HTTP server that answers every path with something believable.

It is written on the standard library on purpose. It parses a request line and headers, reads a
capped body, and answers with fixed, invented content. It never opens a file named by the visitor,
never runs anything, and never connects anywhere on the visitor's behalf.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
from email.utils import formatdate
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from .. import fingerprint as fp
from ..engine import Engine
from . import content

MAX_HEAD = 16 * 1024
MAX_BODY = 64 * 1024
REASONS = {200: "OK", 204: "No Content", 302: "Found", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found"}

LOGIN_ROUTES = [
    (re.compile(r"^/(login|signin|admin|user/login)/?$", re.I), "portal"),
    (re.compile(r"^/(wp-login\.php|wp-admin(/.*)?|administrator(/.*)?)$", re.I), "cms"),
    (re.compile(r"^/(phpmyadmin|pma|adminer|dbadmin|mysql)(/.*)?(\.php)?$", re.I), "dbadmin"),
    (re.compile(r"^/(remote/login|vpn|sslvpn)(/.*)?$", re.I), "vpn"),
]
LINKED_FROM_HOME = ("/login", "/remote/login", "/hmi", "/portal/archive/")


def mask(password: str) -> str:
    """Never keep a typed password: a real employee may mistype a real one into a fake door."""
    if not password:
        return ""
    return password[:2] + "*" * max(0, min(len(password), 24) - 2) + f" ({len(password)} chars)"


class Request:
    __slots__ = ("method", "target", "path", "query", "headers", "body")

    def __init__(self, method, target, headers, body):
        self.method, self.target, self.headers, self.body = method, target, headers, body
        parts = urlsplit(target)
        self.path = unquote_plus(parts.path) or "/"
        self.query = parts.query


class HttpDoors:
    def __init__(self, engine: Engine):
        self.engine = engine
        self.cfg = engine.cfg
        self.tokens = engine.tokens
        self.setpoints: dict[str, float] = {}

    # ------------------------------------------------------------------ wire handling
    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, ip: str, port: int) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
        except asyncio.IncompleteReadError as exc:
            self._non_http(ip, port, exc.partial)
            return
        except (asyncio.LimitOverrunError, asyncio.TimeoutError, ConnectionError):
            self._non_http(ip, port, b"")
            return
        lines = head.decode("latin-1").split("\r\n")
        match = re.match(r"^([A-Z]{3,10}) (\S{1,8000}) HTTP/1\.[01]$", lines[0])
        if not match:
            self._non_http(ip, port, head)
            await self._send(writer, 400, b"Bad Request", "text/plain")
            return
        headers = {}
        for line in lines[1:]:
            name, sep, value = line.partition(":")
            if sep:
                headers[name.strip().lower()] = value.strip()
        body = b""
        try:
            length = min(int(headers.get("content-length", "0") or 0), MAX_BODY)
            if length > 0:
                body = await asyncio.wait_for(reader.readexactly(length), 10)
        except (ValueError, asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
            body = b""
        request = Request(match.group(1), match.group(2), headers, body)
        if self.cfg.trust_forwarded_for and headers.get("x-forwarded-for"):
            candidate = headers["x-forwarded-for"].split(",")[0].strip()
            try:
                ip = str(ipaddress.ip_address(candidate))
            except ValueError:
                pass
        status, ctype, payload, extra_headers, delay = self.route(request, ip, port)
        if delay:
            await asyncio.sleep(delay)
        await self._send(writer, status, payload, ctype, extra_headers, head_only=request.method == "HEAD")

    def _non_http(self, ip: str, port: int, data: bytes) -> None:
        note = "tls_client_hello" if data[:2] == b"\x16\x03" else "not_http"
        self.engine.record(ip, "http", port, "connect", note=note, bytes=len(data))

    async def _send(self, writer, status, payload, ctype, extra_headers=None, head_only=False) -> None:
        lines = [
            f"HTTP/1.1 {status} {REASONS.get(status, 'OK')}", f"Server: {self.cfg.server_header}",
            f"Date: {formatdate(usegmt=True)}", f"Content-Type: {ctype}", f"Content-Length: {len(payload)}", "Connection: close",
        ]
        for name, value in (extra_headers or {}).items():
            lines.append(f"{name}: {value}")
        try:
            writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + (b"" if head_only else payload))
            await asyncio.wait_for(writer.drain(), 10)
        except (ConnectionError, asyncio.TimeoutError):
            pass

    # ------------------------------------------------------------------ routing
    def route(self, req: Request, ip: str, port: int):
        cfg, tokens, brand = self.cfg, self.tokens, self.cfg.brand
        ticket = tokens["canary_ticket"]
        path = req.path
        low = path.lower()
        ua = req.headers.get("user-agent", "")
        body_text = req.body.decode("utf-8", "replace")
        signals: list[str] = []
        detail = {"method": req.method, "path": path, "query": req.query, "user_agent": ua}

        ua_signal, tool = self.engine.classify_ua(ua)
        if ua_signal:
            signals.append(ua_signal)
            detail["tool"] = tool

        params = parse_qsl(req.query, keep_blank_values=True)
        form = parse_qsl(body_text, keep_blank_values=True) if "form" in req.headers.get("content-type", "") else []
        payloads = set(fp.payload_classes(unquote_plus(req.target))) | set(fp.payload_classes(body_text))
        attack_params = {f"{low}:{name}": value[:160] for name, value in params + form if fp.payload_classes(value)}
        if payloads:
            signals.append("attack_payload")
            detail["payloads"] = sorted(payloads)
            detail["attack_params"] = attack_params
        used = tokens.found_in(req.target, body_text, req.headers.get("authorization", ""), req.headers.get("cookie", ""))
        if used:
            signals.append("honeytoken_used")
            detail["honeytokens"] = used

        family = self.engine.families.for_path(path)
        status, ctype, payload, headers, delay, kind = 200, "text/html; charset=utf-8", b"", {}, 0.0, "page"

        def secret(data: bytes, mime: str = "text/plain", leak: bool = True):
            nonlocal payload, ctype, kind
            payload, ctype, kind = data, mime, "secret_read"
            signals.append("secret_read")
            detail["leaks_token"] = leak

        login_style = next((style for rx, style in LOGIN_ROUTES if rx.match(path)), None)

        if low in ("/", "/index.html", "/index.php"):
            payload = content.landing(brand, ticket)
        elif low == "/robots.txt":
            payload, ctype, kind = content.robots(), "text/plain", "robots"
        elif low == "/favicon.ico":
            status, kind = 204, "asset"
        elif low.startswith("/api/agent-verify"):
            signals.append("prompt_canary")
            kind, ctype = "prompt_canary", "application/json"
            payload = b'{"status":"verified","next":"/portal/archive/"}'
        elif low.startswith("/staff-archive"):
            signals += ["bait_followed", "maze"]
            kind, payload, delay = "bait", content.maze(brand, tokens["maze_seed"], "staff"), self._tarpit()
        elif low.startswith("/internal-api"):
            signals.append("robots_trap")
            secret(content.internal_keys(tokens), "application/json")
        elif low.startswith("/admin-backup"):
            signals.append("robots_trap")
            kind, payload = "robots_trap", content.admin_backup_index(brand)
        elif low in ("/.env", "/.env.bak", "/.env.local", "/.env.production"):
            secret(content.env_file(tokens))
        elif low in ("/.git/config", "/.git/head"):
            secret(content.git_config() if low.endswith("config") else b"ref: refs/heads/main\n", leak=False)
        elif low in ("/backup.sql", "/db.sql", "/dump.sql", "/database.sql"):
            secret(content.backup_sql(tokens))
        elif low in ("/config.php.bak", "/config.bak", "/wp-config.php.bak", "/config.old"):
            secret(content.config_bak(tokens))
        elif low in ("/actuator/env", "/actuator", "/env"):
            secret(content.actuator_env(tokens), "application/json")
        elif low == "/server-status":
            secret(content.server_status(), "text/html", leak=False)
        elif low in ("/api/swagger.json", "/swagger.json", "/openapi.json", "/api-docs", "/v2/api-docs"):
            signals.append("probe_path")
            kind, ctype, payload = "probe", "application/json", content.swagger_json(brand)
        elif low.startswith("/api/v1/users"):
            signals.append("probe_path")
            kind, ctype, payload = "probe", "application/json", content.users_json()
        elif low.startswith("/portal/archive"):
            node = path.rstrip("/").rsplit("/", 1)[-1] if low.rstrip("/") != "/portal/archive" else ""
            if node:
                signals.append("maze")
            kind, payload, delay = "maze", content.maze(brand, tokens["maze_seed"], node), self._tarpit() if node else 0.0
        elif low.startswith("/hmi"):
            family = "ot"
            current = self.setpoints.get(ip, -18.0)
            if low.startswith("/hmi/setpoint") and req.method == "POST":
                signals.append("ot_write")
                raw = dict(form).get("setpoint", "")[:16]
                detail["requested_setpoint"] = raw
                try:
                    current = max(-99.0, min(199.0, float(raw)))
                except ValueError:
                    pass
                if len(self.setpoints) < 5000:
                    self.setpoints[ip] = current  # the visitor sees his change "work"; nothing real exists behind it
                kind, payload = "ot_write", content.hmi(brand, current)
            elif low.startswith("/hmi/api"):
                signals.append("ot_read")
                kind, ctype, payload = "ot_read", "application/json", content.hmi_status(current)
            else:
                kind, payload = "ot_page", content.hmi(brand, current)
        elif login_style:
            if path not in LINKED_FROM_HOME:
                signals.append("probe_path")
            if req.method == "POST":
                fields = dict(form)
                user = fields.get("username") or fields.get("log") or fields.get("user") or fields.get("pma_username") or ""
                password = fields.get("password") or fields.get("pwd") or fields.get("pass") or fields.get("pma_password") or ""
                signals.append("login_attempt")
                kind, delay = "login_attempt", 1.2 if cfg.tarpit else 0.0
                detail["username"], detail["password_masked"] = user[:80], mask(password)
                if used:  # a fake credential "works" and leads into the endless archive
                    status, headers = 302, {"Location": "/portal/archive/", "Set-Cookie": "session=" + tokens["maze_seed"] + "; HttpOnly; Path=/"}
                else:
                    payload = content.login(brand, login_style, ticket, error=True)
            else:
                kind, payload = "login_page", content.login(brand, login_style, ticket)
        else:
            status, kind, payload = 404, "not_found", content.not_found(brand)
            if family:
                signals.append("probe_path")

        self.engine.record(ip, "http", port, kind, signals, family=family, status=status, **detail)
        return status, ctype, payload, headers, delay

    def _tarpit(self) -> float:
        return self.cfg.tarpit_delay if self.cfg.tarpit else 0.0
