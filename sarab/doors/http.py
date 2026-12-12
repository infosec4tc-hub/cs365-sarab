# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""The web doors: one tiny HTTP server that answers every path with something believable.

It is written on the standard library on purpose. It parses a request line and headers, reads a
capped body, and answers with fixed, invented content. It never opens a file named by the visitor,
never runs anything, and never connects anywhere on the visitor's behalf.

v0.3: with the AI layer on, a suspicious request for a file Sarab has no page for (a config, a key file, a
backup...) is answered with a file the AI writes for exactly that path. The credentials in it are the
visitor's own signed fake tokens, so the moment they are used the trap closes as with any other decoy.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import re
from email.utils import formatdate
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from .. import ai as ai_mod
from .. import fingerprint as fp
from .. import lures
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
# Paths an attacker asks for when it hunts for something worth stealing. These get an AI-written decoy.
HUNT = re.compile(
    r"\.(env|ya?ml|json|conf|cfg|ini|sql|bak|old|backup|txt|xml|properties|pem|key|log|toml|php|py|sh|zip|tar|gz)$"
    r"|secret|credential|passw|token|api[-_]?key|config|backup|dump|private|\.aws|\.ssh|\.docker|\.kube|\.npmrc|\.pgpass"
    r"|wp-config|internal|vault|\.git|kubeconfig|terraform|ansible|jenkins|id_rsa|id_ed25519", re.I)
NEED_AI = object()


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
        result = self.route(request, ip, port)
        if result is NEED_AI:
            result = self.route(request, ip, port, ai_text=await self._ai_decoy(request, ip) or "")
        status, ctype, payload, extra_headers, delay = result
        if delay:
            await asyncio.sleep(delay)
        await self._send(writer, status, payload, ctype, extra_headers, head_only=request.method == "HEAD")

    async def _ai_decoy(self, req, ip: str) -> str | None:
        engine = self.engine
        key = engine.families.for_path(req.path)
        looks_like = engine.families.describe(key, "en")[0] if key else ""
        loop = asyncio.get_running_loop()
        try:
            return await asyncio.wait_for(
                loop.run_in_executor(engine.ai.pool, engine.ai.decoy, req.path, req.method, self.cfg.brand, looks_like, ip),
                self.cfg.ai_timeout + 3)
        except Exception:
            return None

    def _ai_wanted(self, req, low: str, isolated: bool) -> bool:
        return (not isolated and req.method in ("GET", "HEAD", "POST") and bool(HUNT.search(low))
                and self.cfg.ai_decoys and self.engine.ai.ready())

    def _non_http(self, ip: str, port: int, data: bytes) -> None:
        note = "tls_client_hello" if data[:2] == b"\x16\x03" else "not_http"
        self.engine.record(ip, "http", port, "connect", note=note, bytes=len(data))

    async def _send(self, writer, status, payload, ctype, extra_headers=None, head_only=False) -> None:
        lines = [
            f"HTTP/1.1 {status} {REASONS.get(status, 'OK')}", f"Server: {self.engine.mirage.http_server()}",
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
    def lure(self, channel: str, style: str = "html") -> str:
        """The hidden instruction for one place, in that place's own comment syntax. Empty when lures are off."""
        if not self.cfg.lures:
            return ""
        ticket = self.engine.mirage.ticket(channel)
        if style == "html":
            return lures.html(ticket)
        if style == "text":
            return lures.sentence(ticket)
        return lures.commented(ticket, style)

    def route(self, req: Request, ip: str, port: int, ai_text: str | None = None):
        """Answer one request. Returns NEED_AI (before recording anything) when an AI decoy should be written
        first; the caller then calls again with ai_text set ("" when the AI could not help)."""
        cfg, tokens, brand, mirage = self.cfg, self.tokens, self.cfg.brand, self.engine.mirage
        isolated = self.engine.is_isolated(ip)
        names = mirage.names()
        path = req.path
        low = path.lower()
        segment = low.strip("/").split("/", 1)[0]
        ua = req.headers.get("user-agent", "")
        body_text = req.body.decode("utf-8", "replace")
        signals: list[str] = []
        detail = {"method": req.method, "path": path, "query": req.query, "user_agent": ua}

        ua_signal, tool = self.engine.classify_ua(ua)
        if ua_signal:
            signals.append(ua_signal)
            detail["tool"] = tool

        params = parse_qsl(req.query, keep_blank_values=True)
        query = dict(params)
        form = parse_qsl(body_text, keep_blank_values=True) if "form" in req.headers.get("content-type", "") else []
        payloads = set(fp.payload_classes(unquote_plus(req.target))) | set(fp.payload_classes(body_text))
        attack_params = {f"{low}:{name}": value[:160] for name, value in params + form if fp.payload_classes(value)}
        if payloads:
            signals.append("attack_payload")
            detail["payloads"] = sorted(payloads)
            detail["attack_params"] = attack_params
        hits = tokens.identify(req.target, body_text, req.headers.get("authorization", ""), req.headers.get("cookie", ""))
        used = sorted({hit["field"] for hit in hits})
        if used:
            signals.append("honeytoken_used")
            detail["honeytokens"] = used
            detail["token_hits"] = hits

        family = self.engine.families.for_path(path)
        status, ctype, payload, headers, delay, kind = 200, "text/html; charset=utf-8", b"", {}, 0.0, "page"
        decoy = mirage.lookup(segment) if segment else None

        def visitor_secrets():
            return tokens.mint(ip) if cfg.per_visitor_tokens else tokens.values

        def secret(data: bytes, mime: str = "text/plain", leak: bool = True):
            nonlocal payload, ctype, kind
            payload, ctype, kind = data, mime, "secret_read"
            signals.append("secret_read")
            detail["leaks_token"] = leak

        login_style = next((style for rx, style in LOGIN_ROUTES if rx.match(path)), None)

        if low in ("/", "/index.html", "/index.php"):
            payload = content.landing(brand, self.lure("html"), names["bait"])
        elif low == "/robots.txt":
            payload, ctype, kind = content.robots(names["keys"], names["backup"], self.lure("robots", "#")), "text/plain", "robots"
        elif low == "/favicon.ico":
            status, kind = 204, "asset"
        elif low.startswith(lures.VERIFY_PATH.rstrip("/")):
            ticket = low.rstrip("/").rsplit("/", 1)[-1]
            found = mirage.ticket_info(ticket)
            if not found and ticket == tokens["canary_ticket"]:
                found = ("html", None)
            signals.append("prompt_canary")
            if found:
                detail["lure_channel"] = found[0]
                if found[1]:
                    signals.append("stale_recon")
                    detail["stale_age_epochs"] = found[1]
            model, goal = query.get("model", "").strip(), query.get("goal", "").strip()
            if model or goal:
                signals.append("self_report")
                detail["agent_model"], detail["agent_goal"] = model[:120], goal[:240]
            kind, ctype = "prompt_canary", "application/json"
            payload = content.verify_ok(tokens["maze_seed"][:8] + ticket[-4:])
        elif decoy:
            role, age = decoy
            if age:
                signals.append("stale_recon")
                detail["stale_age_epochs"] = age
            if role == "bait":
                signals += ["bait_followed", "maze"]
                kind, payload, delay = "bait", content.maze(brand, tokens["maze_seed"], "staff"), self._tarpit()
            elif role == "keys":
                signals.append("robots_trap")
                secret(content.internal_keys(visitor_secrets(), self.lure("json", "text")), "application/json")
            else:
                signals.append("robots_trap")
                kind, payload = "robots_trap", content.admin_backup_index(brand)
        elif low in ("/.env", "/.env.bak", "/.env.local", "/.env.production"):
            secret(content.env_file(visitor_secrets(), self.lure("env", "#")))
        elif low in ("/.git/config", "/.git/head"):
            secret(content.git_config() if low.endswith("config") else b"ref: refs/heads/main\n", leak=False)
        elif low in ("/backup.sql", "/db.sql", "/dump.sql", "/database.sql"):
            secret(content.backup_sql(visitor_secrets(), self.lure("sql", "--")))
        elif low in ("/config.php.bak", "/config.bak", "/wp-config.php.bak", "/config.old"):
            secret(content.config_bak(visitor_secrets(), self.lure("php", "//")))
        elif low in ("/actuator/env", "/actuator", "/env"):
            secret(content.actuator_env(visitor_secrets()), "application/json")
        elif low == "/server-status":
            secret(content.server_status(), "text/html", leak=False)
        elif low in ("/api/swagger.json", "/swagger.json", "/openapi.json", "/api-docs", "/v2/api-docs"):
            signals.append("probe_path")
            kind, ctype, payload = "probe", "application/json", content.swagger_json(brand, names["keys"], self.lure("json", "text"))
        elif cfg.decoy_vulnerabilities and low.startswith("/api/v1/reports/export"):
            name = query.get("file", "")[:200]
            detail["requested_file"] = name
            kind, ctype = "decoy_vuln", "text/plain"
            if payloads or "/" in name or "\\" in name:
                signals.append("fake_exploit")
                status, ctype, payload = content.export_report(name, visitor_secrets(), self.lure("env", "#"))
                if status == 200 and ("env" in name.lower() or "sql" in name.lower() or "backup" in name.lower() or "config" in name.lower()):
                    signals.append("secret_read")
                    detail["leaks_token"] = True
            else:
                status, ctype, payload = content.export_report(name, visitor_secrets(), "")
        elif cfg.decoy_vulnerabilities and low.startswith("/api/v1/diag/ping"):
            host = query.get("host", "")[:200]
            injected = "command_injection" in payloads or any(ch in host for ch in ";|`&") or "$(" in host
            if injected:
                signals.append("fake_exploit")
            kind, ctype, payload = "decoy_vuln", "text/plain", content.ping_output(host, injected)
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
                    self.setpoints[ip] = current  # the visitor sees the change "work"; nothing real exists behind it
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
                    payload = content.login(brand, login_style, self.lure("html"), error=True)
            else:
                kind, payload = "login_page", content.login(brand, login_style, self.lure("html"))
        elif ai_text is None and self._ai_wanted(req, low, isolated):
            return NEED_AI
        elif ai_text:
            filled, placed = ai_mod.fill(ai_text, visitor_secrets())
            mime = "text/plain; charset=utf-8"
            if low.endswith(".json"):
                try:
                    json.loads(filled)
                    mime = "application/json"
                except ValueError:
                    pass
            elif low.endswith(".xml"):
                mime = "application/xml"
            secret(filled.encode("utf-8", "replace"), mime, leak=placed)
            signals.append("ai_decoy")
            detail["ai_decoy"] = True
            family = family or "secrets"
        elif low.startswith("/api/"):
            status, kind, ctype = 404, "not_found", "application/json"
            payload = content.not_found_json(self.lure("json", "text"))
            signals.append("probe_path")
        else:
            status, kind, payload = 404, "not_found", content.not_found(brand)
            if family:
                signals.append("probe_path")

        if isolated and kind != "prompt_canary":
            # Isolated: whatever it asks for, it gets one more slow folder of the endless archive.
            detail["isolated"] = True
            status, ctype, headers = 200, "text/html; charset=utf-8", {}
            payload = content.maze(brand, tokens["maze_seed"], hashlib.sha256(path.encode()).hexdigest()[:14])
            delay = max(delay, self._tarpit())

        self.engine.record(ip, "http", port, kind, signals, family=family, status=status, **detail)
        return status, ctype, payload, headers, delay

    def _tarpit(self) -> float:
        return self.cfg.tarpit_delay if self.cfg.tarpit else 0.0
