# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""Starts every door and keeps connection counts under control."""

from __future__ import annotations

import asyncio
import collections
import ssl

from .alerts import Notifier
from .config import Config
from .dashboard import Dashboard, needs_login
from .doors.extra import ExtraDoors
from .doors.http import HttpDoors
from .doors.tcp import TcpDoors
from .engine import Engine

CONNECTION_SECONDS = 180


class Server:
    def __init__(self, cfg: Config, quiet: bool = False):
        self.cfg = cfg
        self.quiet = quiet
        self.engine = Engine(cfg, Notifier(cfg, quiet=quiet))
        self.http = HttpDoors(self.engine)
        self.tcp = TcpDoors(self.engine)
        self.extra = ExtraDoors(self.engine)
        self.dashboard = Dashboard(self.engine)
        self.listeners: list[asyncio.AbstractServer] = []
        self.bound: dict[str, list[int]] = collections.defaultdict(list)
        self.failed: list[str] = []
        self._open = 0
        self._per_ip: collections.Counter = collections.Counter()

    def _guard(self, handler, limited: bool = True, name: str = ""):
        async def run(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
            sock = writer.get_extra_info("sockname") or ("0.0.0.0", 0)
            ip = peer[0][7:] if peer[0].startswith("::ffff:") else peer[0]
            ip = ip.split("%", 1)[0]   # v0.8.2: an IPv6 scope id never reaches the log or the block list
            over = limited and (self._open >= self.cfg.max_connections or self._per_ip[ip] >= self.cfg.max_per_ip)
            self._open += 1
            self._per_ip[ip] += 1
            try:
                isolated = not over and limited and name not in ("http", "https") and self.engine.is_isolated(ip)
                if isolated and self.cfg.isolation_mode == "contain":
                    # v0.8.1 (B1): contained, not cut off. The door still answers, only slower, so the visitor
                    # does not learn it was caught and every further step is still recorded.
                    await asyncio.sleep(self.cfg.tarpit_delay if self.cfg.tarpit else 0.5)
                    await asyncio.wait_for(handler(reader, writer, ip, sock[1]), CONNECTION_SECONDS)
                elif isolated:
                    # silent: the connection opens and nothing answers.
                    self.engine.record(ip, name, sock[1], "connect", isolated=True)
                    await asyncio.sleep(min(20.0, self.cfg.tarpit_delay * 4) if self.cfg.tarpit else 0.2)
                elif not over:
                    await asyncio.wait_for(handler(reader, writer, ip, sock[1]), CONNECTION_SECONDS)
            except (asyncio.TimeoutError, ConnectionError, OSError):
                pass
            except Exception as exc:  # a bug in one door must never stop the others
                print(f"sarab: door error: {type(exc).__name__}: {exc}", flush=True)
            finally:
                self._open -= 1
                self._per_ip[ip] -= 1
                if self._per_ip[ip] <= 0:
                    del self._per_ip[ip]
                try:
                    writer.close()
                    await asyncio.wait_for(writer.wait_closed(), 3)
                except Exception:
                    pass
        return run

    async def _listen(self, name: str, handler, host: str, port: int, tls=None, limited: bool = True) -> None:
        try:
            server = await asyncio.start_server(self._guard(handler, limited, name), host, port, ssl=tls, limit=16 * 1024, reuse_address=True)
        except OSError as exc:
            self.failed.append(f"{name} on {host}:{port} ({exc.strerror or exc})")
            return
        self.listeners.append(server)
        self.bound[name].append(server.sockets[0].getsockname()[1])

    async def start(self) -> None:
        cfg = self.cfg
        for port in cfg.http_ports:
            await self._listen("http", self.http.handle, cfg.http_bind, port)
        if cfg.tls_ports:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cfg.tls_cert, cfg.tls_key)
            for port in cfg.tls_ports:
                await self._listen("https", self.http.handle, cfg.http_bind, port, tls=context)
        for door, port in cfg.tcp_doors.items():
            handler = self.extra.handler(door) if door in ExtraDoors.NAMES else self.tcp.handler(door)
            await self._listen(door, handler, cfg.tcp_bind, port)
        if cfg.dashboard_enabled and needs_login(cfg) and not self.dashboard.gate.enabled():
            # v0.8.2 (M4): never an open dashboard on a network address. The doors still start.
            message = (f"dashboard on {cfg.dashboard_bind}:{cfg.dashboard_port} (refused: it listens beyond this machine and no "
                       "dashboard login is set. Set one with 'sudo sarab dashboard-login' (in Docker: see docker-compose.yml), "
                       "or set [dashboard] bind = 127.0.0.1, then restart)")
            self.failed.append(message)
            print("sarab: " + message, flush=True)
        elif cfg.dashboard_enabled:
            for host in cfg.dashboard_bind.split(","):
                await self._listen("dashboard", self.dashboard.handle, host.strip(), cfg.dashboard_port, limited=False)
        if not any(name != "dashboard" for name in self.bound):
            raise RuntimeError("no fake door could be opened: " + "; ".join(self.failed))
        if not self.quiet:
            print(self.describe(), flush=True)

    def describe(self) -> str:
        lines = [f"CS365 Sarab sensor '{self.cfg.name}' is running. Config: {self.cfg.source}"]
        for name, ports in self.bound.items():
            where = self.cfg.dashboard_bind if name == "dashboard" else "all addresses"
            lines.append(f"  {name:<10} port(s) {', '.join(map(str, ports))}  ({where})")
        for item in self.failed:
            lines.append(f"  NOT OPENED: {item}")
        lines.append(f"  events: {self.engine.events_path}")
        lines.append(f"  alerts: {self.engine.alerts_path}")
        return "\n".join(lines)

    async def serve_forever(self) -> None:
        await asyncio.gather(*(listener.serve_forever() for listener in self.listeners))

    async def stop(self) -> None:
        for listener in self.listeners:
            listener.close()
        for listener in self.listeners:
            try:
                await asyncio.wait_for(listener.wait_closed(), 3)
            except Exception:
                pass
