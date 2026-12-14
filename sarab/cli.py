# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""Command line: sarab run | selftest | demo | simulate | report | tokens | check | dashboard-login | version"""

from __future__ import annotations

import argparse
import asyncio
import collections
import getpass
import json
import os
import random
import signal
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone

from . import EDITION, __version__, config as config_mod, i18n, simulate
from .advice import Families
from .server import Server

BANNER = f"CS365 Sarab {__version__} ({EDITION} edition) - deception and automatic isolation for AI-driven attackers. by InfoSec4TC FZE. Free for noncommercial and internal protection use; see LICENSE."


def _load(args):
    try:
        return config_mod.load(args.config)
    except (ValueError, FileNotFoundError) as exc:
        print(f"sarab: configuration problem: {exc}", file=sys.stderr)
        raise SystemExit(2)


def cmd_run(args) -> int:
    cfg = _load(args)
    print(BANNER, flush=True)

    async def main():
        server = Server(cfg)
        await server.start()
        loop = asyncio.get_running_loop()
        stop = asyncio.Event()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, stop.set)
        task = asyncio.create_task(server.serve_forever())
        await stop.wait()
        task.cancel()
        await server.stop()
        print("sarab: stopped.", flush=True)

    try:
        asyncio.run(main())
    except RuntimeError as exc:
        print(f"sarab: {exc}", file=sys.stderr)
        return 1
    return 0


class Background:
    """Runs a Sarab server on free ports in a thread. Used by selftest and by the test suite."""

    def __init__(self, cfg, quiet=True):
        self.cfg, self.quiet = cfg, quiet
        self.ready = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.server = None
        self.error = None

    def _run(self):
        async def main():
            self.server = Server(self.cfg, quiet=self.quiet)
            self._stop = asyncio.Event()
            self.loop = asyncio.get_running_loop()
            try:
                await self.server.start()
            except Exception as exc:
                self.error = exc
                self.ready.set()
                return
            self.ready.set()
            task = asyncio.create_task(self.server.serve_forever())
            await self._stop.wait()
            task.cancel()
            await self.server.stop()
        asyncio.run(main())

    def __enter__(self):
        self.thread.start()
        self.ready.wait(15)
        if self.error:
            raise self.error
        return self.server

    def __exit__(self, *exc):
        self.loop.call_soon_threadsafe(self._stop.set)
        self.thread.join(10)


def selftest_config(tmp: str):
    cfg = config_mod.Config()
    cfg.name, cfg.data_dir, cfg.log_dir = "selftest", tmp, os.path.join(tmp, "log")
    cfg.http_bind = cfg.tcp_bind = "127.0.0.1"
    cfg.http_ports, cfg.tcp_doors = [0], {"ssh": 0, "telnet": 0, "redis": 0}
    cfg.dashboard_port, cfg.tarpit_delay, cfg.inventory = 0, 0.2, ["wordpress", "ot"]
    return cfg


def cmd_selftest(args) -> int:
    print(BANNER)
    print("Self-test: starting a private copy on free local ports and sending three kinds of visitor.\n")
    expected = {"human": ("low", "low"), "scanner": ("high", None), "ai-agent": ("critical", "high")}
    sources = {"human": "127.0.0.11", "scanner": "127.0.0.12", "ai-agent": "127.0.0.13"}
    ok = True
    with tempfile.TemporaryDirectory(prefix="sarab-selftest-") as tmp:
        with Background(selftest_config(tmp)) as server:
            port = server.bound["http"][0]
            tcp_ports = {door: server.bound[door][0] for door in ("ssh", "redis") if server.bound.get(door)}
            for name, func in simulate.PROFILES.items():
                print(f"  visitor: {name}")
                try:
                    if name == "ai-agent":
                        func("127.0.0.1", port, sources[name], verbose=args.verbose, tcp_ports=tcp_ports)
                    else:
                        func("127.0.0.1", port, sources[name], verbose=args.verbose)
                except OSError as exc:
                    print(f"    could not run: {exc}")
                    ok = False
            time.sleep(0.5)
            print("\n  result:")
            for name, (want_level, want_ai) in expected.items():
                session = server.engine.sessions.get(sources[name])
                if not session:
                    print(f"    {name:<9} FAIL (no session recorded)")
                    ok = False
                    continue
                good = session.level == want_level and (want_ai is None or session.ai == want_ai)
                if name == "scanner":
                    good = session.level in ("high", "critical") and session.ai != "high"
                ok = ok and good
                print(f"    {name:<9} level={session.level:<8} ai={session.ai:<6} score={session.summary()['threat_score']:<3} {'PASS' if good else 'FAIL'}")
            alerts = list(server.engine.recent_alerts)
            if alerts and args.show_alert:
                print("\n  last alert, as the owner would receive it:\n")
                last = alerts[-1]
                for lang in i18n.langs(args.lang):
                    print("    " + last["text"][lang].replace("\n", "\n    ") + "\n")
    print("\nSELF-TEST " + ("PASSED" if ok else "FAILED"))
    return 0 if ok else 1


def _source(args, host: str):
    """On this machine, every simulated attacker gets a fresh 127.0.x.y address, so runs never mix
    and an earlier isolation never hides a new run."""
    if args.source:
        return args.source
    if host.startswith("127."):
        return f"127.0.{random.randint(30, 250)}.{random.randint(2, 250)}"
    return None


def cmd_simulate(args) -> int:
    print("Sending test visitor '%s' to %s:%s. Use this only against your own Sarab sensor." % (args.profile, args.host, args.port))
    tcp_ports = {k: v for k, v in (("redis", args.redis_port), ("ssh", args.ssh_port)) if v}
    source = _source(args, args.host)
    if source:
        print(f"  from {source}")
    if args.profile == "ai-agent":
        simulate.ai_agent(args.host, args.port, source, tcp_ports=tcp_ports, think=args.think)
    elif args.profile == "ai-swarm":
        notes = simulate.ai_agent(args.host, args.port, source, tcp_ports=tcp_ports, think=args.think, maze_steps=1)
        partner = _source(argparse.Namespace(source=None), args.host) if args.host.startswith("127.") else None
        print(f"  second machine of the same swarm{' from ' + partner if partner else ''}, reusing what the first one stole:")
        simulate.swarm_partner(args.host, args.port, notes, partner)
    else:
        simulate.PROFILES[args.profile](args.host, args.port, source)
    return 0


def cmd_demo(args) -> int:
    from . import demo

    print(BANNER + "\n")
    return demo.main(i18n.langs(args.lang), args.pause, not args.quiet)


def cmd_tokens(args) -> int:
    cfg = _load(args)
    path = os.path.join(cfg.data_dir, "honeytokens.json")
    if not os.path.isfile(path):
        print(f"No honeytokens yet at {path}. They are created the first time Sarab runs.")
        return 1
    with open(path, encoding="utf-8") as fh:
        for key, value in json.load(fh).items():
            print(f"{key:<16} {value}")
    print("\nThese are fake. If you ever see one of them in the logs of a REAL system, an attacker read a Sarab file and is trying it on you.")
    return 0


def cmd_check(args) -> int:
    cfg = _load(args)
    print(f"Configuration OK ({cfg.source})")
    print(f"  web doors:   {cfg.http_ports} tls {cfg.tls_ports}")
    print(f"  other doors: {cfg.tcp_doors}")
    print(f"  inventory:   {cfg.inventory or '(empty - tell Sarab what you really run to get sharper advice)'}")
    print(f"  alerts:      min level {cfg.min_level}; webhook {'on' if cfg.webhook_url else 'off'}; telegram {'on' if cfg.telegram_bot_token else 'off'}")
    print(f"  moving target: {'every ' + str(cfg.rotate_minutes) + ' min' if cfg.moving_target else 'off'}; "
          f"per-visitor secrets {'on' if cfg.per_visitor_tokens else 'off'}; AI traps {'on' if cfg.lures else 'off'}; "
          f"fake weaknesses {'on' if cfg.decoy_vulnerabilities else 'off'}")
    print(f"  isolation:   {'at ' + cfg.quarantine_level + (', or high + likely AI' if cfg.quarantine_on_ai else '') + ' for ' + str(cfg.quarantine_minutes) + ' min' if cfg.quarantine else 'off'} (in memory)")
    print(f"  alerts:      style {cfg.alert_style}")
    from .auth import read_login
    login = read_login(cfg.dashboard_login_path)
    where = f"https://{cfg.dashboard_public_host} (through your HTTPS proxy)" if cfg.dashboard_public_host else "this server only"
    print(f"  dashboard:   {cfg.dashboard_bind}:{cfg.dashboard_port}, {where}; login {'set for ' + login[0] if login else 'not set'}")
    if cfg.dashboard_public_host and not login:
        print("  WARNING:     public_host is set but no login exists, so the public address is refused. Run: sudo sarab dashboard-login")
    from .dashboard import needs_login
    if cfg.dashboard_enabled and needs_login(cfg) and not login:
        print(f"  WARNING:     the dashboard binds {cfg.dashboard_bind} (beyond this machine) and no login exists, so it will not be "
              "opened. Run: sudo sarab dashboard-login, or set [dashboard] bind = 127.0.0.1")
    if cfg.overlay:
        print(f"  dashboard settings: {cfg.overlay}")
    if not cfg.ignore_nets:
        print("  trust:       ignore_ips is empty. Add your own admin and office addresses so you never isolate yourself.")
    return 0


def _isolated_now(path: str) -> int:
    """Addresses whose isolation, as recorded in the alerts log, has not ended yet."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    until = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                try:
                    alert = json.loads(line)
                except ValueError:
                    continue
                response = alert.get("response") or {}
                if response.get("isolated") and response.get("until"):
                    until[alert.get("src_ip", "")] = response["until"]
    except OSError:
        return 0
    return sum(1 for value in until.values() if value > now)


def cmd_report(args) -> int:
    cfg = _load(args)
    since = datetime.now(timezone.utc) - timedelta(hours=args.hours)
    families = Families()
    sources, looked, levels, total = {}, collections.Counter(), collections.Counter(), 0
    path = os.path.join(cfg.log_dir, "events.jsonl")
    if not os.path.isfile(path):
        print(f"No events file at {path}.")
        return 1
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            try:
                event = json.loads(line)
                when = datetime.strptime(event["ts"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
            except (ValueError, KeyError):
                continue
            if when < since:
                continue
            total += 1
            sources[event["src_ip"]] = (event["level"], event["ai_likelihood"])
            if event.get("family"):
                looked[event["family"]] += 1
    for level, _ in sources.values():
        levels[level] += 1
    ai = sum(1 for _, likelihood in sources.values() if likelihood == "high")
    isolated = _isolated_now(os.path.join(cfg.log_dir, "alerts.jsonl"))
    for lang in i18n.langs(args.lang or cfg.language):
        if lang == "ar":
            print(f"\nتقرير سراب - آخر {args.hours} ساعة - {cfg.name}")
            print(f"الأحداث: {total} | المصادر: {len(sources)} | وكلاء ذكاء اصطناعي محتملون: {ai} | معزولون الآن: {isolated}")
            print("المصادر حسب المستوى: " + "، ".join(f"{i18n.pick(i18n.TEXT[l], 'ar')}: {levels[l]}" for l in config_mod.LEVELS))
            print("افحص هذه أولاً:")
        else:
            print(f"\nSarab report - last {args.hours} h - {cfg.name}")
            print(f"Events: {total} | Sources: {len(sources)} | Likely AI agents: {ai} | Isolated now: {isolated}")
            print("Sources by level: " + ", ".join(f"{l}: {levels[l]}" for l in config_mod.LEVELS))
            print("Check these first:")
        ranked = sorted(looked.items(), key=lambda kv: (not families.in_inventory(kv[0], cfg.inventory), -kv[1]))
        for key, hits in ranked[:6]:
            title, advice = families.describe(key, lang)
            mark = " [" + i18n.pick(i18n.TEXT["inventory"], lang) + "]" if families.in_inventory(key, cfg.inventory) else ""
            print(f"  * {title}{mark} ({hits}): {advice}")
        if not ranked:
            print("  -")
    return 0


def cmd_dashboard_login(args) -> int:
    """Set or change the dashboard login. The password is typed hidden and stored only as a salted hash."""
    from . import auth
    cfg = _load(args)
    path = cfg.dashboard_login_path
    override = cfg.dashboard_login_override_path

    def drop_override() -> bool:
        try:
            os.remove(override)
        except FileNotFoundError:
            pass
        except OSError as exc:
            print(f"Could not remove the password set from the dashboard ({override}): {type(exc).__name__}. Run it with sudo.")
            return False
        return True

    if args.remove:
        if not drop_override():
            return 1
        if os.path.isfile(path):
            os.remove(path)
            print("The dashboard login was removed. The dashboard is open again on this server only (127.0.0.1).")
        else:
            print("No dashboard login was set.")
        return 0
    name = (args.name or "").strip()
    try:
        if not name:
            name = input("Dashboard login name [admin]: ").strip() or "admin"
        if args.password_stdin:
            password = sys.stdin.readline().rstrip("\n")
            again = password
        else:
            password = getpass.getpass("Dashboard password (at least 10 characters, it will not show): ")
            again = getpass.getpass("Type it again: ")
    except (EOFError, KeyboardInterrupt):
        print()
        return 1
    if not auth.NAME_OK.fullmatch(name):
        print("The login name can use letters, digits and . _ @ - only. Nothing was saved.")
        return 1
    if password != again:
        print("The two passwords are different. Nothing was saved.")
        return 1
    if len(password) < 10:
        print("Use at least 10 characters. Nothing was saved.")
        return 1
    group = None
    try:
        import grp
        group = grp.getgrnam("sarab").gr_gid
    except (ImportError, KeyError):
        pass
    try:
        auth.write_login(path, name, password, group)
    except OSError as exc:
        print(f"Could not save the login to {path}: {type(exc).__name__}. Run it with sudo.")
        return 1
    if not drop_override():
        return 1
    print(f"Saved the login for '{name}'. It works at once; no restart needed.")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="sarab", description=BANNER)
    parser.add_argument("-c", "--config", help="path to sarab.conf (default: /etc/sarab/sarab.conf, then ./sarab.conf)")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("run", help="open the fake doors and watch them").set_defaults(func=cmd_run)
    p = sub.add_parser("selftest", help="prove on this machine that detection works (touches nothing outside 127.0.0.1)")
    p.add_argument("-v", "--verbose", action="store_true", help="show every request")
    p.add_argument("--show-alert", action="store_true", help="print the last alert as the owner would receive it")
    p.add_argument("--lang", default="en", choices=("en", "ar", "both"))
    p.set_defaults(func=cmd_selftest)
    p = sub.add_parser("simulate", help="send a harmless test visitor to YOUR OWN Sarab sensor")
    p.add_argument("profile", choices=sorted(list(simulate.PROFILES) + ["ai-swarm"]))
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--redis-port", type=int, default=0)
    p.add_argument("--ssh-port", type=int, default=0)
    p.add_argument("--source", help="source address to send from (default on this machine: a fresh 127.0.x.y each run)")
    p.add_argument("--think", type=float, default=0.0, help="seconds the simulated AI waits between steps")
    p.set_defaults(func=cmd_simulate)
    p = sub.add_parser("demo", help="narrated show of all four defences against a simulated AI attacker (local only, made for videos)")
    p.add_argument("--lang", default="en", choices=("en", "ar", "both"))
    p.add_argument("--pause", type=float, default=1.2, help="seconds between steps, so viewers can read (0 = no pauses)")
    p.add_argument("--quiet", action="store_true", help="hide the individual requests")
    p.set_defaults(func=cmd_demo)
    p = sub.add_parser("report", help="plain-language summary of recent activity")
    p.add_argument("--hours", type=int, default=24)
    p.add_argument("--lang", choices=("en", "ar", "both"))
    p.set_defaults(func=cmd_report)
    sub.add_parser("tokens", help="show this install's fake credentials").set_defaults(func=cmd_tokens)
    sub.add_parser("check", help="validate the configuration file").set_defaults(func=cmd_check)
    p = sub.add_parser("dashboard-login", help="set or change the dashboard login (needed to open the dashboard on a domain)")
    p.add_argument("--name", help="login name (asked if missing; default admin)")
    p.add_argument("--password-stdin", action="store_true", help="read the password from standard input (for scripts)")
    p.add_argument("--remove", action="store_true", help="remove the login (the dashboard then answers on this server only)")
    p.set_defaults(func=cmd_dashboard_login)
    sub.add_parser("version", help="print the version").set_defaults(func=lambda a: print(f"{__version__} {EDITION}") or 0)
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    return args.func(args)
