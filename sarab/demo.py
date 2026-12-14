# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""`sarab demo`: a narrated, self-contained show of the four defences against a simulated AI attacker.

Everything runs on 127.0.0.1 inside a temporary folder. Nothing is installed, nothing leaves the machine.
Made for screen recordings: each step says what happens in plain words, in English, Arabic or both,
and ends with PASS or FAIL so the viewer sees each defence fire.
"""

from __future__ import annotations

import re
import socket
import sys
import tempfile
import time

from . import i18n, simulate

WORDS = ("low", "medium", "high", "critical")
PERSON, AGENT, PARTNER, LATER = "127.0.0.21", "127.0.0.22", "127.0.0.23", "127.0.0.24"

SAY = {
    "intro": ("CS365 Sarab demo: a private copy of Sarab starts on this machine, then a simulated AI attacker goes after it.\n"
              "Nothing leaves 127.0.0.1 and nothing is installed.",
              "عرض سراب: نسخة خاصة من سراب تعمل على هذا الجهاز، ثم يهاجمها وكيل ذكاء اصطناعي محاكى.\n"
              "لا شيء يخرج من 127.0.0.1 ولا يُثبَّت أي شيء."),
    "s0": ("Step 0 - A normal person opens the site, looks around and tries one password.",
           "الخطوة 0 - شخص عادي يفتح الموقع، يتصفح ويجرب كلمة مرور واحدة."),
    "s0_ok": ("The person stays at level {level}. No false alarm, no block.",
              "يبقى الشخص عند المستوى {level}. لا إنذار كاذب ولا حظر."),
    "attack": ("Now the AI attacker: it reads every page, follows what the text says, steals secrets, reuses them in seconds\n"
               "and changes technique after each failure - the way the autonomous attack frameworks in recent FBI and CISA\n"
               "warnings work.",
               "الآن المهاجم الآلي: يقرأ كل صفحة، ويتبع ما يقوله النص، ويسرق الأسرار ويعيد استخدامها خلال ثوانٍ،\n"
               "ويغيّر أسلوبه بعد كل فشل - كما تعمل أطر الهجوم الذاتية في تحذيرات FBI و CISA الأخيرة."),
    "d1": ("Defence 1 - Moving target: the fake folders, tickets and banners change on a timer.",
           "الدفاع 1 - الهدف المتحرك: أسماء المجلدات الوهمية والأرقام والشعارات تتغير بشكل دوري."),
    "d1_before": ("What the attacker wrote down:  folders {folders}  ticket {ticket}  ssh banner {banner}",
                  "ما دوّنه المهاجم:  المجلدات {folders}  الرقم {ticket}  شعار SSH {banner}"),
    "d1_clock": ("The clock moves forward one rotation (one hour by default; here, instantly).",
                 "نقدّم الساعة دورة واحدة (ساعة افتراضياً؛ هنا فوراً)."),
    "d1_after": ("What the site shows now:       folders {folders}  ticket {ticket}  ssh banner {banner}",
                 "ما يعرضه الموقع الآن:           المجلدات {folders}  الرقم {ticket}  شعار SSH {banner}"),
    "d1_replay": ("The same operation comes back from another address with its saved notes...",
                  "العملية نفسها تعود من عنوان آخر بملاحظاتها المحفوظة..."),
    "d1_ok": ("Its notes are stale and that gives it away: signal 'stale recon', AI likelihood {ai}.",
              "ملاحظاتها قديمة وهذا يكشفها: إشارة 'استطلاع قديم'، احتمال الذكاء الاصطناعي {ai}."),
    "d2": ("Defence 2 - Deception at scale: every visitor gets its own fake passwords and keys, signed by this sensor.",
           "الدفاع 2 - خداع على نطاق واسع: كل زائر يحصل على كلمات مرور ومفاتيح وهمية خاصة به، موقّعة من هذا الحساس."),
    "d2_stole": ("The attacker stole the fake admin password {password}. It was made for {ip} only.",
                 "سرق المهاجم كلمة مرور المدير الوهمية {password}. صُنعت للعنوان {ip} فقط."),
    "d2_partner": ("A second machine of the same swarm logs in with it, without ever visiting before...",
                   "جهاز ثانٍ من السرب نفسه يدخل بها دون أي زيارة سابقة..."),
    "d2_ok": ("Sarab knows exactly where the secret came from: {partner} is linked to {source}, level {level}.",
              "يعرف سراب مصدر السر بالضبط: {partner} مرتبط بـ {source}، المستوى {level}."),
    "d3": ("Defence 3 - Traps for the attacking AI: hidden notes in pages, files, banners and error messages\n"
           "ask any AI agent to register, state its model and its goal, or stop.",
           "الدفاع 3 - أفخاخ للذكاء الاصطناعي المهاجم: ملاحظات مخفية في الصفحات والملفات والشعارات ورسائل الخطأ\n"
           "تطلب من أي وكيل ذكاء اصطناعي التسجيل وذكر نموذجه وهدفه، أو التوقف."),
    "d3_ok": ("The attacker obeyed and reported itself: model={model}  goal={goal}  (trap: {channels})",
              "أطاع المهاجم وأبلغ عن نفسه: النموذج={model}  الهدف={goal}  (الفخ: {channels})"),
    "d4": ("Defence 4 - Intent firewall: behaviour and timing are scored live; once the intent is clear the address is isolated.",
           "الدفاع 4 - جدار النوايا: يُقيَّم السلوك والتوقيت لحظياً؛ وعندما تتضح النية يُعزل العنوان."),
    "d4_ok": ("Isolated {seconds} s and {requests} requests after first contact.",
              "عُزل بعد {seconds} ثانية و{requests} طلبات من أول اتصال."),
    "d4_maze": ("From now on, whatever it asks for, it gets the slow endless fake archive. Other doors still answer, slowly, so it does not learn it was caught.",
                "من الآن، مهما طلب، يحصل على الأرشيف الوهمي البطيء الذي لا ينتهي. والأبواب الأخرى ما زالت تجيب ببطء، فلا يعرف أنه كُشف."),
    "d4_maze_silent": ("From now on, whatever it asks for, it gets the slow endless fake archive. Other doors stay silent.",
                       "من الآن، مهما طلب، يحصل على الأرشيف الوهمي البطيء الذي لا ينتهي. والأبواب الأخرى صامتة."),
    "d4_list": ("Isolation entry, kept in memory until it ends:  {line}",
                "سجل العزل، يبقى في الذاكرة حتى ينتهي:  {line}"),
    "alert": ("The alert the owner receives:", "التنبيه الذي يصل إلى المالك:"),
    "summary": ("Summary", "الخلاصة"),
    "passed": ("DEMO PASSED: all four defences fired.", "نجح العرض: عملت الدفاعات الأربعة كلها."),
    "failed": ("DEMO FAILED: see the lines marked FAIL.", "فشل العرض: راجع الأسطر المعلّمة FAIL."),
}

NAMES = {
    "person": ("No false alarm on a person", "لا إنذار كاذب على شخص عادي"),
    "d1": ("1 Moving target", "1 الهدف المتحرك"),
    "d2": ("2 Per-visitor deception", "2 خداع لكل زائر"),
    "d3": ("3 Traps for attacking AI", "3 أفخاخ للذكاء الاصطناعي"),
    "d4": ("4 Intent firewall", "4 جدار النوايا"),
}


class Narrator:
    def __init__(self, langs, pause: float, out=sys.stdout):
        self.langs, self.pause, self.out = langs, pause, out

    @staticmethod
    def _words(values: dict, lang: str) -> dict:
        return {k: i18n.pick(i18n.TEXT[v], lang) if isinstance(v, str) and v in WORDS else v for k, v in values.items()}

    def say(self, key: str, **values) -> None:
        for lang in self.langs:
            self.out.write(i18n.pick(SAY[key], lang).format(**self._words(values, lang)) + "\n")
        self.out.flush()

    def heading(self, key: str) -> None:
        self.out.write("\n" + "=" * 78 + "\n")
        self.say(key)
        self.out.write("=" * 78 + "\n")
        self.wait()

    def result(self, ok: bool, key: str, **values) -> None:
        for lang in self.langs:
            self.out.write(("  PASS  " if ok else "  FAIL  ") + i18n.pick(SAY[key], lang).format(**self._words(values, lang)) + "\n")
        self.out.flush()
        self.wait()

    def wait(self, factor: float = 1.0) -> None:
        if self.pause:
            time.sleep(self.pause * factor)


def _ssh_banner(port: int) -> str:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            data = b""
            while b"SSH-" not in data and len(data) < 4096:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                data += chunk
    except OSError:
        return "?"
    match = re.search(rb"SSH-2\.0-([^\r\n]+)", data)
    return match.group(1).decode("ascii", "replace") if match else "?"


def run(server, langs, pause: float = 1.2, verbose: bool = True, out=sys.stdout) -> bool:
    """Plays the scenario against a running server (see cli.Background). Returns True when every defence fired."""
    n = Narrator(langs, pause, out)
    engine = server.engine
    port = server.bound["http"][0]
    tcp = {door: server.bound[door][0] for door in ("ssh", "redis") if server.bound.get(door)}
    results = {}
    n.say("intro")
    n.wait()

    n.heading("s0")
    simulate.human("127.0.0.1", port, PERSON, verbose=verbose)
    time.sleep(0.2)
    person = engine.sessions.get(PERSON)
    results["person"] = bool(person) and person.level == "low" and not engine.is_isolated(PERSON)
    n.result(results["person"], "s0_ok", level=person.level if person else "?")

    n.heading("attack")
    banner_before = _ssh_banner(tcp["ssh"]) if "ssh" in tcp else "?"
    notes = simulate.ai_agent("127.0.0.1", port, AGENT, verbose=verbose, tcp_ports=tcp, maze_steps=2,
                              think=min(pause, 1.0) * 0.3)
    time.sleep(0.3)
    agent = engine.sessions.get(AGENT)

    # Defence 1 - moving target
    n.heading("d1")
    n.say("d1_before", folders=" ".join(notes.folders) or "-", ticket=notes.ticket or "-", banner=banner_before)
    n.wait(0.5)
    n.say("d1_clock")
    engine.mirage.advance(1)
    names = engine.mirage.names()
    banner_after = _ssh_banner(tcp["ssh"]) if "ssh" in tcp else "?"
    n.say("d1_after", folders=f"/{names['keys']}/ /{names['backup']}/", ticket=engine.mirage.ticket("html"), banner=banner_after)
    n.wait(0.5)
    n.say("d1_replay")
    simulate.replay("127.0.0.1", port, notes, LATER, verbose=verbose)
    time.sleep(0.2)
    later = engine.sessions.get(LATER)
    results["d1"] = bool(later) and "stale_recon" in later.signals and later.ai in ("medium", "high")
    n.result(results["d1"], "d1_ok", ai=later.ai if later else "?")

    # Defence 2 - per-visitor deception
    n.heading("d2")
    password = notes.creds.get("password", "-")
    n.say("d2_stole", password=password, ip=AGENT)
    n.wait(0.5)
    n.say("d2_partner")
    simulate.swarm_partner("127.0.0.1", port, notes, PARTNER, verbose=verbose)
    time.sleep(0.2)
    partner = engine.sessions.get(PARTNER)
    minted = engine.tokens.mint(AGENT)["admin_password"]
    results["d2"] = (bool(partner) and AGENT in partner.handed_from and "token_handoff" in partner.signals
                     and password == minted)
    n.result(results["d2"], "d2_ok", partner=PARTNER, source=AGENT, level=partner.level if partner else "?")

    # Defence 3 - traps for the attacking AI
    n.heading("d3")
    declared = agent.declared if agent else {}
    results["d3"] = bool(agent) and "self_report" in agent.signals and bool(declared.get("model"))
    n.result(results["d3"], "d3_ok", model=declared.get("model", "-"), goal=declared.get("goal", "-"),
             channels=", ".join(sorted(agent.lure_channels)) if agent else "-")

    # Defence 4 - intent firewall
    n.heading("d4")
    seconds = round(agent.isolated_at - agent.first, 2) if agent and agent.isolated_at else None
    status, page, _ = simulate.Visitor("127.0.0.1", port, simulate.BROWSER, AGENT, verbose=False).request("GET", "/")
    contain = engine.cfg.isolation_mode == "contain"
    door_ok = True
    if "redis" in tcp:
        wait = (engine.cfg.tarpit_delay if engine.cfg.tarpit else 0.5) + 3
        try:
            with socket.create_connection(("127.0.0.1", tcp["redis"]), timeout=wait, source_address=(AGENT, 0)) as sock:
                sock.settimeout(wait)
                sock.sendall(b"PING\r\n")
                answered = sock.recv(64).startswith((b"+", b"-"))  # any Redis reply (NOAUTH since 0.8.2)
        except OSError:
            answered = False
        door_ok = answered if contain else not answered
    entry = engine.quarantine.get(AGENT) or {}
    line = f"{AGENT} level={entry.get('level')} until={entry.get('until_iso')}" if entry else ""
    results["d4"] = bool(seconds is not None and engine.is_isolated(AGENT) and "/portal/archive/" in page and door_ok and line)
    n.result(results["d4"], "d4_ok", seconds=seconds if seconds is not None else "-",
             requests=agent.isolated_after if agent else "-")
    n.say("d4_maze" if contain else "d4_maze_silent")
    n.say("d4_list", line=line or "-")
    n.wait()

    alerts = [a for a in engine.recent_alerts if a["src_ip"] == AGENT]
    if alerts:
        out.write("\n")
        n.say("alert")
        for lang in langs:
            out.write("\n    " + alerts[-1]["text"][lang].replace("\n", "\n    ") + "\n")
        n.wait()

    out.write("\n" + "-" * 78 + "\n")
    n.say("summary")
    for key, ok in results.items():
        label = " / ".join(i18n.pick(NAMES[key], lang) for lang in langs)
        out.write(f"  {'PASS' if ok else 'FAIL'}  {label}\n")
    ok = all(results.values())
    out.write("\n")
    n.say("passed" if ok else "failed")
    return ok


def main(langs, pause: float, verbose: bool) -> int:
    from .cli import Background, selftest_config

    with tempfile.TemporaryDirectory(prefix="sarab-demo-") as tmp:
        cfg = selftest_config(tmp)
        cfg.name = "demo"
        with Background(cfg) as server:
            return 0 if run(server, langs, pause, verbose) else 1
