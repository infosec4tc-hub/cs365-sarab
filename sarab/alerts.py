# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""Alert delivery: console always, webhook and Telegram when configured.

Network delivery runs in a small thread pool so a slow webhook can never stall the fake doors.

v0.3: Telegram gets the compact alert, and alerts about the same address that fire within a few seconds
of each other are merged into one message (the newest one, which already holds everything before it).
With the AI layer on, the AI analyst's verdict and advice are added to that message before it is sent.
"""

from __future__ import annotations

import concurrent.futures
import json
import threading
import urllib.request

from . import __version__, i18n
from .config import Config


MERGE_SECONDS = 3.0


class Notifier:
    def __init__(self, cfg: Config, quiet: bool = False):
        self.cfg = cfg
        self.quiet = quiet
        self.engine = None   # set by the Engine; gives access to the AI analyst and the renderer
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="sarab-notify")
        self.chat_pool = concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="sarab-chat")
        self.pending: dict[str, tuple] = {}
        self.lock = threading.Lock()

    def text(self, alert: dict) -> str:
        return "\n\n".join(alert["text"][lang] for lang in i18n.langs(self.cfg.language))

    def send(self, alert: dict, context: dict | None = None) -> None:
        text = self.text(alert)
        if not self.quiet:
            print("\n" + "=" * 72 + "\n" + text + "\n" + "=" * 72, flush=True)
        if self.cfg.webhook_url:
            self.pool.submit(self._post, self.cfg.webhook_url, {**alert, "message": text})
        if self.cfg.telegram_bot_token and self.cfg.telegram_chat_id:
            with self.lock:
                first = alert["src_ip"] not in self.pending
                self.pending[alert["src_ip"]] = (alert, context)
            if first:
                timer = threading.Timer(MERGE_SECONDS, self._flush, args=(alert["src_ip"],))
                timer.daemon = True
                timer.start()
        elif context is not None:
            self.chat_pool.submit(self._analyse, alert, context)

    def _flush(self, ip: str) -> None:
        with self.lock:
            alert, context = self.pending.pop(ip, (None, None))
        if alert is not None:
            self.chat_pool.submit(self._deliver, alert, context)

    def _analyse(self, alert: dict, context: dict | None) -> None:
        engine = self.engine
        if context is None or engine is None:
            return
        try:
            analysis = engine.ai.analyse(context)
        except Exception as exc:   # the analyst is optional; the alert must still go out
            print(f"sarab: AI analysis skipped: {type(exc).__name__}", flush=True)
            analysis = None
        if analysis:
            engine.apply_ai(alert, analysis)

    def _deliver(self, alert: dict, context: dict | None) -> None:
        self._analyse(alert, context)
        token, chat = self.cfg.telegram_bot_token, self.cfg.telegram_chat_id
        if token and chat:
            url = f"https://api.telegram.org/bot{token}/sendMessage"
            self._post(url, {"chat_id": chat, "text": self.text(alert)[:4000]})

    @staticmethod
    def _post(url: str, payload: dict) -> None:
        if not url.lower().startswith(("https://", "http://")):
            return
        try:
            request = urllib.request.Request(
                url, data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": f"cs365-sarab/{__version__}"},
            )
            urllib.request.urlopen(request, timeout=8).read(256)
        except Exception as exc:
            print(f"sarab: alert delivery failed: {type(exc).__name__}", flush=True)
