# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""Alert delivery: console always, webhook and Telegram when configured.

Network delivery runs in a small thread pool so a slow webhook can never stall the fake doors.
"""

from __future__ import annotations

import concurrent.futures
import json
import urllib.request

from . import __version__, i18n
from .config import Config


class Notifier:
    def __init__(self, cfg: Config, quiet: bool = False):
        self.cfg = cfg
        self.quiet = quiet
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="sarab-notify")

    def text(self, alert: dict) -> str:
        return "\n\n".join(alert["text"][lang] for lang in i18n.langs(self.cfg.language))

    def send(self, alert: dict) -> None:
        text = self.text(alert)
        if not self.quiet:
            print("\n" + "=" * 72 + "\n" + text + "\n" + "=" * 72, flush=True)
        if self.cfg.webhook_url:
            self.pool.submit(self._post, self.cfg.webhook_url, {**alert, "message": text})
        if self.cfg.telegram_bot_token and self.cfg.telegram_chat_id:
            url = f"https://api.telegram.org/bot{self.cfg.telegram_bot_token}/sendMessage"
            self.pool.submit(self._post, url, {"chat_id": self.cfg.telegram_chat_id, "text": text[:4000]})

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
