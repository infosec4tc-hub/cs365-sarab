# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""Alert delivery: console always, webhook and Telegram when configured.

Network delivery runs in a small thread pool so a slow webhook can never stall the fake doors.

v0.3: Telegram gets the compact alert, and alerts about the same address that fire within a few seconds
of each other are merged into one message (the newest one, which already holds everything before it).

On a server open to the internet, many scanners can arrive in a short time. Telegram gets at most
``telegram_max_per_hour`` messages an hour (default 20); the rest still show on the dashboard and in the logs,
and the next Telegram message says how many were held back.
"""

from __future__ import annotations

import concurrent.futures
import json
import threading
import time
import urllib.request

from . import __version__, i18n
from .config import Config


MERGE_SECONDS = 3.0


class Notifier:
    def __init__(self, cfg: Config, quiet: bool = False):
        self.cfg = cfg
        self.quiet = quiet
        self.engine = None   # set by the Engine
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="sarab-notify")
        self.chat_pool = concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="sarab-chat")
        self.pending: dict[str, tuple] = {}
        self.lock = threading.Lock()
        self.sent_times: list[float] = []
        self.held_back = 0

    def text(self, alert: dict) -> str:
        return "\n\n".join(alert["text"][lang] for lang in i18n.langs(self.cfg.language))

    def send(self, alert: dict) -> None:
        text = self.text(alert)
        if not self.quiet:
            print("\n" + "=" * 72 + "\n" + text + "\n" + "=" * 72, flush=True)
        if self.cfg.webhook_url:
            self.pool.submit(self._post, self.cfg.webhook_url, {**alert, "message": text})
        if self.cfg.telegram_bot_token and self.cfg.telegram_chat_id:
            with self.lock:
                first = alert["src_ip"] not in self.pending
                self.pending[alert["src_ip"]] = alert
            if first:
                timer = threading.Timer(MERGE_SECONDS, self._flush, args=(alert["src_ip"],))
                timer.daemon = True
                timer.start()

    def _flush(self, ip: str) -> None:
        with self.lock:
            alert = self.pending.pop(ip, None)
        if alert is not None:
            self.chat_pool.submit(self._deliver, alert)

    def _deliver(self, alert: dict) -> None:
        token, chat = self.cfg.telegram_bot_token, self.cfg.telegram_chat_id
        if token and chat:
            now = time.time()
            cap = max(1, int(getattr(self.cfg, "telegram_max_per_hour", 20) or 20))
            self.sent_times = [t for t in self.sent_times if now - t < 3600]
            if len(self.sent_times) >= cap:
                self.held_back += 1
                self._receipt(alert, "held_back")
                return
            self.sent_times.append(now)
            text = self.text(alert)
            if self.held_back:
                text = (f"(+{self.held_back} more alerts in the last hour are on the dashboard only / "
                        f"+{self.held_back} تنبيهات أخرى في لوحة المراقبة فقط)\n\n") + text
                self.held_back = 0
            url = f"https://api.telegram.org/bot{token}/sendMessage"
            self._receipt(alert, "sent" if self._post(url, {"chat_id": chat, "text": text[:4000]}) else "failed")

    def _receipt(self, alert: dict, status: str) -> None:
        """v0.8.1 (B7): a delivery receipt per Telegram message, in the alert log and on the dashboard."""
        alert["delivery"] = status
        engine = self.engine
        if engine is not None:
            engine._append(engine.alerts_path, {"program": "sarab", "type": "delivery", "sensor": self.cfg.name,
                                                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "channel": "telegram",
                                                "status": status, "src_ip": alert.get("src_ip", ""), "alert_ts": alert.get("ts", "")})
        if status != "failed":
            print(f"sarab: telegram alert {status} for {alert.get('src_ip', '')}", flush=True)

    @staticmethod
    def _post(url: str, payload: dict) -> bool:
        if not url.lower().startswith(("https://", "http://")):
            return False
        try:
            request = urllib.request.Request(
                url, data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": f"cs365-sarab/{__version__}"},
            )
            urllib.request.urlopen(request, timeout=8).read(256)
            return True
        except Exception as exc:
            print(f"sarab: alert delivery failed: {type(exc).__name__}", flush=True)
            return False
