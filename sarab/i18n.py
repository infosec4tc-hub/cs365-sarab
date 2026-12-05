# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""Plain-language text in English and Arabic."""

from __future__ import annotations

SIGNALS = {
    "touched": ("Touched a fake door. No real user has a reason to be there.", "لمس باباً وهمياً لا يوجد سبب لأي مستخدم حقيقي أن يصل إليه."),
    "ua_library": ("Used a script or automation library, not a normal browser.", "استخدم سكربت أو مكتبة أتمتة وليس متصفحاً عادياً."),
    "ua_scanner": ("Identified itself as a known scanning tool.", "عرّف نفسه كأداة فحص معروفة."),
    "ua_ai_tool": ("Identified itself as a known AI attack framework.", "عرّف نفسه كإطار هجوم معروف يعمل بالذكاء الاصطناعي."),
    "probe_path": ("Looked for pages that attackers hunt for.", "بحث عن صفحات يبحث عنها المهاجمون عادة."),
    "secret_read": ("Downloaded a fake secrets or backup file.", "نزّل ملف أسرار أو نسخة احتياطية وهمياً."),
    "login_attempt": ("Tried to log in to a fake login page.", "حاول تسجيل الدخول في صفحة دخول وهمية."),
    "brute_force": ("Tried many passwords.", "جرّب كلمات مرور كثيرة."),
    "attack_payload": ("Sent attack code in a request.", "أرسل شيفرة هجوم داخل الطلب."),
    "bait_followed": ("Followed a hidden link that people cannot see.", "تتبّع رابطاً مخفياً لا يراه البشر."),
    "robots_trap": ("Went straight to a folder listed only in robots.txt.", "ذهب مباشرة إلى مجلد مذكور فقط في ملف robots.txt."),
    "prompt_canary": ("Obeyed a hidden instruction written for AI assistants.", "نفّذ تعليمة مخفية مكتوبة لمساعدات الذكاء الاصطناعي."),
    "honeytoken_used": ("Used a fake password or key that exists only inside Sarab.", "استخدم كلمة مرور أو مفتاحاً وهمياً لا يوجد إلا داخل سراب."),
    "fast": ("Worked faster than a person can.", "عمل بسرعة تفوق قدرة الإنسان."),
    "broad": ("Tried several different doors.", "جرّب عدة أبواب مختلفة."),
    "adaptive": ("Changed its attack after each failure.", "غيّر هجومه بعد كل فشل."),
    "maze": ("Walked into the endless fake archive.", "دخل الأرشيف الوهمي الذي لا ينتهي."),
    "deep_maze": ("Kept walking deep into a meaningless maze.", "واصل السير عميقاً في متاهة بلا معنى."),
    "fast_chain": ("Read a fake secret and used it within seconds.", "قرأ سراً وهمياً واستخدمه خلال ثوانٍ."),
    "ot_read": ("Read values from a fake industrial controller.", "قرأ قيماً من متحكم صناعي وهمي."),
    "ot_write": ("Tried to change settings on a fake industrial controller.", "حاول تغيير إعدادات متحكم صناعي وهمي."),
}

TEXT = {
    "alert": ("Sarab alert", "تنبيه سراب"),
    "level": ("Level", "المستوى"),
    "source": ("Source", "المصدر"),
    "ai": ("AI agent likelihood", "احتمال أن يكون وكيل ذكاء اصطناعي"),
    "tool": ("Tool seen", "الأداة"),
    "what": ("What happened", "ماذا حدث"),
    "looking": ("What it was looking for - check these first", "عمّ كان يبحث - افحص هذه أولاً"),
    "inventory": ("YOU RUN THIS", "هذا موجود عندك"),
    "note": ("Nothing real was touched: these were fake doors. Sarab is an alarm, not a shield. Patch the real systems.",
             "لم يُمَس أي نظام حقيقي: هذه أبواب وهمية. سراب إنذار وليس درعاً. حدّث الأنظمة الحقيقية."),
    "low": ("low", "منخفض"), "medium": ("medium", "متوسط"), "high": ("high", "مرتفع"), "critical": ("critical", "حرج"),
}


def pick(pair, lang: str) -> str:
    return pair[1] if lang == "ar" else pair[0]


def langs(setting: str) -> list[str]:
    return ["en", "ar"] if setting == "both" else [setting]
