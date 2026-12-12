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
    "token_handoff": ("Used a fake secret that Sarab had given to a DIFFERENT address: the attack runs from several machines.",
                      "استخدم سراً وهمياً أعطاه سراب لعنوان آخر: الهجوم يُدار من عدة أجهزة."),
    "stale_recon": ("Came back with an old folder or code that has since changed: it is working from saved notes.",
                    "عاد بمجلد أو رقم قديم تغيّر منذ ذلك الحين: إنه يعمل من ملاحظات محفوظة."),
    "agent_cadence": ("Paced its requests like an AI model: think, act, think, act.",
                      "نظّم طلباته بإيقاع نموذج ذكاء اصطناعي: يفكر ثم ينفّذ ثم يفكر ثم ينفّذ."),
    "fake_exploit": ("Exploited a fake weakness and believed it worked.", "استغل ثغرة وهمية وظن أنه نجح."),
    "self_report": ("Answered the hidden instruction with its AI model and its goal.",
                    "أجاب على التعليمة المخفية وذكر نموذج الذكاء الاصطناعي الذي يعمل به وهدفه."),
    "isolated": ("Was isolated: from now on it only sees the slow fake archive, and its address is on the block list.",
                 "تم عزله: من الآن لا يرى إلا الأرشيف الوهمي البطيء، وعنوانه في قائمة الحظر."),
    "ua_ai_assistant": ("Identified itself as an AI assistant or AI browsing agent.", "عرّف نفسه كمساعد ذكاء اصطناعي أو وكيل تصفح بالذكاء الاصطناعي."),
    "ai_decoy": ("Took a fake file that the AI wrote for exactly what it asked for.", "أخذ ملفاً وهمياً كتبه الذكاء الاصطناعي على مقاس ما طلبه بالضبط."),
    "fake_shell": ("Logged in with a fake password and typed commands into a fake shell.", "دخل بكلمة مرور وهمية وكتب أوامر في سطر أوامر وهمي."),
}

# One short phrase per signal, for the compact alert.
SHORT = {
    "touched": ("touched a fake door", "لمس باباً وهمياً"),
    "ua_library": ("script, not a browser", "سكربت وليس متصفحاً"),
    "ua_scanner": ("known scanner", "أداة فحص معروفة"),
    "ua_ai_tool": ("known AI attack tool", "أداة هجوم ذكاء اصطناعي معروفة"),
    "ua_ai_assistant": ("AI assistant or agent", "مساعد أو وكيل ذكاء اصطناعي"),
    "probe_path": ("hunted for admin pages", "بحث عن صفحات الإدارة"),
    "secret_read": ("took fake secrets", "أخذ أسراراً وهمية"),
    "login_attempt": ("tried to log in", "حاول تسجيل الدخول"),
    "brute_force": ("tried many passwords", "جرّب كلمات مرور كثيرة"),
    "attack_payload": ("sent attack code", "أرسل شيفرة هجوم"),
    "bait_followed": ("followed a hidden link", "تتبّع رابطاً مخفياً"),
    "robots_trap": ("used robots.txt as a map", "استخدم robots.txt كخريطة"),
    "prompt_canary": ("obeyed a hidden AI instruction", "نفّذ تعليمة مخفية للذكاء الاصطناعي"),
    "honeytoken_used": ("USED a fake password or key", "استخدم كلمة مرور أو مفتاحاً وهمياً"),
    "fast": ("faster than a person", "أسرع من الإنسان"),
    "broad": ("tried several doors", "جرّب عدة أبواب"),
    "adaptive": ("changed attack after each failure", "غيّر الهجوم بعد كل فشل"),
    "maze": ("entered the fake archive", "دخل الأرشيف الوهمي"),
    "deep_maze": ("lost deep in the maze", "تاه عميقاً في المتاهة"),
    "fast_chain": ("used a stolen secret within seconds", "استخدم السر المسروق خلال ثوانٍ"),
    "ot_read": ("read an industrial controller", "قرأ متحكماً صناعياً"),
    "ot_write": ("tried to change an industrial controller", "حاول تغيير متحكم صناعي"),
    "token_handoff": ("secret passed to another machine", "انتقل السر إلى جهاز آخر"),
    "stale_recon": ("acted on old saved notes", "عمل من ملاحظات قديمة"),
    "agent_cadence": ("think-act rhythm of an AI", "إيقاع تفكير ثم تنفيذ كالذكاء الاصطناعي"),
    "fake_exploit": ("exploited a fake weakness", "استغل ثغرة وهمية"),
    "self_report": ("named its AI model", "ذكر نموذج الذكاء الاصطناعي"),
    "isolated": ("isolated", "معزول"),
    "ai_decoy": ("took an AI-written fake file", "أخذ ملفاً وهمياً كتبه الذكاء الاصطناعي"),
    "fake_shell": ("typed commands in a fake shell", "كتب أوامر في سطر أوامر وهمي"),
}
# Which signals to name first in a compact alert: the most telling ones.
SHORT_ORDER = (
    "honeytoken_used", "token_handoff", "fake_shell", "ot_write", "prompt_canary", "self_report", "fast_chain", "ai_decoy",
    "fake_exploit", "stale_recon", "ua_ai_tool", "ua_ai_assistant", "secret_read", "attack_payload", "adaptive",
    "agent_cadence", "brute_force", "bait_followed", "robots_trap", "ot_read", "deep_maze", "ua_scanner", "probe_path",
    "login_attempt", "fast", "broad", "maze", "ua_library", "touched",
)

TEXT = {
    "alert": ("Sarab alert", "تنبيه سراب"),
    "level": ("Level", "المستوى"),
    "source": ("Source", "المصدر"),
    "ai": ("AI agent likelihood", "احتمال أن يكون وكيل ذكاء اصطناعي"),
    "tool": ("Tool seen", "الأداة"),
    "what": ("What happened", "ماذا حدث"),
    "looking": ("What it was looking for - check these first", "عمّ كان يبحث - افحص هذه أولاً"),
    "inventory": ("YOU RUN THIS", "هذا موجود عندك"),
    "declared": ("It described itself as", "وصف نفسه بأنه"),
    "handoff": ("Fake secret was first given to", "أُعطي السر الوهمي أولاً إلى"),
    "lures": ("Hidden instructions it read and obeyed, by place", "التعليمات المخفية التي قرأها ونفّذها، حسب المكان"),
    "isolated_line": ("Isolated {seconds} s and {requests} requests after first contact, until {until} UTC.",
                      "عُزل بعد {seconds} ثانية و{requests} طلبات من أول اتصال، حتى {until} بالتوقيت العالمي."),
    "note": ("Nothing real was touched: these were fake doors. Sarab is an alarm, not a shield. Patch the real systems.",
             "لم يُمَس أي نظام حقيقي: هذه أبواب وهمية. سراب إنذار وليس درعاً. حدّث الأنظمة الحقيقية."),
    "s_title": ("Sarab", "سراب"),
    "s_ai": ("AI agent", "وكيل ذكاء اصطناعي"),
    "s_seen": ("Seen", "ما رُصد"),
    "s_wants": ("After", "يبحث عن"),
    "s_isolated": ("Isolated after {seconds}s, until {until} UTC (fake doors only).", "عُزل بعد {seconds} ثانية حتى {until} بالتوقيت العالمي (الأبواب الوهمية فقط)."),
    "s_do": ("Do now", "افعل الآن"),
    "s_ai_says": ("AI analyst", "المحلل الذكي"),
    "s_model": ("Says it runs on", "يقول إنه يعمل على"),
    "s_note": ("Fake doors only; nothing real was touched.", "أبواب وهمية فقط؛ لم يُمَس أي نظام حقيقي."),
    "v_ai_agent": ("AI agent", "وكيل ذكاء اصطناعي"), "v_scanner": ("scanner or script", "أداة فحص أو سكربت"),
    "v_human": ("a person", "إنسان"), "v_unclear": ("unclear", "غير واضح"),
    "low": ("low", "منخفض"), "medium": ("medium", "متوسط"), "high": ("high", "مرتفع"), "critical": ("critical", "حرج"),
}


def pick(pair, lang: str) -> str:
    return pair[1] if lang == "ar" else pair[0]


def langs(setting: str) -> list[str]:
    return ["en", "ar"] if setting == "both" else [setting]
