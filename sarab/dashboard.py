# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""A small local dashboard (127.0.0.1 by default). English and Arabic.

Everything shown comes from attackers, so the page builds itself with textContent only and ships a
strict Content-Security-Policy. Reach it from your laptop with an SSH tunnel: see docs/install-ubuntu.md.
"""

from __future__ import annotations

import asyncio
import json

from . import __version__
from .engine import Engine

PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>CS365 Sarab</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><style>
:root{--bg:#0b1f3a;--card:#12294a;--line:#27426b;--txt:#e8eef7;--mut:#9db0cc;--teal:#2dd4bf;--low:#7c8ba1;--medium:#e0a526;--high:#f0743a;--critical:#ef4444}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--txt);font:15px/1.5 system-ui,Segoe UI,Tahoma,Arial,sans-serif}
header{display:flex;justify-content:space-between;align-items:center;padding:14px 20px;border-bottom:1px solid var(--line)}
h1{font-size:19px;margin:0}h1 b{color:var(--teal)}h2{font-size:15px;color:var(--mut);margin:0 0 10px}
button{background:none;border:1px solid var(--line);color:var(--txt);border-radius:6px;padding:6px 12px;cursor:pointer}
main{padding:16px 20px;display:grid;gap:16px;max-width:1280px;margin:auto}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px;overflow-x:auto}
.num{font-size:28px;font-weight:700}.mut{color:var(--mut);font-size:13px}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:start;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mut);font-weight:500}.pill{display:inline-block;border-radius:99px;padding:1px 10px;font-size:12px;font-weight:700;color:#0b1f3a}
.low{background:var(--low)}.medium{background:var(--medium)}.high{background:var(--high)}.critical{background:var(--critical);color:#fff}
pre{white-space:pre-wrap;margin:6px 0 0;font-family:inherit;font-size:14px;line-height:1.6;color:var(--txt)}.alert{border-inline-start:4px solid var(--line);padding:4px 12px;margin-bottom:12px}
footer{padding:16px 20px;color:var(--mut);font-size:13px;text-align:center}a{color:var(--teal)}
</style></head><body><header><h1>CS365 <b>Sarab</b> <span class="mut" id="sensor"></span></h1><button id="lang">العربية</button></header>
<main><div class="tiles" id="tiles"></div>
<div class="card"><h2 id="h-alerts"></h2><div id="alerts"></div></div>
<div class="card"><h2 id="h-visitors"></h2><table id="visitors"></table></div>
<div class="card"><h2 id="h-events"></h2><table id="events"></table></div></main>
<footer>CS365 Sarab by InfoSec4TC FZE · <span id="foot"></span> · v__VERSION__ · <a href="https://cybersecurity365.net" rel="noopener">cybersecurity365.net</a></footer>
<script>
const T={en:{alerts:"Alerts",visitors:"Visitors (last sessions)",events:"Latest events",ev:"Events",al:"Alerts",vis:"Visitors now",ai:"Likely AI agents",iso:"Isolated now",rot:"Mirage moves in",min:"min",off:"off",model:"Self-reported AI",none:"Nothing yet. Quiet is good.",
ip:"Source",level:"Level",aiL:"AI agent?",tools:"Tools",looking:"Looking for",count:"Events",last:"Last seen",time:"Time",door:"Door",what:"What",detail:"Detail",
foot:"Fake doors only. Sarab misleads and isolates attackers on its own doors; patch your real systems.",isolated:"isolated",low:"low",medium:"medium",high:"high",critical:"critical",btn:"العربية"},
ar:{alerts:"التنبيهات",visitors:"الزوار (آخر الجلسات)",events:"آخر الأحداث",ev:"الأحداث",al:"التنبيهات",vis:"الزوار الآن",ai:"وكلاء ذكاء اصطناعي محتملون",iso:"معزولون الآن",rot:"يتغير السراب بعد",min:"دقيقة",off:"متوقف",model:"ذكاء اصطناعي أبلغ عن نفسه",none:"لا شيء حتى الآن. الهدوء جيد.",
ip:"المصدر",level:"المستوى",aiL:"وكيل ذكاء اصطناعي؟",tools:"الأدوات",looking:"يبحث عن",count:"الأحداث",last:"آخر ظهور",time:"الوقت",door:"الباب",what:"الحدث",detail:"التفاصيل",
foot:"أبواب وهمية فقط. سراب يضلل المهاجمين ويعزلهم على أبوابه؛ رقّع أنظمتك الحقيقية.",isolated:"معزول",low:"منخفض",medium:"متوسط",high:"مرتفع",critical:"حرج",btn:"English"}};
let lang="en";try{lang=localStorage.getItem("sarab-lang")||"en"}catch(e){}
let state=null;const $=id=>document.getElementById(id);
function el(tag,text,cls){const e=document.createElement(tag);if(text!==undefined&&text!==null)e.textContent=String(text);if(cls)e.className=cls;return e}
function row(cells,head){const tr=document.createElement("tr");for(const c of cells){const td=document.createElement(head?"th":"td");if(c instanceof Node)td.appendChild(c);else td.textContent=c==null?"":String(c);tr.appendChild(td)}return tr}
function pill(level){return el("span",T[lang][level]||level,"pill "+level)}
function ago(ts){return new Date(ts*1000).toLocaleTimeString()}
function render(){const t=T[lang];document.documentElement.lang=lang;document.documentElement.dir=lang==="ar"?"rtl":"ltr";$("lang").textContent=t.btn;
$("h-alerts").textContent=t.alerts;$("h-visitors").textContent=t.visitors;$("h-events").textContent=t.events;$("foot").textContent=t.foot;if(!state)return;
$("sensor").textContent="· "+state.sensor;const tiles=$("tiles");tiles.replaceChildren();
const ai=state.sessions.filter(s=>s.ai_likelihood==="high").length;
const m=state.mirage||{};const rot=m.enabled?Math.max(1,Math.ceil((m.seconds_left||0)/60))+" "+t.min:t.off;
for(const [label,value] of [[t.ev,state.totals.events||0],[t.al,state.totals.alerts||0],[t.vis,state.sessions.length],[t.ai,ai],[t.iso,state.isolated||0],[t.rot,rot]]){const c=el("div",null,"card");c.appendChild(el("div",value,"num"));c.appendChild(el("div",label,"mut"));tiles.appendChild(c)}
const alerts=$("alerts");alerts.replaceChildren();if(!state.alerts.length)alerts.appendChild(el("div",t.none,"mut"));
for(const a of state.alerts.slice(0,15)){const d=el("div",null,"alert");d.style.borderColor="var(--"+a.level+")";const top=el("div");top.appendChild(pill(a.level));top.appendChild(el("span"," "+a.src_ip+" · "+a.ts,"mut"));d.appendChild(top);d.appendChild(el("pre",a.text[lang]));alerts.appendChild(d)}
const v=$("visitors");v.replaceChildren(row([t.ip,t.level,t.aiL,t.model,t.tools,t.looking,t.count,t.last],true));
for(const s of state.sessions.slice(0,40)){const fam=Object.keys(s.families).map(k=>(state.families[k]||{})[lang]||k).join("، ");const lv=el("span");lv.appendChild(pill(s.level));if(s.isolated)lv.appendChild(el("span"," "+t.isolated,"pill critical"));v.appendChild(row([s.src_ip,lv,t[s.ai_likelihood]+" ("+s.ai_score+")",s.agent_model,s.tools.join(", "),fam,s.events,ago(s.last_seen)]))}
const e=$("events");e.replaceChildren(row([t.time,t.ip,t.door,t.what,t.detail],true));
for(const x of state.events.slice(0,60)){const detail=x.path?(x.method||"")+" "+x.path:(x.command||x.client_version||x.username||(x.function_code!==undefined?"fc "+x.function_code:""));e.appendChild(row([x.ts.slice(11,19),x.src_ip,x.door+":"+x.dst_port,x.kind,detail]))}}
async function load(){try{const r=await fetch("api/state",{cache:"no-store"});state=await r.json();render()}catch(e){}}
$("lang").onclick=()=>{lang=lang==="en"?"ar":"en";try{localStorage.setItem("sarab-lang",lang)}catch(e){}render()};
render();load();setInterval(load,4000);
</script></body></html>""".replace("__VERSION__", __version__)

CSP = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"


class Dashboard:
    def __init__(self, engine: Engine):
        self.engine = engine

    async def handle(self, reader, writer, ip, port) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
        except Exception:
            return
        parts = head.split(b"\r\n", 1)[0].decode("latin-1").split(" ")
        path = parts[1].split("?")[0] if len(parts) >= 2 else "/"
        if parts[0] != "GET":
            status, ctype, body = "405 Method Not Allowed", "text/plain", b"GET only"
        elif path == "/":
            status, ctype, body = "200 OK", "text/html; charset=utf-8", PAGE.encode("utf-8")
        elif path == "/api/state":
            status, ctype = "200 OK", "application/json; charset=utf-8"
            body = json.dumps(self.engine.snapshot(), ensure_ascii=False).encode("utf-8")
        else:
            status, ctype, body = "404 Not Found", "text/plain", b"not found"
        headers = (
            f"HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\nCache-Control: no-store\r\n"
            f"X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: {CSP}\r\nConnection: close\r\n\r\n"
        )
        writer.write(headers.encode("latin-1") + body)
        try:
            await asyncio.wait_for(writer.drain(), 10)
        except Exception:
            pass
