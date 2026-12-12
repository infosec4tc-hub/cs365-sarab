# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""A small local dashboard (127.0.0.1 by default). English and Arabic.

Two pages:

* **Live** (`/`): a radar that sweeps the fake doors and shows every visitor as a contact, closer to the centre
  the more dangerous it is, with likely AI agents marked; then the alerts, visitors and events.
* **Settings** (`/settings`): configure the tool before use, without editing files: the AI layer (provider key,
  model, which AI features run), alerts (Telegram, firewall or SIEM webhook), isolation and trusted addresses.

Everything shown on the Live page comes from attackers, so it is built with textContent and canvas text only,
under a strict Content-Security-Policy. The Settings page is rendered on the server with every value escaped.

The settings form is protected even though the dashboard only listens on 127.0.0.1: a per-run secret token in
the form, a Host check on every route (stops DNS rebinding), an Origin check and a body size cap. Secrets (the AI
key and the Telegram bot token) are write-only: the page says whether one is saved, never what it is, and they are
never logged. Settings go to <data_dir>/settings.conf and the AI key to <data_dir>/ai.key, both readable by the
service user only, and take effect at once. Reach the dashboard with an SSH tunnel: see docs/install-ubuntu.md.
"""

from __future__ import annotations

import asyncio
import hmac
import html
import ipaddress
import json
import os
import re
import secrets
from urllib.parse import parse_qsl

from . import __version__, config as config_mod
from .ai import _KEY_OK, KEY_ENV
from .engine import Engine

MAX_FORM = 16 * 1024
LOCAL_HOSTS = ("127.0.0.1", "localhost", "[::1]")

STYLE = r"""
:root{--bg:#04110d;--panel:#071d16;--line:#12402f;--txt:#d8f5e7;--mut:#7fae98;--glow:#33ff99;--teal:#2dd4bf;
--low:#7c8ba1;--medium:#e0a526;--high:#f0743a;--critical:#ff3b3b;--ai:#b98cff}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 50% -20%,#0b2e22,var(--bg) 60%) fixed;color:var(--txt);
font:15px/1.5 system-ui,Segoe UI,Tahoma,Arial,sans-serif;min-height:100vh}
header{display:flex;flex-wrap:wrap;gap:10px;justify-content:space-between;align-items:center;padding:12px 20px;border-bottom:1px solid var(--line);background:#03100bcc}
h1{font-size:19px;margin:0;letter-spacing:.5px}h1 b{color:var(--glow);text-shadow:0 0 10px #33ff9988}
h2{font-size:13px;color:var(--mut);margin:0 0 10px;text-transform:uppercase;letter-spacing:1.5px}
nav{display:flex;gap:8px;align-items:center}nav a,button,.btn{background:none;border:1px solid var(--line);color:var(--txt);border-radius:6px;padding:6px 12px;cursor:pointer;text-decoration:none;font:inherit}
nav a.on{border-color:var(--glow);color:var(--glow)}
main{padding:16px 20px;display:grid;gap:16px;max-width:1320px;margin:auto}
.card{background:linear-gradient(180deg,#082319,#061a13);border:1px solid var(--line);border-radius:12px;padding:14px;overflow-x:auto}
.mut{color:var(--mut);font-size:13px}
.pill{display:inline-block;border-radius:99px;padding:1px 10px;font-size:12px;font-weight:700;color:#04110d}
.low{background:var(--low)}.medium{background:var(--medium)}.high{background:var(--high)}.critical{background:var(--critical);color:#fff}.aip{background:var(--ai);color:#120624}
.okp{background:var(--glow)}.offp{background:#334a40;color:var(--txt)}
footer{padding:16px 20px;color:var(--mut);font-size:13px;text-align:center}a{color:var(--teal)}
"""

PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>CS365 Sarab</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><style>__STYLE__
.top{display:grid;grid-template-columns:minmax(0,1.6fr) minmax(280px,1fr);gap:16px}@media(max-width:900px){.top{grid-template-columns:1fr}}
.radarbox{position:relative;aspect-ratio:1/1;max-height:620px;margin:auto;width:100%;max-width:620px}canvas{width:100%;height:100%;display:block;border-radius:50%}
.radarcard.alarm{animation:alarm 1.2s ease-out 2}@keyframes alarm{0%{box-shadow:0 0 0 0 #ff3b3baa}100%{box-shadow:0 0 0 22px #ff3b3b00}}
.legend{display:flex;flex-wrap:wrap;gap:12px;justify-content:center;margin-top:10px}.legend span{font-size:12px;color:var(--mut)}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-inline-end:5px;vertical-align:middle}
.tiles{display:grid;grid-template-columns:repeat(2,1fr);gap:10px}.tile{border:1px solid var(--line);border-radius:10px;padding:10px}
.num{font-size:26px;font-weight:700;color:var(--glow);font-variant-numeric:tabular-nums}
.contacts{margin-top:12px;max-height:320px;overflow:auto}.contact{display:flex;justify-content:space-between;gap:8px;padding:6px 0;border-bottom:1px solid var(--line);font-size:14px}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:start;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--mut);font-weight:500}
pre{white-space:pre-wrap;margin:6px 0 0;font-family:inherit;font-size:14px;line-height:1.6;color:var(--txt)}.alert{border-inline-start:4px solid var(--line);padding:4px 12px;margin-bottom:12px}
.aibox{margin-top:12px;padding:10px;border:1px dashed var(--line);border-radius:10px;font-size:14px}
</style></head><body><header><h1>CS365 <b>Sarab</b> <span class="mut" id="sensor"></span></h1>
<nav><a href="./" class="on" id="nav-live"></a><a href="settings" id="nav-set"></a><button id="lang">العربية</button></nav></header>
<main><div class="top"><div class="card radarcard" id="radarcard"><h2 id="h-radar"></h2><div class="radarbox"><canvas id="radar"></canvas></div>
<div class="legend" id="legend"></div></div>
<div class="card"><h2 id="h-now"></h2><div class="tiles" id="tiles"></div><div class="aibox" id="aibox"></div><div class="contacts" id="contacts"></div></div></div>
<div class="card"><h2 id="h-alerts"></h2><div id="alerts"></div></div>
<div class="card"><h2 id="h-visitors"></h2><table id="visitors"></table></div>
<div class="card"><h2 id="h-events"></h2><table id="events"></table></div></main>
<footer>CS365 Sarab by InfoSec4TC FZE · <span id="foot"></span> · v__VERSION__ · <a href="https://cybersecurity365.net" rel="noopener">cybersecurity365.net</a></footer>
<script>
const T={en:{radar:"Threat radar",now:"Right now",alerts:"Alerts",visitors:"Visitors (last sessions)",events:"Latest events",ev:"Events",al:"Alerts",vis:"Contacts",ai:"Likely AI agents",iso:"Isolated",rot:"Mirage moves in",min:"min",off:"off",model:"Self-reported AI",none:"Nothing yet. Quiet is good.",
ip:"Source",level:"Level",aiL:"AI agent?",tools:"Tools",looking:"Looking for",count:"Events",last:"Last seen",time:"Time",door:"Door",what:"What",detail:"Detail",verdict:"AI analyst",
aion:"AI layer on",aioff:"AI layer off: rules only",aicalls:"AI calls this hour",nocontacts:"No contacts on the radar.",live:"Live",settings:"Settings",
lg:["critical (centre)","high","medium","low (edge)","likely AI agent","isolated"],
foot:"Fake doors only. Sarab misleads and isolates attackers on its own doors; patch your real systems.",isolated:"isolated",low:"low",medium:"medium",high:"high",critical:"critical",ai_agent:"AI agent",scanner:"scanner",human:"person",unclear:"unclear",btn:"العربية"},
ar:{radar:"رادار التهديدات",now:"الآن",alerts:"التنبيهات",visitors:"الزوار (آخر الجلسات)",events:"آخر الأحداث",ev:"الأحداث",al:"التنبيهات",vis:"الأهداف",ai:"وكلاء ذكاء اصطناعي محتملون",iso:"معزولون",rot:"يتغير السراب بعد",min:"دقيقة",off:"متوقف",model:"ذكاء اصطناعي أبلغ عن نفسه",none:"لا شيء حتى الآن. الهدوء جيد.",
ip:"المصدر",level:"المستوى",aiL:"وكيل ذكاء اصطناعي؟",tools:"الأدوات",looking:"يبحث عن",count:"الأحداث",last:"آخر ظهور",time:"الوقت",door:"الباب",what:"الحدث",detail:"التفاصيل",verdict:"المحلل الذكي",
aion:"طبقة الذكاء الاصطناعي تعمل",aioff:"طبقة الذكاء الاصطناعي متوقفة: القواعد فقط",aicalls:"طلبات الذكاء الاصطناعي هذه الساعة",nocontacts:"لا أهداف على الرادار.",live:"مباشر",settings:"الإعدادات",
lg:["حرج (المركز)","مرتفع","متوسط","منخفض (الحافة)","وكيل ذكاء اصطناعي محتمل","معزول"],
foot:"أبواب وهمية فقط. سراب يضلل المهاجمين ويعزلهم على أبوابه؛ رقّع أنظمتك الحقيقية.",isolated:"معزول",low:"منخفض",medium:"متوسط",high:"مرتفع",critical:"حرج",ai_agent:"وكيل ذكاء اصطناعي",scanner:"أداة فحص",human:"إنسان",unclear:"غير واضح",btn:"English"}};
const COL={low:"#7c8ba1",medium:"#e0a526",high:"#f0743a",critical:"#ff3b3b"},RING={critical:.2,high:.42,medium:.62,low:.82};
let lang="en";try{lang=localStorage.getItem("sarab-lang")||"en"}catch(e){}
let state=null,lastAlerts=-1,ripples=[];const $=id=>document.getElementById(id);
const still=!!(window.matchMedia&&window.matchMedia("(prefers-reduced-motion: reduce)").matches);
function el(tag,text,cls){const e=document.createElement(tag);if(text!==undefined&&text!==null)e.textContent=String(text);if(cls)e.className=cls;return e}
function row(cells,head){const tr=document.createElement("tr");for(const c of cells){const td=document.createElement(head?"th":"td");if(c instanceof Node)td.appendChild(c);else td.textContent=c==null?"":String(c);tr.appendChild(td)}return tr}
function pill(level){return el("span",T[lang][level]||level,"pill "+level)}
function ago(ts){return new Date(ts*1000).toLocaleTimeString()}
function hash(s){let h=2166136261;for(let i=0;i<s.length;i++){h^=s.charCodeAt(i);h=Math.imul(h,16777619)}return (h>>>0)/4294967296}
function isAI(s){return s.ai_likelihood==="high"||!!(s.ai_verdict&&s.ai_verdict.verdict==="ai_agent")}
function contacts(){if(!state)return[];return state.sessions.slice(0,60).map(s=>({s,a:hash(s.src_ip)*Math.PI*2,r:Math.min(.95,(RING[s.level]||.82)+(hash(s.src_ip+"r")-.5)*.1)}))}
const cv=$("radar"),cx=cv.getContext("2d");let sweep=-Math.PI/2,lastT=0;
function size(){const r=cv.getBoundingClientRect(),d=window.devicePixelRatio||1;cv.width=Math.max(240,Math.round(r.width*d));cv.height=Math.max(240,Math.round(r.height*d))}
function draw(t){const W=cv.width,H=cv.height,R=Math.min(W,H)/2-4,X=W/2,Y=H/2,d=window.devicePixelRatio||1;const dt=lastT?Math.min(.1,(t-lastT)/1000):0;lastT=t;
if(!still)sweep=(sweep+dt*Math.PI*2/4)%(Math.PI*2);
cx.clearRect(0,0,W,H);const g=cx.createRadialGradient(X,Y,0,X,Y,R);g.addColorStop(0,"#0d3f2c");g.addColorStop(1,"#03140e");cx.fillStyle=g;cx.beginPath();cx.arc(X,Y,R,0,Math.PI*2);cx.fill();
cx.strokeStyle="#1f6b4d";cx.lineWidth=d;for(const f of [.2,.42,.62,.82,1]){cx.beginPath();cx.arc(X,Y,R*f,0,Math.PI*2);cx.stroke()}
cx.beginPath();cx.moveTo(X-R,Y);cx.lineTo(X+R,Y);cx.moveTo(X,Y-R);cx.lineTo(X,Y+R);cx.stroke();
for(let i=0;i<72;i++){const a=i*Math.PI/36,l=i%6?.975:.94;cx.beginPath();cx.moveTo(X+Math.cos(a)*R*l,Y+Math.sin(a)*R*l);cx.lineTo(X+Math.cos(a)*R,Y+Math.sin(a)*R);cx.stroke()}
if(!still){for(let k=0;k<45;k++){const a0=sweep-k*.025;cx.fillStyle="rgba(51,255,153,"+(.2*(1-k/45))+")";cx.beginPath();cx.moveTo(X,Y);cx.arc(X,Y,R,a0-.026,a0);cx.closePath();cx.fill()}
cx.strokeStyle="#9dffcf";cx.lineWidth=2*d;cx.shadowColor="#33ff99";cx.shadowBlur=12*d;cx.beginPath();cx.moveTo(X,Y);cx.lineTo(X+Math.cos(sweep)*R,Y+Math.sin(sweep)*R);cx.stroke();cx.shadowBlur=0}
cx.font=(11*d)+"px system-ui,Tahoma,sans-serif";cx.textAlign="center";
for(const c of contacts()){const s=c.s,px=X+Math.cos(c.a)*R*c.r,py=Y+Math.sin(c.a)*R*c.r;const since=((sweep-c.a)%(Math.PI*2)+Math.PI*2)%(Math.PI*2);
const bright=still?1:Math.max(.3,1-since/(Math.PI*1.6));const col=COL[s.level]||COL.low,rad=(3+Math.min(6,Math.log2(1+s.events)))*d;
cx.globalAlpha=bright;cx.shadowColor=col;cx.shadowBlur=16*d*bright;cx.fillStyle=col;cx.beginPath();cx.arc(px,py,rad,0,Math.PI*2);cx.fill();cx.shadowBlur=0;
if(isAI(s)){const p=(Math.sin(t/250+c.a*5)+1)/2;cx.strokeStyle="#b98cff";cx.lineWidth=2*d;cx.beginPath();cx.arc(px,py,rad+4*d+p*5*d,0,Math.PI*2);cx.stroke();cx.fillStyle="#e2d1ff";cx.fillText("AI",px,py-rad-9*d)}
if(s.isolated){cx.strokeStyle="#ffffff";cx.lineWidth=1.5*d;const b=rad+3*d;cx.strokeRect(px-b,py-b,2*b,2*b)}
cx.fillStyle="#bfe9d5";cx.fillText(s.src_ip,px,py+rad+13*d);cx.globalAlpha=1}
ripples=ripples.filter(r=>t-r.t<1600);for(const r of ripples){const k=(t-r.t)/1600;cx.strokeStyle="rgba(255,59,59,"+(1-k)+")";cx.lineWidth=3*d;cx.beginPath();cx.arc(X,Y,R*k,0,Math.PI*2);cx.stroke()}
if(!still)requestAnimationFrame(draw)}
function render(){const t=T[lang];document.documentElement.lang=lang;document.documentElement.dir=lang==="ar"?"rtl":"ltr";$("lang").textContent=t.btn;
$("nav-live").textContent=t.live;$("nav-set").textContent=t.settings;$("nav-set").href="settings?lang="+lang;$("h-radar").textContent=t.radar;$("h-now").textContent=t.now;
$("h-alerts").textContent=t.alerts;$("h-visitors").textContent=t.visitors;$("h-events").textContent=t.events;$("foot").textContent=t.foot;
const lg=$("legend");lg.replaceChildren();[COL.critical,COL.high,COL.medium,COL.low,"#b98cff","#ffffff"].forEach((c,i)=>{const s=el("span");const dd=el("span",null,"dot");dd.style.background=c;s.appendChild(dd);s.appendChild(document.createTextNode(t.lg[i]));lg.appendChild(s)});
if(!state)return;$("sensor").textContent="· "+state.sensor;const tiles=$("tiles");tiles.replaceChildren();
const ai=state.sessions.filter(isAI).length;const m=state.mirage||{};const rot=m.enabled?Math.max(1,Math.ceil((m.seconds_left||0)/60))+" "+t.min:t.off;
for(const [label,value] of [[t.vis,state.sessions.length],[t.ai,ai],[t.al,state.totals.alerts||0],[t.iso,state.isolated||0],[t.ev,state.totals.events||0],[t.rot,rot]]){const c=el("div",null,"tile");c.appendChild(el("div",value,"num"));c.appendChild(el("div",label,"mut"));tiles.appendChild(c)}
const A=state.ai||{},box=$("aibox");box.replaceChildren();box.appendChild(el("span",A.ready?t.aion:t.aioff,"pill "+(A.ready?"okp":"offp")));
if(A.ready)box.appendChild(el("div",(A.model||"")+" · "+t.aicalls+": "+(A.calls_last_hour||0)+"/"+(A.max_calls_per_hour||0),"mut"));
const cl=$("contacts");cl.replaceChildren();if(!state.sessions.length)cl.appendChild(el("div",t.nocontacts,"mut"));
for(const s of state.sessions.slice(0,12)){const r=el("div",null,"contact");r.appendChild(el("span",s.src_ip));const right=el("span");right.appendChild(pill(s.level));if(isAI(s))right.appendChild(el("span","AI","pill aip"));if(s.isolated)right.appendChild(el("span",t.isolated,"pill critical"));r.appendChild(right);cl.appendChild(r)}
const alerts=$("alerts");alerts.replaceChildren();if(!state.alerts.length)alerts.appendChild(el("div",t.none,"mut"));
for(const a of state.alerts.slice(0,15)){const dv=el("div",null,"alert");dv.style.borderColor="var(--"+a.level+")";const top=el("div");top.appendChild(pill(a.level));top.appendChild(el("span"," "+a.src_ip+" · "+a.ts,"mut"));dv.appendChild(top);dv.appendChild(el("pre",a.text[lang]));alerts.appendChild(dv)}
const v=$("visitors");v.replaceChildren(row([t.ip,t.level,t.aiL,t.verdict,t.model,t.tools,t.looking,t.count,t.last],true));
for(const s of state.sessions.slice(0,40)){const fam=Object.keys(s.families).map(k=>(state.families[k]||{})[lang]||k).join("، ");const lv=el("span");lv.appendChild(pill(s.level));if(s.isolated)lv.appendChild(el("span"," "+t.isolated,"pill critical"));
const vd=s.ai_verdict&&s.ai_verdict.verdict?(t[s.ai_verdict.verdict]||s.ai_verdict.verdict)+" "+(s.ai_verdict.confidence||0)+"%":"";
v.appendChild(row([s.src_ip,lv,t[s.ai_likelihood]+" ("+s.ai_score+")",vd,s.agent_model,s.tools.join(", "),fam,s.events,ago(s.last_seen)]))}
const e=$("events");e.replaceChildren(row([t.time,t.ip,t.door,t.what,t.detail],true));
for(const x of state.events.slice(0,60)){const detail=x.path?(x.method||"")+" "+x.path:(x.command||x.client_version||x.username||(x.function_code!==undefined?"fc "+x.function_code:""));e.appendChild(row([x.ts.slice(11,19),x.src_ip,x.door+":"+x.dst_port,x.kind,detail]))}}
async function load(){try{const r=await fetch("api/state",{cache:"no-store"});state=await r.json();const n=state.totals.alerts||0;
if(lastAlerts>=0&&n>lastAlerts){ripples.push({t:performance.now()});const c=$("radarcard");c.classList.remove("alarm");void c.offsetWidth;c.classList.add("alarm")}lastAlerts=n;render();if(still)draw(performance.now())}catch(err){}}
$("lang").onclick=()=>{lang=lang==="en"?"ar":"en";try{localStorage.setItem("sarab-lang",lang)}catch(err){}render()};
window.addEventListener("resize",size);size();render();load();setInterval(load,3000);requestAnimationFrame(draw);
</script></body></html>""".replace("__STYLE__", STYLE).replace("__VERSION__", __version__)

CSP = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
CSP_SETTINGS = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

SETTINGS_STYLE = r"""
form{display:grid;gap:16px}fieldset{border:1px solid var(--line);border-radius:12px;padding:14px 16px;background:#061a13}
legend{color:var(--glow);padding:0 6px;font-weight:700}label{display:block;margin:12px 0 4px}small{display:block;color:var(--mut);font-size:12.5px;margin-top:3px}
input[type=text],input[type=password],input[type=number],select{width:100%;max-width:560px;background:#03100b;border:1px solid var(--line);color:var(--txt);border-radius:6px;padding:9px;font:inherit}
input:focus,select:focus{outline:2px solid var(--glow)}input[type=checkbox]{transform:scale(1.3);margin-inline-end:10px}.row{display:flex;align-items:center;margin:10px 0}.row label{margin:0}
.save{background:var(--glow);color:#04110d;border:0;font-weight:700;padding:11px 28px;border-radius:8px;cursor:pointer;font-size:16px}
.msg{padding:10px 14px;border-radius:8px;margin-bottom:10px}.msg.ok{background:#0f3d2a;border:1px solid var(--glow)}.msg.err{background:#3d0f0f;border:1px solid var(--critical)}
.secret{color:var(--glow)}
"""

LABELS = {
    "title": ("Settings", "الإعدادات"), "live": ("Live", "مباشر"), "other": ("العربية", "English"),
    "intro": ("Set up the tool before you use it. Changes apply at once and are kept on this server only.",
              "اضبط الأداة قبل استخدامها. تُطبَّق التغييرات فوراً وتُحفظ على هذا الخادم فقط."),
    "ai": ("AI layer", "طبقة الذكاء الاصطناعي"),
    "ai_help": ("With a key, an AI model analyses each attack, writes fake files that match what an AI attacker hunts for, and runs a fake shell. "
                "The model never decides who is isolated; the rules do. Without a key Sarab works with rules only.",
                "مع المفتاح، يحلل نموذج ذكاء اصطناعي كل هجوم، ويكتب ملفات وهمية على مقاس ما يبحث عنه المهاجم الآلي، ويشغّل سطر أوامر وهمياً. "
                "النموذج لا يقرر من يُعزل؛ القواعد هي التي تقرر. بدون مفتاح يعمل سراب بالقواعد فقط."),
    "ai_enabled": ("AI layer", "طبقة الذكاء الاصطناعي"),
    "auto": ("On when a key is saved", "تعمل عند حفظ مفتاح"), "yes": ("On", "تعمل"), "no": ("Off", "متوقفة"),
    "key": ("OpenRouter API key", "مفتاح OpenRouter"),
    "key_help": ("Paste it here. It stays on this server, is never shown again and never written to a log. Leave empty to keep the saved key.",
                 "الصقه هنا. يبقى على هذا الخادم، ولا يُعرض مرة أخرى ولا يُكتب في أي سجل. اتركه فارغاً للإبقاء على المفتاح المحفوظ."),
    "key_saved": ("A key is saved.", "يوجد مفتاح محفوظ."), "key_none": ("No key saved yet.", "لا يوجد مفتاح محفوظ بعد."),
    "tok_saved": ("A token is saved.", "يوجد رمز محفوظ."), "tok_none": ("No token saved yet.", "لا يوجد رمز محفوظ بعد."),
    "key_env": ("The key comes from the SARAB_AI_KEY environment variable, which wins over this field.",
                "المفتاح يأتي من متغير البيئة SARAB_AI_KEY، وله الأولوية على هذا الحقل."),
    "key_remove": ("Remove the saved key", "احذف المفتاح المحفوظ"),
    "model": ("Model", "النموذج"),
    "model_help": ("Any model your provider offers, for example openai/gpt-4o-mini.", "أي نموذج يقدمه المزود، مثل openai/gpt-4o-mini."),
    "analysis": ("AI analyst in every alert: verdict, what it wants, what to do", "المحلل الذكي في كل تنبيه: الحكم، ما يريده، ما يجب فعله"),
    "decoys": ("AI-written fake files for what the attacker hunts for", "ملفات وهمية يكتبها الذكاء الاصطناعي على مقاس ما يبحث عنه المهاجم"),
    "shell": ("AI fake shell after a stolen fake password is used", "سطر أوامر وهمي بالذكاء الاصطناعي بعد استخدام كلمة مرور وهمية مسروقة"),
    "calls": ("Most AI calls per hour (cost cap)", "الحد الأقصى لطلبات الذكاء الاصطناعي في الساعة (سقف التكلفة)"),
    "test": ("Test the AI now", "اختبر الذكاء الاصطناعي الآن"),
    "alerts": ("Alerts", "التنبيهات"),
    "tg_chat": ("Telegram chat ID", "معرّف محادثة تيليجرام"), "tg_token": ("Telegram bot token", "رمز بوت تيليجرام"),
    "tg_help": ("Leave empty to keep the saved token.", "اتركه فارغاً للإبقاء على الرمز المحفوظ."),
    "min_level": ("Send alerts from this level up", "أرسل التنبيهات من هذا المستوى فما فوق"),
    "style": ("Alert length", "طول التنبيه"), "short": ("Short (recommended)", "قصير (موصى به)"), "full": ("Full detail", "تفصيل كامل"),
    "webhook": ("Firewall or SIEM address (receives every alert as JSON)", "عنوان الجدار الناري أو نظام SIEM (يستقبل كل تنبيه بصيغة JSON)"),
    "webhook_help": ("For example https://siem.example.internal/sarab. Leave empty for none.", "مثل https://siem.example.internal/sarab. اتركه فارغاً لعدم الإرسال."),
    "response": ("Isolation and firewall", "العزل والجدار الناري"),
    "quarantine": ("Isolate attackers automatically", "اعزل المهاجمين تلقائياً"),
    "q_ai": ("Isolate likely AI agents early, from high level", "اعزل وكلاء الذكاء الاصطناعي المحتملين مبكراً، من المستوى المرتفع"),
    "q_min": ("Isolation time in minutes", "مدة العزل بالدقائق"),
    "trusted": ("Trusted addresses, never isolated or alerted on: your own IPs, firewall, scanner",
                "عناوين موثوقة لا تُعزل ولا يُنبَّه عليها: عناوينك، جدارك الناري، أداة الفحص"),
    "trusted_help": ("Comma separated, for example 203.0.113.10, 10.0.0.0/8", "مفصولة بفواصل، مثل 203.0.113.10, 10.0.0.0/8"),
    "fw": ("Block list file for your firewall", "ملف قائمة الحظر لجدارك الناري"),
    "fw_help": ("Firewalls, Wazuh or the optional nftables units read this file. Isolation closes the fake doors only, never your real services.",
                "تقرأ الجدران النارية أو Wazuh أو وحدات nftables الاختيارية هذا الملف. العزل يغلق الأبواب الوهمية فقط، ولا يمس خدماتك الحقيقية."),
    "save": ("Save settings", "احفظ الإعدادات"),
    "saved": ("Saved. The new settings are in use now.", "تم الحفظ. الإعدادات الجديدة مستخدمة الآن."),
    "not_saved": ("Not saved. Please check: ", "لم يُحفظ. راجع: "),
    "bad_token": ("This form has expired. Open Settings again and repeat the change.", "انتهت صلاحية هذا النموذج. افتح الإعدادات من جديد وكرر التغيير."),
    "ai_ok": ("The AI answered. Model: ", "أجاب الذكاء الاصطناعي. النموذج: "),
    "ai_fail": ("The AI did not answer: ", "لم يُجب الذكاء الاصطناعي: "),
    "low": ("low", "منخفض"), "medium": ("medium", "متوسط"), "high": ("high", "مرتفع"), "critical": ("critical", "حرج"),
}


def _l(key: str, lang: str) -> str:
    pair = LABELS[key]
    return pair[1] if lang == "ar" else pair[0]


def write_secret(path: str, value: str) -> None:
    """Write a file readable by the service user only, atomically."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(value if value.endswith("\n") else value + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def local_host(host: str) -> bool:
    """True when the Host header names this machine (any port). Stops DNS rebinding."""
    host = host.strip().lower()
    if host.startswith("["):
        name = host.split("]", 1)[0] + "]"
    else:
        name = host.split(":", 1)[0]
    return name in LOCAL_HOSTS


class Dashboard:
    def __init__(self, engine: Engine):
        self.engine = engine
        self.csrf = secrets.token_urlsafe(32)

    async def handle(self, reader, writer, ip, port) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
        except Exception:
            return
        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        method = parts[0]
        path, _, query = (parts[1] if len(parts) >= 2 else "/").partition("?")
        headers = {}
        for line in lines[1:]:
            name, sep, value = line.partition(":")
            if sep:
                headers[name.strip().lower()] = value.strip()
        lang = "ar" if "lang=ar" in query else "en"
        csp = CSP
        if not local_host(headers.get("host", "")):
            status, ctype, body = "421 Misdirected Request", "text/plain", b"Open the dashboard at 127.0.0.1 or localhost."
        elif method == "GET" and path == "/":
            status, ctype, body = "200 OK", "text/html; charset=utf-8", PAGE.encode("utf-8")
        elif method == "GET" and path == "/api/state":
            status, ctype = "200 OK", "application/json; charset=utf-8"
            state = self.engine.snapshot()
            state["ai"] = self.engine.ai.status()
            body = json.dumps(state, ensure_ascii=False).encode("utf-8")
        elif method == "GET" and path == "/settings":
            status, ctype, csp = "200 OK", "text/html; charset=utf-8", CSP_SETTINGS
            body = self.settings_page(lang).encode("utf-8")
        elif method == "POST" and path in ("/settings", "/settings/test"):
            form = await self._form(reader, headers)
            if form is not None and form.get("lang") == "ar":
                lang = "ar"
            if form is None or not self._same_origin(headers) or not hmac.compare_digest(form.get("csrf", "").encode(), self.csrf.encode()):
                message = ("err", _l("bad_token", lang))
            elif path == "/settings/test":
                message = await self.test_ai(lang)
            else:
                message = self.save(form, lang)
            status, ctype, csp = "200 OK", "text/html; charset=utf-8", CSP_SETTINGS
            body = self.settings_page(lang, message).encode("utf-8")
        elif method not in ("GET", "POST"):
            status, ctype, body = "405 Method Not Allowed", "text/plain", b"GET or POST only"
        else:
            status, ctype, body = "404 Not Found", "text/plain", b"not found"
        out = (
            f"HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\nCache-Control: no-store\r\n"
            f"X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\n"
            f"Content-Security-Policy: {csp}\r\nConnection: close\r\n\r\n"
        )
        writer.write(out.encode("latin-1") + body)
        try:
            await asyncio.wait_for(writer.drain(), 10)
        except Exception:
            pass

    @staticmethod
    def _same_origin(headers: dict) -> bool:
        origin = headers.get("origin", "")
        if not origin:
            return True   # no Origin (curl, old browsers): the form token still protects
        return origin.lower() == "http://" + headers.get("host", "").lower()

    @staticmethod
    async def _form(reader, headers: dict):
        try:
            length = int(headers.get("content-length", "0") or 0)
        except ValueError:
            return None
        if not 0 < length <= MAX_FORM or "application/x-www-form-urlencoded" not in headers.get("content-type", ""):
            return None
        try:
            raw = await asyncio.wait_for(reader.readexactly(length), 10)
        except Exception:
            return None
        return dict(parse_qsl(raw.decode("utf-8", "replace"), keep_blank_values=True))

    # ------------------------------------------------------------------ settings page
    def settings_page(self, lang: str, message=None) -> str:
        cfg, ai = self.engine.cfg, self.engine.ai
        e = html.escape
        L = lambda key: e(_l(key, lang))

        def sel(name, value, options):
            opts = "".join(f'<option value="{o}"{" selected" if o == value else ""}>{L(o)}</option>' for o in options)
            return f'<select id="{name}" name="{name}">{opts}</select>'

        def chk(name, on, label):
            return (f'<div class="row"><input type="hidden" name="{name}" value="no">'
                    f'<input type="checkbox" id="{name}" name="{name}" value="yes"{" checked" if on else ""}>'
                    f'<label for="{name}">{L(label)}</label></div>')

        env_key = bool(os.environ.get(KEY_ENV, "").strip())
        key_state = L("key_env") if env_key else (L("key_saved") if ai.key() else L("key_none"))
        tg_state = L("tok_saved") if cfg.telegram_bot_token else L("tok_none")
        trusted = ", ".join(str(n) for n in cfg.ignore_nets)
        msg = f'<div class="msg {message[0]}">{e(message[1])}</div>' if message else ""
        other = "en" if lang == "ar" else "ar"
        hidden = f'<input type="hidden" name="csrf" value="{e(self.csrf)}"><input type="hidden" name="lang" value="{lang}">'
        return f"""<!doctype html><html lang="{lang}" dir="{'rtl' if lang == 'ar' else 'ltr'}"><head><meta charset="utf-8">
<title>{L('title')} · CS365 Sarab</title><meta name="viewport" content="width=device-width,initial-scale=1"><style>{STYLE}{SETTINGS_STYLE}</style></head>
<body><header><h1>CS365 <b>Sarab</b> <span class="mut">· {e(cfg.name)}</span></h1>
<nav><a href="./">{L('live')}</a><a href="settings?lang={lang}" class="on">{L('title')}</a><a href="settings?lang={other}">{L('other')}</a></nav></header>
<main><div class="card"><h2>{L('title')}</h2><p class="mut">{L('intro')}</p>{msg}
<form method="post" action="settings" autocomplete="off">{hidden}
<fieldset><legend>{L('ai')}</legend><small>{L('ai_help')}</small>
<label for="ai_enabled">{L('ai_enabled')}</label>{sel('ai_enabled', cfg.ai_enabled, ('auto', 'yes', 'no'))}
<label for="ai_key">{L('key')}</label><input type="password" id="ai_key" name="ai_key" autocomplete="new-password" spellcheck="false">
<small>{L('key_help')} <span class="secret">{key_state}</span></small>
<div class="row"><input type="checkbox" id="ai_key_remove" name="ai_key_remove" value="yes"><label for="ai_key_remove">{L('key_remove')}</label></div>
<label for="ai_model">{L('model')}</label><input type="text" id="ai_model" name="ai_model" value="{e(cfg.ai_model)}" spellcheck="false"><small>{L('model_help')}</small>
{chk('ai_analysis', cfg.ai_analysis, 'analysis')}{chk('ai_decoys', cfg.ai_decoys, 'decoys')}{chk('ai_shell', cfg.ai_shell, 'shell')}
<label for="ai_calls">{L('calls')}</label><input type="number" id="ai_calls" name="ai_max_calls_per_hour" min="0" max="5000" value="{cfg.ai_max_calls_per_hour}">
</fieldset>
<fieldset><legend>{L('alerts')}</legend>
<label for="tg_chat">{L('tg_chat')}</label><input type="text" id="tg_chat" name="telegram_chat_id" value="{e(cfg.telegram_chat_id)}" spellcheck="false">
<label for="tg_token">{L('tg_token')}</label><input type="password" id="tg_token" name="telegram_bot_token" autocomplete="new-password" spellcheck="false">
<small>{L('tg_help')} <span class="secret">{tg_state}</span></small>
<label for="min_level">{L('min_level')}</label>{sel('min_level', cfg.min_level, config_mod.LEVELS)}
<label for="style">{L('style')}</label>{sel('style', cfg.alert_style, ('short', 'full'))}
<label for="webhook">{L('webhook')}</label><input type="text" id="webhook" name="webhook_url" value="{e(cfg.webhook_url)}" spellcheck="false"><small>{L('webhook_help')}</small>
</fieldset>
<fieldset><legend>{L('response')}</legend>
{chk('quarantine', cfg.quarantine, 'quarantine')}{chk('quarantine_on_ai', cfg.quarantine_on_ai, 'q_ai')}
<label for="qmin">{L('q_min')}</label><input type="number" id="qmin" name="quarantine_minutes" min="1" max="10080" value="{cfg.quarantine_minutes}">
<label for="trusted">{L('trusted')}</label><input type="text" id="trusted" name="ignore_ips" value="{e(trusted)}" spellcheck="false"><small>{L('trusted_help')}</small>
<label for="fw">{L('fw')}</label><input type="text" id="fw" value="{e(cfg.blocklist_path)}" readonly><small>{L('fw_help')}</small>
</fieldset>
<div><button class="save" type="submit">{L('save')}</button></div></form>
<form method="post" action="settings/test" style="margin-top:14px">{hidden}<button type="submit" class="btn">{L('test')}</button></form>
</div></main><footer>CS365 Sarab by InfoSec4TC FZE · v{e(__version__)}</footer></body></html>"""

    # ------------------------------------------------------------------ save
    def save(self, form: dict, lang: str):
        cfg, ai = self.engine.cfg, self.engine.ai
        errors, hot = [], {}
        overlay = {"ai": {}, "alerts": {}, "response": {}, "trust": {}}
        yes = lambda name: form.get(name) == "yes"

        enabled = form.get("ai_enabled", cfg.ai_enabled)
        if enabled in ("auto", "yes", "no"):
            overlay["ai"]["enabled"], hot["ai_enabled"] = enabled, enabled
        model = form.get("ai_model", "").strip()
        if model:
            if re.fullmatch(r"[A-Za-z0-9._:/@-]{1,120}", model):
                overlay["ai"]["model"], hot["ai_model"] = model, model
            else:
                errors.append("model")
        for name in ("analysis", "decoys", "shell"):
            on = yes("ai_" + name)
            overlay["ai"][name], hot["ai_" + name] = "yes" if on else "no", on
        try:
            calls = max(0, min(5000, int(form.get("ai_max_calls_per_hour", cfg.ai_max_calls_per_hour))))
            overlay["ai"]["max_calls_per_hour"], hot["ai_max_calls_per_hour"] = str(calls), calls
        except ValueError:
            errors.append("AI calls per hour")

        chat = form.get("telegram_chat_id", "").strip()
        if chat and not re.fullmatch(r"-?\d{1,20}|@[A-Za-z0-9_]{4,64}", chat):
            errors.append("Telegram chat ID")
        else:
            overlay["alerts"]["telegram_chat_id"], hot["telegram_chat_id"] = chat, chat
        token = form.get("telegram_bot_token", "").strip()
        if token:
            if re.fullmatch(r"\d{5,15}:[A-Za-z0-9_-]{20,80}", token):
                overlay["alerts"]["telegram_bot_token"], hot["telegram_bot_token"] = token, token
            else:
                errors.append("Telegram bot token")
        if form.get("min_level") in config_mod.LEVELS:
            overlay["alerts"]["min_level"], hot["min_level"] = form["min_level"], form["min_level"]
        if form.get("style") in ("short", "full"):
            overlay["alerts"]["style"], hot["alert_style"] = form["style"], form["style"]
        hook = form.get("webhook_url", "").strip()
        if hook and not re.fullmatch(r"https?://[^\s\"'<>\\]{3,300}", hook):
            errors.append("firewall or SIEM address")
        else:
            overlay["alerts"]["webhook_url"], hot["webhook_url"] = hook, hook

        overlay["response"]["quarantine"], hot["quarantine"] = ("yes" if yes("quarantine") else "no"), yes("quarantine")
        overlay["response"]["quarantine_on_ai"], hot["quarantine_on_ai"] = ("yes" if yes("quarantine_on_ai") else "no"), yes("quarantine_on_ai")
        try:
            minutes = max(1, min(10080, int(form.get("quarantine_minutes", cfg.quarantine_minutes))))
            overlay["response"]["quarantine_minutes"], hot["quarantine_minutes"] = str(minutes), minutes
        except ValueError:
            errors.append("isolation time")
        nets = []
        for item in form.get("ignore_ips", "").replace(";", ",").split(","):
            if item.strip():
                try:
                    nets.append(ipaddress.ip_network(item.strip(), strict=False))
                except ValueError:
                    errors.append("trusted address " + item.strip()[:40])
        overlay["trust"]["ignore_ips"], hot["ignore_nets"] = ", ".join(str(n) for n in nets), nets

        new_key = form.get("ai_key", "").strip()
        if new_key and not _KEY_OK.match(new_key):
            errors.append("API key")
        if errors:
            return ("err", _l("not_saved", lang) + ", ".join(errors))

        try:
            config_mod.write_overlay(cfg.settings_path, overlay)
            if form.get("ai_key_remove") == "yes":
                if os.path.isfile(cfg.ai_key_path):
                    os.remove(cfg.ai_key_path)
            elif new_key:
                write_secret(cfg.ai_key_path, new_key)
        except OSError as exc:
            return ("err", _l("not_saved", lang) + type(exc).__name__)
        for name, value in hot.items():
            setattr(cfg, name, value)
        ai._key = ("", 0.0, None)
        print("sarab: settings changed from the dashboard", flush=True)
        return ("ok", _l("saved", lang))

    async def test_ai(self, lang: str):
        ai = self.engine.ai
        if not ai.key():
            return ("err", _l("key_none", lang))
        loop = asyncio.get_running_loop()
        try:
            text = await asyncio.wait_for(
                loop.run_in_executor(ai.pool, ai.chat, "You are a connectivity check. Reply with the single word OK.", "Say OK.", "_test", 5),
                self.engine.cfg.ai_timeout + 3)
        except Exception as exc:
            text, ai.last_error = None, type(exc).__name__
        if text:
            return ("ok", _l("ai_ok", lang) + self.engine.cfg.ai_model)
        return ("err", _l("ai_fail", lang) + (ai.last_error or "no answer"))
