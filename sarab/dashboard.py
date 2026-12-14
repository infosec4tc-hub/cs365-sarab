# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""A small local dashboard (127.0.0.1 by default). English and Arabic.

Two pages:

* **Live** (`/`): a radar that sweeps the fake doors and shows every visitor as a contact, closer to the centre
  the more dangerous it is, with likely AI agents marked; then the alerts, visitors and events.
* **Settings** (`/settings`): configure the tool before use, without editing files: alerts (Telegram, webhook),
  isolation, trusted addresses, the sign-out time and the dashboard password.

Everything shown on the Live page comes from attackers, so it is built with textContent and canvas text only,
under a strict Content-Security-Policy. The Settings page is rendered on the server with every value escaped.

The settings form is protected even though the dashboard only listens on 127.0.0.1: a per-run secret token in
the form, a Host check on every route (stops DNS rebinding), an Origin check and a body size cap. The Telegram bot
token is write-only: the page says whether one is saved, never what it is, and it is never logged. Settings go to
<data_dir>/settings.conf, readable by the service user only, and take effect at once. Reach the dashboard with an SSH tunnel: see docs/install-ubuntu.md.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import secrets
import time
from urllib.parse import parse_qsl

from . import __version__, auth, config as config_mod
from .engine import Engine

MAX_FORM = 16 * 1024
LOCAL_HOSTS = ("127.0.0.1", "localhost", "[::1]")
FORM_TOKEN_SECONDS = 2 * 3600     # a form token without a session (sign-in page, no-login mode) lasts this long

STYLE = r"""
@font-face{font-family:"Inter";font-weight:400;font-display:swap;src:url(/fonts/inter-latin-400-normal.woff2) format("woff2")}
@font-face{font-family:"Inter";font-weight:600;font-display:swap;src:url(/fonts/inter-latin-600-normal.woff2) format("woff2")}
@font-face{font-family:"Inter";font-weight:700;font-display:swap;src:url(/fonts/inter-latin-700-normal.woff2) format("woff2")}
@font-face{font-family:"JetBrains Mono";font-weight:400;font-display:swap;src:url(/fonts/jetbrains-mono-latin-400-normal.woff2) format("woff2")}
@font-face{font-family:"JetBrains Mono";font-weight:600;font-display:swap;src:url(/fonts/jetbrains-mono-latin-600-normal.woff2) format("woff2")}
@font-face{font-family:"IBM Plex Sans Arabic";font-weight:400;font-display:swap;src:url(/fonts/ibm-plex-sans-arabic-arabic-400-normal.woff2) format("woff2")}
@font-face{font-family:"IBM Plex Sans Arabic";font-weight:600;font-display:swap;src:url(/fonts/ibm-plex-sans-arabic-arabic-600-normal.woff2) format("woff2")}
:root{--sans:"Inter","IBM Plex Sans Arabic",system-ui,"Segoe UI",Arial,sans-serif;--mono:"JetBrains Mono",ui-monospace,Menlo,Consolas,monospace;--bg:#04110d;--panel:#071d16;--line:#12402f;--txt:#d8f5e7;--mut:#7fae98;--glow:#33ff99;--teal:#2dd4bf;
--low:#7c8ba1;--medium:#e0a526;--high:#f0743a;--critical:#ff3b3b;--ai:#b98cff}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 50% -20%,#0b2e22,var(--bg) 60%) fixed;color:var(--txt);
font:17.5px/1.55 var(--sans);min-height:100vh;-webkit-font-smoothing:antialiased;font-feature-settings:"cv11","ss01"}
header{display:flex;flex-wrap:wrap;gap:10px;justify-content:space-between;align-items:center;padding:12px 20px;border-bottom:1px solid var(--line);background:#03100bcc}
h1{font-size:22px;margin:0;font-weight:700;letter-spacing:-.2px}h1 a{color:inherit;text-decoration:none}h1 b{color:var(--glow);text-shadow:0 0 10px #33ff9988}
h2{font-size:14.5px;font-weight:600;color:var(--mut);margin:0 0 12px;text-transform:uppercase;letter-spacing:1.2px}
nav{display:flex;gap:8px;align-items:center}nav a,button,.btn{background:none;border:1px solid var(--line);color:var(--txt);border-radius:6px;padding:6px 12px;cursor:pointer;text-decoration:none;font:inherit}
nav a.on{border-color:var(--glow);color:var(--glow);background:#0b2e22}nav a{font-weight:600}
main{padding:16px 20px;display:grid;gap:16px;max-width:1320px;margin:auto}
.card{background:linear-gradient(180deg,#082319,#061a13);border:1px solid var(--line);border-radius:12px;padding:14px;overflow-x:auto}
.mut{color:var(--mut);font-size:15px}
.pill{display:inline-block;border-radius:99px;padding:1px 10px;font-size:13.5px;font-weight:600;color:#04110d}
.low{background:var(--low)}.medium{background:var(--medium)}.high{background:var(--high)}.critical{background:var(--critical);color:#fff}.aip{background:var(--ai);color:#120624}
.okp{background:var(--glow)}.offp{background:#334a40;color:var(--txt)}
footer{padding:16px 20px;color:var(--mut);font-size:14.5px;text-align:center}a{color:var(--teal)}
"""

PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>CS365 Sarab</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><style>__STYLE__
.top{display:grid;grid-template-columns:minmax(260px,.95fr) minmax(0,1.7fr) minmax(250px,.9fr);gap:16px;align-items:start}@media(max-width:1200px){.top{grid-template-columns:minmax(0,1.6fr) minmax(260px,1fr)}.notes{grid-column:1/-1;order:3}}@media(max-width:900px){.top{grid-template-columns:1fr}}
.notes{min-height:560px;border-color:#2b8a5e;box-shadow:0 0 18px #33ff9922}.notes h2::before{content:"";display:inline-block;width:8px;height:8px;border-radius:50%;background:#33ff99;box-shadow:0 0 8px #33ff99;margin-inline-end:8px;animation:blink 1.6s infinite}@keyframes blink{50%{opacity:.25}}.notes .list{max-height:760px;overflow:auto}.empty{border:1px dashed #2b8a5e;border-radius:8px;padding:18px 12px;line-height:1.6;color:#a9e9c8;background:#06180f}.empty b{display:block;color:#e6fff2;margin-bottom:6px}.testp{background:#3a2f00;color:#ffd84d;border:1px solid #ffd84d}.note{border:1px solid var(--line);border-inline-start:4px solid var(--line);border-radius:8px;padding:8px 10px;margin-bottom:10px;cursor:pointer;background:#06180f}
.note:hover{border-color:var(--glow)}.note.fresh{animation:fresh 2.4s ease-out 1}@keyframes fresh{0%{box-shadow:0 0 0 0 #33ff99cc;background:#0d3a26}100%{box-shadow:0 0 0 14px #33ff9900}}
.note .head{display:flex;justify-content:space-between;gap:6px;align-items:center;font-size:15px}.note pre{font-size:15px;line-height:1.5;max-height:260px;overflow:auto}.note.on{border-color:#fff}
.radarbox{position:relative;aspect-ratio:1/1;max-height:680px;margin:auto;width:100%;max-width:680px}canvas{width:100%;height:100%;display:block;border-radius:50%;box-shadow:0 0 38px #33ff9955,inset 0 0 30px #33ff9933}
canvas.hand{cursor:pointer}.track{margin-top:12px;border:1px solid var(--glow);border-radius:10px;padding:12px;box-shadow:0 0 18px #33ff9933}.track[hidden]{display:none}
.track h3{margin:0 0 8px;color:var(--glow);font-size:16px;font-variant-numeric:tabular-nums}.track dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 14px;margin:0;font-size:14px}
.track dt{color:var(--mut)}.track dd{margin:0;word-break:break-word}.track button{float:inline-end;background:none;border:1px solid var(--line);color:var(--txt);border-radius:6px;cursor:pointer}
.hint{font-size:12px;color:var(--mut);text-align:center;margin-top:6px}
.radarcard.alarm{animation:alarm 1.2s ease-out 2}@keyframes alarm{0%{box-shadow:0 0 0 0 #ff3b3baa}100%{box-shadow:0 0 0 22px #ff3b3b00}}
.legend{display:flex;flex-wrap:wrap;gap:12px;justify-content:center;margin-top:10px}.legend span{font-size:12px;color:var(--mut)}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-inline-end:5px;vertical-align:middle}
.tiles{display:grid;grid-template-columns:repeat(2,1fr);gap:10px}.tile{border:1px solid var(--line);border-radius:10px;padding:10px}
.num{font-family:var(--mono);font-size:32px;font-weight:600;color:var(--glow);font-variant-numeric:tabular-nums;letter-spacing:-.5px}
.contacts{margin-top:12px;max-height:320px;overflow:auto}.contact{display:flex;justify-content:space-between;gap:8px;padding:6px 0;border-bottom:1px solid var(--line);font-size:14px}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:start;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--mut);font-weight:500}
pre{white-space:pre-wrap;margin:6px 0 0;font-family:inherit;font-size:15.5px;line-height:1.6;color:var(--txt)}.alert{border-inline-start:4px solid var(--line);padding:4px 12px;margin-bottom:12px}
.underattack{animation:atkpulse 1.1s ease-in-out infinite}@keyframes atkpulse{0%,100%{box-shadow:0 0 0 1px #ff2a2a,0 0 18px rgba(255,42,42,.35)}50%{box-shadow:0 0 0 2px #ff2a2a,0 0 38px rgba(255,42,42,.75)}}@media (prefers-reduced-motion:reduce){.underattack{animation:none;box-shadow:0 0 0 2px #ff2a2a}}
.aibox{margin-top:12px;padding:10px;border:1px dashed var(--line);border-radius:10px;font-size:14px}
.side{display:grid;gap:16px}.trap{border-color:#1f9fb3;box-shadow:0 0 18px #22d3ee22}.trap h2{color:#7fe3f2}.trap .sum{font-size:14px;color:var(--mut);margin-bottom:8px}.trap .sum b{font-family:var(--mono);color:#e6fff2}
.trapl{max-height:520px;overflow:auto}.tr{border:1px solid var(--line);border-inline-start:4px solid var(--line);border-radius:8px;padding:8px 10px;margin-bottom:9px;background:#05170f;cursor:pointer}
.tr .r1{display:flex;justify-content:space-between;gap:6px;align-items:center}.tr .ip{font-family:var(--mono);font-weight:600;font-size:15px}
.tr .clock{font-family:var(--mono);font-size:24px;font-weight:600;color:#e6fff2;font-variant-numeric:tabular-nums;letter-spacing:-.3px}.tr .clock.live{color:#7dffb0;text-shadow:0 0 8px #33ff9966}
.tr .r2{font-size:13.5px;color:#a9d8c2;margin-top:3px;line-height:1.45}.tr .r2 b{color:#e6fff2;font-weight:600}
.cb{display:inline-block;border-radius:99px;padding:1px 9px;font-size:12.5px;font-weight:700;margin-inline-start:4px}
.cb-critical{background:#ff3b3b;color:#fff}.cb-high{background:#ff7a2f;color:#1a0700}.cb-medium{background:#22d3ee;color:#022027}.cb-low{background:#6b8f7e;color:#04110d}.cb-ai{background:#b98cff;color:#120624}.cb-iso{background:#fff;color:#04110d}
</style></head><body><header><h1><a href="/">CS365 <b>Sarab</b></a> <span class="mut" id="sensor"></span></h1>
<nav><a href="/" class="on" id="nav-live"></a><a href="/settings" id="nav-set"></a>__SIGNOUT__<button id="lang">العربية</button></nav></header>
<main><div class="top"><div class="card notes"><h2 id="h-alerts"></h2><div class="list" id="alerts"></div></div><div class="card radarcard" id="radarcard"><h2 id="h-radar"></h2><div class="radarbox"><canvas id="radar"></canvas></div>
<div class="hint" id="hint"></div><div class="legend" id="legend"></div><div class="track" id="track" hidden></div></div>
<div class="side"><div class="card trap"><h2 id="h-trap"></h2><div class="sum" id="trapsum"></div><div class="trapl" id="trap"></div></div>
<div class="card"><h2 id="h-now"></h2><div class="tiles" id="tiles"></div><div class="aibox" id="aibox"></div><div class="contacts" id="contacts"></div></div></div></div>
<div class="card"><h2 id="h-visitors"></h2><table id="visitors"></table></div>
<div class="card"><h2 id="h-events"></h2><table id="events"></table></div></main>
<footer>CS365 Sarab by InfoSec4TC FZE · <span id="foot"></span> · v__VERSION__ · <a href="https://cybersecurity365.net" rel="noopener">cybersecurity365.net</a></footer>
<script>
const T={en:{radar:"Threat radar",now:"Right now",alerts:"Notifications",visitors:"Visitors (last sessions)",events:"Latest events",ev:"Events",al:"Alerts",vis:"Contacts",ai:"Likely AI agents",iso:"Isolated",rot:"Mirage moves in",min:"min",off:"off",model:"Self-reported AI",none:"No alerts yet",noneD:"When an attacker hits a fake door, its alert appears here with what to do, the same message as on Telegram. Click an alert to find the attacker on the radar.",test:"TEST",
ip:"Source",level:"Level",aiL:"AI agent?",tools:"Tools",looking:"Looking for",count:"Events",last:"Last seen",time:"Time",door:"Door",what:"What",detail:"Detail",
edition:"Community Edition",nocontacts:"No contacts on the radar.",live:"Dashboard",settings:"Settings",
lg:["critical (centre)","high","medium","low (edge)","likely AI agent","isolated"],hint:"Each attacker is a target on the radar. Click one for its full track.",close:"Close",
tries:"tries",first:"First seen",doorsL:"Doors hit",score:"Threat score",signals:"Signals",tk:"Target",isoL:"Isolated",yes:"yes",no:"no",aiS:"AI agent score",
trap:"In the fake doors now",trapNone:"Nobody is in the fake doors right now. When an attacker or AI agent touches one, it shows here with a live timer.",onDoor:"on",since:"since",led:"led to",isoAt:"isolated at",wasted:"Time wasted by attackers",inDoors:"in the fake doors",left:"left",agent:"AI agent",
foot:"Fake doors only. Sarab misleads and isolates attackers on its own doors; patch your real systems.",isolated:"isolated",low:"low",medium:"medium",high:"high",critical:"critical",ai_agent:"AI agent",scanner:"scanner",human:"person",unclear:"unclear",btn:"العربية",atk:"UNDER ATTACK"},
ar:{radar:"رادار التهديدات",now:"الآن",alerts:"الإشعارات",visitors:"الزوار (آخر الجلسات)",events:"آخر الأحداث",ev:"الأحداث",al:"التنبيهات",vis:"الأهداف",ai:"وكلاء ذكاء اصطناعي محتملون",iso:"معزولون",rot:"يتغير السراب بعد",min:"دقيقة",off:"متوقف",model:"ذكاء اصطناعي أبلغ عن نفسه",none:"لا تنبيهات حتى الآن",noneD:"عندما يطرق مهاجم بابًا وهميًا، يظهر تنبيهه هنا مع الإجراء المطلوب، وهي نفس رسالة تيليجرام. اضغط على التنبيه لتجد المهاجم على الرادار.",test:"تجربة",
ip:"المصدر",level:"المستوى",aiL:"وكيل ذكاء اصطناعي؟",tools:"الأدوات",looking:"يبحث عن",count:"الأحداث",last:"آخر ظهور",time:"الوقت",door:"الباب",what:"الحدث",detail:"التفاصيل",
edition:"النسخة المجتمعية",nocontacts:"لا أهداف على الرادار.",live:"لوحة المراقبة",settings:"الإعدادات",
lg:["حرج (المركز)","مرتفع","متوسط","منخفض (الحافة)","وكيل ذكاء اصطناعي محتمل","معزول"],hint:"كل مهاجم هدف على الرادار. اضغط عليه لعرض مساره الكامل.",close:"إغلاق",
tries:"محاولات",first:"أول ظهور",doorsL:"الأبواب المستهدفة",score:"درجة التهديد",signals:"المؤشرات",tk:"الهدف",isoL:"معزول",yes:"نعم",no:"لا",aiS:"درجة الوكيل الذكي",
trap:"داخل الأبواب الوهمية الآن",trapNone:"لا أحد داخل الأبواب الوهمية الآن. عندما يلمس مهاجم أو وكيل ذكاء اصطناعي أحدها، يظهر هنا مع عدّاد مباشر.",onDoor:"على",since:"منذ",led:"وُجّه إلى",isoAt:"عُزل الساعة",wasted:"الوقت الذي أضاعه المهاجمون",inDoors:"داخل الأبواب الوهمية",left:"غادر",agent:"وكيل ذكاء اصطناعي",
foot:"أبواب وهمية فقط. سراب يضلل المهاجمين ويعزلهم على أبوابه؛ رقّع أنظمتك الحقيقية.",isolated:"معزول",low:"منخفض",medium:"متوسط",high:"مرتفع",critical:"حرج",ai_agent:"وكيل ذكاء اصطناعي",scanner:"أداة فحص",human:"إنسان",unclear:"غير واضح",btn:"English",atk:"تحت الهجوم"}};
const COL={low:"#7c8ba1",medium:"#e0a526",high:"#f0743a",critical:"#ff3b3b"},RING={critical:.2,high:.42,medium:.62,low:.82};
let lang="en";try{lang=localStorage.getItem("sarab-lang")||"en"}catch(e){}
let state=null,lastAlerts=-1,ripples=[],hits=[],picked=null,seenNotes=null;const trails={};const $=id=>document.getElementById(id);const isTest=ip=>/^127\./.test(ip||"");
const still=!!(window.matchMedia&&window.matchMedia("(prefers-reduced-motion: reduce)").matches);
function el(tag,text,cls){const e=document.createElement(tag);if(text!==undefined&&text!==null)e.textContent=String(text);if(cls)e.className=cls;return e}
function row(cells,head){const tr=document.createElement("tr");for(const c of cells){const td=document.createElement(head?"th":"td");if(c instanceof Node)td.appendChild(c);else td.textContent=c==null?"":String(c);tr.appendChild(td)}return tr}
function pill(level){return el("span",T[lang][level]||level,"pill "+level)}
function ago(ts){return new Date(ts*1000).toLocaleTimeString()}
function hash(s){let h=2166136261;for(let i=0;i<s.length;i++){h^=s.charCodeAt(i);h=Math.imul(h,16777619)}return (h>>>0)/4294967296}
function isAI(s){return s.ai_likelihood==="high"}
function contacts(){if(!state)return[];return state.sessions.slice(0,60).map(s=>({s,a:hash(s.src_ip)*Math.PI*2,r:Math.min(.95,(RING[s.level]||.82)+(hash(s.src_ip+"r")-.5)*.1)}))}
const ATTACK_RED="#ff2a2a",ATTACK_DIM="#c0392b",ATTACK_SECONDS=600;
const cv=$("radar"),cx=cv.getContext("2d");let sweep=-Math.PI/2,lastT=0;
function size(){const r=cv.getBoundingClientRect(),d=window.devicePixelRatio||1;cv.width=Math.max(240,Math.round(r.width*d));cv.height=Math.max(240,Math.round(r.height*d))}
function hhmm(ts){return new Date(ts*1000).toLocaleTimeString([], {hour:"2-digit",minute:"2-digit"})}
function verdictText(s){const t=T[lang];return isAI(s)?"AI "+s.ai_score:(t[s.ai_likelihood]||s.ai_likelihood)+" AI"}
function target(px,py,rad,col,ang,d){cx.save();cx.translate(px,py);cx.rotate(ang+Math.PI);cx.fillStyle=col;cx.beginPath();
cx.moveTo(rad*1.6,0);cx.lineTo(-rad,rad);cx.lineTo(-rad*.45,0);cx.lineTo(-rad,-rad);cx.closePath();cx.fill();cx.restore();
cx.strokeStyle=col;cx.lineWidth=1.2*d;cx.beginPath();cx.arc(px,py,rad*2.1,0,Math.PI*2);cx.stroke()}
function draw(t){const W=cv.width,H=cv.height,R=Math.min(W,H)/2-4,X=W/2,Y=H/2,d=window.devicePixelRatio||1;const dt=lastT?Math.min(.1,(t-lastT)/1000):0;lastT=t;
if(!still)sweep=(sweep+dt*Math.PI*2/4)%(Math.PI*2);
cx.clearRect(0,0,W,H);const g=cx.createRadialGradient(X,Y,0,X,Y,R);g.addColorStop(0,"#145f40");g.addColorStop(.7,"#0a3a27");g.addColorStop(1,"#062419");cx.fillStyle=g;cx.beginPath();cx.arc(X,Y,R,0,Math.PI*2);cx.fill();
cx.shadowColor="#39ff9c";cx.shadowBlur=6*d;cx.strokeStyle="rgba(80,255,170,.6)";cx.lineWidth=1.2*d;for(const f of [.2,.42,.62,.82,1]){cx.beginPath();cx.arc(X,Y,R*f,0,Math.PI*2);cx.stroke()}
cx.strokeStyle="rgba(80,255,170,.35)";cx.beginPath();cx.moveTo(X-R,Y);cx.lineTo(X+R,Y);cx.moveTo(X,Y-R);cx.lineTo(X,Y+R);
for(const a of [Math.PI/4,3*Math.PI/4]){cx.moveTo(X+Math.cos(a)*R,Y+Math.sin(a)*R);cx.lineTo(X-Math.cos(a)*R,Y-Math.sin(a)*R)}cx.stroke();
cx.strokeStyle="rgba(120,255,190,.75)";for(let i=0;i<72;i++){const a=i*Math.PI/36,l=i%6?.975:.94;cx.beginPath();cx.moveTo(X+Math.cos(a)*R*l,Y+Math.sin(a)*R*l);cx.lineTo(X+Math.cos(a)*R,Y+Math.sin(a)*R);cx.stroke()}
cx.shadowBlur=0;cx.fillStyle="rgba(150,255,200,.8)";cx.font=(10*d)+"px \"JetBrains Mono\",ui-monospace,Menlo,monospace";cx.textAlign="center";
for(let deg=0;deg<360;deg+=30){const a=deg*Math.PI/180-Math.PI/2;cx.fillText(String(deg).padStart(3,"0"),X+Math.cos(a)*R*.9,Y+Math.sin(a)*R*.9+3*d)}
if(!still){for(let k=0;k<55;k++){const a0=sweep-k*.022;cx.fillStyle="rgba(70,255,160,"+(.38*(1-k/55))+")";cx.beginPath();cx.moveTo(X,Y);cx.arc(X,Y,R,a0-.023,a0);cx.closePath();cx.fill()}
cx.strokeStyle="#e6fff2";cx.lineWidth=2.5*d;cx.shadowColor="#5dffb0";cx.shadowBlur=22*d;cx.beginPath();cx.moveTo(X,Y);cx.lineTo(X+Math.cos(sweep)*R,Y+Math.sin(sweep)*R);cx.stroke();cx.shadowBlur=0}
const list=contacts();hits=[];let activeNow=0;const labelled=new Set(list.slice(0,8).map(c=>c.s.src_ip));if(picked)labelled.add(picked);
for(const c of list){const s=c.s,px=X+Math.cos(c.a)*R*c.r,py=Y+Math.sin(c.a)*R*c.r;const since=((sweep-c.a)%(Math.PI*2)+Math.PI*2)%(Math.PI*2);
const active=(Date.now()/1000+skew)-s.last_seen<ATTACK_SECONDS;const blink=still?1:(.3+.7*((Math.sin(t/170+c.a*3)+1)/2));
const bright=active?blink:(still?1:Math.max(.6,1-since/(Math.PI*1.8)));const col=active?ATTACK_RED:ATTACK_DIM,rad=(5+Math.min(5,Math.log2(1+s.events)))*d;if(active)activeNow++;
const tr=trails[s.src_ip]||(trails[s.src_ip]=[]);const last=tr[tr.length-1];if(!last||Math.hypot(last[0]-c.r,last[1]-c.a)>.01){tr.push([c.r,c.a]);if(tr.length>6)tr.shift()}
cx.globalAlpha=bright;for(let i=0;i<tr.length-1;i++){const q=tr[i];cx.fillStyle=col;cx.globalAlpha=bright*(.25+.12*i);cx.beginPath();cx.arc(X+Math.cos(q[1])*R*q[0],Y+Math.sin(q[1])*R*q[0],1.6*d,0,Math.PI*2);cx.fill()}
cx.globalAlpha=bright;cx.shadowColor=col;cx.shadowBlur=(active?30:14)*d*bright;target(px,py,rad,col,c.a,d);cx.shadowBlur=0;
if(active&&!still){const k=(t/900+c.a)%1;cx.globalAlpha=(1-k)*.9;cx.strokeStyle=ATTACK_RED;cx.lineWidth=2*d;cx.beginPath();cx.arc(px,py,rad*(2.1+k*2.6),0,Math.PI*2);cx.stroke();cx.globalAlpha=bright}
if(isAI(s)){const p=(Math.sin(t/250+c.a*5)+1)/2;cx.strokeStyle="#c9a6ff";cx.lineWidth=2*d;cx.beginPath();cx.arc(px,py,rad*2.1+3*d+p*5*d,0,Math.PI*2);cx.stroke()}
if(s.isolated){cx.strokeStyle="#ffffff";cx.lineWidth=1.5*d;const b=rad*2.4;cx.strokeRect(px-b,py-b,2*b,2*b)}
if(picked===s.src_ip){cx.strokeStyle="#ffffff";cx.setLineDash([4*d,3*d]);cx.lineWidth=1.5*d;cx.beginPath();cx.arc(px,py,rad*3.2,0,Math.PI*2);cx.stroke();cx.setLineDash([])}
hits.push({ip:s.src_ip,x:px/d,y:py/d,r:Math.max(14,rad*3/d)});
if(labelled.has(s.src_ip)){const right=px<X,lx=px+(right?1:-1)*rad*3.2,ly=py-rad*3.2;cx.strokeStyle="rgba(200,255,225,.7)";cx.lineWidth=d;cx.beginPath();cx.moveTo(px+(right?1:-1)*rad*1.8,py-rad*1.8);cx.lineTo(lx,ly);cx.stroke();
const doors=(s.doors||[]).slice(0,2).join(" ")||"";const lines=[s.src_ip+(isTest(s.src_ip)?"  "+T[lang].test:""),(doors?doors+" · ":"")+s.events+" "+T[lang].tries,hhmm(s.first_seen)+" · "+verdictText(s)];
cx.font="bold "+(11.5*d)+"px \"JetBrains Mono\",ui-monospace,Menlo,monospace";cx.textAlign=right?"left":"right";const lh=13*d;let wmax=0;for(const ln of lines)wmax=Math.max(wmax,cx.measureText(ln).width);
const bx=right?lx+2*d:lx-wmax-6*d,by=ly-lh*lines.length+2*d;cx.fillStyle="rgba(2,20,13,.72)";cx.fillRect(bx-3*d,by-lh+3*d,wmax+10*d,lh*lines.length+4*d);
lines.forEach((ln,i)=>{cx.font=(i===0?"bold ":"")+(11.5*d)+"px \"JetBrains Mono\",ui-monospace,Menlo,monospace";cx.fillStyle=i===0?col:(i===2&&isAI(s)?"#e2d1ff":"#d9ffe9");cx.fillText(ln,right?lx+2*d:lx-2*d,by+i*lh)})}
else{cx.font=(10.5*d)+"px \"JetBrains Mono\",ui-monospace,Menlo,monospace";cx.textAlign="center";cx.fillStyle="#c8f7df";cx.fillText(s.src_ip+(isTest(s.src_ip)?" "+T[lang].test:""),px,py+rad*2.1+12*d)}
cx.globalAlpha=1}
if(activeNow){const a=still?1:(.45+.55*((Math.sin(t/220)+1)/2));cx.globalAlpha=a;cx.font="bold "+(15*d)+"px \"JetBrains Mono\",ui-monospace,Menlo,monospace";cx.textAlign="center";
const msg=T[lang].atk+" · "+activeNow;const w=cx.measureText(msg).width;cx.fillStyle="rgba(40,0,0,.78)";cx.fillRect(X-w/2-10*d,Y-R*.62-16*d,w+20*d,24*d);cx.strokeStyle=ATTACK_RED;cx.lineWidth=1.5*d;cx.strokeRect(X-w/2-10*d,Y-R*.62-16*d,w+20*d,24*d);
cx.fillStyle="#ffd6d6";cx.shadowColor=ATTACK_RED;cx.shadowBlur=14*d;cx.fillText(msg,X,Y-R*.62+1*d);cx.shadowBlur=0;cx.globalAlpha=1}
$("radarcard").classList.toggle("underattack",activeNow>0);
ripples=ripples.filter(r=>t-r.t<1600);for(const r of ripples){const k=(t-r.t)/1600;cx.strokeStyle="rgba(255,59,59,"+(1-k)+")";cx.lineWidth=3*d;cx.beginPath();cx.arc(X,Y,R*k,0,Math.PI*2);cx.stroke()}
if(!still)requestAnimationFrame(draw)}
let skew=0;const LIVE=120;
function dur(sec){sec=Math.max(0,Math.floor(sec));const h=Math.floor(sec/3600),m=Math.floor(sec%3600/60),s2=sec%60;return (h?h+":"+String(m).padStart(2,"0"):String(m).padStart(2,"0"))+":"+String(s2).padStart(2,"0")}
function hms(ts){return new Date(ts*1000).toLocaleTimeString([], {hour:"2-digit",minute:"2-digit",second:"2-digit"})}
function trapList(){if(!state)return[];const now=Date.now()/1000+skew;return state.sessions.filter(s=>now-s.last_seen<1800||s.isolated).sort((a,b)=>(isAI(b)-isAI(a))||((now-a.last_seen<LIVE)?0:1)-((now-b.last_seen<LIVE)?0:1)||a.first_seen-b.first_seen).slice(0,15)}
function clockOf(s,now){const live=now-s.last_seen<LIVE;return {live,sec:(live?now:s.last_seen)-s.first_seen}}
function renderTrap(){const t=T[lang],box=$("trap");box.replaceChildren();const list=trapList();
if(!list.length){box.appendChild(el("div",t.trapNone,"empty"))}
for(const s of list){const card=el("div",null,"tr");card.dataset.ip=s.src_ip;card.style.borderInlineStartColor=({critical:"#ff3b3b",high:"#ff7a2f",medium:"#22d3ee",low:"#6b8f7e"})[s.level]||"#6b8f7e";
const r1=el("div",null,"r1");const who=el("span");who.appendChild(el("span",s.src_ip,"ip"));if(isTest(s.src_ip))who.appendChild(el("span",t.test,"cb testp"));
if(isAI(s))who.appendChild(el("span","AI","cb cb-ai"));who.appendChild(el("span",t[s.level]||s.level,"cb cb-"+s.level));if(s.isolated)who.appendChild(el("span",t.isolated,"cb cb-iso"));r1.appendChild(who);
r1.appendChild(el("span","","clock"));card.appendChild(r1);
const kind=isAI(s)?t.agent+(s.agent_model?" · "+s.agent_model:""):verdictText(s);const door=s.last_door||(s.doors||[])[0]||"";
const r2=el("div",null,"r2");r2.appendChild(document.createTextNode(kind));r2.appendChild(document.createTextNode(" · "+t.led+" "));r2.appendChild(el("b",door));r2.appendChild(document.createTextNode(" · "+t.since+" "+hms(s.first_seen)+((s.doors||[]).length>1?" · "+t.doorsL+": "+(s.doors||[]).length:"")));
if(s.isolated&&s.isolated_at)r2.appendChild(document.createTextNode(" · "+t.isoAt+" "+hms(s.isolated_at)));card.appendChild(r2);
card.onclick=()=>{picked=s.src_ip;showTrack();if(still)draw(performance.now())};box.appendChild(card)}tickTrap()}
function tickTrap(){if(!state)return;const t=T[lang],now=Date.now()/1000+skew;let total=0;const by={};for(const s of state.sessions){const c=clockOf(s,now);total+=c.sec;by[s.src_ip]=c}
for(const card of document.querySelectorAll("#trap .tr")){const c=by[card.dataset.ip];if(!c)continue;const k=card.querySelector(".clock");k.textContent=dur(c.sec);k.className="clock"+(c.live?" live":"");k.title=c.live?t.inDoors:t.left}
const sum=$("trapsum");sum.replaceChildren();sum.appendChild(document.createTextNode(t.wasted+": "));sum.appendChild(el("b",dur(total)))}
function showTrack(){const box=$("track"),t=T[lang];const s=state&&picked?state.sessions.find(x=>x.src_ip===picked):null;if(!s){box.hidden=true;box.replaceChildren();return}
box.replaceChildren();const cb=el("button",t.close);cb.onclick=()=>{picked=null;showTrack()};box.appendChild(cb);box.appendChild(el("h3",t.tk+" "+s.src_ip));
const dl=el("dl");const fam=Object.keys(s.families||{}).map(k=>(state.families[k]||{})[lang]||k).join(", ");
const rows=[[t.level,t[s.level]||s.level],[t.score,s.threat_score],[t.doorsL,(s.doors||[]).join(", ")],[t.count,s.events],[t.first,ago(s.first_seen)],[t.last,ago(s.last_seen)],
[t.aiL,(t[s.ai_likelihood]||s.ai_likelihood)+" · "+t.aiS+" "+s.ai_score],
[t.model,s.agent_model],[t.tools,(s.tools||[]).join(", ")],[t.looking,fam],[t.signals,(s.signals||[]).join(", ")],[t.isoL,s.isolated?t.yes:t.no]];
for(const [k,val] of rows){if(val===""||val==null)continue;dl.appendChild(el("dt",k));dl.appendChild(el("dd",val))}box.appendChild(dl);box.hidden=false}
cv.addEventListener("click",ev=>{const r=cv.getBoundingClientRect(),x=ev.clientX-r.left,y=ev.clientY-r.top;let best=null,bd=1e9;for(const h of hits){const dd=Math.hypot(h.x-x,h.y-y);if(dd<h.r&&dd<bd){best=h;bd=dd}}picked=best?best.ip:null;showTrack();if(still)draw(performance.now())});
cv.addEventListener("mousemove",ev=>{const r=cv.getBoundingClientRect(),x=ev.clientX-r.left,y=ev.clientY-r.top;cv.classList.toggle("hand",hits.some(h=>Math.hypot(h.x-x,h.y-y)<h.r))});
function render(){const t=T[lang];document.documentElement.lang=lang;document.documentElement.dir=lang==="ar"?"rtl":"ltr";$("lang").textContent=t.btn;
$("nav-live").textContent=t.live;$("nav-set").textContent=t.settings;$("nav-set").href="/settings?lang="+lang;$("nav-live").href="/?lang="+lang;$("h-radar").textContent=t.radar;$("h-now").textContent=t.now;
$("hint").textContent=t.hint;$("h-trap").textContent=t.trap;$("h-alerts").textContent=t.alerts;$("h-visitors").textContent=t.visitors;$("h-events").textContent=t.events;$("foot").textContent=t.foot;
const lg=$("legend");lg.replaceChildren();[COL.critical,COL.high,COL.medium,COL.low,"#b98cff","#ffffff"].forEach((c,i)=>{const s=el("span");const dd=el("span",null,"dot");dd.style.background=c;s.appendChild(dd);s.appendChild(document.createTextNode(t.lg[i]));lg.appendChild(s)});showTrack();
if(!state)return;$("sensor").textContent="· "+state.sensor;const tiles=$("tiles");tiles.replaceChildren();
const ai=state.sessions.filter(isAI).length;const m=state.mirage||{};const rot=m.enabled?Math.max(1,Math.ceil((m.seconds_left||0)/60))+" "+t.min:t.off;
for(const [label,value] of [[t.vis,state.sessions.length],[t.ai,ai],[t.al,state.totals.alerts||0],[t.iso,state.isolated||0],[t.ev,state.totals.events||0],[t.rot,rot]]){const c=el("div",null,"tile");c.appendChild(el("div",value,"num"));c.appendChild(el("div",label,"mut"));tiles.appendChild(c)}
const box=$("aibox");box.replaceChildren();box.appendChild(el("span",t.edition,"pill okp"));
const cl=$("contacts");cl.replaceChildren();if(!state.sessions.length)cl.appendChild(el("div",t.nocontacts,"mut"));
for(const s of state.sessions.slice(0,12)){const r=el("div",null,"contact");r.appendChild(el("span",s.src_ip));const right=el("span");if(isTest(s.src_ip))right.appendChild(el("span",t.test,"pill testp"));right.appendChild(pill(s.level));if(isAI(s))right.appendChild(el("span","AI","pill aip"));if(s.isolated)right.appendChild(el("span",t.isolated,"pill critical"));r.appendChild(right);cl.appendChild(r)}
renderTrap();
const alerts=$("alerts");alerts.replaceChildren();if(!state.alerts.length){const em=el("div",null,"empty");em.appendChild(el("b",t.none));em.appendChild(document.createTextNode(t.noneD));alerts.appendChild(em)}
const firstNotes=seenNotes===null;if(firstNotes)seenNotes=new Set();
for(const a of state.alerts.slice(0,25)){const key=a.ts+"|"+a.src_ip+"|"+a.level;const dv=el("div",null,"note"+(picked===a.src_ip?" on":""));dv.style.borderInlineStartColor="var(--"+a.level+")";
if(!firstNotes&&!seenNotes.has(key))dv.classList.add("fresh");seenNotes.add(key);
const top=el("div",null,"head");const lft=el("span");lft.appendChild(pill(a.level));lft.appendChild(el("b"," "+a.src_ip));if(isTest(a.src_ip))lft.appendChild(el("span",t.test,"pill testp"));if(a.delivery)lft.appendChild(el("span",{sent:"Telegram ✓",held_back:"Telegram: held back",failed:"Telegram ✗"}[a.delivery]||"","pill"));top.appendChild(lft);top.appendChild(el("span",String(a.ts||"").slice(11,19),"mut"));dv.appendChild(top);
dv.appendChild(el("pre",(a.text||{})[lang]||(a.text||{}).en||""));dv.onclick=()=>{picked=a.src_ip;showTrack();render();if(still)draw(performance.now())};alerts.appendChild(dv)}
const v=$("visitors");v.replaceChildren(row([t.ip,t.level,t.aiL,t.model,t.tools,t.looking,t.count,t.last],true));
for(const s of state.sessions.slice(0,40)){const fam=Object.keys(s.families).map(k=>(state.families[k]||{})[lang]||k).join("، ");const lv=el("span");lv.appendChild(pill(s.level));if(s.isolated)lv.appendChild(el("span"," "+t.isolated,"pill critical"));
v.appendChild(row([s.src_ip,lv,t[s.ai_likelihood]+" ("+s.ai_score+")",s.agent_model,s.tools.join(", "),fam,s.events,ago(s.last_seen)]))}
const e=$("events");e.replaceChildren(row([t.time,t.ip,t.door,t.what,t.detail],true));
for(const x of state.events.slice(0,60)){const detail=x.path?(x.method||"")+" "+x.path:(x.command||x.client_version||x.username||"");e.appendChild(row([x.ts.slice(11,19),x.src_ip,x.door+":"+x.dst_port,x.kind,detail]))}}
async function load(){try{const r=await fetch("api/state",{cache:"no-store"});if(r.status===401){location.href="login";return}state=await r.json();skew=state.now-Date.now()/1000;const n=state.totals.alerts||0;
if(lastAlerts>=0&&n>lastAlerts){ripples.push({t:performance.now()});const c=$("radarcard");c.classList.remove("alarm");void c.offsetWidth;c.classList.add("alarm")}lastAlerts=n;render();showTrack();if(still)draw(performance.now())}catch(err){}}
$("lang").onclick=()=>{lang=lang==="en"?"ar":"en";try{localStorage.setItem("sarab-lang",lang)}catch(err){}render()};
window.addEventListener("resize",size);size();render();load();setInterval(load,3000);setInterval(tickTrap,1000);requestAnimationFrame(draw);
</script></body></html>""".replace("__STYLE__", STYLE).replace("__VERSION__", __version__)

CSP = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
CSP_SETTINGS = "default-src 'none'; style-src 'unsafe-inline'; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

SETTINGS_STYLE = r"""
form{display:grid;gap:16px}fieldset{border:1px solid var(--line);border-radius:12px;padding:14px 16px;background:#061a13}
legend{color:var(--glow);padding:0 6px;font-weight:700}label{display:block;margin:12px 0 4px}small{display:block;color:var(--mut);font-size:14.5px;margin-top:3px}
input[type=text],input[type=password],input[type=number],select{width:100%;max-width:560px;background:#03100b;border:1px solid var(--line);color:var(--txt);border-radius:6px;padding:9px;font:inherit}
input:focus,select:focus{outline:2px solid var(--glow)}input[type=checkbox]{transform:scale(1.3);margin-inline-end:10px}.row{display:flex;align-items:center;margin:10px 0}.row label{margin:0}
.save{background:var(--glow);color:#04110d;border:0;font-weight:700;padding:11px 28px;border-radius:8px;cursor:pointer;font-size:16px}
.msg{padding:10px 14px;border-radius:8px;margin-bottom:10px}.msg.ok{background:#0f3d2a;border:1px solid var(--glow)}.msg.err{background:#3d0f0f;border:1px solid var(--critical)}
.secret{color:var(--glow)}
"""

LABELS = {
    "idle": ("Sign out after (minutes without activity)", "تسجيل الخروج بعد (دقائق دون نشاط)"),
    "idle_help": ("5 to 720. An open dashboard counts as activity, so it stays signed in while you watch it.", "من 5 إلى 720. لوحة المراقبة المفتوحة تُحسب نشاطًا، فتبقى مسجلًا ما دمت تراقبها."),
    "title": ("Settings", "الإعدادات"), "live": ("Dashboard", "لوحة المراقبة"), "other": ("العربية", "English"),
    "intro": ("Set up the tool before you use it. Changes apply at once and are kept on this server only.",
              "اضبط الأداة قبل استخدامها. تُطبَّق التغييرات فوراً وتُحفظ على هذا الخادم فقط."),
    "fulled": ("Full edition features", "مزايا النسخة الكاملة"),
    "fulled_help": ("The licensed full edition adds a believable fake machine per attacker, an AI analyst and decoy writer, "
                    "OT doors, a firewall block-list feed with automatic blocking, SIEM output, threat-intel feeds, attack mapping "
                    "and audit evidence reports. Ask InfoSec4TC for a licence.",
                    "تضيف النسخة الكاملة المرخّصة جهازًا وهميًا مقنعًا لكل مهاجم، ومحللًا ذكيًا يكتب الطُعوم، وأبواب التشغيل OT، "
                    "وقائمة حظر للجدار الناري مع حظر تلقائي، وإخراجًا إلى SIEM، وتغذيات معلومات التهديد، وربط الهجمات بالأساليب، "
                    "وتقارير الامتثال. اطلب ترخيصًا من InfoSec4TC."),
    "tok_saved": ("A token is saved.", "يوجد رمز محفوظ."), "tok_none": ("No token saved yet.", "لا يوجد رمز محفوظ بعد."),
    "alerts": ("Alerts", "التنبيهات"),
    "tg_chat": ("Telegram chat ID", "معرّف محادثة تيليجرام"), "tg_token": ("Telegram bot token", "رمز بوت تيليجرام"),
    "tg_help": ("Leave empty to keep the saved token.", "اتركه فارغاً للإبقاء على الرمز المحفوظ."),
    "min_level": ("Send alerts from this level up", "أرسل التنبيهات من هذا المستوى فما فوق"),
    "style": ("Alert length", "طول التنبيه"), "short": ("Short (recommended)", "قصير (موصى به)"), "full": ("Full detail", "تفصيل كامل"),
    "webhook": ("Webhook address (receives every alert as JSON)", "عنوان Webhook (يستقبل كل تنبيه بصيغة JSON)"),
    "webhook_help": ("For example https://hooks.example.com/sarab. Leave empty for none.", "مثل https://hooks.example.com/sarab. اتركه فارغاً لعدم الإرسال."),
    "response": ("Isolation", "العزل"),
    "quarantine": ("Isolate attackers automatically", "اعزل المهاجمين تلقائياً"),
    "contain": ("contain: keep answering, slower (recommended)", "contain: استمر في الرد ببطء (موصى به)"),
    "silent": ("silent: doors say nothing", "silent: لا ترد الأبواب"),
    "iso_mode": ("What an isolated attacker meets", "ما يواجهه المهاجم المعزول"),
    "iso_mode_help": ("contain: the doors keep answering, slower, so it does not learn it was caught (recommended). silent: the doors say nothing.",
                      "contain: تستمر الأبواب في الرد ببطء فلا يعرف أنه كُشف (موصى به). silent: لا ترد الأبواب."),
    "q_ai": ("Isolate likely AI agents early, from high level (off: they stay in the fake doors, wasting time, until critical)",
             "اعزل وكلاء الذكاء الاصطناعي المحتملين مبكراً، من المستوى المرتفع (عند الإيقاف: يبقون في الأبواب الوهمية يضيعون وقتهم حتى المستوى الحرج)"),
    "q_min": ("Isolation time in minutes", "مدة العزل بالدقائق"),
    "trusted": ("Trusted addresses, never isolated or alerted on: your own IPs, firewall, scanner",
                "عناوين موثوقة لا تُعزل ولا يُنبَّه عليها: عناوينك، جدارك الناري، أداة الفحص"),
    "trusted_help": ("Comma separated, for example 203.0.113.10, 10.0.0.0/8", "مفصولة بفواصل، مثل 203.0.113.10, 10.0.0.0/8"),
    "save": ("Save settings", "احفظ الإعدادات"),
    "saved": ("Saved. The new settings are in use now.", "تم الحفظ. الإعدادات الجديدة مستخدمة الآن."),
    "not_saved": ("Not saved. Please check: ", "لم يُحفظ. راجع: "),
    "bad_token_login": ("This sign-in page has expired. Sign in again on this page.", "انتهت صلاحية صفحة الدخول. سجّل الدخول مرة أخرى من هذه الصفحة."),
    "bad_token": ("This form has expired. Open Settings again and repeat the change.", "انتهت صلاحية هذا النموذج. افتح الإعدادات من جديد وكرر التغيير."),
    "signin": ("Sign in", "تسجيل الدخول"), "signout": ("Sign out", "تسجيل الخروج"),
    "user": ("Login name", "اسم الدخول"), "pass": ("Password", "كلمة المرور"),
    "signin_help": ("This dashboard is private. Sign in with the login set when Sarab was installed.",
                    "لوحة التحكم هذه خاصة. سجّل الدخول ببيانات الدخول التي ضُبطت عند تثبيت سراب."),
    "bad_login": ("Wrong login name or password.", "اسم الدخول أو كلمة المرور غير صحيحة."),
    "locked": ("Too many wrong passwords. Try again in 15 minutes.", "محاولات خاطئة كثيرة. حاول مرة أخرى بعد 15 دقيقة."),
    "signout_q": ("Sign out of the dashboard?", "تسجيل الخروج من لوحة التحكم؟"),
    "pw": ("Dashboard password", "كلمة مرور لوحة التحكم"),
    "pw_help": ("Change the password you sign in with. Everyone else signed in is signed out. Forgot it? On the server run: sudo sarab dashboard-login",
                "غيّر كلمة المرور التي تسجّل بها الدخول. يُسجَّل خروج كل من هو مسجَّل الآن. نسيتها؟ على الخادم شغّل: sudo sarab dashboard-login"),
    "pw_current": ("Current password", "كلمة المرور الحالية"), "pw_new": ("New password (at least 10 characters)", "كلمة المرور الجديدة (10 أحرف على الأقل)"),
    "pw_again": ("New password again", "كلمة المرور الجديدة مرة أخرى"), "pw_change": ("Change password", "غيّر كلمة المرور"),
    "pw_ok": ("Password changed. Use the new one next time you sign in.", "تم تغيير كلمة المرور. استخدم الجديدة في المرة القادمة."),
    "pw_wrong": ("The current password is wrong. Nothing was changed.", "كلمة المرور الحالية غير صحيحة. لم يتغير شيء."),
    "pw_locked": ("Too many wrong passwords. Try again in 15 minutes.", "محاولات خاطئة كثيرة. حاول مرة أخرى بعد 15 دقيقة."),
    "pw_mismatch": ("The two new passwords are different. Nothing was changed.", "كلمتا المرور الجديدتان مختلفتان. لم يتغير شيء."),
    "pw_short": ("Use at least 10 characters. Nothing was changed.", "استخدم 10 أحرف على الأقل. لم يتغير شيء."),
    "pw_same": ("The new password is the same as the current one.", "كلمة المرور الجديدة مطابقة للحالية."),
    "pw_unavailable": ("Password change is not available here. On the server run: sudo sarab dashboard-login", "تغيير كلمة المرور غير متاح هنا. على الخادم شغّل: sudo sarab dashboard-login"),
    "pw_failed": ("Could not save the new password on the server. On the server run: sudo sarab dashboard-login", "تعذّر حفظ كلمة المرور الجديدة على الخادم. على الخادم شغّل: sudo sarab dashboard-login"),
    "low": ("low", "منخفض"), "medium": ("medium", "متوسط"), "high": ("high", "مرتفع"), "critical": ("critical", "حرج"),
}


def _l(key: str, lang: str) -> str:
    pair = LABELS[key]
    return pair[1] if lang == "ar" else pair[0]


def local_peer(peer: str) -> bool:
    """v0.8.2 (M4): True when the connection itself comes from this machine. The Host header is chosen by the
    client, so it says nothing about where a request comes from."""
    try:
        return ipaddress.ip_address(peer.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def needs_login(cfg) -> bool:
    """True when the dashboard listens on an address other than loopback, which needs a login."""
    for item in cfg.dashboard_bind.split(","):
        try:
            if not ipaddress.ip_address(item.strip()).is_loopback:
                return True
        except ValueError:
            return True
    return False


def local_host(host: str) -> bool:
    """True when the Host header names this machine (any port). Stops DNS rebinding (not access control)."""
    host = host.strip().lower()
    if host.startswith("["):
        name = host.split("]", 1)[0] + "]"
    else:
        name = host.split(":", 1)[0]
    return name in LOCAL_HOSTS


def host_name(host: str) -> str:
    host = host.strip().lower()
    if host.startswith("["):
        return host.split("]", 1)[0] + "]"
    return host.split(":", 1)[0].rstrip(".")


FORM_SECRET_FILE = "dashboard-form.secret"
SESSIONS_FILE = "dashboard-sessions.json"
FONT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fonts")
FONTS = frozenset(n for n in (os.listdir(FONT_DIR) if os.path.isdir(FONT_DIR) else []) if n.endswith(".woff2"))


def load_form_secret(path: str) -> str:
    """The form token, kept in data_dir so sign-in pages left open still work after a restart."""
    try:
        with open(path, encoding="ascii") as fh:
            token = fh.read().strip()
        if re.fullmatch(r"[A-Za-z0-9_-]{40,}", token):
            return token
    except (OSError, UnicodeDecodeError):
        pass
    token = secrets.token_urlsafe(32)
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(token + "\n")
        os.replace(tmp, path)
    except OSError:
        pass   # read-only data_dir: the token lives in memory until the next restart
    return token


class Dashboard:
    def __init__(self, engine: Engine):
        self.engine = engine
        self.csrf = load_form_secret(os.path.join(engine.cfg.data_dir, FORM_SECRET_FILE))
        cfg = engine.cfg
        self.gate = auth.Gate(cfg.dashboard_login_path, cfg.dashboard_login_override_path,
                              os.path.join(cfg.data_dir, SESSIONS_FILE), cfg.dashboard_idle_minutes,
                              exempt=cfg.ignored)
        self._here = "login"

    # ------------------------------------------------------------------ form tokens (v0.8.2)
    @staticmethod
    def _session_token(headers: dict) -> str:
        for part in headers.get("cookie", "").split(";"):
            key, _, value = part.strip().partition("=")
            if key == "sarab_session":
                return value
        return ""

    def form_token(self, session: str = "") -> str:
        """The token for a form. Signed in: bound to that session, so it is worth nothing to anyone else.
        Not signed in (the sign-in page, or a dashboard without login): signed with the time, and it expires."""
        key = self.csrf.encode()
        if session:
            digest = hashlib.sha256(session.encode()).hexdigest()
            return "s" + hmac.new(key, b"session:" + digest.encode(), hashlib.sha256).hexdigest()[:40]
        stamp = format(int(time.time()), "x")
        return "t" + stamp + "." + hmac.new(key, b"form:" + stamp.encode(), hashlib.sha256).hexdigest()[:32]

    def token_ok(self, form, headers: dict, need_session: bool) -> bool:
        if form is None or not self._same_origin(headers):
            return False
        given = form.get("csrf", "")
        session = self._session_token(headers)
        if given.startswith("s") and session:
            return hmac.compare_digest(given.encode(), self.form_token(session).encode())
        if need_session or not given.startswith("t") or "." not in given:
            return False
        stamp, _, mac = given[1:].partition(".")
        try:
            age = time.time() - int(stamp, 16)
        except ValueError:
            return False
        if not -60 <= age <= FORM_TOKEN_SECONDS:
            return False
        good = hmac.new(self.csrf.encode(), b"form:" + stamp.encode(), hashlib.sha256).hexdigest()[:32]
        return hmac.compare_digest(mac.encode(), good.encode())

    def _is_public(self, headers: dict) -> bool:
        public = self.engine.cfg.dashboard_public_host
        return bool(public) and host_name(headers.get("host", "")) == public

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
        csp, extra = CSP, []
        public = self._is_public(headers)
        login_on = self.gate.enabled()
        secure = public or headers.get("x-forwarded-proto", "").lower() == "https"
        who = auth.client_address(ip, headers, self.engine.cfg.dashboard_trusted_proxies)
        signed_in = login_on and self.gate.valid(headers.get("cookie", ""))
        if public:
            extra.append("Strict-Transport-Security: max-age=31536000")
        cache = "no-store"
        session_token = self._session_token(headers) if signed_in else ""
        if not (public or local_host(headers.get("host", ""))):
            status, ctype, body = "421 Misdirected Request", "text/plain", b"Open the dashboard at its own address."
        elif not login_on and not public and not local_peer(ip):
            # v0.8.2 (M4): without a login, only this machine (or an SSH tunnel to it) may use the dashboard,
            # whatever Host header the request carries.
            status, ctype, body = "403 Forbidden", "text/plain", b"No dashboard login is set, so the dashboard only answers this machine. On the server run: sudo sarab dashboard-login"
        elif public and not login_on:
            status, ctype, body = "503 Service Unavailable", "text/plain", b"No dashboard login is set. On the server run: sudo sarab dashboard-login"
        elif method == "GET" and path.startswith("/fonts/") and path[7:] in FONTS:
            with open(os.path.join(FONT_DIR, path[7:]), "rb") as fh:
                body = fh.read()
            status, ctype, cache = "200 OK", "font/woff2", "public, max-age=604800"
        elif path == "/login" and method in ("GET", "POST") and login_on:
            message = None
            if method == "POST":
                form = await self._form(reader, headers)
                if form is not None and form.get("lang") == "ar":
                    lang = "ar"
                if not self.token_ok(form, headers, need_session=False):
                    why = "unreadable form" if form is None else ("origin " + headers.get("origin", "")[:60]) if not self._same_origin(headers) else "old form token"
                    print(f"sarab: dashboard sign-in form refused from {who}: {why}", flush=True)
                    message = _l("bad_token_login", lang)
                elif self.gate.is_locked(who):
                    message = _l("locked", lang)
                else:
                    await asyncio.sleep(self.gate.delay(who))   # v0.8.2: slower after each wrong password
                    loop = asyncio.get_running_loop()
                    token = await loop.run_in_executor(None, self.gate.attempt, who, form.get("user", "")[:64], form.get("password", "")[:256])
                    if token:
                        print(f"sarab: dashboard sign-in from {who}", flush=True)
                        extra.append(f"Set-Cookie: sarab_session={token}; Path=/; HttpOnly; SameSite=Strict"
                                     f"; Max-Age={auth.SESSION_SECONDS}" + ("; Secure" if secure else ""))
                        extra.append("Location: ./")
                        status, ctype, csp, body = "303 See Other", "text/plain", CSP_SETTINGS, b"signed in"
                    else:
                        message = _l("locked", lang) if self.gate.is_locked(who) else _l("bad_login", lang)
            if not any(h.startswith("Location:") for h in extra):
                status, ctype, csp = "200 OK", "text/html; charset=utf-8", CSP_SETTINGS
                body = self.login_page(lang, message, self.form_token()).encode("utf-8")
        elif login_on and not signed_in:
            if method == "GET" and path in ("/", "/settings", "/logout"):
                status, ctype, csp, body = "303 See Other", "text/plain", CSP_SETTINGS, b"sign in first"
                extra.append("Location: login" + ("?lang=ar" if lang == "ar" else ""))
            else:
                status, ctype, body = "401 Unauthorized", "text/plain", b"sign in first"
        elif path == "/logout" and login_on:
            status, ctype, csp = "200 OK", "text/html; charset=utf-8", CSP_SETTINGS
            if method == "POST":
                form = await self._form(reader, headers)
                if self.token_ok(form, headers, need_session=True):
                    self.gate.logout(headers.get("cookie", ""))
                    extra.append("Set-Cookie: sarab_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0" + ("; Secure" if secure else ""))
                    extra.append("Location: login")
                    status, body = "303 See Other", b"signed out"
                else:
                    body = self.logout_page(lang, self.form_token(session_token)).encode("utf-8")
            else:
                body = self.logout_page(lang, self.form_token(session_token)).encode("utf-8")
        elif method == "GET" and path == "/":
            signout = f'<a href="/logout" id="nav-out">{html.escape(_l("signout", "en"))}</a>' if login_on else ""
            status, ctype, body = "200 OK", "text/html; charset=utf-8", PAGE.replace("__SIGNOUT__", signout).encode("utf-8")
        elif method == "GET" and path == "/api/state":
            status, ctype = "200 OK", "application/json; charset=utf-8"
            state = self.engine.snapshot()
            body = json.dumps(state, ensure_ascii=False).encode("utf-8")
        elif method == "GET" and path == "/settings":
            status, ctype, csp = "200 OK", "text/html; charset=utf-8", CSP_SETTINGS
            body = self.settings_page(lang, None, self.form_token(session_token)).encode("utf-8")
        elif method == "POST" and path == "/settings/password" and login_on:
            form = await self._form(reader, headers)
            if form is not None and form.get("lang") == "ar":
                lang = "ar"
            if not self.token_ok(form, headers, need_session=True):
                message = ("err", _l("bad_token", lang))
            else:
                await asyncio.sleep(self.gate.delay(who))
                loop = asyncio.get_running_loop()
                code, token = await loop.run_in_executor(
                    None, self.gate.change_password, who,
                    form.get("current", "")[:256], form.get("new", "")[:256], form.get("again", "")[:256])
                message = ("ok" if code == "ok" else "err", _l("pw_" + code, lang))
                if token:
                    print(f"sarab: dashboard password changed from {who}", flush=True)
                    extra.append(f"Set-Cookie: sarab_session={token}; Path=/; HttpOnly; SameSite=Strict"
                                 f"; Max-Age={auth.SESSION_SECONDS}" + ("; Secure" if secure else ""))
                    session_token = token
            status, ctype, csp = "200 OK", "text/html; charset=utf-8", CSP_SETTINGS
            body = self.settings_page(lang, message, self.form_token(session_token)).encode("utf-8")
        elif method == "POST" and path == "/settings":
            form = await self._form(reader, headers)
            if form is not None and form.get("lang") == "ar":
                lang = "ar"
            if not self.token_ok(form, headers, need_session=login_on):
                message = ("err", _l("bad_token", lang))
            else:
                message = self.save(form, lang)
            status, ctype, csp = "200 OK", "text/html; charset=utf-8", CSP_SETTINGS
            body = self.settings_page(lang, message, self.form_token(session_token)).encode("utf-8")
        elif method not in ("GET", "POST"):
            status, ctype, body = "405 Method Not Allowed", "text/plain", b"GET or POST only"
        else:
            status, ctype, body = "404 Not Found", "text/plain", b"not found"
        out = (
            f"HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\nCache-Control: {cache}\r\n"
            f"X-Content-Type-Options: nosniff\r\nReferrer-Policy: same-origin\r\nX-Frame-Options: DENY\r\n"
            f"Content-Security-Policy: {csp}\r\n" + "".join(h + "\r\n" for h in extra) + "Connection: close\r\n\r\n"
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
        host = headers.get("host", "").lower()
        return origin.lower() in ("http://" + host, "https://" + host)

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

    # ------------------------------------------------------------------ login pages
    def _small_page(self, lang: str, title: str, inner: str) -> str:
        e = html.escape
        other = "en" if lang == "ar" else "ar"
        return f"""<!doctype html><html lang="{lang}" dir="{'rtl' if lang == 'ar' else 'ltr'}"><head><meta charset="utf-8">
<title>{e(title)} · CS365 Sarab</title><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<style>{STYLE}{SETTINGS_STYLE}.login{{max-width:420px;margin:8vh auto}}</style></head>
<body><header><h1>CS365 <b>Sarab</b></h1><nav><a href="{self._here}?lang={other}">{e(_l('other', lang))}</a></nav></header>
<main><div class="card login"><h2>{e(title)}</h2>{inner}</div></main><footer>CS365 Sarab by InfoSec4TC FZE · v{e(__version__)}</footer></body></html>"""

    def login_page(self, lang: str, message=None, csrf: str = "") -> str:
        e = html.escape
        self._here = "login"
        msg = f'<div class="msg err">{e(message)}</div>' if message else ""
        inner = (f'<p class="mut">{e(_l("signin_help", lang))}</p>{msg}<form method="post" action="login">'
                 f'<input type="hidden" name="csrf" value="{e(csrf or self.form_token())}"><input type="hidden" name="lang" value="{lang}">'
                 f'<label for="user">{e(_l("user", lang))}</label><input type="text" id="user" name="user" autocomplete="username" spellcheck="false" required>'
                 f'<label for="password">{e(_l("pass", lang))}</label><input type="password" id="password" name="password" autocomplete="current-password" required>'
                 f'<div><button class="save" type="submit">{e(_l("signin", lang))}</button></div></form>')
        return self._small_page(lang, _l("signin", lang), inner)

    def logout_page(self, lang: str, csrf: str = "") -> str:
        e = html.escape
        self._here = "logout"
        inner = (f'<p>{e(_l("signout_q", lang))}</p><form method="post" action="logout">'
                 f'<input type="hidden" name="csrf" value="{e(csrf or self.form_token())}"><input type="hidden" name="lang" value="{lang}">'
                 f'<div><button class="save" type="submit">{e(_l("signout", lang))}</button> <a href="/">{e(_l("live", lang))}</a></div></form>')
        return self._small_page(lang, _l("signout", lang), inner)

    # ------------------------------------------------------------------ settings page
    def settings_page(self, lang: str, message=None, csrf: str = "") -> str:
        cfg = self.engine.cfg
        e = html.escape
        L = lambda key: e(_l(key, lang))

        def sel(name, value, options):
            opts = "".join(f'<option value="{o}"{" selected" if o == value else ""}>{L(o)}</option>' for o in options)
            return f'<select id="{name}" name="{name}">{opts}</select>'

        def chk(name, on, label):
            return (f'<div class="row"><input type="hidden" name="{name}" value="no">'
                    f'<input type="checkbox" id="{name}" name="{name}" value="yes"{" checked" if on else ""}>'
                    f'<label for="{name}">{L(label)}</label></div>')

        tg_state = L("tok_saved") if cfg.telegram_bot_token else L("tok_none")
        trusted = ", ".join(str(n) for n in cfg.ignore_nets)
        msg = f'<div class="msg {message[0]}">{e(message[1])}</div>' if message else ""
        other = "en" if lang == "ar" else "ar"
        signout = f'<a href="/logout?lang={lang}">{L("signout")}</a>' if self.gate.enabled() else ""
        hidden = f'<input type="hidden" name="csrf" value="{e(csrf or self.form_token())}"><input type="hidden" name="lang" value="{lang}">'
        pw_form = ""
        login = self.gate.login()
        if login:
            pw_form = (f'<form method="post" action="/settings/password" style="margin-top:22px">{hidden}'
                       f'<fieldset><legend>{L("pw")}</legend><small>{L("pw_help")}</small>'
                       f'<input type="text" name="user" value="{e(login[0])}" autocomplete="username" hidden readonly>'
                       f'<label for="pw_current">{L("pw_current")}</label><input type="password" id="pw_current" name="current" autocomplete="current-password" required>'
                       f'<label for="pw_new">{L("pw_new")}</label><input type="password" id="pw_new" name="new" autocomplete="new-password" minlength="10" required>'
                       f'<label for="pw_again">{L("pw_again")}</label><input type="password" id="pw_again" name="again" autocomplete="new-password" minlength="10" required>'
                       f'<div style="margin-top:12px"><button class="save" type="submit">{L("pw_change")}</button></div></fieldset></form>')
        return f"""<!doctype html><html lang="{lang}" dir="{'rtl' if lang == 'ar' else 'ltr'}"><head><meta charset="utf-8">
<title>{L('title')} · CS365 Sarab</title><meta name="viewport" content="width=device-width,initial-scale=1"><style>{STYLE}{SETTINGS_STYLE}</style></head>
<body><header><h1><a href="/?lang={lang}">CS365 <b>Sarab</b></a> <span class="mut">· {e(cfg.name)}</span></h1>
<nav><a href="/?lang={lang}">&larr; {L('live')}</a><a href="/settings?lang={lang}" class="on">{L('title')}</a><a href="/settings?lang={other}">{L('other')}</a>{signout}</nav></header>
<main><div class="card"><h2>{L('title')}</h2><p class="mut">{L('intro')}</p>{msg}
<form method="post" action="/settings" autocomplete="off">{hidden}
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
<label for="isolation_mode">{L('iso_mode')}</label>{sel('isolation_mode', cfg.isolation_mode, config_mod.ISOLATION_MODES)}<small>{L('iso_mode_help')}</small>
<label for="qmin">{L('q_min')}</label><input type="number" id="qmin" name="quarantine_minutes" min="1" max="10080" value="{cfg.quarantine_minutes}">
<label for="idle">{L('idle')}</label><input type="number" id="idle" name="idle_minutes" min="5" max="720" value="{cfg.dashboard_idle_minutes}"><small>{L('idle_help')}</small>
<label for="trusted">{L('trusted')}</label><input type="text" id="trusted" name="ignore_ips" value="{e(trusted)}" spellcheck="false"><small>{L('trusted_help')}</small>
</fieldset>
<fieldset><legend>{L('fulled')}</legend><small>{L('fulled_help')}</small>
<div class="row"><a href="https://infosec4tc.com" target="_blank" rel="noopener">infosec4tc.com</a></div></fieldset>
<div><button class="save" type="submit">{L('save')}</button></div></form>
{pw_form}</div></main><footer>CS365 Sarab by InfoSec4TC FZE · v{e(__version__)}</footer></body></html>"""

    # ------------------------------------------------------------------ save
    def save(self, form: dict, lang: str):
        cfg = self.engine.cfg
        errors, hot = [], {}
        overlay = {"alerts": {}, "response": {}, "trust": {}, "dashboard": {}}
        yes = lambda name: form.get(name) == "yes"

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
            errors.append("webhook address")
        else:
            overlay["alerts"]["webhook_url"], hot["webhook_url"] = hook, hook

        overlay["response"]["quarantine"], hot["quarantine"] = ("yes" if yes("quarantine") else "no"), yes("quarantine")
        overlay["response"]["quarantine_on_ai"], hot["quarantine_on_ai"] = ("yes" if yes("quarantine_on_ai") else "no"), yes("quarantine_on_ai")
        if form.get("isolation_mode") in config_mod.ISOLATION_MODES:
            overlay["response"]["isolation_mode"], hot["isolation_mode"] = form["isolation_mode"], form["isolation_mode"]
        try:
            minutes = max(1, min(10080, int(form.get("quarantine_minutes", cfg.quarantine_minutes))))
            overlay["response"]["quarantine_minutes"], hot["quarantine_minutes"] = str(minutes), minutes
        except ValueError:
            errors.append("isolation time")
        try:
            idle = max(5, min(720, int(form.get("idle_minutes", cfg.dashboard_idle_minutes))))
            overlay["dashboard"]["idle_minutes"], hot["dashboard_idle_minutes"] = str(idle), idle
        except ValueError:
            errors.append("sign-out time")
        nets = []
        for item in form.get("ignore_ips", "").replace(";", ",").split(","):
            if item.strip():
                try:
                    nets.append(ipaddress.ip_network(item.strip(), strict=False))
                except ValueError:
                    errors.append("trusted address " + item.strip()[:40])
        overlay["trust"]["ignore_ips"], hot["ignore_nets"] = ", ".join(str(n) for n in nets), nets

        if errors:
            return ("err", _l("not_saved", lang) + ", ".join(errors))

        try:
            config_mod.write_overlay(cfg.settings_path, overlay)
        except OSError as exc:
            return ("err", _l("not_saved", lang) + type(exc).__name__)
        for name, value in hot.items():
            setattr(cfg, name, value)
        self.gate.set_idle_minutes(cfg.dashboard_idle_minutes)
        print("sarab: settings changed from the dashboard", flush=True)
        return ("ok", _l("saved", lang))
