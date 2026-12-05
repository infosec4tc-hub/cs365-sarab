# FAQ

**Is this a honeypot?**
Yes, a low-interaction one, with three additions: doors and scoring aimed at AI-driven agents, advice on what to
check first, and alerts in plain English and Arabic.

**Does it stop attacks?**
No. It tells you early that someone is trying your doors and what they are after. You still patch.

**Will it slow down my website?**
No. It is a separate machine with its own address. Your real traffic never passes through it.

**How is it different from a web application firewall?**
A firewall sits in front of a real site and filters real traffic. Sarab sits beside your systems and has no real
traffic at all. They do different jobs and work well together.

**Can an attacker tell it is fake?**
A careful person can, with effort. Automated scanners and agents mostly do not check. Sarab does not need to fool
anyone for long: the alarm rings on the first touch.

**How sure is the "AI agent" verdict?**
It is a likelihood based on behaviour. See the known limits in [detection.md](detection.md).

**Do I need a GPU or an AI model to run it?**
No. Sarab uses no AI model. It recognises AI-driven behaviour with rules.

**What does it cost to run?**
One small VPS or an old mini PC. 512 MB of RAM is enough.

**Can I run it inside my office network instead of on the internet?**
Yes. Inside the network it catches an attacker, or malware, that is already in and looking around. Internal
alerts are rare and very serious.

**Can I use it for industrial (OT) networks?**
The Modbus door and the controller page work the same way inside an OT network. Any read or write on them means
something is scanning where it should not. Place it so that it cannot reach real controllers.

**Is my data sent to InfoSec4TC?**
No. Sarab sends nothing anywhere except to the webhook or Telegram chat that you configure.

**Can I use it in my company or for my customers?**
In your own company, to protect your own systems: yes, free of charge. For your customers, as a paid product or
a paid service: only with a commercial licence from InfoSec4TC FZE. In every case the credit "CS365 Sarab by
InfoSec4TC FZE" must stay.

**Can I call my product "Sarab"?**
No. The code is readable, the name is not yours to use. See [TRADEMARKS.md](../TRADEMARKS.md).
