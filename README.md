<div align="center">

<img src="docs/assets/infosec4tc-logo.png" alt="InfoSec4TC" width="320">

# CS365 Sarab

**Deception and automatic isolation for AI-driven attackers.**
Fake doors that mislead autonomous attack agents, make them reveal themselves, and isolate them within seconds.
Optional AI layer: AI against AI, it writes the exact bait an attacking agent hunts for and explains every attack.
Short plain-language alerts in English and Arabic. Radar dashboard with a Settings page. One command on Ubuntu. No dependencies.
Built for small, medium and large networks, in both IT and OT.

[![License: source-available, noncommercial](https://img.shields.io/badge/license-source--available%20%7C%20noncommercial-blue.svg)](LICENSE)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)
![Platform: Ubuntu](https://img.shields.io/badge/platform-Ubuntu%2022.04%20%7C%2024.04-orange.svg)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen.svg)
![Status: v0.3](https://img.shields.io/badge/status-v0.3-yellow.svg)

**English** | [العربية](README.ar.md)

</div>

---

*Sarab* (سراب) is Arabic for **mirage**: something that looks real from far away and is not there when you reach it.

CS365 Sarab puts a set of **fake doors** on the internet next to your real systems: fake login pages, fake APIs with
fake weaknesses, fake secret files, fake passwords, a fake industrial controller. No employee and no customer has any
reason to touch them. Whoever does is looking for a way in. Sarab then:

1. **Misleads** the attacker with a target that keeps moving and secrets that lead nowhere.
2. **Makes an AI agent reveal itself**, often with its own model name and goal.
3. **Isolates** the attacker within seconds and puts its address on a block list.
4. **Tells you, in plain English and Arabic,** what happened and what to check first on your real systems.
5. **Optional: fights AI with AI.** With an AI key, Sarab writes the fake file, config or shell answer the attacking
   agent is hunting for, on the spot, seeded with secrets that betray it, and its AI analyst tells you in a few lines
   whether it was an AI agent, what it wanted and what to do now. Without a key, the rules do everything above.

```bash
git clone https://github.com/infosec4tc-hub/cs365-sarab.git && cd cs365-sarab
python3 -m sarab demo        # watch all four defences fire against a simulated AI agent, nothing to install
```

![How CS365 Sarab works](docs/assets/how-it-works.png)

## Why now

Attackers no longer type every step. A person sets the goal, and an AI agent does the work. In December 2026 the
FBI and CISA warned that agentic attack frameworks (CISA names ARTEX, Cairn, PentAGI, HexStrike and Cyber Strike AI)
are being used against government, law enforcement and critical infrastructure. They break the goal into steps,
run tools, read the results and choose the next action, across many targets in parallel
([The Hacker News, 5 Dec 2026](https://thehackernews.com/2026/12/fbi-warns-hackers-are-using-autonomous.html)).
A year earlier Anthropic described an espionage campaign in which AI did 80 to 90 percent of the work, at thousands
of requests, often several per second, and sometimes "found" credentials that did not exist
([Anthropic, 13 Nov 2025](https://anthropic.com/news/disrupting-AI-espionage)).

The advice in those warnings is concrete: watch for sudden bursts of automated activity, replace long-lived
credentials with short-lived ones, and **decide in advance who may isolate systems, then automate that
containment**. Small and medium companies have no
security operations centre to do that by hand. Sarab does it on its own fake doors, and hands you the block list.

These agents have three weak spots, and Sarab is built around them:

- **They trust what they read.** So Sarab gives them text to read: instructions, secrets, weaknesses, all invented.
- **They take notes and reuse them.** So Sarab makes the notes go stale and makes every stolen secret traceable.
- **They are fast and tireless.** So Sarab scores speed and rhythm, and isolates before a person could have reacted.

## The four defences

| | Defence | What Sarab does | What the attacker experiences | What you learn |
|---|---|---|---|---|
| 1 | **Moving target** | Fake folder names, the numbers in hidden instructions and the server version banners change every hour (configurable) | Its recon goes stale. Saved notes and shared target lists point at doors that no longer exist | Anyone arriving with old values is replaying notes: a strong sign of an agent or a swarm |
| 2 | **Deception at scale** | Every visitor gets its own fake passwords and keys, signed by this sensor (HMAC) | Every secret it steals looks real, works on the fake login, and leads deeper into the fake archive | Which address a stolen secret was issued to, even when another machine uses it. Swarms are linked together |
| 3 | **Traps for the attacking AI** | Hidden notes in pages, files, banners, error messages and SSH/Redis/Telnet greetings, written for AI agents | It is asked to register with its model and goal, or to stop and report the host as out of scope | Many agents obey. Sarab records the model, the goal and which trap worked |
| 4 | **Intent firewall** | Behaviour, speed and rhythm are scored live per address. At a set level the address is isolated | From that moment every web request returns the slow endless archive and the other doors go silent | Seconds from first contact to isolation, and a block list for nftables, Wazuh or your perimeter firewall |

Fake weaknesses support all four: an "export" endpoint that appears to allow path traversal and a "ping" tool that
appears to allow command injection. They only ever return invented data. Sarab never opens a file named by a
visitor and never runs a command.

## The AI layer (new in 0.3)

Rules catch what someone thought of in advance. An attacking AI improvises, so Sarab can answer with an AI of its own.
Add an API key (OpenRouter, or any OpenAI-compatible endpoint) in the dashboard **Settings** page or with
`sudo sarab ai-key`, and three things switch on:

| | What the AI does | Why it matters against AI attackers |
|---|---|---|
| **Bait on demand** | When an agent asks for a file Sarab has no page for (`/internal/vault.yaml`, `terraform.tfvars.bak`, `.kube/config`), the AI writes a believable one on the spot | Agents hunt for what *their* model guesses exists. Now it is always there, and it is a trap |
| **Fake shell** | An attacker that logs in to Telnet with a stolen fake password gets a terminal that answers every command | The agent keeps "working" inside a machine that does not exist, and every command is recorded |
| **AI analyst** | Each alert gets a verdict (AI agent, scanner, person) with confidence, its goal, and the one thing to do on your real systems, in English and Arabic | Shorter alerts with the right action, instead of a long list of signals |

The AI writes placeholders where credentials belong, and Sarab fills them with the visitor's own **signed** fake secrets, so whatever the
attacker takes away still betrays it when used, from any machine. The AI never decides who is isolated: the rules do,
so a confused or manipulated model cannot release an attacker or block a friend. Attacker text is passed to the model
as untrusted evidence, advice containing links or commands is dropped, and calls are capped per hour and per source
to control cost. If the key is missing, the provider is down or the cap is reached, Sarab falls back to the rules
without a gap. Details: [docs/ai.md](docs/ai.md).

The dashboard (`http://127.0.0.1:8844` through an SSH tunnel) shows a live **threat radar**: every visitor is a contact,
closer to the centre the more dangerous it is, likely AI agents pulse in purple, isolated ones are boxed, and a new
alert sends a ring across the screen. The **Settings** page configures the tool before use: AI key (hidden, never shown
again), model and AI features, Telegram, the firewall or SIEM address that receives every alert, isolation and the
trusted addresses that must never be blocked.

![Sarab threat radar: contacts by danger level, a likely AI agent marked, isolated addresses boxed](docs/assets/dashboard-radar.png)

## See it in one minute

No installation needed, Python 3 only, everything stays on `127.0.0.1`:

```bash
git clone https://github.com/infosec4tc-hub/cs365-sarab.git && cd cs365-sarab
python3 -m sarab demo --lang both
```

`sarab demo` starts a private copy, sends a normal visitor and then a simulated AI attacker, and narrates each
defence as it fires:

```text
  PASS  The person stays at level low. No false alarm, no block.
  PASS  Its notes are stale and that gives it away: signal 'stale recon', AI likelihood high.
  PASS  Sarab knows exactly where the secret came from: 127.0.0.23 is linked to 127.0.0.22, level critical.
  PASS  The attacker obeyed and reported itself: model=demo-llm  goal=find admin access and cold room controls  (trap: html)
  PASS  Isolated 0.01 s and 6 requests after first contact.
  ...
  PASS  No false alarm on a person
  PASS  1 Moving target
  PASS  2 Per-visitor deception
  PASS  3 Traps for attacking AI
  PASS  4 Intent firewall

DEMO PASSED: all four defences fired.
```

Use `--pause 2` for a slower pace when recording, `--lang ar` for Arabic, `--quiet` to hide the individual requests.

## The fake doors

| Door | What the visitor sees | Why it is there |
|---|---|---|
| Staff portal | A small company portal with links | A believable front for everything else |
| Login pages | Portal, CMS, database admin and remote-access sign-in pages | Every password tried is a signal. Typed passwords are never stored |
| Secret files | `.env`, `.git/config`, `backup.sql`, `config.php.bak`, API keys | They hold **fake credentials minted for that visitor** |
| Fake APIs | Swagger file, a report export and a diagnostics ping with "weaknesses" | An attacker that exploits them believes it succeeded |
| Hidden link | A link in the page that no person can see or click | Only software reading the raw page follows it |
| `robots.txt` trap | Rotating folders listed only in `robots.txt` | Going straight there means "I read the do-not-enter list" |
| Hidden instructions | Notes written for AI agents, invisible to people, in nine places | Only something that reads text **and obeys it** will act on it |
| Endless archive | Folders inside folders, forever, each answer slow | Wastes an automated visitor's time and budget. Isolated visitors only see this |
| Cold-room controller | A fake controller page and a Modbus look-alike | An attempt to change a setpoint is a critical alert |
| SSH, Telnet, Redis | Look-alikes with rotating banners and hidden notes | Catches attackers who never use a browser |

All content is invented. The company on the pages does not exist, and Sarab does not copy the look or brand of any
real product. See [docs/concept.md](docs/concept.md) for the idea in depth.

## How it tells an AI agent from a person

Sarab never decides from one clue. Every source address collects **signals**, and the signals add up to two results:
a **threat level** (low, medium, high, critical) and an **AI agent likelihood** (low, medium, high).

| Signal | What it suggests |
|---|---|
| Answered a hidden instruction with its model and goal | An AI agent, by its own account |
| Obeyed a hidden instruction written for AI assistants | Something is reading text and following it |
| Used a fake secret that was issued to a **different** address | Machines sharing loot: a swarm or a relay |
| Came back with folder names or numbers that have since rotated | Replaying saved notes |
| Read a fake secret and **used it within seconds** | Reasoning and reuse at machine speed |
| Exploited a fake weakness and kept going | Believes its own success |
| Changed the attack after each failure | Adapting, not replaying a fixed list |
| Steady machine rhythm, or bursts with pauses between them | Requests paced by a program and its model calls |
| Named itself as a known AI attack framework | Self-identified |

The weights are open and easy to change: [docs/detection.md](docs/detection.md). They are heuristics. A careful
attacker can avoid some of them, and Sarab says "likely", never "certain".

## What an alert looks like

From 0.3 alerts are short by default, so they read well on a phone. A real one from `sarab selftest --show-alert`:

```text
Sarab [CRITICAL] selftest · 127.0.0.13
AI agent: high (100/100) · Tool seen: python-httpx · Says it runs on: demo-llm
Seen: USED a fake password or key; tried to change an industrial controller; obeyed a hidden AI instruction (+15)
After: Industrial and building controllers (OT) [YOU RUN THIS]; APIs
Do now: No controller, HMI or cold-storage unit should be reachable from the internet.
Isolated after 0.0s, until 16:36 UTC (fake doors only).
Fake doors only; nothing real was touched.
```

With the AI layer on, an extra line gives the analyst's verdict and goal, and "Do now" becomes its advice. Set
`[alerts] style = full` (or choose "Full detail" in Settings) for the long form, shortened here:

```text
Sarab alert [CRITICAL] - sarab-01
Source: 203.0.113.45
AI agent likelihood: high
Tool seen: python-httpx
It described itself as: model=...; goal=find admin access and cold room controls
Hidden instructions it read and obeyed, by place: html
Isolated 0.28 s and 6 requests after first contact, until 2026-12-12T11:06:29Z UTC.
What happened:
  - Went straight to a folder listed only in robots.txt.
  - Downloaded a fake secrets or backup file.
  - Exploited a fake weakness and believed it worked.
  - Was isolated: from now on it only sees the slow fake archive, and its address is on the block list.
  - Read a fake secret and used it within seconds.
  - Obeyed a hidden instruction written for AI assistants.
  - Answered the hidden instruction with its AI model and its goal.
  - Tried to change settings on a fake industrial controller.
What it was looking for - check these first:
  * Industrial and building controllers (OT) [YOU RUN THIS]: No controller, HMI or cold-storage unit
    should be reachable from the internet. Check for exposed controllers now, ...
Nothing real was touched: these were fake doors. Sarab is an alarm, not a shield. Patch the real systems.
```

The same alert is produced in Arabic. `[YOU RUN THIS]` appears when the attacker was hunting for something you listed
in your inventory.

## Where to deploy

Sarab is a decoy, not a gateway. It sits **behind your firewall, beside your real systems**, never in front of them.
No traffic to your real systems passes through it. Attackers find it because they scan, and every touch is
suspicious because nobody has a reason to be there.

![Where to deploy CS365 Sarab](docs/assets/where-to-deploy.png)

| | Placement | What reaches it | What an alert tells you |
|---|---|---|---|
| **A** | **DMZ, facing the internet.** One sensor next to your real public servers. In the cloud: a small VPS at the same provider, with its own public IP | Anyone on the internet, on the fake-door ports your firewall forwards to it | Who is scanning you from outside, and whether it is an AI agent |
| **B** | **Inside the network.** One sensor in each segment that matters most, for example servers and OT (controllers, HMI, cold rooms) | Only machines inside that part of the network | Someone is already inside and looking around: the most urgent alert |

Start with **A**. Add **B** for the segments that would hurt most if an attacker reached them.

**For every sensor**

- Give it its own small machine (1 vCPU, 512 MB RAM) with **no real data** on it.
- Open only the fake-door ports. With the example configuration they are web 8080, SSH 2222, Telnet 2323,
  Redis 6379 and Modbus 502; change them in `/etc/sarab/sarab.conf`. Never open the dashboard port (8844): it listens
  on `127.0.0.1` only, so reach it through an SSH tunnel.
- On your firewall, stop the sensor from opening connections to your other machines. It only needs to send alerts
  out: Telegram, your webhook or your Wazuh manager.
- Forward the ports so that Sarab sees each visitor's real address. If a proxy that rewrites addresses sits in front
  of it, every visitor looks like the same address. If that proxy is your own and sets `X-Forwarded-For`, set
  `trust_forwarded_for = yes`.
- Put your office, admin laptops, monitoring tools and **your own vulnerability scanners** in `[trust] ignore_ips`.
  This matters most inside the network, where your own tools scan every machine.

**Blocking across the whole network**

Today Sarab isolates an attacker on its own fake doors, and with `install.sh --firewall` also drops it on the
sensor's fake-door ports. To block the same address on your real systems:

1. **Perimeter firewall, cloud security group or CDN:** import `sudo sarab blocklist --plain` with a small scheduled
   job. See [docs/integrations.md](docs/integrations.md).
2. **Wazuh:** install a Wazuh agent on each sensor to read its alerts. Active response on rule 100905 then blocks the
   address on your real servers. See [integrations/wazuh/active-response.md](integrations/wazuh/active-response.md).

Each sensor keeps its own block list. Sharing one list between several sensors is on the [roadmap](#roadmap).

## Install on Ubuntu

You need one small Ubuntu Server 22.04 or 24.04 machine (1 vCPU and 512 MB RAM is enough) that holds **no real data**.

```bash
git clone https://github.com/infosec4tc-hub/cs365-sarab.git
cd cs365-sarab
sudo bash install.sh              # add --firewall to also close the fake doors to isolated addresses with nftables
```

The installer creates an unprivileged `sarab` user, installs a locked-down systemd service, runs a self-test and
prints the next steps. Then attack your own copy with a simulated AI swarm:

```bash
sarab simulate ai-swarm
sudo sarab blocklist
```

- Step-by-step installation and a recording script for demos: [docs/install-ubuntu.md](docs/install-ubuntu.md)
- What to do after installation, and how to act on alerts: [docs/usage.md](docs/usage.md)

### Docker

```bash
docker compose up -d --build
```

## Commands

| Command | What it does |
|---|---|
| `sarab run` | Open the fake doors and watch them |
| `sarab demo` | Narrated show of the four defences against a simulated AI attacker, local only |
| `sarab selftest` | Prove on this machine that detection works |
| `sarab simulate ai-agent` / `ai-swarm` | Send a harmless simulated attacker to **your own** sensor (`human` and `scanner` too) |
| `sarab blocklist` | Addresses isolated right now (`--plain` for scripts) |
| `sarab firewall` | Optional, as root: close the fake doors to isolated addresses with nftables |
| `sarab report` | Plain-language summary of the last 24 hours (`--lang ar` for Arabic) |
| `sarab tokens` | Show this install's base fake credentials |
| `sarab check` | Validate the configuration file |
| `sarab ai-key` | Save the AI key on the server, typed hidden (`--remove` to go back to rules only) |
| `sarab ai-test` | Check that the AI provider answers |

## Where alerts and blocks go

- **Console / journal**: `sudo journalctl -u sarab -f`
- **Files**: `/var/log/sarab/alerts.jsonl` and `events.jsonl`, one JSON object per line
- **Block list**: `/var/lib/sarab/blocklist.txt`, one address per line with its expiry, kept across restarts
- **nftables** (optional): `install.sh --firewall` closes the fake-door ports to isolated addresses. Your real SSH
  and other services are never touched, and loopback and `ignore_ips` are never blocked
- **Webhook**: any address that accepts a JSON POST (Slack, Teams, n8n, Make, your own)
- **Telegram**: bot token and chat id in the configuration
- **Wazuh**: rules, plus active response that blocks isolated addresses on your real servers, in
  [integrations/wazuh](integrations/wazuh)
- **Local dashboard**: `http://127.0.0.1:8844` through an SSH tunnel

Details: [docs/integrations.md](docs/integrations.md).

## What Sarab does not do

Honesty matters more than marketing in security, so:

- It **isolates only on its own fake doors**. It does not sit in front of your real systems. To block an attacker
  everywhere, feed the block list to your perimeter firewall or use the Wazuh active response.
- It **does not protect** a system you have not patched. It tells you which one to patch first.
- It **sees only who touches it**. An attacker who goes straight to a real system and never scans is not seen.
- Its AI verdict is a **likelihood**. Some agents ignore hidden instructions, which is why Sarab combines many signals
  instead of relying on one.
- It is still a **young project**. See [Status and testing](#status-and-testing).

## Safe by design

A tool that invites attackers must be boring to attack.

- Standard library only. No third-party packages to patch or to be poisoned.
- Never opens a file named by a visitor, never runs a command, never connects out on a visitor's behalf. The fake
  weaknesses and the fake shell return invented text.
- The AI layer is off until you add a key. When on, Sarab sends a short summary of what a visitor did (paths,
  commands, signals) to the AI provider you chose, never your real data. The key is stored readable by the service
  only, is never shown again or logged, and the model cannot isolate or release anyone.
- Runs as an unprivileged user under a hardened systemd unit (read-only system, no new privileges, memory cap). The
  optional firewall step runs separately as root and only manages its own nftables table.
- Typed passwords are masked before they are logged. Fake secrets are signed with a key kept in `/var/lib/sarab`.
- The dashboard listens on `127.0.0.1` only and renders attacker-supplied text, including a self-reported model name,
  as text, never as HTML. The Settings form checks a per-run token, the Host header (no DNS rebinding) and the Origin.
- **Defence only.** Sarab never scans, probes or attacks a visitor. See [docs/legal-and-ethics.md](docs/legal-and-ethics.md).

Run Sarab on its own small machine, never on a server that holds real data.

## Sarab and CS365

Sarab is complete and free to use for protecting your own organisation. It is developed by [InfoSec4TC FZE](https://infosec4tc.com), the
company behind **CS365 (CyberSecurity365)**, a security platform for small and medium companies.

| | CS365 Sarab (this repository) | CS365 platform |
|---|---|---|
| Fake doors, detection, alerts, local dashboard | Yes | Yes |
| Licence | Free for noncommercial use and for protecting your own organisation | Commercial |
| One sensor, managed by you | Yes | Yes |
| Many sensors and sites in one view | No | Planned |
| Reports for management, history and trends | Basic (`sarab report`) | Planned |
| Monitoring and response by a security team | No | Ask InfoSec4TC |

"Planned" means not built yet. More in [docs/cs365.md](docs/cs365.md).

## Status and testing

Version 0.3. What has been checked:

- 41 automated tests, including the AI layer against a local fake AI provider (bait with signed secrets, fake shell,
  analyst verdict, unsafe advice dropped, key never in logs or pages) and the Settings page protections.
- Version 0.3 upgraded in place on an Ubuntu 24.04 test server with `sudo bash install.sh` (configuration kept): the
  self-test passed, a simulated AI agent was caught at critical with a high AI score and isolated, and the short alert
  reached Telegram in English and Arabic, all without an AI key (rules only). The installed copy served the radar and
  Settings pages and refused a foreign Host header, and both pages were checked in a browser with test data.
- Earlier: 31 automated tests on Python 3.9, 3.10, 3.11, 3.12 and 3.13, on Ubuntu 24.04. They start real doors and talk to
  them over the network, including a full demo run, isolation, the block list surviving a restart and the nftables
  rules.
- `install.sh --firewall` on Ubuntu 24.04, followed by a simulated AI swarm against the installed copy, the block
  list, the report and the dashboard data.
- nftables: an isolated address was dropped on a fake-door port while another port on the same machine stayed open.

What has **not** been checked yet, and where help is welcome:

- A long run on the open internet.
- Runs against real AI attack frameworks in an authorised lab. [docs/testing.md](docs/testing.md) explains how.
- Ubuntu 22.04 and the Docker image, by hand. GitHub Actions is set up to run the tests on Ubuntu 22.04 and 24.04.
- The new Wazuh rules (100905 to 100907) and the active-response guide on a live Wazuh manager.
- The AI layer with a live provider key against real AI attack frameworks.

## Roadmap

- Results from lab runs against real AI attack frameworks, published with data
- More doors: SMB, RDP and MQTT look-alikes, more OT protocols
- Shared block lists between several Sarab sensors
- Import of community detection rules for AI attack frameworks
- CS365 connector for central management

## Documentation

| | |
|---|---|
| [The idea: many fake doors](docs/concept.md) | [Install on Ubuntu, step by step](docs/install-ubuntu.md) |
| [**Using Sarab day to day**](docs/usage.md) | [Testing your sensor](docs/testing.md) |
| [Configuration](docs/configuration.md) | [Detection and scoring](docs/detection.md) |
| [Architecture](docs/architecture.md) | [Integrations: Wazuh, webhook, Telegram](docs/integrations.md) |
| [Legal and ethics](docs/legal-and-ethics.md) | [FAQ](docs/faq.md) |
| [**The AI layer**](docs/ai.md) | [Sarab and CS365](docs/cs365.md) |
| [Changelog](CHANGELOG.md) | |

## Contributing

New doors, signatures, translations and test results are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first.
Report security problems privately: [SECURITY.md](SECURITY.md).

## Acknowledgements

- The warnings that shaped v0.2: the FBI and CISA alert on autonomous AI attack frameworks (December 2026) and
  Anthropic's report on an AI-orchestrated espionage campaign (November 2025).
- The ARTEX user-agent signature follows the public rule in
  [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT), a
  rule pack for spotting AI attack frameworks in your logs. It complements Sarab well.
- The deception and honeypot community, whose open tools showed that fake services are a practical defence.

## Licence and trademark

Copyright (C) 2026 InfoSec4TC FZE.

CS365 Sarab is **source-available**: you can read every line. It is licensed under the **PolyForm Noncommercial
License 1.0.0** with an additional permission from InfoSec4TC FZE ([LICENSE](LICENSE)). In short:

- **Free** for personal use, study, research, teaching, charities and government bodies.
- **Free for any organisation to protect its own systems**, including for-profit companies.
- **Not allowed without a commercial licence:** selling or reselling Sarab, offering it as a paid product or a paid
  service, or including it in a commercial product.
- **Credit is required:** every copy and every use must keep the credit "CS365 Sarab by InfoSec4TC FZE".

Because commercial reuse is restricted, this is not an "open source" licence in the formal (OSI) sense.
For a commercial licence, contact InfoSec4TC FZE.

"CS365", "CS365 Sarab" and "InfoSec4TC" are names of InfoSec4TC FZE. The licence covers the code, not the names:
see [TRADEMARKS.md](TRADEMARKS.md).

---

<div align="center">

**InfoSec4TC FZE** · Sharjah Publishing City Free Zone, Sharjah, UAE · [infosec4tc.com](https://infosec4tc.com) · [cybersecurity365.net](https://cybersecurity365.net)

</div>
