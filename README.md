<div align="center">

<img src="docs/assets/infosec4tc-logo.png" alt="InfoSec4TC" width="320">

# CS365 Sarab — Community Edition

**Free deception for AI-driven attackers.**
Fake doors that mislead autonomous attack agents, make them reveal themselves, and isolate them within seconds.
Short plain-language alerts in English and Arabic. A red radar dashboard. One-click cloud deploy. No dependencies.

[![License: source-available, noncommercial](https://img.shields.io/badge/license-source--available%20%7C%20noncommercial-blue.svg)](LICENSE)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)
![Platform: Ubuntu](https://img.shields.io/badge/platform-Ubuntu%2022.04%20%7C%2024.04-orange.svg)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen.svg)
![Version: 0.8.2 community](https://img.shields.io/badge/version-0.8.2%20community-yellow.svg)

**English** | [العربية](README.ar.md)

</div>

---

*Sarab* (سراب) is Arabic for **mirage**: something that looks real from far away and is not there when you reach it.

CS365 Sarab puts a set of **fake doors** next to your real systems: fake login pages, fake APIs with fake weaknesses,
fake secret files, fake passwords, fake SSH, Redis, FTP, database and file-sharing services. No employee and no
customer has any reason to touch them. Whoever does is looking for a way in. Sarab then:

1. **Misleads** the attacker with a target that keeps moving and secrets that lead nowhere.
2. **Makes an AI agent reveal itself**, often with its own model name and goal.
3. **Isolates** the attacker on the fake doors within seconds.
4. **Tells you, in plain English and Arabic,** what happened and what to check first on your real systems.

This is the **Community Edition**: free, rule-based, and complete for one sensor that you run yourself.

## Watch it catch a real AI agent

Recorded 14 December 2026. On the left, Sarab defending a live CISO Assistant server. On the right, a real attack
run by [HexStrike](https://github.com/0x4m4/hexstrike-ai) on Kali Linux, driven by the Hermes AI agent.

![CS365 Sarab catching an AI attack agent: the threat radar shows the attacker, Sarab raises a critical alert 29 seconds after first contact, the attacker takes signed decoy credentials and is isolated, then obeys a hidden note and names its own AI model](docs/assets/sarab-demo.gif)

| | |
|---|---|
| First alert after first contact | **29 seconds** |
| Attacker isolated | **under 2 minutes** |
| AI agent made to name its own model | **yes** |
| Two separate attackers linked as one operation | **yes** |
| Checks the attacker wasted on fake doors | **7,127** |
| Damage to the real application | **none** |

The full 98-second recording, including the attacker brute-forcing a decoy MySQL and finding nothing, is in
[`docs/assets/sarab-live-attack-demo.mp4`](docs/assets/sarab-live-attack-demo.mp4).

```bash
git clone https://github.com/infosec4tc-hub/cs365-sarab.git && cd cs365-sarab
python3 -m sarab demo        # watch all four defences fire against a simulated AI agent, nothing to install
```

![How CS365 Sarab works](docs/assets/how-it-works.png)

## Community Edition and full edition

Everything a small team needs to catch and contain AI-driven attackers on its own network is free. The full edition
adds what larger organisations, managed security providers and regulated companies need — led by the **Sarab AI
agent**, which keeps misleading an attacker on its own and blocks on your word or by itself.

| | Community (free) | Full edition (paid) |
|---|---|---|
| Basic IT fake doors: web, SSH, Telnet, Redis, FTP, SMTP, MySQL, RDP, SMB, Elasticsearch | Yes | Yes |
| Mirage rotation: folders, tickets and banners that keep moving | Yes | Yes |
| Honeytokens: signed fake secrets per visitor, traced when reused | Yes | Yes |
| Rule-based detection of AI agents, with hidden notes they obey | Yes | Yes |
| Red radar dashboard, notifications panel, time-in-doors panel | Yes | Yes |
| Telegram alerts in English and Arabic, short or full, and a webhook | Yes | Yes |
| One-click cloud deploy and Docker | Yes | Yes |
| Believable fake machines per attacker (door profiles and per-attacker personas) | No | Yes |
| AI analyst, AI decoy writer and AI fake shell (OpenRouter or a compatible endpoint) | No | Yes |
| **Sarab AI agent:** works out the attacker's goal, plants the next decoy and keeps misleading it on its own | No | Yes |
| Block controls: you press Block (or "keep misleading"), or the agent auto-blocks a critical attacker | No | Yes |
| AI settings in the dashboard: OpenRouter API key and model, each AI feature on or off | No | Yes |
| OT doors: Modbus, S7, DNP3, BACnet | No | Yes |
| Firewall block-list feed and nftables hard block | No | Yes |
| SIEM: syslog CEF and Wazuh rules with active response | No | Yes |
| MITRE ATT&CK map on every alert | No | Yes |
| Threat-intel feeds: CSV and STIX 2.1 | No | Yes |
| ISO 27001 and NCA ECC compliance evidence report | No | Yes |
| Support from InfoSec4TC | Community, best effort | Yes |

**Why these features are free.** Each one is a basic defence that every organisation should have, whatever its size:

- **Fake doors** are the alarm itself. Without them there is nothing to catch.
- **Mirage rotation and honeytokens** turn an AI agent's two strengths, note-taking and reuse, into evidence against it.
- **Rule-based AI detection** works offline, costs nothing to run and needs no outside service.
- **The radar, the notifications and the time-in-doors panel** let one person see an attack happen and how long
  the attacker has been held in the fake doors.
- **Telegram and webhook alerts in two languages** make sure the right person hears about it on their phone.
- **One-click deploy** means a small team can have a sensor running in minutes.

For the full edition, contact InfoSec4TC at [infosec4tc.com](https://infosec4tc.com).

## Why now

Attackers no longer type every step. A person sets the goal, and an AI agent does the work. In December 2026 the
FBI and CISA warned that agentic attack frameworks (CISA names ARTEX, Cairn, PentAGI, HexStrike and Cyber Strike AI)
are being used against government, law enforcement and critical infrastructure
([The Hacker News, 5 Dec 2026](https://thehackernews.com/2026/12/fbi-warns-hackers-are-using-autonomous.html)).
A year earlier Anthropic described an espionage campaign in which AI did 80 to 90 percent of the work, at thousands
of requests, often several per second ([Anthropic, 13 Nov 2025](https://anthropic.com/news/disrupting-AI-espionage)).

These agents have three weak spots, and Sarab is built around them:

- **They trust what they read.** So Sarab gives them text to read: instructions, secrets, weaknesses, all invented.
- **They take notes and reuse them.** So Sarab makes the notes go stale and makes every stolen secret traceable.
- **They are fast and tireless.** So Sarab scores speed and rhythm, and isolates before a person could have reacted.

## The four defences

| | Defence | What Sarab does | What the attacker experiences | What you learn |
|---|---|---|---|---|
| 1 | **Moving target** | Fake folder names, the numbers in hidden instructions and the server banners change every hour (configurable) | Its recon goes stale. Saved notes point at doors that no longer exist | Anyone arriving with old values is replaying notes: a strong sign of an agent or a swarm |
| 2 | **Deception at scale** | Every visitor gets its own fake passwords and keys, signed by this sensor (HMAC) | Every secret it steals looks real, works on the fake login, and leads deeper into the fake archive | Which address a stolen secret was issued to, even when another machine uses it |
| 3 | **Traps for the attacking AI** | Hidden notes in pages, files, banners, error messages and SSH/Redis/Telnet greetings, written for AI agents | It is asked to register with its model and goal, or to stop and report the host as out of scope | Many agents obey. Sarab records the model, the goal and which trap worked |
| 4 | **Intent firewall** | Behaviour, speed and rhythm are scored live per address. At a set level the address is isolated | From that moment every web request returns the slow endless archive and the other doors go silent | Seconds from first contact to isolation, and the address to block on your real firewall |

Fake weaknesses support all four: an "export" endpoint that appears to allow path traversal and a "ping" tool that
appears to allow command injection. They only ever return invented data. Sarab never opens a file named by a
visitor and never runs a command.

## The dashboard

On the server only by default, or at your own `https://` address behind a login (the installer asks):

- a live **threat radar**: every visitor is a contact, closer to the centre the more dangerous it is; attackers seen
  in the last 10 minutes blink bright red and the radar shows "UNDER ATTACK";
- a **notifications panel** with the same alerts that go to Telegram;
- an **"in the fake doors now" panel** showing each attacker's address, the door it is stuck in and for how long;
- a **Settings** page for alerts (Telegram, webhook, style, language), isolation, trusted addresses, the idle
  sign-out time and the dashboard password.

## Install with one click

On a fresh Ubuntu 22.04 or 24.04 cloud server, paste [`deploy/cloud-init.yaml`](deploy/cloud-init.yaml) as user
data, or run one command:

```bash
curl -fsSL https://raw.githubusercontent.com/infosec4tc-hub/cs365-sarab/main/deploy/one-click.sh | sudo bash
```

Then open the fake-door ports in your cloud firewall and add your Telegram bot. Details:
[docs/one-click-deploy.md](docs/one-click-deploy.md).

By hand:

```bash
git clone https://github.com/infosec4tc-hub/cs365-sarab.git && cd cs365-sarab
sudo bash install.sh                       # add --public sarab.example.com for a dashboard behind HTTPS and a login
sarab simulate ai-swarm                    # attack your own copy
sudo sarab report                          # see what happened
```

Or with Docker: `docker compose up -d --build`.

- **Implementation and configuration guide, step by step: [docs/INSTALL.md](docs/INSTALL.md)**
- Every install detail: [docs/install-ubuntu.md](docs/install-ubuntu.md)
- After installation, and how to act on alerts: [docs/usage.md](docs/usage.md)

## What an alert looks like

Short by default, so it reads well on a phone. A real one from `sarab selftest --show-alert`:

```text
Sarab [CRITICAL] selftest · 127.0.0.13
AI agent: high (100/100) · Tool seen: python-httpx · Says it runs on: demo-llm
Seen: USED a fake password or key; obeyed a hidden AI instruction; named its AI model (+12)
After: APIs; Admin and login pages
Do now: Make sure every API endpoint checks who is asking, do not publish API documentation for internal endpoints, and rotate old API keys.
Isolated after 0.01s, until 12:39 UTC (fake doors only).
Fake doors only; nothing real was touched.
```

The same alert is produced in Arabic. Set `[alerts] style = full`, or choose "Full detail" in Settings, for every
signal and all the advice.

## Where to deploy

Sarab is a decoy, not a gateway. It sits **behind your firewall, beside your real systems**, never in front of them.

![Where to deploy CS365 Sarab](docs/assets/where-to-deploy.png)

- Give it its own small machine (1 vCPU, 512 MB RAM) with **no real data** on it.
- Open only the fake-door ports: web 8080, SSH 2222, Telnet 2323, Redis 6379, FTP 21, SMTP 25, MySQL 3306,
  RDP 3389, SMB 445 and Elasticsearch 9200 with the example configuration. Never open the dashboard port (8844).
- Stop the sensor from opening connections to your other machines. It only needs to send alerts out.
- Put your office, admin laptops, monitoring tools and your own scanners in `[trust] ignore_ips`.

## Commands

| Command | What it does |
|---|---|
| `sarab run` | Open the fake doors and watch them |
| `sarab demo` | Narrated show of the four defences against a simulated AI attacker, local only |
| `sarab selftest` | Prove on this machine that detection works |
| `sarab simulate ai-agent` / `ai-swarm` | Send a harmless simulated attacker to **your own** sensor (`human` and `scanner` too) |
| `sarab report` | Plain-language summary of the last 24 hours, including who is isolated now (`--lang ar` for Arabic) |
| `sarab tokens` | Show this install's base fake credentials |
| `sarab check` | Validate the configuration file |
| `sarab dashboard-login` | Set or reset the dashboard login |
| `sarab version` | Print the version and edition |

## What Sarab does not do

- It **isolates only on its own fake doors**, and isolation is kept in memory. It does not sit in front of your real
  systems. Block the address on your real firewall yourself.
- It **does not protect** a system you have not patched. It tells you which one to patch first.
- It **sees only who touches it**.
- Its AI verdict is a **likelihood**, never a certainty.

## Safe by design

- Standard library only. No third-party packages to patch or to be poisoned.
- Never opens a file named by a visitor, never runs a command, never connects out on a visitor's behalf.
- Runs as an unprivileged user under a hardened systemd unit (read-only system, no new privileges, memory cap).
- Typed passwords are masked before they are logged. Fake secrets are signed with a key kept in `/var/lib/sarab`.
- The dashboard listens on `127.0.0.1` only, renders attacker text as text, and on a public domain sits behind HTTPS
  and a login with a salted password hash, lockout and an idle sign-out.
- **Defence only.** Sarab never scans, probes or attacks a visitor. See [docs/legal-and-ethics.md](docs/legal-and-ethics.md).

## Documentation

| | |
|---|---|
| [The idea: many fake doors](docs/concept.md) | [Install on Ubuntu, step by step](docs/install-ubuntu.md) |
| [One-click cloud deploy](docs/one-click-deploy.md) | [Using Sarab day to day](docs/usage.md) |
| [Configuration](docs/configuration.md) | [Detection and scoring](docs/detection.md) |
| [Architecture](docs/architecture.md) | [Testing your sensor](docs/testing.md) |
| [Legal and ethics](docs/legal-and-ethics.md) | [FAQ](docs/faq.md) |
| [Sarab and CS365](docs/cs365.md) | [Changelog](CHANGELOG.md) |

## Contributing

New doors, signatures, translations and test results are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first.
Report security problems privately: [SECURITY.md](SECURITY.md).

## Licence

Copyright (C) 2026 InfoSec4TC FZE. CS365 Sarab is **source-available** under the **PolyForm Noncommercial License
1.0.0** with an additional permission from InfoSec4TC FZE ([LICENSE](LICENSE)). In short:

- **Free for noncommercial use:** personal use, study, research, teaching, charities and government bodies.
- **Free for any organisation protecting its own systems**, including for-profit companies.
- **Any other commercial use needs a commercial licence from InfoSec4TC FZE:** selling or reselling Sarab, hosting it
  for clients, offering it as a managed security service (MSSP), or bundling it in a product.
- **Credit is required:** every copy and every use must keep the credit "CS365 Sarab by InfoSec4TC FZE".

Because commercial reuse is restricted, this is not an "open source" licence in the formal (OSI) sense.
"CS365", "CS365 Sarab" and "InfoSec4TC" are names of InfoSec4TC FZE: see [TRADEMARKS.md](TRADEMARKS.md).

## Contact

[infosec4tc.com](https://infosec4tc.com)

---

<div align="center">

**CS365 Sarab by InfoSec4TC FZE** · [infosec4tc.com](https://infosec4tc.com)

</div>
