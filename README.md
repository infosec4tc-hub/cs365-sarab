<div align="center">

<img src="docs/assets/infosec4tc-logo.png" alt="InfoSec4TC" width="320">

# CS365 Sarab

**Fake doors that expose and mislead automated and AI-driven attackers.**
Plain-language alerts in English and Arabic. One command on Ubuntu.

[![License: source-available, noncommercial](https://img.shields.io/badge/license-source--available%20%7C%20noncommercial-blue.svg)](LICENSE)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)
![Platform: Ubuntu](https://img.shields.io/badge/platform-Ubuntu%2022.04%20%7C%2024.04-orange.svg)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen.svg)
![Status: early release](https://img.shields.io/badge/status-early%20release%20v0.1-yellow.svg)

**English** | [العربية](README.ar.md)

</div>

---

*Sarab* (سراب) is Arabic for **mirage**: something that looks real from far away and is not there when you reach it.

CS365 Sarab puts a set of **fake doors** on the internet next to your real systems: fake login pages, a fake VPN
portal, fake secret files, fake passwords, a fake industrial controller. No employee and no customer has any reason
to touch them. Whoever does is looking for a way in. Sarab then does three things:

1. **Raises the alarm** in plain language, in English and Arabic.
2. **Says whether the visitor behaves like an AI agent**, a classic scanner, or a person.
3. **Tells you what to check first** on your real systems, based on what the visitor was hunting for.

While it does that, it keeps the visitor busy with slow answers and an archive that never ends.

> **Sarab is an alarm, not a shield.** It does not block attacks and it does not replace patching.
> It tells you early that someone is at the fence, and which gate they are trying.

![Sarab dashboard](docs/assets/dashboard-en.png)

## Why this exists

Attack tools driven by AI models can now scan a target, read what they find, pick an attack, read the error and try
again, without a person steering each step. Small and medium companies cannot staff a security operations centre to
watch for that. They need something small that:

- installs in minutes and needs no security team,
- stays silent until something is really wrong,
- and explains the alert in words a manager can act on.

Deception is a good fit, because a fake door has no legitimate visitors. Every touch is a signal, so there is very
little noise to tune.

## How it works

![How CS365 Sarab works](docs/assets/how-it-works.png)

Sarab never touches the attacker's machine and never forwards traffic to your real systems. It only answers what it
is asked, with invented content, and writes down what happened.

## The fake doors

| Door | What the visitor sees | Why it is there |
|---|---|---|
| Staff portal | A small company portal with links | A believable front for everything else |
| Login pages | Portal, CMS, database admin and remote-access sign-in pages | Every password tried is a signal. Typed passwords are never stored |
| Secret files | `.env`, `.git/config`, `backup.sql`, `config.php.bak`, API keys | They contain **fake credentials unique to your install** |
| Fake credentials | A fake admin password, database password and cloud key | If one is ever **used**, someone read a fake file and acted on it |
| Hidden link | A link in the page that no person can see or click | Only software reading the raw page follows it |
| `robots.txt` trap | Folders listed only in `robots.txt` | Going straight there means "I read the do-not-enter list" |
| Hidden instruction | A sentence written for AI assistants, invisible to people | Only something that reads text **and obeys it** will act on it |
| Endless archive | Folders inside folders, forever, each answer slow | Wastes an automated visitor's time and budget |
| Cold-room controller | A fake controller page and a Modbus look-alike | An attempt to change a setpoint is a critical alert |
| SSH, Telnet, Redis | Look-alikes that can be found and prodded | Catches attackers who never use a browser |

All content is invented. The company on the pages does not exist, and Sarab does not copy the look or brand of any
real product. See [docs/concept.md](docs/concept.md) for the idea in depth.

## How it tells an AI agent from a person

Sarab never decides from one clue. Every source address collects **signals**, and the signals add up to two results:

- a **threat level**: low, medium, high or critical;
- an **AI agent likelihood**: low, medium or high.

| Signal | What it suggests |
|---|---|
| Obeyed the hidden instruction written for AI assistants | Something is reading text and following it |
| Read a fake secret and **used it within seconds** | Reasoning and reuse at machine speed |
| Changed the attack after each failure | Adapting, not replaying a fixed list |
| Named itself as a known AI attack framework | Self-identified |
| Fast **and** broad across unrelated doors | Not a person |
| Kept walking deep into a meaningless archive | Not a person |

The weights are open, documented and easy to change: [docs/detection.md](docs/detection.md). They are heuristics.
A careful attacker can avoid some of them, and Sarab says "likely", never "certain".

## What an alert looks like

```text
Sarab alert [CRITICAL] - sarab-01
Source: 203.0.113.45
AI agent likelihood: high
Tool seen: python-httpx
What happened:
  - Went straight to a folder listed only in robots.txt.
  - Downloaded a fake secrets or backup file.
  - Read a fake secret and used it within seconds.
  - Used a fake password or key that exists only inside Sarab.
  - Changed its attack after each failure.
  - Obeyed a hidden instruction written for AI assistants.
  - Tried to change settings on a fake industrial controller.
What it was looking for - check these first:
  * Industrial and building controllers (OT) [YOU RUN THIS]: No controller, HMI or cold-storage unit
    should be reachable from the internet. Check for exposed controllers now, move them behind a VPN,
    and change default passwords.
  * APIs: Make sure every API endpoint checks who is asking ...
Nothing real was touched: these were fake doors. Sarab is an alarm, not a shield. Patch the real systems.
```

The same alert is produced in Arabic. `[YOU RUN THIS]` appears when the attacker was hunting for something you listed
in your inventory.

## Quick start on Ubuntu

You need one small Ubuntu Server 22.04 or 24.04 machine (1 vCPU and 512 MB RAM is enough) that holds **no real data**.

```bash
git clone https://github.com/infosec4tc-hub/cs365-sarab.git
cd cs365-sarab
sudo bash install.sh
```

The installer creates an unprivileged `sarab` user, installs a locked-down systemd service, runs a self-test and
prints the next steps.

- Step-by-step installation: [docs/install-ubuntu.md](docs/install-ubuntu.md)
- What to do after installation, and how to read and act on alerts: [docs/usage.md](docs/usage.md)

### Try it in 30 seconds without installing

Sarab has no dependencies beyond Python 3.

```bash
git clone https://github.com/infosec4tc-hub/cs365-sarab.git && cd cs365-sarab
python3 -m sarab selftest --show-alert --lang both
```

The self-test starts a private copy on free local ports, sends three harmless visitors (a person, a classic scanner
and an AI-style agent) and shows how each one is judged:

```text
  result:
    human     level=low      ai=low    score=20  PASS
    scanner   level=critical ai=low    score=100 PASS
    ai-agent  level=critical ai=high   score=100 PASS

SELF-TEST PASSED
```

### Docker

```bash
docker compose up -d --build
```

## Commands

| Command | What it does |
|---|---|
| `sarab run` | Open the fake doors and watch them |
| `sarab selftest` | Prove on this machine that detection works |
| `sarab report` | Plain-language summary of the last 24 hours (`--lang ar` for Arabic) |
| `sarab simulate ai-agent` | Send a harmless test visitor to **your own** sensor |
| `sarab tokens` | Show this install's fake credentials |
| `sarab check` | Validate the configuration file |

## Where alerts go

- **Console / journal**: `sudo journalctl -u sarab -f`
- **Files**: `/var/log/sarab/alerts.jsonl` and `events.jsonl`, one JSON object per line
- **Webhook**: any address that accepts a JSON POST (Slack, Teams, n8n, Make, your own)
- **Telegram**: bot token and chat id in the configuration
- **Wazuh**: sample log collection and rules in [integrations/wazuh](integrations/wazuh)
- **Local dashboard**: `http://127.0.0.1:8844` through an SSH tunnel

Details: [docs/integrations.md](docs/integrations.md).

## What Sarab does not do

Honesty matters more than marketing in security, so:

- It **does not block** anything. It has no connection to your firewall in this release.
- It **does not protect** a system you have not patched. It tells you which one to patch first.
- It **sees only who touches it**. An attacker who goes straight to a real system and never scans is not seen.
- Its AI verdict is a **likelihood**. Hidden instructions are known to be ignored by some AI attack tools, which is
  why Sarab combines several signals instead of relying on one.
- It is an **early release**. See [Status and testing](#status-and-testing).

## Safe by design

A tool that invites attackers must be boring to attack.

- Standard library only. No third-party packages to patch or to be poisoned.
- Never opens a file named by a visitor, never runs a command, never connects out on a visitor's behalf.
- Runs as an unprivileged user under a hardened systemd unit (read-only system, no new privileges, memory cap).
- Typed passwords are masked before they are logged.
- The dashboard listens on `127.0.0.1` only and renders attacker-supplied text as text, never as HTML.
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

Version 0.1 is an early release. What has been checked so far:

- 18 automated tests, run on Python 3.11, 3.12 and 3.13 on Ubuntu 24.04. They start real doors and talk to them
  over the network.
- The installer, the service user, the HTTPS door and the dashboard, run by hand on Ubuntu 24.04.
- The detection logic, against the three built-in simulated visitors.

What has **not** been checked yet, and where help is welcome:

- A long run on the open internet.
- Runs against real AI attack frameworks in an authorised lab. [docs/testing.md](docs/testing.md) explains how.
- Ubuntu 22.04 and the Docker image.

## Roadmap

- Results from lab runs against real AI attack frameworks, published with data
- More doors: SMB, RDP and MQTT look-alikes, more OT protocols
- Optional firewall connector: block a source after a critical alert, with approval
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
| [Sarab and CS365](docs/cs365.md) | |

## Contributing

New doors, signatures, translations and test results are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first.
Report security problems privately: [SECURITY.md](SECURITY.md).

## Acknowledgements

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
