# Using Sarab day to day

This guide starts after installation ([install-ubuntu.md](install-ubuntu.md)). It explains what to look at, what
each alert means and what to do about it.

## The first day

| Step | Command | What you should see |
|---|---|---|
| 1. Check the service | `sudo systemctl status sarab` | `active (running)` |
| 2. See which doors are open | `sudo journalctl -u sarab -n 20` | A list of doors and ports |
| 3. Send a simulated AI attacker | `sarab simulate ai-agent` on the sensor, or `python3 -m sarab simulate ai-agent --host <sensor-address>` from a test machine | A critical alert within seconds, then isolation |
| 4. See who is isolated | `sudo sarab blocklist` | The test address, with its expiry |
| 5. Read the summary | `sudo sarab report` | Events, sources, isolated addresses and "check these first" |
| 6. Save the base fake credentials | `sudo sarab tokens` | A list. Give it to whoever watches your real logs |

If step 3 produces no alert, a firewall is still blocking the ports. See the troubleshooting table in the install guide.

**Testing from another machine isolates that machine** on the fake doors for `quarantine_minutes` (60 by default),
and blocks it on the fake-door ports if you installed with `--firewall`. That is the feature working. Use a
throwaway test machine, add your admin address to `[trust] ignore_ips` before you test from it, or clear the list
afterwards with `sudo sarab blocklist --clear` and `sudo systemctl restart sarab`.

## What you will see in a normal week

The internet is noisy. Within hours of going online, a sensor is found by automated scanners. Expect:

| Level | How often | What it usually is |
|---|---|---|
| low | Many per day | Something looked at the home page and left. No alert is sent |
| medium | Several per day | A scanner looking for one or two known pages |
| high | Occasionally | A scanner running a full list, or sending attack code |
| critical | Rare | Someone used a fake password, or tried to change the fake controller |

Low and medium are the weather. **High and critical are the ones to read.**

## How to read an alert

```text
Sarab alert [CRITICAL] - sarab-01                      1
Source: 203.0.113.45                                   2
AI agent likelihood: high                              3
Tool seen: python-httpx                                4
It described itself as: model=...; goal=...            5
Isolated 0.4 s and 7 requests after first contact ...  6
What happened:                                         7
  - Downloaded a fake secrets or backup file.
  - Read a fake secret and used it within seconds.
  - Used a fake password or key that exists only inside Sarab.
What it was looking for - check these first:           8
  * VPN and firewall portals [YOU RUN THIS]: Check your VPN or firewall vendor's security advisories ...
  * Exposed secrets and backup files: Check that no real server exposes .env ...
```

1. **Level and sensor name.** How serious, and which sensor saw it.
2. **Source.** The address the visit came from. It is often a hacked third party, not the attacker's own machine.
3. **AI agent likelihood.** Whether the visitor behaved like an AI-driven agent. Treat it as context.
4. **Tool seen.** The tool the visitor named, if any.
5. **Self-report.** Present when an AI agent obeyed a hidden instruction and gave its model name or goal. It is what
   the agent claims, but the goal tells you what it was sent to find.
6. **Isolation.** How quickly Sarab isolated the visitor, and until when. Present only once it is isolated.
7. **What happened.** The behaviour, in plain words. "Used a fake password ... issued to another address" means
   two machines are sharing stolen data: you are looking at a swarm or a relay, and the alert names both addresses.
8. **Check these first.** What the visitor was hunting for, with one piece of advice each. Items marked
   `[YOU RUN THIS]` match your inventory and come first.

## What to do, by level

| Level | Do this |
|---|---|
| low | Nothing |
| medium | Nothing today. Look at the weekly report |
| high | Read "check these first". If an item is marked `[YOU RUN THIS]`, check this week that the real system is updated and not exposed more than it needs to be |
| critical | Act today. Follow the checklist below |

### Checklist for a critical alert

1. **Read "check these first".** Start with items marked `[YOU RUN THIS]`.
2. **Check the real system of that kind.** Is it fully updated? Is its admin page reachable from the internet? Does
   it have two-step login?
3. **Search your real logs for the source address** from the alert. If it appears there, the visitor found your
   real systems too.
4. **Search your real logs for the fake credentials** (`sudo sarab tokens`). A match means stolen fake values are
   being tried on real systems.
5. **Block the source address on your real systems too.** Sarab has already isolated it on the fake doors and put it
   on the block list (`sudo sarab blocklist --plain`). Whether to block it on your perimeter firewall is your
   decision. The Wazuh active response in [integrations.md](integrations.md) can do it automatically.
6. **If the alert mentions the fake controller (OT):** confirm that no real controller, HMI or building system is
   reachable from the internet.

Sarab's alert means someone is at the fence. It does not mean you were breached. Steps 3 and 4 tell you whether
they got further.

## The weekly routine (10 minutes)

```bash
sudo sarab report --hours 168
```

Look at three things:

1. **How many critical and high sources?** A sudden rise deserves attention.
2. **How many likely AI agents?** This is your own measurement of how much AI-driven probing reaches you.
3. **The top of "check these first".** This is what attackers want from you this week. Compare it with your patch
   list and move those items up.

For an Arabic report: `sudo sarab report --hours 168 --lang ar`

## The dashboard

Open a tunnel from your laptop, then browse to `http://127.0.0.1:8844`:

```bash
ssh -L 8844:127.0.0.1:8844 youruser@your-sarab-server
```

| Part | Shows |
|---|---|
| Tiles | Events, alerts, current visitors, likely AI agents, isolated now, minutes until the mirage moves |
| Alerts | The latest alerts, in the language you select |
| Visitors | One line per source: level, AI likelihood, self-reported AI model, isolation, tools, what it looked for |
| Latest events | Every recent request |

The button at the top right switches between English and Arabic.

## Making it fit your company

| You want | Change in `/etc/sarab/sarab.conf` |
|---|---|
| Alerts that point at your real systems | `[inventory] products = wordpress, vpn, ot` |
| Alerts on your phone | `[alerts] telegram_bot_token` and `telegram_chat_id` |
| Fewer alerts | `[alerts] min_level = high` |
| Arabic only | `[sarab] language = ar` |
| Your own scanner ignored | `[trust] ignore_ips = 198.51.100.7` |
| Doors on the ports attackers try first | `[http] ports = 80, 8080` and `tls_ports = 443` |
| A longer time-waster | `[http] tarpit_delay = 8` |
| Isolate sooner | `[response] quarantine_level = high` |
| Isolate for a day | `[response] quarantine_minutes = 1440` |
| Block on this machine too | `sudo bash install.sh --firewall` |
| Faster-moving decoys | `[moving_target] rotate_minutes = 15` |

Restart after every change: `sudo systemctl restart sarab`. All options: [configuration.md](configuration.md).

## Three ways companies use it

**1. One sensor on the internet, next to the cloud servers.** The standard setup. It shows who is scanning your
address range and what for.

**2. One sensor inside the office network.** Nobody inside has a reason to touch it. An alert here means a machine
in your network is infected or someone is exploring from the inside. These alerts are rare and always serious.

**3. One sensor in or next to an OT network.** The Modbus door and the controller page catch anything scanning for
industrial equipment. Place it so that it cannot reach real controllers.

## Keeping it healthy

| Task | How often | Command |
|---|---|---|
| Update Ubuntu | Monthly | `sudo apt-get update && sudo apt-get -y upgrade` |
| Update Sarab | When a release appears | `cd cs365-sarab && git pull && sudo bash install.sh` |
| Check the service | Weekly | `sudo systemctl status sarab` |
| Check disk space | Monthly | `df -h /var/log` (logs rotate weekly, 12 weeks kept) |
