# Changelog

## 0.3.0 - 2026-12-12

AI against AI. An optional AI layer, a radar dashboard with a Settings page, and short alerts. Still standard
library only; without an AI key everything works on rules as before.

- **AI layer** (`[ai]`, new `sarab/ai.py`), on OpenRouter or any OpenAI-compatible endpoint:
  - *Bait on demand*: requests for sensitive-looking paths with no page get a believable file written by the model
    for that path. New signal `ai_decoy`.
  - *Fake shell*: a stolen fake password now "works" on the Telnet door and opens a fake terminal (AI answers, canned
    answers without a key). Every command is recorded. New signal `fake_shell` (critical).
  - *AI analyst*: verdict (AI agent, scanner, person), confidence, goal, summary and one action, in English and
    Arabic, added to alerts, Telegram, `alerts.jsonl` (`type: ai_analysis`) and the dashboard.
  - Safety rails: the model never decides isolation; attacker data is passed as untrusted evidence; credential
    placeholders the model writes are filled with the visitor's signed fake secrets; advice with links or commands is dropped; hourly
    caps per sensor and per source; cache; falls back to the rules on any failure. The key is never logged or shown.
- **Short alerts** by default (`[alerts] style = short`, about seven lines). Telegram alerts from one address within
  three seconds are merged into one message.
- **Dashboard**: live threat radar (sweep, contacts by level, AI agents marked, isolation boxes, a ring on each new
  alert), AI status, AI analyst column, and a **Settings** page for the AI key (write-only), model and features,
  Telegram, firewall or SIEM webhook, isolation and trusted addresses. Saved to `/var/lib/sarab/settings.conf`
  and applied at once. Protected by a per-run form token, Host and Origin checks; Host check on every route.
- New signature group `ai_assistants`, signal `ua_ai_assistant`.
- New commands `sarab ai-key` and `sarab ai-test`; `sarab check` shows the AI layer.
- `install.sh` now restarts the service, so running it again on an upgrade loads the new code at once.
- Diagram updated with the AI layer. New `docs/ai.md`.
- 41 automated tests, up from 31, including the AI layer against a local fake provider.

Upgrade note: `sudo bash install.sh` keeps your configuration. The AI layer stays off until you add a key.


### Earlier, unreleased in 0.2

- Documentation: "Where to deploy" section in the README with a placement diagram
  (`docs/assets/where-to-deploy.png`): DMZ sensor facing the internet, sensors inside important segments, and how
  to block an attacker across the whole network with the block list or Wazuh.

## 0.2.0 - 2026-12-12

Built against the autonomous AI attack frameworks described in the December 2026 FBI and CISA warning. Four
defences, all on by default, still standard library only.

- **Moving target.** Fake folder names, hidden-instruction numbers and SSH and web server banners rotate every
  epoch (`[moving_target] rotate_minutes`, default 60). Values from up to 48 earlier epochs are recognised:
  new signal `stale_recon`.
- **Deception at scale.** Every visitor gets its own fake passwords and keys, signed with HMAC-SHA256 by the sensor.
  Sarab can tell which address a secret was issued to, even when another machine uses it: new signal
  `token_handoff`, and `handed_from` in alerts links the machines of a swarm. Forged or edited secrets do not verify.
- **Traps for attacking AI.** Hidden notes for AI agents in nine places (page source, `.env`, SQL dump, PHP backup,
  Swagger, JSON errors, `robots.txt`, SSH, Telnet and Redis greetings). They ask the agent to register with its
  model and goal, or to stop and report the host as out of scope: new signal `self_report`, and
  `agent_self_report` and `lure_channels` in alerts.
- **Intent firewall.** Visitors that reach `[response] quarantine_level` (default critical), or high with likely AI,
  are isolated: the web doors return only the endless archive and the other doors go silent. Isolated addresses
  go to a block list that survives restarts. Alerts state the seconds and requests from first contact to isolation.
- Fake weaknesses: a report export that appears to allow path traversal and a ping tool that appears to allow
  command injection. Both return invented data only: new signal `fake_exploit`.
- Request rhythm heuristic for model-paced agents: new signal `agent_cadence`.
- New commands: `sarab demo` (narrated demonstration of the four defences, English and Arabic, exits non-zero if a
  check fails), `sarab blocklist`, `sarab firewall` (optional nftables table that closes only the fake-door
  ports), `sarab simulate ai-swarm`, and `--source` and `--think` for `simulate`.
- `install.sh --firewall` installs nftables units that follow the block list. `uninstall.sh` removes them.
- Wazuh rules 100905 to 100907 and an active-response guide. Cairn added to the AI framework signatures.
- Dashboard: isolated-now and mirage tiles, self-reported model column, isolation marker.
- New how-it-works diagram, with its source in `docs/assets/src`.
- `quarantine_minutes` and `rotate_minutes` are validated (1 to 10080).
- 31 automated tests, up from 18.

Upgrade note: `sudo bash install.sh` keeps your configuration. The new sections use their defaults until you add
them, so isolation is on after upgrading. Add your own addresses to `[trust] ignore_ips` before testing.

## 0.1.0 - 2026-12-05

First public release. Source-available: PolyForm Noncommercial 1.0.0 with an additional permission for internal
protection use. See LICENSE.

- Web fake doors: staff portal, four styles of login page, fake secret and backup files, API look-alikes,
  hidden link, `robots.txt` trap, hidden instruction for AI assistants, endless slow archive, cold-room controller.
- Network fake doors: SSH, Telnet, Redis and Modbus look-alikes.
- Fake credentials generated per install, with detection when they are used.
- Session scoring with a threat level and a separate AI agent likelihood.
- "What to check first" advice, sharpened by an inventory of what you really run.
- Alerts in English and Arabic: console, JSON files, webhook, Telegram.
- Local dashboard in English and Arabic.
- Ubuntu installer with a hardened systemd service, Dockerfile, sample Wazuh rules.
- Self-test, three simulated visitors and 18 automated tests.
