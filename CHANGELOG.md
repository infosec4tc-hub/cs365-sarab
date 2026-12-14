# Changelog

## 0.8.2 community - 2026-12-14

Fixes from the penetration test of version 0.8.1.

**High**

- **Slow pattern matching on crafted input**: the payload classifier reads at most the first 4096 characters and
  every pattern has a bounded length, so a crafted 64 KB request is classified in milliseconds.
- **Memory per attacker is capped**: at most 20 parameters are read from one request, and each visitor keeps at most
  32 parameter names with 8 values of up to 256 characters each. The limit of 20000 tracked visitors now holds
  when a visitor is added, not only when old ones are pruned.

**Medium**

- **X-Forwarded-For only from your proxy** (`[http] trusted_proxies`, default `127.0.0.1, ::1`): with
  `trust_forwarded_for = yes`, the header is believed only on connections from those addresses. Addresses with an
  IPv6 scope id are refused.
- **No more lockout of the owner**: the dashboard lockout is per address. Many wrong passwords from many addresses
  slow every sign-in down (at most 10 seconds) instead of refusing everyone, and `ignore_ips` addresses are never
  locked out.
- **Stricter text cleaning**: control characters, C1 codes and invisible direction and zero-width characters are
  replaced in everything a visitor sends before it reaches the log, alerts or the dashboard.
- **Dashboard locality from the connection**: without a login the dashboard answers only connections that really
  come from this machine; the `Host` header no longer decides. Sarab does not open the dashboard on a network
  address while no login is set (the fake doors still start), and `sarab check` warns about it. The Docker image no
  longer opens the dashboard on `0.0.0.0`; see `docker-compose.yml` for the steps.
- **Fewer giveaways for a careful scanner**:
  - the fake shell and the ping tool show the host name and kernel of the real host;
  - a bad request gets the web server's own HTML error page with the same `Server` header as every other answer;
  - the host name, the Telnet login and the database, mail, file-transfer, Redis, SSH and web server versions match
    the real host's distribution when anchored;
  - Redis asks for a password like a real protected server (`NOAUTH`), and answers each command of a pipeline;
  - the "Last login" line is no longer the same fixed date everywhere;
  - the SMTP and FTP greetings carry the current time when they show one;
  - `install.sh --tls` names the certificate after this machine (`SARAB_TLS_NAME` to choose another name);
  - every sign-in gets a random session cookie with a name the fake product would really use;
  - isolated visitors still get an ordinary `robots.txt`, an empty favicon and normal 404 pages for static files;
  - in Docker, the host's operating system and name can be shown (`[deception] host_root` or `SARAB_HOST_ROOT`);
  - the notice line before the SSH version is a setting (`[deception] ssh_preamble`, off by default when anchored),
    and the SSH door answers a client's version line with a real key-exchange offer.
- **Log growth**: logs rotate daily and at 100 MB, 14 kept, compressed. The record of issued fake secrets is kept
  short by Sarab itself and also capped by logrotate.

**Low**

- Dashboard forms of a signed-in session carry a token tied to that session.
- The service unit also hides other processes and the kernel log from Sarab.
- `deploy/one-click.sh` no longer points to a password file that was never written; it says how to set the login.

**Upgrade notes**: Redis replies to every command now start with `-NOAUTH` instead of `+PONG`. If you open the
dashboard on a network address, set a login first with `sudo sarab dashboard-login`.

## 0.8.1 community - 2026-12-13

Fixes from the penetration test of 13 December 2026, in which an AI agent on Kali and a second machine
attacked a live sensor.

- **Contain mode** (`[response] isolation_mode = contain`, the new default; choice in Settings): an isolated
  address still gets answers on every door, only slower, instead of silent timeouts that told the attacker it
  was caught. `silent` keeps the old behaviour.
- **Grace period after a hidden note is answered** (`isolation_grace_seconds = 120`): an agent that registers is
  not cut off one second later, so its next steps into the fake archive are recorded. Fake passwords and the fake
  shell still isolate at once.
- **Doors anchored to the real host** (`[deception] anchor_to_host`, on by default): the SSH door shows the same
  version line as the real SSH server on the machine, and the operating system and kernel match the real host.
  The test showed `13.5` on the fake door next to `13.20` on port 22.
- **Agent driving tools**: machine timing across several doors together with scanner or login activity adds the
  signal `orchestrated`, so an agent running Kali tools is no longer rated AI low.
- **Per-visitor notice numbers**: every hidden note carries a number made for that visitor. The event log records
  the numbers each visitor was shown (`tickets_shown`), and the registration event records the number used and
  the session id sent back (`ticket`, `session_id`). Notices on FTP, SMTP and Elasticsearch are now recognised too.
- **Telegram receipts**: each message leaves a `delivery` line (sent, held back or failed) in the alert log, the
  journal says when one was sent, and the dashboard marks each alert.
- **Lure channels** (`[deception] lure_channels`): choose where the hidden notes appear, for example only in web
  pages and files and not in the SSH and Telnet banners a person may read.

## 0.8.0 community - 2026-12-13

The first public **CS365 Sarab Community Edition**: the free deception sensor, with the paid features moved to the
licensed full edition from InfoSec4TC FZE (https://infosec4tc.com).

- **Radar:** attackers seen in the last 10 minutes are drawn as bright red planes that blink, with a red pulse ring,
  and the radar shows "UNDER ATTACK" with the count; the card border glows red while an attack is going on. Older
  contacts stay dim red. Motion respects the reduce-motion setting.
- **One-click cloud deployment** (`deploy/one-click.sh`, `deploy/cloud-init.yaml`, docs/one-click-deploy.md):
  paste the cloud-init file as user data, or run one command, on a fresh Ubuntu server.
- **Kept in Community:** web, SSH, Telnet and Redis doors and the IT doors (FTP, SMTP, MySQL, RDP, SMB,
  Elasticsearch), mirage rotation, per-visitor honeytokens, hidden notes for AI agents, rule-based detection,
  isolation, Telegram (English and Arabic, short or full) and webhook alerts, the dashboard with its notifications
  and time-in-doors panels, Docker, and the commands `run`, `selftest`, `simulate`, `demo`, `report`, `tokens`,
  `check`, `dashboard-login` and `version`.
- **Moved to the full edition:** believable per-attacker fake machines, the AI layer, the industrial doors, the
  firewall and SIEM integrations, the attack-technique map, the threat-intel feeds and the audit report. Their
  commands, settings and dashboard sections are gone; the Settings page has a "Full edition features" section
  instead.
- **Isolation is kept in memory.** A restart releases everyone. `sarab report` reads "isolated now" from the alert
  log.
- **Older configuration files still load.** Keys and sections of the full edition are ignored.
- `sarab version` prints `0.8.0 community`. 55 automated tests.

Entries below 0.8.0 describe the project before the two editions were split. Some features they list are now in the
full edition only.

## 0.7.0 - 2026-12-13

Each attacker now sees one believable machine, not a server with every door open.

- **Door profiles** (`[deception] door_profiles`, on by default, switch in Settings): every attacker address is shown
  one kind of machine with 2 to 4 doors that belong together, for example a web shop server (web, SSH, MySQL), a
  Windows file server (file sharing, remote desktop), a mail server, a plant controller (Modbus, S7) or a SCADA
  gateway (DNP3, Modbus). Its other fake doors behave like ordinary closed ports: no banner, no delay, a reset.
- **No fixed mix:** each 24-hour window builds a fresh random table of 32 variants (profile and optional doors),
  weighted by the deployment mode (DMZ, internal, OT). The same address keeps its machine for the window; personas
  inside each door stay randomized as before.
- **Closed at the kernel too:** with nftables, a small table `inet sarab_profiles` resets the first packet to
  out-of-profile doors, so even a fast SYN scan sees only the profile. The kernel uses the same hash (Linux jhash) as
  Sarab, so both layers always agree. It only touches Sarab's own door ports. Kept in step by the
  `sarab-profiles` timer and path units; `sarab profiles --ip ADDRESS` shows what an address sees.
- Your trusted addresses and the machine itself still see every door.
- The "In the fake doors now" panel shows which machine each attacker is being shown.

## 0.6.0 - 2026-12-13

Nine more fake doors, each one different for every attacker.

- **IT doors:** FTP (21), SMTP mail (25), MySQL (3306), remote desktop (3389), Windows file sharing SMB (445) and
  Elasticsearch (9200). Each speaks enough of its protocol for scanners, attack tools and AI agents to recognise it:
  FTP and mail banners, a MySQL handshake, an RDP connection confirm, an SMB2 negotiate with an NTLM challenge naming
  a fake Windows host, and an Elasticsearch cluster with its indices. Every login is refused and recorded, with the
  user name tried; a stolen fake password is caught as a honeytoken; an open-relay test, an SMBv1 probe or a delete
  on the search database counts as an attack.
- **OT doors:** Siemens-style S7 (102), DNP3 (20000) and BACnet building controllers (47808, UDP). Reads are
  answered with plausible values; writes, PLC stop, restart and device-control commands are acknowledged, thrown
  away and raised as critical.
- **Randomized per attacker** like the first five: FTP and mail server software, MySQL or MariaDB version, Windows
  build and host name, search cluster name, version and indices, controller model, plant name, DNP3 station address
  and BACnet device number. Same attacker, same answers for 24 hours.
- BACnet answers are rationed per address, because UDP can be spoofed.
- New advice families for remote desktop, file sharing and search databases; OT advice now covers S7, DNP3 and BACnet.
- New doors are off unless set in `[tcp]`; the example configuration for new installs turns them on at their real ports.

## 0.5.0 - 2026-12-13

No fixed signature for an AI attacker to learn, a firewall feed, and a live view of the time attackers waste.

- **A different fake company for each attacker** (`[deception] randomize`, on by default, switch in Settings): every
  source address meets its own operating system and versions, SSH and web banners, host names, Telnet device and
  login prompts, portal name and colours, note wording and placement, Redis version and replies, Modbus device
  identification (function 43) and register values, and reply speed. The same address sees the same set for
  `randomize_hours` (24), so nothing contradicts itself. The ports stay the same.
- **Network section in Settings** (`[network]`): deployment mode (DMZ, internal, OT) with a short setup guide for each,
  the listening addresses and fake-door ports, and an optional **block-list feed** for a real firewall at
  `/feed/blocklist.txt` (off by default; plain text, one isolated address per line; a secret token in the URL or a
  Bearer header; addresses drop off when isolation ends), with setup notes for FortiGate, Palo Alto and pfSense.
  Optional UDP **syslog** (CEF or plain) to a SIEM. Sarab never changes the real firewall by itself.
- **"In the fake doors now" panel** on the right of the dashboard: each attacker (AI agents first) with its address,
  whether it is an AI agent and its model, the fake door it was led to, since when, a live timer, its level as a
  coloured badge and when it was isolated, plus the total time wasted by attackers.
- **"Isolate likely AI agents early" is now off by default** (`quarantine_on_ai = no`): an AI agent stays in the fake
  doors, wasting its time, until it reaches the critical level. Still a switch in Settings.

## 0.4.0 - 2026-12-13

The dashboard from anywhere, safely. No SSH tunnel needed.

- **Public dashboard over HTTPS**: `[dashboard] public_host` lets the dashboard answer on your domain through an HTTPS
  reverse proxy. The installer asks the question (or `--public your-domain`), sets the login and, when ports 80 and
  443 are free, installs Caddy, which gets and renews a free certificate. If another web server holds those ports,
  it prints the site to add instead.
- **Login**: new `sarab dashboard-login` command. Salted PBKDF2-SHA256 hash in a root-owned file, 12-hour session
  cookie (HttpOnly, SameSite=Strict, Secure over HTTPS), sign-out page, lockout after five wrong passwords from one
  address (15 minutes) and a global cap. Once a login exists every page asks for it, also on `127.0.0.1`. The public
  address is refused until a login exists.
- `[dashboard] bind` takes several addresses, and `trusted_proxies` says which proxies may pass `X-Forwarded-For`.
- HSTS on the public address; the form Origin check accepts `https://`.
- **Change password from the dashboard**: Settings has a "Dashboard password" section (current password, new
  password twice, form token and same-origin check, wrong tries count toward the lockout). A change signs every other
  session out. `sudo sarab dashboard-login` on the server stays the reset for a forgotten password.
- `sarab check` shows where the dashboard answers and whether a login is set.
- Fix: browsers could not sign in. With `Referrer-Policy: no-referrer`, Chrome sends `Origin: null` on form posts,
  so the same-origin check refused every sign-in as an expired form. The policy is now `same-origin`, and a refused
  form is logged with the reason.
- Sign-in pages no longer expire: the form token is kept in `<data_dir>/dashboard-form.secret` (0600), so a page
  left open still works after Sarab restarts.
- **Radar, air-traffic style**: brighter phosphor-green radar with bearing marks. Each attacker is a target symbol
  with a short trail and a data block (address, doors hit, tries, first seen, AI verdict). Click a target for its
  full track (level, threat score, doors, tools, signals, what it wants, isolation).
- **Notifications panel** on the left of the Live page: the same alert text as Telegram, including what to do,
  newest on top, flashing when new. Clicking a notification picks that attacker on the radar.
- 5 new tests (46 in all).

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
