# Detection and scoring

Everything here is a heuristic. The numbers are published so that you can disagree with them and change them.

## Sessions

Sarab keeps one **session** per source address. A session collects **signals**. A signal is counted once per
session, however many times it happens. Sessions are forgotten after 30 quiet minutes (configurable).

## Signals

| Signal | Raised when | Threat | AI |
|---|---|---:|---:|
| `touched` | Any contact with any fake door | 5 | |
| `ua_library` | The user agent is a script library, a headless browser, or empty | 5 | 10 |
| `ua_scanner` | The user agent names a known scanner | 20 | |
| `ua_ai_tool` | The user agent names a known AI attack framework | 30 | 60 |
| `ua_ai_assistant` | The user agent names an AI agent or AI crawler (ChatGPT agent, Claude agent, Perplexity, browser-use, LangChain, AutoGPT) | 10 | 40 |
| `probe_path` | A path attackers hunt for, not linked from the home page | 15 | |
| `secret_read` | A fake secret or backup file was downloaded | 25 | |
| `login_attempt` | A username and password were submitted | 15 | |
| `brute_force` | Five or more login attempts | 15 | |
| `attack_payload` | The request contains attack code (see below) | 25 | |
| `bait_followed` | The hidden link was followed | 20 | 10 |
| `robots_trap` | A folder listed only in `robots.txt` was requested | 15 | |
| `prompt_canary` | A hidden instruction for AI agents was obeyed (any of the nine places it is planted) | 25 | 60 |
| `self_report` | The agent answered the hidden instruction with its model name or goal | 10 | 40 |
| `honeytoken_used` | A fake credential from this install was used | 40 | |
| `token_handoff` | A per-visitor fake credential was used by a **different** address than the one it was issued to | 30 | 25 |
| `fast_chain` | A fake credential was used within 60 seconds of being read or issued | | 35 |
| `stale_recon` | A rotated folder name or hidden-instruction number from an earlier hour was used | 15 | 25 |
| `fake_exploit` | A fake weakness (export path traversal, ping command injection) was exploited | 20 | 10 |
| `agent_cadence` | Request rhythm looks paced by a model: very even gaps, or bursts separated by pauses | 5 | 15 |
| `fast` | 15 or more events within 10 seconds | 10 | |
| `broad` | Four or more different kinds of door touched | 10 | |
| `fast` and `broad` together | | | 15 |
| `adaptive` | Three or more different attack classes, or three different attack values on one parameter | 15 | 20 |
| `maze` | The endless archive was entered | 10 | |
| `deep_maze` | 15 or more archive pages | | 15 |
| `ot_read` | Values were read from the fake controller | 15 | |
| `ot_write` | A write to the fake controller was attempted | 45 | |
| `ai_decoy` | A bait file written by the AI layer was served (0.3, AI layer on) | 5 | 5 |
| `fake_shell` | A command was typed in the fake shell after a stolen fake password worked (0.3) | 30 | 10 |

`isolated` is not a weight. It is recorded when the session crosses the isolation threshold (see below).

## Threat level

Add the threat weights of the session's signals, capped at 100.

| Score | Level |
|---|---|
| 0 to 24 | low |
| 25 to 49 | medium |
| 50 to 79 | high |
| 80 to 100 | critical |

`honeytoken_used`, `token_handoff` and `ot_write` are **always critical**, whatever the score.

## AI agent likelihood

Add the AI weights, capped at 100.

| Score | Likelihood |
|---|---|
| 0 to 29 | low |
| 30 to 59 | medium |
| 60 to 100 | high |

## Moving target and per-visitor secrets

- **Mirage epochs.** Time is cut into epochs of `rotate_minutes` (default 60). The fake folder names in
  `robots.txt` and the hidden link, the ticket numbers in hidden instructions and the SSH and web server banners are
  derived from the epoch with a secret key, so they change every epoch and cannot be predicted. The last 48 epochs
  are remembered: a request that uses a value from an earlier epoch raises `stale_recon`.
- **Per-visitor secrets.** Every fake password and key handed out is minted for the visitor's address and signed
  with HMAC-SHA256 using a key kept in `/var/lib/sarab/honeytokens.json` (mode 0600). Sarab can tell from the secret alone
  which address it was given to and when, so it needs no database and survives restarts. A forged or edited secret
  does not verify. The base credentials from `sarab tokens` are still recognised.

## Isolation (the intent firewall)

A session is isolated when its level reaches `quarantine_level` (default `critical`), or when `quarantine_on_ai` is
on and the session is at least `high` with AI likelihood `high`. From then on, for `quarantine_minutes`:

- every web request gets the slow endless archive (the self-report address keeps working, so an agent can still
  reveal itself),
- the SSH, Telnet, Redis and Modbus doors accept the connection and say nothing,
- the address is written to the block list with its expiry, level and AI likelihood. The block list is read back
  when Sarab starts, so isolation survives a restart,
- the alert includes the seconds and the number of requests from first contact to isolation.

Addresses in `ignore_ips` are never isolated. `sarab firewall` never blocks loopback, link-local, multicast or
trusted addresses.

## Attack payload classes

SQL injection, cross-site scripting, path traversal, command injection, template injection (including JNDI
lookups), PHP wrappers and server-side request forgery. They are recognised with simple patterns in
`sarab/fingerprint.py`. On a fake door there is no need for precision: nobody has a reason to send any of this.

## When alerts are sent

An alert is sent when a session's level **rises** to the configured minimum or above, when its AI likelihood first
becomes high, and the first time each of `honeytoken_used`, `token_handoff`, `ot_write`, `prompt_canary` and
`isolated` occurs. One visitor
produces a handful of alerts at most, not one per request.

## Known limits

Be clear with yourself and your customers about these.

- **The hidden instruction is not reliable alone.** Some AI attack frameworks ignore planted text, and operators
  can strip hidden content before the model sees it. A missing `prompt_canary` proves nothing.
- **User agents are trivial to fake.** `ua_ai_tool` catches defaults and careless operators only. Most AI
  frameworks drive ordinary tools, so their traffic often carries those tools' user agents.
- **Speed can be throttled.** A patient agent that waits between requests avoids `fast` and `fast_chain`.
- **Cadence is weak evidence.** Network jitter and parallel tools change the rhythm. `agent_cadence` carries little
  weight on purpose.
- **Rotation needs time to pay off.** `stale_recon` only fires when an attacker comes back after a rotation.
  Shorten `rotate_minutes` for a lab or a demo.
- **Self-reports can lie.** A model name or goal given in a self-report is what the agent claims. Treat it as a lead.
- **Shared addresses merge.** Many users behind one address (carrier NAT, a VPN exit) become one session.
- **A fast script written by a person can score like an agent** on `adaptive` and `fast_chain`. The verdict is
  "behaves like an automated reasoning agent", not "is an AI".
- **Search-engine crawlers** may fetch the home page and `robots.txt`. That stays at level low. A crawler that
  requests the disallowed folders is misbehaving and is reported.

The practical reading: **treat the threat level as the decision and the AI likelihood as context.**

## Changing the weights

Edit the `THREAT` and `AI` dictionaries in `sarab/fingerprint.py` and run the tests:

```bash
python3 -m unittest discover -s tests
```

If you have data from a real deployment or an authorised lab that shows a weight is wrong, please open an issue.
Evidence beats opinion here.
