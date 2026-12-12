# Configuration

One file: `/etc/sarab/sarab.conf`. Plain INI. Restart after changes: `sudo systemctl restart sarab`.

Most day-to-day settings can also be changed in the dashboard **Settings** page, without a restart. Those are saved
to `/var/lib/sarab/settings.conf` (readable by the service only), which is read after `sarab.conf` and wins over it.
Only the keys marked *Settings page* below can be set there. Remove that file to go back to `sarab.conf` alone.
Check a file without starting anything: `sarab --config /etc/sarab/sarab.conf check`.

The annotated example is [config/sarab.conf.example](../config/sarab.conf.example).

## `[sarab]`

| Key | Default | Meaning |
|---|---|---|
| `name` | `sarab-01` | Sensor name shown in every alert |
| `language` | `en` | Alert language: `en`, `ar` or `both` |
| `data_dir` | `/var/lib/sarab` | Where the fake credentials, the signing key and the block list are kept |
| `log_dir` | `/var/log/sarab` | Where events and alerts are written |

## `[http]`

| Key | Default | Meaning |
|---|---|---|
| `bind` | `0.0.0.0` | Address the web doors listen on |
| `ports` | `8080` | Comma-separated list of plain HTTP ports |
| `tls_ports` | empty | HTTPS ports. Needs `tls_cert` and `tls_key` |
| `brand` | `Northgate Logistics` | Invented company name on the pages. Never your real one |
| `server_header` | `nginx` | The `Server:` header sent back |
| `tarpit` | `yes` | Slow answers on the endless archive and on logins |
| `tarpit_delay` | `3` | Seconds per archive page (0 to 30) |
| `trust_forwarded_for` | `no` | Use `X-Forwarded-For` as the source. Only behind your own proxy |

## `[tcp]`

One port per door. `0` switches the door off.

| Key | Default in the example | Real-world port |
|---|---|---|
| `ssh` | 2222 | 22 |
| `telnet` | 2323 | 23 |
| `redis` | 6379 | 6379 |
| `modbus` | 502 | 502 |

## `[inventory]`

`products` is a comma-separated list of what you really run. It changes nothing in detection. It changes the advice:
matching items are marked `[YOU RUN THIS]` and listed first.

## `[alerts]`

| Key | Meaning |
|---|---|
| `min_level` | Lowest level that produces an alert: `low`, `medium`, `high`, `critical` |
| `webhook_url` | Receives every alert as a JSON POST |
| `telegram_bot_token`, `telegram_chat_id` | Sends the alert text to a Telegram chat |
| `style` | `short` (default, about seven lines, phone friendly) or `full` (every signal and all advice) |

All `[alerts]` keys can be set in the Settings page.

## `[ai]`

The optional AI layer. Off until a key is present. See [ai.md](ai.md).

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `auto` | `auto` = on when a key is saved, `yes`, or `no` (rules only). *Settings page* |
| `provider` | `openrouter` | Label only. Any OpenAI-compatible `/chat/completions` endpoint works |
| `base_url` | `https://openrouter.ai/api/v1` | The endpoint. Must be `https://`, or `http://` on 127.0.0.1 for a local model |
| `model` | `openai/gpt-4o-mini` | Model name at the provider. *Settings page* |
| `key_file` | empty | Where the key is kept. Empty = `/var/lib/sarab/ai.key`. The `SARAB_AI_KEY` environment variable wins over it |
| `timeout` | `12` | Seconds to wait for an answer before falling back to the rules |
| `max_calls_per_hour` | `120` | Cost cap across the sensor. `0` switches the AI off. *Settings page* |
| `max_calls_per_source` | `12` | Cap per attacking address per hour, so one attacker cannot spend your budget |
| `analysis` | `yes` | AI analyst verdict and advice in alerts. *Settings page* |
| `decoys` | `yes` | AI-written bait files for paths Sarab has no page for. *Settings page* |
| `shell` | `yes` | AI fake shell after a stolen fake password is used on Telnet. *Settings page* |

Never put the key in `sarab.conf`. Use the Settings page or `sudo sarab ai-key`.

## `[moving_target]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `yes` | Rotate the fake folder names and the numbers inside hidden instructions |
| `rotate_minutes` | `60` | Length of one epoch, 1 to 10080. Use 2 or 5 in a lab so that `stale_recon` shows quickly |
| `rotate_banners` | `yes` | Also rotate the SSH and web server version banners |

## `[deception]`

| Key | Default | Meaning |
|---|---|---|
| `per_visitor_tokens` | `yes` | Every visitor gets its own signed fake passwords and keys. `no` serves the same base set to everyone |
| `lures` | `yes` | Hidden notes for AI agents in pages, files, error messages and network greetings |
| `decoy_vulnerabilities` | `yes` | Fake export and ping endpoints that appear vulnerable and return invented data |

## `[response]`

| Key | Default | Meaning |
|---|---|---|
| `quarantine` | `yes` | Isolate a visitor that crosses the threshold |
| `quarantine_level` | `critical` | Level that triggers isolation: `low`, `medium`, `high`, `critical` |
| `quarantine_on_ai` | `yes` | Also isolate at level `high` when the AI likelihood is `high` |
| `quarantine_minutes` | `60` | How long isolation lasts, 1 to 10080 |
| `blocklist_file` | empty | Block list path. Empty means `<data_dir>/blocklist.txt` |

Isolation only changes what Sarab's own doors answer. To close the doors at the network level as well, install
with `--firewall` (see [integrations.md](integrations.md)). Fill in `[trust] ignore_ips` first.

## `[dashboard]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `yes` | Local dashboard on or off |
| `bind` | `127.0.0.1` | Keep it local. The dashboard has no login |
| `port` | `8844` | |

## `[limits]`

| Key | Default | Meaning |
|---|---|---|
| `max_connections` | 300 | Open connections across all doors |
| `max_per_ip` | 20 | Open connections from one address |
| `session_minutes` | 30 | A visitor is forgotten after this many quiet minutes |

## `[trust]`

`ignore_ips` lists addresses or networks (CIDR) that never produce events or alerts and are never isolated or
blocked: your office, your admin laptop, your own vulnerability scanner, your uptime monitor. Fill it in before
testing from your own machine against an installed sensor, or that machine will be isolated from the fake doors.

## Changing detection

Signatures and advice are data files inside the package:

- `sarab/data/signatures.json`: user-agent patterns for AI attack frameworks, scanners and libraries
- `sarab/data/families.json`: path patterns, titles and advice in English and Arabic

Weights are in `sarab/fingerprint.py`. See [detection.md](detection.md).
