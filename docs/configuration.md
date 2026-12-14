# Configuration

This page describes the Community Edition. Keys that belong to the full edition are ignored if an older
file still has them.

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
| `data_dir` | `/var/lib/sarab` | Where the fake credentials and the signing key are kept |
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
| `trusted_proxies` | `127.0.0.1, ::1` | 0.8.2. With `trust_forwarded_for = yes`, `X-Forwarded-For` is believed only on connections from these addresses or networks (your proxy). From anyone else it is ignored. An address with an IPv6 scope id (`fe80::1%eth0`) is never taken |

## `[tcp]`

One port per door. `0` switches the door off.

| Key | Default in the example | Real-world port |
|---|---|---|
| `ssh` | 2222 | 22 |
| `telnet` | 2323 | 23 |
| `redis` | 6379 | 6379 |
| `ftp` | 21 | 21 |
| `smtp` | 25 | 25 |
| `mysql` | 3306 | 3306 |
| `rdp` | 3389 | 3389 |
| `smb` | 445 | 445 |
| `elasticsearch` | 9200 | 9200 |

The six IT doors added in 0.6 are off when their key is missing, so an older configuration keeps its first doors
until you add them. A door whose port is already taken by a real service is skipped and listed by `sarab check`.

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
| `anchor_to_host` | `yes` | 0.8.1. Read the real operating system, kernel and SSH version line of this machine once at start, and show them on every door to every visitor. A scan of one IP address then never sees two OpenSSH patch levels or two operating systems. Turn off when Sarab has an address of its own |
| `host_ssh_port` | `22` | 0.8.1. Port of the real SSH server, read on 127.0.0.1 (version line only, no login). `0` skips it |
| `host_root` | empty | 0.8.2. Folder that holds the host's `etc/os-release` and `etc/hostname`. Empty = `/`, or the `SARAB_HOST_ROOT` environment variable. In Docker, mount the host's two files read-only under `/host` and set `/host` (see `docker-compose.yml`); otherwise the container's own system would be shown |
| `ssh_preamble` | `auto` | 0.8.2. The hidden notice line sent before the SSH version line. `auto` = off with `anchor_to_host` (a real OpenSSH never sends one), on otherwise. `yes` or `no` to choose. The SSH door also answers a client's version line with a real key-exchange offer for that OpenSSH version |
| `lure_channels` | `all` | 0.8.1. Where the hidden notes for AI agents appear: `all`, `none`, or a list of `html, env, sql, php, json, robots, ssh, telnet, redis, ftp, smtp, elasticsearch`. Each visitor gets its own number in each note, and the event log records which numbers it was shown (`tickets_shown`) |

## `[response]`

| Key | Default | Meaning |
|---|---|---|
| `quarantine` | `yes` | Isolate a visitor that crosses the threshold |
| `quarantine_level` | `critical` | Level that triggers isolation: `low`, `medium`, `high`, `critical` |
| `quarantine_on_ai` | `no` | `yes` also isolates at level `high` when the AI likelihood is `high`. Off by default, so an AI agent stays in the fake doors, wasting its time, until it reaches `critical`. Switch in Settings |
| `quarantine_minutes` | `60` | How long isolation lasts, 1 to 10080 |
| `isolation_mode` | `contain` | 0.8.1. What an isolated address meets on the other doors. `contain`: they keep answering, slower, so it does not learn it was caught and its steps are still recorded. `silent`: they open and say nothing (the behaviour before 0.8.1). Choice in Settings |
| `isolation_grace_seconds` | `120` | 0.8.1. A visitor that has just answered a hidden note is not isolated for this many seconds, or until it has walked three steps of the fake archive, unless it uses a fake password or types in the fake shell. `0` turns it off |

Isolation only changes what Sarab's own doors answer, and it is kept in memory: a restart releases everyone. Fill in
`[trust] ignore_ips` before you go live.

## `[dashboard]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `yes` | Dashboard on or off |
| `bind` | `127.0.0.1` | One or more addresses, comma separated. Keep `127.0.0.1`; add a Docker bridge address only when your HTTPS proxy runs in Docker. 0.8.2: any address other than `127.0.0.1` or `::1` needs a login; without one Sarab does not open the dashboard there (the fake doors still start) and `sarab check` warns |
| `port` | `8844` | |
| `public_host` | empty | Domain the dashboard answers on through your HTTPS proxy, for example `sarab.example.com`. Empty = this server only. Needs a login |
| `trusted_proxies` | `127.0.0.1, ::1` | Proxies allowed to pass the visitor address in `X-Forwarded-For` (used to lock out an address after 5 wrong passwords) |
| `login_file` | empty | Login file, default `dashboard.login` next to the configuration file. Write it with `sudo sarab dashboard-login` |

A password changed in the dashboard (**Settings → Dashboard password**) is kept in
`<data_dir>/dashboard-password.login` (mode 0600) and wins over `login_file`; `sudo sarab dashboard-login` resets it.
The token that signs the dashboard forms is kept in `<data_dir>/dashboard-form.secret` (mode 0600), so sign-in pages left open keep working after a restart. Delete the file to make every open form invalid.
When a login exists, every page asks for it, also on `127.0.0.1`. The password is stored only as a salted
PBKDF2-SHA256 hash. Sessions last 12 hours and end when Sarab restarts. Five wrong passwords lock that address out
for 15 minutes. Since 0.8.2 the lockout is per address only: wrong passwords from many addresses at once slow every
sign-in down (up to 10 seconds) instead of refusing everyone, and addresses in `[trust] ignore_ips` are slowed
down but never locked out. Without a login, the dashboard answers only
connections that really come from this machine (or an SSH tunnel to it); the `Host` header no longer decides that.
Forms of a signed-in session carry a token tied to that session.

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
