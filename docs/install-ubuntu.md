# Install on Ubuntu, step by step

Written for Ubuntu Server 22.04 and 24.04. Every command is meant to be copied as it is.

## Before you start

| You need | Why |
|---|---|
| One small Ubuntu machine: 1 vCPU, 512 MB RAM, 5 GB disk | Sarab is light |
| A public IP address on it | So attackers can find the fake doors |
| **No real data on it** | It invites attackers. Give it its own machine or VPS |
| `sudo` access | To install the service |

**Where to put it.** Two common choices:

- **Next to your cloud servers:** a small VPS at the same provider as your real servers, with its own public IP.
- **In the office network:** a small machine, with the router forwarding the fake-door ports to it. Put it in a
  separate network segment (DMZ or guest VLAN) so that it cannot reach your internal machines.

Inside the network, one sensor per important segment (servers, OT) catches an attacker who is already in.
Placement diagram and firewall rules: [Where to deploy](../README.md#where-to-deploy).

## Step 1. Update the machine

```bash
sudo apt-get update && sudo apt-get -y upgrade
sudo apt-get install -y git python3
```

## Step 2. Move your real SSH away from the fake one (recommended)

Sarab's fake SSH door listens on port 2222 by default, so it does not clash with your real SSH on port 22. If you
want the fake door on port 22, where attackers look first, move your real SSH to another port **first** and confirm
you can still log in before you continue.

## Step 3. Get Sarab

```bash
git clone https://github.com/infosec4tc-hub/cs365-sarab.git
cd cs365-sarab
```

## Step 4. Try it before installing (optional, one minute)

```bash
python3 -m sarab selftest --show-alert
python3 -m sarab demo
```

You should see `SELF-TEST PASSED`, then a narrated attack by a simulated AI agent ending in `DEMO PASSED: all four
defences fired.` Add `--lang ar` or `--lang both` for Arabic. Both commands touch nothing outside the machine.

## Step 5. Install

```bash
sudo bash install.sh
```

Add `--tls` to also open an HTTPS fake door on port 8443 with a self-signed certificate:

```bash
sudo bash install.sh --tls
```

The installer:

1. creates a system user called `sarab` that cannot log in;
2. copies the program to `/opt/sarab`;
3. writes the configuration to `/etc/sarab/sarab.conf`;
4. runs the self-test;
5. installs and starts a locked-down systemd service.

## Step 6. Tell Sarab what you really run

```bash
sudo nano /etc/sarab/sarab.conf
```

Find `[inventory]` and list what your company really uses, for example:

```ini
[inventory]
products = wordpress, vpn, ot
```

Alerts will then say `[YOU RUN THIS]` next to the things that matter to you. Accepted words: `wordpress`, `php`,
`phpmyadmin`, `vpn`, `firewall`, `java`, `api`, `exchange`, `router`, `ot`, `ssh`, `telnet`, `redis`, `admin`.

While you are in the file, choose the alert language (`en`, `ar` or `both`) and, if you want alerts on your phone,
fill in the Telegram or webhook lines. See [configuration.md](configuration.md#alerts).

Change the `brand` line to any invented company name. **Do not use your real company name.**

Under `[trust]`, put your office or admin address in `ignore_ips`, so that your own tests never isolate you.

The `[moving_target]`, `[deception]` and `[response]` sections are on by default. See
[configuration.md](configuration.md) to change how often the decoys move, how quickly a visitor is isolated and
for how long.

```bash
sudo systemctl restart sarab
```

## Step 7. Open the fake doors to the internet

With `ufw`:

```bash
sudo ufw allow 8080/tcp    # web fake doors
sudo ufw allow 2222/tcp    # SSH look-alike
sudo ufw allow 2323/tcp    # Telnet look-alike
sudo ufw allow 6379/tcp    # Redis look-alike
for p in 21 25 445 3306 3389 9200; do sudo ufw allow $p/tcp; done   # IT look-alikes
```

If your provider has its own firewall (security group), open the same ports there.

**Do not open port 8844.** That is the dashboard. To use it from anywhere, see "Open the dashboard on a domain" below.

To put the web doors on ports 80 and 443, where scanners look first, edit `/etc/sarab/sarab.conf`:

```ini
[http]
ports = 80, 8080
tls_ports = 443
```

and restart. The service is allowed to use low ports without running as root.

## Step 8. Check that it works

On the Sarab machine:

```bash
sudo systemctl status sarab
sudo journalctl -u sarab -f
```

From **another** machine, send a harmless test visitor (replace the address with your sensor's):

```bash
git clone https://github.com/infosec4tc-hub/cs365-sarab.git && cd cs365-sarab
python3 -m sarab simulate ai-agent --host 203.0.113.10 --port 8080
```

Within seconds the journal on the Sarab machine shows a critical alert, and the test machine is isolated. The
dashboard shows it under "isolated now", and so does:

```bash
sudo sarab report
```

From now on the test machine only gets the slow fake archive, and the other doors stay silent for it. That is the
intended result. To release it: `sudo systemctl restart sarab` (isolation is kept in memory).

You can also attack the sensor from itself. Each run uses a fresh local address (`127.0.x.y`), so it never isolates
anything real:

```bash
sarab simulate ai-agent
sarab simulate ai-swarm     # two machines share stolen secrets; Sarab links them
```

## Step 9. Look at the dashboard

The dashboard listens only on the machine itself. Two ways to open it.

**From anywhere, with HTTPS and a login (easiest).** You need a domain name, for example `sarab.example.com`.
When you run the installer in a terminal it asks:

```
Open the dashboard on the internet with HTTPS and a login? (needs a domain name) [y/N]
```

Answer `y`, type the domain, then choose a login name and a password. Or give the domain up front:

```bash
sudo bash install.sh --public sarab.example.com
```

Then, at your DNS provider, add an **A record** for the domain pointing to the server's public IP. On Cloudflare,
set it to **DNS only** (grey cloud) so the free certificate can be issued. Open `https://sarab.example.com` and sign
in. If ports 80 and 443 are free, the installer installs Caddy, which gets and renews the certificate on its own.

Change the password any time in the dashboard: **Settings → Dashboard password** (it asks for the current
password, and signs everyone else out). Forgot it? Reset it on the server with `sudo sarab dashboard-login`, which
also removes the password set from the dashboard. Remove the login with
`sudo sarab dashboard-login --remove` (the public address is then refused, and the dashboard is local only).

**Already running a web server on 80/443?** The installer leaves it alone and prints the site to add. For Caddy:

```
sarab.example.com {
    reverse_proxy 127.0.0.1:8844
}
```

For nginx, `proxy_pass http://127.0.0.1:8844;` with `proxy_set_header Host $host;` and
`proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`. If that proxy runs in Docker, it cannot reach
`127.0.0.1` on the host: add the Docker network's gateway to `[dashboard] bind` and the network to
`trusted_proxies`, allow that one port from the network in your host firewall, and point the proxy there. Example
from our test server, where CISO Assistant's Caddy container holds port 443:

```ini
[dashboard]
bind = 127.0.0.1, 172.19.0.1
trusted_proxies = 127.0.0.1, ::1, 172.19.0.0/16
public_host = sarab.example.com
```

```bash
sudo ufw allow from 172.19.0.0/16 to 172.19.0.1 port 8844 proto tcp
# in the container's Caddyfile:  sarab.example.com { reverse_proxy 172.19.0.1:8844 }
```

**Local only, with an SSH tunnel.** From your laptop:

```bash
ssh -L 8844:127.0.0.1:8844 youruser@your-sarab-server
```

Then open `http://127.0.0.1:8844` in your browser. The button at the top switches between English and Arabic.

## Daily use

| You want to | Command |
|---|---|
| See live alerts | `sudo journalctl -u sarab -f` |
| Get a summary of the last day | `sudo sarab report` |
| Get it in Arabic | `sudo sarab report --lang ar` |
| See the base fake credentials | `sudo sarab tokens` |
| See who is isolated | The dashboard, or `sudo sarab report` |
| Release everyone | `sudo systemctl restart sarab` |
| Check the settings | `sarab --config /etc/sarab/sarab.conf check` |
| Restart after a config change | `sudo systemctl restart sarab` |

Files:

| Path | Content |
|---|---|
| `/etc/sarab/sarab.conf` | Configuration |
| `/var/log/sarab/alerts.jsonl` | Alerts, one JSON object per line |
| `/var/log/sarab/events.jsonl` | Every event |
| `/var/lib/sarab/honeytokens.json` | This install's base fake credentials and its signing key |
| `/var/lib/sarab/issued-tokens.jsonl` | Which fake secrets were handed to which address |

## Recording a demo

A script that works for a screen recording on a fresh Ubuntu machine. Every step is repeatable.

| Scene | Command | What the viewer sees |
|---|---|---|
| 1. Get it | `git clone https://github.com/infosec4tc-hub/cs365-sarab.git && cd cs365-sarab` | No dependencies to install |
| 2. The four defences, narrated | `python3 -m sarab demo --pause 2` | A person stays at low; the AI agent's notes go stale, its stolen password is traced, it reports its own model and goal, and it is isolated in under a second |
| 3. In Arabic | `python3 -m sarab demo --lang ar --pause 2` | The same story and alert in Arabic |
| 4. Install as a service | `sudo bash install.sh` | Self-test and service |
| 5. Attack it with a swarm | `sarab simulate ai-swarm` | Two attacker addresses, one sharing the other's stolen secrets |
| 6. See the result | `sudo sarab report` | Both addresses isolated |
| 7. The alert | `sudo journalctl -u sarab -n 60` | The critical alert in plain words |
| 8. The dashboard | SSH tunnel as in Step 9 | Isolated count, self-reported model, mirage countdown |

`sarab demo` uses its own private copy on `127.0.0.1` and its own temporary folder. It never touches an installed
sensor, so you can run it as many times as you need. Use `--quiet` to hide individual requests.

## Update

```bash
cd cs365-sarab && git pull && sudo bash install.sh
```

Your configuration, logs and fake credentials are kept.

## Remove

```bash
sudo bash uninstall.sh            # keeps configuration and logs
sudo bash uninstall.sh --purge    # removes everything
```

## Docker instead

```bash
docker compose up -d --build
docker compose logs -f
```

Since 0.8.2 the image keeps the dashboard closed to the network. To use it: choose a login with
`docker compose run --rm sarab dashboard-login` (it is kept in the data volume), mount your own `sarab.conf`
with `[dashboard] bind = 0.0.0.0`, and restart; the port stays mapped to `127.0.0.1:8844` on the host. Sarab
refuses a network bind while no login exists. To show the host's operating system and name rather than the
container's, uncomment the `SARAB_HOST_ROOT` lines in `docker-compose.yml` (they mount the host's
`/etc/os-release` and `/etc/hostname` read-only under `/host`).

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `NOT OPENED: ... address already in use` | Another program uses that port. Change the port in `sarab.conf` or stop the other program |
| `NOT OPENED: ... permission denied` on a port below 1024 | You started `sarab run` by hand as a normal user. Use the service, which is allowed low ports |
| No alerts arrive from outside | A firewall still blocks the ports. Check `ufw status` and your provider's firewall |
| All visitors show the same address | Sarab is behind a proxy or load balancer. Set `trust_forwarded_for = yes` only if that proxy is yours |
| `dashboard ... (refused: it listens beyond this machine and no dashboard login is set ...)` | Since 0.8.2 an open dashboard is never put on a network address. Run `sudo sarab dashboard-login`, or set `[dashboard] bind = 127.0.0.1` |
| Too many alerts | Raise `min_level` to `high`, or add your own scanner to `[trust] ignore_ips` |
| My test machine now only sees an endless archive, or the doors time out | It was isolated, as designed. `sudo systemctl restart sarab`, then add it to `ignore_ips` |
