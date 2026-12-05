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

## Step 4. Try it before installing (optional, 30 seconds)

```bash
python3 -m sarab selftest --show-alert
```

You should see `SELF-TEST PASSED`. This touches nothing outside the machine.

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
fill in the Telegram or webhook lines. See [integrations.md](integrations.md).

Change the `brand` line to any invented company name. **Do not use your real company name.**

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
sudo ufw allow 502/tcp     # Modbus look-alike
```

If your provider has its own firewall (security group), open the same ports there.

**Do not open port 8844.** That is the dashboard and it stays local.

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

Within seconds the journal on the Sarab machine shows a critical alert.

## Step 9. Look at the dashboard

The dashboard listens only on the machine itself. Open a tunnel from your laptop:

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
| See the fake credentials | `sudo sarab tokens` |
| Restart after a config change | `sudo systemctl restart sarab` |

Files:

| Path | Content |
|---|---|
| `/etc/sarab/sarab.conf` | Configuration |
| `/var/log/sarab/alerts.jsonl` | Alerts, one JSON object per line |
| `/var/log/sarab/events.jsonl` | Every event |
| `/var/lib/sarab/honeytokens.json` | This install's fake credentials |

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

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `NOT OPENED: ... address already in use` | Another program uses that port. Change the port in `sarab.conf` or stop the other program |
| `NOT OPENED: ... permission denied` on a port below 1024 | You started `sarab run` by hand as a normal user. Use the service, which is allowed low ports |
| No alerts arrive from outside | A firewall still blocks the ports. Check `ufw status` and your provider's firewall |
| All visitors show the same address | Sarab is behind a proxy or load balancer. Set `trust_forwarded_for = yes` only if that proxy is yours |
| Too many alerts | Raise `min_level` to `high`, or add your own scanner to `[trust] ignore_ips` |
