# Implementation and configuration guide (Community Edition)

The whole path from an empty server to working alerts, in ten steps. Every command can be copied as it is.
It covers the Community Edition only. More detail on each step: [install-ubuntu.md](install-ubuntu.md).

![CS365 Sarab dashboard during an attack (demo data, documentation IP addresses)](assets/dashboard-attack-demo.png)

## Step 1. Choose the machine

- One small Ubuntu Server 22.04 or 24.04 machine: 1 vCPU, 512 MB RAM, 5 GB disk.
- It needs its own public IP address (or the router forwards the fake-door ports to it).
- **Put no real data on it.** It invites attackers. A separate VPS, or a machine in a DMZ or guest VLAN, is right.
- Inside a company network, one sensor per important segment catches an attacker who is already in.

## Step 2. Move your real SSH away from the fake one

Sarab's SSH look-alike listens on 2222. Keep your real SSH on its own port, allowed only from your own address,
in your cloud firewall. Never open your real SSH port to everyone.

## Step 3. Install

Pick one.

**One click (cloud-init).** When you create the server, paste [`deploy/cloud-init.yaml`](../deploy/cloud-init.yaml)
into the "user data" box. Sarab is running 3 to 5 minutes after the server starts.

**One command** on a server you already have:

```bash
curl -fsSL https://raw.githubusercontent.com/infosec4tc-hub/cs365-sarab/main/deploy/one-click.sh | sudo bash
```

**By hand:**

```bash
sudo apt-get update && sudo apt-get install -y git python3
git clone https://github.com/infosec4tc-hub/cs365-sarab.git && cd cs365-sarab
python3 -m sarab demo          # optional: watch the four defences against a simulated AI agent
sudo bash install.sh
```

**Docker:** `docker compose up -d --build`.

## Step 4. Check the service

```bash
sudo sarab check               # every door, the dashboard and the alert settings
systemctl status sarab --no-pager
sarab version                  # shows "0.8.0 community"
```

## Step 5. Open the fake doors

Open these ports in `ufw` and in your cloud provider's firewall:

```bash
sudo ufw allow 8080/tcp; sudo ufw allow 2222/tcp; sudo ufw allow 2323/tcp; sudo ufw allow 6379/tcp
for p in 21 25 445 3306 3389 9200; do sudo ufw allow $p/tcp; done
```

Do **not** open 8844: that is the dashboard. Step 6 puts it behind HTTPS and a login.

## Step 6. Open the dashboard

Point a sub-domain (for example `sarab.example.com`) at the server with a DNS A record, then:

```bash
cd cs365-sarab && sudo bash install.sh --public sarab.example.com
```

The installer sets up HTTPS and creates a login. The sign-in details are in a file that only root can read; open it
on the server yourself (`sudo cat /root/sarab_dashboard_password.txt`) and change the password after the first
sign-in in **Settings → Dashboard password**. Forgot it? `sudo sarab dashboard-login` resets it.

## Step 7. Set up Telegram alerts

1. In Telegram, open **@BotFather**, send `/newbot`, and give the bot a name.
2. BotFather shows the bot's token. It is a secret: do not paste it into chats, tickets or e-mails.
3. Open your new bot and press **Start**, so it is allowed to message you.
4. In the dashboard, open **Settings → Alerts**. Type the token into **Telegram bot token** yourself, and your chat
   ID into **Telegram chat ID** (a bot such as @userinfobot tells you your ID). Press **Save settings**.
5. Step 9 below sends a first real alert to check it.

Alerts arrive in English and Arabic: what happened, how sure Sarab is, and the one thing to check on your real
systems.

## Step 8. Configure in Settings

| Section | What to set |
|---|---|
| Alerts | Lowest level to alert on (start with `medium`), short or full style, optional webhook URL |
| Isolation | Isolation on or off, how many minutes an attacker stays isolated, isolate likely AI agents early |
| Isolation | Trusted addresses: your office and monitoring IPs, so they never raise alerts |
| Isolation | Sign out after (minutes without activity) |
| Dashboard password | Change it here; everyone else is signed out |

All settings are kept in `/var/lib/sarab/settings.conf` and survive updates. The full list of keys is in
[configuration.md](configuration.md).

## Step 9. Test it from another machine

```bash
nmap -Pn -p 21,25,2222,2323,3306,6379,8080 <server address>
curl -s http://<server address>:8080/.env
```

Within seconds the radar shows a red blinking plane and "UNDER ATTACK", the notifications panel lists the alert,
the "In the fake doors now" panel counts the time the attacker is wasting, and Telegram receives the message.
`sudo sarab report` lists the last 24 hours.

## Step 10. Daily use and updates

- Read each alert's "what to do" line; [usage.md](usage.md) explains every level.
- Weekly: `sudo sarab report --hours 168`.
- Update: `cd cs365-sarab && git pull && sudo bash install.sh --no-questions`.
- Remove: `sudo bash uninstall.sh`.

The full edition adds believable per-attacker machines, an AI analyst, OT doors, firewall and SIEM feeds,
MITRE ATT&CK mapping, threat-intel exports and compliance reports. It has its own implementation guide for
licence holders. Contact: https://infosec4tc.com
