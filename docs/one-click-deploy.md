# One-click cloud deployment

Two ways to get CS365 Sarab running on a new cloud server in a few minutes. Both work in the Community
Edition and the paid edition.

## 1. Cloud-init (no terminal needed)

1. Create an Ubuntu 22.04 or 24.04 server with your cloud provider.
2. In the "user data" or "cloud-init" box, paste the contents of [`deploy/cloud-init.yaml`](../deploy/cloud-init.yaml).
3. Optional: set `PUBLIC` to your dashboard sub-domain (create its DNS A record first).
4. Create the server. After 3 to 5 minutes Sarab is running. The log is `/var/log/sarab-one-click.log`.

## 2. One command on an existing server

```bash
curl -fsSL https://raw.githubusercontent.com/infosec4tc-hub/cs365-sarab/main/deploy/one-click.sh | sudo bash
```

With a public dashboard:

```bash
curl -fsSL https://raw.githubusercontent.com/infosec4tc-hub/cs365-sarab/main/deploy/one-click.sh -o one-click.sh
sudo PUBLIC=sarab.example.com bash one-click.sh
```

Paid edition customers: add `REPO=` with the repository URL from your licence e-mail.

## After it runs

1. Open the fake-door ports in your **cloud provider's firewall** (the script never changes firewalls):
   web 80/443 or 8080, ssh 2222, telnet 2323, redis 6379, ftp 21, smtp 25, mysql 3306, rdp 3389, smb 445,
   elasticsearch 9200. Keep your real SSH port restricted to your own address.
2. Run `sudo sarab check` to see every door and the dashboard.
3. Add Telegram alerts: create a bot with @BotFather, then enter the token on the server yourself
   (see [usage.md](usage.md)). Never paste the token into a chat or a ticket.
4. Test it from another machine: `nmap -Pn -p 2222,6379,8080 <server>` and watch the radar.
