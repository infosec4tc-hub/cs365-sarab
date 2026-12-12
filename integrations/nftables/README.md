# nftables units for CS365 Sarab

Installed by `sudo bash install.sh --firewall`. They keep an nftables table, `inet sarab`, in step with Sarab's
block list, so isolated addresses can no longer reach the fake doors at all.

| File | Job |
|---|---|
| `sarab-firewall.service` | Oneshot: `sarab --config /etc/sarab/sarab.conf firewall` |
| `sarab-firewall.path` | Starts the service when `/var/lib/sarab/blocklist.txt` changes |
| `sarab-firewall.timer` | Starts it one minute after boot and every five minutes |

What the table does:

- drops TCP traffic from isolated IPv4 and IPv6 addresses to the **fake-door ports only** (the web, TLS, SSH,
  Telnet, Redis and Modbus look-alike ports from `sarab.conf`);
- each address expires with its isolation;
- loopback, link-local, multicast and `[trust] ignore_ips` addresses are never added.

Your real SSH and every other service are not touched. The table is replaced in one atomic step each time.

```bash
sudo sarab firewall --dry-run     # show the rules
sudo nft list table inet sarab    # show what is loaded
sudo sarab firewall --remove      # remove the table
```
