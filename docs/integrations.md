# Integrations

## The block list

Every isolated address is written to `/var/lib/sarab/blocklist.txt` (or `[response] blocklist_file`), one per line,
with its expiry. Expired entries drop out automatically. Two ways to read it:

```bash
sudo sarab blocklist            # table with expiry, level and AI likelihood
sudo sarab blocklist --plain    # bare addresses, one per line, for scripts
```

Feed `--plain` to your perimeter firewall, a cloud security group or a CDN deny list with a small cron job.

## nftables on the sensor (optional)

`sudo bash install.sh --firewall` installs three systemd units from
[integrations/nftables](../integrations/nftables) and runs `sarab firewall` once:

| Unit | Job |
|---|---|
| `sarab-firewall.service` | Runs `sarab firewall`: builds the `inet sarab` table from the block list |
| `sarab-firewall.path` | Runs the service each time the block list changes |
| `sarab-firewall.timer` | Runs it one minute after boot and every five minutes, so expired entries leave the table |

The table drops traffic from isolated addresses **to the fake-door ports only**, with the same expiry as the block
list. Your real SSH and every other port stay open. Loopback, link-local, multicast and `ignore_ips` addresses are
never added. To look at it or remove it:

```bash
sudo sarab firewall --dry-run           # print the rules without applying them
sudo nft list table inet sarab
sudo sarab firewall --remove            # delete the table
```

## Wazuh active response

To block isolated addresses on your **real** servers, use Wazuh's active response on rule 100905 (Sarab isolated a
source). Steps: [integrations/wazuh/active-response.md](../integrations/wazuh/active-response.md). Test it with a
documentation address first; a wrong rule can block your own staff.

## Webhook

```ini
[alerts]
webhook_url = https://example.com/hooks/sarab
```

Every alert is sent as a JSON POST. The body is the alert object plus a `message` field holding the plain-language
text in your configured language. It works with anything that accepts JSON: n8n, Make, a small script of your own.
Slack and Microsoft Teams incoming webhooks expect their own field names, so put a small automation in between or
use the Telegram option.

## Telegram

1. In Telegram, talk to **@BotFather**, send `/newbot` and follow the questions. You receive a bot token.
2. Send any message to your new bot.
3. Open `https://api.telegram.org/bot<TOKEN>/getUpdates` in a browser and copy the `chat.id` value.
4. Put both in the configuration and restart:

```ini
[alerts]
telegram_bot_token = 1234567890:AA...
telegram_chat_id = 123456789
```

The server needs outbound HTTPS access to `api.telegram.org`.

## Wazuh

Sarab writes one JSON object per line, which the Wazuh agent reads directly.

1. Install the Wazuh agent on the Sarab machine.
2. Add the block from [integrations/wazuh/ossec-localfile.xml](../integrations/wazuh/ossec-localfile.xml) to
   `/var/ossec/etc/ossec.conf` on the agent.
3. Allow the agent to read the logs: `sudo usermod -aG sarab wazuh` and restart the agent.
4. On the Wazuh manager, copy [integrations/wazuh/sarab_rules.xml](../integrations/wazuh/sarab_rules.xml) to
   `/var/ossec/etc/rules/` and restart the manager.

The rules include 100905 (a source was isolated), 100906 (an AI agent reported its own model) and 100907 (a fake
secret was used by a different address: swarm or relay). The rule file is a starting point. Test it on your manager with `wazuh-logtest`, using a line from
`/var/log/sarab/alerts.jsonl`, before you rely on it.

## Any other SIEM

Collect `/var/log/sarab/alerts.jsonl` (few lines, high value) and, if you want the detail,
`/var/log/sarab/events.jsonl`. Every line has `"program":"sarab"` to filter on.

## Using the fake credentials in your real monitoring

`sudo sarab tokens` prints this install's base fake credentials. Add them as watch-words in your real log
monitoring. A match there means an attacker who visited Sarab is now trying the stolen values on a real system.

Per-visitor secrets differ for every visitor but keep recognisable prefixes (the access key starts with `AKIA`, like
the base one). `/var/lib/sarab/issued-tokens.jsonl` lists every secret handed out and to which address, so a
value found in your real logs can be traced back to the visitor that stole it.
