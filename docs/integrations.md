# Integrations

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

The rule file is a starting point. Test it on your manager with `wazuh-logtest`, using a line from
`/var/log/sarab/alerts.jsonl`, before you rely on it.

## Any other SIEM

Collect `/var/log/sarab/alerts.jsonl` (few lines, high value) and, if you want the detail,
`/var/log/sarab/events.jsonl`. Every line has `"program":"sarab"` to filter on.

## Using the fake credentials in your real monitoring

`sudo sarab tokens` prints this install's fake credentials. Add them as watch-words in your real log monitoring. A
match there means an attacker who visited Sarab is now trying the stolen values on a real system.
