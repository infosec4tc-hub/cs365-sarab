# Block Sarab's isolated addresses on your real servers with Wazuh

Sarab already isolates an attacker on its own fake doors. With Wazuh you can block the same address
on your real machines in the same minute.

1. Load the rules in `sarab_rules.xml` on the Wazuh manager. Rule **100905** fires when Sarab isolates an address.
2. Add this to `/var/ossec/etc/ossec.conf` on the manager, then restart the manager:

```xml
<active-response>
  <command>firewall-drop</command>
  <location>all</location>
  <rules_id>100905</rules_id>
  <timeout>3600</timeout>
</active-response>
```

`firewall-drop` is the block command that ships with Wazuh. `location all` blocks the address on every
agent; use `defined-agent` and `agent_id` to limit it. `timeout` (seconds) should match
`quarantine_minutes` in `/etc/sarab/sarab.conf`.

3. Before you switch it on, put your own office, VPN and admin addresses in Wazuh's `<white_list>` and in
   Sarab's `[trust] ignore_ips`, so neither can ever block you.

Test it with `sarab demo` on the Sarab machine and `wazuh-logtest` on the manager, using a line from
`/var/log/sarab/alerts.jsonl`.
