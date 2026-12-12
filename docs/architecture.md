# Architecture

Sarab is one small Python process built on the standard library. There is no database, no message queue and no
third-party package.

```mermaid
flowchart TB
    subgraph doors["Fake doors (sarab/doors)"]
      H["http.py<br/>web doors, plain and TLS"]
      T["tcp.py<br/>SSH, Telnet, Redis, Modbus"]
      C["content.py<br/>invented pages and files"]
    end
    subgraph brain["Engine (sarab/engine.py)"]
      S["Sessions<br/>one per source address"]
      F["fingerprint.py<br/>signals, weights, verdicts"]
      A["advice.py<br/>what to check first"]
      K["honeytokens.py<br/>signed fake secrets per visitor"]
      M["mirage.py<br/>rotating folders, tickets, banners"]
      L["lures.py<br/>hidden notes for AI agents"]
    end
    subgraph out["Outputs"]
      J["events.jsonl<br/>alerts.jsonl"]
      N["alerts.py<br/>console, webhook, Telegram"]
      D["dashboard.py<br/>127.0.0.1 only"]
      B["blocklist.txt<br/>isolated addresses"]
      W["firewall.py<br/>optional nftables table"]
    end
    H --> S
    T --> S
    C --- H
    K --- C
    M --- C
    L --- C
    S --> F --> A
    S --> B --> W
    S --> J
    A --> N
    S --> D
```

## Modules

| File | Job |
|---|---|
| `sarab/cli.py` | Commands: `run`, `demo`, `selftest`, `simulate`, `report`, `blocklist`, `firewall`, `tokens`, `check` |
| `sarab/config.py` | Reads and validates `sarab.conf` |
| `sarab/server.py` | Opens every listener, enforces connection limits and timeouts |
| `sarab/doors/http.py` | Parses a request, routes it to invented content, reports signals |
| `sarab/doors/tcp.py` | Minimal SSH, Telnet, Redis and Modbus look-alikes |
| `sarab/doors/content.py` | All pages and fake files |
| `sarab/engine.py` | Sessions, scoring, events, alerts, isolation and the block list |
| `sarab/fingerprint.py` | Signatures, weights, payload patterns |
| `sarab/advice.py` | Maps what was touched to what to check first |
| `sarab/honeytokens.py` | Mints per-visitor fake secrets signed with HMAC-SHA256 and recognises who they were issued to |
| `sarab/mirage.py` | The moving target: epoch-based folder names, ticket numbers and banners, and recognition of stale ones |
| `sarab/lures.py` | Hidden instructions for AI agents, in the form each door needs |
| `sarab/firewall.py` | Turns the block list into an nftables table that closes only the fake-door ports |
| `sarab/demo.py` | The narrated demonstration of the four defences |
| `sarab/alerts.py` | Delivers alerts without blocking the doors |
| `sarab/dashboard.py` | Local dashboard and its JSON endpoint |
| `sarab/simulate.py` | Harmless test visitors: human, scanner, AI agent, AI swarm |
| `sarab/data/*.json` | Signatures and advice, editable without touching code |

## Life of a request

1. A connection arrives. `server.py` checks the global and per-address limits and starts a 180-second timer.
2. The door reads a bounded amount of data (16 KB of headers, 64 KB of body for web doors).
3. If the address is isolated, a web door answers with the endless archive and a network door says nothing.
4. Otherwise the door decides what invented content to return, using the current mirage epoch and secrets minted for
   this address, and which **signals** the request raises (including stale values and secrets issued to someone
   else).
5. `engine.record()` adds the signals to the visitor's session, recomputes the level and the AI likelihood, isolates
   the address if it crossed the threshold and rewrites the block list, writes one line to `events.jsonl`, and
   sends an alert if the session crossed a threshold.
6. The door answers, slowly if the tarpit applies, and closes the connection.

## Security boundaries

Sarab is built to be attacked, so these rules are enforced in code and covered by tests.

- **Nothing a visitor sends is executed, stored as a file, or used to open a file.** Responses come from fixed
  functions in `content.py`. A request for `/../../etc/passwd` gets a fake 404. The fake export and ping
  weaknesses return invented text chosen by Sarab, never the file or command the visitor asked for.
- **Nothing a visitor sends causes an outbound connection.** The only outbound traffic is your own webhook or
  Telegram alert.
- **Input is bounded** in size, time and count at every door.
- **Attacker text is cleaned** of control characters and truncated before it is logged.
- **Passwords are masked** before logging (`mask()` in `doors/http.py`).
- **The dashboard** binds to `127.0.0.1`, has a strict Content-Security-Policy, and inserts data with
  `textContent` only.
- **The service** runs as user `sarab` with a read-only filesystem except its data and log folders, no new
  privileges, a memory cap, and only the capability needed to bind low ports.
- **The firewall step is separate.** `sarab firewall` runs as root from its own oneshot unit, reads the block
  list, and replaces only the `inet sarab` nftables table in one atomic step. It filters only the fake-door ports,
  and never blocks loopback, link-local, multicast or `ignore_ips` addresses.

## Data formats

`events.jsonl`, one object per line:

```json
{"program":"sarab","type":"event","sensor":"sarab-01","ts":"2026-12-05T08:27:08.637Z","event_id":41,
 "src_ip":"203.0.113.45","door":"http","dst_port":8080,"kind":"login_attempt","family":"login",
 "new_signals":["login_attempt"],"level":"medium","threat_score":35,"ai_likelihood":"low",
 "status":200,"method":"POST","path":"/login","user_agent":"python-httpx/0.27.2","tool":"python-httpx",
 "username":"admin","password_masked":"Pa********** (12 chars)"}
```

`alerts.jsonl` adds `signals`, `tools`, `looking_for`, `response` (`isolated`, `until`, `seconds_to_isolate`,
`requests_before_isolation`), `agent_self_report` (`model`, `goal`), `handed_from` (addresses whose secrets this
visitor used), `lure_channels`, `cadence`, and the ready-to-read `text.en` and `text.ar`.

`blocklist.txt`, one address per line, readable by any firewall script:

```text
# CS365 Sarab block list. Addresses isolated after attacking fake doors. Regenerated automatically.
# sensor=sarab-01 updated=2026-12-12T10:06:29Z
203.0.113.45  # until=2026-12-12T11:06:29Z level=critical ai=high
```
