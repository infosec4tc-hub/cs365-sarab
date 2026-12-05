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
      K["honeytokens.py<br/>fake credentials per install"]
    end
    subgraph out["Outputs"]
      J["events.jsonl<br/>alerts.jsonl"]
      N["alerts.py<br/>console, webhook, Telegram"]
      D["dashboard.py<br/>127.0.0.1 only"]
    end
    H --> S
    T --> S
    C --- H
    K --- C
    S --> F --> A
    S --> J
    A --> N
    S --> D
```

## Modules

| File | Job |
|---|---|
| `sarab/cli.py` | Commands: `run`, `selftest`, `simulate`, `report`, `tokens`, `check` |
| `sarab/config.py` | Reads and validates `sarab.conf` |
| `sarab/server.py` | Opens every listener, enforces connection limits and timeouts |
| `sarab/doors/http.py` | Parses a request, routes it to invented content, reports signals |
| `sarab/doors/tcp.py` | Minimal SSH, Telnet, Redis and Modbus look-alikes |
| `sarab/doors/content.py` | All pages and fake files |
| `sarab/engine.py` | Sessions, scoring, events, alerts |
| `sarab/fingerprint.py` | Signatures, weights, payload patterns |
| `sarab/advice.py` | Maps what was touched to what to check first |
| `sarab/honeytokens.py` | Creates and recognises this install's fake credentials |
| `sarab/alerts.py` | Delivers alerts without blocking the doors |
| `sarab/dashboard.py` | Local dashboard and its JSON endpoint |
| `sarab/simulate.py` | Harmless test visitors |
| `sarab/data/*.json` | Signatures and advice, editable without touching code |

## Life of a request

1. A connection arrives. `server.py` checks the global and per-address limits and starts a 180-second timer.
2. The door reads a bounded amount of data (16 KB of headers, 64 KB of body for web doors).
3. The door decides what invented content to return and which **signals** the request raises.
4. `engine.record()` adds the signals to the visitor's session, recomputes the level and the AI likelihood, writes
   one line to `events.jsonl`, and sends an alert if the session crossed a threshold.
5. The door answers, slowly if the tarpit applies, and closes the connection.

## Security boundaries

Sarab is built to be attacked, so these rules are enforced in code and covered by tests.

- **Nothing a visitor sends is executed, stored as a file, or used to open a file.** Responses come from fixed
  functions in `content.py`. A request for `/../../etc/passwd` gets a fake 404.
- **Nothing a visitor sends causes an outbound connection.** The only outbound traffic is your own webhook or
  Telegram alert.
- **Input is bounded** in size, time and count at every door.
- **Attacker text is cleaned** of control characters and truncated before it is logged.
- **Passwords are masked** before logging (`mask()` in `doors/http.py`).
- **The dashboard** binds to `127.0.0.1`, has a strict Content-Security-Policy, and inserts data with
  `textContent` only.
- **The service** runs as user `sarab` with a read-only filesystem except its data and log folders, no new
  privileges, a memory cap, and only the capability needed to bind low ports.

## Data formats

`events.jsonl`, one object per line:

```json
{"program":"sarab","type":"event","sensor":"sarab-01","ts":"2026-12-05T08:27:08.637Z","event_id":41,
 "src_ip":"203.0.113.45","door":"http","dst_port":8080,"kind":"login_attempt","family":"login",
 "new_signals":["login_attempt"],"level":"medium","threat_score":35,"ai_likelihood":"low",
 "status":200,"method":"POST","path":"/login","user_agent":"python-httpx/0.27.2","tool":"python-httpx",
 "username":"admin","password_masked":"Pa********** (12 chars)"}
```

`alerts.jsonl` adds `signals`, `tools`, `looking_for` and the ready-to-read `text.en` and `text.ar`.
