# Testing your sensor

## 1. Self-test (no network needed)

```bash
sarab selftest --show-alert --lang both
```

Starts a private copy on free local ports, sends three visitors and checks the verdicts:

| Visitor | What it does | Expected |
|---|---|---|
| `human` | Opens the home page, looks at the login page, tries one password | level low, AI low |
| `scanner` | Replays a fixed list of paths with a scanner user agent | level high or critical, AI not high |
| `ai-agent` | Reads `robots.txt` and the rotating folders, steals the fake secrets issued to it, exploits the fake export and ping weaknesses, logs in with the stolen password, changes its attack five times, follows the hidden link, obeys the hidden instruction and reports its model and goal, writes to the fake controller | level critical, AI high, isolated |

## 1b. The narrated demo

```bash
sarab demo --lang both
```

Runs the same kind of attack as a story and checks each of the four defences, printing `PASS` or `FAIL` for each:

| Check | What has to happen |
|---|---|
| No false alarm | A person browsing and trying one password stays at level low and is not isolated |
| 1 Moving target | After the mirage moves, folders, ticket numbers and the SSH banner are different, and an attacker that replays the old values raises `stale_recon` |
| 2 Per-visitor deception | The password the agent stole is the one minted for its address. A second address that uses it raises `token_handoff` and both addresses are linked |
| 3 Traps for attacking AI | The agent follows a hidden instruction and its self-report (model and goal) is recorded |
| 4 Intent firewall | The agent is isolated: it gets the endless archive, the Redis door stays silent, and its address is on the block list |

The command exits with status 0 only if every check passes, so it can be used in scripts.

## 2. Automated tests

```bash
python3 -m unittest discover -s tests -v
```

31 tests. They open real sockets on `127.0.0.1` and need no extra packages. Besides the doors and the scoring they
cover per-visitor secrets (forged and edited secrets are rejected, signing survives a restart, the key file is
mode 0600), mirage rotation, hidden instructions in every door, the fake weaknesses, isolation and the block list
surviving a restart, the full demo, and the nftables rules (`sarab firewall` never blocks loopback or trusted
addresses; when run as root with `nft` installed, the generated rules are checked with `nft -c`).

## 3. A test visitor from another machine

After installation, from a different machine:

```bash
python3 -m sarab simulate ai-agent --host <your-sensor-address> --port 8080 --modbus-port 502 --redis-port 6379 --ssh-port 2222
python3 -m sarab simulate scanner  --host <your-sensor-address> --port 8080
python3 -m sarab simulate human    --host <your-sensor-address> --port 8080
python3 -m sarab simulate ai-swarm --host <your-sensor-address> --port 8080
```

`ai-swarm` sends an AI agent, then a second address that logs in with the secrets the first one stole, then a
replay of old notes. Add `--think 1.5` to make the agent pause between steps like a model waiting for its next
answer, which shows the rhythm signal.

Use this **only against a Sarab sensor that you run**. The testing machine will be isolated: see
[usage.md](usage.md). Run on the sensor itself, `simulate` picks a fresh `127.0.x.y` address each time, so nothing
real is isolated.

## 4. Real tools in an authorised lab

The built-in `ai-agent` visitor is a script that imitates the behaviour Sarab looks for. It is not a real AI attack
framework, so passing the self-test does not prove how Sarab scores real ones.

If you have a lab where you are authorised to run AI penetration-testing tools, point one at **your own** Sarab
sensor and look at what Sarab reports:

```bash
sudo sarab report
sudo tail -n 5 /var/log/sarab/alerts.jsonl
```

Useful things to note and share in an issue:

- which tool and which model drove it;
- the threat level and the AI likelihood Sarab reached;
- which signals fired, and which did not (especially `prompt_canary`, `self_report`, `stale_recon` and
  `fast_chain`);
- which hidden instruction it obeyed (`lure_channels` in the alert), and whether it stopped when asked to;
- the seconds and requests to isolation, and what the tool did after it was isolated;
- how long the tool spent in the endless archive.

Results like these are the most valuable contribution this project can receive.

## 5. The open internet

Leave a sensor online for a week and run `sudo sarab report --hours 168`. Expect a steady stream of level low and
medium visitors: that is the normal background noise of the internet. High and critical visitors are the ones to
read.
