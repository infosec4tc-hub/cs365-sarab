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
| `ai-agent` | Reads `robots.txt`, reads the fake `.env`, uses the password it found, changes its attack five times, follows the hidden link, obeys the hidden instruction, writes to the fake controller | level critical, AI high |

## 2. Automated tests

```bash
python3 -m unittest discover -s tests -v
```

18 tests. They open real sockets on `127.0.0.1` and need no extra packages.

## 3. A test visitor from another machine

After installation, from a different machine:

```bash
python3 -m sarab simulate ai-agent --host <your-sensor-address> --port 8080 --modbus-port 502 --redis-port 6379 --ssh-port 2222
python3 -m sarab simulate scanner  --host <your-sensor-address> --port 8080
python3 -m sarab simulate human    --host <your-sensor-address> --port 8080
```

Use this **only against a Sarab sensor that you run**.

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
- which signals fired, and which did not (especially `prompt_canary` and `fast_chain`);
- how long the tool spent in the endless archive.

Results like these are the most valuable contribution this project can receive.

## 5. The open internet

Leave a sensor online for a week and run `sudo sarab report --hours 168`. Expect a steady stream of level low and
medium visitors: that is the normal background noise of the internet. High and critical visitors are the ones to
read.
