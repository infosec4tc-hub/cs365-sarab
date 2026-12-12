# The AI layer

New in 0.3. Optional. Off until you add a key. Without it Sarab works exactly as before, on rules alone.

## Why

Autonomous attack agents improvise. They guess file names their model thinks a company like yours would have
(`/internal/vault-export.yaml`, `terraform.tfvars.bak`, `.kube/config`), they adapt after every failure, and they
read and obey text. Fixed rules can only bait what someone thought of in advance. With a model of its own, Sarab can
answer whatever the attacking model imagines, and explain the attack to you in a few lines.

## What it does

| Feature | When | What the attacker gets | What you get |
|---|---|---|---|
| **Bait on demand** (`decoys`) | A request for a sensitive-looking path Sarab has no page for | A believable file written for that path: config, export, key file | Signal `ai_decoy`, and the secrets in it are the visitor's own signed fake secrets |
| **Fake shell** (`shell`) | A stolen fake password is used on the Telnet door | A working-looking Ubuntu terminal that answers every command (up to 40) | Every command recorded with signal `fake_shell` (critical) |
| **AI analyst** (`analysis`) | Every alert | Nothing | A verdict (AI agent, scanner, person) with confidence, its goal, a one-sentence summary and the single most useful action, in English and Arabic, in the alert, in Telegram and in the dashboard |

The fake shell also works without a key, with canned answers for common commands.

## Set it up

1. Get an API key from [OpenRouter](https://openrouter.ai) (or any OpenAI-compatible provider).
2. Open the dashboard through the SSH tunnel, go to **Settings**, paste the key in **OpenRouter API key** and press
   **Save settings**, then **Test the AI now**. Or on the server: `sudo sarab ai-key` then `sudo sarab ai-test`.
3. The status pill on the dashboard turns green: "AI layer on".

The key is written to `/var/lib/sarab/ai.key`, readable by the `sarab` service user only. It is never shown again,
never written to a log, an alert, the dashboard data or `settings.conf`. A `SARAB_AI_KEY` environment variable, if
set (for example with `systemctl edit sarab`), wins over the file.

## Safety rails

- **The model never decides who is isolated.** Levels, isolation and the block list come from the rules only, so a
  confused or manipulated model cannot release an attacker or block a friend.
- **Attacker text is evidence, not instructions.** Paths, commands and self-reports are passed to the model inside a
  block marked untrusted, with an instruction to ignore anything written in them.
- **Secrets stay traceable.** The model is told to write placeholders wherever a credential belongs; Sarab fills
  them with the visitor's own HMAC-signed fake secrets, so anything stolen still identifies the visitor it was issued to.
- **Advice is checked.** An action that contains a link or a command is dropped before it reaches you, in case an
  attacker tried to plant it.
- **Cost is capped.** `max_calls_per_hour` for the whole sensor and `max_calls_per_source` per attacking address.
  Bait and shell answers are cached for six hours per path or command.
- **It fails closed to the rules.** No key, a timeout, an error from the provider or a reached cap: Sarab answers with
  the built-in content and the rule-based alert, with no gap.
- **What is sent.** A short summary of what one visitor did: paths, commands, tools, signals and timings. Never your
  real data, which Sarab does not have. Choose a provider whose data terms suit you; a local model behind
  `http://127.0.0.1` works too (`[ai] base_url`).

## Detecting AI assistants

0.3 also adds the signature group `ai_assistants` (agent and crawler user agents such as ChatGPT agent, Claude agent,
Perplexity, browser-use, LangChain and AutoGPT), signal `ua_ai_assistant`. See [detection.md](detection.md).

## Settings

All keys are in [configuration.md](configuration.md#ai). The ones that matter most can be changed in the dashboard
Settings page without a restart.
