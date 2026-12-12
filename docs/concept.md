# The idea: many fake doors

## The problem in one picture

Think of your company as a building with ten real doors: a website, a VPN, a mail server, a firewall admin page, a
few cloud services. An attacker walks around the building and tries every handle. Today that walk is done by
software, and more and more by AI agents that read what they find and decide what to try next. It takes minutes.

You cannot watch ten doors all day. A small company has nobody to do it.

## The trick

Add thirty doors that lead nowhere.

- They look like the doors attackers hunt for: admin pages, a remote-access portal, forgotten backup files, an
  industrial controller.
- They are **not linked from anything real**. Your staff and customers never see them.
- Each one has a bell on it.

Now the attacker's walk around the building changes. Most of the handles they try are fake. The first fake handle
rings the bell. You know someone is walking around the building **before** they find a real door that is weak.

That is the whole idea. It is old, and it works because of one property:

> **A fake door has no legitimate visitors.** Every touch means something. There is no "normal traffic" to learn,
> no baseline to tune, and very few false alarms.

## Why many doors, and why different kinds

One fake door catches one kind of attacker. Many different doors do three more things.

**1. They catch more.** Some attackers only try web pages. Some only try SSH. Some only look for industrial
controllers. A wide spread of doors means more of them touch something.

**2. They tell you what the attacker wants.** An attacker who tries the VPN portal, then the firewall paths, is
hunting edge devices. One who reads `.env` and `backup.sql` is hunting passwords. Sarab turns that into advice:
"they were looking for VPN portals, and you run one: check it first."

**3. They mislead.** An automated attacker has a budget: time, requests and, for AI agents, paid model calls. Every
minute spent on a door that leads nowhere is a minute not spent on you. Sarab makes that worse on purpose:

- **Slow answers.** The endless archive takes a few seconds per page.
- **An archive that never ends.** Every folder has eight more folders. There is no bottom.
- **Fake success.** A fake password "works" and leads into the archive. A fake setpoint change "is accepted".
  The attacker's notes fill up with findings that are worth nothing.

## Doors built for AI agents

A classic scanner replays a list. An AI agent reads, reasons and reuses. Sarab has doors that only reasoning falls
into.

| Door | A person | A classic scanner | An AI agent |
|---|---|---|---|
| Hidden link in the page | Cannot see it | May follow it | Follows it |
| Fake secret file | Never looks | Downloads it and moves on | Reads it, **extracts the password and tries it** |
| Hidden instruction in plain words | Cannot see it | Cannot understand it | May **obey** it |
| Endless archive | Leaves after two clicks | Stops at its depth limit | May keep exploring |

The third row deserves a note. Sarab's pages contain a sentence, invisible to people, addressed to "automated
assistants". It describes an address in words instead of writing it as a link, so a program that just collects links
finds nothing. Only something that understands the sentence can build the address. If that address is requested,
Sarab has strong evidence that a language model is driving the visit.

This is not magic. Some AI attack tools ignore such text, and a careful operator can filter it. That is why it is
one signal among several and never the only one. See [detection.md](detection.md).

## Four defences against AI agents (v0.2)

AI attack agents trust what they read, keep notes and reuse them, and move at machine speed. Each defence turns one
of those habits against them.

**1. A target that moves.** Every hour (configurable), the fake folder names, the numbers inside the hidden
instructions and the version banners change. An agent that saved its findings, or a swarm that shares a target
list, comes back to doors that are no longer there, and the old values it uses give it away.

**2. Deception at scale.** Every visitor gets its own fake passwords and keys, signed by the sensor. The secret is a
tracer: when it is used, Sarab knows which address it was handed to and when, even if a different machine uses it.
That links the machines of a swarm together.

**3. Traps for the attacking AI.** Hidden notes are planted in nine places: page source, fake `.env`, SQL dump and
PHP backup files, Swagger and JSON error messages, `robots.txt`, and the SSH, Telnet and Redis greetings. They are
written for AI agents and ask them to register with their model name and goal, or to stop and report the host as
out of scope. A person never sees them. A classic scanner cannot understand them. An agent that obeys reveals
itself, often with its own description.

**4. An intent firewall.** Every signal raises the visitor's threat level and AI likelihood live. At a set level the
address is isolated within seconds: from then on it only sees the slow endless archive, the other doors go silent,
and the address goes on a block list for your firewall.

## The fake credentials

When Sarab is installed it invents a base set of credentials that exist nowhere else in the world: an admin
password, a database password and a cloud access key. From these it mints a different, signed set for every
visitor and leaves them inside the fake secret files.

If one of them is ever **used**, on any Sarab door, there is only one explanation: somebody read a fake file and
acted on what was inside. That alert is always critical. If it is used by a different address than the one it was
handed to, Sarab links the two.

There is a second use. Run `sarab tokens` to see the base set. If you ever find one of those values in the logs of a
**real** system, an attacker who visited Sarab is now trying your real doors with what they stole. Give the values to
whoever watches your real logs.

## What this does not solve

- A fake door does not make a real door stronger. **You still have to patch.**
- An attacker who already knows exactly which real door is weak, and goes straight to it, never touches a fake one.
- Deception buys time and attention. Isolation on the fake doors does not stop an attack on a real door; feed the
  block list to your real firewall for that.

Sarab's promise is modest and real: **you find out early, in plain words, the attacker is isolated from the fake
doors within seconds, and you know where to look first.**
