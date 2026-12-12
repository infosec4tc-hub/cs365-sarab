# Legal and ethics

This page is practical guidance, not legal advice. Laws differ between countries. Ask a lawyer before you deploy in
a regulated environment.

## Sarab is defence only

Sarab answers connections that others choose to make to it. It never:

- scans, probes or connects to a visitor's machine;
- sends anything designed to damage, exploit or take control of a visitor's system;
- plants code that runs on a visitor's machine.

The hidden instructions on Sarab's doors only ask an automated reader to request one more address **on Sarab
itself**, optionally with its model name and goal, or to stop and report the host as out of scope. They never ask
the reader to do anything to its own system or to anyone else.

Isolation and the optional firewall act only on Sarab's own fake doors and the machine Sarab runs on. Blocking an
address elsewhere is your decision, with your own tools.

Contributions that cross this line will be declined. "Hacking back" is illegal in most countries, including when
the other side attacked first.

## Deploy it only where you have the right to

Run Sarab on machines and addresses that you own or are authorised to manage. Do not run it on a shared network
you do not control.

## Do not impersonate

Sarab's pages show an invented company and generic designs. Keep it that way:

- do not set `brand` to your real company name or to anyone else's;
- do not restyle the pages to copy a real product's login screen or logo.

A fake door must attract attackers. It must not trick real customers or staff, and it must not misuse someone
else's brand.

## Personal data

Sarab records source IP addresses, user agents, the usernames that visitors type, what they requested, and any
model name or goal an agent reports about itself. The block list keeps addresses only until their isolation
expires. In many
jurisdictions an IP address is personal data. Reasonable practice:

- keep logs only as long as you need them (the default log rotation keeps 12 weeks);
- restrict who can read `/var/log/sarab`;
- mention security monitoring in your privacy notice if your law requires it.

Typed passwords are masked before they reach the log, because an employee could mistype a real password into a
fake page.

## Sharing what you see

Sharing attacker addresses and behaviour with your national CERT or your provider is usually helpful. Remember that
a source address is often a hacked third party, not the attacker's own machine.

## The test visitors

`sarab simulate` sends harmless requests. Point it only at a Sarab sensor that you run.
