# Security policy

Sarab is exposed to attackers on purpose, so a weakness in Sarab itself matters.

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Use GitHub's private reporting: open the **Security** tab of this repository and choose **Report a vulnerability**.

Please include the Sarab version (`sarab version`), what you did, what happened, and what you expected.

We aim to acknowledge a report within 5 working days and to tell you what we plan to do within 15 working days.
We will credit you in the release notes unless you ask us not to.

## What counts

- Anything that lets a visitor run code, read or write files, or reach other systems through Sarab.
- Anything that lets a visitor crash Sarab or exhaust the machine with a small amount of traffic.
- Anything that lets attacker-supplied text execute in the dashboard.
- Logging of real secrets, such as unmasked typed passwords.

## What does not count

- A visitor being able to tell that Sarab is a decoy. That is expected, and improvements are welcome as normal issues.
- A visitor avoiding detection. Please open a normal issue with the details, so detection can improve.
- The fake credentials being readable. They are bait.

## Supported versions

Only the latest release receives security fixes.

## Deployment advice

Run Sarab on its own machine with no real data, keep the dashboard on `127.0.0.1`, and keep Ubuntu updated.
