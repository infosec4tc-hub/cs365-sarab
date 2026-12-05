**What this changes and why**

**Checklist**

- [ ] Standard library only, no new dependencies
- [ ] Defence only
- [ ] Input is bounded in size and time; nothing a visitor sends is executed or used to open a file
- [ ] Alert text is plain language, in English and Arabic
- [ ] `python3 -m unittest discover -s tests` passes
- [ ] `python3 -m sarab selftest` passes
- [ ] Commits are signed off (`git commit -s`)
