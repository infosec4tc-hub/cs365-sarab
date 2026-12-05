# Contributing to CS365 Sarab

Thank you for helping. Sarab is small on purpose, so a few rules keep it that way.

## Good first contributions

- **Test results** from an authorised lab or a real deployment. See [docs/testing.md](docs/testing.md).
- **Signatures**: user agents of scanners and AI attack frameworks in `sarab/data/signatures.json`, with a source.
- **Advice and translations**: `sarab/data/families.json` and `sarab/i18n.py`. Arabic review is very welcome.
- **New fake doors**: see the rules below.
- **Documentation fixes**.

## Rules for code

1. **Standard library only.** No third-party runtime dependencies.
2. **Defence only.** Nothing that scans, probes or attacks a visitor. See [docs/legal-and-ethics.md](docs/legal-and-ethics.md).
3. **A door never trusts input.** It must not execute what a visitor sends, use it to open a file, or connect
   anywhere because of it. Bound every read in size and time.
4. **No real brands.** Fake pages stay generic and invented.
5. **Plain language.** Alert text must make sense to a manager. Provide English and Arabic.
6. **Tests.** Add or update a test in `tests/` and run:

```bash
python3 -m unittest discover -s tests -v
python3 -m sarab selftest
```

## How to send a change

1. Open an issue first for anything larger than a small fix, so we can agree on the approach.
2. Fork, create a branch, make the change, run the tests.
3. Open a pull request that says what changed and why.

## Licence of contributions

Sarab is source-available under the terms in [LICENSE](LICENSE). Its copyright is held by InfoSec4TC FZE, which
also offers it under commercial terms. To keep that possible, by submitting a contribution you confirm that:

- you wrote it, or you have the right to submit it;
- you license it to the project under the terms in LICENSE; and
- you grant InfoSec4TC FZE a perpetual, worldwide, royalty-free right to use, modify and distribute your
  contribution as part of Sarab under other licence terms as well.

You keep the copyright in your contribution. Add this line to each commit message to confirm (`git commit -s`):

```
Signed-off-by: Your Name <your.email@example.com>
```

## Conduct

Be respectful. See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
