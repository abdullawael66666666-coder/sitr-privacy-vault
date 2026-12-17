# Contributing to Sitr

Thanks for helping make Sitr better. It is a small, offline-first, stdlib-only Python
project; contributions that keep it that way are the most valuable.

## Ground rules

- **Never commit sensitive material.** No real personal data, vaults, databases,
  models, API keys, tokens, or sanitized/restored documents — in code, tests, issues,
  or examples. Use clearly synthetic data (`user@example.com`, test card numbers that
  pass Luhn, invented IDs). The `.gitignore` rules exist for this; do not weaken them.
- **Core stays stdlib-only and offline.** New runtime dependencies or network calls in
  the core need a strong justification and maintainer approval first. Optional
  features belong behind extras.
- **Detection honesty.** Do not present detection as complete or guaranteed, in code,
  UI text, or docs. Human review is a feature.
- **Local AI stays optional and manual.** Suggestions from a local llama.cpp server
  must remain localhost-only, review-first, and never auto-applied. Do not add model
  downloading or bundling.
- **Vault safety.** Changes to vault cryptography or format must preserve
  encrypt-then-MAC semantics, fail closed on tampering/wrong passphrase, version the
  format, and include migration tests.

## Development setup

Requires Python 3.11 or newer. The core has no runtime dependencies.

```bash
git clone <your-fork-url>
cd sitr-privacy-vault
python -m unittest discover -s tests
python -m sitr serve
```

For the optional PDF extra during development:

```bash
pip install -e ".[pdf]"
```

## Making changes

1. Open an issue first for anything beyond a small fix, describing the problem with
   synthetic examples only.
2. Add or update tests for every behaviour change — especially detector changes
   (positive, negative, and checksum-invalid cases) and vault changes (round-trip,
   wrong passphrase, tamper detection).
3. Keep detectors validated where the format allows (checksums, embedded structure)
   rather than adding broader regexes that raise false positives.
4. Run the full test suite before submitting:
   `python -m unittest discover -s tests`
5. Update README/docs/changelog when behaviour, commands, or guarantees change.

## Detector contributions

A good detector pull request includes: the category, the validation logic (checksum or
structural check where one exists), synthetic positive/negative examples, and a note on
expected false positives. Country-specific identifiers (like the Egyptian national ID
birth-date check) are welcome when they include equivalent structural validation.

## Reporting security issues

See [SECURITY.md](SECURITY.md). Do not open public issues with exploit details or real
sensitive data.

## License

By contributing, you agree that your contributions are licensed under the MIT License
(see [LICENSE](LICENSE)).
