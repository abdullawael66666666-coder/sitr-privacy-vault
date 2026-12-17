# Sitr — Offline Privacy Vault

**Sitr** (Arabic: سِتر, "a covering / protection") is a fully offline tool that finds
sensitive data in text and replaces it *before* you share that text with an external AI
service, a colleague, a support ticket, or anyone else. When the reply comes back, Sitr
can restore the original values locally from an encrypted vault that never leaves your
machine.

- **Offline-first.** The deterministic core needs no internet, no account, and no AI
  model. Nothing is uploaded anywhere.
- **Stdlib-only Python core** (Python ≥ 3.11). No runtime dependencies to install.
- **Local web app + CLI.** Use the browser UI on your own machine, or script it.
- **Windows low-RAM friendly.** Small footprint, no background service, no Electron.
- **Optional local AI suggestions** via a local llama.cpp server (localhost only).
  Suggestions are shown for manual review and are **never auto-applied**. The model is
  not bundled with, or downloaded by, this repository.

> **Honest limitation:** detection is **not guaranteed complete**. No detector catches
> everything — names, context, and unusual formats can slip through. Sitr reduces risk;
> it does not eliminate it. **Always review the sanitized output yourself before
> sharing it.** See [PRIVACY.md](PRIVACY.md) and [SECURITY.md](SECURITY.md).

## What it detects

Detectors validate structure where possible instead of matching blindly:

| Category | Validation |
|---|---|
| Payment cards | Luhn checksum |
| IBAN | mod-97 checksum |
| Egyptian national ID | embedded birth-date check |
| Email, phone, URL, IP addresses | format checks |
| Secrets, API keys, JWTs | known prefixes / structure |

You can also add **custom terms** (names, project codenames, addresses — anything you
never want to leak) and an **allowlist** for values that look sensitive but are safe to
share.

## Replacement modes

- **pseudonymize** (default) — replace each value with a consistent placeholder such as
  `[EMAIL_1]`, so the text stays readable and the same value maps to the same
  placeholder. Reversible via the vault.
- **redact** — replace with a fixed marker. Not reversible.
- **mask** — keep a hint, hide the rest (for example `**** **** **** 4242`).
- **hash** — replace with a stable hash, useful for correlation without disclosure.

## Quick start

Requires Python 3.11 or newer. There is nothing else to install for the core.

Start the local web app:

```bash
python -m sitr serve
```

Then open the local address it prints in your browser. On Windows you can also
double-click `Start-Sitr.bat`.

### CLI examples

Analyze text and report what would be detected, without changing anything:

```bash
python -m sitr analyze notes.txt
```

Sanitize a file (pseudonymize by default) and write the safe copy:

```bash
python -m sitr sanitize notes.txt --out notes.safe.txt
```

Choose a different mode:

```bash
python -m sitr sanitize notes.txt --mode redact --out notes.safe.txt
```

Restore original values into a reply you received, using your vault:

```bash
python -m sitr restore reply.txt --out reply.restored.txt
```

Run `python -m sitr --help` for all commands and options. If Sitr is installed as a
package, the same commands are available as `sitr serve`, `sitr sanitize`, and so on.

Optional PDF text extraction is available via the `pdf` extra:

```bash
pip install "sitr[pdf]"
```

## The vault and your passphrase

Pseudonymization is reversible only because Sitr keeps a mapping from placeholders back
to original values. That mapping lives in a **local SQLite vault, encrypted with a key
derived from your passphrase** (PBKDF2 key derivation, HMAC-based encrypt-then-MAC for
confidentiality and integrity). Details are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

- The vault file stays on your machine. It is never uploaded.
- Your passphrase is never stored. If you forget it, the vault **cannot** be recovered —
  there is no reset and no backdoor. Keep it somewhere safe.
- Anyone with both the vault file and your passphrase can restore your originals.
  Protect both like the sensitive data they contain.
- Redact, mask, and hash modes do not need the vault and cannot be reversed.

## Optional local AI suggestions

If you already run a local llama.cpp server, Sitr can ask it — over **localhost only** —
to suggest additional spans that might be sensitive (for example, a name in context that
pattern detectors miss). Suggestions appear for **manual review**; nothing is applied
until you accept it. The deterministic core works fully with no model at all.

This repository does **not** bundle, download, or update any model or runtime binary.
You provide your own local llama.cpp setup and model files, and they stay outside the
repository.

## What is not in this repository

- No AI models or llama.cpp binaries.
- No user data, vaults, databases, or sanitized/restored documents.
- No secrets, keys, tokens, or passphrases.
- No telemetry, analytics, or network calls in the core.

Your data files are excluded by `.gitignore` from the first commit; keep it that way if
you fork or contribute.

## Limitations

- Detection is heuristic. Expect both misses (unusual formats, names in prose) and
  occasional false positives. Human review is required — see the warning at the top.
- Sitr sanitizes **text**. It does not scrub image metadata, document revision history,
  or hidden layers inside office/PDF files; extract text first and review the result.
- Pseudonymized text can still leak information through context. Consistent
  placeholders preserve structure on purpose; use redact mode when structure itself is
  sensitive.
- The vault's security depends on your passphrase strength and your machine's security.
  Sitr cannot protect data on a compromised computer.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — design, detectors, vault cryptography.
- [PRIVACY.md](PRIVACY.md) — what Sitr does and does not do with your data.
- [SECURITY.md](SECURITY.md) — threat model and how to report vulnerabilities.
- [CONTRIBUTING.md](CONTRIBUTING.md) — how to contribute safely.

## License

MIT — see [LICENSE](LICENSE).
