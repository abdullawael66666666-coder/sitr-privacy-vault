# Privacy

Sitr exists to keep your data yours. This document states plainly what it does and does
not do.

## What stays on your machine

Everything. The deterministic core — detection, replacement, and restore — runs locally
and offline:

- Your text is processed on your computer and is never uploaded.
- The encrypted vault (placeholder mappings) is a local file under your control.
- Your passphrase is used to derive the vault key and is never stored or transmitted.
- Custom terms and allowlists are stored locally.

## Network use

- **Core: none.** No telemetry, no analytics, no update checks, no accounts.
- **Optional local AI suggestions:** if you configure a local llama.cpp server, Sitr
  sends the text you are reviewing to that server over **localhost only**, and only to
  get suggestions you then review manually. If you do not configure it, this never
  happens. This repository does not bundle or download any model or runtime.
- **Optional PDF extra:** installing `sitr[pdf]` downloads the `pypdf` package from
  PyPI at install time, like any Python package. Extraction itself runs locally.

## What Sitr cannot promise

- Detection is not guaranteed complete. Review sanitized output before sharing.
- Pseudonymized text may still reveal information through context.
- If your machine or passphrase is compromised, the vault can be opened by whoever
  holds both.
- Once you share text with an external service or person, their privacy practices —
  not Sitr's — govern what happens to it.

## Your responsibilities

- Choose a strong, unique vault passphrase and store it safely; it cannot be recovered.
- Keep vault files and backups out of public repositories and shared folders.
- Review every sanitized document before it leaves your machine.

## Changes

If a future version changes any of the above — especially anything involving network
use — it will be documented here and in the changelog before release, not silently.
