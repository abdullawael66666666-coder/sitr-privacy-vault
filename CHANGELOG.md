# Changelog

All notable changes to Sitr are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Initial release of Sitr — Offline Privacy Vault.
- Deterministic, offline detection of sensitive data in text with structural
  validation: payment cards (Luhn), IBAN (mod-97), Egyptian national ID (embedded
  birth-date check), email, phone, URL, IP addresses, secrets/API keys, and JWTs.
- Custom terms and allowlist support.
- Replacement modes: pseudonymize (consistent, reversible placeholders), redact,
  mask, and hash.
- Encrypted local SQLite vault (passphrase-derived key via PBKDF2, HMAC-based
  encrypt-then-MAC) for reversible restore.
- Local web app (`python -m sitr serve`) and CLI (`analyze`, `sanitize`, `restore`)
  sharing one stdlib-only Python ≥ 3.11 core.
- Optional local llama.cpp suggestions over localhost, manual review only, never
  auto-applied; no model bundled or downloaded by the repository.
- Optional PDF text extraction via the `pdf` extra (`pypdf`).
- Windows launcher (`Start-Sitr.bat`) and CI on Ubuntu and Windows with
  Python 3.11/3.12.
