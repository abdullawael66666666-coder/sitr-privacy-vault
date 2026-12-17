# Sitr Architecture

Sitr is an offline-first privacy tool: it detects sensitive data in text, replaces it
before the text is shared externally, and can restore originals locally from an
encrypted vault. This document describes the design and the reasoning behind it.

## Design principles

1. **Offline by default.** The deterministic core makes no network calls, needs no
   account, and works with no AI model installed.
2. **Stdlib-only core.** Python ≥ 3.11 standard library only; no runtime dependencies.
   Optional features (PDF extraction) live behind extras.
3. **Validation over matching.** Where a format has a checksum or embedded structure,
   detectors verify it, reducing false positives without weakening recall elsewhere.
4. **Human review is part of the design.** Detection is not guaranteed complete.
   Analysis, preview, and manual acceptance of AI suggestions are first-class flows,
   not afterthoughts.
5. **Low-resource friendly.** Small memory footprint, no background service, one local
   process. Suitable for older Windows machines with limited RAM.
6. **Nothing sensitive in the repository.** No models, vaults, data, or secrets are
   ever committed; `.gitignore` enforces this from the first commit.

## Components

```text
            ┌──────────────────────── local machine ────────────────────────┐
 text ────► │  Detectors ─► Replacement engine ─► sanitized text (shareable) │
            │       ▲              │                                        │
            │  custom terms        ▼                                        │
            │  allowlist     Encrypted vault (SQLite)                       │
            │                      │                                        │
 reply ───► │  Restore ◄───────────┘ ─► restored text (local only)          │
            │                                                               │
            │  Optional: llama.cpp on localhost ─► suggestions (review)     │
            └───────────────────────────────────────────────────────────────┘
```

- **Detectors** scan text and emit typed spans (category, start, end, confidence
  basis). Categories include payment cards, IBAN, Egyptian national ID, email, phone,
  URL, IP addresses, secrets/API keys, and JWTs, plus user-defined custom terms.
  An allowlist suppresses known-safe values.
- **Replacement engine** applies one of four modes to accepted spans:
  pseudonymize (consistent placeholders, reversible), redact, mask, or hash.
  Overlapping spans are resolved deterministically (longest/strongest first) so output
  is stable and reviewable.
- **Vault** stores placeholder → original mappings for pseudonymize mode, encrypted at
  rest (below). Restore reads the vault and substitutes originals back into a reply.
- **Interfaces**: a local web app (`python -m sitr serve`, bound to localhost) and a
  CLI (`analyze`, `sanitize`, `restore`) sharing the same core, so behaviour is
  identical in both.
- **Optional local AI**: if the user runs a llama.cpp server locally, Sitr can request
  candidate sensitive spans from it over localhost. Suggestions are presented for
  manual accept/reject and are never auto-applied. The repository neither bundles nor
  downloads models or runtime binaries; the core is fully functional without them.

## Detector validation

Pattern matching alone over-fires (any 16 digits look like a card) and under-fires
(unusual but valid formats). Sitr therefore validates:

- **Payment cards** — Luhn checksum must pass.
- **IBAN** — mod-97 checksum must pass.
- **Egyptian national ID** — the embedded birth date must be a real, plausible date.
- **Email / phone / URL / IP** — structural format checks.
- **Secrets / API keys / JWTs** — known prefixes and token structure.

Custom terms match literally (the user knows their own names and codenames best), and
the allowlist always wins over detectors, so reviewed-safe values stay untouched.

Even with validation, detection is heuristic: free-text names, indirect identifiers,
and novel formats can be missed. The analyze/preview step and manual review exist
because of this, and the UI and CLI say so rather than implying a guarantee.

## Vault cryptography

- Storage: a local SQLite database file owned by the user.
- Key derivation: PBKDF2 from the user's passphrase with a per-vault random salt and a
  work factor chosen to be costly to brute-force while remaining usable on low-end
  hardware. The passphrase itself is never stored.
- Encryption: HMAC-based encrypt-then-MAC construction built from standard-library
  primitives — each record is encrypted, then authenticated, and authentication is
  verified before decryption. Tampering or a wrong passphrase fails closed with a
  clear error; no partial plaintext is produced.
- Scope: only the mapping data is encrypted; the vault reveals nothing useful without
  the passphrase beyond its existence and approximate size.
- Recovery: none, by design. A forgotten passphrase means mappings cannot be
  restored. Redact/mask/hash modes never depend on the vault.

Cryptographic choices deliberately use only the Python standard library so the core
stays dependency-free and auditable. Any future change to the construction must keep
encrypt-then-MAC semantics, version the vault format, and migrate existing vaults
explicitly — never silently.

## Data flow and trust boundaries

1. Original text enters locally (file, paste, or CLI argument).
2. Detectors and the replacement engine run in-process. Sanitized text is the only
   artifact intended to leave the machine, after user review.
3. Mappings go to the encrypted vault; originals never leave except inside sanitized
   output the user approved.
4. Optional AI suggestions cross exactly one boundary: localhost to the user's own
   llama.cpp server, and only when the user enabled it.
5. Restore happens locally; restored text is for the user's eyes, not re-sharing.

## Non-goals

- No cloud sync, accounts, telemetry, or hosted service.
- No bundled or auto-downloaded AI models.
- No document-format scrubbing (EXIF, revision history, hidden layers) — Sitr works
  on text.
- No claim of complete detection, anonymity, or regulatory compliance.
