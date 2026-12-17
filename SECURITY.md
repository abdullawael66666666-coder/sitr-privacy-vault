# Security Policy

## What Sitr protects against

Sitr is designed to reduce accidental disclosure of sensitive data when text is shared
with external AI services or other people. Its core runs entirely offline on your
machine:

- Detection and replacement happen locally. The core makes no network calls.
- The placeholder-to-original mapping is stored in a local SQLite vault encrypted with
  a key derived from your passphrase (PBKDF2 + HMAC-based encrypt-then-MAC).
- Optional local AI suggestions talk only to a llama.cpp server on localhost, are shown
  for manual review, and are never auto-applied.

## What Sitr does not protect against

Be clear-eyed about the limits:

- **Detection is not guaranteed complete.** Names, contextual identifiers, and unusual
  formats can be missed. Always review sanitized output before sharing it. Sitr is a
  risk-reduction tool, not a guarantee of anonymity or compliance.
- **A compromised machine.** Malware, a stolen unlocked session, or another user with
  access to your files and passphrase defeats the vault. Sitr cannot fix endpoint
  security.
- **Weak passphrases.** Vault confidentiality depends on passphrase strength and the
  PBKDF2 work factor. Use a long, unique passphrase.
- **Metadata and hidden content.** Sitr sanitizes text. It does not scrub image EXIF,
  document revision history, comments, or hidden layers in office/PDF files.
- **Contextual leakage.** Pseudonymized text preserves structure; surrounding context
  may still identify people or organizations. Use redact mode when that matters.
- **The recipient.** Once you share sanitized text, Sitr has no control over how the
  recipient stores or processes it.

## Handling your vault

- Never commit a vault file, database, model file, or sanitized/restored document to
  version control. The shipped `.gitignore` excludes them; do not remove those rules.
- Back up the vault like sensitive data: encrypted, access-controlled, and never in a
  public repository or shared folder.
- There is no passphrase recovery. Losing the passphrase means losing restorability.

## Supported versions

Security fixes are applied to the latest release on the main branch. Older versions
are not maintained.

## Reporting a vulnerability

Please report suspected vulnerabilities privately to the repository owner through
GitHub's private vulnerability reporting (Security tab → "Report a vulnerability") if
enabled, rather than opening a public issue with exploit details.

Include: affected version/commit, a minimal synthetic reproduction (never real
sensitive data), and the impact you believe it has. You should receive an
acknowledgment; please allow reasonable time for a fix before public disclosure.

Detector misses on synthetic examples are welcome as regular issues — they improve the
tool — but please use invented data only, never real personal information.
