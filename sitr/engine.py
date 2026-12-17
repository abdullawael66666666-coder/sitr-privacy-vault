"""Sanitize / restore engine."""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets

from .detectors import Finding, counts, detect

MODES = ("pseudonymize", "redact", "mask", "hash")


def _mask(value: str) -> str:
    v = value.strip()
    if len(v) <= 4:
        return "•" * len(v)
    return "•" * (len(v) - 4) + v[-4:]


def sanitize(text: str, mode: str = "pseudonymize", categories=None,
             custom_terms=(), allowlist=(), min_confidence: float = 0.5,
             token_key: bytes | None = None) -> dict:
    if mode not in MODES:
        raise ValueError(f"Unknown mode: {mode}. Expected one of {MODES}.")
    findings = detect(text, custom_terms, allowlist, min_confidence)
    if categories:
        wanted = set(categories)
        findings = [f for f in findings if f.category in wanted]
    key = token_key or secrets.token_bytes(32)
    mappings: dict[str, str] = {}
    token_by_value: dict[tuple[str, str], str] = {}
    counters: dict[str, int] = {}
    pieces, cursor = [], 0
    for f in findings:
        pieces.append(text[cursor:f.start])
        pieces.append(_replacement(f, mode, key, mappings, token_by_value, counters))
        cursor = f.end
    pieces.append(text[cursor:])
    return {
        "sanitized": "".join(pieces),
        "findings": [f.public() for f in findings],
        "counts": counts(findings),
        "mappings": mappings,
        "mode": mode,
    }


def _replacement(f: Finding, mode, key, mappings, token_by_value, counters) -> str:
    if mode == "redact":
        return f"[{f.type}_REDACTED]"
    if mode == "mask":
        return _mask(f.value)
    if mode == "hash":
        digest = hmac.new(key, f.value.encode("utf-8"), hashlib.sha256).hexdigest()[:12]
        return f"[{f.type}_{digest}]"
    # pseudonymize: stable within the session, reversible via the vault
    ident = (f.type, f.value.casefold())
    if ident not in token_by_value:
        counters[f.type] = counters.get(f.type, 0) + 1
        token = f"[{f.type}_{counters[f.type]}]"
        token_by_value[ident] = token
        mappings[token] = f.value
    return token_by_value[ident]


_TOKEN_RE = re.compile(r"\[[A-Z_]+_\d+\]")


def restore(text: str, mappings: dict[str, str]) -> str:
    if not mappings:
        return text
    return _TOKEN_RE.sub(lambda m: mappings.get(m.group(0), m.group(0)), text)


def analyze(text: str, custom_terms=(), allowlist=(), min_confidence: float = 0.5) -> dict:
    findings = detect(text, custom_terms, allowlist, min_confidence)
    return {"findings": [f.public() for f in findings], "counts": counts(findings)}
