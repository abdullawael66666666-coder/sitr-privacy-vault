"""Deterministic sensitive-data detectors.

Design rule: a finding must earn its confidence. Structured identifiers are
validated (Luhn for cards, mod-97 for IBAN, birth-date sanity for Egyptian
national IDs) so ordinary numbers are not destroyed. Heuristic findings
(titled names, context-labelled values) carry lower confidence and are meant
for human review. Detection is never guaranteed complete.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, asdict

CATEGORIES = {
    "EMAIL": "contact", "PHONE": "contact", "URL": "contact",
    "CREDIT_CARD": "financial", "IBAN": "financial", "BANK_ACCOUNT": "financial",
    "NATIONAL_ID": "identity", "PASSPORT": "identity", "SSN": "identity",
    "DATE_OF_BIRTH": "identity", "PERSON": "identity", "MEDICAL_ID": "identity",
    "API_KEY": "secret", "JWT": "secret", "PASSWORD": "secret", "PRIVATE_KEY": "secret",
    "IP_ADDRESS": "network", "MAC_ADDRESS": "network",
    "COORDINATES": "location", "ADDRESS": "location",
    "CUSTOM": "custom",
}


@dataclass(frozen=True)
class Finding:
    type: str
    start: int
    end: int
    confidence: float
    value: str

    @property
    def category(self) -> str:
        return CATEGORIES.get(self.type, "custom")

    def public(self) -> dict:
        d = asdict(self)
        d.pop("value")
        d["category"] = self.category
        d["preview"] = _preview(self.value)
        return d


def _preview(value: str) -> str:
    v = value.strip()
    if len(v) <= 4:
        return "•" * len(v)
    return v[:2] + "•" * min(8, len(v) - 4) + v[-2:]


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        n = int(ch)
        if alt:
            n = n * 2 - 9 if n * 2 > 9 else n * 2
        total += n
        alt = not alt
    return total % 10 == 0


def _iban_ok(value: str) -> bool:
    s = re.sub(r"\s+", "", value).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", s):
        return False
    rearranged = s[4:] + s[:4]
    numeric = "".join(str(int(c, 36)) for c in rearranged)
    return int(numeric) % 97 == 1


def _egyptian_id_ok(digits: str) -> bool:
    if len(digits) != 14 or digits[0] not in "23":
        return False
    century = 1900 if digits[0] == "2" else 2000
    year = century + int(digits[1:3])
    month, day = int(digits[3:5]), int(digits[5:7])
    if not (1 <= month <= 12 and 1 <= day <= 31):
        return False
    if month in (4, 6, 9, 11) and day > 30:
        return False
    if month == 2 and day > (29 if year % 4 == 0 and (year % 100 != 0 or year % 400 == 0) else 28):
        return False
    return True


# (type, regex, confidence, validator-or-None, group)
_PATTERNS = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), 1.0, None, 0),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), 0.98, None, 0),
    ("API_KEY", re.compile(r"\b(?:sk-[A-Za-z0-9]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,})\b"), 0.98, None, 0),
    ("PASSWORD", re.compile(r"(?i)\b(?:password|passwd|pwd|كلمة\s*السر|الباسورد)\s*[:=]\s*(\S+)"), 0.95, None, 1),
    ("API_KEY", re.compile(r"(?i)\b(?:api[_-]?key|access[_-]?token|secret|token)\s*[:=]\s*([A-Za-z0-9_\-\.]{12,})"), 0.9, None, 1),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), 0.99, None, 0),
    ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,3})?\b"), 0.99, _iban_ok, 0),
    ("CREDIT_CARD", re.compile(r"\b(?:\d[ -]?){13,19}\b"), 0.97, lambda v: _luhn(re.sub(r"\D", "", v)) and 13 <= len(re.sub(r"\D", "", v)) <= 19, 0),
    ("NATIONAL_ID", re.compile(r"\b[23]\d{13}\b"), 0.95, _egyptian_id_ok, 0),
    ("SSN", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), 0.9, None, 0),
    ("PASSPORT", re.compile(r"(?i)\b(?:passport|جواز\s*السفر)\s*(?:no\.?|number|#|:)?\s*([A-Z0-9]{6,12})\b"), 0.85, None, 1),
    ("MEDICAL_ID", re.compile(r"(?i)\b(?:mrn|medical\s*record|patient\s*id|رقم\s*الملف|كود\s*المريض)\s*(?:no\.?|#|:)?\s*([A-Za-z0-9\-]{4,20})\b"), 0.85, None, 1),
    ("BANK_ACCOUNT", re.compile(r"(?i)\b(?:account|acct|حساب)\s*(?:no\.?|number|#|:)?\s*(\d[\d -]{7,24}\d)\b"), 0.8, None, 1),
    ("DATE_OF_BIRTH", re.compile(r"(?i)\b(?:date\s*of\s*birth|dob|born|تاريخ\s*الميلاد|مواليد)\s*[:\-]?\s*(\d{1,4}[-/]\d{1,2}[-/]\d{1,4})\b"), 0.85, None, 1),
    ("PHONE", re.compile(r"(?<!\d)(?:\+?\d{1,3}[ -]?)?(?:\(?\d{2,4}\)?[ -]?){2,4}\d{3,4}(?!\d)"), 0.75,
     lambda v: 10 <= len(re.sub(r"\D", "", v)) <= 15 and (v.strip().startswith("+") or re.sub(r"\D", "", v).startswith(("0", "1"))), 0),
    ("URL", re.compile(r"https?://[^\s<>\"']+"), 0.9, None, 0),
    ("IP_ADDRESS", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), 0.9, None, 0),
    ("MAC_ADDRESS", re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"), 0.9, None, 0),
    ("COORDINATES", re.compile(r"(?<!\d)-?\d{1,2}\.\d{4,}\s*,\s*-?\d{1,3}\.\d{4,}(?!\d)"), 0.8, None, 0),
    ("PERSON", re.compile(r"\b(?:Mr|Mrs|Ms|Miss|Dr|Prof)\.?\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})\b"), 0.65, None, 1),
    ("PERSON", re.compile(r"(?:السيد|السيدة|الأستاذ|الأستاذة|الدكتور|الدكتورة)\s+([\u0600-\u06FF]{2,}(?:\s+[\u0600-\u06FF]{2,}){0,2})"), 0.65, None, 1),
]


def detect(text: str, custom_terms=(), allowlist=(), min_confidence: float = 0.5) -> list[Finding]:
    if not text:
        return []
    allowed = {a.strip().casefold() for a in allowlist if a and a.strip()}
    raw: list[Finding] = []
    for ftype, pattern, conf, validator, group in _PATTERNS:
        if conf < min_confidence:
            continue
        for m in pattern.finditer(text):
            value = m.group(group)
            if not value or value.strip().casefold() in allowed:
                continue
            if validator is not None and not validator(value):
                continue
            raw.append(Finding(ftype, m.start(group), m.end(group), conf, value))
    for term in custom_terms:
        term = (term or "").strip()
        if len(term) < 2 or term.casefold() in allowed:
            continue
        for m in re.finditer(re.escape(term), text, flags=re.IGNORECASE):
            raw.append(Finding("CUSTOM", m.start(), m.end(), 1.0, m.group(0)))
    return _resolve_overlaps(raw)


def _resolve_overlaps(findings: list[Finding]) -> list[Finding]:
    # Highest confidence first, then longest span; keep non-overlapping set.
    ordered = sorted(findings, key=lambda f: (-f.confidence, -(f.end - f.start), f.start))
    kept: list[Finding] = []
    occupied: list[tuple[int, int]] = []
    for f in ordered:
        if any(f.start < e and s < f.end for s, e in occupied):
            continue
        kept.append(f)
        occupied.append((f.start, f.end))
    return sorted(kept, key=lambda f: f.start)


def counts(findings) -> dict:
    out: dict[str, int] = {}
    for f in findings:
        out[f.type] = out.get(f.type, 0) + 1
    return out
