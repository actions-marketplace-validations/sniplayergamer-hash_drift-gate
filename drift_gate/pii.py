"""Linear-time (ReDoS-safe) PII and secret leak detector with masked evidence."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .models import Severity

MAX_SCAN_CHARS = 32768

# All patterns are strictly linear-time (no nested quantifiers)
_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{1,32}PRIVATE KEY-----")
_AWS_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_GITHUB_RE = re.compile(
    r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"
)
_STRIPE_RE = re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)
_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,24}\b"
)
_CC_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")


@dataclass(frozen=True)
class PiiHit:
    """Masked PII/secret detection result (never stores raw secret)."""

    kind: str
    severity: Severity
    masked: str


def _has_known_card_prefix(digits: str) -> bool:
    """Check major payment network IIN/BIN prefixes to avoid false positives on numeric IDs."""
    n = len(digits)
    if digits.startswith("4") and n in (13, 16, 19):
        return True  # Visa
    if n == 16 and (
        ("51" <= digits[:2] <= "55") or ("2221" <= digits[:4] <= "2720")
    ):
        return True  # Mastercard
    if n == 15 and digits[:2] in ("34", "37"):
        return True  # American Express
    if n in (16, 19) and (digits.startswith("6011") or digits.startswith("65")):
        return True  # Discover
    if n == 16 and digits.startswith("35"):
        return True  # JCB
    if n == 14 and (digits[:2] in ("36", "38") or "300" <= digits[:3] <= "305"):
        return True  # Diners Club
    return False


def _luhn_valid(digits: str) -> bool:
    """Validate a candidate payment card number using network prefix + Luhn checksum."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) == 1 or not _has_known_card_prefix(digits):
        return False
    total = 0
    parity = len(digits) % 2
    for idx, ch in enumerate(digits):
        d = int(ch)
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _mask_token(value: str, prefix_len: int = 4) -> str:
    if len(value) <= prefix_len:
        return "***"
    return f"{value[:prefix_len]}***"


def _mask_email(value: str) -> str:
    local, _, domain = value.partition("@")
    head = local[0] if local else "*"
    return f"{head}***@{domain}"


def scan_string_for_pii(text: str) -> list[PiiHit]:
    """Scan a bounded string for high-confidence secrets and PII without leaking raw values."""
    if not text or len(text) < 6:
        return []
    sample = text[:MAX_SCAN_CHARS]
    hits: list[PiiHit] = []

    if _PEM_RE.search(sample):
        hits.append(PiiHit(kind="pem_private_key", severity=Severity.CRITICAL, masked="-----BEGIN ***PRIVATE KEY-----"))
    m_aws = _AWS_RE.search(sample)
    if m_aws:
        hits.append(PiiHit(kind="aws_access_key", severity=Severity.CRITICAL, masked=_mask_token(m_aws.group(0), 4)))
    m_gh = _GITHUB_RE.search(sample)
    if m_gh:
        hits.append(PiiHit(kind="github_token", severity=Severity.CRITICAL, masked=_mask_token(m_gh.group(0), 4)))
    m_stripe = _STRIPE_RE.search(sample)
    if m_stripe:
        hits.append(PiiHit(kind="stripe_key", severity=Severity.CRITICAL, masked=_mask_token(m_stripe.group(0), 7)))
    m_jwt = _JWT_RE.search(sample)
    if m_jwt:
        hits.append(PiiHit(kind="jwt_token", severity=Severity.HIGH, masked="eyJ***.eyJ***.***"))
    m_email = _EMAIL_RE.search(sample)
    if m_email:
        hits.append(PiiHit(kind="email", severity=Severity.HIGH, masked=_mask_email(m_email.group(0))))

    for m_cc in _CC_CANDIDATE_RE.finditer(sample):
        digits = "".join(ch for ch in m_cc.group(0) if ch.isdigit())
        if _luhn_valid(digits):
            hits.append(
                PiiHit(
                    kind="credit_card",
                    severity=Severity.CRITICAL,
                    masked=f"****-****-****-{digits[-4:]}",
                )
            )
            break

    return hits
