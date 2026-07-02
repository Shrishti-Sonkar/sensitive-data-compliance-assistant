"""Sensitive data detection engine.

Uses regex patterns plus checksum validation (Verhoeff for Aadhaar, Luhn for
credit cards) to reduce false positives. Each finding records the entity type,
matched value, character span, and a masked version of the value.
"""

import re
from dataclasses import dataclass, field, asdict


# --------------------------------------------------------------------------- #
# Checksum validators
# --------------------------------------------------------------------------- #

_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def verhoeff_valid(number: str) -> bool:
    """Validate a numeric string with the Verhoeff checksum (used by Aadhaar)."""
    c = 0
    for i, digit in enumerate(reversed(number)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(digit)]]
    return c == 0


def luhn_valid(number: str) -> bool:
    """Validate a numeric string with the Luhn checksum (credit/debit cards)."""
    digits = [int(d) for d in number]
    checksum = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


# --------------------------------------------------------------------------- #
# Finding model
# --------------------------------------------------------------------------- #

@dataclass
class Finding:
    entity_type: str
    value: str
    masked_value: str
    start: int
    end: int
    severity: str  # "high" | "medium" | "low"
    context: str = ""

    def to_dict(self):
        return asdict(self)


def _mask(value: str, keep_last: int = 4) -> str:
    """Mask all but the last `keep_last` characters (alnum only)."""
    out = []
    visible = 0
    for ch in reversed(value):
        if ch.isalnum() and visible < keep_last:
            out.append(ch)
            visible += 1
        elif ch.isalnum():
            out.append("X")
        else:
            out.append(ch)
    return "".join(reversed(out))


def _mask_email(value: str) -> str:
    local, _, domain = value.partition("@")
    if len(local) <= 2:
        masked_local = "*" * len(local)
    else:
        masked_local = local[0] + "*" * (len(local) - 2) + local[-1]
    return f"{masked_local}@{domain}"


# --------------------------------------------------------------------------- #
# Patterns
# --------------------------------------------------------------------------- #
# Each entry: (entity_type, severity, compiled_regex, validator_or_None, masker)

_CONFIDENTIAL_KEYWORDS = (
    r"confidential|do not distribute|internal use only|trade secret|"
    r"proprietary|nda|non-disclosure|restricted|classified|strictly private"
)

PATTERNS = [
    (
        "Aadhaar Number", "high",
        re.compile(r"\b(\d{4}[\s-]?\d{4}[\s-]?\d{4})\b"),
        lambda m: verhoeff_valid(re.sub(r"[\s-]", "", m.group(1))),
        lambda v: _mask(v, 4),
    ),
    (
        "PAN Number", "high",
        re.compile(r"\b([A-Z]{5}\d{4}[A-Z])\b"),
        None,
        lambda v: _mask(v, 1),
    ),
    (
        "Credit Card Number", "high",
        re.compile(r"\b((?:\d[ -]?){12,18}\d)\b"),
        lambda m: 13 <= len(re.sub(r"[ -]", "", m.group(1))) <= 19
        and luhn_valid(re.sub(r"[ -]", "", m.group(1))),
        lambda v: _mask(v, 4),
    ),
    (
        "Email Address", "medium",
        re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b"),
        None,
        _mask_email,
    ),
    (
        "Phone Number", "medium",
        re.compile(r"(?<![\dA-Za-z])(\+91[\s-]?\d{5}[\s-]?\d{5}|(?<!\d)[6-9]\d{9}(?!\d))"),
        None,
        lambda v: _mask(v, 2),
    ),
    (
        "Bank Account Number", "high",
        re.compile(r"(?i)(?:a/?c(?:count)?(?:\s*(?:no|number|#))?\s*[:.\-]?\s*)(\d{9,18})\b"),
        None,
        lambda v: _mask(v, 4),
    ),
    (
        "IFSC Code", "medium",
        re.compile(r"\b([A-Z]{4}0[A-Z0-9]{6})\b"),
        None,
        lambda v: _mask(v, 3),
    ),
    (
        "API Key / Secret", "high",
        re.compile(
            r"(sk-[A-Za-z0-9_-]{20,}"                       # OpenAI-style
            r"|AKIA[0-9A-Z]{16}"                            # AWS access key
            r"|AIza[0-9A-Za-z_-]{35}"                       # Google API key
            r"|ghp_[A-Za-z0-9]{36}"                         # GitHub token
            r"|xox[baprs]-[A-Za-z0-9-]{10,}"                # Slack token
            r"|(?i:(?:api[_-]?key|secret|token)\s*[:=]\s*['\"]?[A-Za-z0-9_\-/+]{16,}['\"]?))"
        ),
        None,
        lambda v: _mask(v, 4),
    ),
    (
        "Password", "high",
        re.compile(r"(?i)(?:password|passwd|pwd)\s*[:=]\s*['\"]?(\S{4,})['\"]?"),
        None,
        lambda v: "********",
    ),
    (
        "Employee ID", "low",
        re.compile(r"\b(EMP[-_]?\d{3,8})\b", re.IGNORECASE),
        None,
        lambda v: _mask(v, 2),
    ),
    (
        "Confidential Marker", "medium",
        re.compile(rf"(?i)\b({_CONFIDENTIAL_KEYWORDS})\b"),
        None,
        lambda v: v,  # keywords themselves are not secrets; keep visible
    ),
]

# Order in which overlapping matches win (more specific first)
_PRIORITY = {name: i for i, (name, *_rest) in enumerate(PATTERNS)}


def detect(text: str) -> list[Finding]:
    """Run all detectors over `text` and return de-overlapped findings."""
    raw: list[Finding] = []
    for entity_type, severity, pattern, validator, masker in PATTERNS:
        for m in pattern.finditer(text):
            if validator and not validator(m):
                continue
            value = m.group(1) if m.groups() else m.group(0)
            start, end = m.span(1) if m.groups() else m.span(0)
            ctx_start = max(0, start - 40)
            context = text[ctx_start:min(len(text), end + 40)].replace("\n", " ")
            raw.append(Finding(
                entity_type=entity_type,
                value=value,
                masked_value=masker(value),
                start=start,
                end=end,
                severity=severity,
                context=context,
            ))

    # Resolve overlaps: keep the higher-priority (more specific) finding.
    raw.sort(key=lambda f: (f.start, _PRIORITY[f.entity_type]))
    findings: list[Finding] = []
    for f in raw:
        if findings and f.start < findings[-1].end and f.end <= findings[-1].end:
            continue  # fully contained in a previous, higher-priority match
        findings.append(f)
    return findings


def summarize_findings(findings: list[Finding]) -> dict[str, int]:
    """Count of findings per entity type."""
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.entity_type] = counts.get(f.entity_type, 0) + 1
    return counts
