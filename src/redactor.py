"""Data masking / redaction of detected findings inside the original text."""

from .detector import Finding


def redact_text(text: str, findings: list[Finding], mode: str = "mask") -> str:
    """Return the document text with findings redacted.

    mode="mask"  -> replace with the masked value (e.g. XXXX-XXXX-9012)
    mode="label" -> replace with [ENTITY TYPE REDACTED]
    """
    # Replace from the end so earlier spans stay valid.
    out = text
    for f in sorted(findings, key=lambda f: f.start, reverse=True):
        if f.entity_type == "Confidential Marker":
            continue  # keywords are context, not secrets
        replacement = (
            f.masked_value if mode == "mask"
            else f"[{f.entity_type.upper()} REDACTED]"
        )
        out = out[:f.start] + replacement + out[f.end:]
    return out
