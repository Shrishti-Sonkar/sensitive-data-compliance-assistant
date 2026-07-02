"""Risk classification based on detected findings."""

from .detector import Finding

# Weight per entity type — high-impact identifiers score more.
WEIGHTS = {
    "Aadhaar Number": 10,
    "PAN Number": 8,
    "Credit Card Number": 10,
    "Bank Account Number": 9,
    "API Key / Secret": 10,
    "Password": 10,
    "Email Address": 3,
    "Phone Number": 3,
    "IFSC Code": 4,
    "Employee ID": 2,
    "Confidential Marker": 5,
}

HIGH_THRESHOLD = 15
MEDIUM_THRESHOLD = 5


def classify(findings: list[Finding]) -> dict:
    """Return {'level', 'score', 'reasons'} for a set of findings."""
    score = sum(WEIGHTS.get(f.entity_type, 1) for f in findings)

    high_severity = [f for f in findings if f.severity == "high"]
    if high_severity or score >= HIGH_THRESHOLD:
        level = "High Risk"
    elif score >= MEDIUM_THRESHOLD:
        level = "Medium Risk"
    else:
        level = "Low Risk"

    reasons = []
    if high_severity:
        types = sorted({f.entity_type for f in high_severity})
        reasons.append(
            f"Contains high-severity identifiers: {', '.join(types)}."
        )
    if findings and not high_severity:
        types = sorted({f.entity_type for f in findings})
        reasons.append(f"Contains personal/contact data: {', '.join(types)}.")
    if not findings:
        reasons.append("No sensitive data patterns were detected.")
    reasons.append(f"Aggregate risk score: {score}.")

    return {"level": level, "score": score, "reasons": reasons}
