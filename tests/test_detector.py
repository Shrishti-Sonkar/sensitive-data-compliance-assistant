"""Unit tests for the detection engine. Run with: python -m pytest tests/ -q"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.detector import detect, luhn_valid, verhoeff_valid, summarize_findings
from src.risk import classify
from src.redactor import redact_text


def types(text):
    return {f.entity_type for f in detect(text)}


def test_verhoeff():
    assert verhoeff_valid("234123412346")
    assert not verhoeff_valid("123412341235")


def test_luhn():
    assert luhn_valid("4111111111111111")
    assert not luhn_valid("4111111111111112")


def test_aadhaar_detected_only_when_checksum_valid():
    assert "Aadhaar Number" in types("Aadhaar: 2341 2341 2346")
    assert "Aadhaar Number" not in types("Ref: 1234 5678 9012")


def test_pan():
    assert "PAN Number" in types("PAN: ABCDE1234F")


def test_email_and_phone():
    found = types("Contact rahul@x.com or +91 98765 43210")
    assert "Email Address" in found
    assert "Phone Number" in found


def test_credit_card_luhn_gated():
    assert "Credit Card Number" in types("Card: 4111 1111 1111 1111")
    assert "Credit Card Number" not in types("Order id 4111111111111112")


def test_api_key_and_password():
    found = types('password: hunter22\napi_key = "abcdef1234567890XYZ"')
    assert "Password" in found
    assert "API Key / Secret" in found


def test_clean_document_is_low_risk():
    findings = detect("The annual hackathon is on 20 August 2026 in Bengaluru.")
    assert classify(findings)["level"] == "Low Risk"


def test_pii_document_is_high_risk():
    findings = detect("Aadhaar: 2341 2341 2346, card 4111 1111 1111 1111")
    assert classify(findings)["level"] == "High Risk"


def test_redaction_removes_raw_values():
    text = "PAN: ABCDE1234F, email rahul@x.com"
    redacted = redact_text(text, detect(text))
    assert "ABCDE1234F" not in redacted
    assert "rahul@x.com" not in redacted


def test_counts():
    counts = summarize_findings(detect("a@x.com b@y.com c@z.com"))
    assert counts["Email Address"] == 3
