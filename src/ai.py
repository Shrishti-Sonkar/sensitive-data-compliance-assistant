"""AI layer: compliance summary generation and document Q&A.

Uses Google Gemini (GEMINI_API_KEY) or OpenAI (OPENAI_API_KEY) when a key is
configured. Falls back to a deterministic rule-based engine so the app works
fully offline. Only MASKED/redacted text is ever sent to an external API —
raw sensitive values never leave the machine.
"""

import os

try:
    # Trust the OS certificate store (needed behind AV/proxy SSL interception)
    import truststore
    truststore.inject_into_ssl()
except ImportError:
    pass

from .detector import Finding, summarize_findings
from .redactor import redact_text

# --------------------------------------------------------------------------- #
# LLM plumbing
# --------------------------------------------------------------------------- #


def llm_available() -> str | None:
    if os.getenv("GEMINI_API_KEY"):
        return "gemini"
    if os.getenv("OPENAI_API_KEY"):
        return "openai"
    return None


def _call_llm(prompt: str) -> str | None:
    provider = llm_available()
    try:
        if provider == "gemini":
            import requests
            resp = requests.post(
                "https://generativelanguage.googleapis.com/v1beta/models/"
                "gemini-2.5-flash:generateContent",
                params={"key": os.environ["GEMINI_API_KEY"]},
                json={"contents": [{"parts": [{"text": prompt}]}]},
                timeout=60,
            )
            resp.raise_for_status()
            return resp.json()["candidates"][0]["content"]["parts"][0]["text"]
        if provider == "openai":
            from openai import OpenAI
            client = OpenAI()
            resp = client.chat.completions.create(
                model="gpt-4o-mini",
                messages=[{"role": "user", "content": prompt}],
            )
            return resp.choices[0].message.content
    except Exception:
        return None
    return None


def _safe_context(text: str, findings: list[Finding], limit: int = 8000) -> str:
    """Masked document text, truncated, safe to send to an external LLM."""
    return redact_text(text, findings, mode="mask")[:limit]


# --------------------------------------------------------------------------- #
# Compliance summary
# --------------------------------------------------------------------------- #

_REMEDIATION = {
    "Aadhaar Number": "Mask Aadhaar numbers (show last 4 digits only) and store them encrypted, per UIDAI and the DPDP Act 2023.",
    "PAN Number": "Restrict PAN storage to systems with a legal/tax purpose; encrypt at rest and limit access.",
    "Credit Card Number": "Never store full card numbers outside a PCI-DSS compliant vault; tokenize or truncate to last 4 digits.",
    "Bank Account Number": "Encrypt bank account details and share only over secure, access-controlled channels.",
    "API Key / Secret": "Revoke and rotate the exposed keys immediately; move secrets to a vault/environment variables, never documents.",
    "Password": "Reset the exposed passwords immediately and remove plaintext credentials from all documents.",
    "Email Address": "Limit distribution of personal email addresses; obtain consent before sharing (GDPR/DPDP).",
    "Phone Number": "Treat phone numbers as personal data; mask them in shared or published documents.",
    "IFSC Code": "IFSC alone is low risk, but combined with account numbers it enables fraud — redact when paired.",
    "Employee ID": "Avoid linking employee IDs with other identifiers in shared documents.",
    "Confidential Marker": "Document is explicitly marked confidential — enforce need-to-know distribution and access controls.",
}


def generate_summary(text: str, findings: list[Finding], risk: dict) -> str:
    counts = summarize_findings(findings)
    count_lines = "\n".join(f"- {k}: {v}" for k, v in sorted(counts.items()))

    if llm_available():
        prompt = (
            "You are a data-protection compliance analyst. A document was scanned "
            "for sensitive data. Sensitive values below are ALREADY MASKED.\n\n"
            f"Risk level: {risk['level']} (score {risk['score']})\n"
            f"Detected entities:\n{count_lines or '- none'}\n\n"
            f"Masked document excerpt:\n---\n{_safe_context(text, findings)}\n---\n\n"
            "Write a concise compliance report with three sections:\n"
            "1. Compliance Observations (reference GDPR, India DPDP Act 2023, PCI-DSS where relevant)\n"
            "2. Security Risks\n"
            "3. Suggested Remediation Steps (actionable, prioritized)."
        )
        result = _call_llm(prompt)
        if result:
            return result

    # ---- Rule-based fallback ----
    lines = ["### Compliance Observations"]
    if not findings:
        lines.append("- No sensitive data patterns were detected. The document appears safe for general distribution.")
    else:
        lines.append(f"- The document is classified **{risk['level']}** (risk score {risk['score']}).")
        lines.append(f"- {len(findings)} sensitive item(s) detected across {len(counts)} categories:")
        lines.append(count_lines)
        if any(k in counts for k in ("Aadhaar Number", "PAN Number", "Phone Number", "Email Address")):
            lines.append("- Personal identifiers found: processing falls under India's DPDP Act 2023 and, for EU subjects, GDPR.")
        if "Credit Card Number" in counts:
            lines.append("- Full card numbers present: PCI-DSS prohibits storing PANs in plain documents.")

    lines.append("\n### Security Risks")
    if findings:
        if any(f.entity_type in ("API Key / Secret", "Password") for f in findings):
            lines.append("- **Credential exposure:** leaked keys/passwords allow immediate unauthorized system access.")
        if any(f.entity_type in ("Aadhaar Number", "PAN Number") for f in findings):
            lines.append("- **Identity theft:** government IDs can be used for fraud and impersonation.")
        if any(f.entity_type in ("Credit Card Number", "Bank Account Number") for f in findings):
            lines.append("- **Financial fraud:** card/bank details enable direct monetary loss.")
        if any(f.entity_type in ("Email Address", "Phone Number") for f in findings):
            lines.append("- **Phishing/spam:** contact details can be harvested for targeted attacks.")
    else:
        lines.append("- No material security risks identified.")

    lines.append("\n### Suggested Remediation Steps")
    seen = set()
    for f in findings:
        if f.entity_type not in seen:
            seen.add(f.entity_type)
            lines.append(f"- {_REMEDIATION[f.entity_type]}")
    if not findings:
        lines.append("- No remediation required. Re-scan if the document is modified.")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Question answering
# --------------------------------------------------------------------------- #

def answer_question(question: str, text: str, findings: list[Finding], risk: dict) -> str:
    counts = summarize_findings(findings)
    q = question.lower()

    # Fast rule-based answers for common questions (also the offline fallback)
    def rule_based() -> str:
        if "how many" in q:
            for etype, n in counts.items():
                key = etype.lower().split()[0]  # aadhaar / pan / email / phone...
                if key.rstrip("s") in q or etype.lower() in q:
                    return f"There are **{n}** {etype}(s) in the document."
            return f"Total sensitive items detected: **{len(findings)}** ({', '.join(f'{v} {k}' for k, v in counts.items()) or 'none'})."
        if "what sensitive" in q or "sensitive data" in q or "what data" in q:
            if not counts:
                return "No sensitive data was detected in this document."
            return "Sensitive data found:\n" + "\n".join(
                f"- **{k}**: {v} occurrence(s)" for k, v in sorted(counts.items()))
        if "risk" in q or "compliance" in q:
            return (f"The document is classified **{risk['level']}** (score {risk['score']}).\n"
                    + "\n".join(f"- {r}" for r in risk["reasons"]))
        if "summar" in q:
            return generate_summary(text, findings, risk)
        return ""

    if llm_available():
        masked = _safe_context(text, findings)
        prompt = (
            "You are a compliance assistant answering questions about a scanned document. "
            "Sensitive values in the document text below are ALREADY MASKED — never try to reconstruct them.\n\n"
            f"Risk classification: {risk['level']} (score {risk['score']})\n"
            f"Detected sensitive entities: {counts or 'none'}\n\n"
            f"Masked document:\n---\n{masked}\n---\n\n"
            f"Question: {question}\n"
            "Answer concisely based only on the document and detection results."
        )
        result = _call_llm(prompt)
        if result:
            return result

    answer = rule_based()
    if answer:
        return answer
    # Last resort: naive keyword search over masked text
    masked = redact_text(text, findings, mode="mask")
    hits = [ln.strip() for ln in masked.splitlines()
            if any(w in ln.lower() for w in q.split() if len(w) > 3)]
    if hits:
        return "Relevant lines from the document (sensitive values masked):\n" + \
               "\n".join(f"> {h}" for h in hits[:5])
    return ("I couldn't find an answer in the document. Try questions like "
            "'What sensitive data exists?', 'How many email addresses are present?', "
            "'Summarize this document', or configure GEMINI_API_KEY / OPENAI_API_KEY "
            "for free-form AI answers.")
