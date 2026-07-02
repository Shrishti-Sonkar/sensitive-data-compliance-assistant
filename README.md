# 🛡️ Sensitive Data Detection & Compliance Assistant

**🚀 Live demo:** https://sensitive-data-compliance.streamlit.app/

An AI-powered application that scans documents (PDF / TXT / CSV) for sensitive
and confidential information, classifies the document's risk level, generates a
compliance & security summary, and lets you ask questions about the document —
all through a Streamlit web UI (a CLI is also included).

## Features

| Requirement | Status |
|---|---|
| Document upload (PDF, TXT, CSV) | ✅ multi-file upload |
| Sensitive data detection | ✅ Aadhaar, PAN, email, phone, credit cards, bank account + IFSC, API keys/tokens, passwords, employee IDs, confidential markers |
| Risk classification | ✅ Low / Medium / High with weighted scoring + reasons |
| AI-generated summary | ✅ compliance observations, security risks, remediation steps |
| Question answering | ✅ chat interface (LLM or offline rule-based) |
| **Bonus:** OCR support | ✅ Tesseract fallback for scanned PDFs |
| **Bonus:** Data masking/redaction | ✅ mask or label modes + downloadable redacted copy |
| **Bonus:** Multi-document support | ✅ upload several files, switch between them |
| **Bonus:** Dashboard/UI | ✅ metrics, findings table, per-category chart |
| **Bonus:** Dockerization | ✅ Dockerfile with OCR dependencies |
| **Bonus:** Audit logging | ✅ JSONL audit trail (file hash, counts — never raw values) |
| **Bonus:** CLI mode | ✅ `python cli.py <file> [--json] [--redact]` |

## Setup Instructions

### 1. Local (Python 3.10+)

```bash
git clone <this-repo>
cd assignment
python -m venv .venv
# Windows: .venv\Scripts\activate     Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

# Optional: enable AI answers (works fully offline without this)
copy .env.example .env      # then put your GEMINI_API_KEY or OPENAI_API_KEY in .env

streamlit run app.py
```

Open http://localhost:8501 and upload a file (try the ones in `sample_docs/`).

### 2. CLI

```bash
python cli.py sample_docs/employee_records.txt          # human-readable report
python cli.py sample_docs/customers.csv --json          # machine-readable
python cli.py sample_docs/employee_records.txt --redact # print redacted copy
```

### 3. Docker

```bash
docker build -t compliance-assistant .
docker run -p 8501:8501 -e GEMINI_API_KEY=<optional> compliance-assistant
```

### 4. Tests

```bash
pip install pytest
python -m pytest tests/ -q
```

### 5. Deployment (Streamlit Community Cloud)

**Deployed at: https://sensitive-data-compliance.streamlit.app/**

Steps used:
1. Push this repo to GitHub.
2. Go to https://share.streamlit.io → New app → select the repo, main file `app.py`.
3. Add `GEMINI_API_KEY` under App → Settings → Secrets (optional).
4. Deploy — you get a public URL to submit as the working prototype link.

## Architecture Overview

```
                ┌────────────────────────────────────────────┐
 upload         │              Streamlit UI (app.py)         │  CLI (cli.py)
 PDF/TXT/CSV ──▶│  tabs: Findings · Summary · Redact · Q&A · │◀── terminal
                │        Audit Log                           │
                └───────┬────────────────────────────────────┘
                        ▼
      ┌──────────────── src/ ───────────────────────────────┐
      │ extractors.py  pdfplumber / pandas / OCR fallback   │
      │ detector.py    regex + Verhoeff/Luhn validation     │
      │ risk.py        weighted scoring → Low/Med/High      │
      │ redactor.py    mask or label sensitive spans        │
      │ ai.py          Gemini/OpenAI (masked text only)     │
      │                + deterministic offline fallback     │
      │ audit.py       JSONL audit trail (SHA-256, counts)  │
      └─────────────────────────────────────────────────────┘
```

**Pipeline:** upload → text extraction (with OCR fallback for scanned PDFs) →
entity detection → risk scoring → summary / Q&A / redaction, with every action
written to the audit log.

## AI/ML Approach

- **Hybrid detection.** Deterministic pattern matching (regex) is the primary
  detector because PII formats are well-defined and regulators expect
  *explainable* detection. False positives are cut with real checksum
  validation: **Verhoeff** for Aadhaar and **Luhn** for card numbers — a random
  12/16-digit number will not trigger a finding.
- **LLM layer (Gemini 1.5 Flash or GPT-4o-mini).** Used for the natural-language
  compliance summary and free-form Q&A. The LLM is *grounded* with the
  structured detection results (entity counts, risk score) plus the document
  text — a lightweight RAG-style prompt-grounding approach.
- **Privacy-by-design.** Before anything is sent to an external API, all
  detected sensitive values are **masked locally**. The raw Aadhaar/card/key
  values never leave the machine.
- **Graceful degradation.** With no API key, a rule-based engine answers the
  common question shapes ("how many emails…", "what sensitive data…",
  "summarize…", "what risks…") and generates a templated summary, so the core
  product works fully offline.
- **Risk model.** Each entity type carries a weight (Aadhaar/card/secret = 10,
  email/phone = 3, …). Any high-severity finding or a score ≥ 15 ⇒ High Risk;
  score ≥ 5 ⇒ Medium; else Low. Thresholds live in `src/risk.py` and are easy
  to tune.

## Challenges Faced

1. **False positives on numeric data.** Any 12-digit number looks like an
   Aadhaar and any 16-digit number looks like a card. Solved with Verhoeff/Luhn
   checksum validation instead of regex alone.
2. **Overlapping matches.** A card number also matches the phone/Aadhaar shape.
   Solved with a priority-ordered de-overlap pass in `detector.py`.
3. **Sending documents to an LLM is itself a compliance risk.** Solved by
   redacting locally *before* the API call — the LLM only ever sees masked text.
4. **Scanned PDFs return no text.** Added an OCR fallback (pytesseract +
   pdf2image) that activates only when normal extraction yields nothing.
5. **Working without paid API keys.** Built a deterministic fallback for both
   summary and Q&A so evaluation doesn't depend on external services.

## Future Improvements

- NER-based detection (spaCy/transformers) for names, addresses, and unlabeled
  bank accounts that regex can't capture.
- Vector-store RAG (FAISS/ChromaDB) with chunked embeddings for large,
  multi-hundred-page documents.
- DOCX/XLSX/image upload support; redacted **PDF** export preserving layout.
- Role-based access control and encrypted storage of audit logs.
- Batch/folder scanning with scheduled re-scans and email alerts.
- Fine-grained policy packs (GDPR vs DPDP vs PCI-DSS profiles) with
  per-regulation reporting.

## Submission Checklist

- **GitHub repository:** push this folder (`git remote add origin … && git push`).
- **Demo video (2–5 min):** show upload of `sample_docs/employee_records.txt`,
  the risk metrics, findings table, summary tab, redaction download, and 3–4
  Q&A questions.
- **Deployment link:** https://sensitive-data-compliance.streamlit.app/

## Security & Compliance Notes

- All processing is in-memory; uploaded files are never written to disk.
- Audit log stores only SHA-256 fingerprints and entity **counts**, never values.
- Frameworks referenced in generated reports: **India DPDP Act 2023, GDPR, PCI-DSS, UIDAI Aadhaar masking guidance**.

> ⚠️ All sample data (Aadhaar, PAN, cards, keys) is synthetic test data — the
> Aadhaar/card values are checksum-valid test numbers, not real identities.
