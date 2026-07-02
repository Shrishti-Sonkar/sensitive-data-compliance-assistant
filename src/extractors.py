"""Text extraction from PDF / TXT / CSV uploads, with optional OCR fallback."""

import io

import pandas as pd
import pdfplumber


def extract_text(file_bytes: bytes, filename: str) -> str:
    name = filename.lower()
    if name.endswith(".pdf"):
        return _extract_pdf(file_bytes)
    if name.endswith(".csv"):
        return _extract_csv(file_bytes)
    # default: treat as plain text
    return file_bytes.decode("utf-8", errors="replace")


def _extract_pdf(file_bytes: bytes) -> str:
    pages = []
    with pdfplumber.open(io.BytesIO(file_bytes)) as pdf:
        for page in pdf.pages:
            pages.append(page.extract_text() or "")
    text = "\n".join(pages).strip()
    if not text:  # likely a scanned PDF — try OCR if available
        text = _ocr_pdf(file_bytes)
    return text


def _ocr_pdf(file_bytes: bytes) -> str:
    """OCR fallback for scanned PDFs. Needs pytesseract + poppler installed."""
    try:
        import pytesseract
        from pdf2image import convert_from_bytes
    except ImportError:
        return ""
    try:
        images = convert_from_bytes(file_bytes)
        return "\n".join(pytesseract.image_to_string(img) for img in images)
    except Exception:
        return ""


def _extract_csv(file_bytes: bytes) -> str:
    df = pd.read_csv(io.BytesIO(file_bytes), dtype=str, keep_default_na=False)
    lines = [", ".join(df.columns)]
    for _, row in df.iterrows():
        lines.append(", ".join(str(v) for v in row.values))
    return "\n".join(lines)
