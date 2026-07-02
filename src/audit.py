"""Audit logging — records every scan and Q&A event to a JSONL file.

Only masked values and counts are logged; raw sensitive data is never written.
"""

import hashlib
import json
import os
from datetime import datetime, timezone

AUDIT_FILE = os.path.join(os.path.dirname(__file__), "..", "audit_log.jsonl")


def log_event(event_type: str, **details) -> None:
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event_type,
        **details,
    }
    with open(AUDIT_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def file_fingerprint(file_bytes: bytes) -> str:
    """SHA-256 of the uploaded file, so scans are traceable without storing content."""
    return hashlib.sha256(file_bytes).hexdigest()[:16]


def read_log(limit: int = 100) -> list[dict]:
    if not os.path.exists(AUDIT_FILE):
        return []
    with open(AUDIT_FILE, encoding="utf-8") as f:
        lines = f.readlines()[-limit:]
    return [json.loads(ln) for ln in lines if ln.strip()]
