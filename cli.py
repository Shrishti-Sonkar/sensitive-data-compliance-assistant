"""CLI interface: scan a document from the terminal.

Usage:
    python cli.py <file> [--redact] [--json]
"""

import argparse
import json
import sys

from src.ai import generate_summary
from src.detector import detect, summarize_findings
from src.extractors import extract_text
from src.redactor import redact_text
from src.risk import classify


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan a document for sensitive data.")
    parser.add_argument("file", help="Path to a PDF/TXT/CSV file")
    parser.add_argument("--redact", action="store_true", help="Print redacted document")
    parser.add_argument("--json", action="store_true", help="Output findings as JSON")
    args = parser.parse_args()

    with open(args.file, "rb") as f:
        data = f.read()
    text = extract_text(data, args.file)
    findings = detect(text)
    risk = classify(findings)

    if args.json:
        print(json.dumps({
            "file": args.file,
            "risk": risk,
            "counts": summarize_findings(findings),
            "findings": [f.to_dict() for f in findings],
        }, indent=2, ensure_ascii=False))
        return 0

    print(f"\n=== Scan report: {args.file} ===")
    print(f"Risk level : {risk['level']} (score {risk['score']})")
    print(f"Findings   : {len(findings)}")
    for etype, n in sorted(summarize_findings(findings).items()):
        print(f"  - {etype}: {n}")

    print("\n" + generate_summary(text, findings, risk))

    if args.redact:
        print("\n=== Redacted document ===")
        print(redact_text(text, findings))
    return 0


if __name__ == "__main__":
    sys.exit(main())
