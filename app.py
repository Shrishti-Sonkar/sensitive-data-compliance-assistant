"""Sensitive Data Detection & Compliance Assistant — Streamlit entry point.

Run with:  streamlit run app.py
"""

import html
import os

import altair as alt
import pandas as pd
import streamlit as st
from dotenv import load_dotenv

from src import audit
from src.ai import answer_question, generate_summary, llm_available
from src.detector import detect, summarize_findings
from src.extractors import extract_text
from src.redactor import redact_text
from src.risk import classify

load_dotenv()

# --------------------------------------------------------------------------- #
# Page config & theme
# --------------------------------------------------------------------------- #

st.set_page_config(
    page_title="Sentinel — Sensitive Data & Compliance Assistant",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

RISK_STYLES = {
    "High Risk":   {"color": "#dc2626", "bg": "#fef2f2", "icon": "🔴"},
    "Medium Risk": {"color": "#d97706", "bg": "#fffbeb", "icon": "🟠"},
    "Low Risk":    {"color": "#16a34a", "bg": "#f0fdf4", "icon": "🟢"},
}
SEVERITY_COLORS = {"high": "#dc2626", "medium": "#d97706", "low": "#2563eb"}

st.markdown("""
<style>
    /* Typography & layout */
    .block-container { padding-top: 1.6rem; max-width: 1250px; }
    h1, h2, h3 { font-family: 'Segoe UI', sans-serif; letter-spacing: -0.02em; }

    /* App header */
    .app-header {
        display: flex; align-items: center; gap: 14px;
        padding: 18px 24px; border-radius: 14px;
        background: linear-gradient(135deg, #0f172a 0%, #1e3a5f 100%);
        margin-bottom: 1.2rem;
    }
    .app-header .logo { font-size: 2.2rem; }
    .app-header h1 { color: #f8fafc; font-size: 1.45rem; margin: 0; }
    .app-header p { color: #94a3b8; margin: 2px 0 0; font-size: 0.88rem; }

    /* Metric cards */
    .metric-card {
        border: 1px solid #e2e8f0; border-radius: 12px;
        padding: 14px 18px; background: #ffffff;
        box-shadow: 0 1px 2px rgba(15, 23, 42, 0.05);
    }
    .metric-card .label { color: #64748b; font-size: 0.78rem;
        text-transform: uppercase; letter-spacing: 0.06em; }
    .metric-card .value { font-size: 1.7rem; font-weight: 700; color: #0f172a; }
    .metric-card .sub { color: #94a3b8; font-size: 0.78rem; }

    /* Risk banner */
    .risk-banner {
        border-radius: 12px; padding: 16px 20px; margin: 4px 0 12px;
        border: 1px solid; font-weight: 600; font-size: 1.05rem;
    }

    /* Highlighted findings inside document preview */
    .doc-preview {
        font-family: 'Cascadia Code', 'Consolas', monospace;
        font-size: 0.82rem; line-height: 1.65;
        background: #f8fafc; border: 1px solid #e2e8f0;
        border-radius: 10px; padding: 18px; max-height: 480px;
        overflow-y: auto; white-space: pre-wrap; word-break: break-word;
    }
    mark.hl-high   { background: #fecaca; border-radius: 4px; padding: 1px 3px; }
    mark.hl-medium { background: #fde68a; border-radius: 4px; padding: 1px 3px; }
    mark.hl-low    { background: #bfdbfe; border-radius: 4px; padding: 1px 3px; }

    /* Sidebar polish */
    section[data-testid="stSidebar"] { background: #f8fafc; }
</style>
""", unsafe_allow_html=True)


# --------------------------------------------------------------------------- #
# Session state & helpers
# --------------------------------------------------------------------------- #

st.session_state.setdefault("documents", {})   # name -> scan result dict
st.session_state.setdefault("active_doc", None)
st.session_state.setdefault("chat", [])        # list[{role, content}]


def scan_document(file_bytes: bytes, filename: str) -> dict:
    """Extract text, run detection, classify risk, and log the scan."""
    text = extract_text(file_bytes, filename)
    findings = detect(text)
    risk = classify(findings)
    audit.log_event(
        "scan",
        file=filename,
        fingerprint=audit.file_fingerprint(file_bytes),
        risk=risk["level"],
        score=risk["score"],
        findings=summarize_findings(findings),
    )
    return {"text": text, "findings": findings, "risk": risk, "summary": None}


def highlight_document(text: str, findings: list, limit: int = 20000) -> str:
    """HTML preview of the document with findings wrapped in <mark> tags."""
    parts, cursor = [], 0
    for f in sorted(findings, key=lambda f: f.start):
        if f.start < cursor:
            continue
        parts.append(html.escape(text[cursor:f.start]))
        parts.append(
            f'<mark class="hl-{f.severity}" title="{html.escape(f.entity_type)}">'
            f"{html.escape(text[f.start:f.end])}</mark>"
        )
        cursor = f.end
    parts.append(html.escape(text[cursor:]))
    body = "".join(parts)
    if len(body) > limit:
        body = body[:limit] + "\n… (preview truncated)"
    return f'<div class="doc-preview">{body}</div>'


# --------------------------------------------------------------------------- #
# Sidebar — upload & controls
# --------------------------------------------------------------------------- #

with st.sidebar:
    st.markdown("### 📂 Documents")
    uploads = st.file_uploader(
        "Upload PDF, TXT or CSV",
        type=["pdf", "txt", "csv"],
        accept_multiple_files=True,
        help="Multiple documents are supported; each is scanned independently.",
    )
    if uploads:
        for up in uploads:
            if up.name not in st.session_state.documents:
                with st.spinner(f"Scanning {up.name}…"):
                    st.session_state.documents[up.name] = scan_document(
                        up.getvalue(), up.name
                    )
                st.session_state.active_doc = up.name

    sample_dir = os.path.join(os.path.dirname(__file__), "sample_docs")
    if os.path.isdir(sample_dir) and st.button(
        "📎 Load sample documents", use_container_width=True,
        help="Scan the bundled demo files in sample_docs/",
    ):
        for fname in sorted(os.listdir(sample_dir)):
            if fname not in st.session_state.documents:
                with open(os.path.join(sample_dir, fname), "rb") as fh:
                    st.session_state.documents[fname] = scan_document(
                        fh.read(), fname
                    )
                st.session_state.active_doc = fname

    if st.session_state.documents:
        names = list(st.session_state.documents)
        st.session_state.active_doc = st.radio(
            "Active document", options=names,
            index=names.index(st.session_state.active_doc)
            if st.session_state.active_doc in names else 0,
        )
        if st.button("🗑️ Clear all documents", use_container_width=True):
            st.session_state.documents = {}
            st.session_state.active_doc = None
            st.session_state.chat = []
            st.rerun()

    st.divider()
    st.markdown("### ⚙️ AI Engine")
    provider = llm_available()
    if provider:
        st.success(f"LLM connected: **{provider.title()}**")
    else:
        st.info(
            "Running in **offline rule-based mode**. "
            "Set `GEMINI_API_KEY` or `OPENAI_API_KEY` in a `.env` file "
            "to enable LLM-powered summaries and free-form Q&A."
        )
    st.caption(
        "🔒 Privacy: only **masked** text is ever sent to an external API. "
        "Raw sensitive values never leave this machine."
    )


# --------------------------------------------------------------------------- #
# Header
# --------------------------------------------------------------------------- #

st.markdown("""
<div class="app-header">
    <div class="logo">🛡️</div>
    <div>
        <h1>Sentinel — Sensitive Data Detection &amp; Compliance Assistant</h1>
        <p>Scan documents for PII, financial data and secrets · classify risk ·
        generate compliance reports · ask questions</p>
    </div>
</div>
""", unsafe_allow_html=True)

if not st.session_state.documents:
    st.markdown("#### 👋 Get started")
    st.markdown(
        "Upload a **PDF, TXT or CSV** from the sidebar. Sentinel will:\n"
        "1. **Detect** Aadhaar, PAN, cards, bank details, emails, phones, API keys, "
        "passwords, employee IDs and confidential markers — with checksum validation "
        "(Verhoeff, Luhn) to avoid false positives.\n"
        "2. **Classify** the document as Low / Medium / High risk with a weighted score.\n"
        "3. **Generate** a compliance report (GDPR · DPDP Act 2023 · PCI-DSS) with "
        "remediation steps.\n"
        "4. **Answer questions** about the document.\n"
        "5. **Redact** and export a masked copy, with a full audit trail."
    )
    st.stop()

doc_name = st.session_state.active_doc
doc = st.session_state.documents[doc_name]
text, findings, risk = doc["text"], doc["findings"], doc["risk"]
counts = summarize_findings(findings)
style = RISK_STYLES[risk["level"]]

# --------------------------------------------------------------------------- #
# Risk banner + metrics
# --------------------------------------------------------------------------- #

st.markdown(
    f"""<div class="risk-banner" style="background:{style['bg']};
    border-color:{style['color']}; color:{style['color']}">
    {style['icon']} <b>{doc_name}</b> — classified as <b>{risk['level']}</b>
    (risk score {risk['score']})</div>""",
    unsafe_allow_html=True,
)

sev_counts = {s: sum(1 for f in findings if f.severity == s)
              for s in ("high", "medium", "low")}
metric_cols = st.columns(4)
metrics = [
    ("Total findings", len(findings), f"{len(counts)} categories"),
    ("High severity", sev_counts["high"], "identity, financial, secrets"),
    ("Medium severity", sev_counts["medium"], "contact data, markers"),
    ("Document size", f"{len(text):,}", "characters extracted"),
]
for col, (label, value, sub) in zip(metric_cols, metrics):
    col.markdown(
        f"""<div class="metric-card"><div class="label">{label}</div>
        <div class="value">{value}</div><div class="sub">{sub}</div></div>""",
        unsafe_allow_html=True,
    )

st.write("")

# --------------------------------------------------------------------------- #
# Tabs
# --------------------------------------------------------------------------- #

tab_findings, tab_doc, tab_report, tab_qa, tab_redact, tab_audit = st.tabs([
    "🔍 Findings", "📄 Document view", "📋 Compliance report",
    "💬 Ask questions", "🕶️ Redaction", "🧾 Audit log",
])

# ---- Findings ----
with tab_findings:
    if not findings:
        st.success("No sensitive data patterns detected in this document.")
    else:
        left, right = st.columns([3, 2], gap="large")
        with left:
            st.markdown("##### Detected sensitive items")
            rows = [{
                "Type": f.entity_type,
                "Severity": f.severity.upper(),
                "Masked value": f.masked_value,
                "Position": f"{f.start}–{f.end}",
                "Context": f"…{f.context}…",
            } for f in findings]
            st.dataframe(
                pd.DataFrame(rows), use_container_width=True, hide_index=True,
                column_config={"Context": st.column_config.TextColumn(width="large")},
            )
        with right:
            st.markdown("##### Findings by category")
            chart_df = pd.DataFrame(
                [{"Category": k, "Count": v,
                  "Severity": next(f.severity for f in findings
                                   if f.entity_type == k)}
                 for k, v in counts.items()]
            )
            chart = (
                alt.Chart(chart_df)
                .mark_bar(cornerRadiusEnd=4)
                .encode(
                    x=alt.X("Count:Q", axis=alt.Axis(tickMinStep=1)),
                    y=alt.Y("Category:N", sort="-x", title=None),
                    color=alt.Color(
                        "Severity:N",
                        scale=alt.Scale(domain=list(SEVERITY_COLORS),
                                        range=list(SEVERITY_COLORS.values())),
                        legend=alt.Legend(orient="bottom"),
                    ),
                    tooltip=["Category", "Count", "Severity"],
                )
                .properties(height=max(180, 34 * len(chart_df)))
            )
            st.altair_chart(chart, use_container_width=True)

            st.markdown("##### Why this risk level?")
            for reason in risk["reasons"]:
                st.markdown(f"- {reason}")

# ---- Document view ----
with tab_doc:
    st.markdown(
        "Sensitive values are highlighted — "
        '<mark class="hl-high">high</mark> · '
        '<mark class="hl-medium">medium</mark> · '
        '<mark class="hl-low">low</mark> severity. Hover a highlight to see its type.',
        unsafe_allow_html=True,
    )
    st.markdown(highlight_document(text, findings), unsafe_allow_html=True)

# ---- Compliance report ----
with tab_report:
    if doc["summary"] is None:
        engine = "LLM" if llm_available() else "rule-based engine"
        with st.spinner(f"Generating compliance report ({engine})…"):
            doc["summary"] = generate_summary(text, findings, risk)
            audit.log_event("summary_generated", file=doc_name,
                            engine="llm" if llm_available() else "rules")
    st.markdown(doc["summary"])
    c1, c2 = st.columns([1, 5])
    with c1:
        if st.button("🔄 Regenerate"):
            doc["summary"] = None
            st.rerun()
    with c2:
        st.download_button(
            "⬇️ Download report (Markdown)",
            data=f"# Compliance Report — {doc_name}\n\n"
                 f"**Risk:** {risk['level']} (score {risk['score']})\n\n{doc['summary']}",
            file_name=f"{doc_name}_compliance_report.md",
        )

# ---- Q&A ----
with tab_qa:
    st.caption(
        'Try: "What sensitive data exists in the document?" · '
        '"How many email addresses are present?" · '
        '"Summarize this document." · "What compliance risks are identified?"'
    )
    for msg in st.session_state.chat:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])
    if question := st.chat_input("Ask a question about the active document…"):
        st.session_state.chat.append({"role": "user", "content": question})
        with st.chat_message("user"):
            st.markdown(question)
        with st.chat_message("assistant"):
            with st.spinner("Thinking…"):
                answer = answer_question(question, text, findings, risk)
            st.markdown(answer)
        st.session_state.chat.append({"role": "assistant", "content": answer})
        audit.log_event("question", file=doc_name, question=question)

# ---- Redaction ----
with tab_redact:
    mode = st.radio(
        "Redaction style", ["mask", "label"], horizontal=True,
        format_func=lambda m: "Partial mask (XXXX-XXXX-9012)" if m == "mask"
        else "Full label ([AADHAAR NUMBER REDACTED])",
    )
    redacted = redact_text(text, findings, mode=mode)
    st.text_area("Redacted output", redacted, height=320)
    st.download_button(
        "⬇️ Download redacted document (.txt)",
        data=redacted,
        file_name=f"{os.path.splitext(doc_name)[0]}_redacted.txt",
    )

# ---- Audit log ----
with tab_audit:
    st.caption(
        "Every scan, report and question is recorded (masked values only, "
        "with a SHA-256 file fingerprint) in `audit_log.jsonl`."
    )
    events = audit.read_log()
    if events:
        st.dataframe(pd.DataFrame(reversed(events)),
                     use_container_width=True, hide_index=True)
    else:
        st.info("No audit events recorded yet.")
