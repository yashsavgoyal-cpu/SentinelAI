"""Local Streamlit interface for SentinelAI's message and email prototype."""

import streamlit as st

from risk_engine import analyze_threat
from gmail_security.email_analyzer import run_email_security_scan

st.set_page_config(page_title="SentinelAI", page_icon="🛡️", layout="wide")
st.title("🛡️ SentinelAI")
st.caption("Local-first phishing and scam analysis prototype")
st.warning(
    "Heuristic analysis only. A low or zero score is not a guarantee of safety. "
    "URLs are not opened, and attachments are not malware-scanned."
)

manual_tab, gmail_tab, about_tab = st.tabs(["Message analysis", "Gmail scan", "About & limitations"])

with manual_tab:
    message = st.text_area("Paste an email, SMS, or suspicious message", height=220,
                           placeholder="Paste message text here…")
    if st.button("Analyse message", type="primary", disabled=not message.strip()):
        with st.spinner("Running rule-based, URL, and local AI analysis…"):
            result = analyze_threat(message)
        if not result.get("valid"):
            st.error(result.get("error", "Analysis failed"))
        else:
            col1, col2, col3 = st.columns(3)
            col1.metric("Risk score", f"{result['risk_score']}/100")
            col2.metric("Risk level", result["risk_level"].upper())
            col3.metric("Analysis status", result["analysis_status"].replace("_", " ").title())
            st.subheader("Score breakdown")
            st.json(result["score_breakdown"])
            st.subheader("Findings")
            if result["reasons"]:
                for reason in result["reasons"]:
                    st.write(f"• {reason}")
            else:
                st.write("No configured indicators were detected.")
            st.subheader("Recommended action")
            st.write(result["recommended_action"])
            if result.get("analysis_warnings"):
                st.warning("\n".join(result["analysis_warnings"]))
            if result.get("analysis_errors"):
                st.error("\n".join(result["analysis_errors"]))
            with st.expander("Full technical assessment"):
                st.json(result)

with gmail_tab:
    st.write("Connects using the Gmail **read-only** OAuth scope and analyses up to five recent messages.")
    st.caption("No email scan starts automatically. You must press the button below.")
    if st.button("Scan latest 5 Gmail messages", type="primary"):
        try:
            with st.spinner("Connecting to Gmail and analysing messages…"):
                results = run_email_security_scan(max_emails=5, display_report=False)
            st.success(f"Processed {len(results)} message(s).")
            for index, item in enumerate(results, 1):
                email = item.get("email", {})
                assessment = item.get("assessment", {})
                title = email.get("subject") or "(no subject)"
                with st.expander(f"{index}. {title}"):
                    st.write("From:", email.get("sender", ""))
                    if assessment.get("valid"):
                        a, b, c = st.columns(3)
                        a.metric("Risk", f"{assessment.get('risk_score')}/100")
                        b.metric("Level", str(assessment.get("risk_level", "unknown")).upper())
                        c.metric("Status", str(assessment.get("analysis_status", "unknown")).replace("_", " ").title())
                        st.write("Score breakdown:", assessment.get("score_breakdown", {}))
                        st.write("Findings:", assessment.get("reasons", []))
                        st.write("Recommended action:", assessment.get("recommended_action", ""))
                    else:
                        st.error("Assessment unavailable")
                        st.write(assessment.get("analysis_errors", []))
                    st.write("Authentication:", item.get("authentication", {}).get("summary", {}))
                    st.write("Sender findings:", item.get("sender_identity", {}).get("findings", []))
                    st.write("Attachment metadata:", item.get("attachments", []))
        except Exception as exc:
            st.error(f"Gmail scan could not be completed: {exc}")
            st.info("Confirm that your own OAuth client file is present at gmail_security/credentials.json and that requirements are installed.")

with about_tab:
    st.markdown("""
### What this prototype checks
- Message wording: urgency, threats, credential requests, and financial lures.
- URLs: hostname parsing, IP literals, Unicode characters, digit substitutions,
  lookalike domains, and deceptive brand subdomains.
- HTML links: URL-like visible text compared with the actual `href` destination.
- Email metadata: sender/display-name alignment, Reply-To differences, and
  parsed SPF/DKIM/DMARC results from `Authentication-Results` headers.
- Optional local AI: Ollama model analysis; deterministic checks continue if it is unavailable.

### Important limitations
- The engine does not follow redirects or make network requests to email URLs.
- The curated brand list and local heuristics are incomplete and not statistically calibrated.
- Authentication headers are parsed as evidence; their provenance is not independently verified.
- Attachment names/types/sizes are reported only; attachment contents are not scanned.
- AI confidence is model self-assessment, not a calibrated probability.
- A zero score means no configured indicators matched, not that a message is safe.
""")
