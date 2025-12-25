# app.py
import streamlit as st
from analysis import *
from scoring import calculate_score

st.set_page_config(
    page_title="Phishing Email Detector",
    page_icon="🛡️",
    layout="centered"
)

st.title("🛡️ Phishing Email Detector")
st.write("Analyze suspicious emails based on technical and content-based red flags.")

email_body = st.text_area(
    "Email Content",
    height=250,
    placeholder="Paste the full email content here..."
)

sender = st.text_input(
    "Sender Email",
    placeholder="example: security@company.com"
)

links_input = st.text_input(
    "Links (optional)",
    placeholder="http://example.com, http://login-update.com"
)

attachments_input = st.text_input(
    "Attachments (optional)",
    placeholder="invoice.zip, document.exe"
)

if st.button("Analyze Email"):
    if not email_body or not sender:
        st.warning("Email content and sender email are required.")
    else:
        links = [l.strip() for l in links_input.split(",") if l.strip()]
        attachments = [a.strip() for a in attachments_input.split(",") if a.strip()]

        flags = {
            "credential_request": detect_credential_request(email_body),
            "domain_mismatch": detect_domain_mismatch(email_body, sender, links),
            "malicious_attachment": detect_malicious_attachment(attachments),
            "authority_impersonation": detect_authority_impersonation(email_body, sender),
            "urgency_language": detect_urgency(email_body)
        }

        score, risk_level, detected = calculate_score(flags)

        st.subheader("Analysis Result")

        if "Critical" in risk_level:
            st.error(risk_level)
        elif "High" in risk_level:
            st.warning(risk_level)
        else:
            st.success(risk_level)

        st.progress(score / 100)
        st.write(f"**Total Risk Score:** {score} / 100")

        if detected:
            st.markdown("### Detected Red Flags")
            for flag in detected:
                st.write(f"- {flag}")
        else:
            st.success("No red flags were detected. This email appears low risk.")
