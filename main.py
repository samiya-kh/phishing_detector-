from analysis import *
from scoring import calculate_score

print("=== Phishing Email Detector ===")
print("Paste the full email content below.")
print("Press Ctrl+Z then Enter to finish.\n")

# Çok satırlı email input (Windows EOF: Ctrl+Z + Enter)
lines = []
while True:
    try:
        line = input()
    except EOFError:
        break
    lines.append(line)

email_body = "\n".join(lines)

# Diğer alanlar
sender = input("\nSender email: ").strip()

links_input = input("Links (optional, press Enter to skip): ").strip()
links = [l.strip() for l in links_input.split(",")] if links_input else []

attachments_input = input("Attachments (optional, press Enter to skip): ").strip()
attachments = [a.strip() for a in attachments_input.split(",")] if attachments_input else []

# Red flag tespiti
flags = {
    "credential_request": detect_credential_request(email_body),
    "domain_mismatch": detect_domain_mismatch(email_body, sender, links),
    "malicious_attachment": detect_malicious_attachment(attachments),
    "authority_impersonation": detect_authority_impersonation(email_body, sender),
    "urgency_language": detect_urgency(email_body),
}

# Skor ve risk seviyesi
total_score, risk_level, detected_flags = calculate_score(flags)

# Sonuçlar
print("\n--- Analysis Result ---")
print(f"Risk Level: {risk_level}")
print(f"Total Risk Score: {total_score} / 100")

if detected_flags:
    print("\nDetected Red Flags:")
    for flag in detected_flags:
        print(f"- {flag}")
else:
    print("\nNo red flags were detected.")
    print("This email appears to be low risk based on current detection rules.")
