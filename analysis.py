# analysis.py
import re
import urllib.parse
import ipaddress
import tldextract

# -------------------------
# Regex Patterns
# -------------------------

CREDENTIAL_PATTERNS = [
    r"(verify|confirm|update)\s+(your\s+)?(account|identity)",
    r"(reset|change)\s+(your\s+)?password",
    r"(login|sign\s*in)\s+(to\s+)?(your\s+)?account",
    r"(username|password)\s+(required|needed)",
]

URGENCY_PATTERNS = [
    r"(within|in)\s+\d+\s+(hours|days)",
    r"(immediate|immediately)\s+action",
    r"final\s+notice",
    r"account\s+will\s+be\s+(suspended|disabled|locked)",
]

LINK_MANIPULATION_PATTERNS = [
    r"click\s+(the\s+)?(link|here)",
    r"follow\s+(the\s+)?link",
]

# -------------------------
# Regex-based Detection
# -------------------------

def detect_credential_request(email_body: str) -> bool:
    text = email_body.lower()

    # Keyword kontrolü
    if any(keyword in text for keyword in CREDENTIAL_KEYWORDS):
        return True

    # Regex kontrolü
    for pattern in CREDENTIAL_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            return True

    return False


def detect_urgency(email_body: str) -> bool:
    text = email_body.lower()

    if any(keyword in text for keyword in URGENCY_KEYWORDS):
        return True

    for pattern in URGENCY_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            return True

    return False



# -------------------------
# Keyword Lists
# -------------------------

CREDENTIAL_KEYWORDS = [
    "login", "log in", "sign in",
    "verify your account", "confirm your account",
    "update your password", "reset your password",
    "username", "password", "credentials",
    "security verification", "account suspended", "account locked"
]

URGENCY_KEYWORDS = [
    "urgent", "immediately", "action required",
    "within 24 hours", "limited time", "final notice",
    "respond now", "your account will be suspended"
]

AUTHORITY_KEYWORDS = [
    "it support", "it security", "security team",
    "administrator", "admin team", "hr department",
    "microsoft support", "bank security team"
]

# -------------------------
# Detection Functions
# -------------------------

def detect_credential_request(email_body: str) -> bool:
    text = email_body.lower()
    return any(keyword in text for keyword in CREDENTIAL_KEYWORDS)


def detect_urgency(email_body: str) -> bool:
    text = email_body.lower()
    return any(keyword in text for keyword in URGENCY_KEYWORDS)


def detect_authority_impersonation(email_body: str, sender: str) -> bool:
    text = email_body.lower()
    authority_found = any(keyword in text for keyword in AUTHORITY_KEYWORDS)

    # Basit sender güven kontrolü (şimdilik)
    suspicious_sender = not sender.lower().endswith((
        ".com", ".org", ".edu", ".gov"
    ))

    return authority_found and suspicious_sender

def detect_domain_mismatch(email_body, sender, links):

    sender_domain = tldextract.extract(sender).domain
    for link in links:
        link_domain = tldextract.extract(link).domain
        if link_domain != sender_domain:
            return True
    return False


def extract_urls(text):
    url_regex = r"https?://[^\s]+"
    return re.findall(url_regex, text)

def is_ip_address(domain):
    try:
        ipaddress.ip_address(domain)
        return True
    except ValueError:
        return False

def analyze_urls(email_text):
    score = 0
    urls = extract_urls(email_text)

    for url in urls:
        parsed = urllib.parse.urlparse(url)
        domain = parsed.netloc.lower()

        if is_ip_address(domain):
            score += 30

        if domain.count('.') >= 4:
            score += 10

        if domain.endswith((".xyz", ".tk", ".top", ".ru")):
            score += 15

    return score

def detect_malicious_attachment(attachments):
    suspicious_extensions = [
        ".exe", ".js", ".vbs", ".bat", ".scr",
        ".zip", ".rar", ".iso", ".img",
        ".html", ".htm", ".docm", ".xlsm"
    ]

    for attachment in attachments:
        attachment = attachment.lower()
        for ext in suspicious_extensions:
            if attachment.endswith(ext):
                return True

    return False
