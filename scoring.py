# scoring.py

def calculate_score(flags):
    """
    flags: dict
        Örnek: {
            "credential_request": True,
            "domain_mismatch": False,
            "malicious_attachment": True,
            ...
        }
    """

    # 1️⃣ Kurallar ve ağırlıklar
    CRITICAL_FLAGS = {
        "credential_request": 40,
        "malicious_attachment": 40,
        "domain_mismatch": 30,
        "authority_impersonation": 30,
    }

    SUPPORT_FLAGS = {
        "urgency_language": 20,
        # İleride ekleyebileceğin güçlendiriciler
        # "threat_language": 15,
        # "generic_greeting": 10,
        # "typos": 10
    }

    total_score = 0
    detected = []

    # 2️⃣ Önce kritik sinyalleri kontrol et
    for flag, weight in CRITICAL_FLAGS.items():
        if flags.get(flag):
            total_score += weight
            detected.append(flag.replace("_", " ").capitalize())

    # 3️⃣ Destekleyicileri ekle
    for flag, weight in SUPPORT_FLAGS.items():
        if flags.get(flag):
            total_score += weight
            if flag not in detected:
                detected.append(flag.replace("_", " ").capitalize())

    # 4️⃣ Skoru cap’le
    if total_score > 100:
        total_score = 100

    # 5️⃣ Risk seviyelerini belirle
    if total_score <= 29:
        risk_level = "Low Risk"
    elif total_score <= 59:
        risk_level = "Suspicious"
    elif total_score <= 79:
        risk_level = "High Risk"
    else:
        risk_level = "Critical (Likely Phishing)"

    return total_score, risk_level, detected
