import os
import re
import pickle
from urllib.parse import urlparse
MODEL_PATH = os.path.join("model", "spam_model.pkl")
def analyze_spam(email_text):
    """
    Classify an email as SPAM or NOT SPAM using the trained ML model.
    """
    if not os.path.exists(MODEL_PATH):
        return {
            "prediction": "MODEL NOT FOUND",
            "confidence": 0,
            "message": "Please train the ML model first."
        }
    with open(MODEL_PATH, "rb") as file:
        model = pickle.load(file)
    prediction = model.predict([email_text])[0]
    probabilities = model.predict_proba([email_text])[0]
    confidence = max(probabilities) * 100
    if prediction == "spam":
        result = "SPAM"
    else:
        result = "NOT SPAM"
    return {
        "prediction": result,
        "confidence": round(confidence, 2),
        "message": get_spam_message(result)
    }
def get_spam_message(result):
    """Return a simple explanation for the ML result."""
    if result == "SPAM":
        return "The ML model found patterns commonly associated with spam emails."
    elif result == "NOT SPAM":
        return "The ML model did not find strong spam patterns in this email."
    return "ML classification could not be completed."
def analyze_phishing(email_data):
    """
    Check the email for common phishing indicators.
    """
    score = 0
    indicators = []
    sender = email_data.get("sender", "")
    reply_to = email_data.get("reply_to", "")
    body = email_data.get("body", "")
    urls = email_data.get("urls", [])
    # --------------------------------------------------
    # 1. Sender and Reply-To mismatch
    # --------------------------------------------------
    sender_domain = extract_domain(sender)
    reply_domain = extract_domain(reply_to)
    if (
        sender_domain
        and reply_domain
        and sender_domain.lower() != reply_domain.lower()
    ):
        score += 20
        indicators.append(
            "The sender domain and Reply-To domain are different."
        )
    # --------------------------------------------------
    # 2. Urgent or threatening language
    # --------------------------------------------------
    urgent_words = [
        "urgent",
        "immediately",
        "act now",
        "final warning",
        "account suspended",
        "account blocked",
        "verify now"
    ]
    found_urgent = []
    text_lower = body.lower()
    for word in urgent_words:
        if word in text_lower:
            found_urgent.append(word)
    if found_urgent:
        score += min(len(found_urgent) * 5, 20)
        indicators.append(
            "Urgent or threatening language detected: "
            + ", ".join(found_urgent)
        )
    # --------------------------------------------------
    # 3. Credential or sensitive information request
    # --------------------------------------------------
    sensitive_words = [
        "password",
        "login details",
        "credit card",
        "bank account",
        "otp",
        "one time password",
        "social security",
        "verification code"
    ]
    found_sensitive = []
    for word in sensitive_words:
        if word in text_lower:
            found_sensitive.append(word)
    if found_sensitive:
        score += 20
        indicators.append(
            "The email appears to request sensitive information: "
            + ", ".join(found_sensitive)
        )
    # --------------------------------------------------
    # 4. Suspicious URLs
    # --------------------------------------------------
    suspicious_urls = []
    for url in urls:
        if is_suspicious_url(url):
            suspicious_urls.append(url)
    if suspicious_urls:
        score += min(len(suspicious_urls) * 15, 30)
        indicators.append(
            f"{len(suspicious_urls)} suspicious URL(s) detected."
        )
    # Keep score between 0 and 100
    score = min(score, 100)
    if score <= 29:
        risk_level = "LOW"
    elif score <= 59:
        risk_level = "MEDIUM"
    else:
        risk_level = "HIGH"
    return {
        "score": score,
        "risk_level": risk_level,
        "indicators": indicators,
        "suspicious_urls": suspicious_urls
    }
def extract_domain(email_address):
    """Extract domain from an email address."""
    if not email_address:
        return None
    match = re.search(
        r"[\w\.-]+@([\w\.-]+\.\w+)",
        email_address
    )
    if match:
        return match.group(1)
    return None
def is_suspicious_url(url):
    """Perform basic checks on a URL."""
    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        # Direct IP address instead of a domain name
        if re.match(
            r"^\d{1,3}(?:\.\d{1,3}){3}$",
            domain
        ):
            return True
        # Non-HTTPS URL
        if parsed.scheme != "https":
            return True
        # Words commonly seen in suspicious links
        suspicious_words = [
            "login",
            "verify",
            "secure",
            "account",
            "update",
            "confirm"
        ]
        for word in suspicious_words:
            if word in domain:
                return True
        # Very long domain
        if len(domain) > 45:
            return True
        # Many subdomains
        if domain.count(".") >= 4:
            return True
    except Exception:
        return True
    return False