# MailGuard Configuration
APP_NAME = "MailGuard"
APP_TAGLINE = "Analyze. Detect. Stay Safe."
# Allowed email file type
ALLOWED_EXTENSIONS = {".eml"}
# Maximum upload size: 10 MB
MAX_FILE_SIZE = 10 * 1024 * 1024
# Risk score thresholds
LOW_RISK_MAX = 29
MEDIUM_RISK_MAX = 59
def get_risk_level(score):
    """Return risk level based on the overall score."""
    if score <= LOW_RISK_MAX:
        return "low"
    elif score <= MEDIUM_RISK_MAX:
        return "medium"
    else:
        return "high"
def get_risk_message(level):
    """Return a short message for the risk level."""
    messages = {
        "low": "This email appears to be relatively safe.",
        "medium": "This email contains some suspicious indicators.",
        "high": "This email contains multiple potentially dangerous indicators."
    }
    return messages.get(level, "Unable to determine risk.")