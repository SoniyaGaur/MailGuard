from flask import Flask, render_template, request
import os
import tempfile
from email_analyzer import extract_email_data
from threat_analyzer import analyze_spam, analyze_phishing
from config import (
    APP_NAME,
    MAX_FILE_SIZE,
    get_risk_level,
    get_risk_message
)
app = Flask(__name__)
# Maximum upload size
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_SIZE
def calculate_overall_result(spam_result, phishing_result):
    """
    Combine ML spam analysis and phishing analysis
    into one overall threat result.
    """
    # Convert ML result into a spam risk score
    if spam_result["prediction"] == "SPAM":
        spam_score = spam_result["confidence"]
    else:
        spam_score = 100 - spam_result["confidence"]
    phishing_score = phishing_result["score"]
    # Weighted overall score
    overall_score = (
        (spam_score * 0.55) +
        (phishing_score * 0.45)
    )
    overall_score = round(overall_score, 2)
    # Determine risk level
    risk_level = get_risk_level(overall_score)
    # Status shown on dashboard
    if risk_level == "low":
        status = "LIKELY SAFE"
    elif risk_level == "medium":
        status = "SUSPICIOUS"
    else:
        status = "HIGH RISK"
    return {
        "score": overall_score,
        "level": risk_level,
        "status": status,
        "message": get_risk_message(risk_level)
    }
@app.route("/")
def home():
    """Display the MailGuard upload page."""
    return render_template(
        "index.html",
        app_name=APP_NAME
    )
@app.route("/analyze", methods=["POST"])
def analyze():
    """Receive and analyze an uploaded .eml file."""
    uploaded_file = request.files.get("email_file")
    # Check whether a file was selected
    if not uploaded_file:
        return render_template(
            "index.html",
            app_name=APP_NAME,
            error="Please select an .eml email file."
        )
    # Check file name
    filename = uploaded_file.filename
    if not filename:
        return render_template(
            "index.html",
            app_name=APP_NAME,
            error="Invalid file name."
        )
    # Only allow .eml files
    if not filename.lower().endswith(".eml"):
        return render_template(
            "index.html",
            app_name=APP_NAME,
            error="Only .eml email files are supported."
        )
    temp_path = None
    try:
        # Create a temporary file
        with tempfile.NamedTemporaryFile(
            delete=False,
            suffix=".eml"
        ) as temp_file:
            uploaded_file.save(temp_file.name)
            temp_path = temp_file.name
        # ------------------------------------------
        # Step 1: Extract email information
        # ------------------------------------------
        email_data = extract_email_data(temp_path)
        # ------------------------------------------
        # Step 2: Machine learning spam analysis
        # ------------------------------------------
        text_for_ml = (
            email_data.get("subject", "")
            + " "
            + email_data.get("body", "")
        )
        spam_result = analyze_spam(text_for_ml)
        # ------------------------------------------
        # Step 3: Phishing analysis
        # ------------------------------------------
        phishing_result = analyze_phishing(email_data)
        # ------------------------------------------
        # Step 4: Calculate overall threat result
        # ------------------------------------------
        overall_result = calculate_overall_result(
            spam_result,
            phishing_result
        )
        # ------------------------------------------
        # Step 5: Display results
        # ------------------------------------------
        return render_template(
            "results.html",
            app_name=APP_NAME,
            email=email_data,
            spam=spam_result,
            phishing=phishing_result,
            overall=overall_result
        )
    except Exception as error:
        return render_template(
            "index.html",
            app_name=APP_NAME,
            error=f"Unable to analyze the email: {error}"
        )
    finally:
        # Delete temporary email file
        if temp_path and os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except Exception:
                pass
@app.errorhandler(413)
def file_too_large(error):
    """Handle files larger than the allowed limit."""
    return render_template(
        "index.html",
        app_name=APP_NAME,
        error="File is too large. Maximum allowed size is 10 MB."
    ), 413
if __name__ == "__main__":
    print("----------------------------------------")
    print("        MAILGUARD EMAIL ANALYZER")
    print("----------------------------------------")
    print("Server starting...")
    print("Open: http://127.0.0.1:5000")
    print("----------------------------------------")
    app.run(debug=True)