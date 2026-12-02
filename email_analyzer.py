import re
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
def extract_email_data(file_path):
    """
    Read an .eml file and extract useful forensic information.
    """
    with open(file_path, "rb") as file:
        message = BytesParser(policy=policy.default).parse(file)
    # Basic email information
    sender = message.get("From", "Not available")
    recipient = message.get("To", "Not available")
    subject = message.get("Subject", "No subject")
    date = message.get("Date", "Not available")
    reply_to = message.get("Reply-To", "Not available")
    message_id = message.get("Message-ID", "Not available")
    # Format date
    formatted_date = format_date(date)
    # Extract email body
    body = extract_body(message)
    # Find URLs in the email
    urls = extract_urls(body)
    # Find attachments
    attachments = extract_attachments(message)
    # Extract useful headers
    headers = extract_headers(message)
    # Extract IP addresses from headers
    ip_addresses = extract_ip_addresses(headers)
    return {
        "sender": sender,
        "recipient": recipient,
        "subject": subject,
        "date": formatted_date,
        "reply_to": reply_to,
        "message_id": message_id,
        "body": body,
        "urls": urls,
        "attachments": attachments,
        "headers": headers,
        "ip_addresses": ip_addresses
    }
def format_date(date_value):
    """Convert email date into a cleaner format."""
    if not date_value:
        return "Not available"
    try:
        date_object = parsedate_to_datetime(date_value)
        return date_object.strftime("%d %b %Y, %I:%M %p")
    except Exception:
        return date_value
def extract_body(message):
    """Extract readable text from the email body."""
    body = ""
    if message.is_multipart():
        for part in message.walk():
            content_type = part.get_content_type()
            disposition = part.get_content_disposition()
            if content_type == "text/plain" and disposition != "attachment":
                try:
                    body = part.get_content()
                    break
                except Exception:
                    pass
    else:
        try:
            body = message.get_content()
        except Exception:
            body = ""
    return body.strip()
def extract_urls(text):
    """Find URLs inside the email body."""
    if not text:
        return []
    pattern = r"https?://[^\s<>\"']+"
    urls = re.findall(pattern, text)
    # Remove duplicates
    return list(dict.fromkeys(urls))
def extract_attachments(message):
    """Get attachment names without opening the attachments."""
    attachments = []
    for part in message.walk():
        if part.get_content_disposition() == "attachment":
            filename = part.get_filename()
            if filename:
                attachments.append(filename)
    return attachments
def extract_headers(message):
    """Extract selected email headers."""
    header_names = [
        "From",
        "To",
        "Subject",
        "Date",
        "Reply-To",
        "Message-ID",
        "Return-Path",
        "Received",
        "Authentication-Results"
    ]
    headers = {}
    for header in header_names:
        values = message.get_all(header)
        if values:
            headers[header] = values
    return headers
def extract_ip_addresses(headers):
    """Find IPv4 addresses inside email headers."""
    ip_pattern = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
    ip_addresses = []
    for values in headers.values():
        for value in values:
            found_ips = re.findall(ip_pattern, value)
            for ip in found_ips:
                if ip not in ip_addresses:
                    ip_addresses.append(ip)
    return ip_addresses