import email
from email import policy
from email.parser import BytesParser


def parse_email(filepath):
    """Parse an .eml file and return a dictionary of headers and body parts."""
    with open(filepath, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)

    headers = {}
    for key in ["From", "To", "Subject", "Date", "Received", "Return-Path", "Reply-To"]:
        val = msg.get(key)
        if val is not None:
            headers[key] = str(val)

    body_text = ""
    body_html = ""

    if msg.is_multipart():
        for part in msg.iter_parts():
            content_type = part.get_content_type()
            payload = part.get_payload(decode=True)
            if payload is None:
                continue
            try:
                decoded = payload.decode(errors="ignore")
            except Exception:
                decoded = ""
            if content_type == "text/plain":
                body_text += decoded + "\n"
            elif content_type == "text/html":
                body_html += decoded + "\n"
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            try:
                body_text = payload.decode(errors="ignore")
            except Exception:
                body_text = ""

    return {
        "headers": headers,
        "body_text": body_text,
        "body_html": body_html,
        "mime_message": msg,
        "filename": filepath,
    }