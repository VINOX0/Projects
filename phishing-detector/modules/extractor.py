import re
from urllib.parse import urlparse


URL_REGEX = re.compile(
    r"https?://[^\s<>\"]+|www\.[^\s<>\"]+",
    re.IGNORECASE,
)

DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif",
    ".js", ".vbs", ".wsf", ".wsh", ".hta", ".ps1",
    ".msi", ".dll", ".sys", ".cpl", ".jar",
}


def extract_urls(html_body, text_body):
    """Extract unique URLs from HTML and plain-text bodies."""
    urls = set()
    for source in (html_body, text_body):
        for match in URL_REGEX.findall(source):
            cleaned = match.rstrip(".,);]>'\"")
            if cleaned:
                urls.add(cleaned)
    return sorted(urls)


def extract_display_urls(html_body):
    """Extract anchor display text vs href for mismatch detection."""
    pairs = []
    for m in re.finditer(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', html_body, re.IGNORECASE | re.DOTALL):
        href = m.group(1).strip()
        text = re.sub(r"<[^>]+>", "", m.group(2)).strip()
        pairs.append((text, href))
    return pairs


def extract_attachments(msg):
    """List attachments with name, size, and content type."""
    attachments = []
    for part in msg.iter_parts():
        if part.get_content_disposition() == "attachment":
            filename = part.get_filename() or "unknown"
            payload = part.get_payload(decode=True) or b""
            attachments.append({
                "filename": filename,
                "size": len(payload),
                "content_type": part.get_content_type(),
                "dangerous": any(filename.lower().endswith(ext) for ext in DANGEROUS_EXTENSIONS),
            })
    return attachments