"""Read-only Gmail message extraction and MIME/HTML parsing."""

from __future__ import annotations

import base64
import binascii
import re
from datetime import datetime, timezone
from html.parser import HTMLParser

from gmail_security.gmail_auth import authenticate_gmail

MAX_EMAILS = 5
MAX_GMAIL_RESULTS = 100
URL_PATTERN = re.compile(
    r"(?<![\w@])(?:https?://|www\.)[^\s<>\"']+"
    r"|(?<![\w@])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?::\d+)?(?:/[^\s<>\"']*)?",
    re.IGNORECASE,
)


class EmailHTMLParser(HTMLParser):
    """Extract visible text and anchor href/text pairs, ignoring active content."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text_parts = []
        self.links = []
        self.anchor_stack = []
        self.suppressed = []

    def handle_starttag(self, tag, attrs):
        tag = tag.casefold()
        if tag in {"script", "style", "noscript", "head"}:
            self.suppressed.append(tag)
            return
        attributes = dict(attrs)
        if tag in {"a", "area"}:
            href = attributes.get("href")
            if href:
                item = {"href": str(href).strip(), "text": ""}
                self.links.append(item)
                if tag == "a":
                    self.anchor_stack.append(item)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag.casefold() == "a":
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        tag = tag.casefold()
        if tag in self.suppressed:
            # Pop the most recent matching suppressed element.
            index = len(self.suppressed) - 1 - self.suppressed[::-1].index(tag)
            self.suppressed.pop(index)
            return
        if tag == "a" and self.anchor_stack:
            self.anchor_stack.pop()

    def handle_data(self, data):
        if self.suppressed or not data.strip():
            return
        text = " ".join(data.split())
        self.text_parts.append(text)
        for link in self.anchor_stack:
            link["text"] += (" " if link["text"] else "") + text

    def get_text(self):
        return " ".join(self.text_parts).strip()


def decode_body(encoded_data):
    if not encoded_data:
        return ""
    try:
        padded = encoded_data + "=" * (-len(encoded_data) % 4)
        decoded = base64.urlsafe_b64decode(padded)
        return decoded.decode("utf-8", errors="replace")
    except (ValueError, TypeError, binascii.Error):
        return ""


def get_header(headers, header_name):
    if not isinstance(headers, list):
        return ""
    target = header_name.casefold()
    for header in headers:
        if isinstance(header, dict) and str(header.get("name", "")).casefold() == target:
            return str(header.get("value", ""))
    return ""


def collect_headers(headers):
    collected = {}
    if not isinstance(headers, list):
        return collected
    for header in headers:
        if not isinstance(header, dict):
            continue
        name = str(header.get("name", "")).strip().casefold()
        value = str(header.get("value", "")).strip()
        if name:
            collected.setdefault(name, []).append(value)
    return collected


def extract_mime_content(payload):
    plain_parts, html_parts, attachments = [], [], []

    def process_part(part):
        if not isinstance(part, dict):
            return
        mime_type = str(part.get("mimeType", "")).casefold()
        body_info = part.get("body") or {}
        filename = str(part.get("filename", "") or "")
        attachment_id = body_info.get("attachmentId")
        part_headers = part.get("headers", [])
        disposition = get_header(part_headers, "Content-Disposition").casefold()
        is_attachment = bool(filename or attachment_id or "attachment" in disposition)

        if is_attachment:
            attachments.append({
                "filename": filename or "Unnamed attachment",
                "mime_type": mime_type or "unknown",
                "size": body_info.get("size", 0),
                "attachment_id": attachment_id,
                "content_id": get_header(part_headers, "Content-ID"),
            })
        else:
            data = body_info.get("data")
            if data:
                content = decode_body(data)
                if mime_type == "text/plain":
                    plain_parts.append(content)
                elif mime_type == "text/html":
                    html_parts.append(content)

        for child in part.get("parts", []) or []:
            process_part(child)

    process_part(payload or {})
    return {"plain_parts": plain_parts, "html_parts": html_parts, "attachments": attachments}


def parse_html_content(html_content):
    parser = EmailHTMLParser()
    try:
        parser.feed(str(html_content or ""))
        parser.close()
    except Exception:
        # HTMLParser is deliberately best-effort on malformed email markup.
        pass
    return {"text": parser.get_text(), "links": parser.links}


def clean_html(html_content):
    return parse_html_content(html_content)["text"]


def extract_body(payload):
    content = extract_mime_content(payload)
    html_results = [parse_html_content(part) for part in content["html_parts"]]
    html_text = [item["text"] for item in html_results if item["text"]]
    plain_parts = [part for part in content["plain_parts"] if part.strip()]
    body = "\n".join(plain_parts).strip() if plain_parts else "\n".join(html_text).strip()
    links = [link for item in html_results for link in item["links"]]
    return {
        "body": body,
        "html_body": "\n".join(content["html_parts"]),
        "html_links": links,
        "attachments": content["attachments"],
    }


def extract_urls(text):
    if not isinstance(text, str):
        return []
    found, seen = [], set()
    for match in URL_PATTERN.findall(text):
        url = match.strip().rstrip(".,!?;:)]}\"'")
        key = url.casefold()
        if url and key not in seen:
            seen.add(key)
            found.append(url)
    return found


def collect_email_urls(body, html_links):
    urls = list(extract_urls(body))
    for link in html_links or []:
        if not isinstance(link, dict):
            continue
        href = str(link.get("href", "")).strip()
        urls.extend(extract_urls(href))
    return list(dict.fromkeys(urls))


def parse_received_at(internal_date):
    if internal_date in (None, ""):
        return None
    try:
        return datetime.fromtimestamp(int(internal_date) / 1000, tz=timezone.utc).isoformat()
    except (ValueError, TypeError, OverflowError, OSError):
        return None


def create_error_record(message_id, error):
    return {
        "message_id": message_id, "thread_id": None, "sender": "", "recipient": "",
        "subject": "", "date": "", "received_at": None, "body": "", "html_body": "",
        "html_links": [], "urls": [], "attachments": [], "snippet": "", "headers": {},
        "extraction_error": str(error),
    }


def fetch_recent_emails(service, max_results=MAX_EMAILS):
    try:
        max_results = int(max_results)
    except (ValueError, TypeError):
        raise ValueError("max_results must be a positive integer")
    if max_results <= 0:
        raise ValueError("max_results must be greater than zero")
    max_results = min(max_results, MAX_GMAIL_RESULTS)

    response = service.users().messages().list(userId="me", maxResults=max_results).execute()
    messages = response.get("messages", []) or []
    extracted = []
    for message in messages:
        message_id = message.get("id") if isinstance(message, dict) else None
        if not message_id:
            extracted.append(create_error_record(None, "Gmail returned a message without an ID"))
            continue
        try:
            data = service.users().messages().get(userId="me", id=message_id, format="full").execute()
            payload = data.get("payload", {}) or {}
            raw_headers = payload.get("headers", []) or []
            headers = collect_headers(raw_headers)
            body_data = extract_body(payload)
            extracted.append({
                "message_id": message_id,
                "thread_id": data.get("threadId"),
                "sender": get_header(raw_headers, "From"),
                "recipient": get_header(raw_headers, "To"),
                "subject": get_header(raw_headers, "Subject"),
                "date": get_header(raw_headers, "Date"),
                "received_at": parse_received_at(data.get("internalDate")),
                "body": body_data["body"],
                "html_body": body_data["html_body"],
                "html_links": body_data["html_links"],
                "urls": collect_email_urls(body_data["body"], body_data["html_links"]),
                "attachments": body_data["attachments"],
                "snippet": data.get("snippet", ""),
                "headers": headers,
                "extraction_error": None,
            })
        except Exception as exc:
            extracted.append(create_error_record(message_id, exc))
    return extracted


def print_email_report(emails):
    print("\nSENTINEL AI — EMAIL EXTRACTION SUMMARY")
    print("=" * 60)
    print("Emails processed:", len(emails))
    for index, email in enumerate(emails, 1):
        print(f"\nEMAIL {index}: {email.get('subject') or '(no subject)'}")
        if email.get("extraction_error"):
            print("Extraction failed:", email["extraction_error"])
            continue
        print("Sender:", email.get("sender", ""))
        print("URLs:", len(email.get("urls", [])))
        print("HTML links:", len(email.get("html_links", [])))
        print("Attachments (metadata only):", len(email.get("attachments", [])))


if __name__ == "__main__":
    try:
        service = authenticate_gmail()
        print_email_report(fetch_recent_emails(service, MAX_EMAILS))
    except Exception as exc:
        print("Email extraction failed:", exc)
