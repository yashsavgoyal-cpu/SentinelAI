"""Read-only Gmail email security pipeline for SentinelAI."""

from __future__ import annotations

from gmail_security.email_extractor import fetch_recent_emails
from gmail_security.gmail_auth import authenticate_gmail
from gmail_security.email_auth_analyzer import parse_authentication_results, print_authentication_report
from gmail_security.sender_identity_analyzer import analyze_sender_identity, print_sender_identity_report
from risk_engine import analyze_threat

MAX_EMAILS = 5


def _component_error(name, exc):
    return f"{name} failed: {type(exc).__name__}: {exc}"


def analyze_email(email):
    if not isinstance(email, dict):
        email = {"extraction_error": "Email record is not an object"}
    headers = email.get("headers", {})
    errors = []

    try:
        authentication = parse_authentication_results(headers)
    except Exception as exc:
        authentication = {
            "available": False, "provenance": "unverified", "spf": [], "dkim": [],
            "dmarc": [], "summary": {"spf": "unavailable", "dkim": "unavailable", "dmarc": "unavailable"},
            "auth_server": [], "raw_headers": [],
        }
        errors.append(_component_error("Authentication analysis", exc))

    try:
        sender_identity = analyze_sender_identity(headers)
    except Exception as exc:
        sender_identity = {
            "analyzer": "sender_identity_analyzer", "findings": [], "finding_count": 0,
            "status": "failed", "error": str(exc),
        }
        errors.append(_component_error("Sender identity analysis", exc))

    attachments = email.get("attachments", [])
    if not isinstance(attachments, list):
        attachments = []
        errors.append("Attachment metadata was malformed and could not be reported")

    if email.get("extraction_error"):
        return {
            "email": email,
            "assessment": {
                "valid": False, "analysis_complete": False, "analysis_status": "failed",
                "analysis_errors": ["Email extraction failed: " + str(email["extraction_error"])],
                "risk_score": None, "risk_level": "unavailable",
            },
            "authentication": authentication,
            "sender_identity": sender_identity,
            "attachments": attachments,
            "component_errors": errors,
        }

    subject = str(email.get("subject", "") or "")
    body = str(email.get("body", "") or "")
    if not body.strip():
        body = str(email.get("snippet", "") or "")
    message = f"EMAIL SUBJECT:\n{subject}\n\nEMAIL BODY:\n{body}"
    content_missing = not subject.strip() and not body.strip() and not email.get("urls") and not email.get("html_links")
    if content_missing:
        errors.append("No readable subject, body, snippet, or extracted URL was available; content checks are limited")

    try:
        assessment = analyze_threat(
            message,
            additional_urls=email.get("urls", []),
            html_links=email.get("html_links", []),
            email_signals={
                "authentication": authentication,
                "sender_identity": sender_identity,
            },
        )
    except Exception as exc:
        errors.append(_component_error("Unified risk engine", exc))
        assessment = {
            "valid": False, "analysis_complete": False, "analysis_status": "failed",
            "risk_score": None, "risk_level": "unavailable",
            "analysis_errors": [errors[-1]],
        }

    if errors and isinstance(assessment, dict):
        assessment.setdefault("analysis_errors", []).extend(errors)
        assessment["analysis_complete"] = False
        assessment["analysis_status"] = "partial"
    if attachments and isinstance(assessment, dict):
        warnings = assessment.setdefault("analysis_warnings", [])
        warnings.append("Attachment content was not scanned; only attachment metadata was extracted.")

    return {
        "email": email,
        "assessment": assessment,
        "authentication": authentication,
        "sender_identity": sender_identity,
        "attachments": attachments,
        "component_errors": errors,
    }


def _print_list(items, empty="None detected"):
    if not items:
        print("  -", empty)
        return
    for item in items:
        print("  -", item)


def print_email_security_report(results):
    print("\n" + "=" * 72)
    print("SENTINEL AI — EMAIL SECURITY REPORT")
    print("=" * 72)
    print("Emails processed:", len(results))

    for index, item in enumerate(results, 1):
        email = item.get("email", {})
        assessment = item.get("assessment", {})
        print("\n" + "-" * 72)
        print(f"EMAIL {index}: {email.get('subject') or '(no subject)'}")
        print("-" * 72)
        print("Sender:", email.get("sender", ""))
        print("Date:", email.get("date", ""))
        print("Extraction:", "FAILED" if email.get("extraction_error") else "SUCCESS")

        print_authentication_report(item.get("authentication", {}))
        print_sender_identity_report(item.get("sender_identity", {}))

        if not assessment.get("valid"):
            print("\nTHREAT ASSESSMENT: UNAVAILABLE")
            _print_list(assessment.get("analysis_errors", []))
            continue

        print("\nFINAL SECURITY ASSESSMENT")
        print("Risk score:", f"{assessment.get('risk_score')}/100")
        print("Risk level:", str(assessment.get("risk_level", "unknown")).upper())
        print("Analysis status:", str(assessment.get("analysis_status", "unknown")).upper())
        print("Score breakdown:")
        for key, label in (("message", "Message"), ("url", "URLs"),
                           ("email_signals", "Email identity/authentication"), ("ai", "AI")):
            part = assessment.get("score_breakdown", {}).get(key, {})
            if part:
                print(f"  {label}: {part.get('score', 0)}/{part.get('cap', 0)}")

        url_data = assessment.get("url_analysis", {})
        print("\nURL analysis:", url_data.get("urls_found", 0), "URL(s)")
        for result in url_data.get("results", []):
            print(f"  - {result.get('url')} | risk {result.get('risk_score')} | valid={result.get('valid')}")
            _print_list(result.get("reasons", []), "No URL indicators")

        links = url_data.get("html_link_analysis", [])
        if links:
            print("\nHTML link checks:")
            for link in links:
                if link.get("dangerous_scheme"):
                    status = "DANGEROUS SCHEME"
                elif link.get("domain_mismatch"):
                    status = "DOMAIN MISMATCH"
                elif not link.get("comparable"):
                    status = "NOT COMPARABLE"
                else:
                    status = "NO MISMATCH DETECTED"
                print(f"  - [{status}] {link.get('visible_text')!r} -> {link.get('destination')}")

        print("\nAttachments (metadata only; no malware scan):")
        for attachment in item.get("attachments", []):
            print(f"  - {attachment.get('filename')} | {attachment.get('mime_type')} | {attachment.get('size')} bytes")
        if not item.get("attachments"):
            print("  - None detected")

        print("\nConsolidated findings:")
        _print_list(assessment.get("reasons", []))
        print("\nRecommended action:", assessment.get("recommended_action", "Verify independently."))
        if assessment.get("analysis_warnings"):
            print("\nWarnings:")
            _print_list(assessment["analysis_warnings"])
        if assessment.get("analysis_errors"):
            print("\nAnalysis errors:")
            _print_list(assessment["analysis_errors"])

    print("\n" + "=" * 72)
    print("END OF EMAIL SECURITY REPORT")
    print("=" * 72)


def run_email_security_scan(max_emails=MAX_EMAILS, service=None, display_report=True):
    """Run a read-only Gmail scan. No scan occurs merely by importing this module."""
    if service is None:
        service = authenticate_gmail()
    emails = fetch_recent_emails(service, max_results=max_emails)
    results = []
    for email in emails:
        try:
            results.append(analyze_email(email))
        except Exception as exc:
            fallback = {
                "email": email,
                "assessment": {
                    "valid": False, "analysis_complete": False, "analysis_status": "failed",
                    "risk_score": None, "risk_level": "unavailable",
                    "analysis_errors": [_component_error("Per-email analysis", exc)],
                },
                "authentication": {}, "sender_identity": {},
                "attachments": email.get("attachments", []) if isinstance(email, dict) else [],
                "component_errors": [_component_error("Per-email analysis", exc)],
            }
            results.append(fallback)
    if display_report:
        print_email_security_report(results)
    return results


if __name__ == "__main__":
    try:
        run_email_security_scan()
    except Exception as exc:
        print("Email security scan failed:", exc)
