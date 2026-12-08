"""SentinelAI unified scoring engine.

Score allocation (100 maximum): message rules 45, URLs 40, email signals 10,
local AI 5. All analysis is heuristic; no URL is fetched or opened.
"""

from __future__ import annotations

import html
import re
from urllib.parse import urlsplit

from ai_analyzer import analyze_message
from url_analyzer import analyze_url, extract_domain

VERSION = "3.0"
MESSAGE_SCORE_CAP = 45
URL_SCORE_CAP = 40
EMAIL_SCORE_CAP = 10
AI_SCORE_CAP = 5

MESSAGE_WEIGHTS = {
    "urgency": 4,
    "threats": 13,
    "credential_requests": 17,
    "financial_lures": 11,
}

AI_WEIGHTS = {"low": 1, "medium": 2, "high": 4, "critical": 5}

EXTRA_PATTERNS = {
    "urgency": [
        "act immediately", "respond immediately", "final warning", "last chance",
        "immediate action required", "within minutes", "limited time",
        "urgent action required", "act now", "verify today", "expires today",
    ],
    "threats": [
        "account will be suspended", "account has been suspended",
        "account will be blocked", "account has been blocked",
        "account will be deactivated", "account will be closed",
        "access will be restricted", "failure to comply", "service will be terminated",
        "your account is at risk", "legal action will be taken", "account will be locked",
    ],
    "credential_requests": [
        "confirm your password", "update your password", "validate your password",
        "enter your otp", "share your otp", "provide your otp", "send your otp",
        "enter your pin", "share your pin", "verify your bank details",
        "confirm your bank details", "enter your card details", "share your card details",
        "verify your account details", "submit your login details", "enter your credentials",
    ],
    "financial_lures": [
        "claim cashback", "cashback reward", "cashback offer", "claim reward",
        "claim bonus", "you are a winner", "you have been selected", "prize money",
        "free voucher", "receive free money", "claim refund", "refund is waiting",
        "your reward is ready", "claim your prize", "you have won",
    ],
}

# Matches explicit URLs, www hosts, and bare DNS names without matching email domains.
_URL_PATTERN = re.compile(
    r"(?<![\w@])(?:https?://|www\.)[^\s<>\"']+"
    r"|(?<![\w@])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?::\d+)?(?:/[^\s<>\"']*)?",
    re.IGNORECASE,
)
_MARKDOWN_LINK_PATTERN = re.compile(r"\[[^\]]*\]\((https?://[^)\s]+)\)", re.IGNORECASE)


def classify_risk(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 40:
        return "high"
    if score >= 20:
        return "medium"
    return "low"


def _clean_url(value: str) -> str:
    return value.strip().rstrip(".,!?;:)]}\"'")


def extract_urls(message) -> list[str]:
    if message is None:
        return []
    text = html.unescape(str(message))
    markdown_urls = _MARKDOWN_LINK_PATTERN.findall(text)
    text = _MARKDOWN_LINK_PATTERN.sub(" ", text)
    found = markdown_urls + _URL_PATTERN.findall(text)
    result, seen = [], set()
    for item in found:
        cleaned = _clean_url(item)
        key = cleaned.casefold()
        if cleaned and key not in seen:
            seen.add(key)
            result.append(cleaned)
    return result


def collect_urls(message, additional_urls=None) -> list[str]:
    candidates = list(extract_urls(message))
    if isinstance(additional_urls, str):
        additional_urls = [additional_urls]
    if isinstance(additional_urls, (list, tuple, set)):
        for candidate in additional_urls:
            if not isinstance(candidate, str):
                continue
            # A value passed by the MIME extractor may be a complete URL or
            # a text field containing one; use the same extraction path.
            extracted = extract_urls(candidate)
            if not extracted and extract_domain(candidate):
                extracted = [candidate.strip()]
            candidates.extend(extracted)
    unique, seen = [], set()
    for candidate in candidates:
        cleaned = _clean_url(candidate)
        key = cleaned.casefold()
        if cleaned and key not in seen:
            seen.add(key)
            unique.append(cleaned)
    return unique


def _normalize_message_text(value: str) -> str:
    value = html.unescape(str(value)).casefold()
    value = re.sub(r"[^a-z0-9]+", " ", value)
    return " " + " ".join(value.split()) + " "


def collect_message_findings(message):
    categories = tuple(MESSAGE_WEIGHTS)
    findings = {category: [] for category in categories}
    message_result = {}
    errors = []

    try:
        message_result = analyze_message(str(message or ""))
        if not isinstance(message_result, dict):
            raise TypeError("Message analyzer returned a non-object result")
        if message_result.get("valid") is False:
            raise ValueError(message_result.get("error", "Message analyzer rejected input"))
        if "rule_based_findings" not in message_result:
            raise ValueError("Message analyzer omitted rule_based_findings")
        existing = message_result["rule_based_findings"]
        if not isinstance(existing, dict):
            raise TypeError("Message analyzer returned malformed rule findings")
        for category in categories:
            values = existing.get(category, [])
            if values is None:
                continue
            if not isinstance(values, list) or not all(isinstance(x, str) for x in values):
                raise TypeError(f"Invalid rule findings for category: {category}")
            findings[category].extend(values)
    except Exception as exc:
        message_result = {}
        errors.append(f"Message analysis failed: {exc}")

    normalized = _normalize_message_text(message or "")
    for category, phrases in EXTRA_PATTERNS.items():
        for phrase in phrases:
            normalized_phrase = _normalize_message_text(phrase)
            if normalized_phrase.strip() and normalized_phrase in normalized:
                findings[category].append(phrase)

    for category in findings:
        deduped, seen = [], set()
        for finding in findings[category]:
            key = finding.casefold().strip()
            if key and key not in seen:
                seen.add(key)
                deduped.append(finding)
        findings[category] = deduped
    return findings, message_result, errors


def score_message(findings) -> dict:
    score, evidence = 0, []
    for category, weight in MESSAGE_WEIGHTS.items():
        matches = findings.get(category, [])
        if matches:
            score += weight
            evidence.append({
                "source": "message_rules", "category": category,
                "evidence": matches, "points": weight,
            })
    return {"score": min(score, MESSAGE_SCORE_CAP), "score_cap": MESSAGE_SCORE_CAP,
            "findings": findings, "evidence": evidence}


def deduplicate_reasons(reasons) -> list[str]:
    unique, seen = [], set()
    for reason in reasons:
        text = str(reason).strip()
        key = re.sub(r"[^a-z0-9]+", " ", text.casefold()).strip()
        if text and key not in seen:
            seen.add(key)
            unique.append(text)
    return unique


def score_url(url: str, link_mismatch: bool = False) -> dict:
    try:
        result = analyze_url(url)
        if not isinstance(result, dict):
            raise TypeError("URL analyzer returned a non-object result")
        if result.get("valid") is not True:
            return {
                "url": url, "analysis": result, "risk_score": 0, "reasons": [],
                "valid": False,
                "analysis_error": result.get("message", "URL validation failed"),
                "visible_destination_mismatch": bool(link_mismatch),
            }
        assessment = result.get("risk_assessment")
        if not isinstance(assessment, dict) or "score" not in assessment:
            raise ValueError("URL analyzer omitted its risk assessment")
        native_score = assessment["score"]
        if isinstance(native_score, bool) or not isinstance(native_score, (int, float)):
            raise TypeError("URL analyzer returned a non-numeric risk score")
        score = max(0, min(int(native_score), 100))
        reasons = assessment.get("reasons", [])
        if not isinstance(reasons, list) or not all(isinstance(x, str) for x in reasons):
            raise TypeError("URL analyzer returned malformed reasons")
        reasons = list(reasons)
        if link_mismatch:
            score += 15
            reasons.append("Visible URL text points to a different registered domain than the link destination")
        return {
            "url": url, "analysis": result, "risk_score": min(score, URL_SCORE_CAP),
            "reasons": deduplicate_reasons(reasons), "valid": True,
            "analysis_error": None,
            "visible_destination_mismatch": bool(link_mismatch),
        }
    except Exception as exc:
        return {
            "url": url, "analysis": None, "risk_score": 0, "reasons": [],
            "valid": False, "analysis_error": str(exc),
            "visible_destination_mismatch": bool(link_mismatch),
        }


def analyze_html_links(html_links) -> list[dict]:
    """Compare URL-like anchor text with href; never fetch or open destinations."""
    results = []
    if not isinstance(html_links, list):
        return results
    for link in html_links:
        if not isinstance(link, dict):
            continue
        visible_text = str(link.get("text", "")).strip()
        href = str(link.get("href", "")).strip()
        if not href:
            continue
        try:
            scheme = urlsplit(href).scheme.casefold()
        except ValueError:
            scheme = "invalid"
        dangerous_scheme = scheme in {"javascript", "data", "vbscript"}
        visible_domain = extract_domain(visible_text) if visible_text else None
        destination_domain = extract_domain(href)
        comparable = bool(visible_domain and destination_domain)
        mismatch = False
        if comparable:
            visible_result = analyze_url(visible_text)
            destination_result = analyze_url(href)
            visible_registered = visible_result.get("registered_domain") if visible_result.get("valid") else visible_domain
            destination_registered = destination_result.get("registered_domain") if destination_result.get("valid") else destination_domain
            mismatch = bool(visible_registered and destination_registered and
                            visible_registered.casefold() != destination_registered.casefold())
        results.append({
            "visible_text": visible_text,
            "destination": href,
            "visible_domain": visible_domain,
            "destination_domain": destination_domain,
            "comparable": comparable,
            "domain_mismatch": mismatch,
            "dangerous_scheme": dangerous_scheme,
            "scheme": scheme or "relative",
            "finding": (
                "Dangerous link scheme detected" if dangerous_scheme else
                "Visible URL text and destination use different registered domains" if mismatch else
                "No mismatch detected" if comparable else
                "Visible text is not a URL, so domain comparison was not possible"
            ),
        })
    return results


def score_email_signals(email_signals) -> dict:
    """Score sender/authentication indicators conservatively (maximum 10)."""
    if not isinstance(email_signals, dict):
        email_signals = {}
    authentication = email_signals.get("authentication", {})
    sender = email_signals.get("sender_identity", {})
    if not isinstance(authentication, dict):
        authentication = {}
    if not isinstance(sender, dict):
        sender = {}

    score, evidence = 0, []
    sender_points = {"high": 4, "medium": 2, "low": 1}
    sender_findings = sender.get("findings", [])
    if isinstance(sender_findings, list):
        for finding in sender_findings:
            if not isinstance(finding, dict):
                continue
            severity = str(finding.get("severity", "")).casefold()
            points = sender_points.get(severity, 0)
            if points:
                evidence.append({
                    "source": "sender_identity", "category": finding.get("category", "unknown"),
                    "evidence": finding.get("message", "Sender identity indicator"),
                    "points": points,
                })
                score += points
    sender_score = min(score, 6)

    auth_score = 0
    summary = authentication.get("summary", {})
    if isinstance(summary, dict):
        auth_points = {"dmarc": 2, "spf": 1, "dkim": 1}
        for method, points in auth_points.items():
            status = str(summary.get(method, "unavailable")).casefold()
            if status == "fail":
                auth_score += points
                evidence.append({
                    "source": "authentication_header", "category": method,
                    "evidence": f"Parsed {method.upper()} result is FAIL (header provenance unverified)",
                    "points": points,
                })
            elif status == "mixed":
                auth_score += 1
                evidence.append({
                    "source": "authentication_header", "category": method,
                    "evidence": f"Conflicting {method.upper()} results were observed",
                    "points": 1,
                })
    auth_score = min(auth_score, 4)
    total = min(sender_score + auth_score, EMAIL_SCORE_CAP)
    return {
        "score": total, "score_cap": EMAIL_SCORE_CAP,
        "sender_identity_score": sender_score,
        "authentication_score": auth_score,
        "evidence": evidence,
        "limitations": [
            "Authentication results are parsed from message headers; provenance is unverified.",
            "Sender-domain heuristics can flag legitimate mailing platforms or delegated senders.",
            "A passing authentication result does not prove message safety.",
        ],
    }


def score_ai(message_result) -> dict:
    if not isinstance(message_result, dict):
        return {"available": False, "score_contribution": 0, "details": None,
                "status": "AI result malformed", "error": "Message analyzer result is not an object"}
    ai_result = message_result.get("ai_analysis", {})
    if not isinstance(ai_result, dict) or ai_result.get("success") is not True:
        error = ai_result.get("error", "AI unavailable") if isinstance(ai_result, dict) else "AI result malformed"
        return {"available": False, "score_contribution": 0, "details": None,
                "status": "AI unavailable; deterministic analysis continued", "error": str(error)}
    details = ai_result.get("analysis")
    if not isinstance(details, dict):
        return {"available": False, "score_contribution": 0, "details": None,
                "status": "AI response invalid", "error": "AI analysis field is missing or malformed"}
    suspicious = details.get("is_suspicious")
    level = details.get("risk_level")
    if not isinstance(suspicious, bool):
        return {"available": False, "score_contribution": 0, "details": details,
                "status": "AI response invalid", "error": "is_suspicious must be Boolean"}
    if not isinstance(level, str) or level.casefold() not in AI_WEIGHTS:
        return {"available": False, "score_contribution": 0, "details": details,
                "status": "AI response invalid", "error": "AI risk_level is unsupported"}
    normalized_level = level.casefold()
    if (not suspicious and normalized_level != "low") or (suspicious and normalized_level == "low"):
        return {"available": False, "score_contribution": 0, "details": details,
                "status": "AI response invalid", "error": "AI classification and risk_level contradict each other"}
    contribution = AI_WEIGHTS[normalized_level] if suspicious else 0
    return {"available": True, "score_contribution": min(contribution, AI_SCORE_CAP),
            "details": details, "status": "AI analysis completed", "error": None}


def analyze_threat(message, additional_urls=None, html_links=None, email_signals=None) -> dict:
    if not isinstance(message, str) or not message.strip():
        return {"valid": False, "analysis_complete": False, "analysis_status": "failed",
                "error": "Message cannot be empty", "analysis_errors": ["Message cannot be empty"]}

    findings, message_result, message_errors = collect_message_findings(message)
    message_analysis = score_message(findings)

    urls = collect_urls(message, additional_urls)
    link_analysis = analyze_html_links(html_links or [])
    mismatched_destinations = {
        _clean_url(item["destination"]).casefold()
        for item in link_analysis if item.get("domain_mismatch")
    }
    url_results = [
        score_url(url, link_mismatch=(_clean_url(url).casefold() in mismatched_destinations))
        for url in urls
    ]
    # Dangerous non-HTTP schemes are scored as link evidence without fetching them.
    dangerous_links = [item for item in link_analysis if item.get("dangerous_scheme")]
    for item in dangerous_links:
        url_results.append({
            "url": item["destination"], "analysis": None,
            "risk_score": min(15, URL_SCORE_CAP),
            "reasons": ["Dangerous link scheme detected: " + item.get("scheme", "unknown")],
            "valid": False, "analysis_error": None,
            "visible_destination_mismatch": False,
        })

    url_score = min(sum(item["risk_score"] for item in url_results), URL_SCORE_CAP)
    email_analysis = score_email_signals(email_signals)
    ai_analysis = score_ai(message_result)

    final_score = min(
        message_analysis["score"] + url_score + email_analysis["score"] +
        ai_analysis["score_contribution"], 100
    )
    risk_level = classify_risk(final_score)

    reasons = []
    for category, matches in findings.items():
        reasons.extend(f"{category}: {match}" for match in matches)
    for item in url_results:
        reasons.extend(item.get("reasons", []))
    for item in email_analysis["evidence"]:
        reasons.append(str(item["evidence"]))
    if ai_analysis.get("available") and ai_analysis["details"].get("is_suspicious"):
        reasons.append("Local AI identified suspicious characteristics")
    reasons = deduplicate_reasons(reasons)

    analysis_errors = list(message_errors)
    url_errors = [
        f"URL analysis failed for {item['url']}: {item['analysis_error']}"
        for item in url_results if item.get("analysis_error")
    ]
    analysis_errors.extend(url_errors)
    warnings = []
    if not ai_analysis["available"]:
        warnings.append("AI analysis unavailable or invalid: " + str(ai_analysis.get("error", "unknown reason")))

    core_complete = not message_errors and not url_errors
    if core_complete and not warnings:
        status = "complete"
    elif core_complete:
        status = "complete_with_warnings"
    else:
        status = "partial"

    if risk_level in {"critical", "high"}:
        action = ("Do not click links or provide credentials. Verify the request using the "
                  "organisation's official website, app, or independently sourced contact details.")
    elif risk_level == "medium":
        action = "Proceed cautiously. Independently verify the sender and request before sharing information or paying."
    else:
        action = "No strong indicators were detected by the enabled checks. Remain cautious with unexpected requests."
    if not core_complete:
        action += " Some analysis components failed; treat this score as incomplete."

    return {
        "valid": True,
        "analysis_complete": core_complete,
        "analysis_status": status,
        "engine_version": VERSION,
        "risk_score": final_score,
        "risk_level": risk_level,
        "score_breakdown": {
            "message": {"score": message_analysis["score"], "cap": MESSAGE_SCORE_CAP},
            "url": {"score": url_score, "cap": URL_SCORE_CAP},
            "email_signals": {"score": email_analysis["score"], "cap": EMAIL_SCORE_CAP},
            "ai": {"score": ai_analysis["score_contribution"], "cap": AI_SCORE_CAP},
        },
        "message_analysis": message_analysis,
        "url_analysis": {
            "urls_found": len(urls) + len(dangerous_links),
            "results": url_results,
            "score": url_score,
            "score_cap": URL_SCORE_CAP,
            "html_link_analysis": link_analysis,
        },
        "email_analysis": email_analysis,
        "ai_analysis": ai_analysis,
        "reasons": reasons,
        "recommended_action": action,
        "analysis_errors": analysis_errors,
        "analysis_warnings": warnings,
    }


def print_report(result: dict) -> None:
    print("\n" + "=" * 68)
    print("SENTINEL AI — UNIFIED SECURITY ASSESSMENT")
    print("=" * 68)
    if not result.get("valid"):
        print("Analysis failed:", result.get("error", "Unknown error"))
        return
    print(f"\nRisk score: {result['risk_score']}/100 ({result['risk_level'].upper()})")
    print("Analysis status:", result.get("analysis_status", "unknown").replace("_", " ").upper())
    print("\nScore breakdown:")
    for key, label in (("message", "Message rules"), ("url", "URL analysis"),
                       ("email_signals", "Email identity/authentication"), ("ai", "Local AI")):
        item = result["score_breakdown"][key]
        print(f"  {label}: {item['score']}/{item['cap']}")
    print("\nURLs analysed:", result["url_analysis"]["urls_found"])
    for item in result["url_analysis"]["results"]:
        print(f"  - {item['url']} | score {item['risk_score']} | valid={item['valid']}")
        for reason in item.get("reasons", []):
            print("      ", reason)
    print("\nRisk indicators:")
    for reason in result.get("reasons", []) or ["None detected"]:
        print("  -", reason)
    print("\nRecommended action:", result["recommended_action"])
    for warning in result.get("analysis_warnings", []):
        print("WARNING:", warning)
    for error in result.get("analysis_errors", []):
        print("ERROR:", error)
    print("\n" + "=" * 68)


if __name__ == "__main__":
    message = input("Enter a message to analyse:\n> ")
    print_report(analyze_threat(message))
