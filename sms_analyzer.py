"""SMS scam analysis integrated with SentinelAI's unified risk engine.

This module analyses user-supplied SMS text and optional sender metadata.
It does not read the device inbox, send messages, contact carriers, resolve
URLs, or verify sender identity with an external authority.
"""
from __future__ import annotations

import re
from typing import Any

from risk_engine import analyze_threat

SMS_PATTERNS = {
    "urgency": [
        ("sms_urgent_action", re.compile(r"\b(?:act|respond|verify|update|confirm)\s+(?:now|immediately|today)\b", re.I)),
        ("sms_short_deadline", re.compile(r"\bwithin\s+(?:\d+\s*)?(?:minutes?|hours?)\b|\bexpires?\s+(?:today|soon|in\s+\d+\s+hours?)\b", re.I)),
    ],
    "threats": [
        ("sms_account_or_service_threat", re.compile(r"\b(?:account|sim|mobile\s+number|electricity|power|fastag|parcel)\b.{0,55}\b(?:blocked|suspended|suspension|deactivated|deactivation|disconnected|disconnection|terminated|held|blacklisted)\b", re.I)),
        ("sms_penalty_or_legal_threat", re.compile(r"\b(?:fine|penalty|legal\s+action|police|arrest)\b.{0,45}\b(?:pay|due|warrant|immediately|today)\b", re.I)),
    ],
    "credential_requests": [
        ("sms_otp_disclosure_request", re.compile(r"\b(?:share|send|tell|reply\s+with|provide|forward|submit)\s+(?:us\s+)?(?:your\s+)?(?:the\s+)?(?:otp|one[- ]time\s+password)\b|\b(?:otp|one[- ]time\s+password)\b.{0,35}\b(?:share|send|tell|reply|provide|submit)\b", re.I)),
        ("sms_upi_or_card_secret_request", re.compile(r"\b(?:enter|share|send|provide|tell|confirm)\s+(?:your\s+)?(?:upi\s+pin|atm\s+pin|card\s+pin|cvv|cvc|netbanking\s+password|bank\s+password)\b", re.I)),
        ("sms_remote_access_or_apk_request", re.compile(r"\b(?:install|download)\s+(?:this\s+)?(?:apk|application|app)\b|\b(?:screen\s*share|remote\s+access|anydesk|teamviewer)\b", re.I)),
    ],
    "financial_lures": [
        ("sms_fake_reward_or_cashback", re.compile(r"\b(?:claim|receive|unlock)\b.{0,35}\b(?:cashback|reward|prize|voucher|bonus|gift)\b|\b(?:won|winner)\b.{0,35}\b(?:cash|prize|reward|gift)\b", re.I)),
        ("sms_refund_or_payment_bait", re.compile(r"\b(?:refund|subsidy|payment|kyc)\b.{0,45}\b(?:pending|failed|held|expired|update|verify|claim)\b", re.I)),
        ("sms_job_or_investment_lure", re.compile(r"\b(?:guaranteed\s+returns?|double\s+your\s+money|work\s+from\s+home|daily\s+income)\b", re.I)),
    ],
}

_PHONE_RE = re.compile(r"^\+?[0-9][0-9 .()/-]{4,19}$")
_ALPHA_HEADER_RE = re.compile(r"^(?:[A-Z0-9]{6}|[A-Z]{2}-[A-Z0-9]{6})$")


def classify_sender(sender: str | None) -> dict[str, Any]:
    """Describe the supplied sender identifier without asserting authenticity."""
    value = str(sender or "").strip()
    if not value:
        kind = "not_provided"
    elif _PHONE_RE.fullmatch(value):
        digits = re.sub(r"\D", "", value)
        kind = "phone_number_format" if 7 <= len(digits) <= 15 else "unclassified"
    elif _ALPHA_HEADER_RE.fullmatch(value.upper()):
        kind = "alphanumeric_sender_header_format"
    else:
        kind = "unclassified"
    return {
        "value": value,
        "format_classification": kind,
        "authenticity": "not_verified",
        "note": "Sender text/number format is descriptive only; it does not prove who sent the SMS.",
    }


def detect_sms_indicators(message: str) -> dict[str, list[str]]:
    findings = {category: [] for category in ("urgency", "threats", "credential_requests", "financial_lures")}
    for category, patterns in SMS_PATTERNS.items():
        for label, pattern in patterns:
            matches = list(pattern.finditer(message))
            if not matches:
                continue
            if label == "sms_otp_disclosure_request":
                # Safety advisories such as “never share your OTP” are not
                # treated as requests to disclose it. Check the local phrase
                # immediately before each matched disclosure phrase.
                actionable = False
                for match in matches:
                    prefix = message[max(0, match.start() - 36):match.start()]
                    if re.search(r"\b(?:never|don't|do not|dont)\s+(?:ever\s+)?$", prefix, re.I):
                        continue
                    actionable = True
                    break
                if not actionable:
                    continue
            findings[category].append(label)
    return findings


def analyze_sms(message: str, sender: str | None = None, received_at: str | None = None) -> dict[str, Any]:
    """Run SMS-specific checks and the shared SentinelAI scoring pipeline."""
    if not isinstance(message, str) or not message.strip():
        return {
            "valid": False, "channel": "sms", "analysis_complete": False,
            "analysis_status": "failed", "error": "SMS text cannot be empty",
            "analysis_errors": ["SMS text cannot be empty"],
        }

    sms_findings = detect_sms_indicators(message)
    assessment = analyze_threat(message, additional_findings=sms_findings)
    sender_info = classify_sender(sender)
    assessment["channel"] = "sms"
    assessment["sms_analysis"] = {
        "specific_indicators": sms_findings,
        "sender": sender_info,
        "received_at": str(received_at).strip() if received_at else None,
        "sender_identity_verification": "not_performed",
        "inbox_access": "not_used; message was supplied manually",
        "limitations": [
            "Sender IDs and phone numbers are not authenticated by this offline analysis.",
            "Carrier, SIM-swap, number-reputation, and SMS originator verification are not performed.",
            "URLs are analysed by SentinelAI's offline URL heuristics; redirects and live destinations are not fetched.",
            "A clean result does not prove that an SMS is legitimate.",
        ],
    }
    return assessment
