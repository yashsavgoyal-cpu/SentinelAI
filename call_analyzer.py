"""Offline analysis of user-supplied call transcripts/notes.

Does not intercept calls, record audio, query telecom networks, or authenticate
caller IDs. Analysis is heuristic and should be treated as a triage aid.
"""
from __future__ import annotations

import re
from typing import Any
from risk_engine import analyze_threat

CALL_PATTERNS = {
    "urgency": [
        ("call_immediate_action", re.compile(r"\b(?:right now|immediately|within\s+\d+\s+(?:minutes?|hours?)|do it now)\b", re.I)),
    ],
    "threats": [
        ("call_digital_arrest_or_police_threat", re.compile(r"\b(?:digital\s+arrest|you are under arrest|police case|warrant|cbi|ed|customs)\b", re.I)),
        ("call_account_or_sim_block_threat", re.compile(r"\b(?:your\s+)?(?:bank\s+)?(?:account|sim|number)\b.{0,60}\b(?:blocked|suspended|freeze|deactivated)\b", re.I)),
        ("call_courier_or_parcel_threat", re.compile(r"\b(?:parcel|courier|package)\b.{0,60}\b(?:illegal|drugs|customs|seized|held)\b", re.I)),
    ],
    "credential_requests": [
        ("call_otp_or_pin_request", re.compile(r"\b(?:tell|share|read out|provide|send|confirm)\s+(?:me\s+)?(?:your\s+)?(?:otp|one[- ]time password|upi pin|atm pin|cvv|card pin|password)\b|\b(?:otp|upi pin|atm pin|cvv)\b.{0,45}\b(?:tell|share|read out|provide|send)\b", re.I)),
        ("call_remote_access_or_screen_share", re.compile(r"\b(?:install|download)\b.{0,35}\b(?:anydesk|teamviewer|remote access app|apk)\b|\b(?:screen share|remote access|allow remote control)\b", re.I)),
    ],
    "financial_lures": [
        ("call_transfer_or_collect_request", re.compile(r"\b(?:transfer|send|deposit|pay)\b.{0,45}\b(?:money|funds|fee|security deposit|verification amount)\b|\b(?:verification|refund|release)\b.{0,45}\b(?:payment|fee|transfer)\b", re.I)),
        ("call_fake_refund_or_reward", re.compile(r"\b(?:refund|cashback|reward|prize)\b.{0,45}\b(?:claim|unlock|receive)\b", re.I)),
        ("call_investment_or_job_lure", re.compile(r"\b(?:guaranteed returns?|double your money|easy daily income|pay to get a job)\b", re.I)),
    ],
}

_PHONE_RE = re.compile(r"^\+?[0-9][0-9 .()/-]{4,19}$")

def classify_caller(caller: str | None) -> dict[str, Any]:
    """Classify supplied caller-ID syntax only; never infer trust."""
    value = str(caller or "").strip()
    digits = re.sub(r"\D", "", value)
    if not value:
        kind = "not_provided"
    elif _PHONE_RE.fullmatch(value) and 7 <= len(digits) <= 15:
        kind = "phone_number_format"
    else:
        kind = "unclassified"
    return {
        "value": value,
        "format_classification": kind,
        "authenticity": "not_verified",
        "note": "Caller ID can be spoofed; formatting is not identity verification.",
    }

def detect_call_indicators(transcript: str) -> dict[str, list[str]]:
    findings = {category: [] for category in ("urgency", "threats", "credential_requests", "financial_lures")}
    for category, patterns in CALL_PATTERNS.items():
        for label, pattern in patterns:
            if pattern.search(transcript):
                findings[category].append(label)
    return findings

def analyze_call(transcript: str, caller: str | None = None, call_time: str | None = None) -> dict[str, Any]:
    """Assess a manually supplied transcript or notes through shared risk scoring."""
    if not isinstance(transcript, str) or not transcript.strip():
        return {
            "valid": False, "channel": "call", "analysis_complete": False,
            "analysis_status": "failed", "error": "Call transcript/notes cannot be empty",
            "analysis_errors": ["Call transcript/notes cannot be empty"],
        }
    findings = detect_call_indicators(transcript)
    assessment = analyze_threat(transcript, additional_findings=findings)
    assessment["channel"] = "call"
    assessment["call_analysis"] = {
        "specific_indicators": findings,
        "caller": classify_caller(caller),
        "call_time": str(call_time).strip() if call_time else None,
        "caller_identity_verification": "not_performed",
        "audio_recording_or_call_interception": "not_used; transcript/notes supplied manually",
        "limitations": [
            "No live-call interception, recording, speech-to-text, or device call-log access is performed.",
            "Caller ID may be spoofed; number reputation and telecom-origin verification are not performed.",
            "Heuristic transcript analysis can miss scams or flag legitimate conversations.",
            "A clean result does not establish that the caller is legitimate.",
        ],
    }
    return assessment
