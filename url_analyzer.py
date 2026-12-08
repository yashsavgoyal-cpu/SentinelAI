"""Offline URL and domain heuristic analysis for SentinelAI.

This module never opens URLs or performs DNS, HTTP, TLS, or reputation lookups.
A zero score means no configured heuristic matched; it is not a safety verdict.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from difflib import SequenceMatcher
from urllib.parse import urlsplit

import tldextract


VERSION = "3.0"

TRUSTED_DOMAINS = [
    "google.com", "paypal.com", "amazon.com", "microsoft.com", "apple.com",
    "facebook.com", "instagram.com", "linkedin.com", "netflix.com",
    "adobe.com", "dropbox.com", "spotify.com", "github.com",
    "steamcommunity.com", "tryhackme.com", "fcbarcelona.com",
    "icicibank.com", "hdfcbank.com", "sbi.co.in", "axisbank.com",
    "airtel.in", "jio.com",
]

HOMOGLYPH_MAP = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
    "х": "x", "у": "y", "і": "i", "ј": "j", "ӏ": "l",
}

DIGIT_SUBSTITUTIONS = {"0": "o", "1": "l", "3": "e", "5": "s", "8": "b"}

# Use the packaged PSL snapshot only. No network refresh is performed.
EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


def extract_domain(url: str | None) -> str | None:
    """Return a validated hostname from an HTTP(S) URL or bare hostname."""
    if not isinstance(url, str) or not url.strip():
        return None

    candidate = url.strip()
    if any(ch.isspace() for ch in candidate):
        return None

    if candidate.startswith("//"):
        candidate = "https:" + candidate
    elif not re.match(r"^[a-z][a-z0-9+.-]*://", candidate, re.IGNORECASE):
        candidate = "https://" + candidate

    try:
        parsed = urlsplit(candidate)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return None
        # Accessing .port validates malformed/out-of-range explicit ports.
        _ = parsed.port
        host = parsed.hostname.rstrip(".").lower()
        if not host or len(host) > 253:
            return None

        try:
            ipaddress.ip_address(host)
            return host
        except ValueError:
            pass

        ascii_host = host.encode("idna").decode("ascii").lower()
        labels = ascii_host.split(".")
        if len(labels) < 2:
            return None
        if any(
            not label or len(label) > 63
            or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
            for label in labels
        ):
            return None
        return host
    except (ValueError, UnicodeError):
        return None


def extract_registered_domain(domain: str | None) -> str | None:
    if not domain:
        return None
    try:
        return str(ipaddress.ip_address(domain))
    except ValueError:
        pass

    extracted = EXTRACTOR(domain)
    if extracted.domain and extracted.suffix:
        return f"{extracted.domain}.{extracted.suffix}".lower()

    # Reserved test suffixes (for example .example) are still useful for
    # controlled fixtures. Treat the last two labels as the test registrable.
    labels = domain.lower().split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else None


def detect_unicode_characters(domain: str) -> list[dict]:
    return [
        {"character": char, "unicode_name": unicodedata.name(char, "UNKNOWN")}
        for char in domain if ord(char) > 127
    ]


def normalize_homoglyphs(domain: str) -> str:
    return "".join(HOMOGLYPH_MAP.get(char, char) for char in domain)


def calculate_similarity(domain1: str, domain2: str) -> float:
    return round(SequenceMatcher(None, domain1, domain2).ratio() * 100, 2)


def detect_digit_substitution(domain: str | None) -> list[dict]:
    if not domain:
        return []
    label = domain.split(".")[0]
    findings = []
    for digit, replacement in DIGIT_SUBSTITUTIONS.items():
        if digit not in label:
            continue
        normalized = label.replace(digit, replacement)
        for trusted in TRUSTED_DOMAINS:
            trusted_label = trusted.split(".")[0]
            similarity = calculate_similarity(normalized, trusted_label)
            if similarity >= 80 and label != trusted_label:
                findings.append({
                    "digit": digit,
                    "possible_replacement": replacement,
                    "possible_impersonation": trusted,
                    "similarity": similarity,
                })
    return findings


def detect_brand_impersonation(domain: str | None) -> dict:
    if not domain:
        return {"suspicious": False, "possible_impersonation": None, "similarity": 0}
    label = domain.split(".")[0]
    best_match, best_score = None, 0.0
    for trusted in TRUSTED_DOMAINS:
        trusted_label = trusted.split(".")[0]
        score = calculate_similarity(label, trusted_label)
        if score > best_score:
            best_match, best_score = trusted, score
    suspicious = 80 <= best_score < 100
    return {
        "suspicious": suspicious,
        "possible_impersonation": best_match if suspicious else None,
        "similarity": best_score,
    }


def detect_subdomain_impersonation(domain: str | None, registered_domain: str | None) -> dict:
    if not domain or not registered_domain or domain == registered_domain:
        return {"suspicious": False, "possible_impersonation": None}
    suffix = "." + registered_domain
    subdomain = domain[:-len(suffix)] if domain.endswith(suffix) else ""
    labels = subdomain.split(".") if subdomain else []
    for trusted in TRUSTED_DOMAINS:
        brand = trusted.split(".")[0]
        if brand in labels:
            return {"suspicious": True, "possible_impersonation": trusted}
    return {"suspicious": False, "possible_impersonation": None}


def detect_ip_address(domain: str | None) -> bool:
    try:
        ipaddress.ip_address(domain or "")
        return True
    except ValueError:
        return False


def calculate_risk(unicode_chars, digit_warning, brand_check, subdomain_check, is_ip) -> dict:
    score, reasons = 0, []
    if unicode_chars:
        score += 25
        reasons.append("Unicode characters detected in hostname")
    if digit_warning:
        score += 15
        reasons.append("Digit substitution may imitate a trusted brand")
    if brand_check.get("suspicious"):
        score += 35
        reasons.append("Possible brand lookalike domain")
    if subdomain_check.get("suspicious"):
        score += 40
        reasons.append("Trusted brand name used in a deceptive subdomain")
    if is_ip:
        score += 20
        reasons.append("URL uses an IP address instead of a domain name")
    score = min(score, 100)
    level = "High" if score >= 70 else "Medium" if score >= 35 else "Low"
    return {"score": score, "level": level, "reasons": reasons}


def analyze_url(url: str) -> dict:
    domain = extract_domain(url)
    if not domain:
        return {"valid": False, "message": "Invalid or unsupported HTTP(S) URL"}

    is_ip = detect_ip_address(domain)
    registered_domain = extract_registered_domain(domain)
    if not registered_domain:
        return {"valid": False, "message": "Unable to determine registered domain"}

    unicode_chars = detect_unicode_characters(domain)
    normalized_domain = normalize_homoglyphs(domain)
    normalized_registered = normalize_homoglyphs(registered_domain)
    digit_warning = [] if is_ip else detect_digit_substitution(registered_domain)
    brand_check = detect_brand_impersonation(normalized_registered)

    # A Unicode hostname that normalizes exactly to a curated brand domain
    # is a strong lookalike indicator.
    if unicode_chars and normalized_registered in TRUSTED_DOMAINS:
        brand_check = {
            "suspicious": True,
            "possible_impersonation": normalized_registered,
            "similarity": 100,
        }

    subdomain_check = detect_subdomain_impersonation(
        normalized_domain, normalized_registered
    )
    risk = calculate_risk(
        unicode_chars, digit_warning, brand_check, subdomain_check, is_ip
    )

    return {
        "valid": True,
        "original_domain": domain,
        "registered_domain": registered_domain,
        "normalized_domain": normalized_domain,
        "unicode_characters": unicode_chars,
        "digit_substitution": digit_warning,
        "brand_impersonation": brand_check,
        "subdomain_impersonation": subdomain_check,
        "ip_address": is_ip,
        "risk_assessment": risk,
    }
