"""Heuristic sender/display-name/reply-path consistency checks."""

from email.utils import getaddresses
import re
import tldextract

EXTRACT = tldextract.TLDExtract(suffix_list_urls=())
BRAND_DOMAINS = {
    "google": {"google.com"}, "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com"}, "amazon": {"amazon.com"},
    "apple": {"apple.com"}, "facebook": {"facebook.com"},
    "instagram": {"instagram.com"}, "linkedin": {"linkedin.com"},
    "tryhackme": {"tryhackme.com"}, "fc barcelona": {"fcbarcelona.cat", "fcbarcelona.com"},
}


def normalize_headers(headers):
    normalized = {}
    if not isinstance(headers, dict):
        return normalized
    for name, values in headers.items():
        key = str(name).strip().casefold()
        if isinstance(values, str):
            values = [values]
        if isinstance(values, (list, tuple)):
            normalized.setdefault(key, []).extend(str(value).strip() for value in values if value is not None)
    return normalized


def parse_mailboxes(values):
    parsed = []
    for display_name, address in getaddresses(values or []):
        address = address.strip()
        if not address:
            continue
        local_part, separator, domain = address.rpartition("@")
        valid = bool(separator and local_part and domain)
        ascii_domain = None
        if valid:
            try:
                ascii_domain = domain.rstrip(".").encode("idna").decode("ascii").casefold()
            except UnicodeError:
                valid = False
        parsed.append({
            "display_name": display_name.strip(), "address": address,
            "domain": ascii_domain, "valid_format": valid,
        })
    return parsed


def organizational_domain(domain):
    if not domain:
        return None
    extracted = EXTRACT(domain)
    if extracted.domain and extracted.suffix:
        return f"{extracted.domain}.{extracted.suffix}".casefold()
    return domain.casefold()


def detect_brand_claim(display_name):
    normalized = re.sub(r"[^a-z0-9]+", " ", str(display_name).casefold())
    padded = f" { ' '.join(normalized.split()) } "
    for brand in sorted(BRAND_DOMAINS, key=len, reverse=True):
        if f" {brand} " in padded:
            return brand
    return None


def _add(findings, category, severity, message, evidence):
    findings.append({"category": category, "severity": severity, "message": message, "evidence": evidence})


def analyze_sender_identity(headers):
    headers = normalize_headers(headers)
    from_items = parse_mailboxes(headers.get("from", []))
    reply_items = parse_mailboxes(headers.get("reply-to", []))
    return_items = parse_mailboxes(headers.get("return-path", []))
    sender_items = parse_mailboxes(headers.get("sender", []))
    findings = []

    if not from_items:
        _add(findings, "missing_from", "unknown", "No usable From mailbox could be parsed.", headers.get("from", []))
    elif len(from_items) > 1:
        _add(findings, "multiple_from", "high", "Multiple From mailboxes were present.", [item["address"] for item in from_items])

    primary = from_items[0] if from_items else None
    if primary and primary.get("domain"):
        claimed_brand = detect_brand_claim(primary.get("display_name", ""))
        if claimed_brand:
            actual_org = organizational_domain(primary["domain"])
            expected = BRAND_DOMAINS[claimed_brand]
            if actual_org not in expected:
                _add(
                    findings, "brand_domain_mismatch", "medium",
                    "The display name claims a known brand but the sender domain is not in the curated brand list. "
                    "Legitimate third-party mailing infrastructure can also cause this mismatch.",
                    {"display_name": primary["display_name"], "claimed_brand": claimed_brand,
                     "sender_domain": primary["domain"], "expected_domains": sorted(expected)},
                )

    if primary and primary.get("domain") and reply_items:
        from_org = organizational_domain(primary["domain"])
        reply_orgs = {organizational_domain(item["domain"]) for item in reply_items if item.get("domain")}
        if reply_orgs and from_org not in reply_orgs:
            _add(findings, "reply_to_domain_mismatch", "medium",
                 "Reply-To uses a different organizational domain from From; this may be legitimate but merits review.",
                 {"from": primary["address"], "reply_to": [item["address"] for item in reply_items]})

    if primary and primary.get("domain") and sender_items:
        from_org = organizational_domain(primary["domain"])
        sender_orgs = {organizational_domain(item["domain"]) for item in sender_items if item.get("domain")}
        if sender_orgs and from_org not in sender_orgs:
            _add(findings, "sender_header_mismatch", "low",
                 "Sender header uses a different organizational domain from From; mailing lists/delegation can explain this.",
                 {"from": primary["address"], "sender": [item["address"] for item in sender_items]})

    if primary and primary.get("domain") and return_items:
        from_org = organizational_domain(primary["domain"])
        return_orgs = {organizational_domain(item["domain"]) for item in return_items if item.get("domain")}
        if return_orgs and from_org not in return_orgs:
            _add(findings, "return_path_mismatch", "info",
                 "Return-Path differs from From; this is common with mailing platforms and forwarding.",
                 {"from": primary["address"], "return_path": [item["address"] for item in return_items]})

    return {
        "analyzer": "sender_identity_analyzer", "version": "2.0",
        "from": from_items, "reply_to": reply_items, "return_path": return_items,
        "sender": sender_items, "findings": findings, "finding_count": len(findings),
        "status": "analysis_complete",
        "limitations": [
            "Header values may be forged or untrusted.",
            "Brand-domain list is curated and incomplete.",
            "Domain alignment does not prove sender legitimacy.",
            "A mismatch is an indicator, not proof of phishing.",
        ],
    }


def print_sender_identity_report(result):
    print("\nSENDER IDENTITY ANALYSIS")
    print("-" * 60)
    for field in ("from", "reply_to", "sender", "return_path"):
        print(f"\n{field.replace('_', ' ').title()}:")
        for item in result.get(field, []):
            print(f"  {item.get('display_name') or '(no display name)'} <{item.get('address')}>")
        if not result.get(field):
            print("  Not present")
    print("\nFindings:")
    for finding in result.get("findings", []):
        print(f"  [{finding['severity'].upper()}] {finding['message']}")
        print("    Evidence:", finding.get("evidence"))
    if not result.get("findings"):
        print("  No sender identity inconsistencies detected.")
    print("Note: absence of findings does not establish that an email is safe.")
