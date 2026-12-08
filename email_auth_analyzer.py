"""Parser for SPF, DKIM, and DMARC results in Authentication-Results headers.

The parser reports header evidence only; it does not independently validate
signatures or prove that the header was inserted by a trusted receiving server.
"""

import re

AUTH_METHODS = ("spf", "dkim", "dmarc")
VALID_RESULTS = {
    "pass", "fail", "softfail", "neutral", "none", "temperror", "permerror", "policy"
}


def normalize_header_values(value):
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [item for item in value if isinstance(item, str)]
    return []


def summarize_results(values):
    normalized = [value.casefold() for value in values if value]
    if not normalized:
        return "unavailable"
    distinct = set(normalized)
    if len(distinct) > 1:
        return "mixed"
    only = next(iter(distinct))
    if only == "pass":
        return "pass"
    if only == "fail":
        return "fail"
    return "inconclusive"


def parse_authentication_results(headers):
    normalized = {}
    if isinstance(headers, dict):
        for key, value in headers.items():
            normalized[str(key).strip().casefold()] = normalize_header_values(value)

    auth_headers = normalized.get("authentication-results", [])
    results = {
        "available": bool(auth_headers),
        "provenance": "unverified",
        "auth_server": [],
        "spf": [], "dkim": [], "dmarc": [],
        "summary": {},
        "raw_headers": list(auth_headers),
    }
    pattern = re.compile(r"(?:^|;)\s*(spf|dkim|dmarc)\s*=\s*([a-zA-Z]+)", re.IGNORECASE)
    for header in auth_headers:
        normalized_header = " ".join(header.replace("\u00a0", " ").split())
        server = normalized_header.split(";", 1)[0].strip()
        if server and server not in results["auth_server"]:
            results["auth_server"].append(server)
        for match in pattern.finditer(normalized_header):
            method, status = match.group(1).casefold(), match.group(2).casefold()
            if status in VALID_RESULTS:
                results[method].append(status)
    for method in AUTH_METHODS:
        results["summary"][method] = summarize_results(results[method])
    return results


def print_authentication_report(analysis):
    print("\nEMAIL AUTHENTICATION ANALYSIS")
    print("-" * 60)
    if not analysis.get("available"):
        print("Authentication-Results header unavailable.")
        return
    print("Observed authentication server:", ", ".join(analysis.get("auth_server", [])) or "Not specified")
    print("Evidence provenance: UNVERIFIED")
    for method in AUTH_METHODS:
        print(f"{method.upper()}: {analysis.get('summary', {}).get(method, 'unavailable').upper()}")
        values = analysis.get(method, [])
        for index, value in enumerate(values, 1):
            print(f"  Result {index}: {value}")
    print("Note: parsed header results are evidence, not independent verification or proof of safety.")
