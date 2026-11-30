from __future__ import annotations
import csv
from concurrent.futures import ThreadPoolExecutor
import dns.resolver
import requests

# Silence SSL warnings if a target has a misconfigured cert
requests.packages.urllib3.disable_warnings()


def clean_domain(raw: str) -> str:
    domain = raw.strip().lower()
    for prefix in ("https://", "http://", "www."):
        if domain.startswith(prefix):
            domain = domain[len(prefix):]
    return domain.split("/")[0]


def get_resolver() -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 4.0
    resolver.lifetime = 4.0
    return resolver


def check_mx(domain: str, resolver: dns.resolver.Resolver) -> list[str]:
    try:
        answers = resolver.resolve(domain, "MX")
        return [str(r.exchange).rstrip(".") for r in answers]
    except Exception:
        return []


def check_spf(domain: str, resolver: dns.resolver.Resolver) -> str | None:
    try:
        answers = resolver.resolve(domain, "TXT")
        for rdata in answers:
            txt = "".join(
                part.decode("utf-8", errors="ignore") if isinstance(part, bytes) else str(part)
                for part in rdata.strings
            )
            if txt.lower().startswith("v=spf1"):
                return txt
    except Exception:
        pass
    return None


def check_dmarc(domain: str, resolver: dns.resolver.Resolver) -> str | None:
    try:
        answers = resolver.resolve(f"_dmarc.{domain}", "TXT")
        for rdata in answers:
            txt = "".join(
                part.decode("utf-8", errors="ignore") if isinstance(part, bytes) else str(part)
                for part in rdata.strings
            )
            if txt.lower().startswith("v=dmarc1"):
                return txt
    except Exception:
        pass
    return None


def detect_spf_conflict(mx_records: list[str], spf: str | None) -> str | None:
    """Flag domains using M365 or Google Workspace whose SPF record doesn't authorize them."""
    if not mx_records or not spf:
        return None

    mx_lower = " ".join(mx_records).lower()
    spf_lower = spf.lower()

    # Avoid false positives on domains using SPF redirects or auto-flattening services
    if "redirect=" in spf_lower or "spf.auto." in spf_lower:
        return None

    is_m365 = "mail.protection.outlook.com" in mx_lower
    is_google = "google.com" in mx_lower or "googlemail.com" in mx_lower
    strict_fail = "-all" in spf_lower

    if is_m365 and not any(x in spf_lower for x in ("spf.protection.outlook.com", "include:secureserver.net")):
        severity = "CRITICAL" if strict_fail else "HIGH"
        return f"{severity} - SPF Conflict (M365 MX not in SPF)"

    if is_google and "_spf.google.com" not in spf_lower:
        severity = "CRITICAL" if strict_fail else "HIGH"
        return f"{severity} - SPF Conflict (Google MX not in SPF)"

    return None


def grade_email_auth(mx_records: list[str], spf: str | None, dmarc: str | None) -> str:
    if not mx_records:
        return "SKIP - No MX Record"

    if not spf and not dmarc:
        return "CRITICAL - No SPF & No DMARC"

    conflict = detect_spf_conflict(mx_records, spf)
    if conflict:
        return conflict

    if not spf:
        return "HIGH - Missing SPF"

    if not dmarc:
        return "HIGH - Missing DMARC"

    if "p=none" in dmarc.lower():
        return "MEDIUM - DMARC p=none"

    return "GOOD"


def check_http(domain: str) -> tuple[str, str, str]:
    try:
        resp = requests.get(
            f"https://{domain}",
            timeout=6,
            headers={"User-Agent": "Mozilla/5.0"},
            allow_redirects=True,
            verify=False,
        )
        hsts = "YES" if "strict-transport-security" in resp.headers else "NO"
        server = resp.headers.get("Server", "Hidden")
        return str(resp.status_code), hsts, server
    except requests.RequestException:
        return "ERR", "ERR", "ERR"


def scan_target(raw_domain: str) -> dict:
    domain = clean_domain(raw_domain)
    resolver = get_resolver()

    mx_records = check_mx(domain, resolver)
    spf = check_spf(domain, resolver) if mx_records else None
    dmarc = check_dmarc(domain, resolver) if mx_records else None
    grade = grade_email_auth(mx_records, spf, dmarc)
    status, hsts, server = check_http(domain)

    print(f"[+] {domain:<30} | {grade:<45} | HTTP: {status} | HSTS: {hsts}")

    return {
        "domain": domain,
        "grade": grade,
        "mx": "; ".join(mx_records) if mx_records else "NONE",
        "spf": spf or "MISSING",
        "dmarc": dmarc or "MISSING",
        "http_status": status,
        "hsts": hsts,
        "server": server,
    }


def main():
    try:
        with open("domains.txt", "r", encoding="utf-8") as f:
            raw_domains = [clean_domain(line) for line in f if line.strip() and not line.startswith("#")]
            domains = list(dict.fromkeys(raw_domains))
    except FileNotFoundError:
        print("Create a domains.txt file (one domain per line) first.")
        return

    print(f"Scanning {len(domains)} unique domains with 10 workers...\n")

    with ThreadPoolExecutor(max_workers=10) as executor:
        results = list(executor.map(scan_target, domains))

    fieldnames = ["domain", "grade", "mx", "spf", "dmarc", "http_status", "hsts", "server"]
    with open("findings.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)

    hot_leads = [r for r in results if r["grade"].startswith(("CRITICAL", "HIGH"))]
    print(f"\nDone. Saved {len(results)} results to findings.csv.")
    print(f"Actionable leads (CRITICAL/HIGH with valid MX): {len(hot_leads)}")
    for lead in hot_leads:
        print(f"  -> {lead['domain']} ({lead['grade']})")


if __name__ == "__main__":
    main()