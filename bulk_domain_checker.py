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


def grade_email_auth(mx_records: list[str], spf: str | None, dmarc: str | None) -> str:
    if not mx_records:
        return "SKIP - No MX Record"
    if not spf and not dmarc:
        return "CRITICAL - No SPF & No DMARC"
    if not dmarc:
        return "HIGH - Missing DMARC"
    if not spf and "p=none" in dmarc.lower():
        return "HIGH - No SPF + DMARC p=none"
    if "p=none" in dmarc.lower():
        return "MEDIUM - DMARC p=none"
    if not spf:
        return "MEDIUM - Missing SPF"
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

    print(f"[+] {domain:<30} | {grade:<30} | HTTP: {status} | HSTS: {hsts}")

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
            domains = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    except FileNotFoundError:
        print("Create a domains.txt file (one domain per line) first.")
        return

    print(f"Scanning {len(domains)} domains with 10 workers...\n")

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