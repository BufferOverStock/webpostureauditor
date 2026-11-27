import sys
from datetime import datetime
import dns.resolver
import requests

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


def audit_dns(domain: str) -> dict:
    resolver = get_resolver()
    mx, spf, dmarc = [], None, None

    try:
        mx = [str(r.exchange).rstrip(".") for r in resolver.resolve(domain, "MX")]
    except Exception:
        pass

    try:
        for rdata in resolver.resolve(domain, "TXT"):
            txt = "".join(
                p.decode("utf-8", errors="ignore") if isinstance(p, bytes) else str(p)
                for p in rdata.strings
            )
            if txt.lower().startswith("v=spf1"):
                spf = txt
                break
    except Exception:
        pass

    try:
        for rdata in resolver.resolve(f"_dmarc.{domain}", "TXT"):
            txt = "".join(
                p.decode("utf-8", errors="ignore") if isinstance(p, bytes) else str(p)
                for p in rdata.strings
            )
            if txt.lower().startswith("v=dmarc1"):
                dmarc = txt
                break
    except Exception:
        pass

    if not mx:
        grade = "NO MAIL SERVER (No MX Record)"
    elif not spf and not dmarc:
        grade = "CRITICAL — Missing both SPF and DMARC"
    elif not dmarc:
        grade = "HIGH — Missing DMARC"
    elif not spf and "p=none" in dmarc.lower():
        grade = "HIGH — Missing SPF & DMARC set to monitor-only (p=none)"
    elif "p=none" in dmarc.lower():
        grade = "MEDIUM — DMARC set to monitor-only (p=none)"
    elif not spf:
        grade = "MEDIUM — Missing SPF"
    else:
        grade = "GOOD — SPF and enforced DMARC present"

    return {"mx": mx, "spf": spf, "dmarc": dmarc, "grade": grade}


def audit_web(domain: str) -> dict:
    url = f"https://{domain}"
    headers_to_check = [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
    ]
    result = {
        "reachable": False,
        "status": "ERR",
        "server": "Hidden",
        "headers": {},
        "cookies": [],
    }

    try:
        resp = requests.get(
            url,
            timeout=6,
            headers={"User-Agent": "Mozilla/5.0"},
            allow_redirects=True,
            verify=False,
        )
        result["reachable"] = True
        result["status"] = str(resp.status_code)
        result["server"] = resp.headers.get("Server", "Hidden")

        for h in headers_to_check:
            result["headers"][h] = "Present" if h in resp.headers else "Missing"

        raw_cookies = resp.raw.headers.getlist("Set-Cookie") if hasattr(resp.raw.headers, "getlist") else []
        for raw_c in raw_cookies:
            name = raw_c.split("=", 1)[0].strip()
            lower_c = raw_c.lower()
            missing_flags = [
                flag for flag in ("httponly", "secure", "samesite")
                if flag not in lower_c
            ]
            result["cookies"].append({"name": name, "missing": missing_flags})
    except requests.RequestException:
        pass

    return result


def audit_exposures(domain: str) -> list[dict]:
    paths = [".env", ".git/HEAD", "wp-config.php.bak", "backup.zip"]
    findings = []

    for path in paths:
        url = f"https://{domain}/{path}"
        try:
            resp = requests.get(
                url,
                timeout=4,
                headers={"User-Agent": "Mozilla/5.0"},
                allow_redirects=False,
                verify=False,
            )
            body_preview = resp.text[:300].lower()

            # 403 Guard: blocked is safe, not exposed
            if resp.status_code == 403:
                findings.append({"path": f"/{path}", "status": "403 Protected (Safe)"})
            # Soft-404 Guard: ignore 200 responses that return an HTML webpage
            elif resp.status_code == 200 and "<html" not in body_preview and "<!doctype" not in body_preview and resp.text.strip():
                findings.append({"path": f"/{path}", "status": "EXPOSED (200 OK)"})
        except requests.RequestException:
            continue

    return findings


def generate_markdown_report(domain: str, dns_data: dict, web_data: dict, exposures: list[dict]) -> str:
    today = datetime.now().strftime("%d %B %Y")
    mx_str = ", ".join(dns_data["mx"]) if dns_data["mx"] else "None detected"
    spf_str = f"`{dns_data['spf']}`" if dns_data["spf"] else "**MISSING**"
    dmarc_str = f"`{dns_data['dmarc']}`" if dns_data["dmarc"] else "**MISSING**"

    lines = [
        f"# Email & Website Security Snapshot: `{domain}`",
        f"**Prepared:** {today} | **Scope:** Non-intrusive public DNS & HTTP check",
        "",
        "---",
        "",
        "## 1. Email Authentication & Deliverability",
        f"**Overall Risk Grade:** `{dns_data['grade']}`",
        "",
        "| Record | Status / Current Value |",
        "| :--- | :--- |",
        f"| **MX (Mail Server)** | {mx_str} |",
        f"| **SPF** | {spf_str} |",
        f"| **DMARC** | {dmarc_str} |",
        "",
        "**Business Impact:**",
    ]

    if not dns_data["spf"] or not dns_data["dmarc"]:
        lines.extend([
            "- **Spam Folder Risk:** Gmail, Outlook, and Yahoo require valid SPF and DMARC records. Missing records cause legitimate quotes and invoices to be filtered into customer spam folders.",
            f"- **Brand Spoofing Risk:** Without an enforced DMARC policy, attackers can send fraudulent invoices pretending to come from `@{domain}` without inbox filters blocking them.",
        ])
    else:
        lines.append("- Basic email authentication records are present. Verify DKIM alignment and ensure DMARC is enforced (`p=quarantine` or `p=reject`).")

    lines.extend([
        "",
        "---",
        "",
        "## 2. Website Security Headers & Exposure Check",
        f"- **HTTPS Status:** `{web_data['status']}` | **Server Banner:** `{web_data['server']}`",
    ])

    if web_data["reachable"]:
        missing_headers = [h for h, status in web_data["headers"].items() if status == "Missing"]
        if missing_headers:
            lines.append(f"- **Missing Security Headers:** {', '.join(missing_headers)}")
        else:
            lines.append("- **Security Headers:** All core headers present.")

        weak_cookies = [c for c in web_data["cookies"] if c["missing"]]
        if weak_cookies:
            cookie_notes = "; ".join(f"`{c['name']}` missing {', '.join(c['missing'])}" for c in weak_cookies)
            lines.append(f"- **Cookie Flags:** {cookie_notes}")
        else:
            lines.append("- **Cookie Flags:** No weak session cookies detected on landing page.")

    exposed = [e for e in exposures if "EXPOSED" in e["status"]]
    if exposed:
        exp_list = ", ".join(f"`{e['path']}`" for e in exposed)
        lines.append(f"- **Sensitive Files:** CRITICAL — Publicly accessible files detected: {exp_list}")
    else:
        lines.append("- **Sensitive Files:** No exposed `.env`, `.git`, or backup files detected.")

    lines.extend([
        "",
        "---",
        "",
        "## 3. Recommended Remediation Plan (Zero Downtime)",
        "1. **Configure SPF:** Publish a single `TXT` record at `@` authorizing your mail provider and any invoicing/website senders.",
        "2. **Enable DKIM:** Generate and publish cryptographic signing keys in your mail admin panel.",
        "3. **Deploy DMARC Safely:** Start with `v=DMARC1; p=none;` to monitor legitimate traffic with zero email disruption, then tighten to `p=quarantine` / `p=reject`.",
        "4. **Verify Delivery:** Confirm `SPF: PASS`, `DKIM: PASS`, and `DMARC: PASS` on a live test email.",
        "",
    ])

    return "\n".join(lines)


def main():
    raw_target = sys.argv[1] if len(sys.argv) > 1 else input("Enter target domain (e.g. plumberoo.co.uk): ")
    domain = clean_domain(raw_target)

    print(f"[*] Auditing {domain}...")
    dns_data = audit_dns(domain)
    web_data = audit_web(domain)
    exposures = audit_exposures(domain)

    report = generate_markdown_report(domain, dns_data, web_data, exposures)
    filename = f"audit_{domain.replace('.', '_')}.md"

    with open(filename, "w", encoding="utf-8") as f:
        f.write(report)

    print(f"[+] Email Grade: {dns_data['grade']}")
    print(f"[+] Report saved to: {filename}")


if __name__ == "__main__":
    main()