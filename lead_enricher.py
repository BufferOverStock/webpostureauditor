from __future__ import annotations
import csv
import html
import re
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlparse
import requests
from bs4 import BeautifulSoup

requests.packages.urllib3.disable_warnings()

EMAIL_REGEX = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")

JUNK_DOMAINS = (
    "example.com", "sentry.io", "wixpress.com", "squarespace.com",
    "wordpress.com", "gravatar.com", "schema.org", "w3.org",
    "googleapis.com", "cloudfront.net", "yourdomain.com", "email.com",
)

JUNK_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".css", ".js", ".woff", ".woff2",
)

JUNK_PREFIXES = ("noreply@", "no-reply@", "donotreply@", "mailer-daemon@", "postmaster@")

PREFERRED_PREFIXES = ("info@", "office@", "service@", "contact@", "hello@", "support@", "admin@", "sales@")

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
}


def is_valid_email(email: str) -> bool:
    e = email.strip().lower().rstrip(".")
    if len(e) > 80 or ".." in e:
        return False
    if e.endswith(JUNK_EXTENSIONS):
        return False
    if e.startswith(JUNK_PREFIXES):
        return False
    domain_part = e.split("@")[-1]
    if any(junk in domain_part for junk in JUNK_DOMAINS):
        return False
    return True


def decode_cf_email(encoded: str) -> str:
    try:
        key = int(encoded[:2], 16)
        return "".join(chr(int(encoded[i:i+2], 16) ^ key) for i in range(2, len(encoded), 2))
    except ValueError:
        return ""


def extract_emails_from_html(raw_html: str) -> tuple[set[str], list[str]]:
    """Return (emails_found, candidate_contact_links) from a page."""
    found: set[str] = set()
    contact_links: list[str] = []

    decoded = html.unescape(raw_html)
    soup = BeautifulSoup(decoded, "html.parser")

    # 1. Grab explicit mailto: links & candidate contact links
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        href_lower = href.lower()

        if href_lower.startswith("mailto:"):
            addr = href[7:].split("?")[0].strip().lower()
            if is_valid_email(addr):
                found.add(addr)
        elif any(word in href_lower for word in ("contact", "about", "get-in-touch", "reach-us")):
            contact_links.append(href)

    # 2. Decode Cloudflare-obfuscated emails
    for tag in soup.find_all(attrs={"data-cfemail": True}):
        decoded_addr = decode_cf_email(tag["data-cfemail"]).strip().lower()
        if is_valid_email(decoded_addr):
            found.add(decoded_addr)

    # 3. Fallback regex scan over visible text + raw HTML
    for match in EMAIL_REGEX.findall(soup.get_text(" ", strip=True)):
        if is_valid_email(match):
            found.add(match.lower())

    for match in EMAIL_REGEX.findall(decoded):
        if is_valid_email(match):
            found.add(match.lower())

    return found, contact_links


def rank_emails(emails: set[str], target_domain: str) -> list[str]:
    """Sort emails so on-domain, preferred-prefix addresses come first."""
    def score(email: str) -> tuple[int, int, str]:
        on_domain = 0 if email.endswith(f"@{target_domain}") else 1
        preferred = 0 if email.startswith(PREFERRED_PREFIXES) else 1
        return (on_domain, preferred, email)

    return sorted(emails, key=score)


def fetch_page(session: requests.Session, url: str) -> str | None:
    try:
        resp = session.get(url, timeout=7, allow_redirects=True, verify=False)
        if resp.status_code == 200 and "text/html" in resp.headers.get("Content-Type", "").lower():
            return resp.text
    except requests.RequestException:
        pass
    return None


def enrich_lead(row: dict) -> dict:
    domain = row["domain"].strip().lower()
    grade = row["grade"]
    base_url = f"https://{domain}"

    session = requests.Session()
    session.headers.update(HEADERS)

    all_emails: set[str] = set()
    visited: set[str] = set()
    contact_page_url = ""

    # Step 1: Fetch homepage
    home_html = fetch_page(session, base_url)
    candidate_urls: list[str] = []

    if home_html:
        visited.add(base_url)
        emails, raw_links = extract_emails_from_html(home_html)
        all_emails.update(emails)

        for link in raw_links:
            full_url = urljoin(base_url, link).split("#")[0].rstrip("/")
            if urlparse(full_url).netloc.endswith(domain) and full_url not in visited:
                candidate_urls.append(full_url)

    # Step 2: Add standard contact paths as fallbacks (deduplicated, max 4 extra fetches)
    for path in ("/contact", "/contact-us", "/about", "/privacy-policy"):
        candidate_urls.append(f"{base_url}{path}")

    checked_extra = 0
    for url in list(dict.fromkeys(candidate_urls)):
        if url in visited or checked_extra >= 4:
            continue
        visited.add(url)
        page_html = fetch_page(session, url)
        if page_html:
            checked_extra += 1
            if not contact_page_url and "contact" in url.lower():
                contact_page_url = url
            emails, _ = extract_emails_from_html(page_html)
            all_emails.update(emails)
            if any(e.endswith(f"@{domain}") for e in all_emails):
                break  # Stop early once we find a direct domain email

    ranked = rank_emails(all_emails, domain)
    best_email = ranked[0] if ranked else "FORM ONLY / MANUAL"

    print(f"[+] {domain:<30} | {best_email:<32} | Found: {len(ranked)}")

    return {
        "domain": domain,
        "grade": grade,
        "best_email": best_email,
        "all_emails": "; ".join(ranked) if ranked else "NONE",
        "contact_url": contact_page_url or f"{base_url}/contact",
    }


def main():
    try:
        with open("findings.csv", "r", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
    except FileNotFoundError:
        print("findings.csv not found. Run bulk_domain_checker.py first.")
        return

    hot_leads = [r for r in rows if r.get("grade", "").startswith(("CRITICAL", "HIGH"))]
    if not hot_leads:
        print("No CRITICAL or HIGH leads found in findings.csv.")
        return

    print(f"Enriching {len(hot_leads)} actionable leads...\n")

    with ThreadPoolExecutor(max_workers=6) as executor:
        enriched = list(executor.map(enrich_lead, hot_leads))

    fieldnames = ["domain", "grade", "best_email", "all_emails", "contact_url"]
    with open("enriched_leads.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(enriched)

    hits = sum(1 for r in enriched if r["best_email"] != "FORM ONLY / MANUAL")
    print(f"\nDone. Saved {len(enriched)} leads to enriched_leads.csv ({hits} direct emails found).")


if __name__ == "__main__":
    main()