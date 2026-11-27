# SMB Email & Web Security Posture Auditor

A lightweight, non-intrusive Python toolkit designed to audit public email authentication posture (**MX**, **SPF**, **DMARC**) and basic web security configurations for small and medium-sized businesses.

Built to bridge the gap between raw DNS lookups and actionable, plain-English reporting—helping identify domain spoofing risks, mail deliverability gaps, and common web misconfigurations in seconds.

---

## Tools Included

### 1. `bulk_domain_checker.py` (Multi-Threaded Triage Scanner)
Concurrently scans lists of domains to surface high-priority email authentication gaps and exports structured results to `findings.csv`.
* **Concurrency:** Uses `concurrent.futures.ThreadPoolExecutor` (10 workers) for fast batch processing.
* **MX Pre-Filtering:** Automatically checks for active `MX` records first so domains without active mail servers are skipped instead of generating false positives.
* **Prioritized Risk Grading:** Evaluates combinations of missing SPF, missing DMARC, and monitor-only (`p=none`) policies into actionable severity tiers (`CRITICAL`, `HIGH`, `MEDIUM`, `GOOD`, `SKIP`).
* **HTTP Snapshot:** Captures HTTPS status codes, HSTS presence, and server banners alongside DNS checks.

### 2. `v1siteauditor.py` (Single-Target Deep Dive & Report Generator)
Runs a focused non-intrusive audit on a single target domain and outputs a clean, client-ready Markdown summary (`audit_<domain>.md`).
* **Email Authentication Audit:** Resolves MX, SPF, and DMARC records and maps findings to business impact (spam-folder risk & brand spoofing).
* **Web Security Headers & Cookies:** Checks for `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, and `X-Content-Type-Options`, plus missing `HttpOnly`, `Secure`, and `SameSite` cookie flags.
* **Sensitive File Exposure Checks (With False-Positive Guards):** Probes common accidental exposures (`.env`, `.git/HEAD`, `wp-config.php.bak`, `backup.zip`) using two built-in guards:
  * **403 Guard:** Distinguishes protected endpoints (`403 Forbidden`) from actual exposures.
  * **Soft-404 Guard:** Inspects response bodies to ignore `200 OK` responses that actually return custom HTML error pages.

---

## Grading Rubric

| Grade | Condition |
| :--- | :--- |
| **SKIP** | No `MX` record detected (domain does not receive email). |
| **CRITICAL** | Active `MX`, missing both `SPF` and `DMARC`. |
| **HIGH** | Missing `DMARC`, or missing `SPF` combined with monitor-only `DMARC (p=none)`. |
| **MEDIUM** | `SPF` present with monitor-only `DMARC (p=none)`, or missing `SPF` alone. |
| **GOOD** | Both `SPF` and enforced `DMARC` (`p=quarantine` or `p=reject`) present. |

---

## Quick Start

### Requirements
* Python 3.9+
* `requests`
* `dnspython`

### Installation
```bash
git clone https://github.com/<your-username>/<your-repo-name>.git
cd <your-repo-name>

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

*(Note: If running on Python 3.9, install `"dnspython<2.7"` and `"urllib3<2"` for compatibility.)*

---

## Usage

### Bulk Domain Scan
Create a `domains.txt` file with one domain per line (see `domains.example.txt`):
```text
example.com
example.org
```

Run the scanner:
```bash
python3 bulk_domain_checker.py
```
Results are printed to the terminal and saved to `findings.csv`.

### Single-Target Audit & Report
Pass a domain as a command-line argument:
```bash
python3 v1siteauditor.py example.com
```
This generates a formatted 1-page Markdown report saved as `audit_example_com.md`.

---

## Disclaimer
This toolkit performs **passive, non-intrusive checks** against publicly accessible DNS records and standard HTTP responses. It is intended strictly for educational use, defensive security auditing, and authorized assessments. Do not publish real client or third-party scan results to public repositories.
