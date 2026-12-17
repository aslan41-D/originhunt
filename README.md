# OriginHunt

**OriginHunt** is a Python-based reconnaissance tool designed to identify potential origin IP addresses behind Cloudflare-protected domains.

It combines multiple passive intelligence sources with active HTTP/TLS verification and fingerprint comparison to evaluate candidate IP addresses.

## Features

- **Multi-source Reconnaissance:** Collects candidate IP addresses using crt.sh, CertSpotter, HackerTarget, DNS records, MX records, and SPF records.
- **Subdomain Enumeration:** Discovers and resolves potential subdomains to identify additional candidate IP addresses.
- **Cloudflare IP Filtering:** Identifies and filters known Cloudflare edge IP ranges.
- **Active Verification:** Tests candidate IP addresses using HTTPS requests with the target domain in the Host header.
- **Fingerprint Analysis:**
  - Favicon MurmurHash3 comparison
  - SSL certificate SHA-256 comparison
  - HTML content fingerprint comparison
- **Origin CA Detection:** Checks whether a candidate presents a certificate issued by Cloudflare Origin CA.
- **Debug Scan:** Checks selected diagnostic and configuration-related paths for potential information exposure.
- **Confidence Scoring:** Assigns confidence scores based on collected evidence.
- **JSON Output:** Supports machine-readable output for further analysis.

## Installation

Requirements:
- Python 3.11+
- pip

Clone the repository:

```bash
git clone https://github.com/YOUR_USERNAME/originhunt.git
cd originhunt
```

Install the package:

```bash
pip install -e .
```

## Usage

Basic scan:

```bash
originhunt example.com
```

Run with debug scanning:

```bash
originhunt example.com --debug-scan
```

Skip active verification:

```bash
originhunt example.com --no-verify
```

Export results as JSON:

```bash
originhunt example.com --json
```

## How It Works

OriginHunt follows a multi-stage reconnaissance and verification workflow:

1. **Information Gathering:** Collects candidate IP addresses from passive intelligence sources and DNS-related records.
2. **Candidate Deduplication:** Merges duplicate IP addresses and aggregates their source evidence.
3. **Baseline Collection:** Extracts the target website's favicon hash, TLS certificate fingerprint, and HTML fingerprint.
4. **Candidate Verification:** Connects to candidate IP addresses using the target domain in the HTTP Host header.
5. **Fingerprint Comparison:** Compares the candidate responses against the original website's baseline.
6. **Confidence Evaluation:** Calculates a confidence score based on the collected signals.

## Limitations

OriginHunt is a reconnaissance and candidate-evaluation tool, not a guarantee of origin IP discovery.

- MX and SPF records may identify mail infrastructure rather than the web origin.
- Historical DNS records may contain outdated IP addresses.
- Cloudflare Origin CA certificates and matching fingerprints are useful signals, but do not independently prove origin ownership.
- Strict origin access controls, such as IP allowlisting, mutual TLS, or additional authentication requirements, may prevent external verification.
- A high confidence score should not be interpreted as definitive proof.

## Security & Responsible Use

This tool is intended for authorized security assessments, penetration testing, and research on systems you own or have explicit permission to test.

Active verification and debug scanning generate network requests to candidate IP addresses. Use these features only within an explicitly authorized scope.

Do not use OriginHunt to access, retrieve, or disclose sensitive information from systems without permission.

## Disclaimer

The author is not responsible for misuse or damage caused by this tool. Users are responsible for complying with applicable laws, authorization requirements, and the rules of their testing environments.

## License

See the LICENSE file for licensing information.