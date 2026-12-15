# FlareTracer

**Passive-first Cloudflare origin candidate discovery with optional authorized verification for bug bounty, OSINT and penetration testing.**

[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-4.3.2-green.svg)](https://github.com/huzaifa818/FlareTracer/releases)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25186334.svg)](https://doi.org/10.5281/zenodo.25186334)

FlareTracer v4.3.2 starts with public evidence: Certificate Transparency logs, passive DNS, URLScan, Wayback CDX, SPF/MX records and optional API sources. It resolves the hostnames it finds, filters known CDN ranges, scores candidate IPs and can optionally verify non-CDN candidates with Host-header, SNI, HTML, TLS-certificate and favicon checks.

A candidate IP is evidence, not proof of the real origin. Shared hosting and stale DNS can point to unrelated servers. Verify every result inside your authorized scope before acting on it.

## Features

- Passive sources: crt.sh, CertSpotter, AnubisDB, RapidDNS, HackerTarget, AlienVault OTX, ViewDNS, URLScan, Wayback CDX and SPF/MX
- Optional API sources: Censys, Shodan and SecurityTrails
- Shodan InternetDB enrichment for candidate IPv4 addresses, with `--no-shodan-internetdb` to disable it
- Cloudflare range filtering, CDN/WAF fingerprinting and ASN enrichment
- Optional active verification with `--active`; common-port checks with `--ports`
- Optional DNS wordlist expansion with `--resolve-subdomains`
- Text, JSON, HTML, CSV, SARIF and Markdown reports
- Multiple targets and an optional scope allowlist file
- Scan-history alerts for newly seen non-CDN candidate IPs
- Self-update from GitHub releases: `python flaretracer.py --update`

## Installation

Python 3.10 or newer is required. Use a virtual environment so the tool's packages stay separate from your system Python.

### Windows

```powershell
git clone https://github.com/huzaifa818/FlareTracer.git
cd FlareTracer
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python flaretracer.py --version
python flaretracer.py --help
```

If PowerShell blocks activation, run this once in the same window, then activate again:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

### Kali Linux / Ubuntu

```bash
git clone https://github.com/huzaifa818/FlareTracer.git
cd FlareTracer
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python flaretracer.py --version
python flaretracer.py --help
```

Expected version output:

```text
FlareTracer 4.3.2
```

### Docker

```bash
docker build -t flaretracer .
docker run --rm flaretracer --version
docker run --rm flaretracer -t example.com --confirm-scope
```

## Quick start

Only test a domain you own or have written permission to test. `--confirm-scope` is required on every scan.

Passive-first scan:

```bash
python flaretracer.py -t example.com --confirm-scope
```

Authorized active verification:

```bash
python flaretracer.py -t example.com --confirm-scope --active
```

Machine-readable report to a file:

```bash
python flaretracer.py -t example.com --confirm-scope --output json --output-file report.json
```

JSON can also be written cleanly to stdout for piping; progress and log lines go to stderr:

```bash
python flaretracer.py -t example.com --confirm-scope --output json > report.json
```

Other report formats:

```bash
python flaretracer.py -t example.com --confirm-scope --output html --output-file report.html
python flaretracer.py -t example.com --confirm-scope --output sarif --output-file report.sarif
python flaretracer.py -t example.com --confirm-scope --output md --output-file report.md
python flaretracer.py -t example.com --confirm-scope --output csv --output-file report.csv
```

Multiple targets:

```bash
python flaretracer.py -t example.com -t example.org --confirm-scope --output json --output-file reports.json
```

Scope allowlist, one authorized root domain per line in `scope.txt`:

```bash
python flaretracer.py -t app.example.com --confirm-scope --scope-file scope.txt
```

## Optional API keys

The tool works without any API key. If you have keys, set them as environment variables. Keys are read from the environment only, never from command-line flags, so they do not leak into shell history or process listings.

```bash
export SHODAN_KEY="your-key"
export CENSYS_TOKEN="your-token"
export SECURITYTRAILS_KEY="your-key"
```

## Updating

Update from the latest GitHub release with one command:

```bash
python flaretracer.py --update
```

In a clean official git clone, FlareTracer fast-forwards only and refuses to overwrite tracked local changes. In a ZIP copy, it reports the latest release and download link. It never downgrades. After updating, refresh dependencies if needed:

```bash
pip install -r requirements.txt
```

`--help`, `--version`, `--update` and `--self-test` work before the scan dependencies are installed.

## Useful options

- `--active` enables Host-header, SNI, HTML, TLS-certificate and favicon verification against non-CDN candidate IPs. This sends requests directly to candidates, so use it only inside your authorized scope.
- `--ports` checks common ports during active verification.
- `--resolve-subdomains` expands names with a DNS wordlist. Wildcard DNS is detected and reported because it can make wordlist results noisy.
- `--wordlist FILE` uses a custom subdomain wordlist.
- `--refresh-cf-ranges` forces a fresh download of Cloudflare IP ranges. `--update-ranges` is kept as a legacy alias.
- `--quiet` suppresses banner and progress output.
- `--no-color` gives plain output with no colours, panels or table drawing.
- `--no-cache` does not save scan history to SQLite.
- `--tor` routes public-source web requests through a local Tor SOCKS5 proxy. DNS resolution and active direct-socket verification do not go through Tor in this version, so Tor does not make a scan anonymous.

## Exit codes

- `0`: at least one potential origin candidate was found
- `1`: the run finished but no potential origin candidate was found
- `2`: usage error, missing dependencies, or every target failed

## Limitations

- Candidate IPs are not confirmed origins and require manual verification.
- Historical passive DNS can be stale.
- Public-source, DNS and active-verification requests can be logged; passive-first does not mean undetected.
- Tor routing in this version covers public-source web requests only, not DNS or active verification.

## Development

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
python -m pytest -q
python flaretracer.py --self-test
python flaretracer.py --version
python flaretracer.py --help
```

## Citation

The archived Zenodo DOI currently applies to FlareTracer v3.2.2:

> Khan, Muhammad Huzaifa. *FlareTracer: Passive-First Cloudflare Origin IP Discovery for Authorized Security Testing* (Version 3.2.2). Zenodo. https://doi.org/10.5281/zenodo.25186334

## Safety

Use FlareTracer only on systems you own or have explicit written permission to assess. The author is not responsible for misuse.

## License

MIT. See [LICENSE](LICENSE).
