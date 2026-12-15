# FlareTracer

**Passive-first Cloudflare origin candidate discovery for authorized bug bounty, OSINT and penetration testing.**

[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-4.0.0-green.svg)](https://github.com/huzaifa818/FlareTracer/releases)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25186334.svg)](https://doi.org/10.5281/zenodo.25186334)

FlareTracer v4.0.0 checks public sources first, including Certificate Transparency logs and passive DNS, then resolves the hostnames it finds and scores candidate IPs by the evidence behind them. It is designed for domains you own or are explicitly authorized to assess.

A candidate IP is evidence, not proof of the real origin. Shared hosting and stale DNS records can point to unrelated servers, so always verify a result inside your authorized scope before acting on it.

## Features

- Passive sources: crt.sh, CertSpotter, AnubisDB, RapidDNS, HackerTarget, AlienVault OTX and ViewDNS
- Optional API sources: Censys, Shodan and SecurityTrails
- Cloudflare IP filtering with live Cloudflare ranges and ASN enrichment
- Evidence-based confidence scoring for every candidate IP
- Text, JSON, CSV, HTML and PDF reports
- Multiple targets in one run, with an optional scope allowlist file
- Optional DNS wordlist expansion, off by default, with wildcard DNS filtering
- Provider and scan caps so large passive-DNS answers cannot make a run crawl
- Optional Tor routing for web requests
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
flaretracer 4.0.0
```

### Docker

```bash
docker build -t flaretracer .
docker run --rm flaretracer --version
docker run --rm flaretracer -t example.com --confirm-scope
```

## Quick start

Only test a domain you own or have written permission to test. `--confirm-scope` is required on every scan.

```bash
python flaretracer.py -t example.com --confirm-scope
```

Save a machine-readable report:

```bash
python flaretracer.py -t example.com --confirm-scope --output json --output-file report.json
```

Other report formats:

```bash
python flaretracer.py -t example.com --confirm-scope --output html --output-file report.html
python flaretracer.py -t example.com --confirm-scope --output pdf --output-file report.pdf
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

`--help`, `--version` and `--update` work before the scan dependencies are installed.

## Useful options

- `--resolve-subdomains` also resolves wordlist names using DNS only. It is off by default. Wildcard DNS is detected first and wildcard answers are filtered out.
- `--wordlist FILE` uses a custom subdomain wordlist and requires `--resolve-subdomains`.
- `--refresh-cf-ranges` forces a fresh download of Cloudflare IP ranges. The cached list normally refreshes after 7 days.
- `--quiet` gives plain output with no banner or colours.
- `--no-color` keeps the layout without colours.
- `--tor` routes web requests through a local Tor SOCKS5 proxy. Install the optional dependency first with `pip install PySocks`. DNS lookups still use your normal resolver in this version, so Tor does not make a scan anonymous.

## Exit codes

- `0`: at least one origin candidate was found
- `1`: the run finished but no candidate was found
- `2`: usage error, or every target failed

## Limitations

- Candidate IPs are not confirmed origins and require manual verification.
- Historical passive DNS can be stale.
- Public-source and DNS requests can be logged; passive-first does not mean undetected.
- Tor routing in this version covers web requests, not DNS resolution.

## Development

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
python -m pytest -q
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
