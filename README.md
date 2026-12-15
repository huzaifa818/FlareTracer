# FlareTracer

### Find the origin behind Cloudflare, with evidence, not guesses.

**Passive-first Cloudflare origin candidate discovery with optional authorized verification for bug bounty, OSINT and penetration testing.**

[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-5.0.2-green.svg)](https://github.com/huzaifa818/FlareTracer/releases)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25227400.svg)](https://doi.org/10.5281/zenodo.25227400)

When a site sits behind Cloudflare, its public DNS usually shows Cloudflare edge IPs instead of the origin server. FlareTracer v5.0.2 looks for origin candidates in public evidence first: Certificate Transparency logs, passive DNS, URLScan, Wayback CDX, SPF/MX records, JavaScript assets and optional API sources. It resolves the hostnames it finds, filters known CDN ranges, scores candidate IPs and can optionally verify non-CDN candidates with Host-header, SNI, HTML, TLS-certificate and favicon checks.

A candidate IP is evidence, not proof of the real origin. Shared hosting and stale DNS can point to unrelated servers. Even a high verification score needs manual confirmation inside your authorized scope before you act on it.

## Features

- Passive sources: crt.sh, CertSpotter, AnubisDB, RapidDNS, HackerTarget, AlienVault OTX, ViewDNS, URLScan, Wayback CDX, subdomain.center and SPF/MX
- Optional API sources: Censys, Shodan, SecurityTrails and DNSDumpster
- Shodan InternetDB enrichment for candidate IPv4 addresses, with `--no-shodan-internetdb` to disable it
- Cloudflare range filtering with a 7-day cache, CDN/WAF fingerprinting, ASN enrichment and DNS-over-HTTPS fallback when direct DNS is blocked
- Scan profiles: `researcher`, `pentester`, `bugbounty`, `enterprise`, `automation`
- Optional active verification with `--active`; common-port checks with `--ports`
- Optional `/24` neighbour checks around verified candidates with `--scan-neighbors`
- Optional JavaScript recon with `--js-recon`
- Optional DNS wordlist expansion with wildcard-answer filtering
- Text, JSON, HTML, CSV, SARIF, Markdown, PDF and nuclei-template reports
- Multiple targets, target files, batch concurrency and a scope allowlist
- Provider, hostname, candidate, worker, batch and neighbour caps so a run stays bounded
- Optional plugins, webhook summary and Ed25519 report signing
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
python flaretracer.py --self-test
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
python flaretracer.py --self-test
python flaretracer.py --help
```

Expected output:

```text
FlareTracer 5.0.2
✓ Self-test passed (v5.0.2).
```

### Optional PDF and signing support

PDF reports need `reportlab`. Report signing needs `cryptography`.

```bash
pip install "reportlab>=4.0" "cryptography>=41.0.0"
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
python flaretracer.py -t example.com --confirm-scope --active --profile pentester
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
python flaretracer.py -t example.com --confirm-scope --output nuclei --output-file templates.yaml
python flaretracer.py -t example.com --confirm-scope --output pdf --output-file report.pdf
python flaretracer.py -t example.com --confirm-scope --output md --output-file report.md
python flaretracer.py -t example.com --confirm-scope --output csv --output-file report.csv
```

Multiple targets:

```bash
python flaretracer.py -t example.com -t example.org --confirm-scope --output json --output-file reports.json
```

Target file, one authorized domain per line:

```bash
python flaretracer.py --targets-file targets.txt --confirm-scope --batch-concurrency 3
```

Scope allowlist, one authorized root domain per line in `scope.txt`:

```bash
python flaretracer.py -t app.example.com --confirm-scope --scope-file scope.txt
```

## Profiles

Profiles change active-verification scoring weights, confirmation thresholds and neighbour limits.

| Profile | Intended use |
| --- | --- |
| `researcher` | Balanced default |
| `pentester` | Slightly lower confirmation threshold, more neighbours |
| `bugbounty` | Favicon evidence weighted more, widest neighbour cap |
| `enterprise` | Strictest thresholds, favicon evidence ignored |
| `automation` | Favicon evidence weighted most, smallest neighbour cap |

```bash
python flaretracer.py -t example.com --confirm-scope --active --profile bugbounty
```

## Optional API keys and secrets

The tool works without any API key. Secrets are read from environment variables only, never from command-line flags, so they do not leak into shell history or process listings.

```bash
export SHODAN_KEY="your-key"
export CENSYS_TOKEN="your-token"
export SECURITYTRAILS_KEY="your-key"
export DNSDUMPSTER_KEY="your-key"
export FLARETRACER_SIGN_KEY="64-hex-character-ed25519-private-key"
export FLARETRACER_WEBHOOK_URL="https://your-webhook.example/secret-path"
```

Signed report example:

```bash
python flaretracer.py -t example.com --confirm-scope --output json --output-file report.json --sign
```

This writes `report.json` and `report.json.sig`. If `FLARETRACER_SIGN_KEY` is not set, a one-off key is used and the signature cannot be tied to a reusable identity.

Webhook example:

```bash
python flaretracer.py -t example.com --confirm-scope --webhook
```

The webhook URL is never printed by the tool.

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
- `--scan-neighbors` checks nearby `/24` addresses around verified candidates. This is active probing and needs the same authorization.
- `--js-recon` fetches JavaScript assets and extracts endpoints and hostnames.
- `--resolve-subdomains` expands names with a DNS wordlist and filters wildcard answers.
- `--wordlist FILE` uses a custom subdomain wordlist.
- `--workers N` sets concurrent workers, from 1 to 30.
- `--batch-concurrency N` sets parallel targets in batch mode, from 1 to 5.
- `--refresh-cf-ranges` forces a fresh download of Cloudflare IP ranges. The cache normally refreshes after 7 days. `--update-ranges` is a legacy alias.
- `--ci` gives quiet output and GitHub Actions annotations.
- `--quiet` suppresses banner and progress output.
- `--no-color` gives plain output without colours. `NO_COLOR` is also honoured.
- `--no-cache` does not save scan history.
- `--plugin-dir DIR` loads local Python plugins with a `fetch(domain)` function. Plugin files are code and run with your privileges, so only load plugins you trust.

## Tor mode

```bash
python flaretracer.py -t example.com --confirm-scope --tor
```

Tor mode routes web requests through a local Tor SOCKS5 proxy with remote DNS, and DNS lookups use DNS-over-HTTPS through Tor. Direct-IP, SNI, port and neighbour checks cannot go through Tor safely, so `--tor` refuses to combine with `--active`, `--ports` or `--scan-neighbors` instead of leaking those checks outside Tor.

Tor mode reduces direct network exposure for the supported passive checks. It does not make a scan undetectable: public sources still see the queried domain, and timing or account-linked API keys can still identify activity.

## Exit codes

- `0`: at least one potential origin candidate was found
- `1`: the run finished but no potential origin candidate was found
- `2`: usage error, missing dependencies, or every target failed

## Limitations

- Candidate IPs are not confirmed origins and require manual verification.
- Historical passive DNS can be stale.
- Public-source, DNS and active-verification requests can be logged; passive-first does not mean undetected.
- Active verification and neighbour checks contact candidate IPs directly and must stay inside authorized scope.
- Plugins execute local code; review them before use.

## Development

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,pdf,sign]"
python -m pytest -q
python flaretracer.py --self-test
python flaretracer.py --version
python flaretracer.py --help
```

## Citation

The archived Zenodo DOI for FlareTracer v5.0.2 is [10.5281/zenodo.25227400](https://doi.org/10.5281/zenodo.25227400) (concept DOI for all versions: [10.5281/zenodo.25186333](https://doi.org/10.5281/zenodo.25186333)):

> Khan, Muhammad Huzaifa. *FlareTracer: Passive-First Cloudflare Origin IP Discovery for Authorized Security Testing* (Version 5.0.2). Zenodo. https://doi.org/10.5281/zenodo.25227400

## Safety

Use FlareTracer only on systems you own or have explicit written permission to assess. The author is not responsible for misuse.

## License

MIT. See [LICENSE](LICENSE).
