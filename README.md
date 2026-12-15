<div align="center">

<img src="docs/logo.svg" alt="FlareTracer logo" width="140">

# FlareTracer

### Passive-First Cloudflare Origin Discovery

**Public evidence first. CDN ranges filtered. Candidates scored. Nothing active runs without confirmed scope. Use `--strict-passive` for no direct HTTP to the target.**

[![Tests](https://github.com/huzaifa818/FlareTracer/actions/workflows/tests.yml/badge.svg)](https://github.com/huzaifa818/FlareTracer/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-2dd4bf.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-38bdf8.svg)](#requirements)
[![Version](https://img.shields.io/badge/version-5.1.1-2dd4bf.svg)](https://github.com/huzaifa818/FlareTracer/releases)
[![Profiles](https://img.shields.io/badge/profiles-5-38bdf8.svg)](#profiles)
[![Reports](https://img.shields.io/badge/report%20formats-8-2dd4bf.svg)](#reports)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25227400.svg)](https://doi.org/10.5281/zenodo.25227400)

[Install](#install) &middot; [Usage](#usage) &middot; [Profiles](#profiles) &middot; [Sources](#passive-sources) &middot; [Reports](#reports) &middot; [Roadmap](#roadmap) &middot; [Safety](#safety)

</div>

> **Authorized security testing only.** Every scan requires `--confirm-scope`. Only test a domain you own or have written permission to test.

When a site sits behind Cloudflare, its public DNS usually shows Cloudflare edge IPs instead of the origin server. FlareTracer v5.1.1 looks for origin candidates in public evidence first: Certificate Transparency logs, passive DNS, URLScan, Wayback CDX, SPF/MX records, JavaScript assets and optional API sources. It resolves the hostnames it finds, filters known CDN ranges, scores candidate IPs and can optionally verify non-CDN candidates with Host-header, SNI, HTML, TLS-certificate and favicon checks.

A candidate IP is evidence, not proof of the real origin. Shared hosting and stale DNS can point to unrelated servers. Even a high verification score needs manual confirmation inside your authorized scope before you act on it.

## Table of Contents

- [Features](#features)
- [How It Works](#how-it-works)
- [Requirements](#requirements)
- [Install](#install)
- [Configuration](#configuration)
- [Usage](#usage)
- [Options](#options)
- [Profiles](#profiles)
- [Passive Sources](#passive-sources)
- [Reports](#reports)
- [Updating](#updating)
- [Tor Mode](#tor-mode)
- [Allowed / Not Allowed](#allowed--not-allowed)
- [Roadmap](#roadmap)
- [Exit Codes](#exit-codes)
- [Limitations](#limitations)
- [Troubleshooting](#troubleshooting)
- [Project Structure](#project-structure)
- [Tests](#tests)
- [Contributing and Security](#contributing-and-security)
- [Citation](#citation)
- [Safety](#safety)
- [License](#license)
- [Author](#author)

## Features

- **Passive-first:** 11 public sources checked before anything touches the target, including Certificate Transparency logs, passive DNS, URLScan, Wayback CDX and SPF/MX records
- **Optional API sources:** Censys, Shodan, SecurityTrails and DNSDumpster, with keys read from environment variables only
- **Evidence scoring:** candidate IPs are scored from the evidence behind them, so strong and weak leads are easy to tell apart
- **CDN filtering:** Cloudflare ranges are filtered with a 7-day cache, plus CDN/WAF fingerprinting and ASN enrichment
- **DNS-over-HTTPS fallback:** resolution keeps working when direct DNS is blocked
- **5 scan profiles:** `researcher`, `pentester`, `bugbounty`, `enterprise`, `automation`
- **Optional active verification:** `--active` runs Host-header, SNI, HTML, TLS-certificate and favicon checks against non-CDN candidates
- **Neighbour checks:** optional `/24` checks around verified candidates with `--scan-neighbors`
- **JavaScript recon:** `--js-recon` fetches JavaScript assets and extracts endpoints and hostnames
- **8 report formats:** text, JSON, HTML, CSV, SARIF, Markdown, PDF and nuclei templates, with clean machine-readable stdout
- **Batch mode:** multiple targets, target files, batch concurrency and a scope allowlist
- **Bounded runs:** provider, hostname, candidate, worker, batch and neighbour caps keep every run under control
- **Plugins, webhook, signing:** optional local plugins, a webhook summary and Ed25519 report signing
- **Self-update:** `python flaretracer.py --update` fully syncs the latest `main` branch, even when the version number is unchanged

## How It Works

```mermaid
flowchart LR
    T[Target domain<br/>--confirm-scope] --> S[Passive Sources<br/>CT logs | passive DNS<br/>URLScan | Wayback | SPF/MX]
    S --> H[Hostnames found]
    H --> D[Resolve<br/>DNS + DoH fallback]
    D --> F[CDN Filter<br/>Cloudflare ranges, 7-day cache]
    F --> C[Candidate IPs<br/>evidence scoring + ASN]
    C --> V{--active?}
    V -- no --> R[Report<br/>8 formats]
    V -- yes --> A[Active Verification<br/>Host header | SNI | HTML<br/>TLS cert | favicon]
    A --> R
```

## Requirements

| Requirement | Why |
|---|---|
| Python 3.10+ (CI tests 3.10, 3.11, 3.12) | FlareTracer itself |
| git | Clone this repo; `--update` syncs the latest `main`, backing up local changes in git stash first |
| `reportlab` (optional) | PDF reports |
| `cryptography` (optional) | Ed25519 report signing |
| Local Tor SOCKS5 proxy (optional) | `--tor` mode |
| API keys (optional) | Censys, Shodan, SecurityTrails, DNSDumpster sources; the tool works without any key |

## Install

Use a virtual environment so the tool's packages stay separate from your system Python.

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
FlareTracer 5.1.1
✓ Self-test passed (v5.1.1).
```

### Optional PDF and signing support

```bash
pip install "reportlab>=4.0" "cryptography>=41.0.0"
```

### Docker

```bash
docker build -t flaretracer .
docker run --rm flaretracer --version
docker run --rm flaretracer -t example.com --confirm-scope
```

## Configuration

The tool works without any API key. Secrets are read from environment variables only, never from command-line flags, so they do not leak into shell history or process listings.

| Variable | Meaning |
|---|---|
| `SHODAN_KEY` | Shodan API source |
| `CENSYS_TOKEN` | Censys API source |
| `SECURITYTRAILS_KEY` | SecurityTrails API source |
| `DNSDUMPSTER_KEY` | DNSDumpster API source |
| `FLARETRACER_SIGN_KEY` | 64-hex-character Ed25519 private key for report signing |
| `FLARETRACER_WEBHOOK_URL` | Webhook URL for the run summary; never printed by the tool |
| `NO_COLOR` | Set to disable terminal colours |

```bash
export SHODAN_KEY="your-key"
export CENSYS_TOKEN="your-token"
export SECURITYTRAILS_KEY="your-key"
export DNSDUMPSTER_KEY="your-key"
export FLARETRACER_SIGN_KEY="64-hex-character-ed25519-private-key"
export FLARETRACER_WEBHOOK_URL="https://your-webhook.example/secret-path"
```

Shodan InternetDB enrichment for candidate IPv4 addresses runs without a key; disable it with `--no-shodan-internetdb`.

## Usage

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

Signed report:

```bash
python flaretracer.py -t example.com --confirm-scope --output json --output-file report.json --sign
```

This writes `report.json` and `report.json.sig`. If `FLARETRACER_SIGN_KEY` is not set, a one-off key is used and the signature cannot be tied to a reusable identity.

Webhook summary:

```bash
python flaretracer.py -t example.com --confirm-scope --webhook
```

## Options

| Option | What it does |
|---|---|
| `--active` | Host-header, SNI, HTML, TLS-certificate and favicon verification against non-CDN candidates; sends requests directly to candidates, authorized scope only |
| `--ports` | Check common ports during active verification |
| `--scan-neighbors` | Check nearby `/24` addresses around verified candidates; active probing, same authorization needed |
| `--js-recon` | Fetch JavaScript assets and extract endpoints and hostnames |
| `--resolve-subdomains` | Expand names with a DNS wordlist, wildcard answers filtered |
| `--wordlist FILE` | Custom subdomain wordlist |
| `--workers N` | Concurrent workers, 1 to 30 |
| `--batch-concurrency N` | Parallel targets in batch mode, 1 to 5 |
| `--refresh-cf-ranges` | Force a fresh Cloudflare range download; cache normally refreshes after 7 days (`--update-ranges` is a legacy alias) |
| `--no-shodan-internetdb` | Disable Shodan InternetDB enrichment |
| `--ci` | Quiet output with GitHub Actions annotations |
| `--quiet` | Suppress banner and progress output |
| `--no-color` | Plain output without colours (`NO_COLOR` is also honoured) |
| `--no-cache` | Do not save scan history |
| `--plugin-dir DIR` | Load local Python plugins with a `fetch(domain)` function; plugin files are code and run with your privileges, only load plugins you trust |
| `--tor` | Route supported checks through a local Tor SOCKS5 proxy, see [Tor Mode](#tor-mode) |
| `--update` | Fully update to the latest `main` branch, see [Updating](#updating) |
| `--version` / `--self-test` / `--help` | Work before the scan dependencies are installed |

Run `python flaretracer.py --help` for exact flags.

## Profiles

Profiles change active-verification scoring weights, confirmation thresholds and neighbour limits.

| Profile | Intended use |
|---|---|
| `researcher` | Balanced default |
| `pentester` | Slightly lower confirmation threshold, more neighbours |
| `bugbounty` | Favicon evidence weighted more, widest neighbour cap |
| `enterprise` | Strictest thresholds, favicon evidence ignored |
| `automation` | Favicon evidence weighted most, smallest neighbour cap |

```bash
python flaretracer.py -t example.com --confirm-scope --active --profile bugbounty
```

## Passive Sources

11 public sources run without any API key, plus 4 optional API sources. Click a group to expand:

<details>
<summary><b>Certificate Transparency and passive DNS</b></summary>

`crt.sh`, `CertSpotter`, `AnubisDB`, `RapidDNS`, `HackerTarget`, `AlienVault OTX`, `ViewDNS`, `subdomain.center`

</details>

<details>
<summary><b>Web archives and DNS records</b></summary>

`URLScan` (names + page IPs, plus a free favicon-hash pivot via
urlscan response-file hashes, no Shodan key needed), `Wayback CDX`,
`CommonCrawl`, `ThreatMiner` passive DNS, `SPF/MX` records

</details>

<details>
<summary><b>Optional API sources (environment-variable keys)</b></summary>

`Censys`, `Shodan` (cert CN + favicon MMH3 hash pivot), `SecurityTrails` (subdomains + historical A records), `DNSDumpster`

</details>

<details>
<summary><b>Enrichment</b></summary>

Shodan InternetDB for candidate IPv4 addresses (disable with `--no-shodan-internetdb`), ASN enrichment, CDN/WAF fingerprinting, DNS-over-HTTPS fallback when direct DNS is blocked.

</details>

### Validation hints adopted from peer tools

Ideas (not code) reviewed from CloudKill, unwaf, origindive, CF-Hero,
CloudFlair, CloudFail, CloudRecon, hakoriginfinder and favup: favicon-hash
discovery, historical-DNS A records, HTML similarity blended with token
overlap, certificate SAN cardinality as a shared-hosting risk signal, and
bare-IP vs Host-header divergence, free no-key sources
(URLScan page IPs + favicon hash, ThreatMiner, CommonCrawl) and
Shodan InternetDB hostname association as a validation echo. ASN-range / neighbor sweeping and
proxy rotation are deliberately not included: they scan third-party
address space and do not fit the confirmed-scope model. `CONFIRMED`
remains a heuristic label, not proof; manual verification is required.

## Reports

| Format | Command |
|---|---|
| Text | `python flaretracer.py -t example.com --confirm-scope` |
| JSON | `python flaretracer.py -t example.com --confirm-scope --output json --output-file report.json` |
| HTML | `python flaretracer.py -t example.com --confirm-scope --output html --output-file report.html` |
| SARIF | `python flaretracer.py -t example.com --confirm-scope --output sarif --output-file report.sarif` |
| nuclei templates | `python flaretracer.py -t example.com --confirm-scope --output nuclei --output-file templates.yaml` |
| PDF | `python flaretracer.py -t example.com --confirm-scope --output pdf --output-file report.pdf` |
| Markdown | `python flaretracer.py -t example.com --confirm-scope --output md --output-file report.md` |
| CSV | `python flaretracer.py -t example.com --confirm-scope --output csv --output-file report.csv` |

Machine-readable stdout stays clean: progress and log lines go to stderr, so JSON output pipes safely into other tools.

## Updating

Update to the latest `main` branch with one command. Any change pushed to `main` is applied, even when the version number stays the same:

```bash
python flaretracer.py --update
```

In an official git clone, local changes are first backed up with `git stash --include-untracked` (restore with `git stash pop`), diverged local commits are kept on a timestamped `flaretracer-backup-*` branch, then the clone is reset to `origin/main` and verified commit-for-commit. In a ZIP copy, the main archive is downloaded and applied, with differing local files backed up in a `.flaretracer-backup-*` folder. After updating, refresh dependencies if needed:

```bash
pip install -r requirements.txt
```

`--help`, `--version`, `--update` and `--self-test` work before the scan dependencies are installed.

## Tor Mode

```bash
python flaretracer.py -t example.com --confirm-scope --tor
```

Tor mode routes web requests through a local Tor SOCKS5 proxy with remote DNS, and DNS lookups use DNS-over-HTTPS through Tor. Direct-IP, SNI, port and neighbour checks cannot go through Tor safely, so `--tor` refuses to combine with `--active`, `--ports` or `--scan-neighbors` instead of leaking those checks outside Tor.

Tor mode reduces direct network exposure for the supported passive checks. It does not make a scan undetectable: public sources still see the queried domain, and timing or account-linked API keys can still identify activity.

## Allowed / Not Allowed

| ✅ Allowed | ❌ Not allowed |
|---|---|
| Testing systems you own | Testing third-party systems without written authorization |
| Bug bounty programs inside their published scope | Targets outside your confirmed scope |
| Lab / CTF / training environments | Acting on a candidate IP without manual confirmation |
| Client work with a signed scope | Using candidate IPs for extortion or unauthorized access |

## Roadmap

- [x] Evidence-based scoring and DNS-over-HTTPS fallback (v3.3.0)
- [x] Consolidated passive-first engine with `--update` in every release (v4.0.0)
- [x] Broader passive sources and optional active verification (v4.3.2)
- [x] Scan profiles, JavaScript recon, neighbour checks, Tor mode (v5.1.1)
- [x] Zenodo DOI for the v5.0.2 release
- [ ] More passive sources as reliable public feeds appear

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | At least one potential origin candidate was found |
| `1` | The run finished but no potential origin candidate was found |
| `2` | Usage error, missing dependencies, or every target failed |

## Limitations

- Candidate IPs are not confirmed origins and require manual verification.
- Historical passive DNS can be stale.
- Public-source, DNS and active-verification requests can be logged; passive-first does not mean undetected.
- Active verification and neighbour checks contact candidate IPs directly and must stay inside authorized scope.
- Plugins execute local code; review them before use.

## Troubleshooting

**PowerShell blocks venv activation on Windows**
Run this once in the same window, then activate again:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

**Exit code 1 and no candidates**
The run finished correctly; no potential origin candidate was found in the public evidence. That is a result, not a crash. Optional API sources or `--js-recon` may surface more hostnames.

**`--tor` refuses to run with `--active`, `--ports` or `--scan-neighbors`**
That is by design. Direct-IP, SNI, port and neighbour checks cannot go through Tor safely, so FlareTracer refuses the combination instead of leaking those checks outside Tor.

**PDF report fails**
PDF reports need the optional `reportlab` package:

```bash
pip install "reportlab>=4.0"
```

**Report signing fails**
Signing needs the optional `cryptography` package:

```bash
pip install "cryptography>=41.0.0"
```

**Direct DNS is blocked on your network**
FlareTracer falls back to DNS-over-HTTPS automatically. If results still look thin, check that outbound HTTPS is allowed.

**`--update` and local changes**
Local changes no longer block the update: they are backed up in git stash before syncing to `origin/main`. Restore them afterwards with `git stash pop` if you still need them.

## Project Structure

```text
FlareTracer/
  flaretracer.py        the tool: passive sources, scoring, verification, reports
  requirements.txt      runtime dependencies
  pyproject.toml        package metadata and dev extras
  Dockerfile            container build
  tests/                test suite
  .github/workflows/    CI (Python 3.10 / 3.11 / 3.12)
  CITATION.cff          citation metadata
  .zenodo.json          Zenodo archive metadata
  CONTRIBUTING.md       contribution guide
  SECURITY.md           security policy
  LICENSE               MIT
```

## Tests

35 automated tests, run in CI on Python 3.10, 3.11 and 3.12:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,pdf,sign]"
python -m pytest -q
python flaretracer.py --self-test
python flaretracer.py --version
python flaretracer.py --help
```

## Contributing and Security

- Contributions: see [CONTRIBUTING.md](CONTRIBUTING.md). Keep the confirmed-scope requirement intact, add tests, and never commit API keys or real target data.
- Security policy: see [SECURITY.md](SECURITY.md).
- Citation: see [CITATION.cff](CITATION.cff).

## Citation

The archived Zenodo DOI applies to FlareTracer v5.0.2 (concept DOI for all versions: 10.5281/zenodo.25186333):

> Khan, Muhammad Huzaifa. *FlareTracer: Passive-First Cloudflare Origin IP Discovery for Authorized Security Testing* (Version 5.0.2). Zenodo. https://doi.org/10.5281/zenodo.25227400

## Safety

- Only test systems you own or have explicit written permission to assess.
- `--confirm-scope` is required on every scan; active and neighbour checks contact candidate IPs directly.
- API keys, the signing key and the webhook URL live in environment variables only, never in code, flags or reports.
- Candidate IPs are evidence, not proof. Confirm manually inside your authorized scope before acting.

The author is not responsible for misuse.

## License

MIT. See [LICENSE](LICENSE).

## Author

Muhammad Huzaifa Khan ([@huzaifa818](https://github.com/huzaifa818)), cybersecurity researcher, CEH, VAPT / penetration tester.


> **PaaS classification (v5.1.1):** Render/Heroku/Fly.io ASN or header markers (`rndr-id`, `x-render-origin-server`) are classified `PAAS_EDGE` when fronted by a CDN and `PAAS_ORIGIN` when serving directly, never `CDN_EDGE` by baseline-header override. Candidate scoring uses DOES (Differential Origin Echo Scoring): hand-weighted log-odds (expert-set weights, not yet fitted on a ground-truth dataset, so `does_probability` is a model score rather than an empirical probability) over echo clusters with dependence discounts and negative evidence; see `does_probability`/`does_reasons` in reports. `CONFIRMED` / `CONFIRMED_ORIGIN` is a heuristic label (hand-weighted score and cluster thresholds), not proof of origin; manual verification is still required. If ASN lookup fails in passive mode, a target IP behind a CDN is retained as an unverified candidate (`ASN_UNKNOWN_RETAINED`, `is_cdn: false`) instead of being filtered, and a small offline PaaS prefix snapshot (Render) can still classify known PaaS space as `PAAS_EDGE`.
