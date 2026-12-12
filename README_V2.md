# FlareTracer v2.0

FlareTracer v2 is an evidence-based, passive-first assessment layer for identifying
possible origin exposure on domains that you own or are explicitly authorized to test.
The original v3 program remains available as `flaretracer.py`; v2 runs from
`flaretracer_v2.py`.

## What changed in v2

- IPv4 and IPv6 A/AAAA record support.
- Source attribution for each candidate IP.
- Transparent confidence heuristic with Low / Moderate / High / Strong labels.
- Public-IP validation that filters private, loopback, link-local, multicast,
  reserved and documentation addresses.
- Repeatable multi-target runs (up to 25 domains).
- Optional scope allowlist via `--scope-file`.
- JSON, CSV, HTML, PDF and text reports, written atomically.
- ASN enrichment is optional and limited to the first 25 IPv4 candidates.
- DNS worker limits are validated and capped.
- The default mode does not run the built-in wordlist. Use
  `--resolve-subdomains` to opt into DNS-only wordlist resolution.

## Safety and accuracy

Run FlareTracer only against domains you own or have written permission to assess.
Every run requires `--confirm-scope`. For an additional local allowlist, provide
`--scope-file scope.txt`; each line should contain an authorized root domain.
Blank lines and lines beginning with `#` are ignored.

FlareTracer v2 does not perform port scans, HTTP probing of candidate hosts,
exploitation, or WAF bypass. It queries public data sources and performs DNS
resolution only.

A non-Cloudflare IP is **not proof** that it is the origin. Historical passive DNS
may be stale, shared hosting can expose unrelated virtual hosts, and current DNS
answers can change. The confidence score is a transparent heuristic based on
source agreement and current DNS evidence, not a probability or guarantee.

## Windows 11 setup (PowerShell)

```powershell
git clone https://github.com/huzaifa818/FlareTracer.git
cd FlareTracer
git switch v2-development
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

If PowerShell blocks activation for this terminal session, use:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

## Kali Linux / Ubuntu setup

```bash
git clone https://github.com/huzaifa818/FlareTracer.git
cd FlareTracer
git switch v2-development
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## Usage

Basic run:

```bash
python flaretracer_v2.py -t example.com --confirm-scope
```

Passive sources + DNS evidence without the optional wordlist:

```bash
python flaretracer_v2.py -t example.com --confirm-scope --output json --output-file report.json
```

HTML report:

```bash
python flaretracer_v2.py -t example.com --confirm-scope --output html --output-file report.html
```

CSV report:

```bash
python flaretracer_v2.py -t example.com --confirm-scope --output csv --output-file report.csv
```

PDF report:

```bash
python flaretracer_v2.py -t example.com --confirm-scope --output pdf --output-file report.pdf
```

Assess multiple authorized domains:

```bash
python flaretracer_v2.py -t example.com -t example.org --confirm-scope --output json --output-file reports.json
```

Use a scope file:

```text
# scope.txt
example.com
example.org
```

```bash
python flaretracer_v2.py -t app.example.com --confirm-scope --scope-file scope.txt
```

Opt into DNS-only wordlist resolution:

```bash
python flaretracer_v2.py -t example.com --confirm-scope --resolve-subdomains
```

Use optional provider credentials through environment variables:

```powershell
$env:SHODAN_KEY = "your-key"
$env:CENSYS_TOKEN = "your-token"
$env:SECURITYTRAILS_KEY = "your-key"
python flaretracer_v2.py -t example.com --confirm-scope
```

Optional flags:

| Flag | Purpose |
| --- | --- |
| `--workers 8` | Concurrent DNS lookups, range 1-30 |
| `--wordlist FILE` | Custom wordlist; requires `--resolve-subdomains` |
| `--no-asn` | Skip optional IPv4 ASN enrichment |
| `--tor` | Route public-source HTTP requests through local Tor SOCKS5 |
| `--no-verify-ssl` | Disable TLS verification; not recommended |
| `--debug` | Enable legacy engine debug messages |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | One or more potential origin candidates or a current non-Cloudflare target address was found |
| `1` | Scan completed but no potential origin candidate was found |
| `2` | All targets failed or a setup/scope error occurred |

## Tests

Install the development dependency and run the offline tests:

```bash
python -m pip install pytest
python -m pytest tests/ -v
```

Tests do not query external sources or perform live scans.

## Existing v3

The original script and README remain intact on the main branch. To use the
original v3 CLI while on this branch, run `python flaretracer.py --help`.
