# FlareTracer

> **Cloudflare Origin IP Discovery Tool** — authorized security testing only.

[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-3.0.0-green.svg)](https://github.com/huzaifa818/FlareTracer/releases)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25186334.svg)](https://doi.org/10.5281/zenodo.25186334)

<div align="center">
  <pre style="color: #58a6ff; font-family: 'SFMono-Regular', Consolas, 'Liberation Mono', Menlo, monospace; font-size: 14px; line-height: 1.2; background: transparent; text-align: left; display: inline-block;">
   ______ _                 _______                      
  |  ____| |               |__   __|                     
  | |__  | | __ _ _ __ ___     | |_ __ __ _  ___ ___ _ __ 
  |  __| | |/ _` | '__/ _ \    | | '__/ _` |/ __/ _ \ '__|
  | |    | | (_| | | |  __/    | | | | (_| | (_|  __/ |   
  |_|    |_|\__,_|_|  \___|    |_|_|  \__,_|\___\___|_|   
  </pre>
  
  **v3.0.0** | **by huzaifa818** | **MIT License**
</div>

---

## 🌟 Why FlareTracer?

Most tools out there are aggressive and noisy. **FlareTracer** was built with a "Passive-First" approach: it checks public sources first to reduce direct contact with the target. It does not make you undetected — DNS queries and API requests can still be logged.

- 🚀 **Passive-First Recon:** Queries Certificate Transparency & Passive DNS before sending a single packet to the target.
- 🧠 **Smart Filtering:** Automatically identifies and filters Cloudflare IPs using live CF CIDR ranges + ASN lookup.
- 🕵️ **Tor Integration:** Optional SOCKS5 routing for API/HTTP requests only. DNS resolution does **not** go through Tor — it uses public resolvers (1.1.1.1, 8.8.8.8, 9.9.9.9) directly, so `--tor` does not make a scan anonymous.
- 🎯 **High Accuracy:** Confidence scoring system to tell you exactly which IP is the real origin.
- ⚡ **Blazing Fast:** Multi-threaded DNS resolution with rate-limiting to reduce the chance of being blocked. No tool can guarantee you will never be blocked.
- 🐳 **Docker Ready:** Spin it up anywhere in seconds.

## ✨ Features

| Feature | Description |
|---------|-------------|
| **CT Logs** | Pulls subdomains from crt.sh, CertSpotter, AnubisDB, and more. |
| **Passive DNS** | Historical IPs from HackerTarget, AlienVault, ViewDNS, RapidDNS. |
| **API Integrations** | Optional Censys, Shodan, and SecurityTrails support. |
| **Subdomain Bruteforce** | Fast, configurable, and smart-wildcard detection. |
| **Rich CLI UI** | Beautiful terminal output with tables, colors, and progress. |

## ⚠️ Legal Disclaimer

**FlareTracer is for authorized security testing and research only.**

Use this tool **only** on:

- Systems you own
- Systems you have **written permission** to test
- Bug bounty programs where **origin IP discovery is in scope**
- Your own lab / CTF environments

**Do NOT use it to:**

- Attack, scan, or deanonymize any system you don't own
- Bypass Cloudflare protections of third-party services
- Violate any applicable law (CFAA, PECA, GDPR, etc.)

The author (**huzaifa818**) is **not responsible** for any misuse. You are solely responsible for your actions.

---

## 🎯 What It Does

FlareTracer helps identify the **real origin IP** behind a Cloudflare-protected domain using only **passive reconnaissance** and **authorized brute-force**:

- ✅ Certificate Transparency logs (crt.sh, CertSpotter, AnubisDB)
- ✅ Passive DNS (HackerTarget, AlienVault OTX, ViewDNS, RapidDNS)
- ✅ Optional integrations (Censys, Shodan, SecurityTrails)
- ✅ DNS subdomain bruteforce
- ✅ Cloudflare IP range detection
- ✅ ASN enrichment
- ✅ Tor routing for API/HTTP requests (DNS queries do not go through Tor)
- ✅ JSON / text output

**It does NOT exploit or attack.** It only queries public sources and resolves DNS.

---

## 🔍 What problem does it solve?
If you are asking yourself:
- *"How to find the real IP address behind Cloudflare?"*
- *"What is the best alternative to CloudFail or CloudBunny?"*
- *"How to bypass Cloudflare WAF for bug bounty recon?"*
- *"Best OSINT tool for Cloudflare origin IP discovery?"*

**FlareTracer** is the answer. It automates DNS history lookup, Certificate Transparency logs, and passive reconnaissance to find the origin server IP.

### 🏷️ Keywords & Use Cases
- Cloudflare Bypass / WAF Bypass
- Origin IP Discovery & IP History
- Bug Bounty Reconnaissance
- OSINT & Information Gathering
- Subdomain Enumeration (crt.sh, CertSpotter)
- Ethical Hacking & Penetration Testing

## 📦 Installation

### Option 1 — pip

```bash
git clone https://github.com/huzaifa818/FlareTracer.git
cd FlareTracer
python3 -m venv venv        #virtual environment 
source venv/bin/activate    #Activate virtual environment in kali linux or termux
or
venv\Scripts\activate.bat   #Activate virtual environment in windows
pip install -r requirements.txt
#usage
python flaretracer.py -t example.com --confirm-scope
```

### Option 2 — Docker

```bash
git clone https://github.com/huzaifa818/FlareTracer.git
cd FlareTracer
docker build -t flaretracer .
docker run --rm flaretracer -t example.com --confirm-scope
```

### Requirements

- Python **3.10+**
- Internet connection
- Optional: `PySocks` for `--tor`

---

## 🚀 Quick Start

```bash
# Basic passive scan (fastest)
python flaretracer.py -t example.com --confirm-scope --passive-only

# Full scan (passive + subdomain bruteforce)
python flaretracer.py -t example.com --confirm-scope

# JSON output
python flaretracer.py -t example.com --confirm-scope \
    --output json --output-file result.json

# With Tor routing
pip install PySocks
python flaretracer.py -t example.com --confirm-scope --tor

# Custom wordlist
python flaretracer.py -t example.com --confirm-scope --wordlist my_subs.txt

# With Shodan + Censys API
export SHODAN_KEY=your_key
export CENSYS_TOKEN=your_token
python flaretracer.py -t example.com --confirm-scope
```

**Exit codes:**

| Code | Meaning |
|------|---------|
| `0`  | Scan complete, origin IP(s) found |
| `1`  | Scan complete, no origin IP found |
| `2`  | Error (DNS fail, ranges fail, Tor fail) |

---


## 🔄 Updating

Update FlareTracer to the latest version with one command:

```bash
python flaretracer.py --update
```

If you installed with `git clone`, this pulls the latest version automatically (local changes are never overwritten). If you downloaded the ZIP, it prints the download link for the newest version. After updating, run `pip install -r requirements.txt` again.

Output is a colored banner, scan phases and result tables by default. Use `--quiet` for results only or `--no-color` to disable colors. JSON output stays clean for scripts.

## 📖 CLI Reference

```
usage: flaretracer [-h] -t TARGET --confirm-scope [--passive-only]
                   [--wordlist FILE] [--threads N] [--output {text,json}]
                   [--output-file PATH] [--censys-token TOKEN]
                   [--shodan-key KEY] [--securitytrails-key KEY] [--tor]
                   [--no-verify-ssl] [--update-ranges] [--debug] [--quiet]
```

| Flag | Description |
|------|-------------|
| `-t, --target` | Target domain (required) |
| `--confirm-scope` | Confirm authorization (required) |
| `--passive-only` | Passive sources only (skip bruteforce) |
| `--wordlist FILE` | Custom subdomain wordlist |
| `--threads N` | DNS threads (default 10) |
| `--output {text,json}` | Output format (default text) |
| `--output-file PATH` | Save results to file |
| `--censys-token TOKEN` | Censys PAT (env: `CENSYS_TOKEN`) |
| `--shodan-key KEY` | Shodan API key (env: `SHODAN_KEY`) |
| `--securitytrails-key KEY` | SecurityTrails key (env: `SECURITYTRAILS_KEY`) |
| `--tor` | Route API/HTTP requests through Tor SOCKS5 (127.0.0.1:9050). DNS queries do not go through Tor |
| `--no-verify-ssl` | Disable SSL verification |
| `--update-ranges` | Force re-download Cloudflare IP ranges |
| `--debug` | Verbose debug output |
| `--quiet` | Only print results |

---

## 🔍 How It Works

```
  1. Resolve target → IP → check if Cloudflare
         ↓
  2. Passive recon (CT logs + passive DNS)
         ↓
  3. Subdomain bruteforce (DNS resolution only)
         ↓
  4. Enrichment (CF range + ASN + confidence)
         ↓
  5. Report (potential origins)
```

FlareTracer is **passive-first**. It only sends DNS queries and HTTP requests to public APIs — never to the target.

---

## 🐳 Docker

```bash
docker build -t flaretracer .
docker run --rm flaretracer -t example.com --confirm-scope

# With API keys
docker run --rm \
    -e SHODAN_KEY=your_key \
    -e CENSYS_TOKEN=your_token \
    flaretracer -t example.com --confirm-scope

# Save output to host
docker run --rm -v "$PWD/output:/output" \
    flaretracer -t example.com --confirm-scope \
    --output json --output-file /output/result.json
```

---

## 🧪 Development

```bash
pip install -r requirements.txt pytest
pytest tests/ -v
python flaretracer.py --help
```

---

## 🤝 Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a PR.

**Quick rules:**
- Add tests for new code
- Follow PEP 8
- Never add attack/exploitation features
- One feature per PR

---

## 📚 Citation

If you use FlareTracer in your research, please cite it:

> Khan, Muhammad Huzaifa. *FlareTracer: Passive-First Cloudflare Origin IP Discovery for Authorized Security Testing* (Version 3.2.2). Zenodo. https://doi.org/10.5281/zenodo.25186334

```bibtex
@software{khan_flaretracer_2026,
  author    = {Khan, Muhammad Huzaifa},
  title     = {FlareTracer: Passive-First Cloudflare Origin IP Discovery for Authorized Security Testing},
  version   = {3.2.2},
  year      = {2026},
  publisher = {Zenodo},
  doi       = {10.5281/zenodo.25186334},
  url       = {https://doi.org/10.5281/zenodo.25186334}
}
```

---

## 📄 License

**MIT License** — see [LICENSE](LICENSE).

---

## 👤 Author

**huzaifa818**

- GitHub: [@huzaifa818](https://github.com/huzaifa818)

---

## ⭐ Credits

- Cloudflare IP ranges: [cloudflare.com/ips](https://www.cloudflare.com/ips/)
- Passive sources: crt.sh, CertSpotter, AnubisDB, HackerTarget, AlienVault OTX, ViewDNS, RapidDNS
- Terminal UI: [Rich](https://github.com/Textualize/rich)

---
> **Note:** FlareTracer is a modern, faster, and safer alternative to old tools like *CloudFail*, *CloudBunny*, and *Crimeflare*. It does not use aggressive scanning methods that get your IP banned; instead, it uses purely passive sources and authorized DNS brute-forcing.

## ⚠️ Use Responsibly

This is a **dual-use security tool** for:

- **Owners** auditing their own origin exposure
- **Bug bounty hunters** working within scope
- **Researchers** studying CDN origin leakage

If you use it illegally, that's on **you**.

**Stay legal. Stay ethical. 🛡️**
