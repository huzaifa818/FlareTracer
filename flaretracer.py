#!/usr/bin/env python3
"""
FlareTracer — Cloudflare origin IP discovery (authorized scope only)

Author: huzaifa818
Version: 3.3.0
License: MIT
Repository: https://github.com/huzaifa818/FlareTracer

Usage:
    python flaretracer.py -t example.com --confirm-scope
    python flaretracer.py -t example.com --confirm-scope --output json
    python flaretracer.py -t example.com --confirm-scope --passive-only
    python flaretracer.py -t example.com --confirm-scope --tor
    python flaretracer.py -t example.com --confirm-scope --wordlist subs.txt
    python flaretracer.py -t example.com --confirm-scope --censys-token XXX
"""
from __future__ import annotations

import argparse
import atexit
import concurrent.futures as cf
import ipaddress
import json
import os
import random
import signal
import socket
import string
import sys
import threading
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

def _run_update() -> int:
    """Update FlareTracer: git pull in a clone, else print download link."""
    import subprocess
    here = Path(__file__).resolve().parent
    repo = "https://github.com/huzaifa818/FlareTracer"
    if (here / ".git").exists():
        try:
            remote = subprocess.check_output(["git","-C",str(here),"remote","get-url","origin"],text=True).strip()
            status = subprocess.check_output(["git","-C",str(here),"status","--porcelain","--untracked-files=no"],text=True).strip()
        except Exception as e:
            print(f"Update check failed: {e}\nDownload: {repo}"); return 1
        if "huzaifa818/FlareTracer" not in remote:
            print(f"Git remote is not FlareTracer ({remote}). Not pulling.\nDownload: {repo}"); return 1
        if status:
            print("Local changes found. Commit or stash them first, update cancelled."); return 1
        print("Updating FlareTracer...")
        r = subprocess.run(["git","-C",str(here),"pull","--ff-only"])
        if r.returncode == 0:
            print("FlareTracer is up to date. Run: pip install -r requirements.txt")
        return r.returncode
    print(f"Not a git clone. Download the latest version:\n{repo}/archive/refs/heads/main.zip")
    return 0

if sys.argv[1:] in (["--update"], ["update"]):
    sys.exit(_run_update())

import dns.exception
import dns.resolver
import requests
import urllib3
from requests.adapters import HTTPAdapter
from rich.align import Align
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text
from urllib3.util.retry import Retry

# ═══════════════════════════════════════════════════════════════════════════
# CONFIG
# ═══════════════════════════════════════════════════════════════════════════

VERSION = "3.3.0"
CF_ASN = "AS13335"
DEFAULT_THREADS = 10
HTTP_TIMEOUT = 20
RATE_LIMIT_DELAY = 0.25
MAX_SUBDOMAIN_DISPLAY = 50
MAX_BRUTEFORCE = 1500

CACHE_DIR = Path(os.environ.get("CLOUDFAIL_CACHE", Path.home() / ".cache" / "cloudfail"))
CACHE_DIR.mkdir(parents=True, exist_ok=True)
CF_RANGES_CACHE = CACHE_DIR / "cf-ranges.txt"

CF_IPS_V4_URL = "https://www.cloudflare.com/ips-v4"
CF_IPS_V6_URL = "https://www.cloudflare.com/ips-v6"
CF_API_URL = "https://api.cloudflare.com/client/v4/ips"

CF_RANGES_FALLBACK: List[str] = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
    "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
    "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
    "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29",
    "2c0f:f248::/32",
]

DEFAULT_WORDLIST: List[str] = """
www mail ftp smtp pop imap webmail email admin administrator
api dev staging stage test testing uat prod production demo sandbox
app apps portal dashboard console manage manager panel cpanel
blog blogs forum forums support help helpdesk tickets kb
shop store cart payment payments checkout billing invoice
cdn static assets media images img files download docs doc wiki
git jenkins ci cd build deploy devops
vpn remote proxy gateway gw firewall
db database mysql postgres redis
monitor monitoring status stats metrics
backup backups bak old new v1 v2 v3 beta alpha
internal intranet corp corporate office
dns ns1 ns2 mx mx1 smtp1
web web1 web2 host server host1
mobile m api1 api2
""".split()

BANNER = r"""
███████╗██╗      █████╗ ██████╗ ███████╗
██╔════╝██║     ██╔══██╗██╔══██╗██╔════╝
█████╗  ██║     ███████║██████╔╝█████╗
██╔══╝  ██║     ██╔══██║██╔══██╗██╔══╝
██║     ███████╗██║  ██║██║  ██║███████╗
╚═╝     ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝
████████╗██████╗  █████╗  ██████╗███████╗██████╗
╚══██╔══╝██╔══██╗██╔══██╗██╔════╝██╔════╝██╔══██╗
   ██║   ██████╔╝███████║██║     █████╗  ██████╔╝
   ██║   ██╔══██╗██╔══██║██║     ██╔══╝  ██╔══██╗
   ██║   ██║  ██║██║  ██║╚██████╗███████╗██║  ██║
   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚══════╝╚═╝  ╚═╝
""".strip()

DISCLAIMER = (
    "[bold red]LEGAL:[/bold red] For authorized security testing only. "
    "You must own the target or have written permission. "
    "Unauthorized use may violate law (CFAA, PECA, etc.).\n"
)

# ═══════════════════════════════════════════════════════════════════════════
# LOGGER
# ═══════════════════════════════════════════════════════════════════════════

console = Console(highlight=False)
log_console = console
_DEBUG = False
_QUIET = False
_RICH_OUTPUT = True


def _ts() -> str:
    return time.strftime("%H:%M:%S")


def _fmt(msg: str) -> str:
    return escape(str(msg))


def info(msg: str) -> None:
    if not _QUIET:
        log_console.print(f"[dim]{_ts()}[/dim] [cyan]{_fmt(msg)}[/cyan]")


def success(msg: str) -> None:
    if not _QUIET:
        log_console.print(f"[dim]{_ts()}[/dim] [bold green]✓[/bold green] {_fmt(msg)}")


def warn(msg: str) -> None:
    if not _QUIET:
        log_console.print(f"[dim]{_ts()}[/dim] [bold yellow]![/bold yellow] {_fmt(msg)}")


def error(msg: str) -> None:
    log_console.print(f"[dim]{_ts()}[/dim] [bold red]✗[/bold red] {_fmt(msg)}")


def debug(msg: str) -> None:
    if _DEBUG:
        log_console.print(f"[dim]{_ts()} [DEBUG] {_fmt(msg)}[/dim]")


def debug_exc(exc: BaseException, ctx: str = "") -> None:
    if not _DEBUG:
        return
    prefix = f"[{ctx}] " if ctx else ""
    log_console.print(f"[dim]{_ts()} [TRACE] {_fmt(prefix)}{type(exc).__name__}: {_fmt(str(exc))}[/dim]")
    if exc.__traceback__:
        tb = "".join(traceback.format_tb(exc.__traceback__))
        log_console.print(f"[dim]{_fmt(tb)}[/dim]")


def section(title: str) -> None:
    """Phase heading: green line both sides, title centred in purple.

    Like the original FlareTracer output:
        ──────── Phase 1: Target Init ────────
    """
    if _QUIET:
        return
    if _RICH_OUTPUT:
        log_console.print(Rule(Text(title, style="bold magenta"),
                               characters="─", style="bold green"))
    else:
        log_console.print(f"[*] {title}")


def print_banner() -> None:
    console.print(Text(BANNER, style="bold bright_red"))
    console.print(
        f"[bold cyan]FlareTracer v{VERSION}[/bold cyan]  "
        "[dim]|[/dim]  [green]passive-first origin discovery[/green]  "
        "[dim]|[/dim]  [yellow]authorized assessment only[/yellow]")
    console.print(
        "[dim]CT logs + passive DNS -> candidate origin IPs behind "
        "Cloudflare. A candidate is evidence, not proof.[/dim]\n")
    console.print(DISCLAIMER)


# ═══════════════════════════════════════════════════════════════════════════
# HTTP CLIENT
# ═══════════════════════════════════════════════════════════════════════════

_UA = "Mozilla/5.0 (X11; Linux x86_64; rv:124.0) Gecko/20100101 Firefox/124.0"
_DEFAULT_HEADERS = {
    "User-Agent": _UA,
    "Accept": "application/json, text/html, */*",
    "Accept-Language": "en-US,en;q=0.9",
}

_rate_lock = threading.Lock()
_last_req_time = 0.0
_ssl_verify = True
_session: Optional[requests.Session] = None


def _rate_wait() -> None:
    global _last_req_time
    with _rate_lock:
        now = time.monotonic()
        wait = (_last_req_time + RATE_LIMIT_DELAY) - now
        if wait > 0:
            time.sleep(wait)
        _last_req_time = time.monotonic()


def _build_session(proxies: Optional[Dict[str, str]] = None) -> requests.Session:
    s = requests.Session()
    retry = Retry(
        total=2, connect=2, read=2, status=0,
        backoff_factor=0.5,
        allowed_methods=["GET", "POST"],
        raise_on_status=False,
    )
    s.mount("http://", HTTPAdapter(max_retries=retry))
    s.mount("https://", HTTPAdapter(max_retries=retry))
    s.headers.update(_DEFAULT_HEADERS)
    if proxies:
        s.proxies.update(proxies)
    return s


def _get_session() -> requests.Session:
    global _session
    if _session is None:
        _session = _build_session()
    return _session


def _close_session() -> None:
    global _session
    if _session is not None:
        try:
            _session.close()
        except Exception:
            pass
        _session = None


atexit.register(_close_session)


def set_ssl_verify(verify: bool) -> None:
    global _ssl_verify, _session
    _ssl_verify = verify
    if not verify:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    _close_session()


def configure_tor(host: str = "127.0.0.1", port: int = 9050) -> bool:
    global _session
    try:
        import socks  # noqa: F401
    except ImportError:
        error("[Tor] PySocks missing. Run: pip install PySocks")
        return False
    try:
        socket.create_connection((host, port), timeout=3).close()
    except OSError as exc:
        error(f"[Tor] No SOCKS proxy listening on {host}:{port}. Start Tor first.")
        debug_exc(exc, "tor-port-check")
        return False
    _close_session()
    _session = _build_session(proxies={
        "http": f"socks5h://{host}:{port}",
        "https": f"socks5h://{host}:{port}",
    })
    return True


def http_get(url: str, params: Optional[Dict[str, Any]] = None,
             headers: Optional[Dict[str, str]] = None,
             timeout: int = HTTP_TIMEOUT) -> requests.Response:
    _rate_wait()
    debug(f"GET {url} {params or ''}")
    h = dict(_DEFAULT_HEADERS)
    if headers:
        h.update(headers)
    return _get_session().get(url, params=params, headers=h,
                              timeout=timeout, verify=_ssl_verify)


def http_post(url: str, json_body: Optional[Any] = None,
              headers: Optional[Dict[str, str]] = None,
              timeout: int = HTTP_TIMEOUT) -> requests.Response:
    _rate_wait()
    debug(f"POST {url}")
    h = dict(_DEFAULT_HEADERS)
    if headers:
        h.update(headers)
    return _get_session().post(url, json=json_body, headers=h,
                               timeout=timeout, verify=_ssl_verify)


# ═══════════════════════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════════════════════

def strip_wildcard(name: str) -> str:
    name = name.strip().lower()
    if name.startswith("*."):
        name = name[2:]
    return name


def is_subdomain_of(name: str, domain: str) -> bool:
    n = name.strip().lower().rstrip(".")
    d = domain.strip().lower().rstrip(".")
    if not n or not d:
        return False
    return n == d or n.endswith("." + d)


def valid_ipv4(s: str) -> bool:
    try:
        ipaddress.IPv4Address(s)
        return True
    except (ipaddress.AddressValueError, ValueError):
        return False


def clean_names(raw: List[str], domain: str) -> List[str]:
    out: Set[str] = set()
    for n in raw:
        n = strip_wildcard(str(n))
        if not n or " " in n:
            continue
        if is_subdomain_of(n, domain):
            out.add(n)
    return sorted(out)


def clean_ips(raw: List[str]) -> List[str]:
    out: Set[str] = set()
    for ip in raw:
        ip = str(ip).strip()
        if valid_ipv4(ip) and not ip.startswith(("127.", "10.", "192.168.", "169.254.")):
            out.add(ip)
    return sorted(out)


# ═══════════════════════════════════════════════════════════════════════════
# CLOUDFLARE RANGES
# ═══════════════════════════════════════════════════════════════════════════

_cf_networks: Optional[List[ipaddress._BaseNetwork]] = None
_cf_lock = threading.Lock()


def _parse_networks(cidrs: List[str]) -> List[ipaddress._BaseNetwork]:
    nets = []
    for c in cidrs:
        try:
            nets.append(ipaddress.ip_network(c, strict=False))
        except ValueError:
            continue
    return nets


def _download_cf_ranges() -> List[str]:
    ranges: List[str] = []
    try:
        r = http_get(CF_API_URL, timeout=15)
        if r.status_code == 200:
            data = r.json()
            if data.get("success"):
                res = data.get("result", {})
                ranges.extend(res.get("ipv4_cidrs", []))
                ranges.extend(res.get("ipv6_cidrs", []))
    except Exception as exc:
        debug_exc(exc, "cf-api")

    if not ranges:
        for url in (CF_IPS_V4_URL, CF_IPS_V6_URL):
            try:
                r = http_get(url, timeout=15)
                if r.status_code == 200:
                    ranges.extend(l.strip() for l in r.text.splitlines() if l.strip())
            except Exception as exc:
                debug_exc(exc, f"cf-fetch {url}")

    if ranges:
        try:
            CF_RANGES_CACHE.write_text("\n".join(ranges) + "\n", encoding="utf-8")
        except OSError:
            pass
        return ranges
    return []


def load_cf_ranges(force_update: bool = False) -> List[str]:
    if force_update or not CF_RANGES_CACHE.exists():
        warn("Downloading Cloudflare IP ranges...")
        fresh = _download_cf_ranges()
        if fresh:
            success(f"Saved {len(fresh)} Cloudflare CIDRs.")
            return fresh
        warn("Download failed — using built-in fallback.")
        return list(CF_RANGES_FALLBACK)
    try:
        raw = [l.strip() for l in CF_RANGES_CACHE.read_text(encoding="utf-8").splitlines() if l.strip()]
        if raw:
            return raw
    except OSError:
        pass
    return list(CF_RANGES_FALLBACK)


def is_cf_ip(ip: str, cidrs: List[str]) -> bool:
    global _cf_networks
    if _cf_networks is None:
        with _cf_lock:
            if _cf_networks is None:
                _cf_networks = _parse_networks(cidrs)
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _cf_networks)


# ═══════════════════════════════════════════════════════════════════════════
# DNS RESOLVER
# ═══════════════════════════════════════════════════════════════════════════

_tls = threading.local()


def _resolver() -> dns.resolver.Resolver:
    r = getattr(_tls, "resolver", None)
    if r is None:
        r = dns.resolver.Resolver(configure=False)
        r.nameservers = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
        r.lifetime = 5.0
        r.timeout = 3.0
        _tls.resolver = r
    return r


def _resolve_doh(hostname: str) -> Optional[str]:
    """DNS-over-HTTPS fallback for networks that block direct UDP DNS
    to public resolvers (corporate proxies, restricted VMs)."""
    for url in ("https://dns.google/resolve",
                "https://cloudflare-dns.com/dns-query"):
        try:
            r = http_get(url, params={"name": hostname, "type": "A"},
                         headers={"Accept": "application/dns-json"},
                         timeout=8)
            if r.status_code != 200:
                continue
            for ans in r.json().get("Answer", []):
                if ans.get("type") == 1 and valid_ipv4(str(ans.get("data", ""))):
                    return str(ans["data"])
            return None
        except Exception as exc:
            debug_exc(exc, f"doh {hostname}")
    return None


def resolve_host(hostname: str, retries: int = 1) -> Optional[str]:
    hostname = hostname.strip()
    if not hostname:
        return None
    for attempt in range(retries + 1):
        try:
            for rdata in _resolver().resolve(hostname, "A"):
                return str(rdata)
            return None
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return None
        except (dns.resolver.NoNameservers, dns.resolver.Timeout,
                dns.exception.DNSException):
            if attempt < retries:
                time.sleep(0.3)
    # Direct UDP DNS unreachable: fall back to DNS-over-HTTPS.
    return _resolve_doh(hostname)


def resolve_bulk(hosts: List[str], max_workers: int = DEFAULT_THREADS) -> Dict[str, Optional[str]]:
    results: Dict[str, Optional[str]] = {}
    if not hosts:
        return results
    with cf.ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {ex.submit(resolve_host, h): h for h in hosts}
        for fut in cf.as_completed(futures):
            h = futures[fut]
            try:
                results[h] = fut.result()
            except Exception as exc:
                debug_exc(exc, f"resolve {h}")
                results[h] = None
    return results


def has_wildcard(domain: str) -> bool:
    probe = "".join(random.choices(string.ascii_lowercase + string.digits, k=24))
    return resolve_host(f"{probe}.{domain}") is not None


# ═══════════════════════════════════════════════════════════════════════════
# SOURCES
# ═══════════════════════════════════════════════════════════════════════════

def src_crtsh(domain: str) -> List[str]:
    names: List[str] = []
    for url in (f"https://crt.sh/?q=%.{domain}&output=json",
                f"https://crt.sh/?q={domain}&output=json"):
        for attempt in range(3):
            try:
                r = http_get(url, timeout=45)
                if r.status_code == 200:
                    try:
                        data = r.json()
                    except ValueError:
                        break
                    for entry in data:
                        for n in str(entry.get("name_value", "")).split("\n"):
                            if n.strip():
                                names.append(n)
                    if names:
                        return clean_names(names, domain)
                    break
                elif r.status_code in (429, 500, 502, 503, 504):
                    time.sleep(2 ** attempt)
                else:
                    break
            except Exception as exc:
                debug_exc(exc, "crtsh")
                time.sleep(2 ** attempt)
    return clean_names(names, domain)


def src_certspotter(domain: str) -> List[str]:
    try:
        r = http_get("https://api.certspotter.com/v1/issuances", params={
            "domain": domain, "include_subdomains": "true", "expand": "dns_names",
        }, timeout=30)
        if r.status_code != 200:
            return []
        names: List[str] = []
        for cert in r.json():
            for n in cert.get("dns_names", []) or []:
                names.append(n)
        return clean_names(names, domain)
    except Exception as exc:
        debug_exc(exc, "certspotter")
        return []


def src_anubisdb(domain: str) -> List[str]:
    try:
        r = http_get(f"https://jldc.me/anubis/subdomains/{domain}", timeout=20)
        if r.status_code != 200:
            return []
        data = r.json()
        if isinstance(data, list):
            return clean_names(data, domain)
    except Exception as exc:
        debug_exc(exc, "anubisdb")
    return []


def src_rapiddns(domain: str) -> List[str]:
    try:
        import re
        r = http_get(f"https://rapiddns.io/subdomain/{domain}?full=1&down=1",
                     headers={"Accept": "text/html"}, timeout=20)
        if r.status_code != 200:
            return []
        pattern = r"<td>([a-zA-Z0-9._-]+\." + re.escape(domain) + r"\.?)</td>"
        matches = re.findall(pattern, r.text)
        return clean_names(matches, domain)
    except Exception as exc:
        debug_exc(exc, "rapiddns")
        return []


def src_hackertarget(domain: str) -> Tuple[List[str], List[str]]:
    names: List[str] = []
    ips: List[str] = []
    try:
        r = http_get(f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout=15)
        text = r.text.strip()
        if r.status_code != 200 or text.lower().startswith(("error", "api count")):
            return names, ips
        for line in text.splitlines():
            parts = line.strip().split(",")
            if len(parts) == 2:
                names.append(parts[0])
                ips.append(parts[1])
    except Exception as exc:
        debug_exc(exc, "hackertarget")
    return clean_names(names, domain), clean_ips(ips)


def src_alienvault(domain: str) -> List[str]:
    try:
        r = http_get(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
            timeout=20,
        )
        if r.status_code != 200:
            return []
        ips: List[str] = []
        for entry in r.json().get("passive_dns", []):
            ips.append(entry.get("address", ""))
        return clean_ips(ips)
    except Exception as exc:
        debug_exc(exc, "alienvault")
        return []


def src_viewdns(domain: str) -> List[str]:
    try:
        import re
        r = http_get(f"https://viewdns.info/iphistory/?domain={domain}",
                     headers={"Accept": "text/html"}, timeout=15)
        if r.status_code != 200:
            return []
        candidates = re.findall(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", r.text)
        return clean_ips(candidates)
    except Exception as exc:
        debug_exc(exc, "viewdns")
        return []


def src_censys(domain: str, token: str) -> List[str]:
    if not token:
        return []
    ips: List[str] = []
    headers = {"Authorization": f"Bearer {token}",
               "Accept": "application/json",
               "Content-Type": "application/json"}
    query = f'services.tls.certificates.leaf_data.names: "{domain}"'
    page_token: Optional[str] = None
    for _ in range(5):
        body: Dict[str, Any] = {"query": query, "page_size": 100, "fields": ["host.ip"]}
        if page_token:
            body["page_token"] = page_token
        try:
            r = http_post("https://api.platform.censys.io/v3/global/search/query",
                          json_body=body, headers=headers, timeout=30)
        except Exception as exc:
            debug_exc(exc, "censys")
            break
        if r.status_code == 401:
            warn("[Censys] Auth failed (401).")
            break
        if r.status_code == 403:
            warn("[Censys] 403 — free tier cannot use search API.")
            break
        if r.status_code != 200:
            warn(f"[Censys] HTTP {r.status_code}")
            break
        data = r.json()
        for hit in data.get("results", []) or []:
            ip = (hit.get("host") or {}).get("ip")
            if ip:
                ips.append(ip)
        page_token = data.get("page_token")
        if not page_token:
            break
    return clean_ips(ips)


def src_shodan(domain: str, key: str) -> List[str]:
    if not key:
        return []
    try:
        r = http_get("https://api.shodan.io/shodan/host/search",
                     params={"key": key, "query": f"ssl.cert.subject.cn:{domain}"},
                     timeout=25)
        if r.status_code != 200:
            return []
        ips = [m.get("ip_str") for m in r.json().get("matches", []) if m.get("ip_str")]
        return clean_ips(ips)
    except Exception as exc:
        debug_exc(exc, "shodan")
        return []


def src_securitytrails(domain: str, key: str) -> List[str]:
    if not key:
        return []
    try:
        r = http_get(f"https://api.securitytrails.com/v1/domain/{domain}/subdomains",
                     headers={"APIKEY": key}, timeout=25)
        if r.status_code != 200:
            return []
        return [f"{s}.{domain}" for s in r.json().get("subdomains", []) if s]
    except Exception as exc:
        debug_exc(exc, "securitytrails")
        return []


def gather_all_sources(domain: str, censys: Optional[str],
                       shodan: Optional[str], st: Optional[str]) -> Dict[str, Any]:
    names: Set[str] = set()
    ips: Set[str] = set()
    source_status: Dict[str, Dict[str, Any]] = {}
    ip_sources: Dict[str, Set[str]] = {}

    def run_crtsh(): return ("crtsh", src_crtsh(domain))
    def run_certspotter(): return ("certspotter", src_certspotter(domain))
    def run_anubis(): return ("anubisdb", src_anubisdb(domain))
    def run_rapid(): return ("rapiddns", src_rapiddns(domain))
    def run_ht():
        n, i = src_hackertarget(domain)
        return ("hackertarget", {"names": n, "ips": i})
    def run_otx(): return ("alienvault", src_alienvault(domain))
    def run_vd(): return ("viewdns", src_viewdns(domain))

    tasks = [run_crtsh, run_certspotter, run_anubis, run_rapid, run_ht, run_otx, run_vd]
    with cf.ThreadPoolExecutor(max_workers=5) as ex:
        futures = [ex.submit(t) for t in tasks]
        for fut in cf.as_completed(futures):
            try:
                src, result = fut.result()
            except Exception as exc:
                debug_exc(exc, "source")
                continue
            if isinstance(result, dict):
                got_names = list(result.get("names", []))
                got_ips = list(result.get("ips", []))
            elif src in ("alienvault", "viewdns"):
                got_names, got_ips = [], list(result)
            else:
                got_names, got_ips = list(result), []
            names.update(got_names)
            ips.update(got_ips)
            for ip in got_ips:
                ip_sources.setdefault(ip, set()).add(src)
            source_status[src] = {
                "status": "results" if (got_names or got_ips) else "no results",
                "names": len(set(got_names)), "ips": len(set(got_ips)),
            }
            info(f"[{src}] {len(set(got_names))} names, {len(set(got_ips))} IPs")

    for src, key, fn, kind in (
            ("censys", censys, src_censys, "ips"),
            ("shodan", shodan, src_shodan, "ips"),
            ("securitytrails", st, src_securitytrails, "names")):
        if not key:
            source_status[src] = {"status": "skipped (no key)",
                                  "names": 0, "ips": 0}
            continue
        got = fn(domain, key)  # type: ignore[operator]
        if kind == "ips":
            ips.update(got)
            for ip in got:
                ip_sources.setdefault(ip, set()).add(src)
            source_status[src] = {"status": "results" if got else "no results",
                                  "names": 0, "ips": len(set(got))}
        else:
            names.update(got)
            source_status[src] = {"status": "results" if got else "no results",
                                  "names": len(set(got)), "ips": 0}
        info(f"[{src}] {len(set(got))} {kind}")

    return {"names": sorted(names), "ips": sorted(ips),
            "source_status": source_status,
            "ip_sources": {k: sorted(v) for k, v in ip_sources.items()}}


# ═══════════════════════════════════════════════════════════════════════════
# ASN ENRICHMENT
# ═══════════════════════════════════════════════════════════════════════════

_asn_cache: Dict[str, str] = {}
_asn_lock = threading.Lock()


def asn_lookup(ip: str) -> str:
    with _asn_lock:
        if ip in _asn_cache:
            return _asn_cache[ip]
    try:
        r = http_get(f"https://api.hackertarget.com/aslookup/?q={ip}", timeout=10)
        if r.status_code == 200 and "," in r.text:
            parts = r.text.strip().split(",")
            if len(parts) >= 2:
                val = parts[1].strip().strip('"')
                with _asn_lock:
                    _asn_cache[ip] = val
                return val
    except Exception as exc:
        debug_exc(exc, f"asn {ip}")
    with _asn_lock:
        _asn_cache[ip] = "UNKNOWN"
    return "UNKNOWN"


def evidence_score(cf_status: str, sources: Set[str], asn: str) -> Tuple[int, str]:
    """Transparent evidence score (0-95), NOT a calibrated probability.

    Base reflects classification only; agreeing independent sources and
    live DNS resolution raise the score, so a single stale passive-DNS
    record no longer outranks a multi-source live candidate.
    """
    src = {x for x in sources if x}
    if cf_status == "yes":
        return 95, "inside Cloudflare ranges"
    if "targetdns" in src:
        return 95, "target itself resolves to this address"
    reasons: List[str] = []
    if cf_status == "likely":
        score = 30
        reasons.append("ASN is Cloudflare but address outside published ranges")
    else:
        score = 40
        reasons.append("outside Cloudflare ranges")
    extra = max(0, len(src) - 1)
    if extra:
        add = min(36, 12 * extra)
        score += add
        reasons.append(f"{len(src)} agreeing sources (+{add})")
    if "dns" in src:
        score += 15
        reasons.append("hostname currently resolves here (+15)")
    if asn and asn != "UNKNOWN":
        score += 5
        reasons.append("ASN identified (+5)")
    return max(5, min(95, score)), "; ".join(reasons)


def enrich_ips(ips: List[str], cidrs: List[str],
               ip_sources: Optional[Dict[str, Set[str]]] = None
               ) -> List[Dict[str, str]]:
    ip_sources = ip_sources or {}
    out: List[Dict[str, str]] = []
    non_cf: List[str] = []
    for ip in dict.fromkeys(ips):
        if is_cf_ip(ip, cidrs):
            score, why = evidence_score("yes", ip_sources.get(ip, set()), CF_ASN)
            out.append({"ip": ip, "asn": CF_ASN, "cf": "yes",
                        "confidence": str(score), "evidence": why})
        else:
            non_cf.append(ip)

    def _one(ip: str) -> Dict[str, str]:
        a = asn_lookup(ip)
        status = "likely" if CF_ASN.lower() in a.lower() else "no"
        score, why = evidence_score(status, ip_sources.get(ip, set()), a)
        return {"ip": ip, "asn": a, "cf": status,
                "confidence": str(score), "evidence": why}

    if non_cf:
        with cf.ThreadPoolExecutor(max_workers=5) as ex:
            futures = [ex.submit(_one, ip) for ip in non_cf]
            for f in cf.as_completed(futures):
                try:
                    out.append(f.result())
                except Exception as exc:
                    debug_exc(exc, "enrich")
    return out


# ═══════════════════════════════════════════════════════════════════════════
# SCAN RESULT + PHASES
# ═══════════════════════════════════════════════════════════════════════════

@dataclass
class ScanResult:
    target: str
    resolved_ip: Optional[str] = None
    is_cf: Optional[bool] = None
    ct_names: List[str] = field(default_factory=list)
    subdomain_hits: List[Dict[str, Any]] = field(default_factory=list)
    candidate_ips: Set[str] = field(default_factory=set)
    enriched: List[Dict[str, str]] = field(default_factory=list)
    source_status: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    ip_sources: Dict[str, Set[str]] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "resolved_ip": self.resolved_ip,
            "behind_cloudflare": self.is_cf,
            "ct_names": self.ct_names,
            "subdomain_hits": self.subdomain_hits,
            "candidate_ips": sorted(self.candidate_ips),
            "enriched": self.enriched,
            "potential_origins": [e for e in self.enriched if e["cf"] != "yes"],
            "source_status": self.source_status,
        }


def phase_init(target: str, cidrs: List[str]) -> ScanResult:
    section("Phase 1: Target Init")
    result = ScanResult(target)
    ip = resolve_host(target, retries=2)
    if not ip:
        error(f"Cannot resolve {target}")
        sys.exit(2)
    result.resolved_ip = ip
    result.is_cf = is_cf_ip(ip, cidrs)
    info(f"{target} → {ip}")
    if result.is_cf:
        success("Behind Cloudflare — proceeding with origin discovery")
    else:
        warn("NOT behind Cloudflare — the resolved IP itself is the origin")
        result.candidate_ips.add(ip)
        result.ip_sources.setdefault(ip, set()).add("targetdns")
        asn = asn_lookup(ip)
        score, why = evidence_score("no", {"targetdns"}, asn)
        result.enriched.append({
            "ip": ip, "asn": asn, "cf": "no",
            "confidence": str(score), "evidence": why,
        })
    return result


def phase_passive(result: ScanResult, censys: Optional[str],
                  shodan: Optional[str], st: Optional[str]) -> None:
    section("Phase 2: Passive Recon")
    data = gather_all_sources(result.target, censys, shodan, st)
    result.ct_names = data["names"]
    result.candidate_ips.update(data["ips"])
    result.source_status = data.get("source_status", {})
    for ip, srcs in data.get("ip_sources", {}).items():
        result.ip_sources.setdefault(ip, set()).update(srcs)
    info(f"Passive: {len(data['names'])} names, {len(data['ips'])} IPs")


def phase_bruteforce(result: ScanResult, wordlist: List[str],
                     threads: int, cidrs: List[str]) -> None:
    section("Phase 3: Subdomain Resolution")
    if not wordlist:
        warn("Wordlist empty — skipping bruteforce")
        return
    if len(wordlist) > MAX_BRUTEFORCE:
        warn(f"Wordlist {len(wordlist)} > {MAX_BRUTEFORCE}, capping")
        wordlist = wordlist[:MAX_BRUTEFORCE]

    hosts: Set[str] = set(result.ct_names)
    for sub in wordlist:
        sub = strip_wildcard(sub)
        if sub:
            hosts.add(f"{sub}.{result.target}")
    hosts_list = sorted(hosts)
    info(f"Resolving {len(hosts_list)} hostnames (threads={threads})")

    if has_wildcard(result.target):
        warn("Wildcard DNS detected — bruteforce results may be noise")

    resolved = resolve_bulk(hosts_list, max_workers=threads)
    hits: List[Dict[str, Any]] = []
    for host, ip in resolved.items():
        if not ip:
            continue
        in_cf = is_cf_ip(ip, cidrs)
        result.candidate_ips.add(ip)
        result.ip_sources.setdefault(ip, set()).add("dns")
        hits.append({"host": host, "ip": ip, "behind_cloudflare": in_cf})
    hits.sort(key=lambda h: (h["behind_cloudflare"], h["host"]))
    result.subdomain_hits = hits
    non_cf = sum(1 for h in hits if not h["behind_cloudflare"])
    info(f"{len(hits)} resolved — {non_cf} not behind CF")


def phase_enrich(result: ScanResult, cidrs: List[str]) -> None:
    section("Phase 4: Enrichment")
    if not result.candidate_ips:
        warn("No candidate IPs to enrich")
        return
    info(f"Enriching {len(result.candidate_ips)} IPs")
    enriched = enrich_ips(list(result.candidate_ips), cidrs, result.ip_sources)
    seen = {e["ip"] for e in enriched}
    for e in result.enriched:
        if e["ip"] not in seen:
            enriched.append(e)
    for e in enriched:
        e["sources"] = ", ".join(sorted(result.ip_sources.get(e["ip"], []))) or "-"
    result.enriched = enriched
    origins = [e for e in enriched if e["cf"] != "yes"]
    if origins:
        success(f"{len(origins)} potential origin IPs")
    else:
        warn("No non-CF IPs found")


# ═══════════════════════════════════════════════════════════════════════════
# RENDERING
# ═══════════════════════════════════════════════════════════════════════════

def _confidence_label(conf: int) -> str:
    if conf >= 80:
        return "strong"
    if conf >= 65:
        return "high"
    if conf >= 45:
        return "moderate"
    return "low"


def _confidence_style(conf: int, is_cf: bool) -> str:
    if is_cf:
        return "dim"
    if conf >= 80:
        return "bold green"
    if conf >= 65:
        return "green"
    if conf >= 45:
        return "bold yellow"
    return "yellow"


def _render_plain(result: ScanResult, origins: List[Dict[str, str]]) -> None:
    """Plain fallback for pipes/redirects: no banner, no colours, no boxes."""
    print(f"FlareTracer v{VERSION} | {result.target}")
    print(f"Cloudflare: {'yes' if result.is_cf else 'no'}")
    print(f"Resolved IP: {result.resolved_ip or 'N/A'}")
    print(f"Passive names: {len(result.ct_names)}  "
          f"Subdomain hits: {len(result.subdomain_hits)}  "
          f"Candidate IPs: {len(result.candidate_ips)}")
    for row in sorted(result.enriched,
                      key=lambda r: (r["cf"] == "yes",
                                     -int(r["confidence"]))):
        kind = "cloudflare_edge" if row["cf"] == "yes" else "origin_candidate"
        print(f"{row['ip']}  {kind}  {row['confidence']}%  "
              f"ASN:{row['asn']}  [{row.get('sources', '-')}]")
    if origins:
        best = max(origins, key=lambda r: int(r["confidence"]))
        print(f"Best candidate: {best['ip']} ({best['confidence']}%)")
    else:
        print("No origin candidates found.")


def render(result: ScanResult, fmt: str, out_file: Optional[str]) -> None:
    data = result.to_dict()
    origins = [e for e in result.enriched if e["cf"] != "yes"]
    if fmt == "json":
        # Machine output stays clean: JSON only on stdout.
        text = json.dumps(data, indent=2, sort_keys=True)
        print(text)
        if out_file:
            Path(out_file).write_text(text, encoding="utf-8")
        return

    if not _RICH_OUTPUT:
        _render_plain(result, origins)
    else:
        console.print()
        cf_text = "yes" if result.is_cf else "no"
        target_info = Text()
        target_info.append("Target            ", style="bold")
        target_info.append(f"{result.target}\n", style="bold cyan")
        target_info.append("Cloudflare        ", style="bold")
        target_info.append(f"{cf_text}\n",
                    style="bold green" if result.is_cf else "bold red")
        target_info.append("Target addresses  ", style="bold")
        target_info.append(f"{result.resolved_ip or 'N/A'}\n")
        target_info.append("Passive names     ", style="bold")
        target_info.append(f"{len(result.ct_names)}\n")
        target_info.append("Subdomain hits    ", style="bold")
        target_info.append(f"{len(result.subdomain_hits)}\n")
        target_info.append("Origin candidates ", style="bold")
        target_info.append(str(len(origins)),
                    style="bold green" if origins else "dim")
        console.print(Panel(target_info, title="[bold]Target[/bold]",
                            border_style="cyan", expand=False))
    
        if result.source_status:
            sources = Table(title="Passive sources", title_style="bold cyan", title_justify="center",
                            header_style="bold magenta", border_style="dim",
                            expand=False, padding=(0, 1), show_lines=True)
            sources.add_column("Source", overflow="fold")
            sources.add_column("Status", overflow="fold")
            sources.add_column("Names", justify="right")
            sources.add_column("IPs", justify="right")
            for name, st in sorted(result.source_status.items()):
                status = str(st.get("status", ""))
                style = ("green" if status == "results"
                         else "red" if status.startswith("error") else "dim")
                sources.add_row(Text(str(name)), Text(status, style=style),
                                Text(str(st.get("names", 0))),
                                Text(str(st.get("ips", 0))))
            console.print(sources)

        table = Table(title="IP evidence", title_style="bold cyan", title_justify="center",
                      header_style="bold magenta", border_style="cyan",
                      expand=False, padding=(0, 1), show_lines=True)
        table.add_column("IP", style="bold", min_width=16, overflow="fold")
        table.add_column("Type", overflow="fold")
        table.add_column("Confidence", justify="left", overflow="fold")
        table.add_column("ASN", max_width=28, overflow="fold")
        table.add_column("Sources", max_width=22, overflow="fold")
        ordered = sorted(result.enriched,
                         key=lambda r: (r["cf"] == "yes",
                                        -int(r["confidence"])))
        for row in ordered:
            conf = int(row["confidence"])
            is_cf = row["cf"] == "yes"
            bar = "█" * round(conf / 20) + "░" * (5 - round(conf / 20))
            kind = ("Cloudflare edge" if is_cf
                    else "★ origin candidate" if row["cf"] == "no"
                    else "★ maybe origin")
            table.add_row(
                Text(str(row["ip"]),
                     style="dim" if is_cf else "bold green"),
                Text(kind, style="dim" if is_cf else "bold green"),
                Text(f"{bar} {conf}% {_confidence_label(conf)}",
                     style=_confidence_style(conf, is_cf)),
                Text(str(row["asn"])),
                Text(str(row.get("sources", "-")).replace(", ", " · ")),
            )
        if not ordered:
            table.add_row("-", "No candidate addresses found", "-", "-", "-")
        console.print(table)

        if result.subdomain_hits:
            cap = MAX_SUBDOMAIN_DISPLAY
            shown = result.subdomain_hits[:cap]
            t = Table(title=f"Resolved subdomains ({len(shown)}/"
                            f"{len(result.subdomain_hits)})",
                      title_style="bold cyan", title_justify="center", header_style="bold magenta",
                      border_style="dim", expand=False, padding=(0, 1), show_lines=True)
            t.add_column("Host", style="cyan", max_width=42, overflow="fold")
            t.add_column("IP", overflow="fold")
            t.add_column("Type", justify="center", overflow="fold")
            for h in shown:
                tag = ("[red]Cloudflare[/red]" if h["behind_cloudflare"]
                       else "[bold green]★ origin?[/bold green]")
                t.add_row(Text(str(h["host"])), Text(str(h["ip"])), tag)
            console.print(t)
            if len(result.subdomain_hits) > cap:
                info(f"{len(result.subdomain_hits) - cap} more — "
                     "use --output json")

        if origins:
            best = max(origins, key=lambda r: int(r["confidence"]))
            summary = Text()
            summary.append(f"{len(origins)} potential origin candidate(s) "
                           "found.\n", style="bold green")
            summary.append("Best candidate: ", style="bold")
            summary.append(str(best["ip"]), style="bold green")
            summary.append(f"  ({best['confidence']}% "
                           f"{_confidence_label(int(best['confidence']))}, "
                           f"sources: {best.get('sources', '-')})\n")
            summary.append("Validate only within your written authorization; "
                           "shared hosting and stale DNS can mislead.",
                           style="dim")
            border = "green"
        else:
            summary = Text("No origin candidates found. The target may be "
                           "fully behind Cloudflare, or passive sources "
                           "have no history yet.", style="yellow")
            border = "yellow"
        console.print(Panel(summary, title="[bold]Summary[/bold]",
                            border_style=border, expand=False))
        console.print()

    if out_file:
        lines = [f"FlareTracer v{VERSION} — {result.target}", "=" * 60,
                 f"Resolved IP : {result.resolved_ip}",
                 f"Behind CF   : {result.is_cf}", "",
                 "# Potential Origin IPs"]
        for e in origins:
            lines.append(f"  {e['ip']:18s} ASN:{e['asn']:12s} "
                         f"CF:{e['cf']:8s} Conf:{e['confidence']}%")
        lines += ["", "# Subdomain Hits"]
        for h in result.subdomain_hits:
            tag = "CF" if h["behind_cloudflare"] else "ORIGIN?"
            lines.append(f"  [{tag:7s}] {h['host']:50s} {h['ip']}")
        Path(out_file).write_text("\n".join(lines) + "\n", encoding="utf-8")
        info(f"Results saved to {out_file}")


# ═══════════════════════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════════════════════

def _positive_int(v: str) -> int:
    try:
        i = int(v)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an integer: {v}")
    if i < 1:
        raise argparse.ArgumentTypeError(f"must be > 0: {v}")
    return i


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="flaretracer",
        description="FlareTracer v3 — Cloudflare origin IP discovery (authorized only)",
    )
    p.add_argument("-t", "--target", required=True, help="Target domain (e.g. example.com)")
    p.add_argument("--confirm-scope", action="store_true", required=True,
                   help="[REQUIRED] Confirm you have authorization to test this target")
    p.add_argument("--passive-only", action="store_true",
                   help="Skip subdomain bruteforce, only passive sources")
    p.add_argument("--wordlist", metavar="FILE",
                   help="Custom wordlist file (one subdomain per line)")
    p.add_argument("--threads", type=_positive_int, default=DEFAULT_THREADS,
                   help=f"Threads for DNS (default {DEFAULT_THREADS})")
    p.add_argument("--output", choices=["text", "json"], default="text")
    p.add_argument("--output-file", metavar="PATH", help="Save results to file")
    p.add_argument("--censys-token", metavar="TOKEN",
                   default=os.environ.get("CENSYS_TOKEN"),
                   help="Censys PAT (paid plan). Env: CENSYS_TOKEN")
    p.add_argument("--shodan-key", metavar="KEY",
                   default=os.environ.get("SHODAN_KEY"),
                   help="Shodan API key. Env: SHODAN_KEY")
    p.add_argument("--securitytrails-key", metavar="KEY",
                   default=os.environ.get("SECURITYTRAILS_KEY"),
                   help="SecurityTrails API key. Env: SECURITYTRAILS_KEY")
    p.add_argument("--tor", action="store_true", help="Route through Tor SOCKS5 (127.0.0.1:9050)")
    p.add_argument("--no-verify-ssl", action="store_true",
                   help="Disable SSL verification")
    p.add_argument("--update-ranges", action="store_true",
                   help="Force re-download of Cloudflare IP ranges")
    p.add_argument("--debug", action="store_true", help="Verbose debug output")
    p.add_argument("--quiet", action="store_true", help="Only print results")
    p.add_argument("--no-color", action="store_true", help="Disable colored output")
    p.add_argument("--update", action="store_true", help="Update FlareTracer to the latest version")
    p.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    return p


def _sigint(sig: int, frame: Any) -> None:
    console.print("\n[yellow]Interrupted[/yellow]")
    sys.exit(130)


def load_wordlist(path: Optional[str]) -> List[str]:
    if path:
        try:
            content = Path(path).read_text(encoding="utf-8", errors="ignore")
            return [line.strip() for line in content.splitlines() if line.strip()]
        except FileNotFoundError:
            warn(f"Wordlist not found: {path}")
            return []
    return list(DEFAULT_WORDLIST)


def main() -> None:
    global _DEBUG, _QUIET, _RICH_OUTPUT
    args = build_parser().parse_args()

    _DEBUG = args.debug
    machine = args.output == "json"
    _QUIET = args.quiet or machine
    no_color = args.no_color or bool(os.environ.get("NO_COLOR"))
    _RICH_OUTPUT = sys.stdout.isatty()
    globals()["console"] = Console(no_color=no_color, highlight=False)
    # Logs never pollute machine/plain stdout.
    globals()["log_console"] = (
        Console(stderr=True, no_color=no_color, highlight=False)
        if (machine or not _RICH_OUTPUT) else console)
    signal.signal(signal.SIGINT, _sigint)

    if not _QUIET and _RICH_OUTPUT:
        print_banner()
    if not args.confirm_scope:
        error("--confirm-scope is required")
        sys.exit(2)

    if args.no_verify_ssl:
        set_ssl_verify(False)
        warn("SSL verification disabled")

    if args.tor:
        if not configure_tor():
            error("Tor setup failed — aborting")
            sys.exit(2)
        success("Tor routing enabled")

    cidrs = load_cf_ranges(force_update=args.update_ranges)
    if not cidrs:
        error("No Cloudflare ranges available")
        sys.exit(2)
    info(f"Loaded {len(cidrs)} Cloudflare CIDRs")

    result = phase_init(args.target, cidrs)
    phase_passive(result, args.censys_token, args.shodan_key, args.securitytrails_key)

    if args.passive_only:
        info("--passive-only: skipping bruteforce")
    else:
        wl = load_wordlist(args.wordlist)
        phase_bruteforce(result, wl, args.threads, cidrs)

    phase_enrich(result, cidrs)
    render(result, args.output, args.output_file)

    origins = [e for e in result.enriched if e["cf"] != "yes"]
    sys.exit(0 if origins else 1)


if __name__ == "__main__":
    main()
