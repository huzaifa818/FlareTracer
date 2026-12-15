#!/usr/bin/env python3
"""Internal provider, HTTP, Cloudflare-range and ASN helpers for FlareTracer."""
from __future__ import annotations

import atexit
import html as html_lib
import ipaddress
import re
import os
import socket
import threading
import time
import traceback
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import requests
import urllib3
from requests.adapters import HTTPAdapter
from rich.console import Console
from rich.markup import escape
from urllib3.util.retry import Retry

# ═══════════════════════════════════════════════════════════════════════════
# CONFIG
# ═══════════════════════════════════════════════════════════════════════════

try:
    from _version import __version__ as VERSION
except ImportError:  # pragma: no cover - direct module execution fallback
    VERSION = "4.0.0"
CF_ASN = "AS13335"
DEFAULT_THREADS = 10
HTTP_TIMEOUT = 20
RATE_LIMIT_DELAY = 0.25
MAX_SUBDOMAIN_DISPLAY = 50
MAX_BRUTEFORCE = 1500
MAX_PROVIDER_NAMES = 2000
MAX_PROVIDER_IPS = 2000
CF_CACHE_TTL_SECONDS = 7 * 24 * 60 * 60

CACHE_DIR = Path(os.environ.get("FLARETRACER_CACHE", Path.home() / ".cache" / "flaretracer"))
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
   ______ _                 _______                      
  |  ____| |               |__   __|                     
  | |__  | | __ _ _ __ ___     | |_ __ __ _  ___ ___ _ __ 
  |  __| | |/ _` | '__/ _ \    | | '__/ _` |/ __/ _ \ '__|
  | |    | | (_| | | |  __/    | | | | (_| | (_|  __/ |   
  |_|    |_|\__,_|_|  \___|    |_|_|  \__,_|\___\___|_| 

          by huzaifa818  |  MIT License
          For authorized security testing only
"""

DISCLAIMER = (
    "[bold red]LEGAL:[/bold red] For authorized security testing only. "
    "You must own the target or have written permission. "
    "Unauthorized use may violate law (CFAA, PECA, etc.).\n"
)

# ═══════════════════════════════════════════════════════════════════════════
# LOGGER
# ═══════════════════════════════════════════════════════════════════════════

console = Console()
_DEBUG = False
_QUIET = False


def _ts() -> str:
    return time.strftime("%H:%M:%S")


def _fmt(msg: str) -> str:
    return escape(str(msg))


def info(msg: str) -> None:
    if not _QUIET:
        console.print(f"[dim]{_ts()}[/dim] [cyan]{_fmt(msg)}[/cyan]")


def success(msg: str) -> None:
    if not _QUIET:
        console.print(f"[dim]{_ts()}[/dim] [bold green]✓[/bold green] {_fmt(msg)}")


def warn(msg: str) -> None:
    if not _QUIET:
        console.print(f"[dim]{_ts()}[/dim] [bold yellow]![/bold yellow] {_fmt(msg)}")


def error(msg: str) -> None:
    console.print(f"[dim]{_ts()}[/dim] [bold red]✗[/bold red] {_fmt(msg)}")


def debug(msg: str) -> None:
    if _DEBUG:
        console.print(f"[dim]{_ts()} [DEBUG] {_fmt(msg)}[/dim]")


def debug_exc(exc: BaseException, ctx: str = "") -> None:
    if not _DEBUG:
        return
    prefix = f"[{ctx}] " if ctx else ""
    console.print(f"[dim]{_ts()} [TRACE] {_fmt(prefix)}{type(exc).__name__}: {_fmt(str(exc))}[/dim]")
    if exc.__traceback__:
        tb = "".join(traceback.format_tb(exc.__traceback__))
        console.print(f"[dim]{_fmt(tb)}[/dim]")


def section(title: str) -> None:
    if not _QUIET:
        console.rule(f"[bold blue]{_fmt(title)}[/bold blue]")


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


def _redact_params(params: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Mask credential-like query parameters before debug logging."""
    safe = dict(params or {})
    for key in list(safe):
        if any(secret in key.lower() for secret in ("key", "token", "secret", "password", "auth")):
            safe[key] = "[REDACTED]"
    return safe


def http_get(url: str, params: Optional[Dict[str, Any]] = None,
             headers: Optional[Dict[str, str]] = None,
             timeout: int = HTTP_TIMEOUT) -> requests.Response:
    _rate_wait()
    debug(f"GET {url} {_redact_params(params)}")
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


def clean_names(raw: List[str], domain: str,
                limit: Optional[int] = MAX_PROVIDER_NAMES) -> List[str]:
    """Return in-scope names, deterministically capped to bound DNS work."""
    out: Set[str] = set()
    for n in raw:
        n = strip_wildcard(str(n))
        if not n or " " in n:
            continue
        if is_subdomain_of(n, domain):
            out.add(n)
    names = sorted(out)
    if limit is not None:
        names = names[:max(0, limit)]
    return names


def is_public_ip(value: str) -> bool:
    """True only for globally routable unicast addresses."""
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return False
    return bool(address.is_global and not (
        address.is_private or address.is_loopback or address.is_link_local
        or address.is_multicast or address.is_reserved or address.is_unspecified
    ))


def clean_ips(raw: List[str],
              limit: Optional[int] = MAX_PROVIDER_IPS) -> List[str]:
    """Return only public IPs; private/reserved/documentation ranges are dropped."""
    out: Set[str] = set()
    for ip in raw:
        ip = str(ip).strip()
        if is_public_ip(ip):
            out.add(ip)
    ips = sorted(out, key=lambda item: (ipaddress.ip_address(item).version, item))
    if limit is not None:
        ips = ips[:max(0, limit)]
    return ips


# ═══════════════════════════════════════════════════════════════════════════
# CLOUDFLARE RANGES
# ═══════════════════════════════════════════════════════════════════════════

_cf_networks: Optional[List[ipaddress._BaseNetwork]] = None
_cf_networks_key: Optional[Tuple[str, ...]] = None
_cf_networks_cache: Dict[Tuple[str, ...], List[ipaddress._BaseNetwork]] = {}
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
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            CF_RANGES_CACHE.write_text("\n".join(ranges) + "\n", encoding="utf-8")
        except OSError:
            pass
        return ranges
    return []


def _read_cf_cache() -> List[str]:
    try:
        return [line.strip() for line in
                CF_RANGES_CACHE.read_text(encoding="utf-8").splitlines() if line.strip()]
    except OSError:
        return []


def load_cf_ranges(force_update: bool = False,
                   max_age_seconds: float = CF_CACHE_TTL_SECONDS) -> List[str]:
    """Load Cloudflare ranges, refreshing a cache older than seven days."""
    cached = _read_cf_cache()
    cache_age: Optional[float] = None
    try:
        cache_age = max(0.0, time.time() - CF_RANGES_CACHE.stat().st_mtime)
    except OSError:
        pass
    cache_fresh = bool(cached and cache_age is not None and cache_age <= max_age_seconds)
    if cached and cache_fresh and not force_update:
        return cached
    if force_update or not cached or not cache_fresh:
        warn("Downloading Cloudflare IP ranges...")
        fresh = _download_cf_ranges()
        if fresh:
            success(f"Saved {len(fresh)} Cloudflare CIDRs.")
            return fresh
        if cached:
            warn("Download failed — using the existing Cloudflare range cache.")
            return cached
        warn("Download failed — using built-in fallback.")
        return list(CF_RANGES_FALLBACK)
    return cached


def is_cf_ip(ip: str, cidrs: List[str]) -> bool:
    """Check an IP against exactly the CIDR list supplied by the caller."""
    global _cf_networks, _cf_networks_key
    key = tuple(cidrs)
    with _cf_lock:
        networks = _cf_networks_cache.get(key)
        if networks is None:
            networks = _parse_networks(list(cidrs))
            _cf_networks_cache[key] = networks
        # Kept for backwards-compatible inspection by older tests/tools.
        _cf_networks = networks
        _cf_networks_key = key
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == net.version and addr in net for net in networks)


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


def extract_viewdns_ips(page: str, domain: str) -> List[str]:
    """Extract only IPs from table rows/lines that mention the target domain.

    ViewDNS pages contain unrelated addresses (site infrastructure, examples,
    navigation data). Scraping every IPv4 address on the page creates false
    origin candidates, so an address is accepted only when its own row or
    line ties it to the requested domain or one of its subdomains.
    """
    domain = domain.strip().lower().rstrip(".")
    chunks = re.findall(r"<tr\b[^>]*>.*?</tr\s*>", page, flags=re.I | re.S)
    if not chunks:
        chunks = page.splitlines()
    candidates: List[str] = []
    domain_pattern = re.compile(
        r"(?<![a-z0-9.-])(?:[a-z0-9-]+\.)*" + re.escape(domain) + r"(?![a-z0-9.-])",
        flags=re.I,
    )
    for chunk in chunks:
        text = html_lib.unescape(re.sub(r"<[^>]+>", " ", chunk))
        if domain_pattern.search(text):
            candidates.extend(re.findall(
                r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text))
    return clean_ips(candidates)


def src_viewdns(domain: str) -> List[str]:
    try:
        r = http_get(f"https://viewdns.info/iphistory/?domain={domain}",
                     headers={"Accept": "text/html"}, timeout=15)
        if r.status_code != 200:
            return []
        return extract_viewdns_ips(r.text, domain)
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




# Default list is deliberately used only when the operator opts into DNS expansion.
def load_wordlist(path: Optional[str]) -> List[str]:
    """Load a custom wordlist, failing loudly instead of scanning with none."""
    if path:
        try:
            content = Path(path).read_text(encoding="utf-8", errors="ignore")
        except OSError as exc:
            raise ValueError(f"Wordlist could not be read: {path} ({exc})") from exc
        words = [line.strip() for line in content.splitlines() if line.strip()]
        if not words:
            raise ValueError(f"Wordlist is empty: {path}")
        return words[:MAX_BRUTEFORCE]
    return list(DEFAULT_WORDLIST[:MAX_BRUTEFORCE])
