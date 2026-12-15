#!/usr/bin/env python3
"""
FlareTracer v4.3.2 — Universal Cloudflare Origin Discovery, Multi-CDN/WAF & SNI Active Verification
Author: huzaifa818 | License: MIT
Repository: https://github.com/huzaifa818/FlareTracer

Optional API keys are read from environment variables only
(SHODAN_KEY, CENSYS_TOKEN, SECURITYTRAILS_KEY); there are deliberately
no command-line key flags, because flag values leak into shell history
and process listings. ``--help``, ``--version`` and ``--update`` work
without any third-party dependencies installed.
"""
from __future__ import annotations

import argparse
import atexit
import concurrent.futures as cf
import csv
import datetime as dt
import difflib
import hashlib
import html
import io
import ipaddress
import json
import os
import random
import re
import signal
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.request
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

# Third-party dependencies are imported defensively so that --help,
# --version, --update and --self-test work before requirements are
# installed. Scanning checks for them in main() and fails with guidance.
_MISSING_DEPS: List[str] = []
try:
    import dns.exception
    import dns.resolver
except ImportError:  # pragma: no cover - exercised without dependencies
    dns = None  # type: ignore[assignment]
    _MISSING_DEPS.append("dnspython")
try:
    import requests
    from requests.adapters import HTTPAdapter
except ImportError:  # pragma: no cover - exercised without dependencies
    requests = None  # type: ignore[assignment]
    HTTPAdapter = None  # type: ignore[assignment,misc]
    _MISSING_DEPS.append("requests")
try:
    import urllib3
    from urllib3.util.retry import Retry
except ImportError:  # pragma: no cover - exercised without dependencies
    urllib3 = None  # type: ignore[assignment]
    Retry = None  # type: ignore[assignment,misc]
    _MISSING_DEPS.append("urllib3")
try:
    from rich.console import Console
    from rich.markup import escape
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, TextColumn
    from rich.table import Table
except ImportError:  # rich is optional at runtime: plain output fallback
    Console = Panel = Progress = SpinnerColumn = TextColumn = Table = None  # type: ignore[assignment,misc]

    def escape(text: Any) -> str:  # type: ignore[no-redef]
        return str(text).replace("[", r"\[")


if urllib3 is not None:
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

VERSION = "4.3.2"
GITHUB_REPO = "huzaifa818/FlareTracer"
GITHUB_URL = f"https://github.com/{GITHUB_REPO}"
RELEASES_URL = f"{GITHUB_URL}/releases"
CF_ASN = "AS13335"
DEFAULT_THREADS = 20
HTTP_TIMEOUT = 10
RATE_LIMIT_DELAY = 0.12

CACHE_DIR = Path(
    os.environ.get("FLARETRACER_CACHE")
    or os.environ.get("FLARETRACE_CACHE")  # legacy name, still honoured
    or Path.home() / ".cache" / "flaretracer"
)


def _ensure_cache_dir() -> None:
    """Create the cache directory on first use, not at import time.

    Creating it at import made even --help/--version crash on a
    read-only home directory.
    """
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
CF_RANGES_CACHE = CACHE_DIR / "cf-ranges.txt"
HISTORY_DB = CACHE_DIR / "history.db"
ASN_CACHE_FILE = CACHE_DIR / "asn_cache.json"

CF_API_URL = "https://api.cloudflare.com/client/v4/ips"
CF_V4_URL = "https://www.cloudflare.com/ips-v4"
CF_V6_URL = "https://www.cloudflare.com/ips-v6"

CF_RANGES_FALLBACK = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
    "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
]

DEFAULT_WORDLIST = """
www mail ftp smtp pop imap webmail email admin administrator api dev staging stage test
testing uat prod production demo sandbox app apps portal dashboard console manage manager
panel cpanel blog blogs forum forums support help helpdesk tickets kb shop store cart
payment payments checkout billing invoice cdn static assets media images img files
download docs doc wiki git jenkins ci cd build deploy devops vpn remote proxy gateway gw
firewall db database mysql postgres redis monitor monitoring status stats metrics backup
backups bak old new v1 v2 v3 beta alpha internal intranet corp corporate office dns ns1 ns2
mx mx1 smtp1 web web1 web2 host server host1 mobile m api1 api2 cp order bot
""".split()

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:124.0) Gecko/20100101 Firefox/124.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
]

MAIL_PROVIDERS = ("google.com", "googlemail.com", "zoho.com", "outlook.com", "microsoft.com",
                  "yahoo.com", "protonmail.ch", "proton.me", "icloud.com", "gmail.com")

BANNER = rf"""
  ______ _                 _______
 |  ____| |               |__   __|
 | |__  | | __ _ _ __ ___    | |_ __ __ _  ___ ___ _ __
 |  __| | |/ _` | '__/ _ \   | | '__/ _` |/ __/ _ \ '__|
 | |    | | (_| | | |  __/   | | | | (_| | (_|  __/ |
 |_|    |_|\__,_|_|  \___|   |_|_|  \__,_|\___\___|_|

        v{VERSION}  |  Universal Multi-CDN + SNI + Chunked Fix  |  by huzaifa818
"""

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

_RICH_TAG_RE = re.compile(r"\[/?[a-zA-Z][^\]]*\]")


class _PlainConsole:
    """Dependency-free, colour-free stand-in for rich's Console.

    Used with --no-color / NO_COLOR, or when rich is not installed.
    Rich markup tags are stripped so output stays plain text.
    """

    def __init__(self, stream: Any = None) -> None:
        self._stream = stream

    def print(self, *args: Any, **_kwargs: Any) -> None:
        text = " ".join(str(a) for a in args)
        text = _RICH_TAG_RE.sub("", text).replace(r"\[", "[")
        print(text, file=self._stream or sys.stdout)

    def rule(self, title: str = "", **_kwargs: Any) -> None:
        text = _RICH_TAG_RE.sub("", str(title)).replace(r"\[", "[")
        print(f"--- {text} ---" if text else "---",
              file=self._stream or sys.stdout)


class _NullProgress:
    """No-op replacement for rich Progress in plain mode."""

    def __enter__(self) -> "_NullProgress":
        return self

    def __exit__(self, *_exc: Any) -> None:
        return None

    def add_task(self, *_args: Any, **_kwargs: Any) -> int:
        return 0

    def remove_task(self, *_args: Any, **_kwargs: Any) -> None:
        return None


_PLAIN = Console is None or bool(os.environ.get("NO_COLOR"))
# ``console`` is for the report itself (stdout). ``diag_console`` carries
# progress/log lines on stderr so machine-readable reports on stdout
# (JSON/SARIF/CSV/Markdown/HTML) are never corrupted by diagnostics.
console: Any = _PlainConsole() if _PLAIN else Console()
diag_console: Any = (_PlainConsole(sys.stderr) if _PLAIN
                     else Console(stderr=True))


def set_no_color(no_color: bool) -> None:
    """Switch to plain, colour-free output (--no-color / NO_COLOR)."""
    global _PLAIN, console, diag_console
    if no_color or Console is None:
        _PLAIN = True
        console = _PlainConsole()
        diag_console = _PlainConsole(sys.stderr)


_DEBUG = False
_QUIET = False
_STEALTH = False


def _ts() -> str:
    return time.strftime("%H:%M:%S")


def _fmt(m: Any) -> str:
    return escape(str(m))


def info(msg: str) -> None:
    if not _QUIET:
        diag_console.print(f"[dim]{_ts()}[/dim] [cyan]{_fmt(msg)}[/cyan]")


def success(msg: str) -> None:
    if not _QUIET:
        diag_console.print(f"[dim]{_ts()}[/dim] [bold green]✓[/bold green] {_fmt(msg)}")


def warn(msg: str) -> None:
    if not _QUIET:
        diag_console.print(f"[dim]{_ts()}[/dim] [bold yellow]![/bold yellow] {_fmt(msg)}")


def error(msg: str) -> None:
    diag_console.print(f"[dim]{_ts()}[/dim] [bold red]✗[/bold red] {_fmt(msg)}")


def debug(msg: str) -> None:
    if _DEBUG:
        diag_console.print(f"[dim]{_ts()} [DEBUG] {_fmt(msg)}[/dim]")


def debug_exc(exc: BaseException, ctx: str = "") -> None:
    if not _DEBUG:
        return
    tb = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    diag_console.print(f"[dim]{_ts()} [TRACE:{_fmt(ctx)}] {_fmt(tb)}[/dim]")


def section(title: str) -> None:
    if not _QUIET:
        diag_console.rule(f"[bold blue]{_fmt(title)}[/bold blue]")


_rate_lock = threading.Lock()
_last_req_time = 0.0
_ssl_verify = True
_session: Optional[requests.Session] = None


def _rate_wait() -> None:
    global _last_req_time
    delay = RATE_LIMIT_DELAY + (random.uniform(0.2, 0.8) if _STEALTH else 0)
    with _rate_lock:
        now = time.monotonic()
        wait = (_last_req_time + delay) - now
        if wait > 0:
            time.sleep(wait)
        _last_req_time = time.monotonic()


def _build_session(proxies: Optional[Dict[str, str]] = None) -> requests.Session:
    s = requests.Session()
    retry = Retry(total=2, connect=2, read=2, status=0, backoff_factor=0.5,
                  allowed_methods=["GET", "POST", "HEAD"], raise_on_status=False)
    s.mount("http://", HTTPAdapter(max_retries=retry))
    s.mount("https://", HTTPAdapter(max_retries=retry))
    s.headers.update({"Accept": "application/json, text/html, */*"})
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
        import socks  # noqa
    except ImportError:
        error("[Tor] PySocks missing. Run: pip install PySocks")
        return False
    try:
        socket.create_connection((host, port), timeout=3).close()
    except OSError:
        error(f"[Tor] No SOCKS proxy on {host}:{port}")
        return False
    _close_session()
    _session = _build_session(proxies={"http": f"socks5h://{host}:{port}", "https": f"socks5h://{host}:{port}"})
    return True


def http_get(url: str, params: Optional[Dict[str, Any]] = None,
             headers: Optional[Dict[str, str]] = None,
             timeout: int = HTTP_TIMEOUT, allow_redirects: bool = True) -> requests.Response:
    _rate_wait()
    # Never log parameter values: the Shodan key travels as a query
    # parameter and must not end up in debug output or log files.
    debug(f"GET {url}" + (f" params={sorted(params)}" if params else ""))
    h = {"User-Agent": random.choice(USER_AGENTS) if _STEALTH else USER_AGENTS[0]}
    if headers:
        h.update(headers)
    return _get_session().get(url, params=params, headers=h, timeout=timeout,
                              verify=_ssl_verify, allow_redirects=allow_redirects)


def http_post(url: str, json_body: Optional[Any] = None,
              headers: Optional[Dict[str, str]] = None,
              timeout: int = HTTP_TIMEOUT) -> requests.Response:
    _rate_wait()
    debug(f"POST {url}")
    h = {"User-Agent": random.choice(USER_AGENTS) if _STEALTH else USER_AGENTS[0]}
    if headers:
        h.update(headers)
    return _get_session().post(url, json=json_body, headers=h, timeout=timeout, verify=_ssl_verify)


def normalize_domain(value: str) -> str:
    raw = value.strip().rstrip(".")
    if not raw or any(t in raw for t in ("://", "/", "\\", "@", "?", "#", " ")):
        raise ValueError("Target must be a domain name, not a URL/IP/path.")
    try:
        ipaddress.ip_address(raw)
        raise ValueError("IP literals are not accepted; provide a domain.")
    except ValueError as e:
        if "IP literals" in str(e):
            raise
    try:
        domain = raw.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Invalid IDN domain.") from exc
    if len(domain) > 253 or "." not in domain:
        raise ValueError("Provide a fully-qualified domain name.")
    pat = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    if any(not pat.fullmatch(lbl) for lbl in domain.split(".")):
        raise ValueError("Invalid DNS label.")
    return domain


def strip_wildcard(name: str) -> str:
    n = name.strip().lower().rstrip(".")
    return n[2:] if n.startswith("*.") else n


def is_subdomain_of(name: str, domain: str) -> bool:
    n = name.strip().lower().rstrip(".")
    d = domain.strip().lower().rstrip(".")
    return bool(n and d and (n == d or n.endswith("." + d)))


def is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_global and not (
        addr.is_private or addr.is_loopback or addr.is_link_local
        or addr.is_multicast or addr.is_reserved or addr.is_unspecified
    )


_HOST_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


def clean_names(raw: List[str], domain: str) -> List[str]:
    out: Set[str] = set()
    for item in raw:
        n = strip_wildcard(str(item))
        # Passive sources are untrusted input: only accept well-formed
        # hostnames. This also blocks CR/LF header injection when a
        # discovered name is later used as a Host/SNI value.
        if (n and len(n) <= 253 and is_subdomain_of(n, domain)
                and all(_HOST_LABEL_RE.fullmatch(lbl) for lbl in n.split("."))):
            out.add(n)
    return sorted(out)


def clean_ips(raw: List[str]) -> List[str]:
    out: Set[str] = set()
    for item in raw:
        ip = str(item).strip()
        if is_public_ip(ip):
            out.add(ip)
    return sorted(out)


def mmh3_hash32(data: bytes, seed: int = 0) -> int:
    length = len(data)
    nblocks = length // 4
    h1 = seed & 0xFFFFFFFF
    c1, c2 = 0xCC9E2D51, 0x1B873593
    for i in range(nblocks):
        k1 = struct.unpack_from("<I", data, i * 4)[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF
    tail_index = nblocks * 4
    k1 = 0
    tail_size = length & 3
    if tail_size >= 3:
        k1 ^= data[tail_index + 2] << 16
    if tail_size >= 2:
        k1 ^= data[tail_index + 1] << 8
    if tail_size >= 1:
        k1 ^= data[tail_index]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1 - 0x100000000 if h1 & 0x80000000 else h1


def _host_url_part(ip: str) -> str:
    return f"[{ip}]" if ":" in ip else ip


def _decode_chunked(data: bytes) -> bytes:
    out = bytearray()
    pos = 0
    n = len(data)
    while pos < n:
        line_end = data.find(b"\r\n", pos)
        if line_end == -1:
            break
        size_line = data[pos:line_end].split(b";", 1)[0].strip()
        try:
            size = int(size_line, 16)
        except ValueError:
            break
        pos = line_end + 2
        if size <= 0:
            break
        out.extend(data[pos:pos + size])
        if len(out) > 1048576:
            break
        pos += size + 2
    return bytes(out)


def https_get_sni(ip: str, domain: str, path: str = "/",
                  timeout: float = 6.0) -> Optional[Tuple[int, Dict[str, str], bytes, Optional[bytes]]]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    cert_der: Optional[bytes] = None
    try:
        with socket.create_connection((ip, 443), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=domain) as ssock:
                cert_der = ssock.getpeercert(binary_form=True)
                req = (
                    f"GET {path} HTTP/1.1\r\n"
                    f"Host: {domain}\r\n"
                    f"User-Agent: {USER_AGENTS[0]}\r\n"
                    f"Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n"
                    f"Accept-Language: en-US,en;q=0.9\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii", errors="ignore")
                ssock.sendall(req)
                chunks: List[bytes] = []
                total = 0
                while total < 262144:
                    data = ssock.recv(16384)
                    if not data:
                        break
                    chunks.append(data)
                    total += len(data)
        raw = b"".join(chunks)
        if not raw:
            return None
        head, _, body = raw.partition(b"\r\n\r\n")
        head_lines = head.decode("iso-8859-1", errors="ignore").split("\r\n")
        if not head_lines:
            return None
        parts = head_lines[0].split(" ", 2)
        status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        hdrs: Dict[str, str] = {}
        for line in head_lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        if "chunked" in hdrs.get("transfer-encoding", "").lower():
            body = _decode_chunked(body)
        if hdrs.get("content-encoding", "").lower() == "gzip":
            try:
                # Cap decompressed size: a small gzip body must not be
                # able to expand into unbounded memory.
                body = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(body, 1048576)
            except Exception:
                pass
        return status, hdrs, body, cert_der
    except Exception:
        return None


def fingerprint_cdn_from_headers(headers: Dict[str, str]) -> Tuple[bool, str]:
    h = {k.lower(): v.lower() for k, v in headers.items()}
    srv = h.get("server", "")
    via = h.get("via", "")
    cookie = str(h.get("set-cookie", ""))
    if "cf-ray" in h or "cloudflare" in srv or "__cf_bm" in cookie:
        return True, "Cloudflare"
    if "hcdn" in srv or "x-hcdn-request-id" in h:
        return True, "Hostinger CDN (hcdn)"
    if "x-amz-cf-id" in h or "cloudfront" in via or "cloudfront" in srv:
        return True, "AWS CloudFront"
    if "x-akamai" in h or "akamaighost" in srv or "akamai" in srv:
        return True, "Akamai"
    if "x-fastly-request-id" in h or "fastly" in via or "fastly" in srv:
        return True, "Fastly"
    if "x-sucuri-id" in h or "sucuri" in srv:
        return True, "Sucuri WAF/CDN"
    if "x-iinfo" in h or "imperva" in srv or "incapsula" in srv or "incap_ses" in cookie:
        return True, "Imperva/Incapsula"
    if "x-azure-ref" in h or "azure" in srv:
        return True, "Azure Front Door"
    if "x-vercel-id" in h or "vercel" in srv:
        return True, "Vercel Edge"
    if "x-nf-request-id" in h or "netlify" in srv:
        return True, "Netlify Edge"
    if "x-goog-generation" in h or "gws" in srv:
        return True, "Google Cloud CDN"
    if "x-ddos-guard" in h or "ddos-guard" in cookie:
        return True, "DDoS-Guard"
    if "qrator" in cookie or "x-qrator" in h:
        return True, "Qrator"
    if "x-stackpath" in h or "stackpath" in srv:
        return True, "StackPath"
    if "litespeed" in srv or "x-litespeed-cache" in h or "x-turbo-charged-by" in h:
        return False, "LiteSpeed WAF / Web Server"
    if "bigipserver" in cookie or "f5" in srv:
        return False, "F5 BIG-IP WAF"
    if "barracuda" in srv or "barra" in cookie:
        return False, "Barracuda WAF"
    if "mod_security" in srv or "modsecurity" in srv:
        return False, "ModSecurity WAF"
    if "nginx" in srv:
        return False, "Nginx (Origin Server)"
    if "apache" in srv:
        return False, "Apache (Origin Server)"
    if "iis" in srv or "microsoft-iis" in srv:
        return False, "IIS (Origin Server)"
    return False, ""


def fingerprint_asn_cdn(asn: str) -> str:
    a = asn.lower()
    if "13335" in a or "cloudflare" in a:
        return "Cloudflare"
    if "16509" in a or "amazon" in a:
        return "AWS / CloudFront"
    if "20940" in a or "akamai" in a:
        return "Akamai"
    if "54113" in a or "fastly" in a:
        return "Fastly"
    if "19551" in a or "incapsula" in a or "imperva" in a:
        return "Imperva"
    if "8075" in a or "microsoft" in a:
        return "Microsoft / Azure"
    if "396982" in a or "google" in a:
        return "Google Cloud"
    if "47583" in a or "hostinger" in a:
        return "Hostinger (Provider)"
    return ""


def active_waf_probe(target: str) -> str:
    try:
        base = http_get(f"https://{target}/", timeout=8)
        base_code = base.status_code
        srv_hdr = (base.headers.get("server") or "").strip()
        probe = http_get(f"https://{target}/?id=1%27%20OR%20%271%27%3D%271%20--", timeout=8)
        probe_code = probe.status_code
        if base_code in (200, 301, 302) and probe_code in (403, 406, 429, 501):
            extra = f" [{srv_hdr}]" if srv_hdr else ""
            return f"WAF Block Detected ({base_code} -> {probe_code}){extra}"
    except Exception:
        pass
    return ""


_cf_networks: Optional[List[ipaddress._BaseNetwork]] = None
_cf_lock = threading.Lock()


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
        for url in (CF_V4_URL, CF_V6_URL):
            try:
                r = http_get(url, timeout=15)
                if r.status_code == 200:
                    ranges.extend(l.strip() for l in r.text.splitlines() if l.strip())
            except Exception as exc:
                debug_exc(exc, f"cf-fetch {url}")
    # Only cache/return syntactically valid CIDRs: a broken or hostile
    # response must not poison the on-disk cache.
    valid: List[str] = []
    for entry in ranges:
        try:
            valid.append(str(ipaddress.ip_network(entry.strip(), strict=False)))
        except ValueError:
            continue
    if valid:
        _ensure_cache_dir()
        try:
            CF_RANGES_CACHE.write_text("\n".join(valid) + "\n", encoding="utf-8")
        except OSError:
            pass
        return valid
    return []


def load_cf_ranges(force_update: bool = False) -> List[str]:
    global _cf_networks
    if force_update:
        _cf_networks = None  # refreshed ranges must replace the cached networks
    if force_update or not CF_RANGES_CACHE.exists():
        warn("Updating Cloudflare IP ranges...")
        fresh = _download_cf_ranges()
        if fresh:
            success(f"Saved {len(fresh)} Cloudflare CIDRs.")
            return fresh
        warn("Using built-in fallback Cloudflare ranges.")
        return list(CF_RANGES_FALLBACK)
    try:
        raw = [l.strip() for l in CF_RANGES_CACHE.read_text(encoding="utf-8").splitlines() if l.strip()]
        valid = []
        for entry in raw:
            try:
                valid.append(str(ipaddress.ip_network(entry, strict=False)))
            except ValueError:
                continue
        if valid:
            return valid
    except OSError:
        pass
    return list(CF_RANGES_FALLBACK)


def is_cf_ip(ip: str, cidrs: List[str]) -> bool:
    global _cf_networks
    if _cf_networks is None:
        with _cf_lock:
            if _cf_networks is None:
                nets = []
                for c in cidrs:
                    try:
                        nets.append(ipaddress.ip_network(c, strict=False))
                    except ValueError:
                        continue
                _cf_networks = nets
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == net.version and addr in net for net in _cf_networks)


_tls = threading.local()


def _resolver() -> dns.resolver.Resolver:
    r = getattr(_tls, "resolver", None)
    if r is None:
        r = dns.resolver.Resolver(configure=True)
        r.nameservers = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
        r.lifetime = 5.0
        r.timeout = 3.0
        _tls.resolver = r
    return r


def resolve_records(hostname: str) -> List[Dict[str, str]]:
    records: List[Dict[str, str]] = []
    r = _resolver()
    for qtype in ("A", "AAAA"):
        try:
            ans = r.resolve(hostname, qtype, raise_on_no_answer=False)
            if ans.rrset is None:
                continue
            for item in ans:
                ip = str(item).strip()
                if is_public_ip(ip):
                    records.append({"host": hostname, "ip": ip, "type": qtype})
        except Exception:
            continue
    return records


def resolve_host(hostname: str) -> Optional[str]:
    recs = resolve_records(hostname)
    for r in recs:
        if r["type"] == "A":
            return r["ip"]
    return recs[0]["ip"] if recs else None


def resolve_bulk(hosts: List[str], workers: int = DEFAULT_THREADS) -> List[Dict[str, str]]:
    if not hosts:
        return []
    out: List[Dict[str, str]] = []
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(resolve_records, h): h for h in hosts}
        for fut in cf.as_completed(futures):
            try:
                out.extend(fut.result())
            except Exception as exc:
                debug_exc(exc, "resolve_bulk")
    out.sort(key=lambda x: (x["host"], x["type"], x["ip"]))
    return out


def has_wildcard(domain: str) -> bool:
    probe = "".join(random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=24))
    return resolve_host(f"{probe}.{domain}") is not None


_asn_cache: Dict[str, str] = {}
_asn_lock = threading.Lock()
_asn_loaded = False


def _load_asn_cache() -> None:
    global _asn_loaded
    if _asn_loaded:
        return
    _asn_loaded = True
    try:
        if ASN_CACHE_FILE.exists():
            data = json.loads(ASN_CACHE_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                _asn_cache.update(data)
    except Exception:
        pass


def _save_asn_cache() -> None:
    _ensure_cache_dir()
    try:
        with _asn_lock:
            snapshot = dict(_asn_cache)
        ASN_CACHE_FILE.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
    except Exception:
        pass


def asn_lookup(ip: str) -> str:
    _load_asn_cache()
    try:
        is_v6 = ipaddress.ip_address(ip).version == 6
    except ValueError:
        return "UNKNOWN"
    with _asn_lock:
        if ip in _asn_cache:
            return _asn_cache[ip]

    if not is_v6:
        try:
            r = http_get(f"https://api.hackertarget.com/aslookup/?q={ip}", timeout=10)
            txt = r.text.strip()
            if r.status_code == 200 and "," in txt and not txt.lower().startswith("error"):
                parts = txt.split(",")
                if len(parts) >= 3:
                    asn_name = parts[1].strip().strip('"')
                    asn_org = parts[2].strip().strip('"')
                    val = f"{asn_name} {asn_org}".strip()
                elif len(parts) >= 2:
                    val = parts[1].strip().strip('"')
                else:
                    val = ""
                if val and val.upper() != "NA":
                    with _asn_lock:
                        _asn_cache[ip] = val
                    _save_asn_cache()
                    return val
        except Exception as exc:
            debug_exc(exc, f"asn-ht {ip}")

    try:
        r = http_get(f"http://ip-api.com/json/{ip}?fields=as,isp,org,country", timeout=8)
        if r.status_code == 200:
            data = r.json()
            as_field = str(data.get("as") or "").strip()
            isp = str(data.get("isp") or data.get("org") or "").strip()
            if as_field:
                asn_num = as_field.split(" ")[0]
                val = f"{asn_num} {isp}".strip()
            else:
                val = isp
            if val:
                with _asn_lock:
                    _asn_cache[ip] = val
                _save_asn_cache()
                return val
    except Exception as exc:
        debug_exc(exc, f"asn-ipapi {ip}")

    with _asn_lock:
        _asn_cache[ip] = "UNKNOWN"
    return "UNKNOWN"


def src_crtsh(domain: str) -> List[str]:
    names: List[str] = []
    for url in (f"https://crt.sh/?q=%.{domain}&output=json", f"https://crt.sh/?q={domain}&output=json"):
        for attempt in range(3):
            try:
                r = http_get(url, timeout=40)
                if r.status_code == 200:
                    try:
                        data = r.json()
                    except ValueError:
                        break
                    if not isinstance(data, list):
                        break
                    for entry in data:
                        if isinstance(entry, dict):
                            for n in str(entry.get("name_value", "")).split("\n"):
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
        r = http_get("https://api.certspotter.com/v1/issuances",
                     params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"}, timeout=25)
        if r.status_code != 200:
            return []
        data = r.json()
        if not isinstance(data, list):
            return []
        names = [n for cert in data if isinstance(cert, dict) for n in (cert.get("dns_names") or [])]
        return clean_names(names, domain)
    except Exception as exc:
        debug_exc(exc, "certspotter")
        return []


def src_anubisdb(domain: str) -> List[str]:
    try:
        r = http_get(f"https://jldc.me/anubis/subdomains/{domain}", timeout=20)
        if r.status_code == 200:
            data = r.json()
            if isinstance(data, list):
                return clean_names(data, domain)
    except Exception as exc:
        debug_exc(exc, "anubisdb")
    return []


def src_rapiddns(domain: str) -> List[str]:
    try:
        r = http_get(f"https://rapiddns.io/subdomain/{domain}?full=1&down=1",
                     headers={"Accept": "text/html"}, timeout=20)
        if r.status_code == 200:
            pat = r"<td>([a-zA-Z0-9._-]+\." + re.escape(domain) + r"\.?)</td>"
            return clean_names(re.findall(pat, r.text), domain)
    except Exception as exc:
        debug_exc(exc, "rapiddns")
    return []


def src_hackertarget(domain: str) -> Tuple[List[str], List[str]]:
    names, ips = [], []
    try:
        r = http_get(f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout=15)
        text = r.text.strip()
        if r.status_code == 200 and not text.lower().startswith(("error", "api count")):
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
        r = http_get(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns", timeout=20)
        if r.status_code == 200:
            pdns = r.json().get("passive_dns") or []
            return clean_ips([e.get("address", "") for e in pdns if isinstance(e, dict)])
    except Exception as exc:
        debug_exc(exc, "alienvault")
    return []


def src_viewdns(domain: str) -> List[str]:
    try:
        r = http_get(f"https://viewdns.info/iphistory/?domain={domain}",
                     headers={"Accept": "text/html"}, timeout=15)
        if r.status_code == 200:
            return clean_ips(re.findall(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", r.text))
    except Exception as exc:
        debug_exc(exc, "viewdns")
    return []


def src_urlscan(domain: str) -> List[str]:
    try:
        r = http_get("https://urlscan.io/api/v1/search/",
                     params={"q": f"domain:{domain}", "size": 100}, timeout=20)
        if r.status_code == 200:
            results = r.json().get("results") or []
            names = [(res.get("page") or {}).get("domain", "") for res in results if isinstance(res, dict)]
            return clean_names(names, domain)
    except Exception as exc:
        debug_exc(exc, "urlscan")
    return []


def src_wayback(domain: str) -> List[str]:
    try:
        r = http_get("https://web.archive.org/cdx/search/cdx",
                     params={"url": f"*.{domain}", "output": "json", "fl": "original",
                             "collapse": "urlkey", "limit": 1000}, timeout=25)
        if r.status_code == 200:
            rows = r.json()
            if not isinstance(rows, list):
                return []
            pat = re.compile(r"(?:https?://)?([a-zA-Z0-9._-]+\." + re.escape(domain) + r")")
            found = []
            for row in rows[1:]:
                if isinstance(row, list):
                    for cell in row:
                        m = pat.search(str(cell))
                        if m:
                            found.append(m.group(1))
            return clean_names(found, domain)
    except Exception as exc:
        debug_exc(exc, "wayback")
    return []


def src_spf_mx(domain: str) -> List[str]:
    ips: List[str] = []
    r = _resolver()
    try:
        for txt in r.resolve(domain, "TXT"):
            t = txt.to_text()
            if "v=spf1" in t:
                ips.extend(re.findall(r"ip4:(\d{1,3}(?:\.\d{1,3}){3})", t))
                ips.extend(re.findall(r"ip6:([0-9a-fA-F:]+)", t))
    except Exception:
        pass
    try:
        for mx in r.resolve(domain, "MX"):
            mx_host = str(mx.exchange).rstrip(".").lower()
            if any(mx_host.endswith(p) for p in MAIL_PROVIDERS):
                continue
            ips.extend(x["ip"] for x in resolve_records(mx_host))
    except Exception:
        pass
    return clean_ips(ips)


def src_shodan_internetdb(ip: str) -> Dict[str, Any]:
    if not is_public_ip(ip) or ipaddress.ip_address(ip).version != 4:
        return {}
    try:
        r = http_get(f"https://internetdb.shodan.io/{ip}", timeout=8)
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return {}


def src_censys(domain: str, token: str) -> List[str]:
    if not token:
        return []
    ips: List[str] = []
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json", "Content-Type": "application/json"}
    query = f'services.tls.certificates.leaf_data.names: "{domain}"'
    page_token = None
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
        if r.status_code != 200:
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
                     params={"key": key, "query": f"ssl.cert.subject.cn:{domain}"}, timeout=25)
        if r.status_code == 200:
            return clean_ips([m.get("ip_str", "") for m in r.json().get("matches", []) if isinstance(m, dict)])
    except Exception as exc:
        debug_exc(exc, "shodan")
    return []


def src_securitytrails(domain: str, key: str) -> List[str]:
    if not key:
        return []
    try:
        r = http_get(f"https://api.securitytrails.com/v1/domain/{domain}/subdomains",
                     headers={"APIKEY": key}, timeout=25)
        if r.status_code == 200:
            return clean_names(
                [f"{s}.{domain}" for s in r.json().get("subdomains", []) if s], domain)
    except Exception as exc:
        debug_exc(exc, "securitytrails")
    return []


def hash_favicon_bytes(data: bytes) -> Dict[str, str]:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "mmh3": str(mmh3_hash32(data)),
        "size": str(len(data)),
    }


def get_favicon_hashes_from_url(base_url: str) -> Dict[str, str]:
    try:
        r = http_get(f"{base_url.rstrip('/')}/favicon.ico", timeout=8)
        if r.status_code == 200 and r.content:
            return hash_favicon_bytes(r.content)
    except Exception:
        pass
    return {}


def _normalize_html(text: str) -> str:
    text = re.sub(r"<script.*?</script>", " ", text, flags=re.S | re.I)
    text = re.sub(r"<style.*?</style>", " ", text, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip().lower()[:20000]


def _get_cert_der(ip: str, sni_hostname: str, port: int = 443) -> Optional[bytes]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni_hostname) as ssock:
                return ssock.getpeercert(binary_form=True)
    except Exception:
        return None


def _parse_cert_der(der: bytes) -> Dict[str, str]:
    out = {"subject": "", "san": "", "serial": ""}
    try:
        p = subprocess.run(
            ["openssl", "x509", "-inform", "DER", "-noout", "-serial", "-subject", "-ext", "subjectAltName"],
            input=der, capture_output=True, timeout=5
        )
        text = (p.stdout or b"").decode("utf-8", errors="ignore")
        for line in text.splitlines():
            if line.startswith("serial="):
                out["serial"] = line.split("=", 1)[1].strip()
            elif line.startswith("subject="):
                out["subject"] = line.split("=", 1)[1].strip()
            elif "DNS:" in line:
                out["san"] += " " + line.strip()
    except Exception:
        pass
    return out


def _format_curl_cmd(domain: str, ip: str) -> str:
    if ":" in ip:
        return f"curl -sk --resolve {domain}:443:[{ip}] https://{domain}/"
    return f"curl -sk --resolve {domain}:443:{ip} https://{domain}/"


def _tcp_open(ip: str, port: int, timeout: float = 1.2) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def active_verify_ip(ip: str, domain: str, baseline_html: str,
                     baseline_headers: Dict[str, str], baseline_cert_der: Optional[bytes],
                     baseline_favicon: Dict[str, str], check_ports: bool = False,
                     subdomain_hosts: Optional[List[str]] = None) -> Dict[str, Any]:
    res: Dict[str, Any] = {
        "ip": ip, "reachable": False, "cdn_edge": False, "cdn_name": "",
        "html_sim": 0.0, "ssl_sim": 0.0, "header_sim": 0.0, "favicon_match": False,
        "score": 0.0, "classification": "unreachable", "open_ports": [],
        "curl_cmd": _format_curl_cmd(domain, ip), "matched_host": "",
    }

    hosts_to_try: List[str] = [domain]
    if subdomain_hosts:
        for h in subdomain_hosts:
            if h and h not in hosts_to_try:
                hosts_to_try.append(h)

    best_result: Optional[Dict[str, Any]] = None
    cert_der_first: Optional[bytes] = None

    for try_host in hosts_to_try:
        status_code = 0
        resp_headers: Dict[str, str] = {}
        body_text = ""
        scheme_used = "https"
        cert_der_used: Optional[bytes] = None
        reachable = False

        sni_res = https_get_sni(ip, try_host, "/", timeout=6.0)
        if sni_res is not None:
            status_code, resp_headers, body_bytes, cert_der_used = sni_res
            body_text = body_bytes.decode("utf-8", errors="ignore")
            scheme_used = "https"
            reachable = True
        else:
            host_url = _host_url_part(ip)
            for scheme in ("https", "http"):
                try:
                    r = http_get(f"{scheme}://{host_url}/", headers={"Host": try_host},
                                 timeout=6, allow_redirects=False)
                    status_code = r.status_code
                    resp_headers = {k.lower(): v.lower() for k, v in r.headers.items()}
                    body_text = r.text or ""
                    scheme_used = scheme
                    reachable = True
                    break
                except Exception:
                    continue

        if not reachable:
            continue

        if cert_der_used and cert_der_first is None:
            cert_der_first = cert_der_used

        body_lower = body_text.lower()
        if "error code: 1003" in body_lower or "direct ip access not allowed" in body_lower:
            res.update({
                "reachable": True, "cdn_edge": True,
                "cdn_name": "Cloudflare (Direct IP Block / 1003)",
                "classification": "CDN_EDGE (Cloudflare 1003)",
                "score": 0.0, "curl_cmd": _format_curl_cmd(try_host, ip),
                "matched_host": try_host,
            })
            return res

        is_cdn, cdn_name = fingerprint_cdn_from_headers(resp_headers)
        if is_cdn:
            res.update({
                "reachable": True, "cdn_edge": True, "cdn_name": cdn_name,
                "classification": f"CDN_EDGE ({cdn_name})",
                "score": 0.0, "curl_cmd": _format_curl_cmd(try_host, ip),
                "matched_host": try_host,
            })
            return res

        html_sim = 0.0
        if try_host == domain and baseline_html:
            cand_norm = _normalize_html(body_text)
            html_sim = difflib.SequenceMatcher(None, baseline_html, cand_norm).ratio() * 100
            html_sim = round(html_sim, 1)
        elif try_host == domain:
            html_sim = 50.0 if status_code in (200, 301, 302) else 0.0
        else:
            # Subdomain host responded directly: valid direct host signal
            html_sim = 70.0 if status_code in (200, 301, 302, 401) else 30.0

        loc = resp_headers.get("location", "").lower()
        if status_code in (301, 302) and (domain.lower() in loc or try_host.lower() in loc):
            html_sim = max(html_sim, 80.0)

        der = cert_der_used or _get_cert_der(ip, try_host, 443)
        ssl_sim = 0.0
        if der:
            parsed = _parse_cert_der(der)
            txt = (parsed["subject"] + " " + parsed["san"]).lower()
            if try_host.lower() in txt or domain.lower() in txt or (baseline_cert_der and der == baseline_cert_der):
                ssl_sim = 100.0
            else:
                ssl_sim = 20.0

        header_sim = 50.0
        if try_host == domain and baseline_headers:
            matches, total = 0, 0
            for k in ("content-type", "x-powered-by", "server"):
                if k in baseline_headers or k in resp_headers:
                    total += 1
                    if baseline_headers.get(k) == resp_headers.get(k):
                        matches += 1
            header_sim = round((matches / total) * 100, 1) if total else 50.0

        favicon_match = False
        if try_host == domain and baseline_favicon:
            fav_bytes = None
            if scheme_used == "https":
                f_sni = https_get_sni(ip, try_host, "/favicon.ico", timeout=5.0)
                if f_sni and f_sni[0] == 200 and f_sni[2]:
                    fav_bytes = f_sni[2]
            if fav_bytes is None:
                host_url = _host_url_part(ip)
                try:
                    fr = http_get(f"http://{host_url}/favicon.ico", headers={"Host": try_host},
                                  timeout=5, allow_redirects=False)
                    if fr.status_code == 200 and fr.content:
                        fav_bytes = fr.content
                except Exception:
                    pass
            if fav_bytes:
                cand_fav = hash_favicon_bytes(fav_bytes)
                if cand_fav.get("mmh3") == baseline_favicon.get("mmh3"):
                    favicon_match = True

        score = (0.55 * html_sim + 0.25 * ssl_sim + 0.10 * header_sim
                 + (10.0 if favicon_match else 0.0))
        if status_code in (403, 404):
            score = min(score, 35.0)
        score = round(score, 1)

        if ip in target_ips_global and not cdn_global:
            score = 100.0
            classification = "DIRECT_TARGET_ORIGIN"
        elif score >= 70:
            classification = "CONFIRMED_ORIGIN"
        elif score >= 40:
            classification = "POTENTIAL_ORIGIN"
        else:
            classification = "UNLIKELY_ORIGIN"

        cand = {
            "ip": ip, "reachable": True, "cdn_edge": False, "cdn_name": "",
            "html_sim": html_sim, "ssl_sim": ssl_sim, "header_sim": header_sim,
            "favicon_match": favicon_match, "score": score,
            "classification": classification, "open_ports": [],
            "curl_cmd": _format_curl_cmd(try_host, ip), "matched_host": try_host,
        }
        if best_result is None or cand["score"] > best_result["score"]:
            best_result = cand
        if score >= 70:
            break

    if best_result is None:
        return res
    if check_ports:
        ports = [80, 443, 8080, 8443, 8000, 8880, 2052, 2082, 2086, 2095, 22, 21, 3306]
        best_result["open_ports"] = [p for p in ports if _tcp_open(ip, p, 1.0)]
    return best_result


target_ips_global: Set[str] = set()
cdn_global: bool = False


def init_db() -> None:
    _ensure_cache_dir()
    conn = sqlite3.connect(HISTORY_DB)
    try:
        conn.execute("""CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT, timestamp TEXT, ips_json TEXT, origins_json TEXT)""")
        conn.commit()
    finally:
        conn.close()


def check_history_and_save(target: str, ips: List[str], origins: List[str], save: bool = True) -> List[str]:
    init_db()
    conn = sqlite3.connect(HISTORY_DB)
    try:
        cur = conn.cursor()
        cur.execute("SELECT origins_json FROM scans WHERE target=? ORDER BY id DESC LIMIT 1", (target,))
        row = cur.fetchone()
        new_origins: List[str] = []
        if row:
            try:
                old = set(json.loads(row[0] or "[]"))
            except (ValueError, TypeError):
                old = set()  # corrupt history row must not crash the scan
            new_origins = sorted(set(origins) - old)
        if save:
            cur.execute("INSERT INTO scans(target, timestamp, ips_json, origins_json) VALUES (?,?,?,?)",
                        (target, dt.datetime.now(dt.timezone.utc).isoformat(), json.dumps(ips), json.dumps(origins)))
            conn.commit()
        return new_origins
    finally:
        conn.close()


@dataclass
class ScanReport:
    target: str
    generated_at: str
    target_ips: List[str]
    behind_cdn: bool
    cdn_type: str
    waf_notes: str
    favicon: Dict[str, str]
    source_status: Dict[str, Dict[str, str]]
    resolved_subdomains: List[Dict[str, str]]
    candidates: List[Dict[str, Any]]
    potential_origins: List[Dict[str, Any]]
    verified_origins: List[Dict[str, Any]]
    new_origins_alert: List[str]


def scan_domain(target: str, cidrs: List[str], args: argparse.Namespace) -> ScanReport:
    global target_ips_global, cdn_global
    section(f"Scanning: {target}")
    target_records = resolve_records(target)
    target_ips = sorted({r["ip"] for r in target_records})
    if not target_ips:
        raise RuntimeError(f"Could not resolve {target}")

    baseline_headers: Dict[str, str] = {}
    baseline_html = ""
    cdn_detected, cdn_type = False, ""
    server_note = ""

    for scheme in ("https", "http"):
        try:
            base_r = http_get(f"{scheme}://{target}/", timeout=10)
            baseline_headers = {k.lower(): v.lower() for k, v in base_r.headers.items()}
            baseline_html = _normalize_html(base_r.text)
            cdn_detected, cdn_type = fingerprint_cdn_from_headers(dict(base_r.headers))
            server_note = cdn_type
            break
        except Exception as exc:
            debug_exc(exc, f"baseline-{scheme}")

    if not cdn_detected and any(is_cf_ip(ip, cidrs) for ip in target_ips):
        cdn_detected, cdn_type = True, "Cloudflare (CIDR)"

    if args.active:
        waf_active = active_waf_probe(target)
        if waf_active:
            server_note = (server_note + " | " if server_note and server_note != waf_active else "") + waf_active

    target_ips_global = set(target_ips)
    cdn_global = cdn_detected

    info(f"{target} -> {', '.join(target_ips)} | CDN/WAF: {cdn_type or server_note or 'None detected'}")

    favicon = get_favicon_hashes_from_url(f"https://{target}")
    if favicon:
        info(f"Favicon MMH3={favicon['mmh3']} MD5={favicon['md5'][:12]}...")

    names: Set[str] = {target}
    source_ips: Dict[str, Set[str]] = {}
    name_sources: Dict[str, Set[str]] = {}
    source_status: Dict[str, Dict[str, str]] = {}

    tasks: List[Tuple[str, Any]] = [
        ("crt.sh", lambda: src_crtsh(target)),
        ("CertSpotter", lambda: src_certspotter(target)),
        ("AnubisDB", lambda: src_anubisdb(target)),
        ("RapidDNS", lambda: src_rapiddns(target)),
        ("HackerTarget", lambda: src_hackertarget(target)),
        ("AlienVault", lambda: src_alienvault(target)),
        ("ViewDNS", lambda: src_viewdns(target)),
        ("URLScan", lambda: src_urlscan(target)),
        ("WaybackCDX", lambda: src_wayback(target)),
        ("SPF_MX", lambda: src_spf_mx(target)),
    ]
    if args.censys_token:
        tasks.append(("Censys", lambda: src_censys(target, args.censys_token)))
    if args.shodan_key:
        tasks.append(("Shodan", lambda: src_shodan(target, args.shodan_key)))
    if args.securitytrails_key:
        tasks.append(("SecurityTrails", lambda: src_securitytrails(target, args.securitytrails_key)))

    def run_task(name: str, fn: Any):
        try:
            res = fn()
            if isinstance(res, tuple) and len(res) == 2:
                return name, res[0], res[1], "ok"
            if name in ("AlienVault", "ViewDNS", "SPF_MX", "Censys", "Shodan"):
                return name, [], res, "ok"
            return name, res, [], "ok"
        except Exception as e:
            return name, [], [], f"error:{type(e).__name__}"

    progress_ctx: Any = (
        _NullProgress() if _PLAIN or Progress is None
        else Progress(SpinnerColumn(), TextColumn("{task.description}"), transient=True, console=diag_console)
    )
    with progress_ctx as prog:
        t = prog.add_task("[cyan]Querying passive sources...", total=None)
        with cf.ThreadPoolExecutor(max_workers=6) as ex:
            futs = [ex.submit(run_task, n, fn) for n, fn in tasks]
            for fut in cf.as_completed(futs):
                src, found_names, found_ips, status = fut.result()
                names.update(found_names)
                for n in found_names:
                    name_sources.setdefault(n, set()).add(src)
                for ip in found_ips:
                    source_ips.setdefault(ip, set()).add(src)
                source_status[src] = {"status": status, "names": str(len(found_names)), "ips": str(len(found_ips))}
        prog.remove_task(t)

    if args.resolve_subdomains:
        words = DEFAULT_WORDLIST
        if args.wordlist:
            words = [l.strip() for l in Path(args.wordlist).read_text(encoding="utf-8", errors="ignore").splitlines() if l.strip()]
        for w in words[:1500]:
            w = strip_wildcard(w)
            if re.fullmatch(r"[a-z0-9_-]{1,63}", w):
                names.add(f"{w}.{target}")
        if has_wildcard(target):
            warn("Wildcard DNS detected — bruteforce results may be noisy.")

    scoped_names = sorted(n for n in names if is_subdomain_of(n, target))
    info(f"Resolved names to check: {len(scoped_names)}")

    dns_records = resolve_bulk(scoped_names, workers=args.workers)
    for ip in target_ips:
        source_ips.setdefault(ip, set()).add("target_dns")
    for r in dns_records:
        source_ips.setdefault(r["ip"], set()).add("dns")
        for s in name_sources.get(r["host"], set()):
            source_ips[r["ip"]].add(s)

    all_ips = set(source_ips.keys()) | set(target_ips)
    info(f"Enriching {len(all_ips)} candidate IPs...")

    def enrich_one(ip: str) -> Dict[str, Any]:
        cf_range = is_cf_ip(ip, cidrs)
        asn = "skipped"
        if args.asn:
            asn = asn_lookup(ip)
        asn_cdn = fingerprint_asn_cdn(asn) if asn != "skipped" else ""
        is_cdn = cf_range or ("Cloudflare" in asn_cdn)
        cdn_name = "Cloudflare" if (cf_range or "Cloudflare" in asn_cdn) else asn_cdn
        if ip in target_ips and cdn_detected:
            is_cdn = True
            cdn_name = cdn_type or cdn_name or "CDN"
        shodan_info: Dict[str, Any] = {}
        if args.shodan_internetdb and ipaddress.ip_address(ip).version == 4:
            shodan_info = src_shodan_internetdb(ip)
        return {
            "ip": ip,
            "version": ipaddress.ip_address(ip).version,
            "asn": asn,
            "is_cf": "cloudflare" in cdn_name.lower() or cf_range,
            "is_cdn": is_cdn,
            "cdn_name": cdn_name,
            "score": 0.0,
            "sources": sorted(source_ips.get(ip, set())),
            "dns_hosts": sorted({r["host"] for r in dns_records if r["ip"] == ip}),
            "shodan_ports": shodan_info.get("ports", []),
            "shodan_hostnames": shodan_info.get("hostnames", []),
        }

    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        candidates = list(ex.map(enrich_one, sorted(all_ips)))

    baseline_der: Optional[bytes] = None
    if args.active and target_ips:
        baseline_der = _get_cert_der(target_ips[0], target, 443)

    potential_origins: List[Dict[str, Any]] = []
    verified_origins: List[Dict[str, Any]] = []

    if args.active:
        non_cdn = [c for c in candidates if not c["is_cdn"]]
        info(f"Active verification (Unwaf + SNI + Subdomain Host) on {len(non_cdn)} non-CDN IPs...")

        def _verify(c: Dict[str, Any]):
            v = active_verify_ip(c["ip"], target, baseline_html, baseline_headers,
                                 baseline_der, favicon, check_ports=args.ports,
                                 subdomain_hosts=c.get("dns_hosts"))
            c.update(v)
            return c

        with cf.ThreadPoolExecutor(max_workers=6) as ex:
            list(ex.map(_verify, non_cdn))

        for c in candidates:
            cls = c.get("classification", "")
            if c["is_cdn"]:
                c["score"] = 0.0
                if not cls.startswith("CDN"):
                    c["classification"] = f"CDN_EDGE ({c['cdn_name'] or 'Unknown CDN'})"
            if cls == "DIRECT_TARGET_ORIGIN":
                potential_origins.append(c)
            elif cls == "CONFIRMED_ORIGIN":
                verified_origins.append(c)
                potential_origins.append(c)
                success(f"🔥 CONFIRMED ORIGIN: {c['ip']} (Score: {c['score']}%, Host: {c.get('matched_host') or target})")
            elif cls == "POTENTIAL_ORIGIN":
                potential_origins.append(c)
            elif c["ip"] in target_ips and not cdn_detected and not c["is_cdn"]:
                c["classification"] = "DIRECT_TARGET_ORIGIN"
                c["score"] = 100.0
                potential_origins.append(c)
    else:
        for c in candidates:
            if not c["is_cdn"]:
                if c["ip"] in target_ips and not cdn_detected:
                    c["classification"] = "DIRECT_TARGET_ORIGIN"
                    c["score"] = 100.0
                else:
                    c["classification"] = "potential_origin_candidate"
                    c["score"] = 65.0 if len(c["sources"]) >= 2 else 45.0
                potential_origins.append(c)
            else:
                c["classification"] = f"CDN_EDGE ({c['cdn_name'] or 'CDN'})"
                c["score"] = 0.0

    all_ips_list = sorted(all_ips)
    origin_ips_list = sorted({c["ip"] for c in potential_origins if not c.get("is_cdn")})
    new_alerts = check_history_and_save(target, all_ips_list, origin_ips_list, save=not args.no_cache)
    if new_alerts:
        warn(f"NEW non-CDN candidate/origin IPs since last scan: {', '.join(new_alerts)}")

    return ScanReport(
        target=target,
        generated_at=dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        target_ips=target_ips,
        behind_cdn=cdn_detected,
        cdn_type=cdn_type or ("Direct / Origin Server" if not cdn_detected else ""),
        waf_notes=server_note,
        favicon=favicon,
        source_status=source_status,
        resolved_subdomains=dns_records,
        candidates=candidates,
        potential_origins=potential_origins,
        verified_origins=verified_origins,
        new_origins_alert=new_alerts,
    )


def report_to_dict(r: ScanReport) -> Dict[str, Any]:
    return {
        "tool": "FlareTracer",
        "version": VERSION,
        "generated_at": r.generated_at,
        "target": r.target,
        "target_ips": r.target_ips,
        "behind_cdn": r.behind_cdn,
        "cdn_type": r.cdn_type,
        "waf_notes": r.waf_notes,
        "favicon": r.favicon,
        "source_status": r.source_status,
        "resolved_subdomains": r.resolved_subdomains,
        "candidates": r.candidates,
        "potential_origins": r.potential_origins,
        "verified_origins": r.verified_origins,
        "new_origins_alert": r.new_origins_alert,
    }


def render_html(reports: List[ScanReport]) -> str:
    esc = html.escape
    sections = []
    for r in reports:
        origin_rows = ""
        for c in sorted(r.potential_origins, key=lambda x: x.get("score", 0), reverse=True):
            cls = c.get("classification", "")
            badge = (
                '<span class="green">CONFIRMED ORIGIN 🔥</span>' if cls == "CONFIRMED_ORIGIN"
                else '<span class="green">DIRECT TARGET ORIGIN 🔥</span>' if cls == "DIRECT_TARGET_ORIGIN"
                else '<span class="yellow">POTENTIAL ORIGIN</span>' if cls == "POTENTIAL_ORIGIN"
                else '<span class="blue">' + esc(cls) + '</span>'
            )
            origin_rows += f"""<tr>
                <td class="ip">{esc(c['ip'])}</td>
                <td>{esc(str(c['version']))}</td>
                <td>{esc(str(c['asn']))}</td>
                <td>{esc(str(c.get('cdn_name') or ('Cloudflare' if c.get('is_cf') else 'Direct')))}</td>
                <td>{esc(str(c.get('score', 0.0)))}%</td>
                <td>{esc(str(c.get('html_sim', '')))}%</td>
                <td>{esc(str(c.get('ssl_sim', '')))}%</td>
                <td>{badge}</td>
                <td><code>{esc(c.get('curl_cmd', ''))}</code></td>
            </tr>"""
        if not origin_rows:
            origin_rows = '<tr><td colspan="9">No potential origins found.</td></tr>'
        sub_rows = ""
        cdn_by_ip = {c["ip"]: c["is_cdn"] for c in r.candidates}
        cdn_name_by_ip = {c["ip"]: (c.get("cdn_name") or "CDN") for c in r.candidates}
        for row in r.resolved_subdomains:
            in_cdn = cdn_by_ip.get(row["ip"], False)
            tag = f'<span class="red">{esc(cdn_name_by_ip.get(row["ip"], "CDN"))}</span>' if in_cdn else '<span class="green">ORIGIN?</span>'
            sub_rows += f"""<tr>
                <td class="ip">{esc(row['host'])}</td>
                <td>{esc(row['ip'])}</td>
                <td>{esc(row['type'])}</td>
                <td>{tag}</td>
            </tr>"""
        src_rows = "".join(
            f"<tr><td>{esc(k)}</td><td>{esc(v['status'])}</td><td>{esc(v['names'])}</td><td>{esc(v['ips'])}</td></tr>"
            for k, v in sorted(r.source_status.items())
        )
        fav_str = ", ".join(f"{k}={v}" for k, v in r.favicon.items()) if r.favicon else "N/A"
        header_note = r.cdn_type
        if r.waf_notes and r.waf_notes != r.cdn_type:
            header_note = f"{r.cdn_type} | {r.waf_notes}"
        sections.append(f"""
        <div class="terminal">
            <div class="banner">FLARETRACER v{VERSION} — ORIGIN & CDN/WAF ASSESSMENT</div>
            <div class="title">[+] Target: {esc(r.target)}</div>
            <div class="info">Generated: {esc(r.generated_at)} | CDN/WAF: {esc(header_note or 'None')} | Target IPs: {esc(', '.join(r.target_ips))}</div>
            <div class="info">Favicon Hashes: {esc(fav_str)}</div>
            <div class="title">[+] Potential / Verified Origin Servers</div>
            <table>
                <tr><th>IP</th><th>Ver</th><th>ASN</th><th>CDN/WAF</th><th>Score</th><th>HTML</th><th>SSL</th><th>Status</th><th>Verify Command</th></tr>
                {origin_rows}
            </table>
            <div class="title">[+] Discovered Subdomains ({len(r.resolved_subdomains)})</div>
            <table>
                <tr><th>Host</th><th>IP</th><th>Type</th><th>Status</th></tr>
                {sub_rows or '<tr><td colspan="4">None</td></tr>'}
            </table>
            <div class="title">[+] Source Status</div>
            <table>
                <tr><th>Source</th><th>Status</th><th>Names</th><th>IPs</th></tr>
                {src_rows}
            </table>
        </div>
        """)
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>FlareTracer Report</title>
<style>
body{{background:#0d1117;color:#c9d1d9;font-family:'Courier New',monospace;padding:20px}}
.terminal{{background:#161b22;border:1px solid #30363d;border-radius:6px;padding:20px;margin-bottom:20px}}
.banner{{color:#58a6ff;font-weight:bold;margin-bottom:15px}}
.title{{color:#3fb950;font-size:17px;font-weight:bold;margin:20px 0 10px;border-bottom:1px dashed #30363d;padding-bottom:4px}}
.info{{color:#8b949e;margin:4px 0}}
table{{border-collapse:collapse;width:100%;margin-top:10px;background:#0d1117}}
th,td{{border:1px solid #30363d;padding:8px 10px;text-align:left;font-size:13px}}
th{{background:#21262d;color:#58a6ff}}
.ip{{color:#79c0ff;font-weight:bold}}
.green{{color:#3fb950;font-weight:bold}}.yellow{{color:#d29922;font-weight:bold}}.red{{color:#f85149;font-weight:bold}}.blue{{color:#58a6ff}}
code{{color:#e6edf3;background:#21262d;padding:2px 4px;border-radius:3px}}
</style></head><body>{''.join(sections)}</body></html>"""


def render_sarif(reports: List[ScanReport]) -> str:
    results = []
    for r in reports:
        for c in r.potential_origins:
            level = "error" if c.get("classification") in ("CONFIRMED_ORIGIN", "DIRECT_TARGET_ORIGIN") else "warning"
            results.append({
                "ruleId": "FLARETRACER_ORIGIN_EXPOSURE",
                "level": level,
                "message": {
                    "text": f"Potential origin/candidate IP {c['ip']} for {r.target} "
                            f"(classification={c.get('classification')}, score={c.get('score')}%, ASN={c['asn']})"
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": r.target},
                        "region": {"startLine": 1}
                    }
                }],
                "properties": {"ip": c["ip"], "asn": c["asn"], "sources": c["sources"]}
            })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "FlareTracer", "version": VERSION,
                                "informationUri": GITHUB_URL}},
            "results": results
        }]
    }, indent=2)


def render_markdown(reports: List[ScanReport]) -> str:
    lines = [f"# FlareTracer v{VERSION} Report\n"]
    for r in reports:
        lines.append(f"## Target: `{r.target}`\n")
        lines.append(f"- **Generated:** {r.generated_at}")
        lines.append(f"- **CDN/WAF:** {r.cdn_type or r.waf_notes or 'None'}")
        lines.append(f"- **Target IPs:** {', '.join(r.target_ips)}")
        if r.favicon:
            lines.append(f"- **Favicon MMH3:** `{r.favicon.get('mmh3')}` | MD5: `{r.favicon.get('md5')}`")
        lines.append("\n### Potential / Verified Origin IPs\n")
        lines.append("| IP | ASN | Score | Class | Sources | Curl Command |")
        lines.append("|---|---|---|---|---|---|")
        for c in sorted(r.potential_origins, key=lambda x: x.get("score", 0), reverse=True):
            lines.append(f"| `{c['ip']}` | {c['asn']} | {c.get('score', '')}% | {c.get('classification', '')} "
                         f"| {', '.join(c['sources'])} | `{c.get('curl_cmd', '')}` |")
        lines.append(f"\n### Resolved Subdomains ({len(r.resolved_subdomains)})\n")
        for s in r.resolved_subdomains[:200]:
            lines.append(f"- `{s['host']}` → `{s['ip']}` ({s['type']})")
    return "\n".join(lines) + "\n"


def _csv_safe(value: Any) -> Any:
    """Neutralise spreadsheet formula injection in exported cells."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def render_csv(reports: List[ScanReport]) -> str:
    buf = io.StringIO()
    fields = ["target", "ip", "version", "asn", "is_cf", "is_cdn", "cdn_name", "classification", "score",
              "html_sim", "ssl_sim", "header_sim", "favicon_match", "sources", "dns_hosts", "curl_cmd"]
    w = csv.DictWriter(buf, fieldnames=fields)
    w.writeheader()
    for r in reports:
        for c in r.candidates:
            w.writerow({k: _csv_safe(v) for k, v in {
                "target": r.target, "ip": c["ip"], "version": c["version"], "asn": c["asn"],
                "is_cf": c.get("is_cf"), "is_cdn": c.get("is_cdn"), "cdn_name": c.get("cdn_name", ""),
                "classification": c.get("classification", ""), "score": c.get("score", 0.0),
                "html_sim": c.get("html_sim", ""), "ssl_sim": c.get("ssl_sim", ""),
                "header_sim": c.get("header_sim", ""), "favicon_match": c.get("favicon_match", ""),
                "sources": ",".join(c.get("sources", [])), "dns_hosts": ",".join(c.get("dns_hosts", [])),
                "curl_cmd": c.get("curl_cmd", ""),
            }.items()})
    return buf.getvalue()


def render_cli(reports: List[ScanReport]) -> None:
    if _PLAIN or Panel is None or Table is None:
        # Plain fallback (--no-color / NO_COLOR / rich missing): same
        # information, no colours, panels or table drawing.
        for r in reports:
            cdn_label = r.cdn_type or ""
            if r.waf_notes and r.waf_notes != cdn_label:
                cdn_label = f"{cdn_label} | {r.waf_notes}" if cdn_label else r.waf_notes
            print()
            print("Scan Summary")
            print(f"Target:              {r.target}")
            print(f"Target IPs:          {', '.join(r.target_ips)}")
            print(f"CDN / WAF / Server:  {cdn_label or 'None detected'}")
            print(f"Subdomains Resolved: {len(r.resolved_subdomains)}")
            print(f"Candidate IPs:       {len(r.candidates)}")
            print(f"Potential Origins:   {len(r.potential_origins)}")
            print(f"Confirmed Origins:   {len(r.verified_origins)}")
            if r.candidates:
                print("\nAll Candidate IPs & CDN/WAF Classification")
                for c in sorted(r.candidates, key=lambda x: (not x.get("is_cdn", False), -(x.get("score", 0) or 0))):
                    cdn_lbl = c.get("cdn_name") or ("Cloudflare" if c.get("is_cf") else "Origin/Direct")
                    print(f"  {c['ip']}  {c['asn']}  {cdn_lbl}  {c.get('score', 0.0)}%  {c.get('classification', '')}")
            if r.potential_origins:
                print("\nPotential / Verified Origin IPs")
                for c in sorted(r.potential_origins, key=lambda x: x.get("score", 0), reverse=True):
                    hosts = ", ".join(c.get("dns_hosts", [])[:2]) or "-"
                    print(f"  {c['ip']}  {c['asn']}  {c.get('score', 0.0)}%  {c.get('classification', '')}  {hosts}")
                cmds = [c["curl_cmd"] for c in r.potential_origins[:5] if c.get("curl_cmd")]
                if cmds:
                    print("\nVerify commands (run manually if authorized):")
                    for cmd in cmds:
                        print(f"  {cmd}")
        return
    for r in reports:
        console.print()
        cdn_label = r.cdn_type or ""
        if r.waf_notes and r.waf_notes != cdn_label:
            cdn_label = f"{cdn_label} | {r.waf_notes}" if cdn_label else r.waf_notes
        cdn_label = cdn_label or "None detected"
        summary = "\n".join([
            f"[bold]Target:[/bold]             {escape(r.target)}",
            f"[bold]Target IPs:[/bold]         {escape(', '.join(r.target_ips))}",
            f"[bold]CDN / WAF / Server:[/bold] {escape(cdn_label)}",
            f"[bold]Subdomains Resolved:[/bold] {len(r.resolved_subdomains)}",
            f"[bold]Candidate IPs:[/bold]      {len(r.candidates)}",
            f"[bold]Potential Origins:[/bold]  [green]{len(r.potential_origins)}[/green]",
            f"[bold]Confirmed Origins:[/bold]  [bold green]{len(r.verified_origins)}[/bold green]",
        ])
        console.print(Panel(summary, title="[bold blue]Scan Summary[/bold blue]"))

        if r.favicon:
            info(f"Favicon: MMH3={r.favicon.get('mmh3')} | MD5={r.favicon.get('md5')} | SHA256={r.favicon.get('sha256', '')[:16]}...")

        if r.candidates:
            t_all = Table(title="[bold cyan]All Candidate IPs & CDN/WAF Classification[/bold cyan]", header_style="bold blue")
            t_all.add_column("IP", style="bold cyan")
            t_all.add_column("ASN", style="yellow")
            t_all.add_column("CDN / Type")
            t_all.add_column("Score", justify="right")
            t_all.add_column("Status")
            for c in sorted(r.candidates, key=lambda x: (not x.get("is_cdn", False), -(x.get("score", 0) or 0))):
                cdn_lbl = c.get("cdn_name") or ("Cloudflare" if c.get("is_cf") else "Origin/Direct")
                t_all.add_row(c["ip"], str(c["asn"]), escape(str(cdn_lbl)),
                              f"{c.get('score', 0.0)}%", escape(str(c.get("classification", ""))))
            console.print(t_all)

        if r.potential_origins:
            t = Table(title="[bold green]Potential / Verified Origin IPs[/bold green]", header_style="bold magenta")
            t.add_column("IP", style="bold cyan")
            t.add_column("ASN", style="yellow")
            t.add_column("Score", justify="right")
            t.add_column("Status")
            t.add_column("Hosts")
            for c in sorted(r.potential_origins, key=lambda x: x.get("score", 0), reverse=True):
                cls = c.get("classification", "")
                status_txt = (
                    "[bold green]CONFIRMED 🔥[/bold green]" if cls == "CONFIRMED_ORIGIN"
                    else "[bold green]DIRECT TARGET 🔥[/bold green]" if cls == "DIRECT_TARGET_ORIGIN"
                    else "[yellow]POTENTIAL[/yellow]" if cls == "POTENTIAL_ORIGIN"
                    else "[cyan]CANDIDATE[/cyan]"
                )
                hosts = ", ".join(c.get("dns_hosts", [])[:2])
                t.add_row(c["ip"], str(c["asn"]), f"{c.get('score', 0.0)}%", status_txt, hosts or "-")
            console.print(t)

            if any("curl_cmd" in c for c in r.potential_origins):
                console.print("\n[dim]Verify commands (run manually if authorized):[/dim]")
                for c in r.potential_origins[:5]:
                    console.print(f"  [cyan]{escape(c.get('curl_cmd', ''))}[/cyan]")


def write_output(path: str, content: str) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=str(p.parent), delete=False) as f:
        tmp = Path(f.name)
        f.write(content)
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(p.resolve())



# ---------------------------------------------------------------------------
# Self-update (--update). Standard library only, so it works before any
# third-party dependencies are installed.
#
# * Git clone of the official repository with no tracked local changes:
#   fast-forward-only pull (``git pull --ff-only``). Local changes are
#   never overwritten; a dirty tree or a non-official remote refuses.
# * Any other copy (ZIP download, single file): report the latest
#   GitHub release version and its URL. Nothing is overwritten.
# * Never downgrades: if this copy is newer than the latest release,
#   it says so and changes nothing.
# ---------------------------------------------------------------------------

def _parse_version(tag: Any) -> Optional[Tuple[int, ...]]:
    """Parse 'v4.3.2' / '4.3.2' into a comparable tuple, else None."""
    text = str(tag or "").strip().lstrip("vV")
    text = text.split("-", 1)[0].split("+", 1)[0]
    if not text:
        return None
    parts = []
    for piece in text.split("."):
        if not piece.isdigit():
            return None
        parts.append(int(piece))
    return tuple(parts) if parts else None


def fetch_latest_release(fetcher: Any = None) -> Dict[str, Any]:
    """Return the latest GitHub release for FlareTracer (mockable)."""
    if fetcher is not None:
        return fetcher()
    request = urllib.request.Request(
        f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest",
        headers={"Accept": "application/vnd.github+json",
                 "User-Agent": f"FlareTracer/{VERSION}"})
    with urllib.request.urlopen(request, timeout=15) as response:
        data = json.loads(response.read().decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Unexpected GitHub release response.")
    return data


def _release_info(release: Dict[str, Any]) -> Tuple[str, str]:
    """(version, url) from a release payload, with a trusted URL only."""
    version = str(release.get("tag_name") or "").strip().lstrip("vV")
    url = str(release.get("html_url") or "").strip()
    # Only ever print URLs on the official repository, whatever the
    # API payload contains.
    if not url.lower().startswith(f"{GITHUB_URL.lower()}/"):
        url = f"{RELEASES_URL}/tag/v{version}" if version else RELEASES_URL
    return version, url


def _git(repo_dir: Path, *args: str, runner: Any = subprocess.run) -> Any:
    return runner(["git", "-C", str(repo_dir), *args],
                  capture_output=True, text=True, timeout=120)


def _version_in_file(path: Path) -> Optional[str]:
    try:
        match = re.search(r'^VERSION\s*=\s*["\']([^"\']+)["\']',
                          path.read_text(encoding="utf-8", errors="ignore"),
                          re.MULTILINE)
    except OSError:
        return None
    return match.group(1) if match else None


def run_update(repo_dir: Optional[Path] = None, runner: Any = subprocess.run,
               fetcher: Any = None, out: Any = print) -> int:
    """Update FlareTracer: fast-forward pull in a clean official clone,
    otherwise report the latest release. Never overwrites local changes
    and never downgrades."""
    repo_dir = Path(repo_dir) if repo_dir else Path(__file__).resolve().parent
    out(f"FlareTracer v{VERSION} - checking for updates...")
    current = _parse_version(VERSION)

    # Latest release first: it decides whether an update exists at all
    # and guarantees we never move to an older version.
    latest_version, latest_url = "", RELEASES_URL
    release_error = False
    try:
        latest_version, latest_url = _release_info(fetch_latest_release(fetcher))
    except Exception:
        release_error = True
    latest = _parse_version(latest_version)
    if latest is not None and current is not None and latest < current:
        out(f"[+] This copy (v{VERSION}) is newer than the latest release "
            f"(v{latest_version}), so there is nothing to update.")
        out("    FlareTracer never downgrades. Latest release: "
            f"{latest_url}")
        return 0

    if (repo_dir / ".git").exists():
        try:
            remote = _git(repo_dir, "remote", "get-url", "origin", runner=runner)
            status = _git(repo_dir, "status", "--porcelain", runner=runner)
        except (OSError, subprocess.SubprocessError) as exc:
            out(f"[!] Could not run git: {exc}")
            out(f"    Download the latest version from {RELEASES_URL}")
            return 1
        remote_url = (remote.stdout or "").strip().lower().rstrip("/")
        if remote_url.endswith(".git"):
            remote_url = remote_url[:-4]
        expected_remotes = {
            f"https://github.com/{GITHUB_REPO.lower()}",
            f"git@github.com:{GITHUB_REPO.lower()}",
            f"ssh://git@github.com/{GITHUB_REPO.lower()}",
        }
        if remote.returncode != 0 or remote_url not in expected_remotes:
            out("[!] This git clone does not point at the official FlareTracer")
            out(f"    repository ({GITHUB_URL}), so I will not pull into it.")
            return 1
        if status.returncode != 0:
            out("[!] This folder looks like a git clone but git status failed.")
            out(f"    Download the latest version from {RELEASES_URL}")
            return 1
        # Untracked files (for example saved reports) do not block a
        # fast-forward pull; git itself refuses if one would be
        # overwritten. Tracked local modifications always block it.
        tracked_changes = [
            line for line in (status.stdout or "").splitlines()
            if line.strip() and not line.startswith("??")
        ]
        if tracked_changes:
            out("[!] You have local changes in this folder, so I will not update")
            out("    automatically - your changes will not be overwritten.")
            out("    Commit or stash them first, then run --update again,")
            out(f"    or download a fresh copy from {RELEASES_URL}")
            return 1
        if latest is not None and current is not None and latest == current:
            out(f"[+] Already up to date: v{VERSION} is the latest release.")
            out(f"    {latest_url}")
            return 0
        before = VERSION
        out("[+] Clean official git clone found. Pulling the latest version "
            "(fast-forward only)...")
        try:
            pull = _git(repo_dir, "pull", "--ff-only", runner=runner)
        except (OSError, subprocess.SubprocessError) as exc:
            out(f"[!] Update failed: {exc}")
            return 1
        if (pull.stdout or "").strip():
            out(pull.stdout.strip())
        if pull.returncode != 0:
            out("[!] Update failed. Your files were not changed.")
            if (pull.stderr or "").strip():
                out("    " + pull.stderr.strip().splitlines()[-1])
            out(f"    You can also download manually from {RELEASES_URL}")
            return 1
        after = _version_in_file(repo_dir / "flaretracer.py") or before
        out(f"[+] Updated: v{before} -> v{after}")
        out("[+] Done. If requirements changed, run: pip install -r requirements.txt")
        return 0

    # Not a git clone (e.g. downloaded ZIP or single file): report the
    # latest release and link; never overwrite this copy automatically.
    if release_error or latest is None:
        out("[!] Could not reach GitHub to check the latest release.")
        out(f"    This copy is v{VERSION}. Check for a newer release at:")
        out(f"    {RELEASES_URL}")
        return 1
    if latest == current:
        out(f"[+] Already up to date: v{VERSION} is the latest release.")
    else:
        out(f"[+] A newer FlareTracer release is available: "
            f"v{VERSION} -> v{latest_version}")
    out(f"    Latest release: {latest_url}")
    out("    This copy was not installed with git, so it cannot auto-update.")
    out("    Tip: next time use 'git clone' and updates are one command:")
    out(f"         git clone {GITHUB_URL}.git")
    out("         python flaretracer.py --update")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="flaretracer",
        description=f"FlareTracer v{VERSION} — Universal Cloudflare Origin Discovery + Multi-CDN/WAF/SNI Verification",
        epilog=("Optional API keys are read from environment variables only: "
                "SHODAN_KEY, CENSYS_TOKEN, SECURITYTRAILS_KEY. There are no "
                "command-line key flags, because flag values leak into shell "
                "history and process listings."),
    )
    p.add_argument("-t", "--target", action="append", help="Target domain (repeatable)")
    p.add_argument("--confirm-scope", action="store_true", help="Confirm authorization")
    p.add_argument("--scope-file", help="Allowlist file of authorized root domains")
    p.add_argument("--active", action="store_true",
                   help="Enable active Host-header/SNI/HTML/SSL/Favicon/WAF verification on non-CDN candidate IPs")
    p.add_argument("--ports", action="store_true", help="Check common ports during active verification")
    p.add_argument("--resolve-subdomains", action="store_true", help="Expand with DNS wordlist")
    p.add_argument("--wordlist", help="Custom wordlist for subdomain expansion")
    p.add_argument("--workers", type=int, default=DEFAULT_THREADS, help="Concurrent DNS workers")
    p.add_argument("--output", choices=("text", "json", "html", "csv", "sarif", "md"), default="text")
    p.add_argument("--output-file", help="Output file path")
    p.add_argument("--no-asn", dest="asn", action="store_false", help="Skip ASN lookups")
    p.set_defaults(asn=True)
    p.add_argument("--shodan-internetdb", action="store_true", default=True,
                   help="Query Shodan InternetDB (free, no key) for open ports/hostnames")
    p.add_argument("--no-shodan-internetdb", dest="shodan_internetdb", action="store_false")
    # API keys are environment-only (see epilog): deliberately no
    # --shodan-key / --censys-token / --securitytrails-key flags.
    p.set_defaults(
        censys_token=os.environ.get("CENSYS_TOKEN"),
        shodan_key=os.environ.get("SHODAN_KEY"),
        securitytrails_key=os.environ.get("SECURITYTRAILS_KEY"),
    )
    p.add_argument("--tor", action="store_true", help="Route public-source requests through local Tor")
    p.add_argument("--no-verify-ssl", action="store_true", help="Disable TLS verification")
    p.add_argument("--stealth", action="store_true", help="Add random delays & rotate User-Agent")
    p.add_argument("--refresh-cf-ranges", "--update-ranges", dest="refresh_cf_ranges",
                   action="store_true",
                   help="Force refresh Cloudflare CIDRs (--update-ranges is a legacy alias)")
    p.add_argument("--update", action="store_true",
                   help="Update FlareTracer from the official GitHub releases "
                        f"({GITHUB_REPO}) and exit; use it on its own")
    p.add_argument("--no-color", action="store_true",
                   help="Plain output: no colours, panels or table drawing")
    p.add_argument("--no-cache", action="store_true", help="Do not save scan history to SQLite")
    p.add_argument("--debug", action="store_true")
    p.add_argument("--quiet", action="store_true")
    p.add_argument("--self-test", action="store_true", help="Run built-in unit tests and exit")
    p.add_argument("--version", action="version", version=f"FlareTracer {VERSION}")
    return p


def run_self_test() -> int:
    assert strip_wildcard("*.example.com") == "example.com"
    assert is_subdomain_of("api.example.com", "example.com")
    assert not is_subdomain_of("notexample.com", "example.com")
    assert is_public_ip("8.8.8.8")
    assert not is_public_ip("127.0.0.1")
    assert mmh3_hash32(b"hello") == 613153351
    assert _decode_chunked(b"5\r\nhello\r\n0\r\n\r\n") == b"hello"
    cdn_ok, name = fingerprint_cdn_from_headers({"Server": "cloudflare", "CF-RAY": "abc"})
    assert cdn_ok and name == "Cloudflare"
    cdn_ok2, name2 = fingerprint_cdn_from_headers({"Server": "hcdn", "x-hcdn-request-id": "123"})
    assert cdn_ok2 and "Hostinger" in name2
    cdn_ok3, name3 = fingerprint_cdn_from_headers({"Server": "LiteSpeed"})
    assert not cdn_ok3 and "LiteSpeed" in name3
    assert VERSION == "4.3.2"
    assert _parse_version("v4.3.2") == (4, 3, 2)
    assert _parse_version("not-a-version") is None
    assert clean_names(["api.example.com", "evil\r\nInjected: x.example.com",
                        "notexample.com"], "example.com") == ["api.example.com"]
    assert _csv_safe("=cmd") == "'=cmd"
    console.print(f"[bold green]✓ Self-test passed (v{VERSION}).[/bold green]")
    return 0


def load_scope(path: Optional[str]) -> List[str]:
    if not path:
        return []
    return [normalize_domain(l.split("#", 1)[0].strip())
            for l in Path(path).read_text(encoding="utf-8").splitlines()
            if l.split("#", 1)[0].strip()]


def _sigint(sig: int, frame: Any) -> None:
    console.print("\n[yellow]Interrupted by user.[/yellow]")
    sys.exit(130)


def main(argv: Optional[List[str]] = None) -> int:
    global _DEBUG, _QUIET, _STEALTH
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    # --help / --version are handled by argparse during parse_args, and
    # --update / --self-test run before the dependency check below, so
    # all four work with no third-party packages installed.
    if "--update" in argv or "update" in argv:
        update_tokens = [a for a in argv if a in ("--update", "update")]
        if len(update_tokens) == 1 and set(argv) <= {"--update", "update", "--no-color"}:
            return run_update()
        parser.error("--update must be used on its own: "
                     "python flaretracer.py --update")
    args = parser.parse_args(argv)
    set_no_color(args.no_color)
    if args.self_test:
        return run_self_test()
    if not args.target:
        parser.error("the following arguments are required: -t/--target")
    if not args.confirm_scope:
        parser.error("the following arguments are required: --confirm-scope")
    if not 1 <= args.workers <= 100:
        parser.error("--workers must be between 1 and 100.")
    if args.output_file and args.output == "text":
        parser.error("--output-file needs a file format: "
                     "--output json|html|csv|sarif|md")
    if args.wordlist and not Path(args.wordlist).is_file():
        parser.error(f"--wordlist file not found: {args.wordlist}")
    if _MISSING_DEPS:
        print("[!] Missing dependencies: " + ", ".join(_MISSING_DEPS),
              file=sys.stderr)
        print("    Install them with: pip install -r requirements.txt",
              file=sys.stderr)
        print("    (--help, --version, --update and --self-test work "
              "without them.)", file=sys.stderr)
        return 2
    _DEBUG = args.debug
    # A machine-readable report written to stdout must be the only thing
    # on stdout: suppress banner/progress/log lines for that case.
    _QUIET = args.quiet or (args.output != "text" and not args.output_file)
    _STEALTH = args.stealth
    signal.signal(signal.SIGINT, _sigint)
    if not _QUIET:
        console.print(f"[bold red]{escape(BANNER)}[/bold red]")
        console.print("[bold red]LEGAL:[/bold red] Authorized security testing only.\n")
    if args.no_verify_ssl:
        set_ssl_verify(False)
        warn("SSL verification disabled.")
    if args.tor:
        if not configure_tor():
            error("Tor failed — aborting.")
            return 2
        success("Tor routing enabled.")
    try:
        allowed = load_scope(args.scope_file)
        targets = [normalize_domain(t) for t in args.target]
        for t in targets:
            if allowed and not any(is_subdomain_of(t, root) for root in allowed):
                raise ValueError(f"{t} is outside --scope-file allowlist.")
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
        return 2
    cidrs = load_cf_ranges(force_update=args.refresh_cf_ranges)
    if not cidrs:
        error("Cloudflare CIDRs unavailable.")
        return 2
    reports: List[ScanReport] = []
    for t in targets:
        try:
            reports.append(scan_domain(t, cidrs, args))
        except Exception as exc:
            error(f"{t}: {type(exc).__name__}: {exc}")
            debug_exc(exc, t)
    if not reports:
        return 2
    if args.output == "json":
        out = json.dumps({"reports": [report_to_dict(r) for r in reports]}, indent=2)
    elif args.output == "html":
        out = render_html(reports)
    elif args.output == "csv":
        out = render_csv(reports)
    elif args.output == "sarif":
        out = render_sarif(reports)
    elif args.output == "md":
        out = render_markdown(reports)
    else:
        render_cli(reports)
        out = ""
    if args.output_file and out:
        write_output(args.output_file, out)
        success(f"Saved {args.output.upper()} report to {args.output_file}")
    elif out:
        print(out)
    return 0 if any(r.potential_origins for r in reports) else 1


if __name__ == "__main__":
    raise SystemExit(main())