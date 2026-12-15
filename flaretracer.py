#!/usr/bin/env python3
"""
FlareTracer v5.1.1 - Cloudflare Origin Discovery Suite.
Combines FlareTracer + CloudKill + Unwaf + WafW00f.
Author: huzaifa818 | License: MIT
Repository: https://github.com/huzaifa818/FlareTracer

Authorized security testing only: only assess domains you own or have
written permission to test.

API keys and other secrets are read from environment variables only
(SHODAN_KEY, CENSYS_TOKEN, SECURITYTRAILS_KEY, DNSDUMPSTER_KEY,
FLARETRACER_SIGN_KEY, FLARETRACER_WEBHOOK_URL). There are deliberately
no command-line flags for secret values, because flags leak into shell
history and process listings.

--help, --version, --update and --self-test work with no third-party
packages installed. Scanning needs the packages in requirements.txt.
"""
from __future__ import annotations

import argparse
import atexit
import base64
import concurrent.futures as cf
import csv
import datetime as dt
import difflib
import gzip
import hashlib
import html
import io
import ipaddress
import json
import math
import os
import random
import re
import secrets as _secrets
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
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

# Third-party packages are imported defensively so that --help, --version,
# --update and --self-test work before requirements are installed.
try:
    import dns.exception
    import dns.resolver
except ImportError:  # pragma: no cover - exercised without dependencies
    dns = None  # type: ignore[assignment]

try:
    import requests
    import urllib3
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
except ImportError:  # pragma: no cover - exercised without dependencies
    requests = None  # type: ignore[assignment]
    urllib3 = None  # type: ignore[assignment]
    HTTPAdapter = None  # type: ignore[assignment,misc]
    Retry = None  # type: ignore[assignment,misc]

try:
    from rich.console import Console
    from rich.markup import escape
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, TextColumn
    from rich.table import Table
except ImportError:  # pragma: no cover - plain fallback without rich
    Console = Panel = Progress = SpinnerColumn = TextColumn = Table = None  # type: ignore[assignment,misc]

    def escape(text: Any) -> str:  # type: ignore[no-redef]
        return str(text)

if urllib3 is not None:
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

VERSION = "5.1.1"
GITHUB_REPO = "huzaifa818/FlareTracer"
GITHUB_URL = f"https://github.com/{GITHUB_REPO}"
CF_ASN = "AS13335"
DEFAULT_THREADS = 20
HTTP_TIMEOUT = 10
RATE_LIMIT_DELAY = 0.12

# Bounded work: a huge provider answer must not make a run crawl.
MAX_TARGETS = 25
MAX_PROVIDER_NAMES = 2000
MAX_PROVIDER_IPS = 2000
MAX_HOSTNAMES = 2000
MAX_CANDIDATE_IPS = 2000
MAX_NEIGHBORS = 256
MAX_WORDLIST_ENTRIES = 1500
MAX_WORKERS = 30
MAX_BATCH_CONCURRENCY = 5
MAX_PLUGINS = 20
CF_CACHE_TTL_SECONDS = 7 * 24 * 60 * 60

CACHE_DIR = Path(os.environ.get("FLARETRACER_CACHE")
                 or os.environ.get("FLARETRACE_CACHE")
                 or Path.home() / ".cache" / "flaretracer")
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
origin direct-connect mail smtp ftp sftp cpanel webmail
""".split()

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:124.0) Gecko/20100101 Firefox/124.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
]

MAIL_PROVIDERS = ("google.com", "googlemail.com", "zoho.com", "outlook.com", "microsoft.com",
                  "yahoo.com", "protonmail.ch", "proton.me", "icloud.com", "gmail.com")

PROFILES: Dict[str, Dict[str, Any]] = {
    "researcher": {"html": 0.55, "ssl": 0.25, "header": 0.10, "favicon": 10.0,
                   "confirm": 70, "potential": 40, "max_neighbors": 64},
    "pentester": {"html": 0.50, "ssl": 0.30, "header": 0.10, "favicon": 10.0,
                  "confirm": 65, "potential": 35, "max_neighbors": 128},
    "bugbounty": {"html": 0.50, "ssl": 0.25, "header": 0.10, "favicon": 15.0,
                  "confirm": 70, "potential": 45, "max_neighbors": 256},
    "enterprise": {"html": 0.60, "ssl": 0.25, "header": 0.15, "favicon": 0.0,
                   "confirm": 75, "potential": 50, "max_neighbors": 64},
    "automation": {"html": 0.45, "ssl": 0.25, "header": 0.10, "favicon": 20.0,
                   "confirm": 65, "potential": 40, "max_neighbors": 32},
}

BANNER = r"""
  ______ _                 _______
 |  ____| |               |__   __|
 | |__  | | __ _ _ __ ___    | |_ __ __ _  ___ ___ _ __
 |  __| | |/ _` | '__/ _ \   | | '__/ _` |/ __/ _ \ '__|
 | |    | | (_| | | |  __/   | | | | (_| | (_|  __/ |
 |_|    |_|\__,_|_|  \___|   |_|_|  \__,_|\___\___|_|

        v5.1.1  |  Passive-First Origin Discovery  |  by huzaifa818
"""

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

_DEBUG = False
_QUIET = False
_STEALTH = False
_CI = False
_NO_COLOR = bool(os.environ.get("NO_COLOR"))
_DIAG_TO_STDERR = False
_TOR_MODE = False
_PROXIES: Optional[Dict[str, str]] = None
_SECRET_VALUES: Set[str] = set()
_SECRET_ENV_VARS = ("SHODAN_KEY", "CENSYS_TOKEN", "SECURITYTRAILS_KEY",
                    "DNSDUMPSTER_KEY", "FLARETRACER_SIGN_KEY",
                    "FLARETRACER_WEBHOOK_URL")


class _PlainConsole:
    """Minimal rich-free / plain console: strips markup, honours stream."""

    def __init__(self, stderr: bool = False, no_color: bool = True):
        self._stderr = stderr
        self.no_color = no_color

    def print(self, *args: Any, **_kw: Any) -> None:
        text = " ".join(str(a) for a in args)
        text = re.sub(r"\[/?[a-zA-Z0-9_ #]+\]", "", text)
        print(text, file=sys.stderr if self._stderr else sys.stdout)

    def rule(self, title: str = "", **_kw: Any) -> None:
        clean = re.sub(r"\[/?[a-zA-Z0-9_ #]+\]", "", str(title))
        print(f"--- {clean} ---", file=sys.stderr if self._stderr else sys.stdout)


def _make_console(stderr: bool = False, no_color: bool = False):
    if Console is not None:
        return Console(stderr=stderr, no_color=no_color or _NO_COLOR,
                       highlight=False)
    return _PlainConsole(stderr=stderr)


console = _make_console()


def _configure_console(stderr: bool = False, no_color: bool = False) -> None:
    """Route diagnostics to stderr for machine-readable stdout; plain mode."""
    global console, _DIAG_TO_STDERR, _NO_COLOR
    _DIAG_TO_STDERR = stderr
    _NO_COLOR = no_color or bool(os.environ.get("NO_COLOR"))
    console = _make_console(stderr=stderr, no_color=_NO_COLOR)


def _register_secret(value: Optional[str]) -> None:
    if value and len(str(value)) >= 4:
        _SECRET_VALUES.add(str(value))


def _redact(text: Any) -> str:
    """Remove secret values / auth material from anything we print."""
    out = str(text)
    secrets_known = set(_SECRET_VALUES)
    for var in _SECRET_ENV_VARS:
        val = os.environ.get(var)
        if val and len(val) >= 4:
            secrets_known.add(val)
    for val in sorted(secrets_known, key=len, reverse=True):
        out = out.replace(val, "[REDACTED]")
        if "://" in val:
            tail = val.split("://", 1)[1]
            if len(tail) >= 8:
                out = out.replace(tail, "[REDACTED]")
    out = re.sub(r"(?i)(authorization|api[-_]?key|apikey|x-api-key|token|"
                 r"password|secret)(\s*[:=]\s*)(?:bearer\s+)?[^\s,;\]}\']+",
                 r"\1\2[REDACTED]", out)
    out = re.sub(r"(?i)([?&](?:key|token|api[-_]?key|access_token|auth)=)[^&\s]+",
                 r"\1[REDACTED]", out)
    out = re.sub(r"https://hooks\.slack\.com/[^\s\]}\']+", "[REDACTED-WEBHOOK]", out)
    out = re.sub(r"https://(?:discord\.com|discordapp\.com)/api/webhooks/[^\s\]}\']+",
                 "[REDACTED-WEBHOOK]", out)
    return out


def _safe_url(url: str, params: Optional[Dict[str, Any]] = None) -> str:
    """URL safe for debug logs: secret query values removed."""
    try:
        parts = urllib.parse.urlsplit(str(url))
        query = [(k, "[REDACTED]" if re.search(r"(?i)key|token|auth|secret|password", k) else v)
                 for k, v in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)]
        safe = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path,
                                        urllib.parse.urlencode(query), ""))
    except Exception:
        safe = str(url)
    if params:
        shown = {k: ("[REDACTED]" if re.search(r"(?i)key|token|auth|secret|password", str(k)) else v)
                 for k, v in params.items()}
        safe = f"{safe} params={shown}"
    return _redact(safe)


def _ts() -> str:
    return time.strftime("%H:%M:%S")


def _fmt(m: Any) -> str:
    return escape(str(m))


def info(msg: str) -> None:
    if not _QUIET:
        console.print(f"[dim]{_ts()}[/dim] [cyan]{_fmt(_redact(msg))}[/cyan]")


def success(msg: str) -> None:
    if not _QUIET:
        console.print(f"[dim]{_ts()}[/dim] [bold green]✓[/bold green] {_fmt(_redact(msg))}")


def warn(msg: str) -> None:
    if not _QUIET:
        console.print(f"[dim]{_ts()}[/dim] [bold yellow]![/bold yellow] {_fmt(_redact(msg))}")


def error(msg: str) -> None:
    console.print(f"[dim]{_ts()}[/dim] [bold red]✗[/bold red] {_fmt(_redact(msg))}")


def debug(msg: str) -> None:
    if _DEBUG:
        console.print(f"[dim]{_ts()} [DEBUG] {_fmt(_redact(msg))}[/dim]")


def debug_exc(exc: BaseException, ctx: str = "") -> None:
    if not _DEBUG:
        return
    tb = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    console.print(f"[dim]{_ts()} [TRACE:{_fmt(_redact(ctx))}] {_fmt(_redact(tb))}[/dim]")


def section(title: str) -> None:
    if not _QUIET and not _CI:
        console.rule(f"[bold blue]{_fmt(_redact(title))}[/bold blue]")


_rate_lock = threading.Lock()
_last_req_time = 0.0
_ssl_verify = True
_session: Any = None


def _rate_wait() -> None:
    global _last_req_time
    delay = RATE_LIMIT_DELAY + (random.uniform(0.2, 0.8) if _STEALTH else 0)
    with _rate_lock:
        now = time.monotonic()
        wait = (_last_req_time + delay) - now
        if wait > 0:
            time.sleep(wait)
        _last_req_time = time.monotonic()


def _build_session(proxies: Optional[Dict[str, str]] = None):
    if requests is None:
        raise RuntimeError("Missing dependency 'requests'. Install with: "
                           "pip install -r requirements.txt")
    s = requests.Session()
    retry = Retry(total=2, connect=2, read=2, status=0, backoff_factor=0.5,
                  allowed_methods=["GET", "POST", "HEAD"], raise_on_status=False)
    s.mount("http://", HTTPAdapter(max_retries=retry))
    s.mount("https://", HTTPAdapter(max_retries=retry))
    s.headers.update({"Accept": "application/json, text/html, */*"})
    effective = proxies if proxies is not None else _PROXIES
    if effective:
        s.proxies.update(effective)
    return s


def _get_session():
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
    global _ssl_verify
    _ssl_verify = verify
    if not verify and urllib3 is not None:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    _close_session()  # rebuilt lazily, preserving any Tor proxies


def configure_tor(host: str = "127.0.0.1", port: int = 9050) -> bool:
    """Route web requests through Tor SOCKS5 with remote DNS (socks5h).

    Direct-socket features (SNI-to-IP, port checks, neighbour scan) and
    local DNS resolution cannot go through Tor, so they are disabled /
    refused in Tor mode instead of leaking. DNS lookups use DNS-over-HTTPS
    through the Tor session.
    """
    global _session, _TOR_MODE, _PROXIES
    try:
        import socks  # noqa: F401
    except ImportError:
        error("[Tor] PySocks missing. Run: pip install PySocks")
        return False
    try:
        socket.create_connection((host, port), timeout=3).close()
    except OSError:
        error(f"[Tor] No SOCKS proxy on {host}:{port}")
        return False
    _PROXIES = {"http": f"socks5h://{host}:{port}",
                "https": f"socks5h://{host}:{port}"}
    _TOR_MODE = True
    _close_session()
    _session = _build_session(proxies=_PROXIES)
    return True


_tor_warned: Set[str] = set()


def _tor_block(feature: str) -> None:
    """Warn once that a direct-socket feature is disabled in Tor mode."""
    if feature not in _tor_warned:
        _tor_warned.add(feature)
        warn(f"[Tor] {feature} is disabled in Tor mode: it would need a "
             "direct socket / local DNS and would leak outside Tor.")


def http_get(url: str, params: Optional[Dict[str, Any]] = None,
             headers: Optional[Dict[str, str]] = None,
             timeout: int = HTTP_TIMEOUT, allow_redirects: bool = True):
    _rate_wait()
    debug(f"GET {_safe_url(url, params)}")
    h = {"User-Agent": random.choice(USER_AGENTS) if _STEALTH else USER_AGENTS[0]}
    if headers:
        h.update(headers)
    return _get_session().get(url, params=params, headers=h, timeout=timeout,
                              verify=_ssl_verify, allow_redirects=allow_redirects)


def http_post(url: str, json_body: Optional[Any] = None,
              headers: Optional[Dict[str, str]] = None,
              timeout: int = HTTP_TIMEOUT):
    _rate_wait()
    debug(f"POST {_safe_url(url)}")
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


_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _valid_hostname(name: str) -> bool:
    return (0 < len(name) <= 253 and "." in name
            and all(_LABEL_RE.fullmatch(lbl) for lbl in name.split(".")))


def clean_names(raw: Any, domain: str,
                limit: Optional[int] = MAX_PROVIDER_NAMES) -> List[str]:
    """In-scope, syntactically valid hostnames only, deterministically capped.

    Non-string items and bogus names (spaces, markup, path tricks, bad
    labels) are dropped, so provider/plugin output cannot inject names.
    """
    out: Set[str] = set()
    if isinstance(raw, (str, bytes)) or raw is None:
        return []
    try:
        items = list(raw)
    except TypeError:
        return []
    for item in items:
        if not isinstance(item, str):
            continue
        n = strip_wildcard(item)
        if n and _valid_hostname(n) and is_subdomain_of(n, domain):
            out.add(n)
    names = sorted(out)
    if limit is not None:
        names = names[:max(0, limit)]
    return names


def clean_ips(raw: Any, limit: Optional[int] = MAX_PROVIDER_IPS) -> List[str]:
    out: Set[str] = set()
    if isinstance(raw, (str, bytes)) or raw is None:
        return []
    try:
        items = list(raw)
    except TypeError:
        return []
    for item in items:
        if not isinstance(item, str):
            continue
        ip = item.strip()
        if is_public_ip(ip):
            out.add(ip)
    ips = sorted(out)
    if limit is not None:
        ips = ips[:max(0, limit)]
    return ips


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
        if size == 0:
            break
        out.extend(data[pos:pos + size])
        pos += size + 2
    return bytes(out)


def https_get_sni(ip: str, domain: str, path: str = "/",
                  timeout: float = 6.0) -> Optional[Tuple[int, Dict[str, str], bytes, Optional[bytes]]]:
    if _TOR_MODE:
        _tor_block("Direct IP/SNI verification")
        return None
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
                body = gzip.decompress(body)
            except Exception:
                pass
        return status, hdrs, body, cert_der
    except Exception:
        return None


def fingerprint_cdn_from_headers(headers: Dict[str, str], candidate: bool = False) -> Tuple[bool, str]:
    h = {str(k).lower(): str(v).lower() for k, v in (headers or {}).items()}
    srv = h.get("server", "")
    via = h.get("via", "")
    cookie = str(h.get("set-cookie", ""))
    hdr_blob = " ".join(f"{k}:{v}" for k, v in h.items())
    # PaaS origin markers are NOT CDN evidence. A Render/Heroku/Fly app
    # behind Cloudflare is the origin (PAAS_EDGE); serving directly it is
    # PAAS_ORIGIN. Only the CDN's own address space/headers make CDN_EDGE.
    paas_hdr = fingerprint_paas_from_headers(h)
    if "lovable" in hdr_blob:
        return True, "Cloudflare Serverless (Lovable)"
    if paas_hdr and "cf-ray" not in h and "cloudflare" not in srv:
        return False, f"{paas_hdr} (PaaS)"
    if paas_hdr and candidate:
        # Direct candidate response carrying BOTH PaaS origin markers and
        # Cloudflare front-door headers: the PaaS app is the origin behind
        # Cloudflare (PAAS_EDGE), not a Cloudflare edge. ASN/range checks
        # already filtered true AS13335 edges before verification.
        return False, f"{paas_hdr} (PaaS behind Cloudflare)"
    if "x-deployment-id" in h and not paas_hdr and ("cf-ray" in h or "cloudflare" in srv):
        return True, "Cloudflare Serverless (Workers/Pages)"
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


def _host_in_scope(host: str, domain: str) -> bool:
    h=(host or "").strip().lower().rstrip("."); d=(domain or "").strip().lower().rstrip(".")
    return bool(h and d and (h==d or h.endswith("."+d)))

def _cert_name_matches(name: str, host: str) -> bool:
    n=(name or "").strip().lower().rstrip("."); h=(host or "").strip().lower().rstrip(".")
    if not n or not h: return False
    if n.startswith("*."):
        base=n[2:]; return h.endswith("."+base) and h[:-len(base)-1] and "." not in h[:-len(base)-1]
    return n==h

def _cert_matches_host(parsed: Dict[str,str], hosts) -> bool:
    names=re.findall(r"DNS:([^,\s]+)", parsed.get("san","") or "")
    cn=re.search(r"(?:^|[,/])\s*CN\s*=\s*([^,/]+)", parsed.get("subject","") or "")
    if cn: names.append(cn.group(1).strip())
    return any(_cert_name_matches(n,h) for n in names for h in hosts if h)

def _dedupe_label(*parts: str) -> str:
    seen=[]; 
    for part in parts:
        for item in str(part or "").split(" | "):
            item=item.strip()
            if item and item.lower() not in [x.lower() for x in seen]: seen.append(item)
    return " | ".join(seen)

_SOURCE_WEIGHTS={"target_dns":1.8,"dns":1.6,"SPF_MX":1.3,"ViewDNS":1.1,"crt.sh":0.9,"CertSpotter":0.9,"URLScan":0.8,"WaybackCDX":0.6,"JSRecon":0.7,"AlienVault":0.6,"AnubisDB":0.5,"RapidDNS":0.5,"HackerTarget":0.5,"SubdomainCenter":0.5,"Censys":1.1,"Shodan":0.9,"ShodanFavicon":1.2,"SecurityTrails":1.1,"SecurityTrailsHistory":1.2,"DNSDumpster":0.8,"URLScanFavicon":1.0,"ThreatMiner":0.7,"CommonCrawl":0.6}
# DOES: Differential Origin Echo Scoring. Hand-weighted log-odds model
# (weights are expert-set, NOT fitted/calibrated on a ground-truth set;
# does_probability is a model score, not an empirical probability):
# prior log-odds -2.2 (most candidates are not the origin); each echo adds
# its log likelihood-ratio; echoes in the same cluster (network /
# application / temporal) are correlated, so repeats are discounted
# (dependence modelling) instead of naively summed. Negative evidence
# subtracts. CONFIRMED needs agreement across independent clusters.
_DOES_WEIGHTS={"tls_san_exact":3.2,"validator_echo":2.4,"error_echo":1.8,
 "header_echo":1.2,"protocol_echo":1.0,"timing_echo":0.9,"favicon_echo":1.6,
 "html_echo":1.8,"paas_header_echo":0.8,"internetdb_hostname":1.4,"bare_ip_divergence":0.5,"passive_dns":0.8,"ct_hostname":0.5,
 "cdn_asn":-4.0,"serverless":-5.0,"unreachable":-0.4,"tls_mismatch":-2.5,
 "content_mismatch":-2.0,"stale_dns":-1.0,"shared_hosting":-1.2}
_DOES_CLUSTERS={"tls_san_exact":"network","tls_mismatch":"network",
 "protocol_echo":"network","timing_echo":"temporal","stale_dns":"temporal",
 "favicon_echo":"application","error_echo":"application",
 "content_mismatch":"application","validator_echo":"application",
 "html_echo":"application","header_echo":"application","bare_ip_divergence":"network",
 "paas_header_echo":"application"}
def does_score(echoes=None, sources=None) -> Dict[str, Any]:
    log_odds=-2.2; reasons=[]; seen={}
    for e in (echoes or []):
        w=_DOES_WEIGHTS.get(e,0.0)
        if not w: continue
        g=_DOES_CLUSTERS.get(e)
        if g and w>0:
            n=seen.get(g,0); seen[g]=n+1
            if n: w*=0.45**n
        log_odds+=w; reasons.append(f"{e}:{w:+.2f}")
    src=sorted((_SOURCE_WEIGHTS.get(x,0.4) for x in set(sources or [])),reverse=True)
    for i,w in enumerate(src):
        w=w*(0.45**i); log_odds+=w; reasons.append(f"source:{w:+.2f}")
    prob=1/(1+math.exp(-log_odds))
    clusters=len([g for g in seen if seen[g]>0])
    verdict=("CONFIRMED" if prob>=0.9 and clusters>=2 else
             "STRONG_CANDIDATE" if prob>=0.7 else
             "CANDIDATE" if prob>=0.35 else "UNLIKELY")
    return {"probability":round(prob,3),"score":round(prob*100,1),
            "verdict":verdict,"clusters":clusters,"reasons":reasons}
def passive_score(sources) -> float:
    if not sources: return 0.0
    return min(75.0, does_score([], sources)["score"])

_PAAS_ASNS={"397273":"Render","14340":"Heroku","40509":"Fly.io"}
# Offline PaaS prefix snapshot, used ONLY when ASN lookup fails so a
# passive/strict-passive run does not filter a known PaaS origin as
# CDN_EDGE. Render AS397273 announced prefixes (snapshot 2026-12-15);
# prefixes can change, so this is retention evidence, not confirmation.
_PAAS_PREFIXES=(("216.24.57.0/24","Render"),("74.220.56.0/24","Render"))
def fingerprint_paas_prefix(ip: str) -> str:
    try: addr=ipaddress.ip_address(ip)
    except ValueError: return ""
    for cidr,name in _PAAS_PREFIXES:
        try:
            if addr in ipaddress.ip_network(cidr): return name
        except ValueError: continue
    return ""
def _asn_number(asn: str) -> str:
    m=re.search(r"(?:^|\bAS)(\d{1,10})\b",(asn or ""),re.I)
    return m.group(1) if m else ""
def fingerprint_asn_paas(asn: str) -> str:
    a=(asn or "").lower(); num=_asn_number(asn)
    if num:
        # ASN number is authoritative: AS13335 mentioning Render is still
        # Cloudflare; AS397273 mentioning Cloudflare is still Render.
        return _PAAS_ASNS.get(num,"")
    if "render" in a: return "Render"
    if "heroku" in a: return "Heroku"
    if "fly.io" in a or "flyio" in a: return "Fly.io"
    if "railway" in a: return "Railway"
    return ""
def fingerprint_paas_from_headers(headers) -> str:
    h={str(k).lower():str(v).lower() for k,v in (headers or {}).items()}
    if "rndr-id" in h or "x-render-origin-server" in h or "render" in h.get("server",""):
        return "Render"
    if "x-heroku" in " ".join(h) or "heroku" in h.get("via",""):
        return "Heroku"
    if "fly-request-id" in h or "fly.io" in h.get("server",""):
        return "Fly.io"
    return ""

def fingerprint_asn_cdn(asn: str) -> str:
    a = (asn or "").lower(); num = _asn_number(asn)
    _by_num = {"13335": "Cloudflare", "16509": "AWS / CloudFront",
               "20940": "Akamai", "54113": "Fastly", "19551": "Imperva",
               "8075": "Microsoft / Azure", "396982": "Google Cloud",
               "47583": "Hostinger (provider)"}
    if num:
        if num in _PAAS_ASNS:
            return f"{_PAAS_ASNS[num]} (PaaS)"  # PaaS can BE the origin
        if num == "13335" and "lovable" in a:
            return "Cloudflare Serverless (Lovable)"
        return _by_num.get(num, "")
    if "lovable" in a:
        return "Cloudflare Serverless (Lovable)"
    if "cloudflare" in a:
        return "Cloudflare"
    paas = fingerprint_asn_paas(asn)
    if paas:
        return f"{paas} (PaaS)"
    for word, name in (("amazon", "AWS / CloudFront"), ("akamai", "Akamai"),
                       ("fastly", "Fastly"), ("incapsula", "Imperva"),
                       ("imperva", "Imperva"), ("microsoft", "Microsoft / Azure"),
                       ("google", "Google Cloud"),
                       ("hostinger", "Hostinger (provider)")):
        if word in a:
            return name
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


_cf_lock = threading.Lock()


def _valid_cidrs(raw: Any) -> List[str]:
    out: List[str] = []
    seen: Set[str] = set()
    if isinstance(raw, (str, bytes)) or raw is None:
        return out
    for item in raw:
        if not isinstance(item, str):
            continue
        cidr = item.strip()
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        canon = str(net)
        if canon not in seen:
            seen.add(canon)
            out.append(canon)
    return out


def _ensure_cache_dir() -> None:
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass


def _download_cf_ranges() -> List[str]:
    ranges: List[str] = []
    try:
        r = http_get(CF_API_URL, timeout=15)
        if r.status_code == 200:
            data = r.json()
            if isinstance(data, dict) and data.get("success"):
                res = data.get("result") or {}
                if isinstance(res, dict):
                    ranges.extend(res.get("ipv4_cidrs") or [])
                    ranges.extend(res.get("ipv6_cidrs") or [])
    except Exception as exc:
        debug_exc(exc, "cf-api")
    ranges = _valid_cidrs(ranges)
    if not ranges:
        for url in (CF_V4_URL, CF_V6_URL):
            try:
                r = http_get(url, timeout=15)
                if r.status_code == 200:
                    ranges.extend(l.strip() for l in r.text.splitlines() if l.strip())
            except Exception as exc:
                debug_exc(exc, f"cf-fetch {url}")
        ranges = _valid_cidrs(ranges)
    if ranges:
        try:
            _ensure_cache_dir()
            tmp = CF_RANGES_CACHE.with_suffix(".tmp")
            tmp.write_text("\n".join(ranges) + "\n", encoding="utf-8")
            tmp.replace(CF_RANGES_CACHE)
        except OSError:
            pass
        return ranges
    return []


def _read_cf_cache() -> List[str]:
    """Valid CIDRs from cache; corrupt lines are dropped, never trusted."""
    try:
        lines = CF_RANGES_CACHE.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []
    return _valid_cidrs([l.strip() for l in lines if l.strip()])


def load_cf_ranges(force_update: bool = False,
                   max_age_seconds: float = CF_CACHE_TTL_SECONDS,
                   now: Optional[float] = None) -> List[str]:
    """Cloudflare ranges with a 7-day TTL: stale/corrupt caches refresh.

    A failed refresh falls back to a still-valid stale cache (with a
    warning), then to the built-in ranges - never silently stale forever,
    because every run past the TTL retries the download.
    """
    cached = _read_cf_cache()
    age: Optional[float] = None
    try:
        age = max(0.0, (time.time() if now is None else now)
                  - CF_RANGES_CACHE.stat().st_mtime)
    except OSError:
        pass
    fresh = bool(cached and age is not None and age <= max_age_seconds)
    if cached and fresh and not force_update:
        return cached
    warn("Updating Cloudflare IP ranges...")
    downloaded = _download_cf_ranges()
    if downloaded:
        success(f"Saved {len(downloaded)} Cloudflare CIDRs.")
        return downloaded
    if cached:
        warn("Cloudflare range download failed - using the existing cache "
             f"({int(age or 0)}s old); will retry next run.")
        return cached
    warn("Using built-in fallback Cloudflare ranges.")
    return list(CF_RANGES_FALLBACK)


_cf_networks_cache: Dict[Tuple[str, ...], List[Any]] = {}


def is_cf_ip(ip: str, cidrs: List[str]) -> bool:
    """Check against exactly the CIDR list supplied (cached per list)."""
    key = tuple(cidrs or [])
    with _cf_lock:
        nets = _cf_networks_cache.get(key)
        if nets is None:
            nets = []
            for c in key:
                try:
                    nets.append(ipaddress.ip_network(c, strict=False))
                except ValueError:
                    continue
            _cf_networks_cache.clear()
            _cf_networks_cache[key] = nets
    try:
        addr = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    return any(addr.version == net.version and addr in net for net in nets)


_tls = threading.local()


def _resolver():
    if _TOR_MODE:
        raise RuntimeError("Local DNS resolution is disabled in Tor mode "
                           "(it would leak outside Tor); DNS-over-HTTPS "
                           "through Tor is used instead.")
    if dns is None:
        raise RuntimeError("Missing dependency 'dnspython'. Install with: "
                           "pip install -r requirements.txt")
    r = getattr(_tls, "resolver", None)
    if r is None:
        r = dns.resolver.Resolver(configure=True)
        r.nameservers = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
        r.lifetime = 5.0
        r.timeout = 3.0
        _tls.resolver = r
    return r


def _doh_answers(hostname: str, qtype: str) -> List[str]:
    """DNS-over-HTTPS through the (Tor) session: no local DNS leak."""
    try:
        r = http_get("https://cloudflare-dns.com/dns-query",
                     params={"name": hostname, "type": qtype},
                     headers={"Accept": "application/dns-json"}, timeout=15)
        if r.status_code != 200:
            return []
        data = r.json()
        answers = data.get("Answer") or [] if isinstance(data, dict) else []
        type_num = {"A": 1, "AAAA": 28, "TXT": 16, "MX": 15}.get(qtype)
        out = []
        for ans in answers:
            if isinstance(ans, dict) and ans.get("type") == type_num:
                out.append(str(ans.get("data", "")).strip().strip('"'))
        return [a for a in out if a]
    except Exception as exc:
        debug_exc(exc, f"doh {qtype}")
        return []


def resolve_records(hostname: str) -> List[Dict[str, str]]:
    records: List[Dict[str, str]] = []
    if _TOR_MODE:
        for qtype in ("A", "AAAA"):
            for ip in _doh_answers(hostname, qtype):
                if is_public_ip(ip):
                    records.append({"host": hostname, "ip": ip, "type": qtype})
        return records
    r = _resolver()
    resolver_failures = 0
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
            resolver_failures += 1
            continue
    if not records and resolver_failures == 2:
        # Networks that block direct UDP DNS still allow HTTPS. Use DoH
        # only after both direct lookups fail, not for ordinary NXDOMAIN
        # or no-answer results, so wordlist expansion stays bounded.
        for qtype in ("A", "AAAA"):
            for ip in _doh_answers(hostname, qtype):
                if is_public_ip(ip):
                    records.append({"host": hostname, "ip": ip, "type": qtype})
    return records


def resolve_host(hostname: str) -> Optional[str]:
    recs = resolve_records(hostname)
    for r in recs:
        if r["type"] == "A":
            return r["ip"]
    return recs[0]["ip"] if recs else None


def resolve_bulk(hosts: List[str], workers: int = DEFAULT_THREADS) -> List[Dict[str, str]]:
    hosts = list(dict.fromkeys(hosts or []))[:MAX_HOSTNAMES]
    if not hosts:
        return []
    workers = max(1, min(int(workers or DEFAULT_THREADS), MAX_WORKERS, len(hosts)))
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


def detect_wildcard(domain: str) -> Set[str]:
    """Wildcard DNS answers for a random, almost-certainly-nonexistent label."""
    probe = f"flaretracer-wildcard-{_secrets.token_hex(8)}.{domain}"
    return {r["ip"] for r in resolve_records(probe)}


def has_wildcard(domain: str) -> bool:
    return bool(detect_wildcard(domain))


def filter_wildcard_records(records: List[Dict[str, str]], wildcard_ips: Set[str],
                            protected_names: Set[str]) -> Tuple[List[Dict[str, str]], List[str]]:
    """Drop wordlist-only names whose every answer is a wildcard answer.

    Names also found by a provider (protected) are kept: they have
    independent evidence. Returns (kept_records, filtered_names).
    """
    if not wildcard_ips:
        return list(records), []
    by_host: Dict[str, List[Dict[str, str]]] = {}
    for rec in records:
        by_host.setdefault(rec["host"], []).append(rec)
    filtered = sorted(
        host for host, rows in by_host.items()
        if host not in protected_names
        and rows and all(row["ip"] in wildcard_ips for row in rows))
    drop = set(filtered)
    return [r for r in records if r["host"] not in drop], filtered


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
                _asn_cache.update({str(k): str(v) for k, v in data.items()})
    except Exception:
        pass


def _save_asn_cache() -> None:
    try:
        _ensure_cache_dir()
        with _asn_lock:
            snapshot = dict(_asn_cache)
        ASN_CACHE_FILE.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
    except Exception:
        pass


def asn_lookup(ip: str) -> str:
    _load_asn_cache()
    is_v6 = ipaddress.ip_address(ip).version == 6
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


def src_subdomaincenter(domain: str) -> List[str]:
    try:
        r = http_get(f"https://api.subdomain.center/?domain={domain}", timeout=25)
        if r.status_code == 200:
            data = r.json()
            if isinstance(data, list):
                return clean_names(data, domain)
    except Exception as exc:
        debug_exc(exc, "subdomaincenter")
    return []


def src_dnsdumpster(domain: str, key: str) -> List[str]:
    if not key:
        return []
    _register_secret(key)
    names: List[str] = []
    try:
        r = http_get(f"https://api.dnsdumpster.com/domain/{domain}",
                     headers={"X-API-Key": key}, timeout=25)
        if r.status_code == 200:
            data = r.json()
            if not isinstance(data, dict):
                return []
            for arr in ("a", "cname", "mx", "ns"):
                for item in data.get(arr, []) or []:
                    if not isinstance(item, dict):
                        continue
                    host = item.get("host", "")
                    if host:
                        # BUG FIX: take first token (hostname), not last (IP)
                        first = str(host).strip().split(" ")[0]
                        names.append(first)
            for txt in data.get("txt", []) or []:
                names.extend(re.findall(r"[a-zA-Z0-9._-]+\." + re.escape(domain), str(txt)))
    except Exception as exc:
        debug_exc(exc, "dnsdumpster")
    return clean_names(names, domain)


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
        names = [n for cert in data if isinstance(cert, dict)
                 for n in (cert.get("dns_names") or [])
                 if isinstance(cert.get("dns_names"), list)]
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
            payload = r.json()
            pdns = payload.get("passive_dns") or [] if isinstance(payload, dict) else []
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


def _urlscan_results(query: str) -> List[Dict[str, Any]]:
    r = http_get("https://urlscan.io/api/v1/search/",
                 params={"q": query, "size": 100}, timeout=20)
    if r.status_code != 200:
        return []
    payload = r.json()
    results = payload.get("results") or [] if isinstance(payload, dict) else []
    return [res for res in results if isinstance(res, dict)]

def src_urlscan(domain: str) -> Tuple[List[str], List[str]]:
    """Free, no key. Also harvest page IPs urlscan saw, not just names:
    a scan taken before the CDN was fronted (or of a direct subdomain)
    can carry the origin address."""
    try:
        results = _urlscan_results(f"domain:{domain}")
        names = [(res.get("page") or {}).get("domain", "") for res in results]
        ips = [(res.get("page") or {}).get("ip", "") for res in results]
        return clean_names(names, domain), clean_ips(ips)
    except Exception as exc:
        debug_exc(exc, "urlscan")
    return [], []

def src_urlscan_favicon(sha256: str, domain: str) -> Tuple[List[str], List[str]]:
    """Favicon pivot without a Shodan key (favup hint, free route):
    urlscan indexes response-file hashes, so hash:<favicon sha256>
    finds scans that served the same icon; their page IPs/domains are
    candidates. Only works if urlscan has scanned such a host."""
    if not re.fullmatch(r"[0-9a-fA-F]{64}", sha256 or ""):
        return [], []
    try:
        results = _urlscan_results(f"hash:{sha256.lower()}")
        names = [(res.get("page") or {}).get("domain", "") for res in results]
        ips = [(res.get("page") or {}).get("ip", "") for res in results]
        return clean_names(names, domain), clean_ips(ips)
    except Exception as exc:
        debug_exc(exc, "urlscan-favicon")
    return [], []

def src_threatminer(domain: str) -> Tuple[List[str], List[str]]:
    """Free, no key: ThreatMiner passive DNS (rt=2) + subdomains (rt=5)."""
    names: List[str] = []; ips: List[str] = []
    for rt in (2, 5):
        try:
            r = http_get("https://api.threatminer.org/v2/domain.php",
                         params={"q": domain, "rt": rt}, timeout=20)
            if r.status_code != 200:
                continue
            payload = r.json()
            rows = payload.get("results") or [] if isinstance(payload, dict) else []
            for row in rows:
                if isinstance(row, dict):
                    ips.append(str(row.get("ip", "")))
                    names.append(str(row.get("domain", "")))
                elif isinstance(row, str):
                    names.append(row)
        except Exception as exc:
            debug_exc(exc, "threatminer")
    return clean_names(names, domain), clean_ips(ips)

def src_commoncrawl(domain: str) -> List[str]:
    """Free, no key: Common Crawl index hostnames (Wayback sibling)."""
    try:
        r = http_get("https://index.commoncrawl.org/CC-MAIN-2025-30-index",
                     params={"url": f"*.{domain}", "output": "json", "limit": 1000},
                     timeout=25)
        if r.status_code != 200:
            return []
        pat = re.compile(r"([a-zA-Z0-9._-]+\." + re.escape(domain) + r")")
        found = []
        for line in (r.text or "").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            m = pat.search(str(row.get("url", ""))) if isinstance(row, dict) else None
            if m:
                found.append(m.group(1))
        return clean_names(found, domain)
    except Exception as exc:
        debug_exc(exc, "commoncrawl")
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
    if _TOR_MODE:
        txts = _doh_answers(domain, "TXT")
        mx_hosts = [a.split()[-1].rstrip(".").lower()
                    for a in _doh_answers(domain, "MX") if a.split()]
    else:
        txts, mx_hosts = [], []
        r = _resolver()
        try:
            txts = [txt.to_text() for txt in r.resolve(domain, "TXT")]
        except Exception:
            pass
        try:
            mx_hosts = [str(mx.exchange).rstrip(".").lower()
                        for mx in r.resolve(domain, "MX")]
        except Exception:
            pass
    for t in txts:
        if "v=spf1" in t:
            ips.extend(re.findall(r"ip4:(\d{1,3}(?:\.\d{1,3}){3})", t))
            ips.extend(re.findall(r"ip6:([0-9a-fA-F:]+)", t))
    for mx_host in mx_hosts:
        if any(mx_host.endswith(p) for p in MAIL_PROVIDERS):
            continue
        ips.extend(x["ip"] for x in resolve_records(mx_host))
    return clean_ips(ips)


def src_shodan_internetdb(ip: str) -> Dict[str, Any]:
    if not is_public_ip(ip) or ipaddress.ip_address(ip).version != 4:
        return {}
    try:
        r = http_get(f"https://internetdb.shodan.io/{ip}", timeout=8)
        if r.status_code == 200:
            data = r.json()
            return data if isinstance(data, dict) else {}
    except Exception:
        pass
    return {}


def src_js_recon(domain: str, baseline_html: str) -> Tuple[List[str], List[str], List[str]]:
    """Extracts JS URLs from HTML, fetches them, and returns (names, ips, endpoints)."""
    names: Set[str] = set()
    js_ips: Set[str] = set()
    endpoints: Set[str] = set()
    js_urls: List[str] = []
    base = f"https://{domain}"
    if baseline_html:
        for m in re.finditer(r"""(?:src|href)=["']([^"']+\.js(?:\?[^"']*)?)["']""", baseline_html, flags=re.I):
            u = m.group(1)
            if u.startswith("//"):
                u = "https:" + u
            elif u.startswith("/"):
                u = base + u
            host = urllib.parse.urlsplit(u).hostname or ""
            if _host_in_scope(host, domain):
                js_urls.append(u)
    for u in js_urls[:8]:
        try:
            r = http_get(u, timeout=8, allow_redirects=False)
            if r.status_code != 200:
                continue
            txt = r.text or ""
            for m in re.finditer(r"https?://[a-zA-Z0-9._/-]+", txt):
                endpoints.add(m.group(0).split("?")[0][:160])
            for m in re.finditer(r"[a-zA-Z0-9._-]+\." + re.escape(domain), txt):
                names.add(m.group(0).lower())
            for m in re.finditer(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", txt):
                if is_public_ip(m.group(1)):
                    js_ips.add(m.group(1))
            for m in re.finditer(r"['\"](/api/[a-zA-Z0-9._/-]+)['\"]", txt):
                endpoints.add(m.group(1))
        except Exception as exc:
            debug_exc(exc, f"js {u}")
    return (clean_names(sorted(names), domain), clean_ips(sorted(js_ips)),
            sorted(e for e in endpoints if e and " " not in e)[:50])


def src_censys(domain: str, token: str) -> List[str]:
    if not token:
        return []
    _register_secret(token)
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
        if not isinstance(data, dict):
            break
        for hit in data.get("results", []) or []:
            if not isinstance(hit, dict):
                continue
            ip = (hit.get("host") or {}).get("ip") if isinstance(hit.get("host"), dict) else None
            if ip:
                ips.append(ip)
        page_token = data.get("page_token")
        if not page_token:
            break
    return clean_ips(ips)


def src_shodan(domain: str, key: str) -> List[str]:
    if not key:
        return []
    _register_secret(key)
    try:
        r = http_get("https://api.shodan.io/shodan/host/search",
                     params={"key": key, "query": f"ssl.cert.subject.cn:{domain}"}, timeout=25)
        if r.status_code == 200:
            payload = r.json()
            matches = payload.get("matches", []) if isinstance(payload, dict) else []
            return clean_ips([m.get("ip_str", "") for m in matches if isinstance(m, dict)])
    except Exception as exc:
        debug_exc(exc, "shodan")
    return []


def src_shodan_favicon(mmh3: str, key: str) -> List[str]:
    """Favicon-hash pivot (favup/CloudKill hint): hosts serving same icon."""
    if not key or not str(mmh3).lstrip("-").isdigit():
        return []
    _register_secret(key)
    try:
        r = http_get("https://api.shodan.io/shodan/host/search",
                     params={"key": key, "query": f"http.favicon.hash:{mmh3}"}, timeout=25)
        if r.status_code == 200:
            payload = r.json()
            matches = payload.get("matches", []) if isinstance(payload, dict) else []
            return clean_ips([m.get("ip_str", "") for m in matches if isinstance(m, dict)])
    except Exception as exc:
        debug_exc(exc, "shodan-favicon")
    return []


def src_securitytrails_history(domain: str, key: str) -> List[str]:
    """Historical A records (CF-Hero/unwaf hint), not just subdomains."""
    if not key:
        return []
    _register_secret(key)
    ips: List[str] = []
    try:
        r = http_get(f"https://api.securitytrails.com/v1/history/{domain}/dns/a",
                     headers={"APIKEY": key}, timeout=25)
        if r.status_code == 200:
            payload = r.json()
            for rec in (payload.get("records", []) if isinstance(payload, dict) else []):
                if not isinstance(rec, dict):
                    continue
                for val in rec.get("values", []) or []:
                    if isinstance(val, dict) and val.get("ip"):
                        ips.append(str(val["ip"]))
    except Exception as exc:
        debug_exc(exc, "securitytrails-history")
    return clean_ips(ips)


def src_securitytrails(domain: str, key: str) -> List[str]:
    if not key:
        return []
    _register_secret(key)
    try:
        r = http_get(f"https://api.securitytrails.com/v1/domain/{domain}/subdomains",
                     headers={"APIKEY": key}, timeout=25)
        if r.status_code == 200:
            payload = r.json()
            subs = payload.get("subdomains", []) if isinstance(payload, dict) else []
            if not isinstance(subs, list):
                return []
            return clean_names([f"{s}.{domain}" for s in subs
                                if isinstance(s, str) and s], domain)
    except Exception as exc:
        debug_exc(exc, "securitytrails")
    return []


def load_plugins(plugin_dir: Optional[str]) -> List[Any]:
    plugins: List[Any] = []
    if not plugin_dir:
        return plugins
    p = Path(plugin_dir)
    if not p.is_dir():
        warn(f"Plugin dir not found: {plugin_dir}")
        return plugins
    for f in sorted(p.glob("*.py"))[:MAX_PLUGINS]:
        try:
            import importlib.util
            spec = importlib.util.spec_from_file_location(f.stem, str(f))
            if spec is None or spec.loader is None:
                warn(f"Plugin skipped (cannot load): {f.name}")
                continue
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            fetch = getattr(mod, "fetch", None)
            if callable(fetch):
                safe_name = re.sub(r"[^A-Za-z0-9_-]", "_", f.stem)[:64] or "plugin"
                plugins.append((safe_name, fetch))
                info(f"Loaded plugin: {safe_name}")
            else:
                warn(f"Plugin skipped (no callable fetch(domain)): {f.name}")
        except Exception as exc:
            warn(f"Plugin skipped ({f.name}): {type(exc).__name__}")
            debug_exc(exc, f"plugin {f.name}")
    return plugins


def _str_list(value: Any) -> Optional[List[str]]:
    """List of strings only; None if the shape is not a string collection."""
    if value is None:
        return []
    if isinstance(value, (str, bytes, dict)):
        return None
    try:
        items = list(value)
    except TypeError:
        return None
    return [x for x in items if isinstance(x, str)]


def validate_plugin_result(result: Any, domain: str) -> Tuple[List[str], List[str], List[str], str]:
    """Validate plugin output before use: (names, ips, endpoints, note).

    Accepted shapes: None; a list/tuple/set of hostname strings;
    (names, ips) or (names, ips, endpoints) tuples; or a dict with
    names/hostnames/subdomains, ips/addresses and/or endpoints lists.
    Anything else is rejected with a note instead of crashing the scan
    or injecting bogus names. Names/IPs are cleaned, scoped and capped.
    """
    names_raw: Any = []
    ips_raw: Any = []
    endpoints_raw: Any = []
    if result is None:
        pass
    elif isinstance(result, dict):
        names_raw = (result.get("names") or result.get("hostnames")
                     or result.get("subdomains") or [])
        ips_raw = result.get("ips") or result.get("addresses") or []
        endpoints_raw = result.get("endpoints") or []
    elif isinstance(result, tuple) and len(result) in (2, 3) and all(
            isinstance(x, (list, tuple, set)) for x in result):
        names_raw, ips_raw = result[0], result[1]
        endpoints_raw = result[2] if len(result) == 3 else []
    elif isinstance(result, (list, set)):
        names_raw = result
    else:
        return [], [], [], f"invalid plugin result type: {type(result).__name__}"
    names_list = _str_list(names_raw)
    ips_list = _str_list(ips_raw)
    endpoints_list = _str_list(endpoints_raw)
    if names_list is None or ips_list is None or endpoints_list is None:
        return [], [], [], "invalid plugin result shape (expected lists of strings)"
    names = clean_names(names_list, domain)
    ips = clean_ips(ips_list)
    endpoints = sorted({e.split("?")[0][:500] for e in endpoints_list
                        if e and " " not in e and not any(ord(c) < 32 for c in e)})[:50]
    notes = []
    if len(names_list) > len(names):
        notes.append("some plugin names dropped (invalid/out of scope/cap)")
    if len(ips_list) > len(ips):
        notes.append("some plugin IPs dropped (invalid/non-public/cap)")
    return names, ips, endpoints, "; ".join(notes)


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


def _html_similarity(a: str, b: str) -> float:
    """Blend sequence ratio with token Jaccard (dynamic-page tolerant)."""
    if not a or not b:
        return 0.0
    seq = difflib.SequenceMatcher(None, a, b).ratio()
    ta, tb = set(a.split()), set(b.split())
    jac = len(ta & tb) / len(ta | tb) if ta and tb else 0.0
    return round((0.6 * seq + 0.4 * jac) * 100, 1)


def _cert_san_count(parsed: Dict[str, str]) -> int:
    return len(re.findall(r"DNS:", parsed.get("san", "") or ""))


def _get_cert_der(ip: str, sni_hostname: str, port: int = 443) -> Optional[bytes]:
    if _TOR_MODE:
        _tor_block("Direct TLS certificate fetch by IP")
        return None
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


def _tcp_open(ip: str, port: int, timeout: float = 1.0) -> bool:
    if _TOR_MODE:
        _tor_block("Direct port checks")
        return False
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def active_verify_ip(ip: str, domain: str, baseline_html: str,
                     baseline_headers: Dict[str, str], baseline_cert_der: Optional[bytes],
                     baseline_favicon: Dict[str, str], check_ports: bool,
                     subdomain_hosts: Optional[List[str]],
                     profile: Dict[str, Any],
                     target_ips: Set[str], cdn_detected: bool, sources=None) -> Dict[str, Any]:
    if _TOR_MODE:
        _tor_block("Active IP/SNI verification")
        return {"ip": ip, "reachable": False, "cdn_edge": False, "cdn_name": "",
                "html_sim": 0.0, "ssl_sim": 0.0, "header_sim": 0.0,
                "favicon_match": False, "score": 0.0,
                "classification": "TOR_DISABLED", "open_ports": [],
                "curl_cmd": _format_curl_cmd(domain, ip), "matched_host": ""}
    res: Dict[str, Any] = {
        "ip": ip, "reachable": False, "cdn_edge": False, "cdn_name": "",
        "html_sim": 0.0, "ssl_sim": 0.0, "header_sim": 0.0, "favicon_match": False,
        "score": 0.0, "classification": "UNREACHABLE", "open_ports": [],
        "verification_status": "UNREACHABLE",
        "rejection_reason": "No HTTP/HTTPS response from candidate",
        "diagnostics": [],
        "curl_cmd": _format_curl_cmd(domain, ip), "matched_host": "",
    }
    hosts_to_try: List[str] = [domain]
    if subdomain_hosts:
        for h in list(subdomain_hosts)[:5]:
            if h and h not in hosts_to_try:
                hosts_to_try.append(h)
    best_result: Optional[Dict[str, Any]] = None
    diagnostics: List[Dict[str, Any]] = []
    ip_version = ipaddress.ip_address(ip).version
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
        diagnostics.append({"host": try_host, "ip_version": ip_version,
            "https_sni": bool(sni_res), "reachable": reachable,
            "scheme": scheme_used if reachable else "",
            "status_code": status_code,
            "note": ("IPv6: check local IPv6 route/SNI support" if ip_version == 6 and not reachable else "")})
        if not reachable:
            continue
        body_lower = body_text.lower()
        if "error code: 1003" in body_lower or "direct ip access not allowed" in body_lower:
            res.update({
                "reachable": True, "cdn_edge": True,
                "cdn_name": "Cloudflare (Direct IP Block / 1003)",
                "classification": "CDN_EDGE (Cloudflare 1003)", "verification_status": "CDN_FILTERED", "rejection_reason": "Cloudflare direct-IP block (1003) header/body evidence", "diagnostics": diagnostics,
                "score": 0.0, "curl_cmd": _format_curl_cmd(try_host, ip),
                "matched_host": try_host,
            })
            return res
        is_cdn, cdn_name = fingerprint_cdn_from_headers(resp_headers, candidate=True)
        if is_cdn:
            res.update({
                "reachable": True, "cdn_edge": True, "cdn_name": cdn_name,
                "classification": f"CDN_EDGE ({cdn_name})", "verification_status": "CDN_FILTERED", "rejection_reason": f"CDN header evidence: {cdn_name}", "diagnostics": diagnostics,
                "score": 0.0, "curl_cmd": _format_curl_cmd(try_host, ip),
                "matched_host": try_host,
            })
            return res
        html_sim = 0.0
        if try_host == domain and baseline_html:
            cand_norm = _normalize_html(body_text)
            html_sim = _html_similarity(baseline_html, cand_norm)
        elif try_host == domain:
            html_sim = 50.0 if status_code in (200, 301, 302) else 0.0
        else:
            html_sim = 70.0 if status_code in (200, 301, 302, 401) else 30.0
        loc = resp_headers.get("location", "")
        loc_host = urllib.parse.urlsplit(loc).hostname or ""
        if status_code in (301, 302) and (_host_in_scope(loc_host, domain) or loc_host.lower()==try_host.lower()):
            html_sim = max(html_sim, 80.0)
        der = cert_der_used or _get_cert_der(ip, try_host, 443)
        ssl_sim = 0.0
        san_count = 0
        shared_hosting_risk = False
        if der:
            parsed = _parse_cert_der(der)
            san_count = _cert_san_count(parsed)
            shared_hosting_risk = san_count > 20
            if baseline_cert_der and der == baseline_cert_der:
                ssl_sim = 100.0
            elif _cert_matches_host(parsed, (try_host, domain)):
                ssl_sim = 70.0 if shared_hosting_risk else 100.0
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
                    fr = http_get(f"http://{host_url}/favicon.ico", headers={"Host": try_host}, timeout=5)
                    if fr.status_code == 200 and fr.content:
                        fav_bytes = fr.content
                except Exception:
                    pass
            if fav_bytes:
                cand_fav = hash_favicon_bytes(fav_bytes)
                if cand_fav.get("mmh3") == baseline_favicon.get("mmh3"):
                    favicon_match = True
        profile_score = (profile.get("html", 0) * html_sim + profile.get("ssl", 0) * ssl_sim
                 + profile.get("header", 0) * header_sim
                 + (profile.get("favicon", 0) if favicon_match else 0.0))
        echoes=[]
        if ssl_sim>=100: echoes.append("tls_san_exact")
        elif der: echoes.append("tls_mismatch")
        if html_sim>=80: echoes.append("html_echo")
        elif baseline_html and html_sim<20: echoes.append("content_mismatch")
        if favicon_match: echoes.append("favicon_echo")
        if header_sim>=66: echoes.append("header_echo")
        for vk in ("etag","last-modified"):
            if baseline_headers.get(vk) and resp_headers.get(vk)==baseline_headers.get(vk):
                echoes.append("validator_echo"); break
        if fingerprint_paas_from_headers(resp_headers): echoes.append("paas_header_echo")
        if shared_hosting_risk: echoes.append("shared_hosting")
        bare_ip_divergence = None
        if try_host == domain and html_sim >= 50:
            try:
                br = http_get(f"http://{_host_url_part(ip)}/", timeout=5, allow_redirects=False)
                bare_norm = _normalize_html(br.text or "")
                bare_ip_divergence = _html_similarity(_normalize_html(body_text), bare_norm) < 50
                if bare_ip_divergence: echoes.append("bare_ip_divergence")
            except Exception:
                bare_ip_divergence = None
        does=does_score(echoes, sources)
        score = round(0.45*profile_score + 0.55*does["score"], 1)
        if status_code in (403, 404):
            score = min(score, 35.0)
        if ip in target_ips and not cdn_detected:
            score = 100.0
            classification = "DIRECT_TARGET_ORIGIN"
        elif score >= profile.get("confirm", 0):
            classification = "CONFIRMED_ORIGIN"
        elif score >= profile.get("potential", 0):
            classification = "POTENTIAL_ORIGIN"
        else:
            classification = "UNLIKELY_ORIGIN"
        tls_failed = scheme_used != "https" or der is None
        if classification in ("CONFIRMED_ORIGIN", "DIRECT_TARGET_ORIGIN", "POTENTIAL_ORIGIN"):
            vstatus, reason = classification, ""
        elif tls_failed:
            vstatus, reason = "TLS_FAILED", "HTTPS/TLS verification failed or no certificate; HTTP evidence only"
        else:
            vstatus, reason = "LOW_CONFIDENCE", f"Score {score}% below potential threshold"
        cand = {
            "ip": ip, "reachable": True, "cdn_edge": False, "cdn_name": "",
            "html_sim": html_sim, "ssl_sim": ssl_sim, "header_sim": header_sim,
            "favicon_match": favicon_match, "score": score, "san_count": san_count,
            "shared_hosting_risk": shared_hosting_risk, "bare_ip_divergence": bare_ip_divergence,
            "echoes": echoes, "does_probability": does["probability"],
            "does_verdict": does["verdict"], "does_reasons": does["reasons"],
            "classification": classification, "open_ports": [],
            "verification_status": vstatus, "rejection_reason": reason,
            "diagnostics": diagnostics,
            "curl_cmd": _format_curl_cmd(try_host, ip), "matched_host": try_host,
            "paas_provider": fingerprint_paas_from_headers(resp_headers),
            "edge_type": (("PAAS_EDGE" if cdn_detected else
                           "PAAS_ORIGIN" if ip in target_ips else "PAAS_CANDIDATE")
                          if fingerprint_paas_from_headers(resp_headers) else ""),
            "cdn_name": cdn_name,
        }
        if best_result is None or cand["score"] > best_result["score"]:
            best_result = cand
        if score >= profile.get("confirm", 0):
            break
    if best_result is None:
        res["diagnostics"] = diagnostics
        if ip_version == 6:
            res["rejection_reason"] += " (IPv6: verify local IPv6 connectivity)"
        return res
    if check_ports:
        ports = [80, 443, 8080, 8443, 8000, 8880, 2052, 2082, 2086, 2095, 22, 21, 3306]
        best_result["open_ports"] = [p for p in ports if _tcp_open(ip, p, 1.0)]
    return best_result


def scan_neighbors(domain: str, ips: List[str], profile: Dict[str, Any],
                   baseline_html: str, baseline_headers: Dict[str, str],
                   baseline_cert_der: Optional[bytes], baseline_favicon: Dict[str, str],
                   target_ips: Set[str], cdn_detected: bool,
                   workers: int = 20) -> List[Dict[str, Any]]:
    if _TOR_MODE:
        _tor_block("Neighbour scan")
        return []
    per_origin = max(0, min(int(profile.get("max_neighbors", 64) or 64), MAX_NEIGHBORS))
    neighbors: List[str] = []
    for ip in ips:
        try:
            if ipaddress.ip_address(ip).version != 4:
                continue
            net = ipaddress.ip_network(f"{ip}/24", strict=False)
            for h in list(net.hosts())[:per_origin]:
                h_str = str(h)
                if h_str not in ips and h_str not in target_ips:
                    neighbors.append(h_str)
        except ValueError:
            continue
    neighbors = sorted(set(neighbors))
    if len(neighbors) > MAX_NEIGHBORS:
        warn(f"Neighbour scan truncated to {MAX_NEIGHBORS} IPs "
             f"(was {len(neighbors)}).")
        neighbors = neighbors[:MAX_NEIGHBORS]
    if not neighbors:
        return []
    info(f"Scanning {len(neighbors)} /24 neighbor IPs...")

    def check(ip: str) -> Optional[Dict[str, Any]]:
        for port in (443, 80):
            if not _tcp_open(ip, port, 0.4):
                continue
            v = active_verify_ip(ip, domain, baseline_html, baseline_headers,
                                 baseline_cert_der, baseline_favicon, False,
                                 None, profile, target_ips, cdn_detected)
            if isinstance(v, dict) and v.get("reachable") and v.get("classification") in (
                    "CONFIRMED_ORIGIN", "POTENTIAL_ORIGIN", "DIRECT_TARGET_ORIGIN"):
                return normalize_candidate(v)
            break
        return None

    found: List[Dict[str, Any]] = []
    workers = max(1, min(int(workers or DEFAULT_THREADS), MAX_WORKERS, len(neighbors)))
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        for res in ex.map(check, neighbors):
            if res:
                found.append(res)
                if res.get("classification") == "CONFIRMED_ORIGIN":
                    success(f"🔥 NEIGHBOR ORIGIN: {res['ip']} (Score: {res['score']}%)")
    return [n for n in (normalize_candidate(x) for x in found) if n]


def init_db() -> None:
    _ensure_cache_dir()
    conn = sqlite3.connect(HISTORY_DB)
    conn.execute("""CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT, timestamp TEXT, ips_json TEXT, origins_json TEXT)""")
    conn.commit()
    conn.close()


def check_history_and_save(target: str, ips: List[str], origins: List[str], save: bool = True) -> List[str]:
    init_db()
    conn = sqlite3.connect(HISTORY_DB)
    cur = conn.cursor()
    cur.execute("SELECT origins_json FROM scans WHERE target=? ORDER BY id DESC LIMIT 1", (target,))
    row = cur.fetchone()
    new_origins: List[str] = []
    if row:
        try:
            old = set(json.loads(row[0] or "[]"))
        except (ValueError, TypeError):
            old = set()
        new_origins = sorted(set(origins) - old)
    if save:
        cur.execute("INSERT INTO scans(target, timestamp, ips_json, origins_json) VALUES (?,?,?,?)",
                    (target, dt.datetime.now(dt.timezone.utc).isoformat(), json.dumps(ips), json.dumps(origins)))
        conn.commit()
    conn.close()
    return new_origins


@dataclass
class ScanReport:
    target: str
    generated_at: str
    target_ips: List[str]
    behind_cdn: bool
    cdn_type: str
    waf_notes: str
    favicon: Dict[str, str]
    js_endpoints: List[str]
    neighbor_ips: List[Dict[str, Any]]
    source_status: Dict[str, Dict[str, str]]
    resolved_subdomains: List[Dict[str, str]]
    candidates: List[Dict[str, Any]]
    potential_origins: List[Dict[str, Any]]
    verified_origins: List[Dict[str, Any]]
    new_origins_alert: List[str]


def scan_domain(target: str, cidrs: List[str], args: argparse.Namespace,
                profile: Dict[str, Any], plugins: List[Any]) -> ScanReport:
    section(f"Scanning: {target}")
    target_records = resolve_records(target)
    target_ips = sorted({r["ip"] for r in target_records})
    if not target_ips:
        raise RuntimeError(f"Could not resolve {target}")

    baseline_headers: Dict[str, str] = {}
    baseline_html = ""
    baseline_html_raw = ""
    cdn_detected, cdn_type = False, ""
    server_note = ""

    strict_passive = bool(getattr(args, "strict_passive", False))
    for scheme in (() if strict_passive else ("https", "http")):
        try:
            base_r = http_get(f"{scheme}://{target}/", timeout=10)
            baseline_headers = {k.lower(): v.lower() for k, v in base_r.headers.items()}
            baseline_html_raw = base_r.text or ""
            baseline_html = _normalize_html(baseline_html_raw)
            cdn_detected, cdn_type = fingerprint_cdn_from_headers(dict(base_r.headers))
            server_note = cdn_type
            break
        except Exception as exc:
            debug_exc(exc, f"baseline-{scheme}")

    if not cdn_detected and any(is_cf_ip(ip, cidrs) for ip in target_ips):
        cdn_detected, cdn_type = True, "Cloudflare (CIDR)"

    active = bool(getattr(args, "active", False)) and not _TOR_MODE
    if getattr(args, "active", False) and _TOR_MODE:
        _tor_block("Active verification (--active)")
    if active:
        waf_active = active_waf_probe(target)
        if waf_active:
            server_note = (server_note + " | " if server_note and server_note != waf_active else "") + waf_active

    info(f"{target} -> {', '.join(target_ips)} | CDN/WAF: {cdn_type or server_note or 'None detected'}")

    favicon = {} if strict_passive else get_favicon_hashes_from_url(f"https://{target}")
    if favicon:
        info(f"Favicon MMH3={favicon['mmh3']} MD5={favicon['md5'][:12]}...")

    names: Set[str] = {target}
    source_ips: Dict[str, Set[str]] = {}
    name_sources: Dict[str, Set[str]] = {}
    source_status: Dict[str, Dict[str, str]] = {}
    js_endpoints: List[str] = []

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
        ("SubdomainCenter", lambda: src_subdomaincenter(target)),
        ("ThreatMiner", lambda: src_threatminer(target)),
        ("CommonCrawl", lambda: src_commoncrawl(target)),
    ]
    if favicon.get("sha256"):
        # Free favicon pivot; runs with or without a Shodan key.
        tasks.append(("URLScanFavicon",
                      lambda: src_urlscan_favicon(favicon["sha256"], target)))
    if args.dnsdumpster_key:
        tasks.append(("DNSDumpster", lambda: src_dnsdumpster(target, args.dnsdumpster_key)))
    else:
        source_status["DNSDumpster"] = {"status": "no key", "names": "0", "ips": "0"}
    if args.censys_token:
        tasks.append(("Censys", lambda: src_censys(target, args.censys_token)))
    if args.shodan_key:
        tasks.append(("Shodan", lambda: src_shodan(target, args.shodan_key)))
        if favicon.get("mmh3"):
            tasks.append(("ShodanFavicon", lambda: src_shodan_favicon(favicon["mmh3"], args.shodan_key)))
    if args.securitytrails_key:
        tasks.append(("SecurityTrails", lambda: src_securitytrails(target, args.securitytrails_key)))
        tasks.append(("SecurityTrailsHistory", lambda: src_securitytrails_history(target, args.securitytrails_key)))
    if args.js_recon and not strict_passive:
        tasks.append(("JSRecon", lambda: src_js_recon(target, baseline_html_raw)))

    for pname, pfunc in plugins:
        tasks.append((f"plugin:{pname}", lambda fn=pfunc: fn(target)))

    ip_only_sources = {"AlienVault", "ViewDNS", "SPF_MX", "Censys", "Shodan", "ShodanFavicon", "SecurityTrailsHistory"}

    def run_task(name: str, fn: Any):
        try:
            res = fn()
            note = ""
            if name.startswith("plugin:"):
                found_names, found_ips, endpoints, note = validate_plugin_result(res, target)
                status = "ok" + (f" ({note})" if note else "")
                return name, found_names, found_ips, status, endpoints
            if name == "JSRecon":
                found_names, found_ips, endpoints, note = validate_plugin_result(
                    res if isinstance(res, tuple) else ([], [], []), target)
                return name, found_names, found_ips, "ok", endpoints
            if isinstance(res, tuple) and len(res) == 2:
                raw_names, raw_ips = res
            elif name in ip_only_sources:
                raw_names, raw_ips = [], res
            else:
                raw_names, raw_ips = res, []
            names_list = _str_list(raw_names)
            ips_list = _str_list(raw_ips)
            if names_list is None or ips_list is None:
                return name, [], [], "error:invalid result shape", []
            found_names = clean_names(names_list, target)
            found_ips = clean_ips(ips_list)
            status = "ok"
            if len(names_list) > MAX_PROVIDER_NAMES or len(ips_list) > MAX_PROVIDER_IPS:
                status += (f" (truncated to {MAX_PROVIDER_NAMES} names / "
                           f"{MAX_PROVIDER_IPS} IPs)")
            return name, found_names, found_ips, status, []
        except Exception as e:
            return name, [], [], f"error:{type(e).__name__}", []

    progress_cm = (Progress(SpinnerColumn(), TextColumn("{task.description}"),
                            transient=True, console=console)
                   if Progress is not None else _NullProgress())
    with progress_cm as prog:
        t = prog.add_task("[cyan]Querying passive sources...", total=None)
        with cf.ThreadPoolExecutor(max_workers=6) as ex:
            futs = [ex.submit(run_task, n, fn) for n, fn in tasks]
            for fut in cf.as_completed(futs):
                src, found_names, found_ips, status, extra_ep = fut.result()
                room = max(0, MAX_HOSTNAMES - len(names))
                new_names = [n for n in found_names if n not in names]
                if len(new_names) > room:
                    accepted = set(names) | set(sorted(new_names)[:room])
                    found_names = [n for n in found_names if n in accepted]
                    if "truncated" not in status:
                        status += f" (truncated to {MAX_HOSTNAMES} total names)"
                names.update(found_names)
                for ip in found_ips:
                    source_ips.setdefault(ip, set()).add(src)
                if extra_ep:
                    js_endpoints.extend(extra_ep)
                for n in found_names:
                    name_sources.setdefault(n, set()).add(src)
                source_status[src] = {"status": status, "names": str(len(found_names)), "ips": str(len(found_ips))}
        prog.remove_task(t)

    provider_names = set(names)
    wordlist_names: Set[str] = set()
    wildcard_ips: Set[str] = set()
    if args.resolve_subdomains:
        words = list(DEFAULT_WORDLIST)
        if args.wordlist:
            wordlist_path = Path(args.wordlist)
            if not wordlist_path.is_file():
                raise RuntimeError(f"Wordlist file not found: {args.wordlist}")
            words = [l.strip() for l in wordlist_path.read_text(
                encoding="utf-8", errors="ignore").splitlines() if l.strip()]
            if not words:
                raise RuntimeError(f"Wordlist file is empty: {args.wordlist}")
        if len(words) > MAX_WORDLIST_ENTRIES:
            warn(f"Wordlist truncated to {MAX_WORDLIST_ENTRIES} entries "
                 f"(was {len(words)}).")
            words = words[:MAX_WORDLIST_ENTRIES]
        for w in words:
            label = strip_wildcard(str(w).strip().lower())
            if _LABEL_RE.fullmatch(label):
                wordlist_names.add(f"{label}.{target}")
        wildcard_ips = detect_wildcard(target)
        if wildcard_ips:
            warn("Wildcard DNS detected - wordlist names answering only "
                 "with wildcard IPs will be filtered out.")
        names.update(wordlist_names)

    scoped_names = sorted(n for n in names if is_subdomain_of(n, target))
    if len(scoped_names) > MAX_HOSTNAMES:
        warn(f"Hostname list truncated to {MAX_HOSTNAMES} "
             f"(was {len(scoped_names)}).")
        scoped_names = sorted(set(scoped_names[:MAX_HOSTNAMES]) | {target})
    info(f"Resolved names to check: {len(scoped_names)}")

    dns_records = resolve_bulk(scoped_names, workers=args.workers)
    if wildcard_ips:
        dns_records, filtered = filter_wildcard_records(
            dns_records, wildcard_ips, protected_names=provider_names)
        if filtered:
            info(f"Filtered {len(filtered)} wildcard DNS false positive(s).")
            scoped_names = [n for n in scoped_names if n not in set(filtered)]
    for ip in target_ips:
        source_ips.setdefault(ip, set()).add("target_dns")
    for r in dns_records:
        source_ips.setdefault(r["ip"], set()).add("dns")
        for s in name_sources.get(r["host"], set()):
            source_ips[r["ip"]].add(s)

    all_ips = set(source_ips.keys()) | set(target_ips)
    if len(all_ips) > MAX_CANDIDATE_IPS:
        warn(f"Candidate IP list truncated to {MAX_CANDIDATE_IPS} "
             f"(was {len(all_ips)}).")
        keep = set(target_ips) | set(sorted(all_ips - set(target_ips))
                                     [:max(0, MAX_CANDIDATE_IPS - len(target_ips))])
        all_ips = keep
        source_ips = {ip: srcs for ip, srcs in source_ips.items() if ip in keep}
    info(f"Enriching {len(all_ips)} candidate IPs...")

    def enrich_one(ip: str) -> Dict[str, Any]:
        cf_range = is_cf_ip(ip, cidrs)
        asn = "skipped"
        if args.asn:
            asn = asn_lookup(ip)
        asn_cdn = fingerprint_asn_cdn(asn) if asn != "skipped" else ""
        # Provider ASN alone is NOT CDN evidence: Hostinger/AWS/Google
        # etc. also host origins. Filter pre-verification only on strong
        # evidence: published Cloudflare ranges, or target IP behind a
        # detected CDN. Other candidates go to active verification,
        # where CDN header evidence can still classify them CDN_EDGE.
        is_cdn = cf_range
        cdn_name = "Cloudflare" if cf_range else ""
        cdn_evidence = "cloudflare_range" if cf_range else ""
        if asn_cdn.startswith("Cloudflare"):
            # AS13335 is Cloudflare itself, unlike a hosting provider ASN.
            # Some Cloudflare addresses sit outside the published ranges.
            is_cdn = True
            cdn_name = asn_cdn
            cdn_evidence = cdn_evidence or "cloudflare_asn"
        asn_unknown = asn in ("skipped", "UNKNOWN", "")
        paas_provider = fingerprint_asn_paas(asn) if not asn_unknown else ""
        paas_offline = False
        if asn_unknown and not cf_range and not paas_provider:
            paas_provider = fingerprint_paas_prefix(ip)
            paas_offline = bool(paas_provider)
        edge_type = ""
        if paas_provider and not cf_range:
            # Classification by ASN/prefix ownership, not baseline headers:
            # a PaaS target IP behind Cloudflare is the origin platform
            # (PAAS_EDGE), not a Cloudflare edge. Retain as candidate.
            is_cdn = False; cdn_name = ""
            edge_type = "PAAS_EDGE" if (ip in target_ips and cdn_detected) else \
                        ("PAAS_ORIGIN" if ip in target_ips else "PAAS_CANDIDATE")
            cdn_evidence = f"paas_prefix_offline:{paas_provider}" if paas_offline else f"paas_asn:{paas_provider}"
        elif ip in target_ips and cdn_detected:
            is_cdn = True
            cdn_name = cdn_type or "CDN"
            cdn_evidence = "target_behind_cdn"
        shodan_info: Dict[str, Any] = {}
        if args.shodan_internetdb and ipaddress.ip_address(ip).version == 4:
            shodan_info = src_shodan_internetdb(ip)
        # Validation (CloudKill InternetDB hint): if Shodan's free
        # InternetDB already associates this IP with the target hostname,
        # that is independent passive evidence for the candidate.
        idb_hosts = _as_str_list(shodan_info.get("hostnames")) if isinstance(shodan_info, dict) else []
        idb_match = any(h.lower().rstrip(".") == target or
                        h.lower().rstrip(".").endswith("." + target)
                        for h in idb_hosts)
        return {
            "ip": ip,
            "version": ipaddress.ip_address(ip).version,
            "asn": asn,
            "is_cf": "cloudflare" in cdn_name.lower() or cf_range,
            "is_cdn": is_cdn,
            "cdn_name": cdn_name,
            "provider": asn_cdn,
            "paas_provider": paas_provider,
            "edge_type": edge_type,
            "classification": edge_type,
            "cdn_evidence": cdn_evidence,
            "verification_status": "CDN_FILTERED" if is_cdn else (edge_type or "DISCOVERED"),
            "rejection_reason": (f"Filtered before verification: {cdn_evidence} ({cdn_name})" if is_cdn else ""),
            "diagnostics": [],
            "asn_unknown": asn_unknown,
            "score": 0.0,
            "sources": sorted(source_ips.get(ip, set())),
            "dns_hosts": sorted({r["host"] for r in dns_records if r["ip"] == ip}),
            "shodan_ports": [p for p in (shodan_info.get("ports") or [])
                             if isinstance(p, int)] if isinstance(shodan_info, dict) else [],
            "shodan_hostnames": idb_hosts,
            "internetdb_hostname_match": idb_match,
        }

    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        candidates = list(ex.map(enrich_one, sorted(all_ips)))

    baseline_der: Optional[bytes] = None
    if active and target_ips:
        baseline_der = _get_cert_der(target_ips[0], target, 443)

    potential_origins: List[Dict[str, Any]] = []
    verified_origins: List[Dict[str, Any]] = []
    neighbor_results: List[Dict[str, Any]] = []

    if active:
        # ASN lookup failure fallback: a target IP filtered only as
        # target_behind_cdn may be a header-only PaaS origin (wormgpt.co
        # when ASN lookup fails); probe it, header evidence decides.
        non_cdn = [c for c in candidates if not c["is_cdn"] or
                   (c.get("asn_unknown") and c.get("cdn_evidence") == "target_behind_cdn")]
        info(f"Active verification on {len(non_cdn)} non-CDN IPs (profile={args.profile})...")

        def _verify(c: Dict[str, Any]):
            v = active_verify_ip(c["ip"], target, baseline_html, baseline_headers,
                                 baseline_der, favicon, args.ports, c.get("dns_hosts"),
                                 profile, set(target_ips), cdn_detected, c.get("sources"))
            keep = {k: c.get(k) for k in ("paas_provider", "edge_type", "provider", "asn", "asn_unknown", "cdn_evidence", "sources", "dns_hosts")}
            c.update(v)
            for k, val in keep.items():
                if not c.get(k) and val:
                    c[k] = val
            if c.get("paas_provider"):
                # ASN/prefix ownership is authoritative for a PaaS
                # candidate. A CDN block/header on the direct probe
                # (e.g. Cloudflare 1003, wormgpt.live Render lead) means
                # the PaaS app sits behind that CDN / direct access is
                # blocked; it does not turn the PaaS IP into a CDN edge.
                # Retain it with consistent fields instead of leaving
                # is_cdn=True, does_probability=0.0 and a CDN rejection
                # reason on a potential-origin entry.
                c["is_cdn"] = False
                c["is_cf"] = False
                c["cdn_name"] = ""
                if not c.get("edge_type"):
                    c["edge_type"] = "PAAS_EDGE" if cdn_detected else "PAAS_CANDIDATE"
                if v.get("cdn_edge"):
                    c["cdn_edge"] = False
                    c["classification"] = c["edge_type"]
                    c["verification_status"] = c["edge_type"]
                    c["rejection_reason"] = (
                        "Direct probe returned CDN block/header evidence; "
                        "retained as PaaS candidate on ASN/prefix ownership, "
                        "manual verification required")
                    d = does_score(
                        ["internetdb_hostname"] if c.get("internetdb_hostname_match") else [],
                        c.get("sources"))
                    c["does_probability"] = d["probability"]
                    c["does_verdict"] = d["verdict"]
                    c["does_reasons"] = d["reasons"]
            # BUG FIX: Sync is_cdn if active verification detected CDN headers
            elif v.get("cdn_edge"):
                c["is_cdn"] = True
                c["is_cf"] = "cloudflare" in (v.get("cdn_name") or "").lower()
            return c

        with cf.ThreadPoolExecutor(max_workers=6) as ex:
            list(ex.map(_verify, non_cdn))

        for c in candidates:
            cls = c.get("classification", "")
            if c["is_cdn"]:
                c["score"] = 0.0
                if not cls.startswith("CDN"):
                    c["classification"] = f"CDN_EDGE ({c['cdn_name'] or 'Unknown CDN'})"
            if c.get("edge_type") in ("PAAS_EDGE","PAAS_ORIGIN","PAAS_CANDIDATE") and cls != "CONFIRMED_ORIGIN":
                # Retained PaaS lead: fields must agree (not a CDN edge,
                # no stale CDN rejection, DOES score present).
                c["is_cdn"]=False; c["is_cf"]=False; c["cdn_name"]=""
                c["classification"]=c["edge_type"]
                c["verification_status"]=c["edge_type"]
                c["score"]=max(float(c.get("score") or 0.0), passive_score(c.get("sources")))
                if not c.get("does_probability"):
                    d=does_score(["internetdb_hostname"] if c.get("internetdb_hostname_match") else [], c.get("sources"))
                    c["does_probability"]=d["probability"]; c["does_verdict"]=d["verdict"]; c["does_reasons"]=d["reasons"]
                if "direct-IP block" in (c.get("rejection_reason") or "") or \
                        (c.get("rejection_reason") or "").startswith("CDN header evidence"):
                    c["rejection_reason"] = (
                        "Direct probe returned CDN block/header evidence; "
                        "retained as PaaS candidate on ASN/prefix ownership, "
                        "manual verification required")
                potential_origins.append(c)
            elif cls == "DIRECT_TARGET_ORIGIN":
                potential_origins.append(c)
            elif cls == "CONFIRMED_ORIGIN":
                verified_origins.append(c)
                potential_origins.append(c)
                success(f"🔥 CONFIRMED ORIGIN: {c['ip']} (Score: {c['score']}%, Host: {c.get('matched_host') or target})")
            elif cls == "POTENTIAL_ORIGIN":
                potential_origins.append(c)
            elif not c["is_cdn"] and cls in ("UNREACHABLE", "UNLIKELY_ORIGIN"):
                # Direct-IP block (firewall/mTLS) is not proof of no origin:
                # retain candidate with passive-evidence score for manual
                # TLS/SNI check instead of dropping it in active mode.
                c["score"] = max(float(c.get("score") or 0.0),
                                 passive_score(c.get("sources")))
                d=does_score(["unreachable"] if cls=="UNREACHABLE" else [], c.get("sources"))
                c["does_probability"]=d["probability"]; c["does_verdict"]=d["verdict"]; c["does_reasons"]=d["reasons"]
                if cls == "UNREACHABLE":
                    c["verification_status"] = "UNREACHABLE_BLOCKED"
                    c["rejection_reason"] = (
                        "Direct IP blocked/unreachable (firewall/mTLS?); "
                        "retained on passive evidence, manual TLS/SNI check")
                potential_origins.append(c)

        if getattr(args, "scan_neighbors", False) and _TOR_MODE:
            _tor_block("Neighbour scan (--scan-neighbors)")
        if getattr(args, "scan_neighbors", False) and not _TOR_MODE:
            confirmed_ips = [c["ip"] for c in verified_origins + potential_origins if not c.get("is_cdn")]
            if confirmed_ips:
                neighbor_results = scan_neighbors(
                    target, sorted(set(confirmed_ips)), profile,
                    baseline_html, baseline_headers, baseline_der, favicon,
                    set(target_ips), cdn_detected, workers=args.workers
                )
                neighbor_results = [n for n in (normalize_candidate(x)
                                                for x in neighbor_results) if n]
                for n in neighbor_results:
                    if all(x.get("ip") != n["ip"] for x in candidates):
                        candidates.append(n)
                    if n.get("classification") == "CONFIRMED_ORIGIN" and all(
                            x.get("ip") != n["ip"] for x in verified_origins):
                        verified_origins.append(n)
                    if all(x.get("ip") != n["ip"] for x in potential_origins):
                        potential_origins.append(n)
    else:
        for c in candidates:
            if not c["is_cdn"]:
                if c.get("edge_type") in ("PAAS_EDGE","PAAS_ORIGIN","PAAS_CANDIDATE"):
                    c["classification"] = c["edge_type"]
                    c["verification_status"] = c["edge_type"]
                    c["score"] = 100.0 if c["edge_type"]=="PAAS_ORIGIN" else passive_score(c.get("sources"))
                    d=does_score(["internetdb_hostname"] if c.get("internetdb_hostname_match") else [], c.get("sources"))
                    c["does_probability"]=d["probability"]; c["does_verdict"]=d["verdict"]; c["does_reasons"]=d["reasons"]
                elif c["ip"] in target_ips and not cdn_detected:
                    c["classification"] = "DIRECT_TARGET_ORIGIN"
                    c["score"] = 100.0
                else:
                    c["classification"] = "potential_origin_candidate"
                    c["score"] = passive_score(c.get("sources"))
                    d=does_score(["internetdb_hostname"] if c.get("internetdb_hostname_match") else [], c.get("sources"))
                    c["does_probability"]=d["probability"]; c["does_verdict"]=d["verdict"]; c["does_reasons"]=d["reasons"]
                _hosts = c.get("dns_hosts") or []
                c["curl_cmd"] = _format_curl_cmd(_hosts[0] if _hosts else target, c["ip"])
                potential_origins.append(c)
            elif c.get("asn_unknown") and c.get("cdn_evidence") == "target_behind_cdn":
                # Passive ASN-failure retention: ASN lookup failed and the
                # only CDN evidence is "target behind CDN". This may be a
                # PaaS/other origin (wormgpt.co class) or an unpublished
                # CDN edge, so retain as an unverified candidate for manual
                # verification instead of silently filtering it. is_cdn is
                # cleared because CDN ownership was never established.
                c["is_cdn"] = False; c["cdn_name"] = ""; c["is_cf"] = False
                c["classification"] = "potential_origin_candidate"
                c["verification_status"] = "ASN_UNKNOWN_RETAINED"
                c["rejection_reason"] = ("ASN lookup failed; retained on passive "
                    "evidence only, manual verification required (may still "
                    "be an unpublished CDN edge)")
                c["score"] = passive_score(c.get("sources"))
                d=does_score(["internetdb_hostname"] if c.get("internetdb_hostname_match") else [], c.get("sources"))
                c["does_probability"]=d["probability"]; c["does_verdict"]=d["verdict"]; c["does_reasons"]=d["reasons"]
                _hosts = c.get("dns_hosts") or []
                c["curl_cmd"] = _format_curl_cmd(_hosts[0] if _hosts else target, c["ip"])
                potential_origins.append(c)
            else:
                c["classification"] = f"CDN_EDGE ({c['cdn_name'] or 'CDN'})"
                c["verification_status"] = "CDN_FILTERED"
                c["score"] = 0.0

    all_ips_list = sorted(all_ips)
    origin_ips_list = sorted({c["ip"] for c in potential_origins if not c.get("is_cdn")})
    new_alerts = check_history_and_save(target, all_ips_list, origin_ips_list, save=not args.no_cache)
    if new_alerts:
        warn(f"NEW non-CDN candidate/origin IPs since last scan: {', '.join(new_alerts)}")

    return normalize_report(ScanReport(
        target=target,
        generated_at=dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        target_ips=target_ips,
        behind_cdn=cdn_detected,
        cdn_type=cdn_type or ("Direct / Origin Server" if not cdn_detected else ""),
        waf_notes=_dedupe_label(server_note) if _dedupe_label(server_note).lower() != (cdn_type or "").lower() else "",
        favicon=favicon,
        js_endpoints=sorted(set(js_endpoints))[:50],
        neighbor_ips=neighbor_results,
        source_status=source_status,
        resolved_subdomains=dns_records,
        candidates=candidates,
        potential_origins=potential_origins,
        verified_origins=verified_origins,
        new_origins_alert=new_alerts,
    ))


def _as_float(value: Any, default: float = 0.0) -> float:
    try:
        num = float(value)
    except (TypeError, ValueError):
        return default
    if math.isnan(num) or math.isinf(num):
        return default
    return num


def _as_str_list(value: Any, limit: int = 200) -> List[str]:
    if isinstance(value, (str, bytes)) or value is None:
        return [str(value)] if isinstance(value, str) and value else []
    try:
        items = list(value)
    except TypeError:
        return []
    return [str(x) for x in items if x is not None][:limit]


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except (ValueError, TypeError):
        return False


def normalize_candidate(raw: Any) -> Optional[Dict[str, Any]]:
    """Coerce a candidate/neighbour dict to the shape renderers expect.

    Returns None for entries without a valid IP. Every other field gets
    a safe type/default, so text/json/html/csv/sarif/md/pdf/nuclei
    rendering cannot crash on unexpected shapes.
    """
    if not isinstance(raw, dict):
        return None
    ip = str(raw.get("ip", "")).strip()
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    score = max(0.0, min(100.0, _as_float(raw.get("score"))))
    ports: List[int] = []
    for p in _as_str_list(raw.get("open_ports"), limit=64):
        try:
            port = int(float(p))
        except ValueError:
            continue
        if 1 <= port <= 65535:
            ports.append(port)
    matched = str(raw.get("matched_host") or "")
    if matched and not _valid_hostname(matched):
        matched = ""
    shodan_ports: List[int] = []
    for p in _as_str_list(raw.get("shodan_ports"), limit=64):
        val = _as_float(p, -1)
        if 1 <= val <= 65535:
            shodan_ports.append(int(val))
    return {
        "ip": ip,
        "version": addr.version,
        "asn": str(raw.get("asn") or "UNKNOWN"),
        "is_cf": bool(raw.get("is_cf")),
        "is_cdn": bool(raw.get("is_cdn")),
        "cdn_name": str(raw.get("cdn_name") or ""),
        "score": score,
        "classification": str(raw.get("classification") or ""),
        "html_sim": _as_float(raw.get("html_sim")),
        "ssl_sim": _as_float(raw.get("ssl_sim")),
        "header_sim": _as_float(raw.get("header_sim")),
        "favicon_match": bool(raw.get("favicon_match")),
        "sources": _as_str_list(raw.get("sources")),
        "dns_hosts": [h for h in _as_str_list(raw.get("dns_hosts"))
                      if _valid_hostname(h)],
        "curl_cmd": str(raw.get("curl_cmd") or ""),
        "matched_host": matched,
        "reachable": bool(raw.get("reachable")),
        "cdn_edge": bool(raw.get("cdn_edge")),
        "open_ports": ports,
        "shodan_ports": shodan_ports,
        "shodan_hostnames": _as_str_list(raw.get("shodan_hostnames")),
        "internetdb_hostname_match": bool(raw.get("internetdb_hostname_match")),
        "provider": str(raw.get("provider") or ""),
        "paas_provider": str(raw.get("paas_provider") or ""),
        "edge_type": str(raw.get("edge_type") or ""),
        "echoes": _as_str_list(raw.get("echoes")),
        "does_probability": _as_float(raw.get("does_probability")),
        "does_verdict": str(raw.get("does_verdict") or ""),
        "does_reasons": _as_str_list(raw.get("does_reasons")),
        "cdn_evidence": str(raw.get("cdn_evidence") or ""),
        "asn_unknown": bool(raw.get("asn_unknown")), "san_count": int(_as_float(raw.get("san_count"))),
        "shared_hosting_risk": bool(raw.get("shared_hosting_risk")),
        "bare_ip_divergence": raw.get("bare_ip_divergence") if isinstance(raw.get("bare_ip_divergence"), bool) else None,
        "verification_status": str(raw.get("verification_status") or ""),
        "rejection_reason": str(raw.get("rejection_reason") or ""),
        "diagnostics": [d for d in (raw.get("diagnostics") or []) if isinstance(d, dict)][:10] if isinstance(raw.get("diagnostics"), list) else [],
    }


def _normalize_candidates(raw: Any) -> List[Dict[str, Any]]:
    if isinstance(raw, (str, bytes, dict)) or raw is None:
        raw = [raw] if isinstance(raw, dict) else []
    out = []
    for item in list(raw)[:MAX_CANDIDATE_IPS]:
        cand = normalize_candidate(item)
        if cand:
            out.append(cand)
    return out


def normalize_report(r: ScanReport) -> ScanReport:
    """Coerce every ScanReport field to a renderer-safe shape, in place."""
    r.target = str(getattr(r, "target", "") or "")
    r.generated_at = str(getattr(r, "generated_at", "") or "")
    raw_target_ips = _as_str_list(getattr(r, "target_ips", []))
    r.target_ips = clean_ips(raw_target_ips, limit=MAX_CANDIDATE_IPS) or \
        [ip for ip in raw_target_ips if _valid_ip(ip)]
    r.behind_cdn = bool(getattr(r, "behind_cdn", False))
    r.cdn_type = str(getattr(r, "cdn_type", "") or "")
    r.waf_notes = str(getattr(r, "waf_notes", "") or "")
    fav = getattr(r, "favicon", None)
    r.favicon = {str(k): str(v) for k, v in fav.items()} if isinstance(fav, dict) else {}
    r.js_endpoints = _as_str_list(getattr(r, "js_endpoints", []), limit=50)
    r.neighbor_ips = _normalize_candidates(getattr(r, "neighbor_ips", []))
    status = getattr(r, "source_status", None)
    clean_status: Dict[str, Dict[str, str]] = {}
    if isinstance(status, dict):
        for k, v in status.items():
            if isinstance(v, dict):
                clean_status[str(k)] = {
                    "status": str(v.get("status", "")),
                    "names": str(v.get("names", "0")),
                    "ips": str(v.get("ips", "0")),
                }
            else:
                clean_status[str(k)] = {"status": str(v), "names": "0", "ips": "0"}
    r.source_status = clean_status
    rows = getattr(r, "resolved_subdomains", None)
    clean_rows: List[Dict[str, str]] = []
    if isinstance(rows, (list, tuple)):
        for row in rows[:MAX_HOSTNAMES]:
            if isinstance(row, dict) and _valid_hostname(str(row.get("host", ""))) \
                    and _valid_ip(str(row.get("ip", ""))):
                clean_rows.append({"host": str(row["host"]), "ip": str(row["ip"]),
                                   "type": str(row.get("type", ""))})
    r.resolved_subdomains = clean_rows
    r.candidates = _normalize_candidates(getattr(r, "candidates", []))
    r.potential_origins = _normalize_candidates(getattr(r, "potential_origins", []))
    r.verified_origins = _normalize_candidates(getattr(r, "verified_origins", []))
    r.new_origins_alert = [ip for ip in _as_str_list(
        getattr(r, "new_origins_alert", [])) if _valid_ip(ip)]
    return r


class _NullProgress:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def add_task(self, *a, **kw):
        return 0

    def remove_task(self, *a, **kw):
        pass


def report_to_dict(r: ScanReport) -> Dict[str, Any]:
    r = normalize_report(r)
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
        "js_endpoints": r.js_endpoints,
        "neighbor_ips": r.neighbor_ips,
        "source_status": r.source_status,
        "resolved_subdomains": r.resolved_subdomains,
        "candidates": r.candidates,
        "potential_origins": r.potential_origins,
        "verified_origins": r.verified_origins,
        "new_origins_alert": r.new_origins_alert,
    }


def render_html(reports: List[ScanReport]) -> str:
    reports = [normalize_report(r) for r in reports]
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
                <td class="ip">{esc(str(c.get('ip', '')))}</td>
                <td>{esc(str(c.get('version', '')))}</td>
                <td>{esc(str(c.get('asn', '')))}</td>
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
        cdn_by_ip = {c["ip"]: c.get("is_cdn", False) for c in r.candidates}
        cdn_name_by_ip = {c["ip"]: (c.get("cdn_name") or "CDN") for c in r.candidates}
        for row in r.resolved_subdomains:
            in_cdn = cdn_by_ip.get(row["ip"], False)
            tag = f'<span class="red">{esc(cdn_name_by_ip.get(row["ip"], "CDN"))}</span>' if in_cdn else '<span class="green">ORIGIN?</span>'
            sub_rows += f"""<tr>
                <td class="ip">{esc(str(row.get('host', '')))}</td>
                <td>{esc(str(row.get('ip', '')))}</td>
                <td>{esc(str(row.get('type', '')))}</td>
                <td>{tag}</td>
            </tr>"""
        src_rows = "".join(
            f"<tr><td>{esc(k)}</td><td>{esc(str(v.get('status', '')))}</td><td>{esc(str(v.get('names', '0')))}</td><td>{esc(str(v.get('ips', '0')))}</td></tr>"
            for k, v in sorted(r.source_status.items())
        )
        fav_str = ", ".join(f"{k}={v}" for k, v in r.favicon.items()) if r.favicon else "N/A"
        ep_str = ", ".join(r.js_endpoints[:20]) if r.js_endpoints else "None"
        header_note = _dedupe_label(r.cdn_type, r.waf_notes)
        sections.append(f"""
        <div class="terminal">
            <div class="banner">FLARETRACER v{VERSION} — ORIGIN & CDN/WAF ASSESSMENT</div>
            <div class="title">[+] Target: {esc(r.target)}</div>
            <div class="info">Generated: {esc(r.generated_at)} | CDN/WAF: {esc(header_note or 'None')} | Target IPs: {esc(', '.join(r.target_ips))}</div>
            <div class="info">Favicon Hashes: {esc(fav_str)}</div>
            <div class="info">JS Endpoints: {esc(ep_str)}</div>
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
    reports = [normalize_report(r) for r in reports]
    results = []
    for r in reports:
        for c in r.potential_origins:
            level = "error" if c.get("classification") in ("CONFIRMED_ORIGIN", "DIRECT_TARGET_ORIGIN") else "warning"
            results.append({
                "ruleId": "FLARETRACER_ORIGIN_EXPOSURE",
                "level": level,
                "message": {
                    "text": f"Potential origin/candidate IP {c.get('ip', '')} for {r.target} "
                            f"(classification={c.get('classification')}, score={c.get('score')}%, ASN={c.get('asn', '')})"
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": r.target},
                        "region": {"startLine": 1}
                    }
                }],
                "properties": {"ip": c.get("ip", ""), "asn": c.get("asn", ""), "sources": c.get("sources", [])}
            })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "FlareTracer", "version": VERSION,
                                "informationUri": "https://github.com/huzaifa818/FlareTracer"}},
            "results": results
        }]
    }, indent=2)


def render_nuclei(reports: List[ScanReport]) -> str:
    reports = [normalize_report(r) for r in reports]
    # BUG FIX: Correct YAML indentation for Nuclei raw requests
    lines: List[str] = ["id: flaretracer-origin-exposure",
                        "info:",
                        "  name: FlareTracer Origin Exposure",
                        "  author: huzaifa818",
                        "  severity: info",
                        "  description: Potential Cloudflare origin IP exposure discovered by FlareTracer",
                        "  tags: cloudflare,origin,recon",
                        "",
                        "http:"]
    for r in reports:
        for c in sorted(r.potential_origins, key=lambda x: x.get("score", 0), reverse=True):
            ip = c.get("ip", "")
            host_header = c.get("matched_host") or r.target
            lines.extend([
                "  - raw:",
                "      - |",
                f"        GET / HTTP/1.1",
                f"        Host: {host_header}",
                f"        User-Agent: Mozilla/5.0",
                f"    host: {ip}",
                f"    port: 80",
                f"    matchers:",
                f"      - type: status",
                f"        status:",
                f"          - 200",
                f"          - 301",
                f"          - 302",
                f"          - 401",
                f"          - 403",
            ])
    return "\n".join(lines) + "\n"


def render_markdown(reports: List[ScanReport]) -> str:
    reports = [normalize_report(r) for r in reports]
    lines = [f"# FlareTracer v{VERSION} Report\n"]
    for r in reports:
        lines.append(f"## Target: `{r.target}`\n")
        lines.append(f"- **Generated:** {r.generated_at}")
        lines.append(f"- **CDN/WAF:** {r.cdn_type or r.waf_notes or 'None'}")
        lines.append(f"- **Target IPs:** {', '.join(r.target_ips)}")
        if r.favicon:
            lines.append(f"- **Favicon MMH3:** `{r.favicon.get('mmh3')}` | MD5: `{r.favicon.get('md5')}`")
        if r.js_endpoints:
            lines.append(f"- **JS Endpoints:** {', '.join(r.js_endpoints[:20])}")
        lines.append("\n### Potential / Verified Origin IPs\n")
        lines.append("| IP | ASN | Score | Class | Sources | Curl Command |")
        lines.append("|---|---|---|---|---|---|")
        for c in sorted(r.potential_origins, key=lambda x: x.get("score", 0), reverse=True):
            lines.append(f"| `{c.get('ip', '')}` | {c.get('asn', '')} | {c.get('score', '')}% | {c.get('classification', '')} "
                         f"| {', '.join(c.get('sources', []))} | `{c.get('curl_cmd', '')}` |")
        lines.append(f"\n### Resolved Subdomains ({len(r.resolved_subdomains)})\n")
        for s in r.resolved_subdomains[:200]:
            lines.append(f"- `{s.get('host', '')}` → `{s.get('ip', '')}` ({s.get('type', '')})")
    return "\n".join(lines) + "\n"


def render_csv(reports: List[ScanReport]) -> str:
    reports = [normalize_report(r) for r in reports]
    buf = io.StringIO()
    fields = ["target", "ip", "version", "asn", "is_cf", "is_cdn", "cdn_name", "classification", "score",
              "html_sim", "ssl_sim", "header_sim", "favicon_match", "sources", "dns_hosts", "curl_cmd"]
    w = csv.DictWriter(buf, fieldnames=fields)
    w.writeheader()
    for r in reports:
        for c in r.candidates:
            w.writerow({
                "target": r.target, "ip": c.get("ip", ""), "version": c.get("version", ""), "asn": c.get("asn", ""),
                "is_cf": c.get("is_cf"), "is_cdn": c.get("is_cdn"), "cdn_name": c.get("cdn_name", ""),
                "classification": c.get("classification", ""), "score": c.get("score", 0.0),
                "html_sim": c.get("html_sim", ""), "ssl_sim": c.get("ssl_sim", ""),
                "header_sim": c.get("header_sim", ""), "favicon_match": c.get("favicon_match", ""),
                "sources": ",".join(c.get("sources", [])), "dns_hosts": ",".join(c.get("dns_hosts", [])),
                "curl_cmd": c.get("curl_cmd", ""),
            })
    return buf.getvalue()


def render_pdf(reports: List[ScanReport]) -> bytes:
    reports = [normalize_report(r) for r in reports]
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError as exc:
        raise RuntimeError("PDF requires ReportLab: pip install reportlab") from exc
    esc = html.escape
    buf = io.BytesIO()
    styles = getSampleStyleSheet()
    story = [Paragraph(f"FlareTracer v{VERSION} Report", styles["Title"]), Spacer(1, 4 * mm)]
    for r in reports:
        story.append(Paragraph(f"Target: {esc(r.target)}", styles["Heading2"]))
        story.append(Paragraph(
            f"Generated: {esc(r.generated_at)} | Behind CDN: {r.behind_cdn} | "
            f"CDN: {esc(r.cdn_type or r.waf_notes)}", styles["BodyText"]))
        rows = [["IP", "ASN", "Score", "Class", "Sources"]]
        for c in sorted(r.potential_origins, key=lambda x: x.get("score", 0), reverse=True):
            rows.append([esc(str(c.get("ip", ""))), esc(str(c.get("asn", ""))),
                         f"{c.get('score', 0)}%", esc(str(c.get("classification", ""))),
                         esc(", ".join(c.get("sources", [])))])
        tbl = Table(rows, repeatRows=1)
        tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#203a5b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
        ]))
        story.append(tbl)
        story.append(Spacer(1, 4 * mm))
    doc = SimpleDocTemplate(buf, pagesize=landscape(A4), rightMargin=15 * mm,
                            leftMargin=15 * mm, topMargin=15 * mm, bottomMargin=15 * mm)
    doc.build(story)
    return buf.getvalue()


def render_text(reports: List[ScanReport]) -> str:
    """Plain text report for --output-file in text mode."""
    reports = [normalize_report(r) for r in reports]
    lines = [f"FlareTracer v{VERSION} | Authorized Assessment Report"]
    for r in reports:
        lines.append("=" * 60)
        lines.append(f"Target: {r.target}")
        lines.append(f"Target IPs: {', '.join(r.target_ips)}")
        lines.append(f"Behind CDN/WAF: {r.behind_cdn} ({r.cdn_type or r.waf_notes or 'None'})")
        lines.append(f"Favicon MMH3: {r.favicon.get('mmh3', 'N/A')}")
        if r.js_endpoints:
            lines.append(f"JS Endpoints: {', '.join(r.js_endpoints[:20])}")
        lines.append("Potential Origins:")
        for c in sorted(r.potential_origins, key=lambda x: x.get("score", 0), reverse=True):
            lines.append(f"  - {c.get('ip', '')} | ASN: {c.get('asn', '')} | Score: {c.get('score', 0)}% | "
                         f"Class: {c.get('classification')} | Curl: {c.get('curl_cmd', '')}")
    return "\n".join(lines) + "\n"


def render_cli(reports: List[ScanReport]) -> None:
    reports = [normalize_report(r) for r in reports]
    if Panel is None or Table is None:
        sys.stdout.write(render_text(reports))
        return
    for r in reports:
        console.print()
        cdn_label = _dedupe_label(r.cdn_type, r.waf_notes)
        cdn_label = cdn_label or "None detected"
        summary = "\n".join([
            f"[bold]Target:[/bold]             {escape(r.target)}",
            f"[bold]Target IPs:[/bold]         {escape(', '.join(r.target_ips))}",
            f"[bold]CDN / WAF / Server:[/bold] {escape(cdn_label)}",
            f"[bold]Subdomains Resolved:[/bold] {len(r.resolved_subdomains)}",
            f"[bold]Candidate IPs:[/bold]      {len(r.candidates)}",
            f"[bold]Potential Origins:[/bold]  [green]{len(r.potential_origins)}[/green]",
            f"[bold]Confirmed Origins:[/bold]  [bold green]{len(r.verified_origins)}[/bold green]",
            f"[bold]Discovery:[/bold]          {len(r.candidates)} candidate(s) from passive/DNS evidence",
            f"[bold]Verification:[/bold]       " + ", ".join(
                f"{k}={sum(1 for c in r.candidates if c.get('verification_status') == k)}"
                for k in ("CDN_FILTERED", "UNREACHABLE", "UNREACHABLE_BLOCKED", "TLS_FAILED", "LOW_CONFIDENCE", "POTENTIAL_ORIGIN", "CONFIRMED_ORIGIN", "DISCOVERED")
                if any(c.get('verification_status') == k for c in r.candidates)) or "not run",
        ])
        console.print(Panel(summary, title="[bold blue]Scan Summary[/bold blue]"))

        if r.favicon:
            info(f"Favicon: MMH3={r.favicon.get('mmh3')} | MD5={r.favicon.get('md5')} | SHA256={r.favicon.get('sha256', '')[:16]}...")
        if r.js_endpoints:
            info(f"JS Endpoints ({len(r.js_endpoints)}): {', '.join(r.js_endpoints[:10])}")

        if r.candidates:
            t_all = Table(title="[bold cyan]All Candidate IPs & CDN/WAF Classification[/bold cyan]", header_style="bold blue")
            t_all.add_column("IP", style="bold cyan")
            t_all.add_column("ASN", style="yellow")
            t_all.add_column("CDN / Type")
            t_all.add_column("Score", justify="right")
            t_all.add_column("Status")
            for c in sorted(r.candidates, key=lambda x: (not x.get("is_cdn", False), -(x.get("score", 0) or 0))):
                cdn_lbl = c.get("cdn_name") or ("Cloudflare" if c.get("is_cf") else "Origin/Direct")
                t_all.add_row(str(c.get("ip", "")), str(c.get("asn", "")), escape(str(cdn_lbl)),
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
                    else "[yellow]UNREACHABLE (retained)[/yellow]" if cls == "UNREACHABLE"
                    else "[cyan]CANDIDATE[/cyan]"
                )
                hosts = ", ".join(c.get("dns_hosts", [])[:2])
                t.add_row(str(c.get("ip", "")), str(c.get("asn", "")), f"{c.get('score', 0.0)}%", status_txt, hosts or "-")
            console.print(t)

            if any(c.get("curl_cmd") for c in r.potential_origins):
                console.print("\n[dim]Verify commands (run manually if authorized):[/dim]")
                for c in r.potential_origins[:5]:
                    console.print(f"  [cyan]{escape(c.get('curl_cmd', ''))}[/cyan]")


def sign_data(data: bytes, key_hex: Optional[str] = None) -> str:
    """Ed25519-sign data. Key comes from FLARETRACER_SIGN_KEY (env only).

    A generated private key is NEVER printed or logged. Without an env
    key the signature is one-off; set FLARETRACER_SIGN_KEY to reuse a key.
    """
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError as exc:
        raise RuntimeError("Signing requires cryptography: pip install cryptography") from exc
    key_hex = key_hex or os.environ.get("FLARETRACER_SIGN_KEY")
    if key_hex:
        _register_secret(key_hex)
        try:
            raw = bytes.fromhex(key_hex.strip())
        except ValueError as exc:
            raise RuntimeError("FLARETRACER_SIGN_KEY is not valid hex "
                               "(expected a 32-byte ed25519 private key).") from exc
        if len(raw) != 32:
            raise RuntimeError("FLARETRACER_SIGN_KEY must be a 32-byte "
                               "ed25519 private key (64 hex characters).")
        priv = Ed25519PrivateKey.from_private_bytes(raw)
    else:
        priv = Ed25519PrivateKey.generate()
        warn("No FLARETRACER_SIGN_KEY set: using a one-off signing key. "
             "The private key is not printed; set the env var to sign "
             "with a reusable key.")
    sig = priv.sign(data)
    return base64.b64encode(sig).decode("ascii")


def send_webhook(url: Optional[str], reports: List[ScanReport]) -> None:
    """Send summary to the webhook in FLARETRACER_WEBHOOK_URL (env only).

    The URL itself is a secret and is never printed or logged.
    """
    url = url or os.environ.get("FLARETRACER_WEBHOOK_URL")
    if not url:
        warn("Webhook requested but FLARETRACER_WEBHOOK_URL is not set.")
        return
    _register_secret(url)
    reports = [normalize_report(r) for r in reports]
    payload = {
        "tool": "FlareTracer",
        "version": VERSION,
        "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
        "reports": [
            {"target": r.target, "origins": [c["ip"] for c in r.potential_origins],
             "confirmed": [c["ip"] for c in r.verified_origins]}
            for r in reports
        ],
    }
    text = "FlareTracer scan complete: " + ", ".join(
        f"{r.target} ({len(r.potential_origins)} origins)" for r in reports
    )
    if "slack.com" in url:
        body = {"text": text}
    elif "discord.com" in url or "discordapp.com" in url:
        body = {"content": text}
    else:
        body = payload
    try:
        r = http_post(url, json_body=body, timeout=10)
        if r.status_code < 300:
            success("Webhook sent.")
        else:
            warn(f"Webhook failed: HTTP {r.status_code}")
    except Exception as exc:
        warn(f"Webhook error: {type(exc).__name__}")
        debug_exc(exc, "webhook")


def write_output(path: str, content: Any) -> None:
    p = Path(path)
    if p.is_dir():
        raise RuntimeError(f"Output path is a directory: {path}")
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        with tempfile.NamedTemporaryFile("wb", dir=str(p.parent), delete=False) as f:
            tmp = Path(f.name)
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
    else:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=str(p.parent), delete=False) as f:
            tmp = Path(f.name)
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
    tmp.replace(p.resolve())



def _parse_version(value: Any) -> Tuple[int, ...]:
    parts = re.findall(r"\d+", str(value or ""))
    return tuple(int(p) for p in parts[:3]) or (0,)


def _git(repo_dir: Path, *args: str, runner=subprocess.run):
    return runner(["git", "-C", str(repo_dir), *args],
                  capture_output=True, text=True, timeout=120)


def _read_local_version(repo_dir: Path) -> str:
    try:
        text = (repo_dir / "flaretracer.py").read_text(encoding="utf-8", errors="ignore")
        m = re.search(r'^VERSION\s*=\s*["\']([0-9.]+)["\']', text, re.M)
        if m:
            return m.group(1)
    except OSError:
        pass
    return VERSION


def fetch_latest_release(fetcher=None) -> Dict[str, Any]:
    """Latest GitHub release info for huzaifa818/FlareTracer (mockable)."""
    if fetcher is not None:
        return fetcher()
    request = urllib.request.Request(
        f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest",
        headers={"Accept": "application/vnd.github+json",
                 "User-Agent": f"FlareTracer/{VERSION}"})
    with urllib.request.urlopen(request, timeout=15) as response:
        data = json.loads(response.read().decode("utf-8"))
    return data if isinstance(data, dict) else {}


def _fetch_main_archive(archive_fetcher=None) -> bytes:
    """Download the current main-branch archive (mockable)."""
    if archive_fetcher is not None:
        return archive_fetcher()
    request = urllib.request.Request(
        f"{GITHUB_URL}/archive/refs/heads/main.zip",
        headers={"User-Agent": f"FlareTracer/{VERSION}"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def _update_non_git(repo_dir: Path, before: str, archive_fetcher, out) -> int:
    """Fully sync a ZIP/plain copy to the current main branch.

    Every file in the main archive overwrites the local copy, even when
    the version number is unchanged. Local files that differ are first
    copied into a timestamped backup folder inside the tool folder, and
    extra local files (reports, venv, configs) are left untouched.
    """
    import shutil
    import zipfile
    try:
        data = _fetch_main_archive(archive_fetcher)
        archive = zipfile.ZipFile(io.BytesIO(data))
        members = [m for m in archive.infolist() if not m.is_dir()]
    except Exception:
        out("[!] Could not download the latest main branch from GitHub.")
        out(f"    Check manually: {GITHUB_URL}")
        return 1
    # Archive paths look like FlareTracer-main/<path>; strip that prefix
    # and reject anything that would escape the tool folder.
    planned = []
    for member in members:
        parts = Path(member.filename).parts
        if len(parts) < 2 or ".." in parts:
            continue
        rel = Path(*parts[1:])
        if rel.parts and rel.parts[0] == ".git":
            continue
        planned.append((member, rel))
    if not any(str(rel) == "flaretracer.py" for _, rel in planned):
        out("[!] Downloaded archive did not contain flaretracer.py; nothing changed.")
        return 1
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    backup_dir = repo_dir / f".flaretracer-backup-{stamp}"
    backed_up = 0
    try:
        for member, rel in planned:
            content = archive.read(member)
            target = repo_dir / rel
            if target.is_file() and target.read_bytes() == content:
                continue
            if target.is_file():
                saved = backup_dir / rel
                saved.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(target, saved)
                backed_up += 1
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
    except OSError as exc:
        out(f"[!] Update failed while writing files: {type(exc).__name__}")
        if backed_up:
            out(f"    Overwritten originals were backed up in {backup_dir.name}/")
        return 1
    after = _read_local_version(repo_dir)
    out(f"[+] Fully updated to the latest main branch: v{before} -> v{after}"
        + (" (same version, latest code applied)." if after == before else "."))
    if backed_up:
        out(f"    {backed_up} changed local file(s) backed up in {backup_dir.name}/")
    out("    If requirements changed, run: pip install -r requirements.txt")
    return 0


def run_update(repo_dir: Optional[Path] = None, runner=subprocess.run,
               fetcher=None, out=print, archive_fetcher=None) -> int:
    """Fully update FlareTracer to the latest main branch.

    Any change pushed to main is applied, even when the version number
    is unchanged. In a git clone, local changes are first saved with
    ``git stash --include-untracked`` and diverged local commits are
    kept on a timestamped backup branch, then the clone is reset to
    origin/main and verified commit-for-commit. Nothing local is
    silently destroyed: the stash and backup branch stay available.
    A ZIP/plain copy downloads the main archive and overwrites its
    files, backing up differing originals first. Stdlib only.
    """
    repo_dir = Path(repo_dir) if repo_dir else Path(__file__).resolve().parent
    before = _read_local_version(repo_dir)
    out(f"FlareTracer v{before} - checking for updates...")
    if not (repo_dir / ".git").exists():
        return _update_non_git(repo_dir, before, archive_fetcher, out)
    try:
        remote = _git(repo_dir, "remote", "get-url", "origin", runner=runner)
    except (OSError, subprocess.SubprocessError) as exc:
        out(f"[!] Could not run git: {type(exc).__name__}")
        out(f"    Download the latest version from {GITHUB_URL}")
        return 1
    remote_url = remote.stdout.strip().lower().removesuffix("/").removesuffix(".git")
    expected = {f"https://github.com/{GITHUB_REPO.lower()}",
                f"git@github.com:{GITHUB_REPO.lower()}",
                f"ssh://git@github.com/{GITHUB_REPO.lower()}"}
    if remote.returncode != 0 or remote_url not in expected:
        out("[!] This git clone does not point at the official FlareTracer")
        out(f"    repository ({GITHUB_URL}), so I will not pull into it.")
        return 1
    try:
        fetch = _git(repo_dir, "fetch", "origin", "main", runner=runner)
        if fetch.returncode != 0:
            out("[!] Could not fetch the latest main branch. Nothing was changed.")
            if fetch.stderr.strip():
                out("    " + _redact(fetch.stderr.strip().splitlines()[-1]))
            return 1
        head = _git(repo_dir, "rev-parse", "HEAD", runner=runner)
        remote_head = _git(repo_dir, "rev-parse", "origin/main", runner=runner)
        status = _git(repo_dir, "status", "--porcelain", runner=runner)
    except (OSError, subprocess.SubprocessError) as exc:
        out(f"[!] Could not run git: {type(exc).__name__}. Nothing was changed.")
        return 1
    if head.returncode != 0 or remote_head.returncode != 0 or status.returncode != 0:
        out("[!] This folder looks like a git clone but git could not read it.")
        out(f"    Download the latest version from {GITHUB_URL}")
        return 1
    head_sha = head.stdout.strip()
    remote_sha = remote_head.stdout.strip()
    dirty = bool(status.stdout.strip())
    if head_sha == remote_sha and not dirty:
        out(f"[+] Already up to date: v{before} at latest main "
            f"(commit {remote_sha[:7]}).")
        return 0
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    stashed = False
    backup_branch = ""
    try:
        if dirty:
            stash = _git(repo_dir, "stash", "push", "--include-untracked",
                         "-m", f"FlareTracer auto-backup before --update {stamp}",
                         runner=runner)
            if stash.returncode != 0:
                out("[!] Could not back up your local changes, so nothing was changed.")
                if stash.stderr.strip():
                    out("    " + _redact(stash.stderr.strip().splitlines()[-1]))
                return 1
            stashed = True
            out("[+] Your local changes were backed up in git stash "
                "(restore later with: git stash pop).")
        if head_sha != remote_sha:
            ancestor = _git(repo_dir, "merge-base", "--is-ancestor",
                            "HEAD", "origin/main", runner=runner)
            if ancestor.returncode != 0:
                backup_branch = f"flaretracer-backup-{stamp}"
                branch = _git(repo_dir, "branch", backup_branch, "HEAD",
                              runner=runner)
                if branch.returncode != 0:
                    out("[!] Could not save your local commits on a backup "
                        "branch, so the update stopped.")
                    if stashed:
                        out("    Your local changes are safe in git stash "
                            "(git stash pop restores them).")
                    return 1
                out(f"[+] Your local commits were saved on branch "
                    f"{backup_branch}.")
        reset = _git(repo_dir, "reset", "--hard", "origin/main", runner=runner)
        if reset.returncode != 0:
            out("[!] Update failed while syncing to origin/main.")
            if reset.stderr.strip():
                out("    " + _redact(reset.stderr.strip().splitlines()[-1]))
            if stashed:
                out("    Your local changes are safe in git stash "
                    "(git stash pop restores them).")
            return 1
        verify = _git(repo_dir, "rev-parse", "HEAD", runner=runner)
    except (OSError, subprocess.SubprocessError) as exc:
        out(f"[!] Update failed: {type(exc).__name__}")
        if stashed:
            out("    Your local changes are safe in git stash "
                "(git stash pop restores them).")
        return 1
    if verify.returncode != 0 or verify.stdout.strip() != remote_sha:
        out("[!] Update could not be verified against origin/main.")
        return 1
    after = _read_local_version(repo_dir)
    out(f"[+] Fully updated to latest main: commit {head_sha[:7]} -> "
        f"{remote_sha[:7]}, v{before} -> v{after}"
        + (" (same version, latest code applied)." if after == before else "."))
    if stashed:
        out("    Local changes backup: git stash list (restore: git stash pop)")
    if backup_branch:
        out(f"    Local commits backup branch: {backup_branch}")
    out("    If requirements changed, run: pip install -r requirements.txt")
    return 0

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="flaretracer",
        description=f"FlareTracer v{VERSION} - Passive-first Cloudflare origin candidate discovery and authorized verification",
        epilog=("API keys and secrets are read from environment variables only: "
                "SHODAN_KEY, CENSYS_TOKEN, SECURITYTRAILS_KEY, DNSDUMPSTER_KEY, "
                "FLARETRACER_SIGN_KEY (for --sign), FLARETRACER_WEBHOOK_URL "
                "(for --webhook). There are no flags for secret values, because "
                "flags leak into shell history and process listings. "
                "--help/--version/--update/--self-test need no third-party packages."),
    )
    p.add_argument("--update", action="store_true",
                   help="Update FlareTracer from github.com/huzaifa818/FlareTracer and exit")
    p.add_argument("-t", "--target", action="append", help="Target domain (repeatable)")
    p.add_argument("--targets-file", help="File with one target domain per line")
    p.add_argument("--confirm-scope", action="store_true", help="Confirm authorization")
    p.add_argument("--scope-file", help="Allowlist file of authorized root domains")
    p.add_argument("--active", action="store_true",
                   help="Enable active SNI/HTML/SSL/Favicon/WAF verification "
                        "(direct-IP checks; refused with --tor)")
    p.add_argument("--ports", action="store_true",
                   help="Check common ports during active verification (refused with --tor)")
    p.add_argument("--scan-neighbors", action="store_true",
                   help="Scan /24 neighbors of confirmed origins (refused with --tor)")
    p.add_argument("--strict-passive", action="store_true",
                   help="No direct HTTP to target: skip baseline homepage/favicon/JS fetch (passive sources + DNS only)")
    p.add_argument("--js-recon", action="store_true",
                   help="Enable JS Recon (fetch JS assets and extract endpoints/subdomains)")
    p.add_argument("--profile", choices=list(PROFILES.keys()), default="researcher",
                   help="Scan profile")
    p.add_argument("--resolve-subdomains", action="store_true",
                   help="Expand with DNS wordlist (wildcard answers filtered)")
    p.add_argument("--wordlist", help="Custom wordlist")
    p.add_argument("--workers", type=int, default=DEFAULT_THREADS,
                   help=f"Concurrent workers (1-{MAX_WORKERS}, default {DEFAULT_THREADS})")
    p.add_argument("--batch-concurrency", type=int, default=1,
                   help=f"Parallel targets in batch mode (1-{MAX_BATCH_CONCURRENCY})")
    p.add_argument("--output", choices=("text", "json", "html", "csv", "sarif", "md", "pdf", "nuclei"),
                   default="text")
    p.add_argument("--output-file", help="Output file path")
    p.add_argument("--ci", action="store_true",
                   help="CI mode: quiet output, SARIF artifact, GitHub annotations")
    p.add_argument("--sign", action="store_true",
                   help="Sign report with ed25519 (key from FLARETRACER_SIGN_KEY env var)")
    p.add_argument("--webhook", action="store_true",
                   help="Send scan summary to the webhook in FLARETRACER_WEBHOOK_URL env var")
    p.add_argument("--plugin-dir", help="Directory containing plugin .py files with fetch(domain)")
    p.add_argument("--no-asn", dest="asn", action="store_false")
    p.set_defaults(asn=True)
    p.add_argument("--shodan-internetdb", action="store_true", default=True)
    p.add_argument("--no-shodan-internetdb", dest="shodan_internetdb", action="store_false")
    # Secrets: environment only, deliberately no value flags.
    p.set_defaults(
        censys_token=os.environ.get("CENSYS_TOKEN"),
        shodan_key=os.environ.get("SHODAN_KEY"),
        securitytrails_key=os.environ.get("SECURITYTRAILS_KEY"),
        dnsdumpster_key=os.environ.get("DNSDUMPSTER_KEY"),
    )
    p.add_argument("--tor", action="store_true",
                   help="Route web requests through Tor SOCKS5 (remote DNS; "
                        "DNS via DNS-over-HTTPS through Tor). Direct-IP/SNI/port/"
                        "neighbour checks are refused in Tor mode.")
    p.add_argument("--no-verify-ssl", action="store_true")
    p.add_argument("--stealth", action="store_true")
    p.add_argument("--refresh-cf-ranges", "--update-ranges", dest="refresh_cf_ranges",
                   action="store_true",
                   help="Force a fresh download of Cloudflare IP ranges "
                        "(cache normally refreshes after 7 days; "
                        "--update-ranges is a legacy alias)")
    p.add_argument("--no-cache", action="store_true")
    p.add_argument("--no-color", action="store_true",
                   help="Plain output without colours (also honours NO_COLOR)")
    p.add_argument("--debug", action="store_true")
    p.add_argument("--quiet", action="store_true")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--version", action="version", version=f"FlareTracer {VERSION}")
    return p


def run_self_test() -> int:
    assert VERSION == "5.1.1"
    assert strip_wildcard("*.example.com") == "example.com"
    assert is_subdomain_of("api.example.com", "example.com")
    assert not is_subdomain_of("notexample.com", "example.com")
    assert is_public_ip("8.8.8.8")
    assert not is_public_ip("127.0.0.1")
    assert mmh3_hash32(b"hello") == 613153351
    assert _decode_chunked(b"5\r\nhello\r\n0\r\n\r\n") == b"hello"
    cdn_ok, name = fingerprint_cdn_from_headers({"Server": "cloudflare", "CF-RAY": "abc"})
    assert cdn_ok and name == "Cloudflare"
    assert _host_in_scope("api.example.com","example.com") and not _host_in_scope("evil-example.com","example.com")
    assert _cert_name_matches("*.example.com","api.example.com") and not _cert_name_matches("*.example.com","a.b.example.com") and not _cert_name_matches("notexample.com","example.com")
    assert _dedupe_label("Hostinger CDN (hcdn)","Hostinger CDN (hcdn) | WAF")=="Hostinger CDN (hcdn) | WAF"
    assert passive_score(["dns"]) > passive_score(["AnubisDB"]) and passive_score(["dns","crt.sh"]) < 75
    assert clean_names(["ok.example.com", "bad name.example.com", 42, "evil.com"],
                       "example.com") == ["ok.example.com"]
    assert validate_plugin_result("bogus", "example.com")[0] == []
    assert normalize_candidate({"ip": "8.8.8.8", "score": "x"})["score"] == 0.0
    assert normalize_candidate({"ip": "not-an-ip"}) is None
    assert "hunter2secret" not in _redact("Authorization: Bearer hunter2secret")
    assert _parse_version("v5.1.1") > _parse_version("5.1.0")
    assert fingerprint_asn_cdn("47583 HOSTINGER") == "Hostinger (provider)"
    console.print(f"[bold green]✓ Self-test passed (v{VERSION}).[/bold green]")
    return 0


def load_scope(path: Optional[str]) -> List[str]:
    """Authorized root domains from a scope file.

    A missing or empty scope file is a clear error, never silently
    treated as "no restriction".
    """
    if not path:
        return []
    scope_path = Path(path)
    if not scope_path.is_file():
        raise ValueError(f"Scope file not found: {path}")
    entries: List[str] = []
    for lineno, line in enumerate(
            scope_path.read_text(encoding="utf-8").splitlines(), start=1):
        item = line.split("#", 1)[0].strip()
        if not item:
            continue
        try:
            entries.append(normalize_domain(item))
        except ValueError as exc:
            raise ValueError(f"Scope file {path} line {lineno}: {exc}") from exc
    if not entries:
        raise ValueError(f"Scope file is empty: {path} "
                         "(add at least one authorized root domain, "
                         "one per line)")
    return entries


def _sigint(sig: int, frame: Any) -> None:
    console.print("\n[yellow]Interrupted.[/yellow]")
    sys.exit(130)


def main(argv: Optional[List[str]] = None) -> int:
    global _DEBUG, _QUIET, _STEALTH, _CI
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv in (["update"], ["--update"]):
        return run_update()
    parser = build_parser()
    if "update" in argv or "--update" in argv:
        parser.error("--update must be used on its own: "
                     "python flaretracer.py --update")
    args = parser.parse_args(argv)
    _configure_console(stderr=False, no_color=bool(getattr(args, "no_color", False)))
    if args.self_test:
        return run_self_test()
    if not 1 <= args.workers <= MAX_WORKERS:
        parser.error(f"--workers must be between 1 and {MAX_WORKERS}.")
    if not 1 <= args.batch_concurrency <= MAX_BATCH_CONCURRENCY:
        parser.error(f"--batch-concurrency must be between 1 and {MAX_BATCH_CONCURRENCY}.")
    if not args.target and not args.targets_file:
        parser.error("provide -t/--target or --targets-file")
    if not args.confirm_scope:
        parser.error("--confirm-scope is required")
    if (args.ports or args.scan_neighbors) and not args.active:
        parser.error("--ports and --scan-neighbors require --active")
    if getattr(args, "strict_passive", False) and (args.active or args.ports or args.scan_neighbors or args.js_recon):
        parser.error("--strict-passive cannot be combined with --active/--ports/--scan-neighbors/--js-recon")
    if args.tor and (args.active or args.ports or args.scan_neighbors):
        parser.error("--tor cannot be combined with --active/--ports/"
                     "--scan-neighbors: direct-IP/SNI/port/neighbour checks "
                     "cannot go through Tor and would leak outside it. "
                     "Remove --tor for active checks, or drop the active "
                     "flags for a passive Tor scan.")
    if args.webhook and not os.environ.get("FLARETRACER_WEBHOOK_URL"):
        parser.error("--webhook needs FLARETRACER_WEBHOOK_URL set in the "
                     "environment (the URL is a secret, so there is no flag for it).")
    for secret in (args.censys_token, args.shodan_key, args.securitytrails_key,
                   args.dnsdumpster_key, os.environ.get("FLARETRACER_SIGN_KEY"),
                   os.environ.get("FLARETRACER_WEBHOOK_URL")):
        _register_secret(secret)
    _DEBUG = args.debug
    _QUIET = args.quiet or args.ci
    _STEALTH = args.stealth
    _CI = args.ci
    # Machine-readable report on stdout: every diagnostic (banner, logs,
    # progress, warnings) goes to stderr so stdout stays parseable.
    machine_stdout = args.output in ("json", "sarif", "csv", "md", "nuclei",
                                     "html", "pdf") and not args.output_file
    _configure_console(stderr=machine_stdout,
                       no_color=bool(getattr(args, "no_color", False)))
    signal.signal(signal.SIGINT, _sigint)
    try:
        allowed = load_scope(args.scope_file)
        targets = [normalize_domain(t) for t in (args.target or [])]
        if args.targets_file:
            targets_path = Path(args.targets_file)
            if not targets_path.is_file():
                raise ValueError(f"Targets file not found: {args.targets_file}")
            for line in targets_path.read_text(encoding="utf-8").splitlines():
                item = line.split("#", 1)[0].strip()
                if item:
                    targets.append(normalize_domain(item))
            if not targets:
                raise ValueError(f"Targets file is empty: {args.targets_file}")
        targets = list(dict.fromkeys(targets))
        if len(targets) > MAX_TARGETS:
            parser.error(f"At most {MAX_TARGETS} targets may be assessed in one run.")
        for t in targets:
            if allowed and not any(is_subdomain_of(t, root) for root in allowed):
                raise ValueError(f"{t} outside scope allowlist.")
        if args.wordlist:
            if not Path(args.wordlist).is_file():
                raise ValueError(f"Wordlist file not found: {args.wordlist}")
            if not Path(args.wordlist).read_text(
                    encoding="utf-8", errors="ignore").strip():
                raise ValueError(f"Wordlist file is empty: {args.wordlist}")
    except (ValueError, OSError) as exc:
        parser.error(_redact(str(exc)))
        return 2
    if requests is None or dns is None:
        print("[!] Missing dependencies for scanning. Install them with: "
              "pip install -r requirements.txt", file=sys.stderr)
        print("    (--help, --version, --update and --self-test work without them.)",
              file=sys.stderr)
        return 2
    if not _QUIET:
        console.print(f"[bold red]{escape(BANNER)}[/bold red]")
        console.print("[bold red]LEGAL:[/bold red] Authorized security testing only.\n")
    if args.no_verify_ssl:
        set_ssl_verify(False)
        warn("SSL verification disabled.")
    if args.tor:
        if not configure_tor():
            error("Tor failed.")
            return 2
        success("Tor routing enabled (SOCKS5, remote DNS; DNS via DoH through Tor).")
    cidrs = load_cf_ranges(force_update=args.refresh_cf_ranges)
    if not cidrs:
        error("Cloudflare CIDRs unavailable.")
        return 2
    profile = PROFILES[args.profile]
    plugins = load_plugins(args.plugin_dir)

    reports: List[ScanReport] = []
    if args.batch_concurrency > 1 and len(targets) > 1:
        def one(t: str):
            try:
                return scan_domain(t, cidrs, args, profile, plugins)
            except Exception as exc:
                error(f"{t}: {type(exc).__name__}: {exc}")
                debug_exc(exc, t)
                return None
        with cf.ThreadPoolExecutor(max_workers=args.batch_concurrency) as ex:
            for rep in ex.map(one, targets):
                if rep:
                    reports.append(rep)
    else:
        for t in targets:
            try:
                reports.append(scan_domain(t, cidrs, args, profile, plugins))
            except Exception as exc:
                error(f"{t}: {type(exc).__name__}: {exc}")
                debug_exc(exc, t)
    if not reports:
        return 2
    reports = [normalize_report(r) for r in reports]

    try:
        if args.output == "json":
            out: Any = json.dumps({"tool": "FlareTracer", "version": VERSION,
                                   "reports": [report_to_dict(r) for r in reports]},
                                  indent=2)
        elif args.output == "html":
            out = render_html(reports)
        elif args.output == "csv":
            out = render_csv(reports)
        elif args.output == "sarif":
            out = render_sarif(reports)
        elif args.output == "nuclei":
            out = render_nuclei(reports)
        elif args.output == "md":
            out = render_markdown(reports)
        elif args.output == "pdf":
            out = render_pdf(reports)
        else:
            render_cli(reports)
            out = render_text(reports) if (args.output_file or args.sign) else ""
    except RuntimeError as exc:
        error(str(exc))
        return 2

    if args.sign:
        try:
            sig = sign_data(out if isinstance(out, bytes) else str(out).encode("utf-8"))
        except RuntimeError as exc:
            error(str(exc))
            return 2
        sig_path = (args.output_file or "report") + ".sig"
        write_output(sig_path, sig)
        success(f"Report signature saved to {sig_path}")

    if args.output_file and out:
        write_output(args.output_file, out)
        success(f"Saved {args.output.upper()} report to {args.output_file}")
    elif out and args.output != "text":
        if isinstance(out, bytes):
            # Binary (PDF) goes to stdout as bytes; diagnostics are on stderr.
            sys.stdout.buffer.write(out)
            sys.stdout.buffer.flush()
        else:
            sys.stdout.write(out if out.endswith("\n") else out + "\n")
            sys.stdout.flush()

    if args.webhook:
        send_webhook(None, reports)

    if args.ci:
        stream = sys.stderr if machine_stdout else sys.stdout
        for r in reports:
            for c in r.potential_origins[:5]:
                print(f"::warning title=Origin Exposure::{r.target} -> {c.get('ip', '')} "
                      f"({c.get('classification')}, score={c.get('score')}%)",
                      file=stream)
    return 0 if any(r.potential_origins for r in reports) else 1


if __name__ == "__main__":
    raise SystemExit(main())