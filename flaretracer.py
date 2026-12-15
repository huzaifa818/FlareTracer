#!/usr/bin/env python3
"""
FlareTracer - evidence-based Cloudflare origin exposure assessment.

Passive-first and intended only for domains the operator owns or is
explicitly authorized to assess. No port scanning, exploitation, or WAF bypass.
This is the standalone FlareTracer application.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import html
import ipaddress
import io
import json
import os
import re
import secrets
import subprocess
import sys
import urllib.request
import tempfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable

os.environ.setdefault("FLARETRACER_CACHE", str(Path.home() / ".cache" / "flaretracer"))

try:
    from _version import __version__ as VERSION
except ImportError:  # pragma: no cover - installed layout fallback
    VERSION = "4.0.0"

# Optional runtime dependencies are imported defensively so that
# ``--update``, ``--version`` and ``--help`` work before requirements are
# installed. Scanning checks for them in main() and fails with guidance.
try:
    import dns.exception
    import dns.resolver
except ImportError:  # pragma: no cover - exercised without dependencies
    dns = None  # type: ignore[assignment]

try:
    import flaretracer_core as core
except ImportError:  # pragma: no cover - exercised without dependencies
    core = None  # type: ignore[assignment]

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
except ImportError:  # rich is in requirements; degrade gracefully without it
    Console = Panel = Table = Text = None  # type: ignore[assignment,misc]
GITHUB_REPO = "huzaifa818/FlareTracer"
GITHUB_URL = f"https://github.com/{GITHUB_REPO}"
MAX_TARGETS = 25
MAX_WORDLIST_ENTRIES = 1500
MAX_PROVIDER_NAMES = 2000
MAX_PROVIDER_IPS = 2000
DEFAULT_WORKERS = 8
MAX_WORKERS = 30

BANNER = r"""
███████╗██╗      █████╗ ██████╗ ███████╗
██╔════╝██║     ██╔══██╗██╔══██╗██╔════╝
█████╗  ██║     ███████║██████╔╝█████╗
██╔══╝  ██║     ██╔══██║██╔══██╗██╔══╝
██║     ███████╗██║  ██║██║  ██║███████╗
╚═╝     ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝
████████╗██████╗  █████╗  ██████╗███████╗██████╗ ██████╗  ██████╗
╚══██╔══╝██╔══██╗██╔══██╗██╔════╝██╔════╝██╔══██╗██╔══██╗██╔═══██╗
   ██║   ██████╔╝███████║██║     █████╗  ██████╔╝██████╔╝██║   ██║
   ██║   ██╔══██╗██╔══██║██║     ██╔══╝  ██╔═══╝ ██╔══██╗██║   ██║
   ██║   ██║  ██║██║  ██║╚██████╗███████╗██║     ██║  ██║╚██████╔╝
   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚══════╝╚═╝     ╚═╝  ╚═╝ ╚═════╝
""".strip("\n")


def make_console(args: argparse.Namespace) -> Any | None:
    """Rich console for decorative terminal output, or None for plain mode.

    Plain mode (no banner/colours) applies with --quiet, when rich is not
    installed, or when stdout is not a TTY (pipes, redirects, CI logs).
    Machine-readable output written to stdout is handled in main().
    """
    if Console is None or getattr(args, "quiet", False):
        return None
    if not sys.stdout.isatty():
        return None
    no_color = getattr(args, "no_color", False) or bool(os.environ.get("NO_COLOR"))
    return Console(no_color=no_color, highlight=False)


def print_banner(console: Any) -> None:
    console.print(Text(BANNER, style="bold orange3"))
    console.print(
        f"[bold cyan]FlareTracer v{VERSION}[/bold cyan]  "
        "[dim]|[/dim]  [green]passive-first origin discovery[/green]  "
        "[dim]|[/dim]  [yellow]authorized assessment only[/yellow]"
    )
    console.print(
        "[dim]CT logs + passive DNS -> candidate origin IPs behind Cloudflare. "
        "A candidate is evidence, not proof.[/dim]\n"
    )


def phase(console: Any | None, message: str) -> None:
    if console is not None:
        console.print(f"[bold cyan][*][/bold cyan] {message}")


def _confidence_style(score: int, classification: str) -> str:
    if classification == "cloudflare_edge":
        return "dim"
    if score >= 80:
        return "bold green"
    if score >= 65:
        return "green"
    if score >= 45:
        return "bold yellow"
    return "yellow"


def _pretty_classification(value: str) -> str:
    return {
        "cloudflare_edge": "Cloudflare edge",
        "potential_origin_candidate": "★ origin candidate",
        "current_target_address": "★ direct target IP",
    }.get(value, value)


def render_rich(reports: list[dict[str, Any]], failures: list[dict[str, str]],
                console: Any) -> None:
    """Colourful terminal rendering, in the spirit of the old FlareTracer."""
    for report in reports:
        cf = report.get("cloudflare_status",
                        "yes" if report["behind_cloudflare"] else "no")
        cf_style = {"yes": "bold green", "partial": "bold yellow"}.get(cf, "bold red")
        info = Text()
        info.append("Target            ", style="bold")
        info.append(f"{report['target']}\n", style="bold cyan")
        info.append("Cloudflare        ", style="bold")
        info.append(f"{cf}\n", style=cf_style)
        info.append("Target addresses  ", style="bold")
        info.append(", ".join(report["target_addresses"]) + "\n")
        info.append("Origin candidates ", style="bold")
        info.append(str(len(report["potential_origins"])),
                    style="bold green" if report["potential_origins"] else "dim")
        console.print(Panel(info, title="[bold]Target[/bold]",
                            border_style="cyan", expand=False))

        sources = Table(title="Passive sources", title_style="bold cyan",
                        header_style="bold magenta", border_style="dim")
        sources.add_column("Source")
        sources.add_column("Status")
        sources.add_column("Names", justify="right")
        sources.add_column("IPs", justify="right")
        for name, data in sorted(report["source_status"].items()):
            status = data["status"]
            style = ("green" if status == "results"
                     else "red" if status.startswith("error") else "dim")
            sources.add_row(Text(str(name)), Text(status, style=style),
                            Text(str(data["names"])), Text(str(data["ips"])))
        console.print(sources)

        table = Table(title="IP evidence", title_style="bold cyan",
                      header_style="bold magenta", border_style="cyan",
                      row_styles=["", "on grey11"])
        table.add_column("IP", style="bold")
        table.add_column("Type")
        table.add_column("Confidence", justify="left")
        table.add_column("ASN")
        table.add_column("Sources")
        ordered = sorted(report["candidates"],
                         key=lambda r: -r["confidence_score"])
        for item in ordered:
            score = item["confidence_score"]
            style = _confidence_style(score, item["classification"])
            bar = "█" * round(score / 10) + "░" * (10 - round(score / 10))
            candidate = item["classification"] != "cloudflare_edge"
            table.add_row(
                Text(item["ip"], style="bold green" if candidate else "dim"),
                Text(_pretty_classification(item["classification"]),
                     style="bold green" if candidate else "dim"),
                Text(f"{bar} {score}% {item['confidence_label']}", style=style),
                Text(str(item["asn"])),
                Text(", ".join(str(source) for source in item["sources"])),
            )
        if not ordered:
            table.add_row("-", "No candidate addresses found", "-", "-", "-")
        console.print(table)

        origins = report["potential_origins"]
        if origins:
            best = max(origins, key=lambda r: r["confidence_score"])
            summary = Text()
            summary.append(
                f"{len(origins)} potential origin candidate(s) found.\n",
                style="bold green")
            summary.append("Best candidate: ", style="bold")
            summary.append(best["ip"], style="bold green")
            summary.append(
                f"  ({best['confidence_score']}% {best['confidence_label']}, "
                f"sources: {', '.join(best['sources'])})\n")
            summary.append(
                "Validate only within your written authorization; shared "
                "hosting and stale DNS can mislead.", style="dim")
            border = "green"
        else:
            summary = Text(
                "No origin candidates found. The target may be fully "
                "behind Cloudflare, or passive sources have no history yet.",
                style="yellow")
            border = "yellow"
        console.print(Panel(summary, title="[bold]Summary[/bold]",
                            border_style=border, expand=False))
        console.print()

    for failure in failures:
        console.print(Panel(
            Text(f"{failure['target']}: {failure['error']}", style="red"),
            title="[bold red]✗ Error[/bold red]", border_style="red",
            expand=False))


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def normalize_domain(value: str) -> str:
    """Normalize and validate a DNS name. URLs, IPs, ports and paths are rejected."""
    raw = value.strip().rstrip(".")
    if not raw or any(token in raw for token in ("://", "/", "\\", "@", "?", "#")):
        raise ValueError("Target must be a domain name, not a URL, IP, or path.")
    try:
        ipaddress.ip_address(raw)
    except ValueError:
        pass
    else:
        raise ValueError("IP literals are not accepted; provide an authorized domain.")
    try:
        domain = raw.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Target contains an invalid internationalized domain name.") from exc
    if len(domain) > 253 or "." not in domain:
        raise ValueError("Provide a fully-qualified domain name.")
    labels = domain.split(".")
    label_pattern = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    if any(not label_pattern.fullmatch(label) for label in labels):
        raise ValueError("Target contains an invalid DNS label.")
    return domain


def is_public_ip(value: str) -> bool:
    if core is not None:
        return core.is_public_ip(value)
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return bool(address.is_global and not (
        address.is_private or address.is_loopback or address.is_link_local
        or address.is_multicast or address.is_reserved or address.is_unspecified
    ))


def load_scope_file(path: str | None) -> list[str]:
    if not path:
        return []
    entries: list[str] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        item = line.split("#", 1)[0].strip()
        if item:
            entries.append(normalize_domain(item))
    if not entries:
        raise ValueError("Scope file contains no valid domain entries.")
    return entries


def enforce_scope(target: str, allowed: list[str]) -> None:
    if allowed and not any(core.is_subdomain_of(target, root) for root in allowed):
        raise ValueError(f"{target} is not covered by the supplied scope file.")


def resolve_records(hostname: str) -> list[dict[str, str]]:
    """Return all globally-routable A and AAAA answers using the local resolver."""
    records: list[dict[str, str]] = []
    try:
        resolver = dns.resolver.Resolver(configure=True)
        resolver.timeout = 3.0
        resolver.lifetime = 5.0
    except (dns.exception.DNSException, OSError):
        return records
    for qtype in ("A", "AAAA"):
        try:
            answer = resolver.resolve(hostname, qtype, raise_on_no_answer=False)
            if answer.rrset is None:
                continue
            for item in answer:
                ip = str(item).strip()
                if is_public_ip(ip):
                    records.append({"host": hostname, "ip": ip, "record_type": qtype})
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
                dns.resolver.NoNameservers, dns.resolver.Timeout,
                dns.exception.DNSException, OSError):
            continue
    unique = {(r["host"], r["ip"], r["record_type"]): r for r in records}
    return [unique[key] for key in sorted(unique)]


def resolve_hosts(hosts: list[str], workers: int) -> list[dict[str, str]]:
    if not hosts:
        return []
    output: list[dict[str, str]] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(resolve_records, host): host for host in hosts}
        for future in as_completed(futures):
            try:
                output.extend(future.result())
            except Exception:
                continue
    output.sort(key=lambda row: (row["host"], row["record_type"], row["ip"]))
    return output


def detect_wildcard_dns(domain: str,
                        resolver: Callable[[str], list[dict[str, str]]] | None = None,
                        token: str | None = None) -> dict[str, Any]:
    """Detect wildcard DNS with a random, almost-certainly-nonexistent label."""
    resolve = resolver or resolve_records
    label = token or f"flaretracer-wildcard-{secrets.token_hex(8)}"
    probe = f"{label}.{domain}"
    records = resolve(probe)
    addresses = sorted({row["ip"] for row in records})
    return {
        "detected": bool(addresses),
        "probe": probe,
        "addresses": addresses,
    }


def _provider_result(name: str, fn: Callable[[], Any], domain: str) -> tuple[str, list[str], list[str], str]:
    try:
        result = fn()
        if isinstance(result, tuple) and len(result) == 2:
            names, ips = result
        elif name in {"AlienVault OTX", "ViewDNS", "Censys", "Shodan"}:
            names, ips = [], result
        else:
            names, ips = result, []
        all_names = core.clean_names(
            [str(x) for x in (names or [])], domain, limit=None)
        clean_names = all_names[:MAX_PROVIDER_NAMES]
        all_ips = sorted({str(x) for x in (ips or []) if is_public_ip(str(x))})
        clean_ips = all_ips[:MAX_PROVIDER_IPS]
        status = "results" if clean_names or clean_ips else "no results"
        if len(all_names) > MAX_PROVIDER_NAMES or len(all_ips) > MAX_PROVIDER_IPS:
            status += (
                f" (truncated to {MAX_PROVIDER_NAMES} names / "
                f"{MAX_PROVIDER_IPS} IPs)"
            )
        return name, clean_names, clean_ips, status
    except Exception as exc:
        return name, [], [], f"error: {type(exc).__name__}"



def collect_sources(domain: str, censys: str | None, shodan: str | None,
                    securitytrails: str | None) -> tuple[
                        set[str], dict[str, set[str]], dict[str, set[str]], dict[str, dict[str, str]]
                    ]:
    """Collect public-source evidence and retain the source attached to each IP."""
    names: set[str] = set()
    evidence: dict[str, set[str]] = defaultdict(set)
    name_evidence: dict[str, set[str]] = defaultdict(set)
    statuses: dict[str, dict[str, str]] = {}

    tasks: list[tuple[str, Callable[[], Any]]] = [
        ("crt.sh", lambda: core.src_crtsh(domain)),
        ("CertSpotter", lambda: core.src_certspotter(domain)),
        ("AnubisDB", lambda: core.src_anubisdb(domain)),
        ("RapidDNS", lambda: core.src_rapiddns(domain)),
        ("HackerTarget", lambda: core.src_hackertarget(domain)),
        ("AlienVault OTX", lambda: core.src_alienvault(domain)),
        ("ViewDNS", lambda: core.src_viewdns(domain)),
    ]
    if censys:
        tasks.append(("Censys", lambda: core.src_censys(domain, censys)))
    else:
        statuses["Censys"] = {"status": "not configured", "names": "0", "ips": "0"}
    if shodan:
        tasks.append(("Shodan", lambda: core.src_shodan(domain, shodan)))
    else:
        statuses["Shodan"] = {"status": "not configured", "names": "0", "ips": "0"}
    if securitytrails:
        tasks.append(("SecurityTrails", lambda: core.src_securitytrails(domain, securitytrails)))
    else:
        statuses["SecurityTrails"] = {"status": "not configured", "names": "0", "ips": "0"}

    for name, fn in tasks:
        source, found_names, found_ips, status = _provider_result(name, fn, domain)
        source_id = source.lower().replace(" ", "").replace(".", "")
        # Bound total DNS work across all providers, deterministically.
        room = max(0, MAX_PROVIDER_NAMES - len(names))
        new_names = [hostname for hostname in found_names if hostname not in names]
        accepted_names = found_names
        if len(new_names) > room:
            accepted_set = set(names) | set(sorted(new_names)[:room])
            accepted_names = [hostname for hostname in found_names
                              if hostname in accepted_set]
            if "truncated" not in status:
                status += f" (truncated to {MAX_PROVIDER_NAMES} total names)"
        names.update(accepted_names)
        found_names = accepted_names
        for hostname in found_names:
            name_evidence[hostname].add(source_id)
        for ip in found_ips:
            evidence[ip].add(source_id)
        statuses[source] = {
            "status": status,
            "names": str(len(found_names)),
            "ips": str(len(found_ips)),
        }
    return names, evidence, name_evidence, statuses


def confidence_for(sources: set[str], has_current_dns: bool, is_cloudflare: bool,
                   direct_target: bool = False) -> tuple[int, str]:
    """Transparent heuristic; this is not proof that an IP is an origin."""
    if is_cloudflare:
        return 0, "Cloudflare edge"
    if direct_target:
        return 100, "direct DNS"
    provider_count = len(sources - {"dns", "targetdns"})
    score = 25 + min(45, provider_count * 12)
    if has_current_dns:
        score += 20
    if sources & {"hackertarget", "alienvaultotx", "viewdns", "shodan", "censys"}:
        score += 10
    score = min(score, 90)
    if score < 45:
        label = "low"
    elif score < 65:
        label = "moderate"
    elif score < 80:
        label = "high"
    else:
        label = "strong"
    return score, label


def scan_domain(domain: str, cidrs: list[str], args: argparse.Namespace,
                progress: Callable[[str], None] | None = None) -> dict[str, Any]:
    def say(message: str) -> None:
        if progress is not None:
            progress(message)

    say(f"Assessing [bold cyan]{domain}[/bold cyan]")
    core._QUIET = True
    if args.no_verify_ssl:
        core.set_ssl_verify(False)
    if args.tor and not getattr(args, "tor_configured", False) and not core.configure_tor():
        raise RuntimeError("Tor setup failed. Check that the SOCKS5 service is running.")

    say("Phase 1/4 · Resolving target DNS (A/AAAA)")
    target_records = resolve_records(domain)
    target_ips = {row["ip"] for row in target_records}
    if not target_ips:
        raise RuntimeError(f"Could not resolve {domain} to a public A/AAAA address.")
    cloudflare_target_count = sum(1 for ip in target_ips if core.is_cf_ip(ip, cidrs))
    target_behind_cf = cloudflare_target_count == len(target_ips)
    cloudflare_status = (
        "yes" if cloudflare_target_count == len(target_ips)
        else "partial" if cloudflare_target_count else "no"
    )

    say("Phase 2/4 · Collecting passive sources (CT logs + passive DNS)")
    names, source_evidence, name_evidence, source_status = collect_sources(
        domain, args.censys_token, args.shodan_key, args.securitytrails_key
    )
    provider_names = set(names)
    names.add(domain)

    wildcard: dict[str, Any] = {"detected": False, "probe": None,
                                "addresses": [], "filtered_names": []}
    wordlist_names: set[str] = set()
    if args.resolve_subdomains:
        # Raises ValueError with a clear message for a missing/empty file;
        # it must never silently continue with an empty wordlist.
        words = core.load_wordlist(args.wordlist)
        if len(words) > MAX_WORDLIST_ENTRIES:
            words = words[:MAX_WORDLIST_ENTRIES]
        for word in words:
            label = core.strip_wildcard(str(word))
            if label and re.fullmatch(r"[a-zA-Z0-9_-]{1,63}", label):
                wordlist_names.add(f"{label.lower()}.{domain}")
        say("Phase 2b/4 · Checking for wildcard DNS before wordlist expansion")
        wildcard.update(detect_wildcard_dns(domain))
        names.update(wordlist_names)

    scoped_names = sorted(name for name in names if core.is_subdomain_of(name, domain))
    say(f"Phase 3/4 · Resolving {len(scoped_names)} discovered name(s)")
    dns_records = resolve_hosts(scoped_names, args.workers)
    if wildcard["detected"]:
        wildcard_ips = set(wildcard["addresses"])
        wordlist_only = wordlist_names - provider_names - {domain}
        kept_records = []
        filtered: set[str] = set()
        for row in dns_records:
            if row["host"] in wordlist_only and row["ip"] in wildcard_ips:
                filtered.add(row["host"])
                continue
            kept_records.append(row)
        dns_records = kept_records
        # A wordlist-only name whose every answer was a wildcard answer is a
        # false positive, not a discovered subdomain.
        remaining_hosts = {row["host"] for row in dns_records}
        false_positives = sorted(filtered - remaining_hosts)
        wildcard["filtered_names"] = false_positives
        scoped_names = [name for name in scoped_names
                        if name not in false_positives]
    for row in target_records:
        source_evidence.setdefault(row["ip"], set()).add("targetdns")
    dns_by_ip: dict[str, set[str]] = defaultdict(set)
    for row in dns_records:
        discovered_by = sorted(name_evidence.get(row["host"], set()))
        row["discovery_sources"] = discovered_by
        source_evidence.setdefault(row["ip"], set()).add("dns")
        source_evidence[row["ip"]].update(discovered_by)
        dns_by_ip[row["ip"]].add(row["host"])

    say("Phase 4/4 · Classifying IPs and scoring confidence")
    all_ips = set(source_evidence)
    all_ips.update(target_ips)
    candidates: list[dict[str, Any]] = []
    for ip in sorted(all_ips, key=lambda item: (ipaddress.ip_address(item).version, item)):
        cf_ip = core.is_cf_ip(ip, cidrs)
        has_dns = bool(dns_by_ip.get(ip))
        direct = ip in target_ips and not cf_ip
        score, label = confidence_for(source_evidence[ip], has_dns, cf_ip, direct)
        if cf_ip:
            classification = "cloudflare_edge"
        elif direct:
            classification = "current_target_address"
        else:
            classification = "potential_origin_candidate"
        try:
            version = ipaddress.ip_address(ip).version
        except ValueError:
            version = 0
        asn = "not requested"
        if args.asn and version == 4 and sum(1 for row in candidates if row["asn"] != "not requested") < 25:
            try:
                asn = core.asn_lookup(ip)
            except Exception:
                asn = "unknown"
        candidates.append({
            "ip": ip,
            "ip_version": version,
            "classification": classification,
            "confidence_score": score,
            "confidence_label": label,
            "cloudflare_range": cf_ip,
            "asn": asn,
            "sources": sorted(source_evidence[ip]),
            "current_dns_names": sorted(dns_by_ip.get(ip, set())),
            "is_current_target_address": ip in target_ips,
        })

    potential_origins = [row for row in candidates
                         if row["classification"] in {
                             "potential_origin_candidate", "current_target_address"
                         }]

    return {
        "tool": "FlareTracer",
        "version": VERSION,
        "generated_at": utc_now(),
        "target": domain,
        "target_addresses": sorted(target_ips),
        "behind_cloudflare": target_behind_cf,
        "cloudflare_status": cloudflare_status,
        "scope_confirmation": "operator_confirmed",
        "methodology": "passive public sources plus DNS resolution; no port scanning or exploitation",
        "source_status": source_status,
        "wildcard_dns": wildcard,
        "certificate_and_passive_names": scoped_names,
        "discovered_name_evidence": [
            {"name": name, "sources": sorted(name_evidence.get(name, set()))}
            for name in scoped_names
        ],
        "resolved_subdomains": dns_records,
        "candidates": candidates,
        "potential_origins": potential_origins,
        "limitations": [
            "An IP outside Cloudflare ranges is only a candidate, not proof of origin.",
            "Historical passive DNS can be stale or shared by unrelated virtual hosts.",
            "Confidence is a transparent heuristic based on source agreement and current DNS evidence.",
            "Only assess domains that you own or are explicitly authorized to test.",
        ],
    }


def render_html(report: dict[str, Any]) -> str:
    esc = html.escape
    rows = []
    for item in report["candidates"]:
        rows.append(
            "<tr>"
            f"<td>{esc(item['ip'])}</td>"
            f"<td>IPv{item['ip_version']}</td>"
            f"<td>{esc(item['classification'])}</td>"
            f"<td>{item['confidence_score']}% ({esc(item['confidence_label'])})</td>"
            f"<td>{esc(item['asn'])}</td>"
            f"<td>{esc(', '.join(item['sources']))}</td>"
            "</tr>"
        )
    source_rows = "".join(
        f"<tr><td>{esc(name)}</td><td>{esc(data['status'])}</td>"
        f"<td>{esc(data['names'])}</td><td>{esc(data['ips'])}</td></tr>"
        for name, data in sorted(report["source_status"].items())
    )
    candidate_rows = "".join(rows) or '<tr><td colspan="6">No candidates found</td></tr>'
    cf_text = report.get("cloudflare_status", "yes" if report["behind_cloudflare"] else "no").title()
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>FlareTracer report - {esc(report['target'])}</title>
<style>
:root{{color-scheme:dark}}body{{margin:0;background:#0b1220;color:#e5edf7;font:15px/1.55 Segoe UI,Arial,sans-serif}}
main{{max-width:1100px;margin:36px auto;padding:0 20px}}h1{{margin-bottom:4px}}.muted{{color:#91a4bd}}
.card{{background:#121d30;border:1px solid #26364e;border-radius:12px;padding:18px;margin:18px 0}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}}
.metric{{background:#0d1728;padding:12px;border-radius:8px}}.metric strong{{display:block;font-size:22px}}
table{{width:100%;border-collapse:collapse;display:block;overflow-x:auto}}th,td{{padding:10px 12px;border-bottom:1px solid #26364e;text-align:left;white-space:nowrap}}
th{{color:#8fc5ff}}.notice{{border-left:4px solid #d8a34a;padding:10px 14px;background:#241f16}}
footer{{margin:26px 0;color:#91a4bd;font-size:13px}}
</style></head><body><main>
<h1>FlareTracer <span class="muted">v{VERSION}</span></h1>
<div class="muted">Authorized exposure assessment • {esc(report['generated_at'])}</div>
<section class="card grid">
<div class="metric"><span class="muted">Target</span><strong>{esc(report['target'])}</strong></div>
<div class="metric"><span class="muted">Behind Cloudflare</span><strong>{cf_text}</strong></div>
<div class="metric"><span class="muted">Target addresses</span><strong>{len(report['target_addresses'])}</strong></div>
<div class="metric"><span class="muted">Origin candidates</span><strong>{len(report['potential_origins'])}</strong></div>
</section>
<div class="notice">A non-Cloudflare IP is not automatically the origin. Validate findings only within your written authorization and account for shared hosting and stale DNS history.</div>
<section class="card"><h2>IP evidence</h2><table><thead><tr><th>IP</th><th>Version</th><th>Classification</th><th>Confidence</th><th>ASN</th><th>Evidence sources</th></tr></thead><tbody>{candidate_rows}</tbody></table></section>
<section class="card"><h2>Source status</h2><table><thead><tr><th>Source</th><th>Status</th><th>Names</th><th>IPs</th></tr></thead><tbody>{source_rows}</tbody></table></section>
<section class="card"><h2>Resolved DNS names</h2><p>{len(report['resolved_subdomains'])} public DNS records found.</p><ul>{''.join(f'<li>{esc(r["host"])} → {esc(r["ip"])} ({esc(r["record_type"])})</li>' for r in report['resolved_subdomains'][:200])}</ul></section>
<footer>Method: {esc(report['methodology'])}. Confidence is heuristic and does not prove origin ownership.</footer>
</main></body></html>"""



def render_pdf(reports: list[dict[str, Any]], failures: list[dict[str, str]]) -> bytes:
    """Build a self-contained PDF report. Requires ReportLab."""
    try:
        from xml.sax.saxutils import escape as xml_escape
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_LEFT
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
        )
    except ImportError as exc:
        raise RuntimeError("PDF export requires ReportLab. Install it with: pip install reportlab") from exc

    buffer = io.BytesIO()
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="FTSmall", parent=styles["BodyText"], fontName="Helvetica",
        fontSize=7.5, leading=9, alignment=TA_LEFT,
    ))
    styles.add(ParagraphStyle(
        name="FTHeader", parent=styles["BodyText"], fontName="Helvetica-Bold",
        fontSize=7.5, leading=9, textColor=colors.white,
    ))
    story: list[Any] = [
        Paragraph("FlareTracer - Assessment Report", styles["Title"]),
        Paragraph("Authorized security assessment only", styles["Italic"]),
        Spacer(1, 6 * mm),
    ]

    def table_for(headers: list[str], rows: list[list[Any]], widths: list[float]) -> Table:
        data = [[Paragraph(xml_escape(str(value)), styles["FTHeader"]) for value in headers]]
        for row in rows:
            data.append([
                value if isinstance(value, Paragraph)
                else Paragraph(xml_escape(str(value)), styles["FTSmall"])
                for value in row
            ])
        table = Table(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#203a5b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#b9c5d3")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        return table

    for index, report in enumerate(reports):
        story.append(Paragraph(f"Target: {xml_escape(report['target'])}", styles["Heading1"]))
        story.append(Paragraph(
            f"Generated: {xml_escape(report['generated_at'])} | "
            f"Cloudflare status: {report.get('cloudflare_status', 'yes' if report['behind_cloudflare'] else 'no')} | "
            f"Target IPs: {xml_escape(', '.join(report['target_addresses']))}",
            styles["BodyText"],
        ))
        story.append(Spacer(1, 4 * mm))
        candidate_rows = [[
            item["ip"], item["classification"],
            f"{item['confidence_score']}% ({item['confidence_label']})",
            item["asn"], ", ".join(item["sources"]),
            ", ".join(item["current_dns_names"]),
        ] for item in report["candidates"]]
        if not candidate_rows:
            candidate_rows = [["-", "No candidates", "-", "-", "-", "-"]]
        story.append(Paragraph("IP evidence and confidence", styles["Heading2"]))
        story.append(table_for(
            ["IP", "Classification", "Confidence", "ASN", "Sources", "Current DNS names"],
            candidate_rows,
            [85, 125, 85, 90, 145, 160],
        ))
        story.append(Spacer(1, 5 * mm))
        source_rows = [[
            name, details["status"], details["names"], details["ips"]
        ] for name, details in sorted(report["source_status"].items())]
        story.append(Paragraph("Source status", styles["Heading2"]))
        story.append(table_for(
            ["Source", "Status", "Names", "IPs"],
            source_rows or [["-", "No source data", "0", "0"]],
            [165, 300, 70, 70],
        ))
        story.append(Spacer(1, 4 * mm))
        story.append(Paragraph(
            "Limitations: Candidate IPs are not proof of origin. Historical DNS may be "
            "stale and shared hosting may expose unrelated virtual hosts. Confidence is "
            "a heuristic, not a probability or guarantee. Only assess authorized domains.",
            styles["BodyText"],
        ))
        if index < len(reports) - 1:
            story.append(PageBreak())

    if failures:
        story.append(Spacer(1, 5 * mm))
        story.append(Paragraph("Target errors", styles["Heading2"]))
        error_rows = [[item["target"], item["error"]] for item in failures]
        story.append(table_for(["Target", "Error"], error_rows, [170, 600]))

    def add_page_number(canvas: Any, document: Any) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#52657a"))
        canvas.drawRightString(landscape(A4)[0] - 15 * mm, 9 * mm,
                               f"FlareTracer v{VERSION} | Page {document.page}")
        canvas.restoreState()

    document = SimpleDocTemplate(
        buffer, pagesize=landscape(A4), rightMargin=15 * mm,
        leftMargin=15 * mm, topMargin=15 * mm, bottomMargin=16 * mm,
        title="FlareTracer assessment report",
        author="FlareTracer",
    )
    document.build(story, onFirstPage=add_page_number, onLaterPages=add_page_number)
    return buffer.getvalue()


def render_text(reports: list[dict[str, Any]], failures: list[dict[str, str]]) -> str:
    lines = [f"FlareTracer v{VERSION} | authorized assessment only"]
    for report in reports:
        lines.extend([
            "",
            f"Target: {report['target']}",
            f"Cloudflare status: {report.get('cloudflare_status', 'yes' if report['behind_cloudflare'] else 'no')}",
            f"Target addresses: {', '.join(report['target_addresses'])}",
            f"Potential origin candidates: {len(report['potential_origins'])}",
            "IP evidence:",
        ])
        if not report["candidates"]:
            lines.append("  No candidate addresses found.")
        for item in report["candidates"]:
            lines.append(
                f"  {item['ip']:<39} {item['classification']:<30} "
                f"{item['confidence_score']:>3}% {item['confidence_label']} "
                f"[{', '.join(item['sources'])}]"
            )
    for failure in failures:
        lines.extend(["", f"ERROR {failure['target']}: {failure['error']}"])
    return "\n".join(lines) + "\n"


def _csv_safe(value: Any) -> Any:
    """Neutralize spreadsheet formula injection in untrusted text cells."""
    if isinstance(value, str) and value.lstrip()[:1] in {"=", "+", "-", "@", "|", "%"}:
        return "'" + value
    return value


def render_csv(reports: list[dict[str, Any]]) -> str:
    stream = io.StringIO()
    fields = ["target", "ip", "ip_version", "classification", "confidence_score",
              "confidence_label", "cloudflare_range", "asn", "sources", "current_dns_names"]
    writer = csv.DictWriter(stream, fieldnames=fields)
    writer.writeheader()
    for report in reports:
        for item in report["candidates"]:
            row = {
                "target": report["target"],
                **{key: (", ".join(str(part) for part in item[key])
                         if isinstance(item[key], list) else item[key])
                   for key in fields if key in item},
            }
            writer.writerow({key: _csv_safe(value) for key, value in row.items()})
    return stream.getvalue()


def write_output(path: str, content: str | bytes) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination = destination.resolve()
    if isinstance(content, bytes):
        with tempfile.NamedTemporaryFile("wb", dir=str(destination.parent), delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
    else:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="",
                                         dir=str(destination.parent), delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
    temporary.replace(destination)


def _git(repo_dir: Path, *args: str, runner=subprocess.run):
    return runner(["git", "-C", str(repo_dir), *args],
                  capture_output=True, text=True, timeout=120)


def _version_tuple(value: str) -> tuple[int, ...]:
    """Parse a release tag/version into a comparable numeric tuple."""
    numbers = re.findall(r"\d+", str(value).lstrip("vV"))
    return tuple(int(number) for number in numbers[:3]) or (0,)


def fetch_latest_release(fetcher=None) -> dict:
    """Return the latest published FlareTracer release (mockable)."""
    if fetcher is not None:
        return fetcher()
    request = urllib.request.Request(
        f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest",
        headers={"Accept": "application/vnd.github+json",
                 "User-Agent": f"FlareTracer/{VERSION}"})
    with urllib.request.urlopen(request, timeout=15) as response:
        return json.loads(response.read().decode("utf-8"))


def _installed_version(repo_dir: Path) -> str:
    """Read the version from a checkout after an update, if present."""
    version_file = repo_dir / "_version.py"
    try:
        match = re.search(r'__version__\s*=\s*["\']([^"\']+)["\']',
                          version_file.read_text(encoding="utf-8"))
    except OSError:
        match = None
    return match.group(1) if match else VERSION


def run_update(repo_dir: Path | None = None, runner=subprocess.run,
               fetcher=None, out=print) -> int:
    """Update FlareTracer from its GitHub releases.

    A clean official git clone is fast-forwarded only. A non-git copy is
    pointed at the latest release. The tool never downgrades and never
    overwrites tracked local changes.
    """
    repo_dir = Path(repo_dir) if repo_dir else Path(__file__).resolve().parent
    out(f"FlareTracer v{VERSION} - checking GitHub releases for updates...")
    try:
        latest = fetch_latest_release(fetcher)
    except Exception:
        out("[!] Could not reach GitHub to check the latest release.")
        out(f"    Download the newest version from {GITHUB_URL}/releases")
        return 1
    latest_tag = str(latest.get("tag_name") or "").strip()
    latest_version = latest_tag.lstrip("vV")
    release_url = str(latest.get("html_url") or f"{GITHUB_URL}/releases")
    if not latest_version:
        out("[!] GitHub did not return a valid latest release.")
        out(f"    See {GITHUB_URL}/releases")
        return 1
    if _version_tuple(latest_version) <= _version_tuple(VERSION):
        out(f"[+] FlareTracer v{VERSION} is already the latest release "
            f"(latest published: v{latest_version}).")
        return 0
    out(f"[+] Update available: v{VERSION} -> v{latest_version}")
    if not (repo_dir / ".git").exists():
        out("    This copy was not installed with git, so it cannot auto-update.")
        out(f"    Download FlareTracer v{latest_version} from {release_url}")
        zip_url = str(latest.get("zipball_url") or "")
        if zip_url:
            out(f"    Direct ZIP: {zip_url}")
        out("    Tip: next time use 'git clone' and updates are one command:")
        out("         python flaretracer.py --update")
        return 0
    try:
        remote = _git(repo_dir, "remote", "get-url", "origin", runner=runner)
        status = _git(repo_dir, "status", "--porcelain", runner=runner)
    except (OSError, subprocess.SubprocessError) as exc:
        out(f"[!] Could not run git: {exc}")
        out(f"    Download FlareTracer v{latest_version} from {release_url}")
        return 1
    remote_url = remote.stdout.strip().lower().removesuffix(".git")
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
        out(f"    Download FlareTracer v{latest_version} from {release_url}")
        return 1
    tracked_changes = [
        line for line in status.stdout.splitlines()
        if line.strip() and not line.startswith("??")
    ]
    if tracked_changes:
        out("[!] You have local changes in this folder, so I will not update")
        out("    automatically - your changes will not be overwritten.")
        out("    Commit or stash them first, then run --update again,")
        out(f"    or download v{latest_version} from {release_url}")
        return 1
    out("[+] Clean git clone found. Pulling the latest release...")
    try:
        pull = _git(repo_dir, "pull", "--ff-only", runner=runner)
    except (OSError, subprocess.SubprocessError) as exc:
        out(f"[!] Update failed: {exc}")
        return 1
    if pull.stdout.strip():
        out(pull.stdout.strip())
    if pull.returncode != 0:
        out("[!] Update failed. Your files were not changed.")
        if pull.stderr.strip():
            out("    " + pull.stderr.strip().splitlines()[-1])
        out(f"    You can also download v{latest_version} from {release_url}")
        return 1
    after = _installed_version(repo_dir)
    out(f"[+] Updated FlareTracer v{VERSION} -> v{after}.")
    if _version_tuple(after) < _version_tuple(latest_version):
        out(f"[!] The checkout is still older than the latest release "
            f"v{latest_version}; see {release_url}")
        return 1
    out("[+] If requirements changed, run: pip install -r requirements.txt")
    return 0



def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="flaretracer",
        description="FlareTracer - passive-first, authorized origin exposure assessment.",
        epilog=("Optional API keys are read from environment variables only: "
                "CENSYS_TOKEN, SHODAN_KEY, SECURITYTRAILS_KEY. "
                "Exit codes: 0 = candidate found, 1 = no candidate, "
                "2 = usage error or every target failed."),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    parser.add_argument("--update", action="store_true",
                        help="Update FlareTracer to the latest version and exit.")
    parser.add_argument("-t", "--target", action="append", required=True,
                        help="Authorized domain. Repeat -t to assess multiple domains.")
    parser.add_argument("--confirm-scope", action="store_true", required=True,
                        help="Required: confirm written authorization for every target.")
    parser.add_argument("--scope-file", help="Optional allowlist file, one authorized root domain per line.")
    parser.add_argument("--resolve-subdomains", action="store_true",
                        help="Also resolve names from a wordlist using DNS only; no HTTP probing.")
    parser.add_argument("--wordlist", help="Custom subdomain wordlist (requires --resolve-subdomains).")
    parser.add_argument("--workers", type=int, default=DEFAULT_WORKERS,
                        help=f"Concurrent DNS lookups (1-{MAX_WORKERS}, default {DEFAULT_WORKERS}).")
    parser.add_argument("--output", choices=("text", "json", "html", "csv", "pdf"), default="text")
    parser.add_argument("--output-file", help="Save the selected report format to this path.")
    parser.add_argument("--no-asn", dest="asn", action="store_false",
                        help="Skip optional IPv4 ASN enrichment.")
    parser.add_argument("--refresh-cf-ranges", action="store_true",
                        help="Force a fresh download of Cloudflare IP ranges "
                             "(the cache normally refreshes after 7 days).")
    # API keys are environment-only: command-line values leak into shell
    # history and process listings, so there are deliberately no key flags.
    parser.set_defaults(
        asn=True,
        censys_token=os.environ.get("CENSYS_TOKEN"),
        shodan_key=os.environ.get("SHODAN_KEY"),
        securitytrails_key=os.environ.get("SECURITYTRAILS_KEY"),
    )
    parser.add_argument("--tor", action="store_true",
                        help="Route web requests (including Cloudflare range "
                             "downloads) through a local Tor SOCKS5 proxy. "
                             "DNS lookups still use your normal resolver.")
    parser.add_argument("--no-verify-ssl", action="store_true",
                        help="Disable TLS verification (not recommended).")
    parser.add_argument("--debug", action="store_true")
    parser.add_argument("--quiet", action="store_true",
                        help="Plain output only: no banner, phases or colours.")
    parser.add_argument("--no-color", action="store_true",
                        help="Disable colours (banner and tables stay plain).")
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv in (["update"], ["--update"]):
        return run_update()
    parser = build_parser()
    if "update" in argv or "--update" in argv:
        parser.error("--update must be used on its own: "
                     "python flaretracer.py --update")
    args = parser.parse_args(argv)
    if core is None or dns is None:
        print("[!] Missing dependencies. Install them with: "
              "pip install -r requirements.txt", file=sys.stderr)
        print("    (--help, --version and --update work without them.)",
              file=sys.stderr)
        return 2
    if not 1 <= args.workers <= MAX_WORKERS:
        parser.error(f"--workers must be between 1 and {MAX_WORKERS}.")
    if len(args.target) > MAX_TARGETS:
        parser.error(f"At most {MAX_TARGETS} targets may be assessed in one run.")
    if args.wordlist and not args.resolve_subdomains:
        parser.error("--wordlist requires --resolve-subdomains.")
    if args.resolve_subdomains and core is not None:
        try:
            core.load_wordlist(args.wordlist)
        except ValueError as exc:
            parser.error(str(exc))
    if args.output == "html" and len(args.target) != 1:
        parser.error("HTML output currently supports one target per report.")
    if args.output == "pdf" and not args.output_file:
        parser.error("PDF output requires --output-file.")
    try:
        allowed = load_scope_file(args.scope_file)
        targets = [normalize_domain(item) for item in args.target]
        if len(set(targets)) != len(targets):
            parser.error("Duplicate targets were provided.")
        for target in targets:
            enforce_scope(target, allowed)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    core._DEBUG = args.debug
    core._QUIET = True
    if args.no_verify_ssl:
        core.set_ssl_verify(False)
    args.tor_configured = False
    if args.tor:
        # Configure Tor before any Cloudflare-range download so that web
        # traffic really goes through Tor. DNS still uses the local resolver.
        if not core.configure_tor():
            print("[!] Tor setup failed. Check that the SOCKS5 service is running.",
                  file=sys.stderr)
            return 2
        args.tor_configured = True
    # Decorative output must never pollute machine-readable stdout.
    machine_stdout = args.output != "text" and not args.output_file
    console = None if machine_stdout else make_console(args)
    if console is not None:
        print_banner(console)
    elif not machine_stdout and not args.quiet:
        print(f"FlareTracer v{VERSION} | authorized assessment only")
    cidrs = core.load_cf_ranges(force_update=args.refresh_cf_ranges)
    if not cidrs:
        print("[!] Cloudflare CIDR ranges unavailable; cannot classify edge addresses.", file=sys.stderr)
        return 2

    reports: list[dict[str, Any]] = []
    failures: list[dict[str, str]] = []
    for target in targets:
        try:
            reports.append(scan_domain(
                target, cidrs, args,
                progress=(lambda m: phase(console, m)) if console else None))
        except Exception as exc:
            failures.append({"target": target, "error": f"{type(exc).__name__}: {exc}"})
            print(f"[!] {target}: {type(exc).__name__}: {exc}", file=sys.stderr)

    if args.output == "json":
        rendered = json.dumps({"reports": reports, "failures": failures}, indent=2, sort_keys=True)
    elif args.output == "html":
        if reports:
            rendered = render_html(reports[0])
        else:
            details = "".join(
                f"<li>{html.escape(item['target'])}: {html.escape(item['error'])}</li>"
                for item in failures
            )
            rendered = (
                "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">"
                "<title>FlareTracer report unavailable</title>"
                "<body><h1>No report generated</h1><ul>" + details + "</ul></body></html>"
            )
    elif args.output == "csv":
        rendered = render_csv(reports)
    elif args.output == "pdf":
        rendered = render_pdf(reports, failures)
    else:
        rendered = render_text(reports, failures)

    if args.output_file:
        write_output(args.output_file, rendered)
        if console is not None and args.output == "text":
            render_rich(reports, failures, console)
        saved = f"Saved {args.output.upper()} report to {Path(args.output_file).resolve()}"
        if console is not None:
            console.print(f"[bold green][+][/bold green] {saved}")
        elif not args.quiet:
            print(f"\n[+] {saved}")
    elif args.output == "text" and console is not None:
        render_rich(reports, failures, console)
    elif rendered:
        print(rendered, end="" if rendered.endswith("\n") else "\n")
    return 2 if failures and not reports else (1 if not any(r["potential_origins"] for r in reports) else 0)


if __name__ == "__main__":
    raise SystemExit(main())
