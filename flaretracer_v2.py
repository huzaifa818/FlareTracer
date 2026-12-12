#!/usr/bin/env python3
"""
FlareTracer v2 - evidence-based Cloudflare origin exposure assessment.

Passive-first and intended only for domains the operator owns or is
explicitly authorized to assess. No port scanning, exploitation, or WAF bypass.
The original v3 engine remains available in flaretracer.py.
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
import sys
import tempfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable

os.environ.setdefault("CLOUDFAIL_CACHE", str(Path.home() / ".cache" / "flaretracer"))

import dns.exception
import dns.resolver

import flaretracer as legacy

VERSION = "2.0.0"
MAX_TARGETS = 25
MAX_WORDLIST_ENTRIES = 1500
DEFAULT_WORKERS = 8
MAX_WORKERS = 30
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
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return address.is_global and not (
        address.is_private or address.is_loopback or address.is_link_local
        or address.is_multicast or address.is_reserved or address.is_unspecified
    )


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
    if allowed and not any(legacy.is_subdomain_of(target, root) for root in allowed):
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


def _provider_result(name: str, fn: Callable[[], Any], domain: str) -> tuple[str, list[str], list[str], str]:
    try:
        result = fn()
        if isinstance(result, tuple) and len(result) == 2:
            names, ips = result
        elif name in {"AlienVault OTX", "ViewDNS", "Censys", "Shodan"}:
            names, ips = [], result
        else:
            names, ips = result, []
        clean_names = legacy.clean_names([str(x) for x in (names or [])], domain)
        clean_ips = [str(x) for x in (ips or []) if is_public_ip(str(x))]
        status = "results" if clean_names or clean_ips else "no results"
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
        ("crt.sh", lambda: legacy.src_crtsh(domain)),
        ("CertSpotter", lambda: legacy.src_certspotter(domain)),
        ("AnubisDB", lambda: legacy.src_anubisdb(domain)),
        ("RapidDNS", lambda: legacy.src_rapiddns(domain)),
        ("HackerTarget", lambda: legacy.src_hackertarget(domain)),
        ("AlienVault OTX", lambda: legacy.src_alienvault(domain)),
        ("ViewDNS", lambda: legacy.src_viewdns(domain)),
    ]
    if censys:
        tasks.append(("Censys", lambda: legacy.src_censys(domain, censys)))
    else:
        statuses["Censys"] = {"status": "not configured", "names": "0", "ips": "0"}
    if shodan:
        tasks.append(("Shodan", lambda: legacy.src_shodan(domain, shodan)))
    else:
        statuses["Shodan"] = {"status": "not configured", "names": "0", "ips": "0"}
    if securitytrails:
        tasks.append(("SecurityTrails", lambda: legacy.src_securitytrails(domain, securitytrails)))
    else:
        statuses["SecurityTrails"] = {"status": "not configured", "names": "0", "ips": "0"}

    for name, fn in tasks:
        source, found_names, found_ips, status = _provider_result(name, fn, domain)
        source_id = source.lower().replace(" ", "").replace(".", "")
        names.update(found_names)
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


def scan_domain(domain: str, cidrs: list[str], args: argparse.Namespace) -> dict[str, Any]:
    print(f"\n[+] Assessing {domain}")
    legacy._QUIET = True
    if args.no_verify_ssl:
        legacy.set_ssl_verify(False)
    if args.tor and not legacy.configure_tor():
        raise RuntimeError("Tor setup failed. Check that the SOCKS5 service is running.")

    target_records = resolve_records(domain)
    target_ips = {row["ip"] for row in target_records}
    if not target_ips:
        raise RuntimeError(f"Could not resolve {domain} to a public A/AAAA address.")
    target_behind_cf = all(legacy.is_cf_ip(ip, cidrs) for ip in target_ips)

    names, source_evidence, name_evidence, source_status = collect_sources(
        domain, args.censys_token, args.shodan_key, args.securitytrails_key
    )
    names.add(domain)

    if args.resolve_subdomains:
        words = legacy.load_wordlist(args.wordlist)
        if len(words) > MAX_WORDLIST_ENTRIES:
            words = words[:MAX_WORDLIST_ENTRIES]
        for word in words:
            label = legacy.strip_wildcard(str(word))
            if label and re.fullmatch(r"[a-zA-Z0-9_-]{1,63}", label):
                names.add(f"{label.lower()}.{domain}")

    scoped_names = sorted(name for name in names if legacy.is_subdomain_of(name, domain))
    dns_records = resolve_hosts(scoped_names, args.workers)
    for row in target_records:
        source_evidence.setdefault(row["ip"], set()).add("targetdns")
    dns_by_ip: dict[str, set[str]] = defaultdict(set)
    for row in dns_records:
        discovered_by = sorted(name_evidence.get(row["host"], set()))
        row["discovery_sources"] = discovered_by
        source_evidence.setdefault(row["ip"], set()).add("dns")
        source_evidence[row["ip"]].update(discovered_by)
        dns_by_ip[row["ip"]].add(row["host"])

    all_ips = set(source_evidence)
    all_ips.update(target_ips)
    candidates: list[dict[str, Any]] = []
    for ip in sorted(all_ips, key=lambda item: (ipaddress.ip_address(item).version, item)):
        cf_ip = legacy.is_cf_ip(ip, cidrs)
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
                asn = legacy.asn_lookup(ip)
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
        "scope_confirmation": "operator_confirmed",
        "methodology": "passive public sources plus DNS resolution; no port scanning or exploitation",
        "source_status": source_status,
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
    cf_text = "Yes" if report["behind_cloudflare"] else "No"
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
        Paragraph("FlareTracer v2.0 - Assessment Report", styles["Title"]),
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
            f"Behind Cloudflare: {report['behind_cloudflare']} | "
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
        title="FlareTracer v2 assessment report",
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
            f"Behind Cloudflare: {report['behind_cloudflare']}",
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


def render_csv(reports: list[dict[str, Any]]) -> str:
    stream = io.StringIO()
    fields = ["target", "ip", "ip_version", "classification", "confidence_score",
              "confidence_label", "cloudflare_range", "asn", "sources", "current_dns_names"]
    writer = csv.DictWriter(stream, fieldnames=fields)
    writer.writeheader()
    for report in reports:
        for item in report["candidates"]:
            writer.writerow({
                "target": report["target"],
                **{key: (", ".join(item[key]) if isinstance(item[key], list) else item[key])
                   for key in fields if key in item},
            })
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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="flaretracer-v2",
        description="FlareTracer v2 - passive-first, authorized origin exposure assessment."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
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
    parser.add_argument("--output-file", help="Output path. For HTML use .html; for JSON use .json.")
    parser.add_argument("--no-asn", dest="asn", action="store_false",
                        help="Skip optional IPv4 ASN enrichment.")
    parser.set_defaults(asn=True)
    parser.add_argument("--censys-token", default=os.environ.get("CENSYS_TOKEN"))
    parser.add_argument("--shodan-key", default=os.environ.get("SHODAN_KEY"))
    parser.add_argument("--securitytrails-key", default=os.environ.get("SECURITYTRAILS_KEY"))
    parser.add_argument("--tor", action="store_true", help="Use a local Tor SOCKS5 proxy for public-source requests.")
    parser.add_argument("--no-verify-ssl", action="store_true",
                        help="Disable TLS verification (not recommended).")
    parser.add_argument("--debug", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not 1 <= args.workers <= MAX_WORKERS:
        parser.error(f"--workers must be between 1 and {MAX_WORKERS}.")
    if len(args.target) > MAX_TARGETS:
        parser.error(f"At most {MAX_TARGETS} targets may be assessed in one run.")
    if args.wordlist and not args.resolve_subdomains:
        parser.error("--wordlist requires --resolve-subdomains.")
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

    legacy._DEBUG = args.debug
    legacy._QUIET = True
    print(f"FlareTracer v{VERSION} | authorized assessment only")
    cidrs = legacy.load_cf_ranges()
    if not cidrs:
        print("[!] Cloudflare CIDR ranges unavailable; cannot classify edge addresses.", file=sys.stderr)
        return 2

    reports: list[dict[str, Any]] = []
    failures: list[dict[str, str]] = []
    for target in targets:
        try:
            reports.append(scan_domain(target, cidrs, args))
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
        print(f"\n[+] Saved {args.output.upper()} report to {Path(args.output_file).resolve()}")
    elif rendered:
        print(rendered, end="" if rendered.endswith("\n") else "\n")
    return 2 if failures and not reports else (1 if not any(r["potential_origins"] for r in reports) else 0)


if __name__ == "__main__":
    raise SystemExit(main())
