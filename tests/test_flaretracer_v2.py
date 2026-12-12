"""Offline tests for the FlareTracer v2 layer."""
from __future__ import annotations

import csv
import io
from types import SimpleNamespace

import pytest

import flaretracer_v2 as v2


def test_normalize_domain_and_idna():
    assert v2.normalize_domain("Example.COM.") == "example.com"
    assert v2.normalize_domain("bücher.example") == "xn--bcher-kva.example"


@pytest.mark.parametrize("value", [
    "", "example", "https://example.com", "example.com/path",
    "127.0.0.1", "bad..example.com", "-bad.example.com",
    "example.com:443", "user@example.com",
])
def test_normalize_domain_rejects_invalid_targets(value):
    with pytest.raises(ValueError):
        v2.normalize_domain(value)


@pytest.mark.parametrize("value", [
    "8.8.8.8", "1.1.1.1", "2001:4860:4860::8888",
])
def test_is_public_ip_accepts_global_addresses(value):
    assert v2.is_public_ip(value)


@pytest.mark.parametrize("value", [
    "127.0.0.1", "10.0.0.1", "192.168.1.10", "169.254.1.1",
    "192.0.2.1", "198.51.100.2", "203.0.113.4", "::1",
    "fe80::1", "2001:db8::1", "not-an-ip",
])
def test_is_public_ip_rejects_non_global_addresses(value):
    assert not v2.is_public_ip(value)


def test_scope_file_and_subdomain_scope(tmp_path):
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("# approved domains\nexample.com\nexample.org\n", encoding="utf-8")
    allowed = v2.load_scope_file(str(scope_file))
    v2.enforce_scope("api.example.com", allowed)
    v2.enforce_scope("example.org", allowed)
    with pytest.raises(ValueError):
        v2.enforce_scope("example.net", allowed)


def test_empty_scope_file_rejected(tmp_path):
    scope_file = tmp_path / "empty.txt"
    scope_file.write_text("# no scope\n", encoding="utf-8")
    with pytest.raises(ValueError):
        v2.load_scope_file(str(scope_file))


def test_confidence_is_explainable_and_never_confuses_cf_edge():
    score, label = v2.confidence_for({"crtsh"}, False, False)
    assert 0 < score < 45
    assert label == "low"

    score, label = v2.confidence_for({"crtsh", "viewdns", "dns"}, True, False)
    assert score >= 65
    assert label in {"high", "strong"}

    assert v2.confidence_for({"dns"}, True, True, direct_target=True) == (0, "Cloudflare edge")
    assert v2.confidence_for({"targetdns"}, True, False, direct_target=True) == (100, "direct DNS")


def test_resolve_records_returns_a_and_aaaa(monkeypatch):
    class FakeAnswer(list):
        rrset = object()

    class FakeResolver:
        def __init__(self, configure=True):
            self.timeout = 0
            self.lifetime = 0

        def resolve(self, hostname, qtype, raise_on_no_answer=False):
            if qtype == "A":
                return FakeAnswer(["8.8.8.8", "1.1.1.1"])
            return FakeAnswer(["2001:4860:4860::8888"])

    monkeypatch.setattr(v2.dns.resolver, "Resolver", FakeResolver)
    rows = v2.resolve_records("example.com")
    assert {row["record_type"] for row in rows} == {"A", "AAAA"}
    assert {row["ip"] for row in rows} == {
        "8.8.8.8", "1.1.1.1", "2001:4860:4860::8888"
    }


def test_provider_result_filters_out_of_scope_names_and_private_ips(monkeypatch):
    monkeypatch.setattr(v2.legacy, "clean_names",
                        lambda raw, domain: [x.lower() for x in raw if x.lower().endswith("." + domain)])
    result = v2._provider_result(
        "test-source",
        lambda: (["api.example.com", "notexample.com"], ["8.8.8.8", "10.0.0.1"]),
        "example.com",
    )
    assert result[0] == "test-source"
    assert result[1] == ["api.example.com"]
    assert result[2] == ["8.8.8.8"]
    assert result[3] == "results"


def _sample_report():
    return {
        "tool": "FlareTracer",
        "version": "2.0.0",
        "generated_at": "2026-12-12T10:00:00+00:00",
        "target": "example.com",
        "target_addresses": ["104.16.1.1"],
        "behind_cloudflare": True,
        "scope_confirmation": "operator_confirmed",
        "methodology": "passive public sources plus DNS resolution",
        "source_status": {
            "crt.sh": {"status": "results", "names": "1", "ips": "0"}
        },
        "certificate_and_passive_names": ["example.com", "www.example.com"],
        "resolved_subdomains": [
            {"host": "www.example.com", "ip": "8.8.8.8", "record_type": "A"}
        ],
        "candidates": [{
            "ip": "8.8.8.8",
            "ip_version": 4,
            "classification": "potential_origin_candidate",
            "confidence_score": 57,
            "confidence_label": "moderate",
            "cloudflare_range": False,
            "asn": "<script>alert(1)</script>",
            "sources": ["crtsh", "dns"],
            "current_dns_names": ["www.example.com"],
            "is_current_target_address": False,
        }],
        "potential_origins": [],
        "limitations": ["Candidates are not proof of an origin."],
    }


def test_html_report_escapes_untrusted_fields():
    rendered = v2.render_html(_sample_report())
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered
    assert "<script>alert(1)</script>" not in rendered
    assert "FlareTracer report" in rendered


def test_csv_report_contains_candidate_rows():
    report = _sample_report()
    text = v2.render_csv([report])
    rows = list(csv.DictReader(io.StringIO(text)))
    assert len(rows) == 1
    assert rows[0]["target"] == "example.com"
    assert rows[0]["ip"] == "8.8.8.8"
    assert rows[0]["sources"] == "crtsh, dns"


def test_atomic_output_creates_parent_directory(tmp_path):
    destination = tmp_path / "nested" / "report.json"
    v2.write_output(str(destination), '{"ok": true}\n')
    assert destination.read_text(encoding="utf-8") == '{"ok": true}\n'


def test_cli_requires_scope_confirmation():
    parser = v2.build_parser()
    with pytest.raises(SystemExit) as exc:
        parser.parse_args(["-t", "example.com"])
    assert exc.value.code == 2


def test_cli_accepts_repeated_targets():
    args = v2.build_parser().parse_args([
        "-t", "example.com", "-t", "example.org", "--confirm-scope"
    ])
    assert args.target == ["example.com", "example.org"]


def test_collect_sources_tracks_name_and_ip_provenance(monkeypatch):
    monkeypatch.setattr(v2.legacy, "src_crtsh", lambda domain: ["www.example.com"])
    monkeypatch.setattr(v2.legacy, "src_certspotter", lambda domain: ["api.example.com"])
    monkeypatch.setattr(v2.legacy, "src_anubisdb", lambda domain: [])
    monkeypatch.setattr(v2.legacy, "src_rapiddns", lambda domain: [])
    monkeypatch.setattr(v2.legacy, "src_hackertarget",
                        lambda domain: (["mail.example.com"], ["8.8.8.8"]))
    monkeypatch.setattr(v2.legacy, "src_alienvault", lambda domain: ["1.1.1.1"])
    monkeypatch.setattr(v2.legacy, "src_viewdns", lambda domain: [])

    names, ip_evidence, name_evidence, statuses = v2.collect_sources(
        "example.com", None, None, None
    )
    assert names == {"www.example.com", "api.example.com", "mail.example.com"}
    assert name_evidence["www.example.com"] == {"crtsh"}
    assert name_evidence["api.example.com"] == {"certspotter"}
    assert name_evidence["mail.example.com"] == {"hackertarget"}
    assert ip_evidence["8.8.8.8"] == {"hackertarget"}
    assert ip_evidence["1.1.1.1"] == {"alienvaultotx"}
    assert statuses["Censys"]["status"] == "not configured"


def test_scan_domain_links_discovered_names_to_current_dns(monkeypatch):
    monkeypatch.setattr(v2, "resolve_records", lambda host: [
        {"host": host, "ip": "104.16.1.1", "record_type": "A"}
    ])
    monkeypatch.setattr(v2, "collect_sources", lambda *args: (
        {"www.example.com"}, {}, {"www.example.com": {"crtsh", "certspotter"}},
        {"crt.sh": {"status": "results", "names": "1", "ips": "0"}}
    ))
    monkeypatch.setattr(v2, "resolve_hosts", lambda hosts, workers: [
        {"host": "www.example.com", "ip": "8.8.8.8", "record_type": "A"}
    ])
    monkeypatch.setattr(v2.legacy, "is_cf_ip", lambda ip, cidrs: ip == "104.16.1.1")

    args = SimpleNamespace(
        no_verify_ssl=False, tor=False, censys_token=None, shodan_key=None,
        securitytrails_key=None, resolve_subdomains=False, wordlist=None,
        workers=2, asn=False,
    )
    report = v2.scan_domain("example.com", ["104.16.0.0/13"], args)
    candidate = next(item for item in report["candidates"] if item["ip"] == "8.8.8.8")
    assert candidate["sources"] == ["certspotter", "crtsh", "dns"]
    assert candidate["current_dns_names"] == ["www.example.com"]
    assert candidate["confidence_label"] == "high"
    assert report["behind_cloudflare"] is True


def test_pdf_report_generates_pdf_bytes():
    pdf = v2.render_pdf([_sample_report()], [])
    assert pdf.startswith(b"%PDF-")


def test_atomic_output_writes_binary_pdf(tmp_path):
    destination = tmp_path / "nested" / "report.pdf"
    payload = b"%PDF-1.4\nfake-pdf-payload"
    v2.write_output(str(destination), payload)
    assert destination.read_bytes() == payload
