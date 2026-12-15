"""Offline tests for the FlareTracer application."""
from __future__ import annotations

import csv
import io
from pathlib import Path
from types import SimpleNamespace

import pytest

import flaretracer as app


def test_normalize_domain_and_idna():
    assert app.normalize_domain("Example.COM.") == "example.com"
    assert app.normalize_domain("bücher.example") == "xn--bcher-kva.example"


@pytest.mark.parametrize("value", [
    "", "example", "https://example.com", "example.com/path",
    "127.0.0.1", "bad..example.com", "-bad.example.com",
    "example.com:443", "user@example.com",
])
def test_normalize_domain_rejects_invalid_targets(value):
    with pytest.raises(ValueError):
        app.normalize_domain(value)


@pytest.mark.parametrize("value", [
    "8.8.8.8", "1.1.1.1", "2001:4860:4860::8888",
])
def test_is_public_ip_accepts_global_addresses(value):
    assert app.is_public_ip(value)


@pytest.mark.parametrize("value", [
    "127.0.0.1", "10.0.0.1", "192.168.1.10", "169.254.1.1",
    "192.0.2.1", "198.51.100.2", "203.0.113.4", "::1",
    "fe80::1", "2001:db8::1", "not-an-ip",
])
def test_is_public_ip_rejects_non_global_addresses(value):
    assert not app.is_public_ip(value)


def test_scope_file_and_subdomain_scope(tmp_path):
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("# approved domains\nexample.com\nexample.org\n", encoding="utf-8")
    allowed = app.load_scope_file(str(scope_file))
    app.enforce_scope("api.example.com", allowed)
    app.enforce_scope("example.org", allowed)
    with pytest.raises(ValueError):
        app.enforce_scope("example.net", allowed)


def test_empty_scope_file_rejected(tmp_path):
    scope_file = tmp_path / "empty.txt"
    scope_file.write_text("# no scope\n", encoding="utf-8")
    with pytest.raises(ValueError):
        app.load_scope_file(str(scope_file))


def test_confidence_is_explainable_and_never_confuses_cf_edge():
    score, label = app.confidence_for({"crtsh"}, False, False)
    assert 0 < score < 45
    assert label == "low"

    score, label = app.confidence_for({"crtsh", "viewdns", "dns"}, True, False)
    assert score >= 65
    assert label in {"high", "strong"}

    assert app.confidence_for({"dns"}, True, True, direct_target=True) == (0, "Cloudflare edge")
    assert app.confidence_for({"targetdns"}, True, False, direct_target=True) == (100, "direct DNS")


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

    monkeypatch.setattr(app.dns.resolver, "Resolver", FakeResolver)
    rows = app.resolve_records("example.com")
    assert {row["record_type"] for row in rows} == {"A", "AAAA"}
    assert {row["ip"] for row in rows} == {
        "8.8.8.8", "1.1.1.1", "2001:4860:4860::8888"
    }


def test_provider_result_filters_out_of_scope_names_and_private_ips(monkeypatch):
    monkeypatch.setattr(app.core, "clean_names",
                        lambda raw, domain, limit=None: [x.lower() for x in raw if x.lower().endswith("." + domain)])
    result = app._provider_result(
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
        "version": "4.0.0",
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
    rendered = app.render_html(_sample_report())
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered
    assert "<script>alert(1)</script>" not in rendered
    assert "FlareTracer report" in rendered


def test_csv_report_contains_candidate_rows():
    report = _sample_report()
    text = app.render_csv([report])
    rows = list(csv.DictReader(io.StringIO(text)))
    assert len(rows) == 1
    assert rows[0]["target"] == "example.com"
    assert rows[0]["ip"] == "8.8.8.8"
    assert rows[0]["sources"] == "crtsh, dns"


def test_atomic_output_creates_parent_directory(tmp_path):
    destination = tmp_path / "nested" / "report.json"
    app.write_output(str(destination), '{"ok": true}\n')
    assert destination.read_text(encoding="utf-8") == '{"ok": true}\n'


def test_cli_requires_scope_confirmation():
    parser = app.build_parser()
    with pytest.raises(SystemExit) as exc:
        parser.parse_args(["-t", "example.com"])
    assert exc.value.code == 2


def test_cli_accepts_repeated_targets():
    args = app.build_parser().parse_args([
        "-t", "example.com", "-t", "example.org", "--confirm-scope"
    ])
    assert args.target == ["example.com", "example.org"]


def test_collect_sources_tracks_name_and_ip_provenance(monkeypatch):
    monkeypatch.setattr(app.core, "src_crtsh", lambda domain: ["www.example.com"])
    monkeypatch.setattr(app.core, "src_certspotter", lambda domain: ["api.example.com"])
    monkeypatch.setattr(app.core, "src_anubisdb", lambda domain: [])
    monkeypatch.setattr(app.core, "src_rapiddns", lambda domain: [])
    monkeypatch.setattr(app.core, "src_hackertarget",
                        lambda domain: (["mail.example.com"], ["8.8.8.8"]))
    monkeypatch.setattr(app.core, "src_alienvault", lambda domain: ["1.1.1.1"])
    monkeypatch.setattr(app.core, "src_viewdns", lambda domain: [])

    names, ip_evidence, name_evidence, statuses = app.collect_sources(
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
    monkeypatch.setattr(app, "resolve_records", lambda host: [
        {"host": host, "ip": "104.16.1.1", "record_type": "A"}
    ])
    monkeypatch.setattr(app, "collect_sources", lambda *args: (
        {"www.example.com"}, {}, {"www.example.com": {"crtsh", "certspotter"}},
        {"crt.sh": {"status": "results", "names": "1", "ips": "0"}}
    ))
    monkeypatch.setattr(app, "resolve_hosts", lambda hosts, workers: [
        {"host": "www.example.com", "ip": "8.8.8.8", "record_type": "A"}
    ])
    monkeypatch.setattr(app.core, "is_cf_ip", lambda ip, cidrs: ip == "104.16.1.1")

    args = SimpleNamespace(
        no_verify_ssl=False, tor=False, censys_token=None, shodan_key=None,
        securitytrails_key=None, resolve_subdomains=False, wordlist=None,
        workers=2, asn=False,
    )
    report = app.scan_domain("example.com", ["104.16.0.0/13"], args)
    candidate = next(item for item in report["candidates"] if item["ip"] == "8.8.8.8")
    assert candidate["sources"] == ["certspotter", "crtsh", "dns"]
    assert candidate["current_dns_names"] == ["www.example.com"]
    assert candidate["confidence_label"] == "high"
    assert report["behind_cloudflare"] is True


def test_pdf_report_generates_pdf_bytes():
    pdf = app.render_pdf([_sample_report()], [])
    assert pdf.startswith(b"%PDF-")


def test_atomic_output_writes_binary_pdf(tmp_path):
    destination = tmp_path / "nested" / "report.pdf"
    payload = b"%PDF-1.4\nfake-pdf-payload"
    app.write_output(str(destination), payload)
    assert destination.read_bytes() == payload


def test_cli_version_is_flaretracer():
    import subprocess
    import sys
    result = subprocess.run(
        [sys.executable, str(Path(__file__).parent.parent / "flaretracer.py"), "--version"],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0
    assert "flaretracer 4.0.0" in result.stdout.lower()


def test_cli_parser_uses_single_flaretracer_program_name():
    assert app.build_parser().prog == "flaretracer"


def test_cli_status_handles_mixed_cloudflare_addresses(monkeypatch):
    monkeypatch.setattr(app, "resolve_records", lambda host: [
        {"host": host, "ip": "104.16.1.1", "record_type": "A"},
        {"host": host, "ip": "8.8.8.8", "record_type": "AAAA"},
    ])
    monkeypatch.setattr(app, "collect_sources", lambda *args: (set(), {}, {}, {}))
    monkeypatch.setattr(app, "resolve_hosts", lambda hosts, workers: [])
    monkeypatch.setattr(app.core, "is_cf_ip", lambda ip, cidrs: ip == "104.16.1.1")
    args = SimpleNamespace(
        no_verify_ssl=False, tor=False, censys_token=None, shodan_key=None,
        securitytrails_key=None, resolve_subdomains=False, wordlist=None,
        workers=2, asn=False,
    )
    report = app.scan_domain("example.com", [], args)
    assert report["cloudflare_status"] == "partial"
    assert report["behind_cloudflare"] is False


def test_rich_output_has_banner_table_and_summary():
    from rich.console import Console

    console = Console(record=True, width=110, force_terminal=True)
    app.print_banner(console)
    app.phase(console, "Phase 1/4 · Resolving target DNS (A/AAAA)")
    app.render_rich([_sample_report()], [], console)
    text = console.export_text()
    assert "FlareTracer v" in text
    assert "IP evidence" in text
    assert "Summary" in text
    assert "example.com" in text


def test_make_console_quiet_and_non_tty_are_plain(monkeypatch):
    assert app.make_console(SimpleNamespace(quiet=True, no_color=False)) is None
    monkeypatch.setattr(app.sys.stdout, "isatty", lambda: False)
    assert app.make_console(SimpleNamespace(quiet=False, no_color=False)) is None


def test_parser_quiet_and_no_color_flags():
    args = app.build_parser().parse_args(
        ["-t", "example.com", "--confirm-scope", "--quiet", "--no-color"])
    assert args.quiet is True
    assert args.no_color is True


def _fake_git(results):
    calls = []

    def runner(cmd, **kwargs):
        calls.append(cmd)
        return results[len(calls) - 1]

    return runner, calls


def _result(stdout="", stderr="", returncode=0):
    return SimpleNamespace(stdout=stdout, stderr=stderr, returncode=returncode)


def test_update_clean_clone_pulls(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / "_version.py").write_text('__version__ = "4.0.1"\n', encoding="utf-8")
    runner, calls = _fake_git([
        _result("https://github.com/huzaifa818/FlareTracer.git\n"),
        _result(""), _result("Already up to date.\n")])
    lines = []
    assert app.run_update(tmp_path, runner=runner, fetcher=lambda: {"tag_name": "v4.0.1", "html_url": "https://github.com/huzaifa818/FlareTracer/releases/tag/v4.0.1"}, out=lines.append) == 0
    assert calls[2][-2:] == ["pull", "--ff-only"]
    assert any("Already up to date" in line for line in lines)


def test_update_dirty_clone_warns_and_does_not_pull(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / "_version.py").write_text('__version__ = "4.0.1"\n', encoding="utf-8")
    runner, calls = _fake_git([
        _result("git@github.com:huzaifa818/FlareTracer.git\n"),
        _result(" M flaretracer.py\n")])
    lines = []
    assert app.run_update(tmp_path, runner=runner, fetcher=lambda: {"tag_name": "v4.0.1", "html_url": "https://github.com/huzaifa818/FlareTracer/releases/tag/v4.0.1"}, out=lines.append) == 1
    assert len(calls) == 2  # remote + status only, never pull over local changes
    assert any("local changes" in line for line in lines)


def test_update_non_clone_reports_latest_and_download_link(tmp_path):
    lines = []
    fetcher = lambda: {"tag_name": "v4.0.1",
                       "html_url": "https://github.com/huzaifa818/FlareTracer/releases/tag/v4.0.1",
                       "zipball_url": "https://api.github.com/repos/huzaifa818/FlareTracer/zipball/v4.0.1"}
    assert app.run_update(tmp_path, fetcher=fetcher, out=lines.append) == 0
    text = "\n".join(lines)
    assert "v4.0.0 -> v4.0.1" in text
    assert "releases/tag/v4.0.1" in text


def test_update_non_clone_network_failure_still_gives_link(tmp_path):
    lines = []

    def fetcher():
        raise OSError("offline")

    assert app.run_update(tmp_path, fetcher=fetcher, out=lines.append) == 1
    assert any("github.com/huzaifa818/FlareTracer/releases" in line for line in lines)


def test_main_update_flag_needs_no_scope(monkeypatch):
    monkeypatch.setattr(app, "run_update", lambda: 0)
    assert app.main(["--update"]) == 0
    assert app.main(["update"]) == 0
