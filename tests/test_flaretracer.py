"""
FlareTracer — Unit tests.

Run:
    pytest tests/ -v
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))
import flaretracer as ft


def test_strip_wildcard_basic():
    assert ft.strip_wildcard("*.example.com") == "example.com"
    assert ft.strip_wildcard("api.example.com") == "api.example.com"
    assert ft.strip_wildcard("example.com") == "example.com"


def test_strip_wildcard_whitespace_and_case():
    assert ft.strip_wildcard("  *.TEST.com  ") == "test.com"
    assert ft.strip_wildcard("") == ""
    assert ft.strip_wildcard("   ") == ""


def test_strip_wildcard_not_tricked_by_lstrip_bug():
    assert ft.strip_wildcard("*.a.com") == "a.com"
    assert ft.strip_wildcard("a.example.com") == "a.example.com"


def test_is_subdomain_positive():
    assert ft.is_subdomain_of("example.com", "example.com")
    assert ft.is_subdomain_of("api.example.com", "example.com")
    assert ft.is_subdomain_of("a.b.c.example.com", "example.com")
    assert ft.is_subdomain_of("API.Example.COM", "example.com")


def test_is_subdomain_rejects_lookalike():
    assert not ft.is_subdomain_of("notexample.com", "example.com")
    assert not ft.is_subdomain_of("example.com.evil.com", "example.com")
    assert not ft.is_subdomain_of("pineapple.com", "apple.com")
    assert not ft.is_subdomain_of("", "example.com")
    assert not ft.is_subdomain_of("example.com", "")


def test_is_subdomain_trailing_dot():
    assert ft.is_subdomain_of("api.example.com.", "example.com")
    assert ft.is_subdomain_of("example.com.", "example.com.")


def test_valid_ipv4_accepts():
    assert ft.valid_ipv4("8.8.8.8")
    assert ft.valid_ipv4("1.1.1.1")
    assert ft.valid_ipv4("192.168.1.1")
    assert ft.valid_ipv4("0.0.0.0")


def test_valid_ipv4_rejects():
    assert not ft.valid_ipv4("999.999.999.999")
    assert not ft.valid_ipv4("256.1.1.1")
    assert not ft.valid_ipv4("1.2.3")
    assert not ft.valid_ipv4("1.2.3.4.5")
    assert not ft.valid_ipv4("not-an-ip")
    assert not ft.valid_ipv4("")
    assert not ft.valid_ipv4("2001:db8::1")


def test_clean_names_filters_lookalikes():
    raw = ["*.example.com", "API.example.com", "notexample.com",
           "example.com.evil.com", "  ", "mail.example.com"]
    result = ft.clean_names(raw, "example.com")
    assert "api.example.com" in result
    assert "mail.example.com" in result
    assert "example.com" in result
    assert "notexample.com" not in result
    assert "example.com.evil.com" not in result


def test_clean_names_dedupes():
    raw = ["api.example.com", "API.example.com", "api.example.com"]
    result = ft.clean_names(raw, "example.com")
    assert result.count("api.example.com") == 1


def test_clean_names_empty():
    assert ft.clean_names([], "example.com") == []


def test_clean_ips_filters_private_and_invalid():
    raw = ["8.8.8.8", "1.1.1.1", "999.999.999.999", "127.0.0.1",
           "10.0.0.1", "192.168.1.1", "169.254.1.1", "not-an-ip", ""]
    result = ft.clean_ips(raw)
    assert "8.8.8.8" in result
    assert "1.1.1.1" in result
    assert "999.999.999.999" not in result
    assert "127.0.0.1" not in result
    assert "10.0.0.1" not in result
    assert "192.168.1.1" not in result
    assert "169.254.1.1" not in result


def test_clean_ips_dedupes():
    result = ft.clean_ips(["8.8.8.8", "8.8.8.8", "1.1.1.1"])
    assert result.count("8.8.8.8") == 1


def test_is_cf_ip_positive():
    cidrs = ["104.16.0.0/13", "172.64.0.0/13"]
    ft._cf_networks = None
    assert ft.is_cf_ip("104.16.1.1", cidrs)
    assert ft.is_cf_ip("172.64.1.1", cidrs)


def test_is_cf_ip_negative():
    cidrs = ["104.16.0.0/13"]
    ft._cf_networks = None
    assert not ft.is_cf_ip("8.8.8.8", cidrs)
    assert not ft.is_cf_ip("1.1.1.1", cidrs)


def test_is_cf_ip_invalid_input():
    cidrs = ["104.16.0.0/13"]
    ft._cf_networks = None
    assert not ft.is_cf_ip("not-an-ip", cidrs)
    assert not ft.is_cf_ip("", cidrs)


def test_positive_int_valid():
    assert ft._positive_int("1") == 1
    assert ft._positive_int("10") == 10
    assert ft._positive_int("100") == 100


def test_positive_int_invalid():
    import argparse
    with pytest.raises(argparse.ArgumentTypeError):
        ft._positive_int("0")
    with pytest.raises(argparse.ArgumentTypeError):
        ft._positive_int("-5")
    with pytest.raises(argparse.ArgumentTypeError):
        ft._positive_int("abc")


def test_load_wordlist_default():
    result = ft.load_wordlist(None)
    assert isinstance(result, list)
    assert len(result) > 0
    assert "www" in result


def test_load_wordlist_custom(tmp_path):
    wl = tmp_path / "words.txt"
    wl.write_text("api\ndev\nstaging\n", encoding="utf-8")
    result = ft.load_wordlist(str(wl))
    assert result == ["api", "dev", "staging"]


def test_load_wordlist_missing_file():
    result = ft.load_wordlist("/nonexistent/path/xyz.txt")
    assert result == []

def _sample_result():
    r = ft.ScanResult("example.com", resolved_ip="104.21.1.1", is_cf=True)
    r.ct_names = ["www.example.com", "mail.example.com"]
    r.subdomain_hits = [
        {"host": "mail.example.com", "ip": "203.0.113.10",
         "behind_cloudflare": False},
        {"host": "www.example.com", "ip": "104.21.1.1",
         "behind_cloudflare": True},
    ]
    r.candidate_ips = {"104.21.1.1", "203.0.113.10"}
    r.enriched = [
        {"ip": "104.21.1.1", "asn": "AS13335", "cf": "yes",
         "confidence": "95", "sources": "dns, targetdns"},
        {"ip": "203.0.113.10", "asn": "AS64500 Example ISP", "cf": "no",
         "confidence": "90", "sources": "certspotter, dns"},
    ]
    r.source_status = {
        "crtsh": {"status": "results", "names": 2, "ips": 0},
        "censys": {"status": "skipped (no key)", "names": 0, "ips": 0},
    }
    return r


def test_render_json_is_clean(capsys):
    ft.render(_sample_result(), "json", None)
    out = capsys.readouterr().out
    import json as _json
    data = _json.loads(out)  # must parse: no banner/log pollution
    assert data["target"] == "example.com"
    assert data["source_status"]["crtsh"]["names"] == 2


def test_render_plain_fallback(capsys, monkeypatch):
    monkeypatch.setattr(ft, "_RICH_OUTPUT", False)
    ft.render(_sample_result(), "text", None)
    out = capsys.readouterr().out
    assert "origin_candidate" in out
    assert "Best candidate: 203.0.113.10" in out
    assert "█" not in out


def test_render_rich_panels(capsys, monkeypatch):
    from rich.console import Console
    monkeypatch.setattr(ft, "_RICH_OUTPUT", True)
    monkeypatch.setattr(ft, "console",
                        Console(width=110, force_terminal=False,
                                no_color=True, highlight=False))
    ft.render(_sample_result(), "text", None)
    out = capsys.readouterr().out
    for needle in ("Target", "Passive sources", "IP evidence", "Summary",
                   "origin candidate", "203.0.113.10"):
        assert needle in out


def test_confidence_label():
    assert ft._confidence_label(90) == "strong"
    assert ft._confidence_label(57) == "moderate"
    assert ft._confidence_label(10) == "low"


def test_render_many_subdomain_hits_no_shadowing(capsys, monkeypatch, tmp_path):
    """Regression: local Text var shadowed info() -> TypeError when hits > cap."""
    from rich.console import Console
    monkeypatch.setattr(ft, "_RICH_OUTPUT", True)
    monkeypatch.setattr(ft, "_QUIET", False)
    c = Console(width=110, force_terminal=False, no_color=True, highlight=False)
    monkeypatch.setattr(ft, "console", c)
    monkeypatch.setattr(ft, "log_console", c)
    r = _sample_result()
    r.subdomain_hits = [
        {"host": f"h{i}.example.com", "ip": "203.0.113.10",
         "behind_cloudflare": False}
        for i in range(ft.MAX_SUBDOMAIN_DISPLAY + 5)
    ]
    out_file = tmp_path / "report.txt"
    ft.render(r, "text", str(out_file))  # must not raise TypeError
    out = capsys.readouterr().out
    assert "5 more" in out
    assert "Results saved" in out
    assert "─" in out  # green separator line after steps
    assert out_file.exists()


def test_section_heading_centered_green_both_sides(capsys, monkeypatch):
    """Phase heading: green line both sides, title centred in middle."""
    from rich.console import Console
    monkeypatch.setattr(ft, "_RICH_OUTPUT", True)
    monkeypatch.setattr(ft, "_QUIET", False)
    c = Console(width=80, force_terminal=False, no_color=True, highlight=False)
    monkeypatch.setattr(ft, "log_console", c)
    ft.section("Phase 1: Target Init")
    out = capsys.readouterr().out.strip()
    assert "Phase 1: Target Init" in out
    left, _, right = out.partition("Phase 1: Target Init")
    assert "─" in left and "─" in right  # green line on both sides


def test_evidence_score_single_passive_source_not_inflated():
    score, _ = ft.evidence_score("no", {"viewdns"}, "AS12345 EXAMPLE")
    assert score == 45  # was flat 90 before evidence scoring


def test_evidence_score_multi_source_live_dns_ranks_higher():
    weak, _ = ft.evidence_score("no", {"viewdns"}, "AS12345 EXAMPLE")
    strong, why = ft.evidence_score(
        "no", {"viewdns", "otx", "dns"}, "AS12345 EXAMPLE")
    assert strong == 84
    assert strong > weak
    assert "agreeing sources" in why


def test_evidence_score_likely_cf_and_edge():
    likely, _ = ft.evidence_score("likely", {"otx"}, "AS13335 CLOUDFLARENET")
    edge, _ = ft.evidence_score("yes", set(), "AS13335 CLOUDFLARENET")
    assert likely == 35
    assert edge == 95


def test_evidence_score_targetdns_and_cap():
    score, _ = ft.evidence_score("no", {"targetdns"}, "AS12345 EXAMPLE")
    assert score == 95
    capped, _ = ft.evidence_score(
        "no", {"a", "b", "c", "d", "e", "dns"}, "AS12345 EXAMPLE")
    assert capped <= 95
