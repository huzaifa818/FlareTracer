"""
FlareTracer core unit tests.

Run:
    pytest tests/ -v
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))
import flaretracer_core as ft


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
    with pytest.raises(ValueError, match="Wordlist could not be read"):
        ft.load_wordlist("/nonexistent/path/xyz.txt")

def test_http_get_debug_redacts_secrets(monkeypatch):
    import flaretracer_core as core
    seen = []
    monkeypatch.setattr(core, "debug", seen.append)
    monkeypatch.setattr(core, "_rate_wait", lambda: None)

    class FakeSession:
        def get(self, *args, **kwargs):
            return object()

    monkeypatch.setattr(core, "_get_session", lambda: FakeSession())
    core._DEBUG = True
    try:
        core.http_get("https://example.test/", params={"key": "secret-value", "q": "domain"})
    finally:
        core._DEBUG = False
    assert seen
    assert "secret-value" not in seen[0]
    assert "[REDACTED]" in seen[0]
