"""Regression tests for the P1/P2 reliability and safety fixes."""
from __future__ import annotations

import csv
import io
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import flaretracer as app
import flaretracer_core as core


# --- P1: wildcard DNS -------------------------------------------------------

def test_detect_wildcard_dns_random_probe():
    seen = []

    def resolver(host):
        seen.append(host)
        return [{"host": host, "ip": "8.8.8.8", "record_type": "A"}]

    result = app.detect_wildcard_dns("example.com", resolver=resolver, token="probe123")
    assert seen == ["probe123.example.com"]
    assert result["detected"] is True
    assert result["addresses"] == ["8.8.8.8"]


def test_scan_filters_wordlist_wildcard_false_positives(monkeypatch):
    monkeypatch.setattr(app, "resolve_records", lambda host: [
        {"host": host, "ip": "104.16.1.1", "record_type": "A"}])
    monkeypatch.setattr(app, "collect_sources", lambda *a: (
        {"www.example.com"}, {}, {"www.example.com": {"crtsh"}}, {}))
    monkeypatch.setattr(app, "detect_wildcard_dns", lambda domain: {
        "detected": True, "probe": "x.example.com", "addresses": ["8.8.8.8"]})
    monkeypatch.setattr(app.core, "load_wordlist", lambda path: ["admin", "www"])
    monkeypatch.setattr(app, "resolve_hosts", lambda hosts, workers: [
        {"host": "www.example.com", "ip": "8.8.8.8", "record_type": "A"},
        {"host": "admin.example.com", "ip": "8.8.8.8", "record_type": "A"},
    ])
    monkeypatch.setattr(app.core, "is_cf_ip", lambda ip, cidrs: ip == "104.16.1.1")
    args = SimpleNamespace(
        no_verify_ssl=False, tor=False, censys_token=None, shodan_key=None,
        securitytrails_key=None, resolve_subdomains=True, wordlist=None,
        workers=2, asn=False)
    report = app.scan_domain("example.com", [], args)
    hosts = {row["host"] for row in report["resolved_subdomains"]}
    assert "admin.example.com" not in hosts       # wordlist-only wildcard hit
    assert "www.example.com" in hosts             # provider-discovered, kept
    assert report["wildcard_dns"]["filtered_names"] == ["admin.example.com"]


# --- P1: provider limits ----------------------------------------------------

def test_clean_names_capped():
    raw = [f"h{i}.example.com" for i in range(50)]
    assert len(core.clean_names(raw, "example.com", limit=10)) == 10
    assert len(core.clean_names(raw, "example.com")) == 50


def test_provider_result_truncates_and_reports(monkeypatch):
    monkeypatch.setattr(app, "MAX_PROVIDER_NAMES", 5)
    names = [f"h{i}.example.com" for i in range(20)]
    _, found, _, status = app._provider_result(
        "crt.sh", lambda: names, "example.com")
    assert len(found) == 5
    assert "truncated" in status


def test_collect_sources_total_name_cap(monkeypatch):
    monkeypatch.setattr(app, "MAX_PROVIDER_NAMES", 6)
    monkeypatch.setattr(app.core, "src_crtsh",
                        lambda d: [f"a{i}.example.com" for i in range(5)])
    monkeypatch.setattr(app.core, "src_certspotter",
                        lambda d: [f"b{i}.example.com" for i in range(5)])
    for fn in ("src_anubisdb", "src_rapiddns", "src_alienvault", "src_viewdns"):
        monkeypatch.setattr(app.core, fn, lambda d: [])
    monkeypatch.setattr(app.core, "src_hackertarget", lambda d: ([], []))
    names, _, _, statuses = app.collect_sources("example.com", None, None, None)
    assert len(names) == 6
    assert "truncated" in statuses["CertSpotter"]["status"]


# --- P1: ViewDNS validation -------------------------------------------------

def test_viewdns_only_domain_tied_ips():
    page = """
    <html><body>
    <table>
      <tr><td>example.com</td><td>8.8.8.8</td><td>2024-01-01</td></tr>
      <tr><td>www.example.com</td><td>1.1.1.1</td></tr>
      <tr><td>unrelated.org</td><td>9.9.9.9</td></tr>
      <tr><td>Server IP</td><td>208.67.222.222</td></tr>
    </table>
    <p>Our own address is 94.140.14.14</p>
    </body></html>"""
    assert core.extract_viewdns_ips(page, "example.com") == ["1.1.1.1", "8.8.8.8"]


def test_viewdns_no_domain_rows_returns_nothing():
    page = "<table><tr><td>other.org</td><td>8.8.8.8</td></tr></table>"
    assert core.extract_viewdns_ips(page, "example.com") == []


# --- P1: missing wordlist ---------------------------------------------------

def test_missing_wordlist_fails_loudly_even_when_quiet(monkeypatch):
    monkeypatch.setattr(core, "_QUIET", True)
    with pytest.raises(ValueError, match="Wordlist could not be read"):
        core.load_wordlist("/nonexistent/words.txt")


def test_empty_wordlist_fails_loudly(tmp_path):
    empty = tmp_path / "empty.txt"
    empty.write_text("\n\n", encoding="utf-8")
    with pytest.raises(ValueError, match="empty"):
        core.load_wordlist(str(empty))


# --- P2: Cloudflare cache TTL + is_cf_ip ------------------------------------

def test_cf_cache_refreshes_after_ttl(monkeypatch, tmp_path):
    cache = tmp_path / "cf-ranges.txt"
    cache.write_text("104.16.0.0/13\n", encoding="utf-8")
    old = time.time() - core.CF_CACHE_TTL_SECONDS - 60
    os.utime(cache, (old, old))
    monkeypatch.setattr(core, "CF_RANGES_CACHE", cache)
    monkeypatch.setattr(core, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(core, "_download_cf_ranges", lambda: ["172.64.0.0/13"])
    assert core.load_cf_ranges() == ["172.64.0.0/13"]


def test_cf_cache_fresh_is_used_without_download(monkeypatch, tmp_path):
    cache = tmp_path / "cf-ranges.txt"
    cache.write_text("104.16.0.0/13\n", encoding="utf-8")
    monkeypatch.setattr(core, "CF_RANGES_CACHE", cache)

    def boom():
        raise AssertionError("should not download")

    monkeypatch.setattr(core, "_download_cf_ranges", boom)
    assert core.load_cf_ranges() == ["104.16.0.0/13"]
    assert core.load_cf_ranges(force_update=False) == ["104.16.0.0/13"]


def test_cf_cache_stale_download_failure_keeps_stale(monkeypatch, tmp_path):
    cache = tmp_path / "cf-ranges.txt"
    cache.write_text("104.16.0.0/13\n", encoding="utf-8")
    old = time.time() - core.CF_CACHE_TTL_SECONDS - 60
    os.utime(cache, (old, old))
    monkeypatch.setattr(core, "CF_RANGES_CACHE", cache)
    monkeypatch.setattr(core, "_download_cf_ranges", lambda: [])
    assert core.load_cf_ranges() == ["104.16.0.0/13"]


def test_is_cf_ip_respects_each_cidr_list():
    core._cf_networks_cache.clear()
    assert core.is_cf_ip("104.16.1.1", ["104.16.0.0/13"])
    # A different list must not reuse the first list's networks.
    assert not core.is_cf_ip("104.16.1.1", ["172.64.0.0/13"])
    assert core.is_cf_ip("172.64.1.1", ["172.64.0.0/13"])


def test_refresh_cf_ranges_flag():
    args = app.build_parser().parse_args(
        ["-t", "example.com", "--confirm-scope", "--refresh-cf-ranges"])
    assert args.refresh_cf_ranges is True


# --- P2: CSV injection, API keys, clean_ips ---------------------------------

def test_csv_formula_injection_neutralized():
    report = {
        "target": "example.com",
        "candidates": [{
            "ip": "8.8.8.8", "ip_version": 4,
            "classification": "potential_origin_candidate",
            "confidence_score": 57, "confidence_label": "moderate",
            "cloudflare_range": False, "asn": '=cmd|"/C calc"!A0',
            "sources": ["@evil"], "current_dns_names": ["www.example.com"],
        }],
    }
    rows = list(csv.DictReader(io.StringIO(app.render_csv([report]))))
    assert rows[0]["asn"].startswith("'=")
    assert rows[0]["sources"].startswith("'@")


def test_api_keys_are_environment_only(monkeypatch):
    monkeypatch.setenv("SHODAN_KEY", "env-secret")
    args = app.build_parser().parse_args(["-t", "example.com", "--confirm-scope"])
    assert args.shodan_key == "env-secret"
    with pytest.raises(SystemExit):
        app.build_parser().parse_args(
            ["-t", "example.com", "--confirm-scope", "--shodan-key", "cli-secret"])


@pytest.mark.parametrize("value", [
    "172.16.0.1", "172.31.255.1", "100.64.0.1", "192.0.2.1",
    "198.51.100.1", "203.0.113.1", "0.0.0.0", "224.0.0.1",
])
def test_clean_ips_strong_public_filter(value):
    assert core.clean_ips([value, "8.8.8.8"]) == ["8.8.8.8"]


# --- P2: --update behaviour --------------------------------------------------

def _result(stdout="", stderr="", returncode=0):
    return SimpleNamespace(stdout=stdout, stderr=stderr, returncode=returncode)


def _runner(results, calls):
    def run(cmd, **kwargs):
        calls.append(cmd)
        return results[len(calls) - 1]
    return run


def test_update_untracked_reports_do_not_block(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / "_version.py").write_text('__version__ = "4.0.1"\n', encoding="utf-8")
    calls = []
    runner = _runner([
        _result("https://github.com/huzaifa818/FlareTracer\n"),
        _result("?? report.json\n?? reports/\n"),
        _result("Already up to date.\n"),
    ], calls)
    assert app.run_update(tmp_path, runner=runner, fetcher=lambda: {"tag_name": "v4.0.1", "html_url": "https://github.com/huzaifa818/FlareTracer/releases/tag/v4.0.1"}, out=lambda line: None) == 0
    assert calls[-1][-2:] == ["pull", "--ff-only"]


def test_update_wrong_remote_refuses(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / "_version.py").write_text('__version__ = "4.0.1"\n', encoding="utf-8")
    calls = []
    runner = _runner([_result("https://github.com/someone/else.git\n"),
                      _result("")], calls)
    lines = []
    assert app.run_update(tmp_path, runner=runner, fetcher=lambda: {"tag_name": "v4.0.1", "html_url": "https://github.com/huzaifa818/FlareTracer/releases/tag/v4.0.1"}, out=lines.append) == 1
    assert all("pull" not in call for call in calls)
    assert any("official" in line for line in lines)


def test_update_only_as_exact_command(monkeypatch):
    monkeypatch.setattr(app, "run_update", lambda: 0)
    assert app.main(["--update"]) == 0
    with pytest.raises(SystemExit) as exc:
        app.main(["-t", "example.com", "--confirm-scope", "--update"])
    assert exc.value.code == 2


def test_update_and_version_work_without_dependencies(tmp_path):
    """Simulate a machine with no dnspython/requests/rich installed."""
    script = Path(__file__).parent.parent / "flaretracer.py"
    blocker = tmp_path / "block_deps.py"
    blocker.write_text(
        "import sys\n"
        "class Blocker:\n"
        "    def find_module(self, name, path=None):\n"
        "        if name.split('.')[0] in {'dns', 'requests', 'rich', 'urllib3'}:\n"
        "            return self\n"
        "    def load_module(self, name):\n"
        "        raise ImportError(name)\n"
        "sys.meta_path.insert(0, Blocker())\n"
        "for mod in list(sys.modules):\n"
        "    if mod.split('.')[0] in {'dns', 'requests', 'rich', 'urllib3'}:\n"
        "        del sys.modules[mod]\n",
        encoding="utf-8")
    env = dict(os.environ, PYTHONSTARTUP=str(blocker))
    # PYTHONSTARTUP only affects interactive shells; use -c wrapper instead.
    code = (
        f"exec(open({str(blocker)!r}).read());"
        "import runpy, sys;"
        f"sys.argv=['flaretracer.py', '--version'];"
        f"runpy.run_path({str(script)!r}, run_name='__main__')"
    )
    result = subprocess.run([sys.executable, "-c", code],
                            capture_output=True, text=True, env=env, check=False)
    assert result.returncode == 0, result.stderr
    assert "4.0.0" in result.stdout


# --- P2: Rich markup escaping + version source -------------------------------

def test_rich_output_escapes_asn_markup():
    from rich.console import Console

    report = {
        "target": "example.com", "behind_cloudflare": True,
        "cloudflare_status": "yes", "target_addresses": ["104.16.1.1"],
        "potential_origins": [], "source_status": {},
        "candidates": [{
            "ip": "8.8.8.8", "classification": "potential_origin_candidate",
            "confidence_score": 57, "confidence_label": "moderate",
            "asn": "[bold red]evil[/bold red]", "sources": ["[blink]dns[/blink]"],
        }],
    }
    console = Console(record=True, width=110, force_terminal=True)
    app.render_rich([report], [], console)  # must not raise MarkupError
    text = console.export_text()
    assert "[bold red]evil[/bold red]" in text


def test_version_single_source():
    import _version
    assert app.VERSION == _version.__version__
    assert core.VERSION == _version.__version__
