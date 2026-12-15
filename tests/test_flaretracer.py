"""Focused tests for FlareTracer v5.1.1 consolidation fixes.

Network and git are mocked; no target is scanned.
"""
import importlib.util
import json
import os
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest

STAGE = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("flaretracer", STAGE / "flaretracer.py")
ft = importlib.util.module_from_spec(spec)
sys.modules["flaretracer"] = ft
spec.loader.exec_module(ft)


@pytest.fixture(autouse=True)
def reset_globals():
    ft._TOR_MODE = False
    ft._PROXIES = None
    ft._tor_warned.clear()
    ft._SECRET_VALUES.clear()
    ft._DEBUG = False
    ft._QUIET = True
    ft._configure_console(stderr=False, no_color=True)
    yield
    ft._TOR_MODE = False
    ft._PROXIES = None
    ft._configure_console(stderr=False, no_color=False)


def weird_report():
    return ft.ScanReport(
        target="example.com", generated_at="2026-12-15T00:00:00+00:00",
        target_ips=["93.184.216.34", "bogus", 42], behind_cdn="yes",
        cdn_type=None, waf_notes=123, favicon="not-a-dict",
        js_endpoints="https://example.com/api",
        neighbor_ips=[{"ip": "93.184.216.35"}, {"ip": "nope"}, "junk",
                      {"ip": "93.184.216.36", "score": "high",
                       "sources": "dns", "open_ports": ["443", "x", 99999]}],
        source_status={"crt.sh": "ok", "x": {"status": 1}},
        resolved_subdomains=[{"host": "www.example.com", "ip": "93.184.216.34"},
                             {"host": "bad host", "ip": "1.2.3.4"}, "junk"],
        candidates=[{"ip": "93.184.216.34", "score": None}],
        potential_origins=[{"ip": "93.184.216.35", "score": "88",
                            "classification": "POTENTIAL_ORIGIN"}],
        verified_origins=[], new_origins_alert=["93.184.216.35", "junk"],
    )


# --- branding / version / env-only secrets ---------------------------------

def test_version_and_branding():
    assert ft.VERSION == "5.1.1"
    assert ft.GITHUB_REPO == "huzaifa818/FlareTracer"
    text = (STAGE / "flaretracer.py").read_text()
    assert "FlareTracePro" not in text
    assert "5.0.1" not in text
    assert "https://github.com/huzaifa818/FlareTracer" in text


def test_no_secret_value_flags():
    help_text = ft.build_parser().format_help()
    for flag in ("--shodan-key", "--censys-token", "--securitytrails-key",
                 "--dnsdumpster-key", "--sign-key", "--webhook-url"):
        assert flag not in help_text
    for env in ("SHODAN_KEY", "CENSYS_TOKEN", "SECURITYTRAILS_KEY",
                "DNSDUMPSTER_KEY", "FLARETRACER_SIGN_KEY",
                "FLARETRACER_WEBHOOK_URL"):
        assert env in help_text
    with pytest.raises(SystemExit):
        ft.build_parser().parse_args(["--shodan-key", "x"])


def test_env_keys_picked_up(monkeypatch):
    monkeypatch.setenv("SHODAN_KEY", "shodan-env-value")
    monkeypatch.setenv("DNSDUMPSTER_KEY", "dd-env-value")
    args = ft.build_parser().parse_args(["-t", "example.com", "--confirm-scope"])
    assert args.shodan_key == "shodan-env-value"
    assert args.dnsdumpster_key == "dd-env-value"


def test_refresh_and_no_color_flags():
    args = ft.build_parser().parse_args(
        ["-t", "example.com", "--confirm-scope", "--refresh-cf-ranges", "--no-color"])
    assert args.refresh_cf_ranges and args.no_color
    alias = ft.build_parser().parse_args(
        ["-t", "example.com", "--confirm-scope", "--update-ranges"])
    assert alias.refresh_cf_ranges


# --- dependency-free help/version/update/self-test --------------------------

def _run_without_deps(tmp_path, *argv):
    stubs = tmp_path / "stubs"
    stubs.mkdir(exist_ok=True)
    for mod in ("dns", "requests", "urllib3", "rich", "socks"):
        (stubs / f"{mod}.py").write_text("raise ImportError('blocked for test')\n")
    env = dict(os.environ, PYTHONPATH=str(stubs))
    return subprocess.run([sys.executable, str(STAGE / "flaretracer.py"), *argv],
                          capture_output=True, text=True, env=env, timeout=60)


def test_dependency_free_version_help_selftest(tmp_path):
    version = _run_without_deps(tmp_path, "--version")
    assert version.returncode == 0 and "FlareTracer 5.1.1" in version.stdout
    help_run = _run_without_deps(tmp_path, "--help")
    assert help_run.returncode == 0 and "--update" in help_run.stdout
    selftest = _run_without_deps(tmp_path, "--self-test")
    assert selftest.returncode == 0 and "Self-test passed (v5.1.1)" in selftest.stdout


# --- --update ---------------------------------------------------------------

class FakeGit:
    """Simulates git for run_update: HEAD vs origin/main, dirty tree."""

    def __init__(self, remote="https://github.com/huzaifa818/FlareTracer.git",
                 status="", head="aaa1111", remote_head="bbb2222",
                 ancestor_rc=0, stash_rc=0, fetch_rc=0):
        self.remote, self.status = remote, status
        self.head, self.remote_head = head, remote_head
        self.ancestor_rc, self.stash_rc, self.fetch_rc = ancestor_rc, stash_rc, fetch_rc
        self.calls = []
        self.reset_done = False

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        joined = " ".join(cmd)
        class R:
            returncode = 0
            stdout = ""
            stderr = ""
        r = R()
        if "get-url" in joined:
            r.stdout = self.remote + "\n"
        elif "fetch" in joined:
            r.returncode = self.fetch_rc
        elif "status" in joined:
            r.stdout = self.status
        elif "rev-parse origin/main" in joined:
            r.stdout = self.remote_head + "\n"
        elif "rev-parse" in joined:
            r.stdout = (self.remote_head if self.reset_done else self.head) + "\n"
        elif "stash" in joined:
            r.returncode = self.stash_rc
        elif "merge-base" in joined:
            r.returncode = self.ancestor_rc
        elif "reset" in joined:
            self.reset_done = True
        return r


def _update_repo(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / "flaretracer.py").write_text('VERSION = "5.1.1"\n')


def test_update_git_same_version_new_commit_applied(tmp_path):
    _update_repo(tmp_path)
    git = FakeGit()
    out = []
    assert ft.run_update(repo_dir=tmp_path, runner=git, out=out.append) == 0
    assert any("fetch" in c for c in git.calls)
    assert any("reset" in c and "--hard" in c and "origin/main" in c
               for c in git.calls)
    assert any("Fully updated to latest main" in line and "same version" in line
               for line in out)


def test_update_git_already_latest_main(tmp_path):
    _update_repo(tmp_path)
    git = FakeGit(head="bbb2222", remote_head="bbb2222")
    out = []
    assert ft.run_update(repo_dir=tmp_path, runner=git, out=out.append) == 0
    assert not any("reset" in c for c in git.calls)
    assert any("Already up to date" in line for line in out)


def test_update_git_dirty_changes_stashed_then_updated(tmp_path):
    _update_repo(tmp_path)
    git = FakeGit(status=" M flaretracer.py\n?? notes.txt\n")
    out = []
    assert ft.run_update(repo_dir=tmp_path, runner=git, out=out.append) == 0
    stash = [c for c in git.calls if "stash" in c][0]
    assert "--include-untracked" in stash
    assert any("reset" in c for c in git.calls)
    assert any("git stash pop" in line for line in out)


def test_update_git_dirty_at_latest_main_still_syncs(tmp_path):
    _update_repo(tmp_path)
    git = FakeGit(status=" M flaretracer.py\n",
                  head="bbb2222", remote_head="bbb2222")
    out = []
    assert ft.run_update(repo_dir=tmp_path, runner=git, out=out.append) == 0
    assert any("stash" in c for c in git.calls)
    assert any("reset" in c for c in git.calls)


def test_update_git_diverged_local_commits_backed_up(tmp_path):
    _update_repo(tmp_path)
    git = FakeGit(ancestor_rc=1)
    out = []
    assert ft.run_update(repo_dir=tmp_path, runner=git, out=out.append) == 0
    assert any("branch" in c and any("flaretracer-backup-" in a for a in c)
               for c in git.calls)
    assert any("backup branch" in line for line in out)


def test_update_git_stash_failure_changes_nothing(tmp_path):
    _update_repo(tmp_path)
    git = FakeGit(status=" M flaretracer.py\n", stash_rc=1)
    out = []
    assert ft.run_update(repo_dir=tmp_path, runner=git, out=out.append) == 1
    assert not any("reset" in c for c in git.calls)


def test_update_git_fetch_failure_changes_nothing(tmp_path):
    _update_repo(tmp_path)
    git = FakeGit(fetch_rc=1)
    out = []
    assert ft.run_update(repo_dir=tmp_path, runner=git, out=out.append) == 1
    assert not any("reset" in c or "stash" in c for c in git.calls)


def test_update_git_wrong_remote_refused(tmp_path):
    (tmp_path / ".git").mkdir()
    git = FakeGit(remote="https://github.com/someone/else.git")
    out = []
    assert ft.run_update(repo_dir=tmp_path, runner=git, out=out.append) == 1
    assert not any("fetch" in c or "reset" in c for c in git.calls)


def test_update_non_git_downloads_main_and_backs_up(tmp_path):
    import io as _io
    import zipfile as _zip
    (tmp_path / "flaretracer.py").write_text('VERSION = "5.1.1"\n# local tweak\n')
    (tmp_path / "my-notes.txt").write_text("keep me\n")
    buf = _io.BytesIO()
    with _zip.ZipFile(buf, "w") as z:
        z.writestr("FlareTracer-main/flaretracer.py", 'VERSION = "5.1.1"\n# latest main\n')
        z.writestr("FlareTracer-main/README.md", "readme\n")
    out = []
    rc = ft.run_update(repo_dir=tmp_path, out=out.append,
                       archive_fetcher=lambda: buf.getvalue())
    assert rc == 0
    assert "# latest main" in (tmp_path / "flaretracer.py").read_text()
    assert (tmp_path / "README.md").read_text() == "readme\n"
    assert (tmp_path / "my-notes.txt").read_text() == "keep me\n"
    backups = list(tmp_path.glob(".flaretracer-backup-*/flaretracer.py"))
    assert backups and "# local tweak" in backups[0].read_text()
    assert any("same version, latest code applied" in line for line in out)


# --- neighbor/report normalization ------------------------------------------

def test_all_renderers_survive_weird_shapes():
    reports = [weird_report()]
    assert "93.184.216.35" in ft.render_text(reports)
    data = json.loads(json.dumps(ft.report_to_dict(weird_report())))
    assert data["tool"] == "FlareTracer" and data["version"] == "5.1.1"
    assert [n["ip"] for n in data["neighbor_ips"]] == ["93.184.216.35", "93.184.216.36"]
    html_out = ft.render_html([weird_report()])
    assert "FLARETRACER v5.1.1" in html_out
    sarif = json.loads(ft.render_sarif([weird_report()]))
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] == "FlareTracer"
    assert driver["informationUri"] == "https://github.com/huzaifa818/FlareTracer"
    assert "flaretracer-origin-exposure" in ft.render_nuclei([weird_report()])
    assert "# FlareTracer v5.1.1" in ft.render_markdown([weird_report()])
    assert "93.184.216.34" in ft.render_csv([weird_report()])
    try:
        pdf = ft.render_pdf([weird_report()])
    except RuntimeError as exc:
        assert "ReportLab" in str(exc)
    else:
        assert pdf.startswith(b"%PDF")


def test_normalize_candidate_defaults():
    cand = ft.normalize_candidate({"ip": "8.8.8.8", "score": float("nan"),
                                   "sources": "dns", "matched_host": "bad host!"})
    assert cand["score"] == 0.0 and cand["asn"] == "UNKNOWN"
    assert cand["matched_host"] == "" and cand["version"] == 4
    assert ft.normalize_candidate("junk") is None
    assert ft.normalize_candidate({"ip": "999.1.1.1"}) is None


# --- scope ------------------------------------------------------------------

def test_scope_missing_and_empty(tmp_path):
    with pytest.raises(ValueError, match="Scope file not found"):
        ft.load_scope(str(tmp_path / "nope.txt"))
    empty = tmp_path / "scope.txt"
    empty.write_text("# only comments\n\n")
    with pytest.raises(ValueError, match="Scope file is empty"):
        ft.load_scope(str(empty))
    ok = tmp_path / "ok.txt"
    ok.write_text("example.com\n# note\nsub.example.org\n")
    assert ft.load_scope(str(ok)) == ["example.com", "sub.example.org"]


def test_main_empty_scope_is_clear_error(tmp_path, capsys):
    empty = tmp_path / "scope.txt"
    empty.write_text("")
    with pytest.raises(SystemExit) as exc:
        ft.main(["-t", "example.com", "--confirm-scope",
                 "--scope-file", str(empty)])
    assert exc.value.code == 2
    assert "Scope file is empty" in capsys.readouterr().err


# --- plugins ----------------------------------------------------------------

def test_plugin_validation():
    assert ft.validate_plugin_result("a.example.com", "example.com")[0] == []
    assert ft.validate_plugin_result(42, "example.com")[3].startswith("invalid")
    names, ips, eps, note = ft.validate_plugin_result(
        ["ok.example.com", "bad name.example.com", "<x>.example.com",
         "other.com", 42, "*.wild.example.com"], "example.com")
    assert names == ["ok.example.com", "wild.example.com"]
    names, ips, eps, note = ft.validate_plugin_result(
        {"names": ["a.example.com"], "ips": ["8.8.8.8", "127.0.0.1", "junk"],
         "endpoints": ["/api?token=secret", "bad endpoint"]}, "example.com")
    assert names == ["a.example.com"] and ips == ["8.8.8.8"]
    assert eps == ["/api"]
    names, ips, _, _ = ft.validate_plugin_result(
        (["b.example.com"], ["1.1.1.1"]), "example.com")
    assert names == ["b.example.com"] and ips == ["1.1.1.1"]
    assert ft.validate_plugin_result({"names": "a.example.com"}, "example.com")[0] == []


def test_load_plugins_skips_bad(tmp_path):
    (tmp_path / "good.py").write_text("def fetch(domain):\n    return ['a.' + domain]\n")
    (tmp_path / "nofetch.py").write_text("x = 1\n")
    (tmp_path / "broken.py").write_text("raise RuntimeError('boom')\n")
    plugins = ft.load_plugins(str(tmp_path))
    assert [name for name, _ in plugins] == ["good"]


# --- Tor --------------------------------------------------------------------

def test_tor_blocks_direct_sockets(monkeypatch):
    ft._TOR_MODE = True
    def boom(*a, **kw):
        raise AssertionError("direct socket used in Tor mode")
    monkeypatch.setattr(ft.socket, "create_connection", boom)
    assert ft.https_get_sni("93.184.216.34", "example.com") is None
    assert ft._get_cert_der("93.184.216.34", "example.com") is None
    assert ft._tcp_open("93.184.216.34", 443) is False
    assert ft.scan_neighbors("example.com", ["93.184.216.34"], {}, "", {},
                             None, {}, set(), False) == []
    result = ft.active_verify_ip("93.184.216.34", "example.com", "", {},
                                 None, {}, True, None, {}, set(), False)
    assert result["classification"] == "TOR_DISABLED"
    with pytest.raises(RuntimeError, match="Local DNS"):
        ft._resolver()


def test_tor_dns_via_doh(monkeypatch):
    ft._TOR_MODE = True
    class Resp:
        status_code = 200
        def json(self):
            return {"Answer": [{"type": 1, "data": "93.184.216.34"},
                               {"type": 28, "data": "2606:2800:21f:cb07:6820:80da:af6b:8b2c"}]}
    monkeypatch.setattr(ft, "http_get", lambda *a, **kw: Resp())
    records = ft.resolve_records("example.com")
    assert {r["ip"] for r in records} == {
        "93.184.216.34", "2606:2800:21f:cb07:6820:80da:af6b:8b2c"}


def test_main_tor_active_refused(capsys):
    with pytest.raises(SystemExit) as exc:
        ft.main(["-t", "example.com", "--confirm-scope", "--tor", "--active"])
    assert exc.value.code == 2
    assert "cannot be combined" in capsys.readouterr().err


def test_configure_tor_uses_socks5h(monkeypatch):
    # PySocks is only needed for --tor, so mock it: this test must pass
    # whether or not the optional package is installed in the environment.
    monkeypatch.setitem(sys.modules, "socks", types.ModuleType("socks"))
    monkeypatch.setattr(ft.socket, "create_connection",
                        lambda *a, **kw: type("S", (), {"close": lambda self: None})())
    monkeypatch.setattr(ft, "_build_session", lambda proxies=None: object())
    assert ft.configure_tor() is True
    assert ft._PROXIES["https"].startswith("socks5h://")


def test_configure_tor_without_pysocks_returns_false(monkeypatch):
    # None in sys.modules makes `import socks` raise ImportError,
    # simulating an environment without PySocks installed.
    monkeypatch.setitem(sys.modules, "socks", None)
    assert ft.configure_tor() is False
    assert ft._TOR_MODE is False
    assert ft._PROXIES is None


# --- secret leakage -----------------------------------------------------------

def test_redaction():
    ft._register_secret("supersecretvalue123")
    out = ft._redact("key=supersecretvalue123 Authorization: Bearer abc123 "
                     "https://hooks.slack.com/services/T000/B000/XXXX")
    assert "supersecretvalue123" not in out
    assert "abc123" not in out
    assert "hooks.slack.com" not in out
    safe = ft._safe_url("https://api.shodan.io/x", {"key": "supersecretvalue123",
                                                    "query": "example.com"})
    assert "supersecretvalue123" not in safe


def test_webhook_never_prints_url(monkeypatch, capsys):
    ft._QUIET = False
    url = "https://hooks.slack.com/services/T000/B000/SECRETTOKEN"
    class Resp:
        status_code = 200
    monkeypatch.setattr(ft, "http_post", lambda *a, **kw: Resp())
    ft.send_webhook(url, [weird_report()])
    captured = capsys.readouterr()
    assert "SECRETTOKEN" not in captured.out + captured.err
    assert "Webhook sent" in captured.out


def test_signing_never_prints_private_key(monkeypatch, capsys):
    pytest.importorskip("cryptography")
    ft._QUIET = False
    monkeypatch.delenv("FLARETRACER_SIGN_KEY", raising=False)
    sig = ft.sign_data(b"report")
    assert sig
    captured = capsys.readouterr()
    assert "Generated signing key" not in captured.out
    assert "one-off signing key" in captured.out
    with pytest.raises(RuntimeError, match="not valid hex"):
        ft.sign_data(b"report", key_hex="zz-secret-value")


# --- CF range cache -----------------------------------------------------------

def test_cf_cache_ttl_corrupt_and_refresh(tmp_path, monkeypatch):
    cache = tmp_path / "cf-ranges.txt"
    monkeypatch.setattr(ft, "CF_RANGES_CACHE", cache)
    monkeypatch.setattr(ft, "CACHE_DIR", tmp_path)
    cache.write_text("104.16.0.0/13\ngarbage-line\n999.0.0.0/8\n")
    calls = []
    monkeypatch.setattr(ft, "_download_cf_ranges",
                        lambda: calls.append(1) or ["103.21.244.0/22"])
    # Fresh cache: corrupt lines dropped, no download.
    assert ft.load_cf_ranges() == ["104.16.0.0/13"]
    assert calls == []
    # Stale cache: refresh attempted.
    old = time.time() - ft.CF_CACHE_TTL_SECONDS - 10
    os.utime(cache, (old, old))
    assert ft.load_cf_ranges() == ["103.21.244.0/22"]
    assert calls == [1]
    # Force refresh even when fresh.
    assert ft.load_cf_ranges(force_update=True) == ["103.21.244.0/22"]
    assert calls == [1, 1]
    # All-corrupt cache + failed download -> built-in fallback.
    cache.write_text("garbage\nmore garbage\n")
    monkeypatch.setattr(ft, "_download_cf_ranges", lambda: [])
    assert ft.load_cf_ranges(force_update=True) == list(ft.CF_RANGES_FALLBACK)


def test_is_cf_ip_uses_given_cidrs():
    assert ft.is_cf_ip("104.16.0.1", ["104.16.0.0/13"])
    assert not ft.is_cf_ip("104.16.0.1", ["103.21.244.0/22"])
    assert ft.is_cf_ip("104.16.0.1", ["104.16.0.0/13"])


# --- caps / wildcard ----------------------------------------------------------

def test_caps():
    names = [f"h{i}.example.com" for i in range(3000)]
    assert len(ft.clean_names(names, "example.com")) == ft.MAX_PROVIDER_NAMES
    ips = [f"8.8.{i // 256}.{i % 256}" for i in range(3000)]
    assert len(ft.clean_ips(ips)) == ft.MAX_PROVIDER_IPS
    with pytest.raises(SystemExit):
        ft.main(["-t", "example.com", "--confirm-scope", "--workers", "0"])
    with pytest.raises(SystemExit):
        ft.main(["-t", "example.com", "--confirm-scope", "--workers", "999"])
    with pytest.raises(SystemExit):
        ft.main(["-t", "example.com", "--confirm-scope", "--batch-concurrency", "99"])


def test_wildcard_filtering():
    records = [
        {"host": "www.example.com", "ip": "93.184.216.34", "type": "A"},
        {"host": "random.example.com", "ip": "93.184.216.34", "type": "A"},
        {"host": "real.example.com", "ip": "8.8.8.8", "type": "A"},
    ]
    kept, filtered = ft.filter_wildcard_records(
        records, {"93.184.216.34"}, protected_names={"www.example.com"})
    assert filtered == ["random.example.com"]
    assert {r["host"] for r in kept} == {"www.example.com", "real.example.com"}


# --- machine-readable stdout / no-color ---------------------------------------

def _mock_scan(monkeypatch):
    monkeypatch.setattr(ft, "load_cf_ranges", lambda force_update=False: ["104.16.0.0/13"])
    monkeypatch.setattr(ft, "scan_domain",
                        lambda *a, **kw: weird_report())
    if ft.requests is None:
        monkeypatch.setattr(ft, "requests", object())
    if ft.dns is None:
        monkeypatch.setattr(ft, "dns", object())


@pytest.mark.parametrize("fmt,check", [
    ("json", lambda out: json.loads(out)["tool"] == "FlareTracer"),
    ("sarif", lambda out: json.loads(out)["version"] == "2.1.0"),
    ("csv", lambda out: out.startswith("target,ip,")),
    ("md", lambda out: out.startswith("# FlareTracer v5.1.1")),
    ("nuclei", lambda out: out.startswith("id: flaretracer-")),
])
def test_machine_stdout_not_polluted(monkeypatch, capsys, fmt, check):
    _mock_scan(monkeypatch)
    rc = ft.main(["-t", "example.com", "--confirm-scope", "--output", fmt])
    captured = capsys.readouterr()
    assert check(captured.out), captured.out[:200]
    assert "LEGAL" not in captured.out  # banner/diagnostics went to stderr
    assert "LEGAL" in captured.err
    assert rc == 0


def test_pdf_stdout_is_binary(monkeypatch, capsysbinary):
    pytest.importorskip("reportlab")
    _mock_scan(monkeypatch)
    rc = ft.main(["-t", "example.com", "--confirm-scope", "--output", "pdf"])
    captured = capsysbinary.readouterr()
    assert captured.out.startswith(b"%PDF")
    assert b"LEGAL" not in captured.out
    assert rc == 0


def test_no_color_plain(monkeypatch, capsys):
    _mock_scan(monkeypatch)
    rc = ft.main(["-t", "example.com", "--confirm-scope", "--no-color",
                  "--output", "json"])
    captured = capsys.readouterr()
    assert "\x1b[" not in captured.err
    assert json.loads(captured.out)
    assert rc == 0


def test_requirements_match_imports():
    req = (STAGE / "requirements.txt").read_text()
    for pkg in ("requests", "urllib3", "dnspython", "rich", "PySocks"):
        assert pkg in req
    assert "# reportlab" in req and "# cryptography" in req


def test_direct_dns_failure_falls_back_to_doh(monkeypatch):
    ft._TOR_MODE = False

    class BrokenResolver:
        def resolve(self, *args, **kwargs):
            raise OSError("direct DNS blocked")

    monkeypatch.setattr(ft, "_resolver", lambda: BrokenResolver())
    monkeypatch.setattr(
        ft, "_doh_answers",
        lambda hostname, qtype: ["93.184.216.34"] if qtype == "A" else [])
    assert ft.resolve_records("example.com") == [
        {"host": "example.com", "ip": "93.184.216.34", "type": "A"}]

def test_v510_review_fixes():
    assert ft._host_in_scope("api.example.com", "example.com")
    assert not ft._host_in_scope("evil-example.com", "example.com")
    assert ft._cert_name_matches("*.example.com", "api.example.com")
    assert not ft._cert_name_matches("*.example.com", "a.b.example.com")
    assert not ft._cert_matches_host({"subject":"CN=notexample.com","san":"DNS:notexample.com"}, ("example.com",))
    assert ft._dedupe_label("Hostinger CDN (hcdn)", "Hostinger CDN (hcdn) | WAF") == "Hostinger CDN (hcdn) | WAF"
    assert ft.passive_score(["dns"]) > ft.passive_score(["AnubisDB"])
    assert ft.passive_score(["dns","crt.sh","CertSpotter"]) <= 75
    assert ft.fingerprint_asn_cdn("AS47583 Hostinger") == "Hostinger (provider)"


def test_hostinger_provider_not_cdn():
    assert ft.fingerprint_asn_cdn("47583 HOSTINGER MY") == "Hostinger (provider)"


def test_candidate_diagnostics_preserved():
    c = ft.normalize_candidate({"ip": "8.8.8.8", "provider": "Hostinger (provider)",
        "verification_status": "TLS_FAILED", "rejection_reason": "no cert",
        "diagnostics": [{"host": "example.com", "ip_version": 6}]})
    assert c["verification_status"] == "TLS_FAILED" and c["diagnostics"][0]["ip_version"] == 6


def test_cloudflare_asn_outside_ranges_is_cdn():
    assert ft.fingerprint_asn_cdn("AS13335 LOVABLE-APP").startswith("Cloudflare")
    assert ft.fingerprint_asn_cdn("AS133350 Example") == ""


def test_passive_verify_command_format():
    assert ft._format_curl_cmd("www.example.com", "2a07:8240::204") == \
        "curl -sk --resolve www.example.com:443:[2a07:8240::204] https://www.example.com/"


def test_serverless_detection():
    assert ft.fingerprint_asn_cdn("AS13335 LOVABLE-APP").startswith("Cloudflare Serverless")
    is_cdn, name = ft.fingerprint_cdn_from_headers(
        {"cf-ray": "abc", "x-deployment-id": "d1", "server": "cloudflare"})
    assert is_cdn and "Serverless" in name
    is_cdn, name = ft.fingerprint_cdn_from_headers({"server": "cloudflare", "cf-ray": "x"})
    assert is_cdn and name == "Cloudflare"


def test_paas_render_not_cdn_edge():
    # wormgpt.co regression: Render ASN behind Cloudflare is PAAS_EDGE,
    # never CDN_EDGE (Cloudflare) by baseline-header override.
    assert ft.fingerprint_asn_paas("AS397273 Render") == "Render"
    assert ft.fingerprint_asn_cdn("AS397273 Render") == "Render (PaaS)"
    assert ft.fingerprint_paas_from_headers({"rndr-id": "x"}) == "Render"
    is_cdn, name = ft.fingerprint_cdn_from_headers({"rndr-id": "x", "server": "cloudflare", "cf-ray": "y"})
    assert is_cdn and name == "Cloudflare"  # baseline front door still CF
    is_cdn, name = ft.fingerprint_cdn_from_headers({"rndr-id": "x"})
    assert not is_cdn and "Render" in name

def test_does_calibrated_scoring():
    strong = ft.does_score(["tls_san_exact","validator_echo","favicon_echo"], ["dns","crt.sh"])
    assert strong["verdict"] == "CONFIRMED" and strong["probability"] >= 0.9
    weak = ft.does_score(["passive_dns"], ["AnubisDB"])
    assert weak["verdict"] == "UNLIKELY"
    cdn = ft.does_score(["cdn_asn","serverless"], ["dns"])
    assert cdn["probability"] < 0.05
    # correlated application echoes discounted vs independent clusters
    corr = ft.does_score(["html_echo","favicon_echo","validator_echo"], [])
    indep = ft.does_score(["tls_san_exact","html_echo","timing_echo"], [])
    assert indep["probability"] > corr["probability"]
    assert ft.passive_score(["dns"]) > ft.passive_score(["AnubisDB"])

def test_paas_cloudflare_cooccur_and_asn_override():
    # Candidate response with BOTH PaaS + Cloudflare headers: PAAS_EDGE
    # origin retained, not CDN_EDGE. Baseline front door stays Cloudflare.
    is_cdn, name = ft.fingerprint_cdn_from_headers(
        {"rndr-id": "x", "server": "cloudflare", "cf-ray": "y"}, candidate=True)
    assert not is_cdn and "Render" in name and "PaaS" in name
    is_cdn, name = ft.fingerprint_cdn_from_headers(
        {"rndr-id": "x", "server": "cloudflare", "cf-ray": "y"})
    assert is_cdn and name == "Cloudflare"
    # ASN number authoritative over org-name words both ways.
    assert ft.fingerprint_asn_cdn("AS397273 Render via Cloudflare") == "Render (PaaS)"
    assert ft.fingerprint_asn_paas("AS397273 Cloudflare") == "Render"
    assert ft.fingerprint_asn_cdn("AS13335 Render") == "Cloudflare"
    assert ft.fingerprint_asn_paas("AS13335 Render") == ""
    assert ft.fingerprint_asn_cdn("AS47583 Hostinger Cloudflare") == "Hostinger (provider)"
    # Field names survive normalization.
    c = ft.normalize_candidate({"ip": "8.8.8.8", "paas_provider": "Render",
        "edge_type": "PAAS_EDGE", "does_probability": 0.5,
        "does_verdict": "CANDIDATE", "does_reasons": ["x"]})
    assert c["paas_provider"] == "Render" and c["edge_type"] == "PAAS_EDGE"
    assert c["does_probability"] == 0.5 and c["does_verdict"] == "CANDIDATE"

def test_wormgpt_e2e_header_only_paas_asn_unknown(monkeypatch):
    # e2e: Render IP behind Cloudflare, ASN lookup FAILED (UNKNOWN),
    # header-only PaaS evidence must retain it as PAAS_EDGE potential,
    # never CDN_EDGE. candidate=True wiring exercised via active_verify.
    monkeypatch.setattr(ft, "https_get_sni", lambda ip, host, path="/", timeout=6.0:
        (200, {"server": "cloudflare", "cf-ray": "x", "rndr-id": "y",
               "x-render-origin-server": "z"}, b"<html>worm</html>", None))
    monkeypatch.setattr(ft, "_get_cert_der", lambda *a, **k: None)
    v = ft.active_verify_ip("216.24.57.1", "wormgpt.co", "", {}, None, {},
        False, None, {"html": .4, "ssl": .3, "header": .1, "favicon": .2,
        "confirm": 85, "potential": 50}, {"216.24.57.1"}, True, ["dns"])
    assert not v["cdn_edge"] and v["paas_provider"] == "Render"
    assert v["edge_type"] == "PAAS_EDGE"
    # serverless explicit marker still wins over PaaS headers
    is_cdn, name = ft.fingerprint_cdn_from_headers(
        {"rndr-id": "y", "x-deployment-id": "d", "cf-ray": "x"}, candidate=True)
    assert not is_cdn and "Render" in name  # generic deployment id != serverless
    is_cdn, name = ft.fingerprint_cdn_from_headers(
        {"server": "lovable", "rndr-id": "y", "cf-ray": "x"}, candidate=True)
    assert is_cdn and "Serverless" in name

def test_json_report_paas_fields():
    rep = ft.ScanReport(target="wormgpt.co", generated_at="2026-12-15T00:00:00+00:00",
        target_ips=["216.24.57.1"], behind_cdn=True, cdn_type="Cloudflare",
        candidates=[{"ip": "216.24.57.1", "paas_provider": "Render",
            "edge_type": "PAAS_EDGE", "asn_unknown": True,
            "classification": "PAAS_EDGE", "does_probability": 0.5,
            "does_verdict": "CANDIDATE", "does_reasons": ["paas_header_echo:+0.80"]}],
        potential_origins=[{"ip": "216.24.57.1", "edge_type": "PAAS_EDGE"}],
        verified_origins=[], waf_notes="", favicon={}, js_endpoints=[],
        neighbor_ips=[], source_status={}, resolved_subdomains=[], new_origins_alert=[])
    data = json.loads(json.dumps(ft.report_to_dict(rep)))
    c = data["candidates"][0]
    assert c["paas_provider"] == "Render" and c["edge_type"] == "PAAS_EDGE"
    assert c["asn_unknown"] is True and c["does_verdict"] == "CANDIDATE"
    assert c["does_probability"] == 0.5
    assert c["does_reasons"] == ["paas_header_echo:+0.80"]
    assert c["is_cdn"] is False
    assert data["potential_origins"][0]["edge_type"] == "PAAS_EDGE"


def test_passive_asn_failure_retention_and_offline_paas(monkeypatch):
    # Passive (no --active) + ASN lookup failure: known Render prefix is
    # retained PAAS_EDGE via offline table; an unknown target IP behind
    # Cloudflare is retained unverified, never silently CDN_FILTERED.
    monkeypatch.setattr(ft, "resolve_records", lambda target: [
        {"host": target, "ip": "216.24.57.1", "type": "A"},
        {"host": target, "ip": "203.0.113.10", "type": "A"}])
    class Resp:
        headers = {"server": "cloudflare", "cf-ray": "x"}
        text = "<html>worm</html>"
    monkeypatch.setattr(ft, "http_get", lambda *a, **k: Resp())
    monkeypatch.setattr(ft, "get_favicon_hashes_from_url", lambda url: {})
    for name in ("src_crtsh","src_certspotter","src_anubisdb","src_rapiddns",
                 "src_hackertarget","src_alienvault","src_viewdns","src_urlscan",
                 "src_wayback","src_spf_mx","src_subdomaincenter",
                 "src_threatminer","src_commoncrawl"):
        monkeypatch.setattr(ft, name, lambda target: ([], []))
    monkeypatch.setattr(ft, "resolve_bulk", lambda names, workers=8: [
        {"host": "wormgpt.co", "ip": "216.24.57.1", "type": "A"},
        {"host": "wormgpt.co", "ip": "203.0.113.10", "type": "A"}])
    monkeypatch.setattr(ft, "asn_lookup", lambda ip: "UNKNOWN")
    monkeypatch.setattr(ft, "check_history_and_save", lambda *a, **k: [])
    args = types.SimpleNamespace(active=False, strict_passive=False,
        dnsdumpster_key="", censys_token="", shodan_key="",
        securitytrails_key="", js_recon=False, resolve_subdomains=False,
        wordlist="", workers=2, asn=True, shodan_internetdb=False,
        ports=False, profile="balanced", scan_neighbors=False, no_cache=True)
    profile = {"html": .4, "ssl": .3, "header": .1, "favicon": .2,
               "confirm": 85, "potential": 50}
    rep = ft.scan_domain("wormgpt.co", [], args, profile, [])
    by_ip = {c["ip"]: c for c in rep.candidates}
    render = by_ip["216.24.57.1"]
    assert render["is_cdn"] is False
    assert render["paas_provider"] == "Render"
    assert render["edge_type"] == "PAAS_EDGE"
    assert render["classification"] == "PAAS_EDGE"
    assert render["cdn_evidence"] == "paas_prefix_offline:Render"
    unknown = by_ip["203.0.113.10"]
    assert unknown["is_cdn"] is False
    assert unknown["verification_status"] == "ASN_UNKNOWN_RETAINED"
    assert unknown["classification"] == "potential_origin_candidate"
    potential_ips = {c["ip"] for c in rep.potential_origins}
    assert {"216.24.57.1", "203.0.113.10"} <= potential_ips
    data = json.loads(json.dumps(ft.report_to_dict(rep)))
    jc = {c["ip"]: c for c in data["candidates"]}
    assert jc["216.24.57.1"]["is_cdn"] is False
    assert "does_probability" in jc["216.24.57.1"]
    assert isinstance(jc["216.24.57.1"]["does_reasons"], list)
    assert ft.fingerprint_paas_prefix("216.24.57.1") == "Render"
    assert ft.fingerprint_paas_prefix("203.0.113.10") == ""


def test_active_paas_candidate_1003_fields_consistent(monkeypatch):
    # wormgpt.live regression: Render candidate (URLScanFavicon) whose
    # direct probe returns Cloudflare 1003 was retained in potential
    # list with score 23.1 but is_cdn=True, does_probability=0.0 and a
    # CDN rejection reason. Retained PaaS fields must agree.
    monkeypatch.setattr(ft, "resolve_records", lambda target: [
        {"host": target, "ip": "203.0.113.5", "type": "A"}])
    class Resp:
        status_code = 200
        headers = {"server": "cloudflare", "cf-ray": "x"}
        text = "<html>worm</html>"
    monkeypatch.setattr(ft, "http_get", lambda *a, **k: Resp())
    monkeypatch.setattr(ft, "get_favicon_hashes_from_url",
        lambda url: {"sha256": "a" * 64, "mmh3": "1", "md5": "b" * 32})
    for name in ("src_crtsh","src_certspotter","src_anubisdb","src_rapiddns",
                 "src_hackertarget","src_alienvault","src_viewdns","src_urlscan",
                 "src_wayback","src_spf_mx","src_subdomaincenter",
                 "src_threatminer","src_commoncrawl"):
        monkeypatch.setattr(ft, name, lambda target: ([], []))
    monkeypatch.setattr(ft, "src_urlscan_favicon",
        lambda sha, target: ([target], ["216.24.57.1"]))
    monkeypatch.setattr(ft, "resolve_bulk", lambda names, workers=8: [
        {"host": "wormgpt.live", "ip": "203.0.113.5", "type": "A"}])
    monkeypatch.setattr(ft, "asn_lookup",
        lambda ip: "AS397273 Render" if ip == "216.24.57.1" else "AS13335 Cloudflare")
    monkeypatch.setattr(ft, "https_get_sni", lambda ip, host, path="/", timeout=6.0:
        (403, {"server": "cloudflare", "cf-ray": "x"},
         b"error code: 1003 direct ip access not allowed", None))
    monkeypatch.setattr(ft, "_get_cert_der", lambda *a, **k: None)
    monkeypatch.setattr(ft, "check_history_and_save", lambda *a, **k: [])
    args = types.SimpleNamespace(active=True, strict_passive=False,
        dnsdumpster_key="", censys_token="", shodan_key="",
        securitytrails_key="", js_recon=False, resolve_subdomains=False,
        wordlist="", workers=2, asn=True, shodan_internetdb=False,
        ports=False, profile="balanced", scan_neighbors=False, no_cache=True)
    profile = {"html": .4, "ssl": .3, "header": .1, "favicon": .2,
               "confirm": 85, "potential": 50}
    rep = ft.scan_domain("wormgpt.live", [], args, profile, [])
    render = {c["ip"]: c for c in rep.candidates}["216.24.57.1"]
    assert render["paas_provider"] == "Render"
    assert render["is_cdn"] is False and render["is_cf"] is False
    assert render["cdn_name"] == "" and render["cdn_edge"] is False
    assert render["classification"] == "PAAS_CANDIDATE"
    assert render["verification_status"] == "PAAS_CANDIDATE"
    assert render["score"] == 23.1
    assert render["does_probability"] == 0.231
    assert render["does_verdict"] == "UNLIKELY" and render["does_reasons"]
    assert "1003" not in render["rejection_reason"]
    assert "retained as PaaS candidate" in render["rejection_reason"]
    assert "216.24.57.1" in {c["ip"] for c in rep.potential_origins}


def test_favicon_and_history_sources(monkeypatch):
    seen = {}
    class Resp:
        status_code = 200
        def __init__(self, payload): self._p = payload
        def json(self): return self._p
    def fake_get(url, params=None, headers=None, timeout=0):
        seen[url] = params
        if "shodan" in url:
            return Resp({"matches": [{"ip_str": "93.184.216.35"}]})
        return Resp({"records": [{"values": [{"ip": "93.184.216.36"}]}]})
    monkeypatch.setattr(ft, "http_get", fake_get)
    assert ft.src_shodan_favicon("-12345", "k") == ["93.184.216.35"]
    assert seen["https://api.shodan.io/shodan/host/search"]["query"] == "http.favicon.hash:-12345"
    assert ft.src_securitytrails_history("example.com", "k") == ["93.184.216.36"]
    assert ft.src_shodan_favicon("bad", "k") == []


def test_html_similarity_and_san_count():
    assert ft._html_similarity("alpha beta gamma", "alpha beta gamma") == 100.0
    assert ft._html_similarity("alpha beta", "delta epsilon") < 50
    assert ft._cert_san_count({"san": "DNS:a.com, DNS:b.com"}) == 2
    assert ft.does_score(["bare_ip_divergence"], [])["probability"] > ft.does_score([], [])["probability"]


def test_free_sources_urlscan_threatminer_commoncrawl(monkeypatch):
    class Resp:
        status_code = 200
        text = '{"url": "https://api.example.com/x"}\nnot json\n'
        def __init__(self, payload=None): self._p = payload
        def json(self): return self._p
    def fake_get(url, params=None, headers=None, timeout=0):
        if "urlscan" in url:
            return Resp({"results": [{"page": {"domain": "www.example.com",
                                                "ip": "93.184.216.35"}}]})
        if "threatminer" in url:
            if params["rt"] == 2:
                return Resp({"results": [{"ip": "93.184.216.36",
                                           "domain": "example.com"}]})
            return Resp({"results": ["mail.example.com"]})
        return Resp()
    monkeypatch.setattr(ft, "http_get", fake_get)
    names, ips = ft.src_urlscan("example.com")
    assert names == ["www.example.com"] and ips == ["93.184.216.35"]
    names, ips = ft.src_urlscan_favicon("a" * 64, "example.com")
    assert ips == ["93.184.216.35"]
    assert ft.src_urlscan_favicon("bad", "example.com") == ([], [])
    names, ips = ft.src_threatminer("example.com")
    assert "mail.example.com" in names and ips == ["93.184.216.36"]
    assert ft.src_commoncrawl("example.com") == ["api.example.com"]
    assert ft.does_score(["internetdb_hostname"], [])["probability"] > \
        ft.does_score([], [])["probability"]
