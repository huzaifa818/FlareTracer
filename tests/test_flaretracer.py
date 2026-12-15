"""Focused tests for the FlareTracer v4.3.2 consolidation stage.

Covers: dependency-free --version/--help/--update/--self-test,
environment-only API keys (value flags rejected), --no-color and
--refresh-cf-ranges/--update-ranges parsing, update safety (official
remote, clean tracked tree, fast-forward only, never downgrade), and
version/branding consistency. Network and git are mocked; no target
is ever scanned.
"""
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

STAGE_DIR = Path(__file__).resolve().parents[1]
SCRIPT = STAGE_DIR / "flaretracer.py"


def load_module():
    spec = importlib.util.spec_from_file_location("flaretracer_stage", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses need the module registered
    spec.loader.exec_module(module)
    return module


ft = load_module()

# Runner that blocks every third-party dependency, then executes the
# script as __main__ with the given argv. Proves the dependency-free
# commands work even on a machine where the packages happen to exist.
BLOCKER = r"""
import importlib.abc, runpy, sys
BLOCKED = {"dns", "requests", "urllib3", "rich", "socks"}
class Blocker(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path=None, target=None):
        if name.split(".")[0] in BLOCKED:
            raise ImportError(f"blocked dependency: {name}")
        return None
sys.meta_path.insert(0, Blocker())
for name in list(sys.modules):
    if name.split(".")[0] in BLOCKED:
        del sys.modules[name]
script, argv = sys.argv[1], sys.argv[2:]
sys.argv = [script] + argv
runpy.run_path(script, run_name="__main__")
"""


def run_blocked(*argv, env_extra=None):
    env = dict(os.environ)
    env.pop("NO_COLOR", None)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-c", BLOCKER, str(SCRIPT), *argv],
        capture_output=True, text=True, timeout=60, env=env,
    )


# ---------------------------------------------------------------- version

def test_version_is_exactly_4_3_2_everywhere():
    assert ft.VERSION == "4.3.2"
    source = SCRIPT.read_text(encoding="utf-8")
    assert source.count('VERSION = "4.3.2"') == 1
    assert "v4.3.2" in ft.BANNER
    assert "FlareTracePro" not in source
    assert "flaretracepro" not in source
    assert ft.GITHUB_REPO == "huzaifa818/FlareTracer"
    assert ft.GITHUB_URL == "https://github.com/huzaifa818/FlareTracer"


def test_report_branding_and_information_uri():
    report = ft.ScanReport(
        target="example.com", generated_at="2026-12-15T00:00:00+00:00",
        target_ips=["192.0.2.1"], behind_cdn=True, cdn_type="Cloudflare",
        waf_notes="", favicon={}, source_status={}, resolved_subdomains=[],
        candidates=[], potential_origins=[], verified_origins=[],
        new_origins_alert=[],
    )
    data = ft.report_to_dict(report)
    assert data["tool"] == "FlareTracer"
    assert data["version"] == "4.3.2"
    sarif = json.loads(ft.render_sarif([report]))
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] == "FlareTracer"
    assert driver["version"] == "4.3.2"
    assert driver["informationUri"] == "https://github.com/huzaifa818/FlareTracer"
    assert ft.render_markdown([report]).startswith("# FlareTracer v4.3.2 Report")
    html = ft.render_html([report])
    assert "<title>FlareTracer Report</title>" in html
    assert "FLARETRACER v4.3.2" in html


# ------------------------------------------------- dependency-free commands

def test_version_without_dependencies():
    result = run_blocked("--version")
    assert result.returncode == 0
    assert result.stdout.strip() == "FlareTracer 4.3.2"


def test_help_without_dependencies():
    result = run_blocked("--help")
    assert result.returncode == 0
    for expected in ("--update", "--no-color", "--refresh-cf-ranges",
                     "--update-ranges", "SHODAN_KEY", "CENSYS_TOKEN",
                     "SECURITYTRAILS_KEY", "huzaifa818/FlareTracer"):
        assert expected in result.stdout
    for forbidden in ("--shodan-key", "--censys-token", "--securitytrails-key"):
        assert forbidden not in result.stdout


def test_self_test_without_dependencies():
    result = run_blocked("--self-test")
    assert result.returncode == 0
    assert "Self-test passed (v4.3.2)" in result.stdout


def test_scan_without_dependencies_fails_with_guidance():
    result = run_blocked("-t", "example.com", "--confirm-scope")
    assert result.returncode == 2
    assert "pip install -r requirements.txt" in result.stderr


# ------------------------------------------------------- env-only API keys

@pytest.mark.parametrize("flag", ["--shodan-key", "--censys-token",
                                  "--securitytrails-key"])
def test_api_key_value_flags_are_rejected(flag):
    result = run_blocked(flag, "secret-value", "-t", "example.com",
                         "--confirm-scope")
    assert result.returncode == 2
    assert "unrecognized arguments" in result.stderr
    assert "secret-value" not in result.stdout


def test_api_keys_come_from_environment_only(monkeypatch):
    monkeypatch.setenv("SHODAN_KEY", "shodan-from-env")
    monkeypatch.setenv("CENSYS_TOKEN", "censys-from-env")
    monkeypatch.setenv("SECURITYTRAILS_KEY", "st-from-env")
    args = ft.build_parser().parse_args([])
    assert args.shodan_key == "shodan-from-env"
    assert args.censys_token == "censys-from-env"
    assert args.securitytrails_key == "st-from-env"


def test_api_keys_default_to_none_without_environment(monkeypatch):
    for name in ("SHODAN_KEY", "CENSYS_TOKEN", "SECURITYTRAILS_KEY"):
        monkeypatch.delenv(name, raising=False)
    args = ft.build_parser().parse_args([])
    assert args.shodan_key is None
    assert args.censys_token is None
    assert args.securitytrails_key is None


# ------------------------------------------------------------ flag parsing

def test_no_color_and_refresh_cf_ranges_flags():
    args = ft.build_parser().parse_args(["--no-color", "--refresh-cf-ranges"])
    assert args.no_color is True
    assert args.refresh_cf_ranges is True
    alias = ft.build_parser().parse_args(["--update-ranges"])
    assert alias.refresh_cf_ranges is True


def test_plain_console_strips_markup_and_colour(capsys):
    console = ft._PlainConsole()
    console.print("[bold red]FlareTracer[/bold red] v4.3.2")
    console.rule("[bold blue]Scanning[/bold blue]")
    out = capsys.readouterr().out
    assert out == "FlareTracer v4.3.2\n--- Scanning ---\n"
    assert "\x1b[" not in out


def test_update_must_be_used_on_its_own(capsys):
    with pytest.raises(SystemExit) as excinfo:
        ft.main(["--update", "-t", "example.com"])
    assert excinfo.value.code == 2
    assert "--update must be used on its own" in capsys.readouterr().err


# ------------------------------------------------------------------ update

def release(tag, url=None):
    return {"tag_name": tag,
            "html_url": url or f"https://github.com/huzaifa818/FlareTracer/releases/tag/{tag}"}


def test_update_non_git_reports_newer_release(tmp_path):
    lines = []
    rc = ft.run_update(tmp_path, fetcher=lambda: release("v9.9.9"),
                       out=lines.append)
    text = "\n".join(lines)
    assert rc == 0
    assert "v4.3.2 -> v9.9.9" in text
    assert "https://github.com/huzaifa818/FlareTracer/releases/tag/v9.9.9" in text
    assert "cannot auto-update" in text


def test_update_non_git_up_to_date(tmp_path):
    lines = []
    rc = ft.run_update(tmp_path, fetcher=lambda: release("v4.3.2"),
                       out=lines.append)
    assert rc == 0
    assert "Already up to date: v4.3.2" in "\n".join(lines)


def test_update_never_downgrades(tmp_path):
    lines = []
    rc = ft.run_update(tmp_path, fetcher=lambda: release("v3.2.2"),
                       out=lines.append)
    text = "\n".join(lines)
    assert rc == 0
    assert "newer than the latest release" in text
    assert "never downgrades" in text


def test_update_non_git_network_failure(tmp_path):
    def boom():
        raise OSError("no network")
    lines = []
    rc = ft.run_update(tmp_path, fetcher=boom, out=lines.append)
    text = "\n".join(lines)
    assert rc == 1
    assert "Could not reach GitHub" in text
    assert "https://github.com/huzaifa818/FlareTracer/releases" in text


def test_update_rejects_untrusted_release_url(tmp_path):
    lines = []
    rc = ft.run_update(
        tmp_path,
        fetcher=lambda: release("v9.9.9", url="https://evil.example/x"),
        out=lines.append)
    text = "\n".join(lines)
    assert rc == 0
    assert "evil.example" not in text
    assert "https://github.com/huzaifa818/FlareTracer/releases/tag/v9.9.9" in text


class FakeGit:
    """Mocked git runner recording every command it is asked to run."""

    def __init__(self, remote="https://github.com/huzaifa818/FlareTracer.git",
                 status="", pull_rc=0, pull_out="Already up to date."):
        self.remote, self.status = remote, status
        self.pull_rc, self.pull_out = pull_rc, pull_out
        self.calls = []

    def __call__(self, cmd, capture_output=True, text=True, timeout=None):
        self.calls.append(cmd)
        args = cmd[3:]
        if args[:2] == ["remote", "get-url"]:
            return subprocess.CompletedProcess(cmd, 0, self.remote + "\n", "")
        if args[:1] == ["status"]:
            return subprocess.CompletedProcess(cmd, 0, self.status, "")
        if args[:1] == ["pull"]:
            return subprocess.CompletedProcess(
                cmd, self.pull_rc, self.pull_out,
                "" if self.pull_rc == 0 else "fatal: not possible to fast-forward")
        raise AssertionError(f"unexpected git command: {cmd}")

    @property
    def pulled(self):
        return any(call[3:4] == ["pull"] for call in self.calls)


def make_clone(tmp_path, version="4.3.2"):
    (tmp_path / ".git").mkdir()
    (tmp_path / "flaretracer.py").write_text(
        f'VERSION = "{version}"\n', encoding="utf-8")
    return tmp_path


def test_update_git_clone_fast_forward_pull(tmp_path):
    make_clone(tmp_path)
    git = FakeGit()
    lines = []
    rc = ft.run_update(tmp_path, runner=git,
                       fetcher=lambda: release("v9.9.9"), out=lines.append)
    text = "\n".join(lines)
    assert rc == 0
    assert git.pulled
    pull_cmd = [c for c in git.calls if c[3:4] == ["pull"]][0]
    assert pull_cmd[3:] == ["pull", "--ff-only"]
    assert "Updated: v4.3.2 -> v4.3.2" in text


def test_update_git_clone_untracked_files_do_not_block(tmp_path):
    make_clone(tmp_path)
    git = FakeGit(status="?? report.json\n")
    rc = ft.run_update(tmp_path, runner=git,
                       fetcher=lambda: release("v9.9.9"), out=lambda line: None)
    assert rc == 0
    assert git.pulled


def test_update_git_clone_refuses_tracked_local_changes(tmp_path):
    make_clone(tmp_path)
    git = FakeGit(status=" M flaretracer.py\n")
    lines = []
    rc = ft.run_update(tmp_path, runner=git,
                       fetcher=lambda: release("v9.9.9"), out=lines.append)
    assert rc == 1
    assert not git.pulled
    assert "will not be overwritten" in "\n".join(lines)


def test_update_git_clone_refuses_non_official_remote(tmp_path):
    make_clone(tmp_path)
    git = FakeGit(remote="https://github.com/someone-else/FlareTracer.git")
    lines = []
    rc = ft.run_update(tmp_path, runner=git,
                       fetcher=lambda: release("v9.9.9"), out=lines.append)
    assert rc == 1
    assert not git.pulled
    assert "does not point at the official FlareTracer" in "\n".join(lines)


def test_update_git_clone_up_to_date_skips_pull(tmp_path):
    make_clone(tmp_path)
    git = FakeGit()
    lines = []
    rc = ft.run_update(tmp_path, runner=git,
                       fetcher=lambda: release("v4.3.2"), out=lines.append)
    assert rc == 0
    assert not git.pulled
    assert "Already up to date" in "\n".join(lines)


def test_update_git_pull_failure_reports_unchanged(tmp_path):
    make_clone(tmp_path)
    git = FakeGit(pull_rc=1, pull_out="")
    lines = []
    rc = ft.run_update(tmp_path, runner=git,
                       fetcher=lambda: release("v9.9.9"), out=lines.append)
    assert rc == 1
    assert "Your files were not changed" in "\n".join(lines)


def test_parse_version():
    assert ft._parse_version("v4.3.2") == (4, 3, 2)
    assert ft._parse_version("4.3.2") == (4, 3, 2)
    assert ft._parse_version("v4.3") == (4, 3)
    assert ft._parse_version("") is None
    assert ft._parse_version(None) is None
    assert ft._parse_version("release-x") is None


# ------------------------------------------------------------- regressions

def test_clean_names_rejects_injection_and_foreign_names():
    names = ["api.example.com", "evil\r\nInjected: x.example.com",
             "a b.example.com", "other.com", "*.wild.example.com",
             "_dmarc.example.com"]
    assert ft.clean_names(names, "example.com") == [
        "_dmarc.example.com", "api.example.com", "wild.example.com"]


def test_is_cf_ip_handles_mixed_ip_versions():
    cidrs = ["104.16.0.0/13", "2606:4700::/32"]
    ft._cf_networks = None
    try:
        assert ft.is_cf_ip("104.16.0.1", cidrs) is True
        assert ft.is_cf_ip("2606:4700::1", cidrs) is True
        assert ft.is_cf_ip("8.8.8.8", cidrs) is False
        assert ft.is_cf_ip("not-an-ip", cidrs) is False
    finally:
        ft._cf_networks = None


def test_csv_formula_injection_guard():
    assert ft._csv_safe("=2+2") == "'=2+2"
    assert ft._csv_safe("@SUM(A1)") == "'@SUM(A1)"
    assert ft._csv_safe("AS13335 Cloudflare") == "AS13335 Cloudflare"
    assert ft._csv_safe(65.0) == 65.0


def test_requirements_match_imports():
    requirements = (STAGE_DIR / "requirements.txt").read_text(encoding="utf-8")
    for package in ("requests", "urllib3", "dnspython", "rich", "PySocks"):
        assert package in requirements
    # Present in the source requirements but never imported by the code.
    assert "reportlab" not in requirements
    assert "cryptography" not in requirements


def test_machine_readable_stdout_is_not_polluted(monkeypatch, capsys):
    report = ft.ScanReport(
        target="example.com", generated_at="2026-12-15T00:00:00+00:00",
        target_ips=["192.0.2.1"], behind_cdn=False, cdn_type="",
        waf_notes="", favicon={}, source_status={}, resolved_subdomains=[],
        candidates=[], potential_origins=[{"ip": "192.0.2.1"}],
        verified_origins=[], new_origins_alert=[],
    )
    monkeypatch.setattr(ft, "_MISSING_DEPS", [])
    monkeypatch.setattr(ft, "load_cf_ranges", lambda force_update=False: ["104.16.0.0/13"])
    monkeypatch.setattr(ft, "scan_domain", lambda target, cidrs, args: report)
    rc = ft.main(["-t", "example.com", "--confirm-scope", "--output", "json"])
    captured = capsys.readouterr()
    assert rc == 0
    data = json.loads(captured.out)
    assert data["reports"][0]["tool"] == "FlareTracer"
    assert "LEGAL" not in captured.out
    assert "LEGAL" not in captured.err
