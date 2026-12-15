"""Smoke tests for the consolidated FlareTracer v4.0.0 entry point."""

import flaretracer as app


def test_version_and_repo_are_consistent():
    assert app.VERSION == "4.0.0"
    assert app.GITHUB_REPO == "huzaifa818/FlareTracer"


def test_parser_program_name():
    assert app.build_parser().prog == "flaretracer"


def test_update_never_downgrades(tmp_path):
    lines = []
    result = app.run_update(
        tmp_path,
        fetcher=lambda: {"tag_name": "v3.3.0", "html_url": "https://example.invalid"},
        out=lines.append,
    )
    assert result == 0
    assert any("already the latest" in line for line in lines)
