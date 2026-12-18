"""Regression: CLI `case init` writes the default investigation mode.

The Examiner Portal's Steer Chat disables the composer while a case's mode is
unresolved (`api_get_case_mode` returns ""). A case created through the CLI
without `investigation_mode` in CASE.yaml therefore could not use live chat in
the UI even though every CLI mode ran. New CLI cases default to Mode 1 (LLM),
matching seed cases; the wizard/API can still set Modes 2/3 before work starts.
"""
from __future__ import annotations

import yaml
from typer.testing import CliRunner

from nexus.cli.main import app as cli_app


def test_case_init_writes_default_mode_1_and_scheme(tmp_path, monkeypatch):
    cases_root = tmp_path / "cases"
    cases_root.mkdir(exist_ok=True)
    monkeypatch.setenv("NEXUS_CASES_ROOT", str(cases_root))
    monkeypatch.setenv("NEXUS_ACTIVE_CASE_FILE", str(tmp_path / "active_case"))
    from nexus.config import settings

    monkeypatch.setattr(settings, "cases_root", cases_root)

    res = CliRunner().invoke(cli_app, ["case", "init", "Mode Default", "--case-id", "CASE-MODE01"])
    assert res.exit_code == 0, res.output
    meta = yaml.safe_load((cases_root / "CASE-MODE01" / "CASE.yaml").read_text(encoding="utf-8"))
    assert meta["investigation_mode"] == "1"
    assert meta["mode_scheme"] == 2
