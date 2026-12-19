"""M1 Step 6: CLI --version, dynamic detection indexer version, and pytest markers."""
from __future__ import annotations

import re
from pathlib import Path

from typer.testing import CliRunner

import nexus
from nexus.cli.main import app

ROOT = Path(__file__).resolve().parents[1]


def test_cli_version_flag_prints_package_version_and_exits_zero():
    runner = CliRunner()
    for flag in ("--version", "-V"):
        result = runner.invoke(app, [flag])
        assert result.exit_code == 0, result.output
        assert f"dfir-nexus {nexus.__version__}" in result.output


def test_pyproject_version_matches_runtime_version():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert f'version = "{nexus.__version__}"' in text


def test_runtime_version_falls_back_to_installed_metadata_without_pyproject(tmp_path, monkeypatch):
    """An installed wheel has no repo pyproject.toml; version comes from package metadata."""
    import importlib.metadata

    monkeypatch.setattr(
        importlib.metadata,
        "version",
        lambda name: "1.0.0" if name == "dfir-nexus" else "other",
    )
    assert nexus._resolve_version(tmp_path / "missing-pyproject.toml") == "1.0.0"

    def _missing(name):
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(importlib.metadata, "version", _missing)
    assert nexus._resolve_version(tmp_path / "missing-pyproject.toml") == "0.0.0"


def _without_ansi(text: str) -> str:
    return re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text)


def test_cli_help_still_lists_commands_and_version_option():
    result = CliRunner().invoke(app, ["--help"])
    assert result.exit_code == 0, result.output
    output = _without_ansi(result.output)
    assert "--version" in output
    assert "approve" in output and "serve" in output


def test_detection_indexer_manifest_uses_dynamic_version(tmp_path: Path):
    from nexus.detection.indexer import DetectionIndexer

    indexer = DetectionIndexer(output_path=tmp_path / "idx")
    indexer._write_manifest()
    manifest = (tmp_path / "idx" / "manifest.json").read_text(encoding="utf-8")
    assert f"DFIR-Nexus DetectionIndexer v{nexus.__version__}" in manifest
    assert "v0.1.0" not in manifest


def test_pytest_markers_declared_in_pyproject():
    import tomllib

    with (ROOT / "pyproject.toml").open("rb") as fh:
        doc = tomllib.load(fh)
    markers = doc["tool"]["pytest"]["ini_options"]["markers"]
    names = {str(m).split(":", 1)[0].strip() for m in markers}
    assert {"slow", "integration", "live_es"} <= names
