"""Cold-install data-root resolution: every surface follows ``settings.data_root``."""
from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner


def test_probes_detection_and_kev_follow_configured_data_root(tmp_path, monkeypatch):
    from nexus import preflight
    from nexus.config import settings
    from nexus.ingest import kev
    from nexus.tools import detection_tools

    data_root = tmp_path / "custom-data"
    home = tmp_path / "empty-home"
    monkeypatch.setattr(settings, "data_root", data_root)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))

    assert preflight._triage_probe() == (False, str(data_root / "triage"))
    triage = data_root / "triage"
    triage.mkdir(parents=True)
    (triage / "known_good.db").write_text("present", encoding="utf-8")
    assert preflight._triage_probe() == (True, str(triage))

    assert detection_tools._index_dir() == data_root / "detection-index"
    assert detection_tools._index_dir().is_dir()
    assert kev._kev_catalog_path() == data_root / "kev_catalog.json"


def test_config_show_prints_configured_data_root(tmp_path, monkeypatch):
    from nexus.cli.main import app
    from nexus.config import settings

    data_root = tmp_path / "custom-data"
    monkeypatch.setattr(settings, "data_root", data_root)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "empty-home"))
    result = CliRunner().invoke(app, ["config", "--show"])
    assert result.exit_code == 0, result.output
    assert f"Data root: {data_root}" in result.output
