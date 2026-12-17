"""`nexus data download-rag` must call the tool synchronously (WO-1 regression).

The offload wrap registers tools async; the CLI resolves the original sync
callable through ``nexus.app.in_process_tool``. Reaching into
``server._tool_manager._tools[...].fn`` directly returns a coroutine and the
command silently no-ops.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from typer.testing import CliRunner


def test_data_download_rag_cli_calls_the_tool_synchronously(tmp_path, monkeypatch):
    from nexus.config import settings

    monkeypatch.setattr(settings, "data_root", tmp_path / "data")

    called: dict = {}
    import nexus.app as app_mod

    def fake_in_process_tool(server, name):
        def _call(**kwargs):
            called["name"] = name
            called["kwargs"] = kwargs
            return {"status": "ok", **kwargs}

        return _call

    monkeypatch.setattr(app_mod, "in_process_tool", fake_in_process_tool)

    from nexus.cli.main import app

    result = CliRunner().invoke(app, ["data", "download-rag"])
    assert result.exit_code == 0, result.output
    assert called.get("name") == "forensic_rag_download"
    assert called["kwargs"].get("force") is False
    assert "ok" in result.output

    result = CliRunner().invoke(app, ["data", "download-rag", "--force"])
    assert result.exit_code == 0, result.output
    assert called["kwargs"].get("force") is True


def test_data_download_rag_honors_configured_data_root(tmp_path, monkeypatch):
    from nexus.cli.main import app
    from nexus.config import settings

    data_root = tmp_path / "custom-data"
    chroma = data_root / "rag" / "chroma"
    chroma.mkdir(parents=True)
    (chroma / "marker").write_text("present", encoding="utf-8")
    home = tmp_path / "other-home"
    home.mkdir()
    monkeypatch.setattr(settings, "data_root", data_root)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    result = CliRunner().invoke(app, ["data", "download-rag"])
    assert result.exit_code == 0, result.output
    assert "already present:" in result.output
    assert str(chroma) in result.output


def test_triage_checksums_allow_optional_manifest_entries_not_downloaded(tmp_path):
    from nexus.triage.download import _verify_checksums

    good = tmp_path / "release"
    good.mkdir()
    known = b"known-good"
    context = b"context"
    (good / "known_good.db.zst").write_bytes(known)
    (good / "context.db.zst").write_bytes(context)
    (good / "checksums.sha256").write_text(
        f"{hashlib.sha256(known).hexdigest()}  known_good.db.zst\n"
        f"{hashlib.sha256(context).hexdigest()}  context.db.zst\n"
        f"{'a' * 64}  known_good_registry.db.zst\n"
        f"{'b' * 64}  licenses.tar.zst\n",
        encoding="utf-8",
    )
    assert _verify_checksums(good) is True

    # A downloaded asset whose hash disagrees with the manifest still fails closed.
    (good / "context.db.zst").write_bytes(b"tampered")
    assert _verify_checksums(good) is False


def test_data_download_rag_cli_exits_nonzero_when_download_fails(tmp_path, monkeypatch):
    from nexus.cli.main import app
    from nexus.config import settings

    monkeypatch.setattr(settings, "data_root", tmp_path / "data")
    import nexus.app as app_mod

    monkeypatch.setattr(
        app_mod,
        "in_process_tool",
        lambda server, name: lambda **kwargs: {"status": "failed", "error": "offline"},
    )
    result = CliRunner().invoke(app, ["data", "download-rag"])
    assert result.exit_code == 1, result.output
    assert "failed" in result.output


def test_data_download_triage_cli_exits_nonzero_when_download_fails(tmp_path, monkeypatch):
    from nexus.cli.main import app
    from nexus.config import settings

    monkeypatch.setattr(settings, "data_root", tmp_path / "data")
    import nexus.triage.download as triage_dl

    monkeypatch.setattr(triage_dl, "download_databases", lambda dest: False)
    result = CliRunner().invoke(app, ["data", "download-triage"])
    assert result.exit_code == 1, result.output
    assert "'ok': False" in result.output
