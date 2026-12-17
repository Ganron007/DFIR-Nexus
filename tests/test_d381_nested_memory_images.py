"""D381: nested memory images and archive-expansion safety."""
from __future__ import annotations

import zipfile
from pathlib import Path

from nexus.langgraph import evidence_archives as ea
from nexus.langgraph import tool_lane as tl

REPO = Path(__file__).resolve().parents[1]


def _sparse(path: Path, size: int) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as fh:
        fh.truncate(size)
    return path


def _zip(path: Path, members: dict[str, bytes]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return path


def test_memory_images_finds_direct_nested_and_expanded(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(tl, "_MEMORY_MIN_BYTES", 1024)
    direct = _sparse(tmp_path / "direct.raw", 2048)
    memory = tmp_path / "memory"
    nested = _sparse(memory / "sub" / "mem.vmem", 2048)
    _sparse(memory / "sub" / "too-small.mem", 10)
    _sparse(memory / "disk.vhdx", 2048)

    assert tl._memory_images([str(direct)]) == [direct]
    found = tl._memory_images([str(memory)])
    assert found == [nested], found
    # A direct file reached twice (itself and through its folder) is planned once.
    assert tl._memory_images([str(nested), str(memory)]) == [nested]


def test_expanded_archive_tree_is_searched_for_nested_memory_images(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(tl, "_MEMORY_MIN_BYTES", 1024)
    monkeypatch.setattr(ea, "_seven_zip", lambda: None)
    source = tmp_path / "staged"
    _zip(source / "mem.zip", {"memory/deep/mem.raw": b"\0" * 2048})
    case = tmp_path / "CASE-D381"
    record = ea.expand_archives([str(source)], case)[0]
    assert record["status"] == "OK", record
    root = Path(record["root"])
    assert root.is_relative_to(case / "evidence" / "_expanded")
    assert not root.is_relative_to(REPO / "Evidence-files")
    image = root / "memory" / "deep" / "mem.raw"
    assert image.is_file()
    assert tl._memory_images([str(root)]) == [image]
    # The staged source folder was read only; no expansion was written beside it.
    assert [p.name for p in source.iterdir()] == ["mem.zip"]


def test_archive_expansion_rejects_zip_slip_and_cleans_partial_work(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(ea, "_seven_zip", lambda: None)
    source = tmp_path / "staged"
    _zip(source / "bad.zip", {"../../escaped.txt": b"pwned", "ok.txt": b"fine"})
    case = tmp_path / "CASE-D381-BAD"
    record = ea.expand_archives([str(source)], case)[0]
    assert record["status"] == "FAIL"
    assert "outside" in record["reason"]
    assert not (tmp_path / "escaped.txt").exists()
    assert not (case / "escaped.txt").exists()
    # No partial extraction folder is left behind.
    expanded = case / "evidence" / "_expanded"
    assert not list(expanded.glob("*.part")) if expanded.exists() else True


def test_archive_expansion_writes_only_under_case_directory(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(ea, "_seven_zip", lambda: None)
    source = tmp_path / "staged"
    _zip(source / "good.zip", {"memory/sub/mem.vmem": b"\0" * 2048})
    case = tmp_path / "CASE-D381-GOOD"
    before = sorted(str(p) for p in tmp_path.iterdir())
    record = ea.expand_archives([str(source)], case)[0]
    assert record["status"] == "OK", record
    root = Path(record["root"])
    assert root.is_relative_to(case)
    # Only the case directory gained files; the source folder is unchanged.
    created = sorted(str(p) for p in tmp_path.iterdir())
    assert set(created) - set(before) == {str(case)}
    assert [p.name for p in source.iterdir()] == ["good.zip"]
