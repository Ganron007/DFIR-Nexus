"""D376: Zimmerman .NET 10 pins and MFTECmd `$LogFile` parser/ingest/ECS wiring."""
from __future__ import annotations

import csv
import json
import re
from pathlib import Path

from nexus.ingest.fingerprint import family_for_csv_header
from nexus.langgraph import case_index, field_registry, query_pack
from nexus.langgraph import tool_lane as tl
from nexus.langgraph.ecs_normalize import normalize
from nexus.tools import windows as win

REPO = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
PINS = REPO / "devtools" / "runbook" / "zimmerman-net10.json"
LOGFILE_HEADER = FIXTURES / "mftecmd_2026_10_logfile_header.csv"


def _write(path: Path, head: bytes, size: int) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as fh:
        fh.write(head)
        fh.truncate(size)
    return path


def _after(argv: list[str], flag: str) -> str:
    return argv[argv.index(flag) + 1]


def _volume(root: Path, *, mft: bool = True) -> Path:
    _write(root / "$LogFile", b"RSTR", 8192)
    if mft:
        _write(root / "$MFT", b"FILE0", 8192)
    return root


def test_zimmerman_net10_pins_cover_lane_tools_with_official_net_hashes():
    doc = json.loads(PINS.read_text(encoding="utf-8"))
    assert "net10.0" in doc["runtime"]
    assert doc["install_root"].replace("\\", "/") == "tools/windows/zimmerman/net10"
    tools = doc["tools"]
    assert tools, "pin file must name the Zimmerman tools"
    hex64 = re.compile(r"^[0-9A-Fa-f]{64}$")
    for name, meta in tools.items():
        assert meta["version"].startswith("2026.10."), name
        assert meta["url"] == f"https://download.ericzimmermanstools.com/net/{name}.zip"
        assert hex64.match(meta["zip_sha256"]), name
        assert hex64.match(meta["exe_sha256"]), name
        assert isinstance(meta["lane"], bool), name
    mftecmd = tools["MFTECmd"]
    assert mftecmd["version"] == "2026.10.2.0"
    assert mftecmd["lane"] is True
    # Every Zimmerman tool the Windows catalog names has a .NET 10 pin.
    for key, meta in win._WIN_CATALOG.items():
        if meta.get("category") == "zimmerman":
            assert key in {n.lower() for n in tools}, key


def test_logfile_is_planned_by_mftecmd_with_volume_mft_and_no_logfileparser(tmp_path: Path):
    root = _volume(tmp_path / "vol")
    jobs = tl._plan_single_artifact(root / "$LogFile", tmp_path / "run" / "extractions")
    assert [j.tool for j in jobs] == ["mftecmd"]
    argv = jobs[0].argv
    assert _after(argv, "-f") == str(root / "$LogFile")
    assert _after(argv, "-m") == str(root / "$MFT")
    assert Path(_after(argv, "--csv")).name == "mftecmd-logfile"
    assert _after(argv, "--csvf").lower().endswith(".csv")

    drive = _volume(tmp_path / "host" / "C")
    (drive / "Windows" / "System32").mkdir(parents=True)
    tree = tl.plan_windows_triage(str(drive), tmp_path / "tree")
    assert not [j for j in tree if j.tool == "logfileparser"]
    lf_jobs = [
        j for j in tree
        if j.tool == "mftecmd" and Path(_after(j.argv, "-f")).name == "$LogFile"
    ]
    assert len(lf_jobs) == 1
    assert _after(lf_jobs[0].argv, "-m") == str(drive / "$MFT")


def test_logfile_csv_is_ingested_as_mftecmd_family_and_typed_ecs():
    header_line = LOGFILE_HEADER.read_text(encoding="utf-8-sig").strip()
    assert family_for_csv_header(header_line) == "mftecmd"
    cols = {c.strip().lower() for c in next(csv.reader([header_line])) if c.strip()}
    assert {"lsn", "transactionid", "redooperation", "undooperation"} <= cols

    # mftecmd-logfile extraction folder resolves to the mftecmd family and ECS map.
    from nexus.knowledge.family_registry import get_family_registry

    reg = get_family_registry()
    assert reg.canonical_family("mftecmd-logfile") == "mftecmd"
    assert query_pack._tool_folder_family("mftecmd-logfile/logfile.csv") == "mftecmd"

    # Field registry declares the $LogFile columns with types under mftecmd-logfile.
    merged = field_registry.merged_columns()
    for col, expected_type in (
        ("Lsn", "long"),
        ("TransactionId", "long"),
        ("TargetPath", "text"),
        ("CreatedOn", "date"),
    ):
        spec = merged[col]
        assert spec["type"] == expected_type, col
        assert "mftecmd-logfile" in spec["families"], col

    ecs = normalize(
        "mftecmd",
        {
            "FileName": "sam",
            "ParentPath": "C:\\Windows\\System32",
            "CreatedOn": "2026-01-01 00:00:00",
        },
    )
    assert ecs["file"]["path"] == "C:\\Windows\\System32\\sam"
    assert ecs["file"]["name"] == "sam"


def test_logfile_csv_rows_are_left_untimed(tmp_path: Path):
    header_line = LOGFILE_HEADER.read_text(encoding="utf-8-sig").strip()
    columns = [c.strip() for c in next(csv.reader([header_line]))]
    assert case_index._untimed_csv(Path("logfile.csv"), columns) is True
    assert case_index._untimed_csv(Path("other.csv"), ["Lsn", "FileName"]) is False

    row = ",".join(["1"] * len(columns))
    csv_path = tmp_path / "logfile.csv"
    csv_path.write_text(header_line + "\n" + row + "\n", encoding="utf-8")
    header = case_index._index_header(csv_path)
    with csv_path.open(encoding="utf-8-sig") as fh:
        rows = list(case_index.iter_indexable_rows(csv_path, fh, header, file_label=csv_path.name))
    assert rows, "expected at least one parsed row"
    assert all(row_fields.get(case_index.NO_EVENT_TIME_FIELD) == "true" for _i, _raw, row_fields in rows)
