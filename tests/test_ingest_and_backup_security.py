"""M1 Step 1 security regressions: D533 backup restore and SIFT ingest Zip-Slip.

Covers:
- backup create -> restore round trip with canonical SQLite reconciliation
- strict manifest case_id validation (traversal, separators, drive letters)
- symlink archive entry rejection and sibling-prefix containment
- --force never skips checksum verification; --skip-verify is the explicit override
- stage_sift_outputs family traversal rejection and Zip-Slip/symlink rejection
"""
from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from nexus.cli.backup import _validate_case_id, _verify_backup
from nexus.cli.backup import app as backup_app


def _zip_with_manifest(
    archive: Path,
    *,
    case_id: str = "CASE-SEC-1",
    files: dict[str, bytes] | None = None,
    bad_manifest_sha: bool = False,
) -> Path:
    files = files if files is not None else {"findings.json": b"[]"}
    manifest = {"case_id": case_id, "created_at": "2026-12-16T00:00:00Z"}
    file_manifest = {
        name: hashlib.sha256(data).hexdigest() for name, data in files.items()
    }
    if bad_manifest_sha and "findings.json" in file_manifest:
        file_manifest["findings.json"] = hashlib.sha256(b"original").hexdigest()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("_backup_manifest.json", json.dumps(manifest))
        zf.writestr("_file_manifest.json", json.dumps(file_manifest))
        for name, data in files.items():
            zf.writestr(name, data)
    return archive


def _symlink_zip(archive: Path, *, case_id: str = "CASE-LINK") -> Path:
    manifest = {"case_id": case_id, "created_at": "2026-12-16T00:00:00Z"}
    link = zipfile.ZipInfo("escape-link")
    link.external_attr = (0o120777 << 16)
    payload = b"/etc/passwd"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("_backup_manifest.json", json.dumps(manifest))
        zf.writestr(
            "_file_manifest.json",
            json.dumps({"escape-link": hashlib.sha256(payload).hexdigest()}),
        )
        zf.writestr(link, payload)
    return archive


def test_backup_roundtrip_reconciles_canonical_sqlite(tmp_path: Path):
    cases_root = tmp_path / "cases"
    cases_root.mkdir(parents=True, exist_ok=True)
    case_dir = cases_root / "CASE-ROUNDTRIP"
    case_dir.mkdir()
    (case_dir / "CASE.yaml").write_text(
        "case_id: CASE-ROUNDTRIP\nname: Roundtrip\nstatus: open\n", encoding="utf-8"
    )
    (case_dir / "findings.json").write_text(
        json.dumps([{"id": "F-1", "title": "staged", "severity": "high", "status": "DRAFT"}]),
        encoding="utf-8",
    )
    verification_dir = tmp_path / "verification"
    verification_dir.mkdir()
    (verification_dir / "CASE-ROUNDTRIP.jsonl").write_text(
        '{"finding_id":"F-1","type":"finding","hmac":"x"}\n', encoding="utf-8"
    )

    archive = tmp_path / "backup.zip"
    runner = CliRunner()
    with patch("nexus.auth.VERIFICATION_DIR", verification_dir), \
         patch("nexus.cli.backup._resolve_case_dir", return_value=case_dir):
        res = runner.invoke(backup_app, ["create", str(archive)])
    assert res.exit_code == 0, res.output
    assert _verify_backup(archive)[0] is True

    restored_root = tmp_path / "restored"
    restored_root.mkdir()
    restored_verification = tmp_path / "restored_verification"
    with patch("nexus.auth.VERIFICATION_DIR", restored_verification):
        res2 = runner.invoke(
            backup_app,
            ["restore", str(archive), "--cases-root", str(restored_root), "--no-activate"],
        )
    assert res2.exit_code == 0, res2.output
    restored = restored_root / "CASE-ROUNDTRIP"
    assert (restored / "findings.json").is_file()
    assert (restored_verification / "CASE-ROUNDTRIP.jsonl").is_file()

    from nexus.case.compat import get_sqlite_manager

    mgr = get_sqlite_manager(restored_root / "cases.db")
    try:
        assert mgr.get_case("CASE-ROUNDTRIP") is not None
        assert len(mgr.list_findings("CASE-ROUNDTRIP")) == 1
    finally:
        mgr.close()


@pytest.mark.parametrize(
    "bad",
    ["", " ", ".", "..", "a..b", "../evil", "a/b", "a\\b", "C:evil", "CASE with space", "bad$name"],
)
def test_backup_manifest_case_id_validation_rejects_traversal(bad: str):
    with pytest.raises(ValueError):
        _validate_case_id(bad)


def test_backup_manifest_case_id_validation_accepts_safe_ids():
    assert _validate_case_id(" CASE-1_ok.v2 ") == "CASE-1_ok.v2"


def test_restore_refuses_manifest_case_id_traversal(tmp_path: Path):
    archive = _zip_with_manifest(
        tmp_path / "traversal.zip",
        case_id="../CASE-EVIL",
        files={"findings.json": b"[]"},
    )
    root = tmp_path / "restore_root"
    root.mkdir()
    runner = CliRunner()
    res = runner.invoke(
        backup_app,
        ["restore", str(archive), "--cases-root", str(root), "--force", "--no-activate"],
    )
    assert res.exit_code != 0
    assert "invalid case_id" in res.output
    assert not (tmp_path / "CASE-EVIL").exists()


def test_restore_rejects_sibling_prefix_zip_slip_archive(tmp_path: Path):
    """A sibling directory sharing the target prefix must never receive a write."""
    target_dir = tmp_path / "CASE-1"
    sibling = tmp_path / "CASE-10"
    sibling.mkdir()
    archive = _zip_with_manifest(
        tmp_path / "slip.zip",
        case_id="CASE-1",
        files={"../CASE-10/evil.txt": b"pwned"},
    )
    runner = CliRunner()
    res = runner.invoke(
        backup_app,
        ["restore", str(archive), "--target-dir", str(target_dir), "--force", "--no-activate"],
    )
    assert res.exit_code != 0
    assert "Path traversal detected" in res.output or "Path escape detected" in res.output
    assert not (sibling / "evil.txt").exists()
    assert not (target_dir / "evil.txt").exists()


def test_restore_rejects_symlink_archive_entry(tmp_path: Path):
    archive = _symlink_zip(tmp_path / "symlink.zip")
    root = tmp_path / "restore_root"
    root.mkdir()
    runner = CliRunner()
    res = runner.invoke(
        backup_app,
        ["restore", str(archive), "--cases-root", str(root), "--force", "--no-activate"],
    )
    assert res.exit_code != 0
    assert "Symlink archive entry rejected" in res.output


def test_force_alone_never_skips_checksum_verification(tmp_path: Path):
    archive = _zip_with_manifest(
        tmp_path / "tampered.zip",
        case_id="CASE-TAMPER",
        files={"findings.json": b"altered content"},
        bad_manifest_sha=True,
    )
    root = tmp_path / "restore_root"
    root.mkdir()
    runner = CliRunner()
    res = runner.invoke(
        backup_app,
        ["restore", str(archive), "--cases-root", str(root), "--force", "--no-activate"],
    )
    assert res.exit_code != 0
    assert "Refusing restore: backup integrity verification failed" in res.output
    assert not (root / "CASE-TAMPER" / "findings.json").exists()

    res_ok = runner.invoke(
        backup_app,
        ["restore", str(archive), "--cases-root", str(root), "--force", "--skip-verify", "--no-activate"],
    )
    assert res_ok.exit_code == 0, res_ok.output
    assert (root / "CASE-TAMPER" / "findings.json").read_text(encoding="utf-8") == "altered content"


def test_restore_validates_all_entries_before_writing_any_file(tmp_path: Path):
    """A later malicious entry must not leave earlier members restored (ER-04)."""
    archive = _zip_with_manifest(
        tmp_path / "mixed.zip",
        case_id="CASE-MIXED",
        files={"safe.txt": b"ok"},
    )
    # Append a traversal entry; --skip-verify bypasses manifest so path
    # pre-validation is what must stop the restore before writing.
    with zipfile.ZipFile(archive, "a") as zf:
        zf.writestr("../evil.txt", b"pwned")
    root = tmp_path / "restore_root"
    root.mkdir()
    runner = CliRunner()
    res = runner.invoke(
        backup_app,
        ["restore", str(archive), "--cases-root", str(root), "--force", "--skip-verify", "--no-activate"],
    )
    assert res.exit_code != 0
    assert "Path traversal detected" in res.output or "Path escape detected" in res.output
    assert not (root / "CASE-MIXED").exists()


def test_verify_backup_rejects_unlisted_archive_file(tmp_path: Path):
    archive = _zip_with_manifest(
        tmp_path / "extra.zip",
        case_id="CASE-EXTRA",
        files={"safe.txt": b"ok"},
    )
    with zipfile.ZipFile(archive, "a") as zf:
        zf.writestr("unlisted.txt", b"extra payload")
    ok, detail = _verify_backup(archive)
    assert ok is False
    assert "unlisted" in detail

    root = tmp_path / "restore_root"
    root.mkdir()
    runner = CliRunner()
    res = runner.invoke(
        backup_app,
        ["restore", str(archive), "--cases-root", str(root), "--force", "--no-activate"],
    )
    assert res.exit_code != 0
    assert "Refusing restore: backup integrity verification failed" in res.output
    assert not (root / "CASE-EXTRA").exists()


def test_stage_sift_outputs_rejects_family_traversal(tmp_path: Path):
    from nexus.case.sift_ingest import stage_sift_outputs

    case = tmp_path / "CASE-SIFT"
    case.mkdir()
    source = tmp_path / "output.csv"
    source.write_text("a,b\n1,2\n", encoding="utf-8")
    for bad in ("../escape", "a/b", "a\\b", "..", "bad name"):
        with pytest.raises(ValueError):
            stage_sift_outputs(case, [source], family=bad)
    assert not (tmp_path / "escape").exists()


def test_stage_sift_outputs_rejects_zip_slip_and_symlink(tmp_path: Path):
    from nexus.case.sift_ingest import stage_sift_outputs

    case = tmp_path / "CASE-SIFT"
    case.mkdir()

    slip = tmp_path / "slip.zip"
    with zipfile.ZipFile(slip, "w") as zf:
        zf.writestr("good.txt", "safe member before malicious one")
        zf.writestr("../evil.txt", "pwned")
    with pytest.raises(ValueError):
        stage_sift_outputs(case, [slip], family="vol")
    assert not (case / "sift" / "evil.txt").exists()
    assert not (case / "evil.txt").exists()
    # Pre-validation: the earlier safe member is not written either.
    assert not (case / "sift" / "extractions" / "vol").exists()

    absolute = tmp_path / "absolute.zip"
    with zipfile.ZipFile(absolute, "w") as zf:
        zf.writestr("/evil.txt", "pwned")
    with pytest.raises(ValueError):
        stage_sift_outputs(case, [absolute], family="vol")

    link = tmp_path / "link.zip"
    info = zipfile.ZipInfo("link-out")
    info.external_attr = (0o120777 << 16)
    with zipfile.ZipFile(link, "w") as zf:
        zf.writestr(info, "target")
    with pytest.raises(ValueError):
        stage_sift_outputs(case, [link], family="vol")


def test_stage_sift_outputs_still_stages_regular_zip(tmp_path: Path):
    from nexus.case.sift_ingest import stage_sift_outputs

    case = tmp_path / "CASE-SIFT"
    case.mkdir()
    bundle = tmp_path / "volout.zip"
    with zipfile.ZipFile(bundle, "w") as zf:
        zf.writestr("nested/pslist.json", "[]")
    staged = stage_sift_outputs(case, [bundle])
    assert staged[0].name == "volout"
    assert (staged[0] / "nested" / "pslist.json").is_file()
