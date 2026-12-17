"""M3 Step 3: dual-store (SQLite canonical + flat-JSON projection) contract.

The SQLite record store is canonical. Every write publishes the flat mirror in
the same transaction (a failed mirror rolls the store back), sync merges both
sides explicitly without deleting flat-only evidence or timeline ledger rows,
and approval reads the canonical record while refusing a hand-edited mirror.
"""
from __future__ import annotations

import json
import re
import sqlite3
import tokenize
from datetime import UTC, datetime
from pathlib import Path

from nexus.case import CaseManager, records
from nexus.case.compat import sync_sqlite_to_flat
from nexus.case.schemas import EvidenceRecord


def test_record_store_and_flat_mirrors_roundtrip_in_order(tmp_path, monkeypatch):
    db = tmp_path / "cases.db"
    monkeypatch.setattr(records, "records_db_path", lambda: db)
    case = tmp_path / "CASE-DUAL"
    case.mkdir()

    findings = [
        {"id": "F-b-002", "title": "second", "status": "DRAFT"},
        {"id": "F-a-001", "title": "first", "status": "APPROVED"},
    ]
    records.save_findings(case, findings)
    assert records.load_records(case, "finding") == findings
    assert json.loads((case / "findings.json").read_text(encoding="utf-8")) == findings
    conn = sqlite3.connect(db)
    try:
        rows = conn.execute(
            "SELECT record_id, position FROM case_records "
            "WHERE case_id=? AND kind='finding' ORDER BY position",
            (case.name,),
        ).fetchall()
    finally:
        conn.close()
    assert rows == [("F-b-002", 0), ("F-a-001", 1)]

    # Replace semantics: SQLite and mirror both drop the old row.
    replacement = [{"id": "F-a-001", "title": "first", "status": "REJECTED"}]
    records.save_findings(case, replacement)
    assert records.load_records(case, "finding") == replacement
    assert json.loads((case / "findings.json").read_text(encoding="utf-8")) == replacement
    kinds = {
        "timeline_event": ([{"event_id": "e1", "timestamp": "2026-01-01T00:00:00Z"}],
                           "timeline.json", "timeline_event"),
        "todo": ([{"id": "TODO-1", "status": "open"}], "todos.json", "todo"),
        "ioc": ([{"id": "IOC-1", "value": "192.0.2.1", "type": "ipv4-addr"}], "iocs.json", "ioc"),
    }
    for kind, (rows_in, filename, save_kind) in kinds.items():
        if save_kind == "timeline_event":
            records.save_timeline(case, rows_in)
        elif save_kind == "todo":
            records.save_todos(case, rows_in)
        else:
            records.save_iocs(case, rows_in)
        assert records.load_records(case, kind) == rows_in
        assert json.loads((case / filename).read_text(encoding="utf-8")) == rows_in


def test_a_canonical_document_wins_and_sync_does_not_drop_either_side(
    tmp_path, monkeypatch,
):
    cases_root = tmp_path / "cases"
    monkeypatch.setattr("nexus.config.settings.cases_root", cases_root)
    monkeypatch.setattr(records, "records_db_path", lambda: cases_root / "cases.db")
    mgr = CaseManager(cases_root / "cases.db", secret_key=b"dual-key")
    try:
        case = mgr.create_case(name="Dual", case_id="CASE-DUAL", created_by="examiner")
        case_dir = cases_root / case.id
        assert (case_dir / "CASE.yaml").is_file()

        typed = mgr.add_finding(case.id, title="typed projection", created_by="examiner")
        assert typed is not None
        rich = {
            "id": typed.id,
            "case_id": case.id,
            "title": "canonical record title",
            "status": "APPROVED",
            "confidence": "HIGH",
            "severity": "high",
            "seal": {"algo": "hmac-sha256", "digest": "digest"},
            "l1_verdict_at_approval": "PROVEN",
        }
        store_only = {
            "id": "F-DUAL-ONLY",
            "case_id": case.id,
            "title": "exists only in record store",
            "status": "DRAFT",
            "confidence": "LOW",
            "severity": "medium",
        }
        records.save_findings(case_dir, [rich, store_only], db_path=mgr.store.db_path)

        # Evidence in SQLite plus a tool-extraction entry that only the flat
        # registry holds: sync must backfill the flat entry into SQLite.
        mgr.store.save_evidence(EvidenceRecord(
            id="EV-DUAL-1",
            case_id=case.id,
            artifact_id=None,
            name="dump.raw",
            description="raw memory",
            file_path=str(tmp_path / "dump.raw"),
            file_hash_md5=None,
            file_hash_sha1=None,
            file_hash_sha256="ab" * 32,
            collected_at=datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC),
            collected_by="examiner",
            chain_of_custody=[],
            metadata={"host": "WS01", "dest_ip": "192.0.2.10"},
        ))
        tool_ev = {
            "path": str(tmp_path / "hayabusa_stdout.txt"),
            "sha256": "cd" * 32,
            "description": "Tool output",
            "examiner": "system",
            "registered_at": "2026-01-02T04:00:00+00:00",
            "status": "registered",
            "kind": "tool_extraction",
            "tool": "hayabusa",
        }
        (case_dir / "evidence.json").write_text(json.dumps([tool_ev]), encoding="utf-8")

        # Existing flat IOC and timeline ledger event must survive the sync.
        (case_dir / "iocs.json").write_text(
            json.dumps([{"id": "IOC-KEEP", "value": "198.51.100.5", "type": "ipv4-addr"}]),
            encoding="utf-8",
        )
        ledger_event = {
            "id": "T-examiner-001",
            "status": "DRAFT",
            "timestamp": "2026-01-02T05:00:00Z",
            "description": "examiner note",
            "event_type": "other",
            "source": "examiner",
            "related_findings": [],
        }
        records.save_timeline(case_dir, [ledger_event], db_path=mgr.store.db_path)
        # Also add a flat-only ledger event that has not been mirrored to SQLite.
        flat_ledger = {
            "id": "T-examiner-002",
            "status": "DRAFT",
            "timestamp": "2026-01-02T06:00:00Z",
            "description": "flat-only note",
            "event_type": "other",
            "source": "examiner",
            "related_findings": [],
        }
        timeline_flat = json.loads((case_dir / "timeline.json").read_text(encoding="utf-8"))
        timeline_flat.append(flat_ledger)
        (case_dir / "timeline.json").write_text(json.dumps(timeline_flat), encoding="utf-8")

        first = sync_sqlite_to_flat(case.id, mgr=mgr, case_dir=case_dir)
        assert first == case_dir

        findings_out = json.loads((case_dir / "findings.json").read_text(encoding="utf-8"))
        by_id = {row["id"]: row for row in findings_out}
        assert by_id[typed.id]["title"] == "canonical record title"
        assert by_id[typed.id]["seal"]["digest"] == "digest"
        assert by_id[typed.id]["l1_verdict_at_approval"] == "PROVEN"
        assert by_id["F-DUAL-ONLY"]["title"] == "exists only in record store"
        assert records.load_records(case_dir, "finding", db_path=mgr.store.db_path) == findings_out

        evidence_out = json.loads((case_dir / "evidence.json").read_text(encoding="utf-8"))
        assert any(e.get("id") == "EV-DUAL-1" for e in evidence_out)
        assert any(e.get("kind") == "tool_extraction" and e.get("tool") == "hayabusa"
                   for e in evidence_out)
        assert any((ev.metadata or {}).get("kind") == "tool_extraction"
                   for ev in mgr.list_evidence(case.id))

        iocs_out = json.loads((case_dir / "iocs.json").read_text(encoding="utf-8"))
        ioc_values = {i["value"] for i in iocs_out}
        assert {"198.51.100.5", "192.0.2.10", "ab" * 32} <= ioc_values

        timeline_out = json.loads((case_dir / "timeline.json").read_text(encoding="utf-8"))
        timeline_ids = [e.get("id") for e in timeline_out if e.get("id")]
        assert "T-EV-001" in timeline_ids
        assert "T-examiner-001" in timeline_ids
        assert "T-examiner-002" in timeline_ids
        assert len(timeline_ids) == len(set(timeline_ids))

        # A second sync is idempotent: same rows, no duplicated evidence or
        # timeline events, and the flat-only ledger event is now canonical too.
        sync_sqlite_to_flat(case.id, mgr=mgr, case_dir=case_dir)
        findings_again = json.loads((case_dir / "findings.json").read_text(encoding="utf-8"))
        evidence_again = json.loads((case_dir / "evidence.json").read_text(encoding="utf-8"))
        iocs_again = json.loads((case_dir / "iocs.json").read_text(encoding="utf-8"))
        timeline_again = json.loads((case_dir / "timeline.json").read_text(encoding="utf-8"))
        assert findings_again == findings_out
        assert len(evidence_again) == len(evidence_out)
        assert len(iocs_again) == len(iocs_out)
        assert timeline_again == timeline_out
        stored_timeline = records.load_records(
            case_dir, "timeline_event", db_path=mgr.store.db_path
        )
        assert any(e.get("id") == "T-examiner-002" for e in stored_timeline)
    finally:
        mgr.close()


def test_approval_reads_canonical_sqlite_and_refuses_a_hand_edited_mirror(
    tmp_path, monkeypatch,
):
    monkeypatch.setattr(records, "records_db_path", lambda: tmp_path / "cases.db")
    monkeypatch.setattr("nexus.transparency.TRANSPARENCY_DIR", tmp_path / "transparency")
    case = tmp_path / "CASE-DRIFT"
    case.mkdir()
    draft = {"id": "F-DRIFT", "title": "staged", "status": "DRAFT"}
    records.save_findings(case, [draft])

    mirrored = json.loads((case / "findings.json").read_text(encoding="utf-8"))
    mirrored[0]["title"] = "edited outside the store"
    (case / "findings.json").write_text(json.dumps(mirrored), encoding="utf-8")

    from nexus.case.approval_service import commit_approval

    result = commit_approval(case, "F-DRIFT", "examiner", l1_verdict="PROVEN")
    assert result["status"] == "error"
    assert "mirror differs from the record store" in result["error"]
    assert records.load_records(case, "finding") == [draft]


def test_marker_triage_has_no_debt_comments_in_case_manager_or_dashboard():
    """The five 'TODO' hits in case_manager are the TODOs domain feature.

    Check every comment token (not feature strings) in case_manager.py and the
    dashboard package: no FIXME/HACK/XXX debt markers, and the only TODO
    comment is the TODOs section header. The dashboard's retired Phase-3
    route comments were removed with the route retirement.
    """
    root = Path(__file__).resolve().parent.parent
    files = [root / "src" / "nexus" / "case_manager.py"]
    files.extend(sorted((root / "src" / "nexus" / "dashboard").rglob("*.py")))
    for path in files:
        with path.open("rb") as handle:
            comments = [
                tok.string
                for tok in tokenize.tokenize(handle.readline)
                if tok.type == tokenize.COMMENT
            ]
        for comment in comments:
            assert not re.search(r"\b(FIXME|HACK|XXX)\b", comment, re.IGNORECASE), (
                f"untriaged debt marker in {path}: {comment}"
            )
            if re.search(r"\bTODO\b", comment, re.IGNORECASE):
                assert path.name == "case_manager.py" and "TODOs" in comment, (
                    f"unexpected TODO comment in {path}: {comment}"
                )
