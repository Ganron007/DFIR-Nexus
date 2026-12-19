"""Phase 2B deterministic correlation inspector tests."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def _module():
    spec = importlib.util.spec_from_file_location(
        "correlation_audit_p2b", REPO / "devtools/eval/correlation_audit.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _audit(case: Path, aid: str, family: str) -> None:
    case.mkdir(parents=True, exist_ok=True)
    (case / "audit").mkdir(parents=True, exist_ok=True)
    with (case / "audit" / "nexus.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({
            "audit_id": aid,
            "tool": "es_search",
            "params": {"case_id": case.name},
            "result_summary": {"evidence_rows": [{"source": f"{family}/rows.csv", "loc": "rows.csv:1"}]},
        }) + "\n")


def test_single_audit_id_spanning_two_families_is_not_cross_family_corroboration(tmp_path: Path) -> None:
    case = tmp_path / "CASE-CORR-ONE"
    case.mkdir()
    (case / "audit").mkdir()
    with (case / "audit" / "nexus.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({
            "audit_id": "a-both", "tool": "es_search", "params": {},
            "result_summary": {"evidence_rows": [
                {"source": "evtxecmd/rows.csv", "loc": "rows.csv:1"},
                {"source": "pecmd/rows.csv", "loc": "rows.csv:1"},
            ]},
        }) + "\n")
    mode2_dir = case / "analysis" / "mode2_runs"
    mode3_dir = case / "analysis" / "mode3_runs"
    mode2_dir.mkdir(parents=True)
    mode3_dir.mkdir(parents=True)
    (mode2_dir / "M2-missing.json").write_text(json.dumps({
        "run_id": "M2-missing", "max_orders": 0, "orders": [], "results": [],
    }), encoding="utf-8")
    (mode3_dir / "M3-one.json").write_text(json.dumps({
        "run_id": "M3-one", "board": [{
            "agent_id": "correlation:board:2", "role": "correlation", "claims": [{
                "entity_value": "bad.exe", "claim_kind": "presence", "audit_ids": ["a-both"],
            }],
        }],
    }), encoding="utf-8")
    report = _module().build_report(case, "M2-missing", "M3-one")
    assert report["mode3"]["cross_family_claims"] == []


def test_inspection_finds_concrete_mode2_chain_and_mode3_cross_family_claims(tmp_path: Path) -> None:
    case = tmp_path / "CASE-CORR"
    _audit(case, "a-evt", "evtxecmd")
    _audit(case, "a-pf", "pecmd")
    _audit(case, "a-evt-2", "evtxecmd")
    mode2_dir = case / "analysis" / "mode2_runs"
    mode3_dir = case / "analysis" / "mode3_runs"
    mode2_dir.mkdir(parents=True)
    mode3_dir.mkdir(parents=True)
    (mode2_dir / "M2-test.json").write_text(json.dumps({
        "run_id": "M2-test",
        "max_orders": 1,
        "orders": [
            {"order_id": "wo-a", "role": "evidence", "family": "evtxecmd"},
            {"order_id": "wo-b", "role": "correlation", "family": "pecmd",
             "source_orders": ["wo-a"], "pivot_entities": ["bad.exe"]},
        ],
        "results": [
            {"order_id": "wo-a", "tool_calls": [{"audit_id": "a-evt"}], "hits": [{"family": "evtxecmd"}]},
            {"order_id": "wo-b", "tool_calls": [{"audit_id": "a-pf"}], "hits": [{"family": "pecmd"}]},
        ],
    }), encoding="utf-8")
    (mode3_dir / "M3-test.json").write_text(json.dumps({
        "run_id": "M3-test",
        "board": [
            {"agent_id": "correlation:board:2", "role": "correlation", "claims": [
                {"entity_value": "bad.exe", "claim_kind": "presence", "audit_ids": ["a-evt", "a-pf"]},
            ]},
            {"agent_id": "pattern:board:2", "role": "pattern", "claims": [
                {"entity_value": "bad.exe", "claim_kind": "presence", "audit_ids": ["a-evt", "a-evt-2"]},
            ]},
        ],
    }), encoding="utf-8")
    (case / "findings.json").write_text(json.dumps([
        {"id": "F-1", "run_id": "M3-test", "title": "Cross-family execution",
         "audit_ids": ["a-evt", "a-pf"]},
    ]), encoding="utf-8")

    module = _module()
    report = module.build_report(case, "M2-test", "M3-test")
    chain = report["mode2"]["chains"][0]
    assert chain["source_families"] == ["evtxecmd"]
    assert chain["pivot_entities"] == ["bad.exe"]
    assert chain["queried_families"] == ["pecmd"]
    assert chain["different_family"] is True
    assert chain["distinct_audit_ids"] == 2
    assert report["mode3"]["cross_family_claims"][0]["families"] == ["evtxecmd", "pecmd"]
    assert report["mode3"]["cross_family_findings"][0]["finding_id"] == "F-1"
    text = module.format_report(report)
    assert "evtxecmd -> bad.exe -> pecmd" in text
    assert "correlation/pattern claims with >=2 distinct families: 1" in text
    assert "staged findings with >=2 distinct families: 1" in text


def test_inspector_rejects_one_broad_call_plus_redundant_call(tmp_path: Path) -> None:
    case = tmp_path / "CASE-CORR-BROAD"
    case.mkdir()
    (case / "audit").mkdir()
    with (case / "audit" / "nexus.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({
            "audit_id": "a-both", "tool": "es_search", "params": {},
            "result_summary": {"evidence_rows": [
                {"source": "evtxecmd/rows.csv", "loc": "rows.csv:1"},
                {"source": "pecmd/rows.csv", "loc": "rows.csv:1"},
            ]},
        }) + "\n")
        handle.write(json.dumps({
            "audit_id": "a-redundant", "tool": "es_search", "params": {},
            "result_summary": {"evidence_rows": [
                {"source": "evtxecmd/rows.csv", "loc": "rows.csv:2"},
            ]},
        }) + "\n")
    mode3_dir = case / "analysis" / "mode3_runs"
    mode3_dir.mkdir(parents=True)
    (mode3_dir / "M3-broad.json").write_text(json.dumps({
        "run_id": "M3-broad", "board": [{
            "agent_id": "correlation:board:2", "role": "correlation", "claims": [{
                "entity_value": "bad.exe", "claim_kind": "presence",
                "audit_ids": ["a-both", "a-redundant"],
            }],
        }],
    }), encoding="utf-8")
    # Build with a valid empty Mode 2 record so the required-record gate is
    # exercised independently from the Mode 3 corroboration rule.
    mode2_dir = case / "analysis" / "mode2_runs"
    mode2_dir.mkdir(parents=True)
    (mode2_dir / "M2-empty.json").write_text(json.dumps({
        "run_id": "M2-empty", "max_orders": 0, "orders": [], "results": [],
    }), encoding="utf-8")
    report = _module().build_report(case, "M2-empty", "M3-broad")
    assert report["mode3"]["cross_family_claims"] == []


def test_inspector_missing_run_record_exits_nonzero(tmp_path: Path, capsys) -> None:
    module = _module()
    rc = module.main([
        "--case", str(tmp_path / "CASE-MISSING"),
        "--mode2-run", "M2-missing", "--mode3-run", "M3-missing",
    ])
    out = capsys.readouterr()
    assert rc != 0
    assert "required run record not found" in out.err


def test_inspector_malformed_run_record_exits_nonzero(tmp_path: Path, capsys) -> None:
    case = tmp_path / "CASE-BADJSON"
    mode2_dir = case / "analysis" / "mode2_runs"
    mode2_dir.mkdir(parents=True)
    (mode2_dir / "M2-bad.json").write_text("{bad json", encoding="utf-8")
    module = _module()
    rc = module.main([
        "--case", str(case), "--mode2-run", "M2-bad", "--mode3-run", "M3-unused",
    ])
    out = capsys.readouterr()
    assert rc != 0
    assert "required run record is unreadable" in out.err
