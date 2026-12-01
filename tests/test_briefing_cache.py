"""P1-UI-1 tests — persisted and incremental briefing cache."""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch


def _mkcase(tmp_path: Path) -> Path:
    case = tmp_path / "CASE-BCACHE1"
    ext = case / "extractions"
    ext.mkdir(parents=True)
    (ext / "hayabusa_alerts.csv").write_text(
        "Timestamp,Computer,Channel,EventID,Level,RuleTitle,OtherDetails\n"
        "2026-08-10 14:32:01,WS01,Sec,4688,critical,LSASS Memory Access,powershell.exe\n",
        encoding="utf-8",
    )
    (ext / "_tool_lane_ledger.json").write_text(
        json.dumps([{"tool": "hayabusa", "status": "OK", "family": "hayabusa"}]),
        encoding="utf-8",
    )
    (case / "CASE.yaml").write_text("question: Initial triage question\n", encoding="utf-8")
    return case


def test_persisted_briefing_cache_hit_skips_heavy_build(tmp_path, hayabusa_rule_leads):
    from nexus.langgraph import briefing as bmod

    case = _mkcase(tmp_path)
    calls = 0
    real_base = bmod._build_briefing_base

    def _counting_base(case_dir: Path):
        nonlocal calls
        calls += 1
        return real_base(case_dir)

    with patch.object(bmod, "_build_briefing_base", side_effect=_counting_base):
        first = bmod.cached_case_briefing(case)
        assert calls == 1
        assert (case / "analysis" / "briefing_cache.json").is_file()

        second = bmod.cached_case_briefing(case)
        assert calls == 1
        assert second["alert_count"] == first["alert_count"]
        assert second["lead_counts"] == first["lead_counts"]
        assert second["entities"] == first["entities"]


def test_incremental_refresh_on_findings_and_interpretation_changes(tmp_path, hayabusa_rule_leads):
    from nexus.langgraph import briefing as bmod

    case = _mkcase(tmp_path)
    calls = 0
    real_base = bmod._build_briefing_base

    def _counting_base(case_dir: Path):
        nonlocal calls
        calls += 1
        return real_base(case_dir)

    with patch.object(bmod, "_build_briefing_base", side_effect=_counting_base):
        first = bmod.cached_case_briefing(case)
        assert calls == 1
        assert first["findings_summary"]["count"] == 0
        assert first["mode_interpretation"] == ""

        (case / "findings.json").write_text(
            json.dumps([{
                "id": "F-tester-001",
                "title": "Confirmed LSASS dump",
                "severity": "critical",
                "confidence": "HIGH",
                "status": "DRAFT",
            }]),
            encoding="utf-8",
        )
        (case / "analysis" / "interpretation.md").write_text("# Mode 1\nLSASS access confirmed.", encoding="utf-8")
        (case / "CASE.yaml").write_text("question: Updated examiner focus\n", encoding="utf-8")

        refreshed = bmod.cached_case_briefing(case)
        assert calls == 1, "overlay change must not trigger full heavy rebuild"
        assert refreshed["findings_summary"]["count"] == 1
        assert refreshed["findings_summary"]["drafts"] == 1
        assert "LSASS access confirmed" in refreshed["mode_interpretation"]
        assert refreshed["intake"]["question"] == "Updated examiner focus"
        assert refreshed["alert_count"] == first["alert_count"]
        assert refreshed["entities"] == first["entities"]


def test_evidence_change_invalidates_heavy_briefing_cache(tmp_path, hayabusa_rule_leads):
    from nexus.langgraph import briefing as bmod

    case = _mkcase(tmp_path)
    calls = 0
    real_base = bmod._build_briefing_base

    def _counting_base(case_dir: Path):
        nonlocal calls
        calls += 1
        return real_base(case_dir)

    with patch.object(bmod, "_build_briefing_base", side_effect=_counting_base):
        bmod.cached_case_briefing(case)
        assert calls == 1

        (case / "extractions" / "evtx_extra.csv").write_text(
            "TimeCreated,EventID,Computer\n2026-08-10 14:35:00,4624,WS01\n",
            encoding="utf-8",
        )
        updated = bmod.cached_case_briefing(case)
        assert calls == 2
        assert updated["total_rows"] == 2
