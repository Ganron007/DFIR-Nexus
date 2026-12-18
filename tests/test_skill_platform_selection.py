"""Skill retrieval must be constrained by the case's real evidence families/platform.

Live Mode 3 baseline GH-003 spawned a Windows EVTX case's correlation/verifier
seats with `container_forensics` and `linux_compromise`, and a skill-step lead
seat whose family was the column name `ValueName`. Empty/unknown family groups
made the case platform `any`.
"""
from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from nexus.modes.multi_agent import _skill_family_groups
from nexus.modes.multi_role import _retrieve_skill_refs

GROUPS = [
    {"source": "hayabusa", "importers": [], "families": ["hayabusa"], "rows": 2},
    {"source": "evtxecmd", "importers": [], "families": ["evtxecmd"], "rows": 1},
]


def test_cross_family_seat_falls_back_to_case_groups_and_excludes_other_platforms():
    groups = _skill_family_groups(GROUPS, [])
    assert groups is not None and len(groups) == 2
    refs = _retrieve_skill_refs(
        [], ["compromise", "registry"], limit=10, family_groups=groups,
    )
    names = {r["skill"] for r in refs}
    assert "linux_compromise" not in names
    assert "container_forensics" not in names


def test_unknown_lead_family_falls_back_to_case_groups():
    groups = _skill_family_groups(GROUPS, ["ValueName"])
    assert groups is not None and len(groups) == 2


def test_single_family_order_uses_whole_case_groups_for_skill_surface():
    t09_groups = [
        {"source": name, "importers": [], "families": [name], "rows": 1}
        for name in ("spreadsheet", "wxtcmd", "pecmd", "jlecmd", "lecmd", "rbcmd")
    ]
    groups = _skill_family_groups(t09_groups, None)
    refs = _retrieve_skill_refs(
        ["pecmd"], ["compromise"], limit=8, family_groups=groups,
    )
    names = {r["skill"] for r in refs}
    assert "execution_artifact_analysis" in names
    assert "lnk_jumplist_analysis" in names


def test_skill_step_lead_family_is_the_evidence_rows_family_not_the_pivot(tmp_path: Path):
    from nexus.analysis import skill_steps
    from nexus.analysis.leads import skill_step_leads

    case = tmp_path / "CASE-SKILLSTEP"
    case.mkdir()

    class _Probe:
        def analytic_hits(self, clause):
            return [{"family": "hayabusa", "file": "hayabusa/x.csv", "line": 1, "text": "hit"}]

    with patch("nexus.langgraph.es_native.family_doc_counts", return_value={"hayabusa": 3}), \
            patch.object(skill_steps, "step_source_present", lambda step, cid: True):
        leads = skill_step_leads(case, probe=_Probe(), limit=5)
    assert leads
    assert all(lead.family == "hayabusa" for lead in leads), [(x.family, x.subject) for x in leads]


def test_mode3_lead_seat_does_not_use_a_non_evidence_family_or_space_agent_id():
    from nexus.modes.multi_agent import _spawns_for_agenda

    agenda = {
        "leads": [{"subject": "Admin share accessed", "family": "behavioural analytics",
                   "detail": "matched 8 rows", "extra": {"count": 8}}],
        "questions": [], "pivots": [], "verification": [],
    }
    spawns = _spawns_for_agenda(agenda, [], max_agents=2,
                                question="Compromise suspected.", superstep=1,
                                indexed=[("hayabusa", 2), ("evtxecmd", 1)])
    assert spawns and spawns[0]["family"] == ""
    assert " " not in spawns[0]["family"]
