"""M1 Step 4 regressions: presence-aware skill/playbook grounding in SteerChat."""
from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

from starlette.applications import Starlette
from starlette.testclient import TestClient

SKILLS = {
    "skill-test": {
        "skill": "skill-test",
        "title": "Test skill",
        "version": "v1",
        "steps": [
            {
                "name": "present step",
                "source": "Security.evtx",
                "kind": "search",
                "look_for": "inspect Security 4688 process creation",
                "es_source": {"term": {"family": "evtxecmd"}},
            },
            {
                "name": "absent step",
                "source": "Sysmon",
                "kind": "search",
                "look_for": "SYSMON_WITHHELD_PROSE_X",
                "es_source": {"term": {"family": "sysmon"}},
            },
        ],
        "caveats": ["caveat one"],
        "negative": "not a negative result",
    }
}

REFS = [
    {
        "skill": "skill-test",
        "title": "Test skill",
        "version": "v1",
        "score": 3,
        "why": ["keyword powershell"],
        "citations": ["chunk-1"],
        "role": "evidence",
    }
]


def _case(tmp_path: Path, name: str = "CASE-STEER-SKILL") -> Path:
    case = tmp_path / name
    (case / "analysis").mkdir(parents=True)
    (case / "audit").mkdir()
    return case


def _patch_skill_world(monkeypatch, *, seen_families: list | None = None):
    from nexus.analysis import skill_steps
    from nexus.modes import multi_role

    def _fake_refs(families, keywords, limit=3, techniques=None, family_groups=None):
        if seen_families is not None:
            seen_families.append((list(families or []), list(keywords or [])))
        return list(REFS)

    monkeypatch.setattr(multi_role, "_retrieve_skill_refs", _fake_refs)
    monkeypatch.setattr(multi_role, "_skill_lookup", lambda: SKILLS)
    monkeypatch.setattr(
        skill_steps,
        "step_source_present",
        lambda step, case_id: str(step.get("source")) == "Security.evtx",
    )
    monkeypatch.setattr(
        multi_role, "attack_method_block", lambda order, case_dir: "ATT&CK METHOD: T1059"
    )


def test_matching_skills_inject_when_log_families_exist(tmp_path: Path, monkeypatch):
    from nexus.langgraph.steer_agent import _steer_skill_context

    case = _case(tmp_path)
    seen: list = []
    _patch_skill_world(monkeypatch, seen_families=seen)
    consulted, block = _steer_skill_context(
        "Did powershell execute?", case, families=["evtxecmd"]
    )
    assert consulted and consulted[0]["skill"] == "skill-test"
    assert seen and seen[0][0] == ["evtxecmd"]
    assert "PROCEDURES" in block and "Test skill" in block
    assert "inspect Security 4688 process creation" in block
    assert "ATT&CK METHOD: T1059" in block


def test_absent_family_steps_are_withheld_ic6(tmp_path: Path, monkeypatch):
    from nexus.langgraph.steer_agent import _steer_skill_context

    case = _case(tmp_path)
    _patch_skill_world(monkeypatch)
    _consulted, block = _steer_skill_context("powershell", case, families=["evtxecmd"])
    assert "this case holds none of it" in block
    assert "SYSMON_WITHHELD_PROSE_X" not in block


def test_context_loop_turn_injects_skill_block_and_returns_skills_consulted(
    tmp_path: Path, monkeypatch
):
    from nexus.langgraph import context_loop
    from nexus.langgraph.steer_agent import _run_context_loop_turn

    case = _case(tmp_path, "CASE-STEER-LOOP")
    _patch_skill_world(monkeypatch)
    captured: dict[str, str] = {}

    def _fake_loop(*, case_dir, case_id, question, model, system_prompt, task, history,
                   on_event, budget, audit):
        captured["system_prompt"] = system_prompt
        return {
            "reply": "grounded answer",
            "tool_calls": [],
            "hits": [],
            "aggregations": [],
            "rounds": 1,
            "partial": False,
            "partial_reason": "",
            "finish_reason": "answer",
            "stages": [],
            "timings_ms": {},
            "audit_id": "audit-1",
        }

    monkeypatch.setattr(context_loop, "run_context_loop", _fake_loop)
    result = _run_context_loop_turn(
        "Did powershell execute?", object(), None, case, families=["evtxecmd"]
    )
    assert result["reply"] == "grounded answer"
    assert result["skills_consulted"] and result["skills_consulted"][0]["skill"] == "skill-test"
    assert "PROCEDURES" in captured["system_prompt"]
    assert "SYSMON_WITHHELD_PROSE_X" not in captured["system_prompt"]


def test_skill_block_is_compacted_to_budget():
    from nexus.langgraph.steer_agent import _compact_skill_block

    block = "PROCEDURES:\n" + "\n".join(f"- line {i}: " + "x" * 200 for i in range(100))
    compact = _compact_skill_block(block, 2500)
    assert len(compact) < 3500
    assert "withheld for budget" in compact
    assert "- line 99:" not in compact


def test_skill_retrieval_failure_degrades_to_no_skills(tmp_path: Path, monkeypatch):
    from nexus.langgraph.steer_agent import _steer_skill_context
    from nexus.modes import multi_role

    case = _case(tmp_path, "CASE-STEER-FAIL")

    def _boom(*_args, **_kwargs):
        raise RuntimeError("knowledge load failed")

    monkeypatch.setattr(multi_role, "_retrieve_skill_refs", _boom)
    assert _steer_skill_context("q", case, families=["evtxecmd"]) == ([], "")


def _mk_offline_case(tmp_path: Path) -> Path:
    from nexus.config import settings

    case = settings.cases_root / "CASE-STEER-OFFLINE"
    ext = case / "extractions" / "hayabusa"
    ext.mkdir(parents=True, exist_ok=True)
    (ext / "timeline.csv").write_text(
        "Timestamp,Computer,Channel,EventID,Level,RuleTitle,OtherFields\n"
        "2026-08-10 15:00:00,WS01,Sec,4688,high,Suspicious SDelete Usage,sdelete.exe -p 5\n",
        encoding="utf-8",
    )
    (case / "CASE.yaml").write_text("question: investigate\n", encoding="utf-8")
    os.environ["NEXUS_ACTIVE_CASE_FILE"] = str(tmp_path / "ptr")
    (tmp_path / "ptr").write_text(str(case), encoding="utf-8")
    return case


def test_offline_no_model_fallback_stays_intact(tmp_path: Path):
    from nexus.langgraph.steer_agent import run_steer_agent

    case = _mk_offline_case(tmp_path)
    with patch("nexus.langgraph.llm_pipeline.get_model", return_value=None):
        result = run_steer_agent(case, "sdelete execution")
    assert result["reply"]
    assert "skills_consulted" in result and result["skills_consulted"] == []
    assert result["partial"] is True
    assert result["finish_reason"] == "model_error"


def test_sse_done_payload_carries_skills_consulted(tmp_path: Path):
    from nexus.dashboard.app import create_dashboard

    case = _case(tmp_path, "CASE-STEER-SSE")
    seen: dict[str, object] = {}

    def _fake_agent(case_dir, message, history=None, on_event=None, **kwargs):
        seen["message"] = message
        return {
            "reply": "grounded",
            "queries_executed": [],
            "hits": [],
            "total_hits": 0,
            "partial": False,
            "skills_consulted": [{"skill": "skill-test", "title": "Test skill", "version": "v1"}],
        }

    with patch("nexus.dashboard.app._get_case_dir", return_value=case), \
         patch("nexus.langgraph.steer_agent.run_steer_agent", side_effect=_fake_agent):
        client = TestClient(Starlette(routes=create_dashboard()))
        response = client.post(
            "/portal/api/chat/stream",
            json={"message": "Did powershell execute?", "mode": "mode1"},
        )
    assert response.status_code == 200, response.text
    assert seen["message"] == "Did powershell execute?"
    assert "event: done" in response.text
    assert "skills_consulted" in response.text and "skill-test" in response.text
