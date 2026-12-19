"""Phase 2B deterministic convergence, saturation, and anti-thrash gates."""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml
from _audit_rows import cite_rows

from nexus.langgraph import context_loop
from nexus.modes import multi_agent, multi_role


class _Content:
    def __init__(self, text: str):
        self.content = text


class _ScriptedModel:
    model_name = "scripted-terminal"
    provider = "test"

    def __init__(self, payloads: list[dict]):
        self.payloads = payloads
        self.seen = 0

    def invoke(self, _messages):
        payload = self.payloads[min(self.seen, len(self.payloads) - 1)]
        self.seen += 1
        return _Content(json.dumps(payload))


class _CallsThenAnswer:
    def __init__(self, calls: list[dict]):
        self.calls = calls
        self.seen = 0

    def invoke(self, _messages):
        self.seen += 1
        if self.seen <= len(self.calls):
            return _Content(json.dumps({"tool_calls": [self.calls[self.seen - 1]]}))
        return _Content(json.dumps({"answer": "done"}))


def _case(tmp_path: Path, name: str = "CASE-P2B") -> Path:
    case = tmp_path / name
    (case / "analysis").mkdir(parents=True)
    (case / "audit").mkdir()
    (case / "CASE.yaml").write_text(yaml.safe_dump({"case_id": case.name, "status": "created"}), encoding="utf-8")
    return case


def test_context_loop_marks_complete_family_and_suppresses_broad_rescan(tmp_path: Path, monkeypatch) -> None:
    case = _case(tmp_path)
    query = {"term": {"family": "evtx"}}
    model = _CallsThenAnswer([
        {"tool": "es_search", "args": {"query": query}, "why": "read all rows"},
        {"tool": "es_search", "args": {"query": query}, "why": "read them again"},
    ])
    result = {
        "total": 3,
        "returned": 3,
        "has_more": False,
        "complete": True,
        "hits": [{"family": "evtx", "file": "a.csv", "line": i} for i in range(1, 4)],
        "provenance": {"audit_id": "a-complete"},
    }
    monkeypatch.setattr(context_loop.backbone_module, "backbone_call", lambda *_a, **_k: result)
    events: list[dict] = []
    loop = context_loop.run_context_loop(
        case_dir=case, case_id=case.name, question="q", model=model,
        budget=context_loop.LoopBudget(rounds=4, calls=8, seconds=60, call_chars=20_000),
        allowed_tools=("es_search",), on_event=events.append,
    )
    assert len(loop["tool_calls"]) == 1
    assert loop["duplicate_calls"] == 1
    assert loop["family_complete"]["evtx"]["total"] == 3
    assert "[FAMILY_COMPLETE:" in loop["tool_calls"][0]["summary"]["guidance"]
    assert any(
        "FAMILY_COMPLETE_REQUERY" in str((event.get("summary") or {}).get("guidance") or "")
        for event in events
    )


def test_large_result_guidance_requires_aggregation_or_narrowing() -> None:
    _family, guidance = context_loop._es_result_guidance(
        "es_search",
        {"query": {"term": {"family": "evtx"}}},
        {"total": 20_000, "returned": 200, "complete": False, "hits": []},
    )
    assert "[LARGE_RESULT: total=20000" in guidance
    assert "es_aggregate" in guidance


@pytest.mark.parametrize(
    ("query", "family", "broad"),
    [
        ({"term": {"family": "evtx"}}, "evtx", True),
        ({"term": {"family.keyword": "evtx"}}, "evtx", True),
        ({"term": {"event.dataset": "evtx"}}, "evtx", True),
        ({"term": {"event.code": "4624"}}, "", False),
        ({"terms": {"family": ["evtx", "hayabusa"]}}, "", False),
        ({"bool": {"should": [{"term": {"family": "evtx"}}]}}, "", False),
        (
            {"bool": {"must": [{"term": {"family": "evtx"}}],
                      "must_not": [{"term": {"family": "evtx"}}]}},
            "evtx",
            False,
        ),
        (
            {"bool": {"must": [{"term": {"family": "evtx"}},
                               {"term": {"event.code": "4624"}}]}},
            "evtx",
            False,
        ),
    ],
)
def test_query_family_uses_only_unambiguous_positive_scope(query, family, broad) -> None:
    assert context_loop._query_family(query) == family
    assert context_loop._is_broad_family_query(query, family) is broad


def test_request_level_family_scopes_a_match_all_read() -> None:
    family, guidance = context_loop._es_result_guidance(
        "es_search",
        {"family": "evtx", "query": {"match_all": {}}},
        {"total": 3, "returned": 3, "complete": True, "hits": []},
    )
    assert family == "evtx"
    assert "[FAMILY_COMPLETE:" in guidance


def test_filtered_family_read_does_not_suppress_a_later_broad_read(tmp_path: Path, monkeypatch) -> None:
    case = _case(tmp_path, "CASE-P2B-FILTERED")
    filtered = {"bool": {"must": [{"term": {"family": "evtx"}}, {"term": {"event.code": "4624"}}]}}
    broad = {"term": {"family": "evtx"}}
    model = _CallsThenAnswer([
        {"tool": "es_search", "args": {"query": filtered}, "why": "read one event"},
        {"tool": "es_search", "args": {"query": broad}, "why": "read the whole family"},
    ])

    def fake_call(_name, *_args, **kwargs):
        query = kwargs.get("query") or {}
        if query == broad:
            return {"total": 10, "returned": 3, "complete": False, "hits": [],
                    "provenance": {"audit_id": "a-broad"}}
        return {"total": 1, "returned": 1, "complete": True,
                "hits": [{"family": "evtx", "file": "a.csv", "line": 1}],
                "provenance": {"audit_id": "a-filtered"}}

    monkeypatch.setattr(context_loop.backbone_module, "backbone_call", fake_call)
    loop = context_loop.run_context_loop(
        case_dir=case, case_id=case.name, question="q", model=model,
        budget=context_loop.LoopBudget(rounds=4, calls=8, seconds=60, call_chars=20_000),
        allowed_tools=("es_search",),
    )
    assert len(loop["tool_calls"]) == 2
    assert loop["family_complete"] == {}
    assert not any("FAMILY_COMPLETE:" in str((call.get("summary") or {}).get("guidance") or "")
                   for call in loop["tool_calls"])


def _mode2_case(tmp_path: Path) -> tuple[Path, str]:
    case = _case(tmp_path, "CASE-M2P2B")
    aid = cite_rows(case, [{"loc": "evtx.csv:1", "detail": "row", "host": "WS01", "process": "bad.exe"}])
    return case, aid


def _run_mode2_with_script(case: Path, aid: str, *, new_candidates: bool, change_verdict: bool,
                           open_work: bool = False):
    counter = {"round": 0, "verifier": 0}

    def fake_work(order, *, case_dir, model, run_id, sink, agent_id="", context=None):
        if order.role == "verifier":
            counter["verifier"] += 1
            cls = "confirmed" if change_verdict and counter["verifier"] % 2 == 0 else "inferred"
            parsed = {"verdicts": [{"title": "Suspicious logon", "claim_kind": "presence",
                                    "class": cls, "basis": "cited row", "audit_ids": [aid]}]}
        elif order.role == "synthesis":
            parsed = {"narrative": "n", "findings": [], "coverage": {}}
        else:
            counter["round"] += 1
            candidate_aid = (
                cite_rows(case_dir, [{"loc": f"evtx.csv:{counter['round']}", "detail": "row",
                                      "host": f"WS{counter['round']:02d}", "process": f"bad{counter['round']}.exe"}])
                if new_candidates else (
                    cite_rows(case_dir, [{"loc": f"evtx.csv:{counter['round']}", "detail": "row",
                                          "host": "WS01", "process": "bad.exe"}])
                    if change_verdict else aid
                )
            )
            parsed = {
                "notes": [{"statement": "seen", "audit_ids": [candidate_aid]}],
                "candidate_findings": [{
                    "title": "Suspicious logon", "observation": "o", "interpretation": "i",
                    "confidence": "LOW", "audit_ids": [candidate_aid],
                }],
                "next_questions": ["What else corroborates it?"] if open_work else [],
                "entities": ["WS01"] if open_work else [],
                "coverage": {},
            }
        return multi_role.AgentResult(
            order_id=order.order_id, role=order.role, status="ok",
            reply=json.dumps(parsed), parsed=parsed, audit_id="ctx-1",
        )

    with patch.object(multi_role, "run_work_order", side_effect=fake_work), \
         patch.object(multi_role, "plan_work_orders", return_value=[multi_role.WorkOrder(
             order_id="wo-1", role="evidence", task="t", family="evtx")]), \
         patch.object(multi_role, "_case_family_groups", lambda _case, sources: [{source} for source in sources]):
        return multi_role.run_mode2(case, "q", model=object(), es_ok=True)


def test_mode3_seat_telemetry_uses_final_claim_audit_ids_after_corrective_retry(tmp_path: Path, monkeypatch) -> None:
    from nexus.modes import multi_agent

    case = _case(tmp_path, "CASE-M3TELEM")
    evtx = cite_rows(case, [{"source": "evtxecmd/rows.csv", "loc": "rows.csv:1", "detail": "row"}])
    hayabusa = cite_rows(case, [{"source": "hayabusa/rows.csv", "loc": "rows.csv:1", "detail": "row"}])
    claim = {
        "entity_type": "process", "entity_value": "bad.exe", "claim_kind": "presence",
        "polarity": "affirm", "value": "bad.exe ran", "audit_ids": [evtx, hayabusa],
        "confidence": "MEDIUM", "confidence_justification": "two independent families",
    }
    model = _ScriptedModel([{"coverage_gaps": []}, {"claims": [claim], "open_questions": []}])
    monkeypatch.setenv("NEXUS_MODE3_ROUNDS", "1")
    monkeypatch.setenv("NEXUS_MODE3_CALLS", "1")
    monkeypatch.setenv("NEXUS_MODE3_SECONDS", "60")

    class _Sink:
        def emit(self, _event):
            return None

    spawn = {"role": "correlation", "family": "", "why": "cross-family", "question": "q"}
    sink = _Sink()
    entry = multi_agent._seat_with_model(
        spawn, case_dir=case, model=model, run_id="M3-telemetry", sink=sink,
        board_digest="(empty)", superstep=2,
    )
    multi_agent._finalize_seat_entry(entry, spawn, case, run_id="M3-telemetry", sink=sink)
    telemetry = entry["correlation_telemetry"]
    assert model.seen == 2, (model.seen, entry.get("reply_excerpt"), entry.get("finish_reason"))
    assert entry.get("corrective_retry_used") is True, (
        model.seen, entry.get("reply_excerpt"), entry.get("finish_reason"), entry.get("corrected_excerpt")
    )
    assert entry["corrected_excerpt"]
    assert telemetry["audit_ids"] == sorted([evtx, hayabusa])
    assert telemetry["families"] == ["evtxecmd", "hayabusa"]
    assert telemetry["cross_family"] is True
    assert telemetry["examples"]


def test_cross_family_telemetry_never_pools_ids_across_claims(tmp_path: Path) -> None:
    case = _case(tmp_path, "CASE-M2TELEM")
    evtx = cite_rows(case, [{"source": "evtxecmd/rows.csv", "loc": "rows.csv:1", "detail": "row"}])
    hayabusa = cite_rows(case, [{"source": "hayabusa/rows.csv", "loc": "rows.csv:1", "detail": "row"}])
    separate = multi_role._cross_family_telemetry(case, {"claims": [
        {"audit_ids": [evtx]}, {"audit_ids": [hayabusa]},
    ]})
    assert separate["families"] == ["evtxecmd", "hayabusa"]
    assert separate["cross_family"] is False
    assert separate["examples"] == []

    together = multi_role._cross_family_telemetry(case, {"claims": [
        {"audit_ids": [evtx, hayabusa]},
    ]})
    assert together["cross_family"] is True


def test_cross_family_telemetry_rejects_one_broad_call_plus_redundant_call(tmp_path: Path) -> None:
    case = _case(tmp_path, "CASE-M2TELEM-BROAD")
    broad = cite_rows(case, [
        {"source": "evtxecmd/rows.csv", "loc": "rows.csv:1", "detail": "row"},
        {"source": "pecmd/rows.csv", "loc": "rows.csv:1", "detail": "row"},
    ])
    redundant = cite_rows(case, [{"source": "evtxecmd/rows.csv", "loc": "rows.csv:2", "detail": "row"}])
    telemetry = multi_role._cross_family_telemetry(case, {"claims": [
        {"audit_ids": [broad, redundant]},
    ]})
    assert telemetry["cross_family"] is False
    assert telemetry["examples"] == []


def test_mode2_final_telemetry_excludes_downgraded_verdict_ids(tmp_path: Path) -> None:
    case = _case(tmp_path, "CASE-M2DOWNGRADE")
    bad = cite_rows(case, [{"source": "pecmd/rows.csv", "loc": "rows.csv:1", "detail": "row"}])
    state = {
        "results": [{
            "role": "verifier",
            "parsed": {"verdicts": [{"title": "old", "class": "confirmed", "audit_ids": [bad]}]},
        }],
        "verdicts": [{"title": "old", "class": "unverifiable", "audit_ids": [bad]}],
    }
    multi_role._refresh_correlation_telemetry(case, state)
    assert bad not in state["correlation_telemetry"]["audit_ids"]
    assert bad not in state["results"][0]["correlation_telemetry"]["audit_ids"]


def test_mode3_final_telemetry_excludes_refused_claim_ids(tmp_path: Path) -> None:
    from nexus.modes import multi_agent

    case = _case(tmp_path, "CASE-M3REFUSED")
    evtx = cite_rows(case, [{"source": "evtxecmd/rows.csv", "loc": "rows.csv:1", "detail": "row"}])
    hayabusa = cite_rows(case, [{"source": "hayabusa/rows.csv", "loc": "rows.csv:1", "detail": "row"}])
    refused_id = cite_rows(case, [{"source": "pecmd/rows.csv", "loc": "rows.csv:1", "detail": "row"}])
    valid = {
        "entity_type": "process", "entity_value": "bad.exe", "claim_kind": "presence",
        "polarity": "affirm", "value": "bad.exe ran", "audit_ids": [evtx, hayabusa],
        "confidence": "MEDIUM", "confidence_justification": "two independent families",
    }
    refused = {**valid, "claim_kind": "attribution", "audit_ids": [refused_id]}
    entry = {"claims": [valid, refused], "verdicts": [], "question_dispositions": []}

    class _Sink:
        def emit(self, _event):
            return None

    multi_agent._finalize_seat_entry(entry, {}, case, run_id="M3-refused", sink=_Sink())
    assert entry["refused_claims"]
    assert refused_id not in entry["correlation_telemetry"]["audit_ids"]
    assert entry["correlation_telemetry"]["cross_family"] is True


def test_mode3_final_telemetry_excludes_downgraded_verdict_ids(tmp_path: Path) -> None:
    from nexus.audit import AuditWriter
    from nexus.modes import multi_agent

    case = _case(tmp_path, "CASE-M3DOWNGRADE")
    bad = AuditWriter("nexus", audit_dir=case / "audit").log(
        tool="es_search", params={}, result_summary={"total": 0, "hits": []},
    )
    entry = {
        "claims": [], "question_dispositions": [],
        "verdicts": [{
            "subject": "process=bad.exe", "claim_kind": "presence", "class": "refuted",
            "basis": "no rows", "audit_ids": [bad],
        }],
    }

    class _Sink:
        def emit(self, _event):
            return None

    multi_agent._finalize_seat_entry(entry, {}, case, run_id="M3-downgrade", sink=_Sink())
    assert entry["verdicts"][0]["class"] == "unverifiable"
    assert bad not in entry["correlation_telemetry"]["audit_ids"]


def test_mode2_converges_on_a_small_index_without_recycling_work(tmp_path: Path, monkeypatch) -> None:
    from nexus.analysis import family_ledger

    case, aid = _mode2_case(tmp_path)
    monkeypatch.setattr(multi_role, "_apply_settle_blockers", lambda *_a, **_k: [])
    monkeypatch.setattr(family_ledger, "indexed_families", lambda _case: {"evtx": 3})
    state = _run_mode2_with_script(case, aid, new_candidates=False, change_verdict=False)
    assert state["followup_rounds"] <= 3
    assert state["stop_reason"] in {
        "converged_no_new_evidence",
        "no new findings or verdict changes across 2 consecutive follow-up rounds",
    }


def test_mode2_does_not_converge_while_new_candidates_arrive(tmp_path: Path, monkeypatch) -> None:
    from nexus.analysis import family_ledger

    case, aid = _mode2_case(tmp_path)
    monkeypatch.setattr(multi_role, "_apply_settle_blockers", lambda *_a, **_k: [])
    monkeypatch.setattr(family_ledger, "indexed_families", lambda _case: {"evtx": 3})
    state = _run_mode2_with_script(case, aid, new_candidates=True, change_verdict=False)
    assert state["followup_rounds"] > 3


def test_mode2_does_not_converge_while_verdict_classes_change(tmp_path: Path, monkeypatch) -> None:
    from nexus.analysis import family_ledger

    case, aid = _mode2_case(tmp_path)
    monkeypatch.setattr(multi_role, "_apply_settle_blockers", lambda *_a, **_k: [])
    monkeypatch.setattr(family_ledger, "indexed_families", lambda _case: {"evtx": 3})
    state = _run_mode2_with_script(case, aid, new_candidates=False, change_verdict=True)
    assert state["followup_rounds"] >= 1
    verifier_classes = [
        str(verdict.get("class") or "").lower()
        for result in state["results"] if result.get("role") == "verifier"
        for verdict in (result.get("parsed") or {}).get("verdicts") or []
    ]
    assert verifier_classes[:2] == ["inferred", "confirmed"]


def test_mode2_small_index_does_not_clear_open_questions_or_pivots(tmp_path: Path, monkeypatch) -> None:
    from nexus.analysis import family_ledger

    case, aid = _mode2_case(tmp_path)
    monkeypatch.setattr(multi_role, "_apply_settle_blockers", lambda *_a, **_k: [])
    monkeypatch.setattr(family_ledger, "indexed_families", lambda _case: {"evtx": 3})
    state = _run_mode2_with_script(case, aid, new_candidates=False, change_verdict=False, open_work=True)
    assert state["followup_rounds"] > 3
    assert state["stop_reason"] != "no new findings or verdict changes across 2 consecutive follow-up rounds"


def test_verified_claim_signature_tracks_verdict_class_changes(tmp_path: Path) -> None:
    from nexus.modes import multi_agent

    case = _case(tmp_path, "CASE-M3SIG")
    aid = cite_rows(case, [{"loc": "evtx.csv:1", "detail": "row", "host": "WS01"}])
    claim = {
        "entity_type": "host", "entity_value": "WS01", "claim_kind": "presence",
        "polarity": "affirm", "value": "bad.exe ran", "audit_ids": [aid],
        "confidence": "MEDIUM", "confidence_justification": "row",
        "subject": {"type": "host", "value": "ws01"},
    }
    inferred = [{"role": "evidence", "claims": [claim], "finish_reason": "answer"},
                {"role": "verifier", "verdicts": [{"subject": "host=WS01", "claim_kind": "presence",
                                                     "class": "inferred"}], "finish_reason": "answer"}]
    confirmed = [*inferred, {"role": "verifier", "verdicts": [
        {"subject": "host=WS01", "claim_kind": "presence", "class": "confirmed"},
    ], "finish_reason": "answer"}]
    assert multi_agent._verified_claim_signature(inferred) != multi_agent._verified_claim_signature(confirmed)


def test_small_family_suppression_preserves_new_lead_question_and_pivot_seats(tmp_path: Path) -> None:
    from nexus.modes import multi_agent

    board = [{"role": "evidence", "family": "evtx", "superstep": 1,
              "finish_reason": "answer", "family_complete": {"evtx": {"total": 3, "returned": 3}}}]
    spawns = [
        {"role": "evidence", "family": "evtx", "why": "domain seat"},
        {"role": "evidence", "family": "evtx", "lead": "new lead"},
        {"role": "evidence", "family": "", "question_ids": ["Q1"]},
        {"role": "correlation", "family": "", "pivot_entity": {"entity_type": "host", "entity_value": "WS01"}},
    ]
    kept = multi_agent._drop_redundant_small_evidence(spawns, board, [("evtx", 3)], 2)
    assert kept == spawns[1:]


def test_batched_lead_subjects_are_not_all_marked_investigated() -> None:
    state = {
        "orders": [{"order_id": "wo-batch", "lead_subjects": ["A", "B"]}],
        "results": [{
            "order_id": "wo-batch", "status": "ok", "partial": False,
            "hits": [{"family": "evtx"}],
            "parsed": {"entities": ["A", "B"]},
        }],
    }
    questions, pivots = multi_role._replan_inputs(state)
    assert questions == []
    assert pivots == ["A", "B"]


def _run_mode3_with_script(tmp_path: Path, monkeypatch, *, hide_roles: bool = False,
                           blockers: bool = False, open_question: bool = False,
                           pivot: bool = False, failed_roles: bool = False,
                           ledger_error: bool = False):
    from nexus.analysis import family_ledger

    case = _case(tmp_path, "CASE-M3P2B")
    aid = cite_rows(case, [{"loc": "evtx.csv:1", "detail": "row", "host": "WS01", "process": "bad.exe"}])
    monkeypatch.setattr(family_ledger, "settle_blockers", lambda _ledger: ["evtx"] if blockers else [])
    if ledger_error:
        def _broken(*_args, **_kwargs):
            raise IndexError("coverage unavailable")
        monkeypatch.setattr(family_ledger, "build_family_ledger", _broken)
    monkeypatch.setattr(multi_agent, "_run_family_ledger", lambda *_a, **_k: {})
    emitted_claim = {"n": False}

    def seat(spawn, _board, step):
        role = spawn.get("role") or "evidence"
        if hide_roles:
            role = "evidence"
        entry = {
            "entry_id": f"be-{step}-{role}-{spawn.get('family') or 'board'}",
            "agent_id": f"{role}:{spawn.get('family') or 'board'}:{step}",
            "role": role, "family": spawn.get("family") or "", "superstep": step,
            "claims": [], "open_questions": [], "finish_reason": "answer",
            "evidence_read": True, "evidence_attempted": True,
        }
        if failed_roles and role in {"correlation", "pattern", "verifier"}:
            entry["finish_reason"] = "model_error"
            entry["model_error"] = "scripted provider failure"
        if role == "evidence" and not emitted_claim["n"]:
            emitted_claim["n"] = True
            entity_type = "process" if pivot else "host"
            entry["claims"] = [{
                "entity_type": entity_type, "entity_value": "WS01", "claim_kind": "presence",
                "polarity": "affirm", "value": "bad.exe ran", "audit_ids": [aid],
                "confidence": "MEDIUM", "confidence_justification": "the cited row shows it",
            }]
            if open_question:
                entry["open_questions"] = [f"Which process wrote bad.exe (step {step})?"]
            entry["family_complete"] = {"evtx": {"total": 3, "returned": 3, "audit_id": aid}}
        elif role == "verifier":
            entry["verdicts"] = [{
                "subject": "process=WS01" if pivot else "host=WS01", "claim_kind": "presence",
                "class": "confirmed", "basis": "the cited row shows it", "audit_ids": [aid],
            }]
        if open_question:
            entry["open_questions"] = [f"Which process wrote bad.exe (step {step})?"]
        return entry

    return multi_agent.run_mode3(
        case, "q", seat_fn=seat, es_ok=True, families=[("evtx", 3)],
    )


def test_mode3_conclusion_convergence_requires_two_quiet_supersteps_and_all_roles(tmp_path: Path, monkeypatch) -> None:
    record = _run_mode3_with_script(tmp_path, monkeypatch)
    assert record["status"] == "completed"
    assert record["stop_reason"] == (
        "conclusions converged (no new verified claims across 2 supersteps; all families and roles covered)"
    )
    assert {"evidence", "correlation", "pattern", "verifier"} <= set(record["roles_used"])
    assert record["open_questions"] == []


def test_mode3_conclusion_convergence_does_not_fire_with_open_question(tmp_path: Path, monkeypatch) -> None:
    record = _run_mode3_with_script(tmp_path, monkeypatch, open_question=True)
    assert record["stop_reason"] == "budget: max supersteps"
    assert record["open_questions"]


def test_mode3_conclusion_convergence_does_not_count_an_unconsumed_pivot(tmp_path: Path, monkeypatch) -> None:
    record = _run_mode3_with_script(tmp_path, monkeypatch, pivot=True)
    events = [json.loads(line) for line in
              (tmp_path / "CASE-M3P2B" / "analysis" / "mode3_runs" / f"{record['run_id']}.jsonl")
              .read_text(encoding="utf-8").splitlines()]
    decisions = [event for event in events if event.get("event_type") == "join.decision"]
    assert any(event["data"]["pivots"] > 0 and event["data"]["conclusion_stagnant"] == 0
               for event in decisions)


def test_mode3_conclusion_convergence_does_not_count_failed_roles(tmp_path: Path, monkeypatch) -> None:
    record = _run_mode3_with_script(tmp_path, monkeypatch, failed_roles=True)
    assert record["stop_reason"].startswith("model unavailable")
    assert not record["stop_reason"].startswith("conclusions converged")


def test_mode3_conclusion_convergence_fails_closed_on_coverage_error(tmp_path: Path, monkeypatch) -> None:
    record = _run_mode3_with_script(tmp_path, monkeypatch, ledger_error=True)
    assert record["stop_reason"] == "budget: max supersteps"
    assert any("coverage ledger error" in blocker for blocker in record["settle_blockers"])


def test_mode3_conclusion_convergence_does_not_fire_without_all_roles(tmp_path: Path, monkeypatch) -> None:
    record = _run_mode3_with_script(tmp_path, monkeypatch, hide_roles=True)
    assert record["stop_reason"] == "budget: max supersteps"


def test_mode3_conclusion_convergence_does_not_fire_with_unexamined_family(tmp_path: Path, monkeypatch) -> None:
    record = _run_mode3_with_script(tmp_path, monkeypatch, blockers=True)
    assert record["stop_reason"] == "budget: max supersteps"
