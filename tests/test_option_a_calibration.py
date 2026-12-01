"""Option A calibration and live UI audit regression tests."""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from unittest.mock import patch

from starlette.applications import Starlette
from starlette.testclient import TestClient


def _seed_case_with_three_modes(cases_root: Path, case_id: str = "CASE-OPT-A1") -> Path:
    case_dir = cases_root / case_id
    (case_dir / "analysis" / "pipeline_runs").mkdir(parents=True)
    (case_dir / "analysis" / "mode2_runs").mkdir(parents=True)
    (case_dir / "analysis" / "mode3_runs").mkdir(parents=True)
    (case_dir / "analysis" / "interpretation.md").write_text("# Mode 1\nDone.", encoding="utf-8")
    (case_dir / "CASE.yaml").write_text(
        f"case_id: {case_id}\nname: Calibrated Case\nstatus: active\ninvestigation_mode: 1\n",
        encoding="utf-8",
    )
    (case_dir / "analysis" / "pipeline_runs" / "M1-20261201T080000-aa1111.json").write_text(
        json.dumps({
            "run_id": "M1-20261201T080000-aa1111",
            "mode": "interpret",
            "status": "complete",
            "model": {"provider": "openai-compatible", "model": "agnes-3.0-flash"},
        }),
        encoding="utf-8",
    )
    (case_dir / "analysis" / "mode2_runs" / "M2-20261201T081000-bb2222.json").write_text(
        json.dumps({
            "run_id": "M2-20261201T081000-bb2222",
            "status": "completed",
            "stop_reason": "completed",
            "model": {"provider": "openai-compatible", "model": "agnes-3.0-flash"},
            "orders": [{"order_id": "wo-1", "role": "evidence", "family": "hayabusa", "max_rounds": 10, "max_calls": 20}],
            "results": [{"order_id": "wo-1", "status": "ok", "tool_calls": [{}, {}], "hits": [{}]}],
            "verdicts": [{"class": "confirmed", "title": "v1"}],
            "candidates": [{"title": "c1"}],
        }),
        encoding="utf-8",
    )
    (case_dir / "analysis" / "mode3_runs" / "M3-20261201T082000-cc3333.json").write_text(
        json.dumps({
            "run_id": "M3-20261201T082000-cc3333",
            "status": "completed",
            "stop_reason": "budget: max supersteps",
            "model": {"provider": "openai-compatible", "model": "agnes-3.0-flash"},
            "superstep": 4,
            "board": [{"agent_id": "evidence:hayabusa:1", "role": "evidence"}],
            "disputes": [],
            "candidates": [{"title": "c3"}],
            "gaps": ["gap1"],
        }),
        encoding="utf-8",
    )
    (case_dir / "findings.json").write_text(
        json.dumps([
            {"id": "F-t-001", "status": "DRAFT", "title": "Manual"},
            {"id": "F-t-002", "status": "DRAFT", "title": "M1", "modes": [1]},
            {"id": "F-t-003", "status": "DRAFT", "title": "Shared", "modes": [2, 3], "run_ids": ["M2-20261201T081000-bb2222", "M3-20261201T082000-cc3333"]},
            {"id": "F-t-004", "status": "APPROVED", "title": "M3", "modes": [3]},
        ]),
        encoding="utf-8",
    )
    return case_dir


def test_case_mode_outcomes_and_n5_gate(tmp_path):
    from nexus.langgraph.lane_gate import lane_stages
    from nexus.langgraph.pipeline_runs import case_mode_outcomes

    case_dir = _seed_case_with_three_modes(tmp_path)
    outcomes = case_mode_outcomes(case_dir)
    assert outcomes["modes_ran"] == [1, 2, 3]
    assert outcomes["findings"]["total"] == 4
    assert outcomes["findings"]["manual"] == 1
    assert outcomes["findings"]["mode1"] == 1
    assert outcomes["findings"]["mode2"] == 1
    assert outcomes["findings"]["mode3"] == 2
    assert outcomes["findings"]["corroborated"] == 1
    assert outcomes["modes"]["2"]["orders"] == 1
    assert outcomes["modes"]["3"]["superstep"] == 4

    stages = {s["stage"]: s for s in lane_stages(case_dir)}
    assert stages["N5"]["status"] == "done"
    assert "Modes 1, 2, 3" in stages["N5"]["detail"]

    # Mode-1-only case must also mark N5 done
    m1_only = tmp_path / "CASE-M1-ONLY"
    (m1_only / "analysis" / "pipeline_runs").mkdir(parents=True)
    (m1_only / "analysis" / "pipeline_runs" / "M1-20261201T090000-dd4444.json").write_text(
        json.dumps({"run_id": "M1-20261201T090000-dd4444", "mode": "interpret", "status": "complete"}),
        encoding="utf-8",
    )
    assert {s["stage"]: s for s in lane_stages(m1_only)}["N5"]["status"] == "done"


def test_dashboard_details_briefing_directions_and_mode_status(tmp_path, monkeypatch):
    from nexus.config import settings
    from nexus.dashboard.app import _mode2_thread_lock, _mode2_threads, create_dashboard

    monkeypatch.setattr(settings, "cases_root", tmp_path)
    monkeypatch.setenv("NEXUS_CASES_ROOT", str(tmp_path))
    monkeypatch.setenv("NEXUS_ACTIVE_CASE_FILE", str(tmp_path / "active_case"))

    other = tmp_path / "CASE-OTHER"
    other.mkdir()
    (other / "CASE.yaml").write_text("case_id: CASE-OTHER\nname: Other\n", encoding="utf-8")

    case_dir = _seed_case_with_three_modes(tmp_path)
    (case_dir / "analysis" / "briefing_directions.json").write_text(
        json.dumps({"directions": [{"title": "Cached dir", "why": "Persisted", "needles": ["pwsh"], "family": "hayabusa"}]}),
        encoding="utf-8",
    )

    client = TestClient(Starlette(routes=create_dashboard()))

    # Dashboard + details include modes_ran=[1,2,3] & mode_outcomes
    cases_resp = client.get("/portal/api/cases").json()
    assert cases_resp["details"]["CASE-OPT-A1"]["modes_ran"] == [1, 2, 3]
    det = client.get("/portal/api/case/details?case_id=CASE-OPT-A1").json()
    assert det["modes_ran"] == [1, 2, 3]
    assert det["mode_outcomes"]["modes"]["2"]["model"] == "agnes-3.0-flash"

    # Explicit ?case_id= must win over ambient X-Nexus-Case header (CaseSetup ledger race)
    with patch("nexus.langgraph.pipeline_runs.resolve_run") as mock_resolve:
        mock_resolve.side_effect = ValueError("none")
        client.get(
            "/portal/api/pipeline/ledger?case_id=CASE-OPT-A1",
            headers={"X-Nexus-Case": "CASE-OTHER"},
        )
        called_case_dir = mock_resolve.call_args.args[0]
        assert called_case_dir.name == "CASE-OPT-A1"

    # Persisted briefing_directions.json is returned without re-invoking LLM
    with patch("nexus.langgraph.briefing.llm_directions", side_effect=AssertionError("must not call LLM")):
        dirs = client.get(
            "/portal/api/case/briefing/directions",
            headers={"X-Nexus-Case": "CASE-OPT-A1"},
        ).json()
        assert dirs["cached"] is True
        assert dirs["directions"][0]["title"] == "Cached dir"

    # Mode 2 status returns starting while live thread hasn't persisted JSON yet
    gate = threading.Event()
    t = threading.Thread(target=lambda: gate.wait(timeout=2), daemon=True)
    t.start()
    try:
        with _mode2_thread_lock:
            _mode2_threads["M2-STARTING-01"] = t
        st = client.get(
            "/portal/api/mode2/run/status?run_id=M2-STARTING-01",
            headers={"X-Nexus-Case": "CASE-OPT-A1"},
        )
        assert st.status_code == 200
        assert st.json()["status"] == "starting"
    finally:
        gate.set()
        t.join(timeout=2)
        with _mode2_thread_lock:
            _mode2_threads.pop("M2-STARTING-01", None)

    # Completed Mode 2 and Mode 3 status carry model + orders_detail, and terminal Mode 3 has no active seats
    m2 = client.get(
        "/portal/api/mode2/run/status?run_id=M2-20261201T081000-bb2222",
        headers={"X-Nexus-Case": "CASE-OPT-A1"},
    ).json()
    assert m2["model"]["model"] == "agnes-3.0-flash"
    assert m2["orders_detail"][0]["agent_id"] == "evidence-wo-1"
    assert m2["orders_detail"][0]["calls"] == 2

    m3 = client.get(
        "/portal/api/mode3/run/status?run_id=M3-20261201T082000-cc3333",
        headers={"X-Nexus-Case": "CASE-OPT-A1"},
    ).json()
    assert m3["model"]["model"] == "agnes-3.0-flash"
    assert m3["agents_running"] == 0
    assert m3["agents_active"] == []


def test_active_seats_settles_verifier_unknown_and_chat_length(tmp_path):
    from nexus.case.chat import append_chat, load_chat
    from nexus.modes.multi_agent import active_seats

    events = [
        {"event_type": "seat.started", "agent_id": "verifier:unknown:2", "data": {"role": "verifier", "superstep": 2}},
        {"event_type": "board.entry", "agent_id": "verifier:board:2"},
    ]
    assert active_seats(tmp_path, "M3-TEST", events=events) == []

    long_reply = "A" * 2600 + " trailing end"
    append_chat(tmp_path, "llm", "steer_answer", long_reply)
    loaded = load_chat(tmp_path)
    assert loaded[-1]["text"] == long_reply
    assert time.time() > 0
