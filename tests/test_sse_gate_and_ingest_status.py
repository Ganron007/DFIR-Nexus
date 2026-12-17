"""M1 Step 2 regressions: SSE lane/busy guards and post-N8 ingest status."""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest
from starlette.applications import Starlette
from starlette.testclient import TestClient

from nexus.dashboard.app import create_dashboard


def _case(tmp_path: Path, name: str = "CASE-SSE-1") -> Path:
    case = tmp_path / name
    (case / "analysis").mkdir(parents=True)
    (case / "audit").mkdir()
    (case / "CASE.yaml").write_text("name: sse\nstatus: open\n", encoding="utf-8")
    return case


def _gate(case: Path, **gate) -> None:
    (case / "analysis" / "lane_gate.json").write_text(
        json.dumps({"schema": 1, "status": "clear", **gate}), encoding="utf-8"
    )


def _client():
    return TestClient(Starlette(routes=create_dashboard()))


def test_chat_stream_refuses_blocked_n2_lane_gate(tmp_path: Path):
    case = _case(tmp_path)
    _gate(
        case,
        status="blocked",
        blocked_count=1,
        unprocessed=[{"tool": "srumecmd", "purpose": "SRUM", "reason": "ESE logs"}],
    )
    with patch("nexus.dashboard.app._get_case_dir", return_value=case):
        client = _client()
        response = client.post(
            "/portal/api/chat/stream",
            json={"message": "what happened?", "mode": "mode1"},
        )
    assert response.status_code == 409
    body = response.json()
    assert body["error"] == "evidence gate blocked"
    assert body["lane_gate"]["status"] == "blocked"


@pytest.mark.parametrize(
    ("sub", "prefix", "run_id", "status"),
    [
        ("mode2_runs", "M2-", "M2-LIVE", "planned"),
        ("mode3_runs", "M3-", "M3-LIVE", "running"),
    ],
)
def test_chat_stream_refuses_active_mode_run(
    tmp_path: Path, sub: str, prefix: str, run_id: str, status: str
):
    case = _case(tmp_path, f"CASE-BUSY-{prefix[:-1]}")
    _gate(case)
    run_dir = case / "analysis" / sub
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / f"{run_id}.json").write_text(
        json.dumps({"run_id": run_id, "status": status}), encoding="utf-8"
    )
    with patch("nexus.dashboard.app._get_case_dir", return_value=case):
        client = _client()
        response = client.post(
            "/portal/api/chat/stream",
            json={"message": "what happened?", "mode": "mode1"},
        )
    assert response.status_code == 409
    body = response.json()
    assert "another analysis run is already running" in body["error"]
    assert run_id in {row["run_id"] for row in body["running_runs"]}


def test_chat_stream_still_runs_on_a_clear_free_case(tmp_path: Path):
    case = _case(tmp_path, "CASE-SSE-FREE")
    _gate(case)
    seen: dict[str, object] = {}

    def _fake_agent(case_dir, message, history=None, on_event=None, **kwargs):
        seen["message"] = message
        return {"reply": "ok", "queries_executed": [], "hits": [], "total_hits": 0, "partial": False}

    with patch("nexus.dashboard.app._get_case_dir", return_value=case), \
         patch("nexus.langgraph.steer_agent.run_steer_agent", side_effect=_fake_agent):
        client = _client()
        response = client.post(
            "/portal/api/chat/stream",
            json={"message": "anything?", "mode": "mode1"},
        )
    assert response.status_code == 200
    assert seen["message"] == "anything?"
    assert "event: done" in response.text


def test_sift_ingest_failed_autoindex_surfaces_index_ok_false_and_marks_timeline_stale(
    tmp_path: Path, monkeypatch
):
    case = _case(tmp_path, "CASE-INGEST-FAIL")
    (case / "analysis" / "timeline_events.json").write_text(
        json.dumps({"schema_version": 1, "events": 5, "case_id": case.name}),
        encoding="utf-8",
    )
    source = tmp_path / "sift.csv"
    source.write_text("a,b\n1,2\n", encoding="utf-8")

    def _boom(_case_dir):
        raise RuntimeError("elasticsearch down for test")

    monkeypatch.setattr("nexus.langgraph.llm_pipeline._autoindex_case", _boom)
    with patch("nexus.dashboard.app._get_case_dir", return_value=case):
        client = _client()
        response = client.post(
            "/portal/api/sift/ingest",
            json={"path": str(source), "family": "vol"},
        )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["ok"] is True
    assert body["index_ok"] is False
    assert "elasticsearch down for test" in (body["index_error"] or "")
    assert body["timeline_stale"] is True

    from nexus.langgraph.timeline_events import needs_rebuild, read_events_state

    state = read_events_state(case)
    assert state.get("stale") is True
    assert needs_rebuild(case) is True


def test_ingest_index_ok_true_on_success_and_false_on_failed_step(tmp_path: Path, monkeypatch):
    case = _case(tmp_path, "CASE-INGEST-OK")
    (case / "analysis" / "timeline_events.json").write_text(
        json.dumps({"schema_version": 1, "events": 2}), encoding="utf-8"
    )
    source = tmp_path / "rows.csv"
    source.write_text("a,b\n1,2\n", encoding="utf-8")

    def _fake_ingest(path, case_dir, source=None):
        return {"success": True, "source": "generic_csv", "artifacts": 2, "errors": []}

    monkeypatch.setattr("nexus.langgraph.timeline_merge.ingest_into_case", _fake_ingest)
    monkeypatch.setattr(
        "nexus.langgraph.llm_pipeline._autoindex_case",
        lambda _case_dir: ["N3 auto-index: 4 docs -> nexus-case-test"],
    )
    with patch("nexus.dashboard.app._get_case_dir", return_value=case):
        client = _client()
        ok_response = client.post("/portal/api/ingest", json={"path": str(source)})
    assert ok_response.status_code == 200, ok_response.text
    ok_body = ok_response.json()
    assert ok_body["index_ok"] is True
    assert ok_body["index_error"] is None
    assert ok_body["timeline_stale"] is True

    monkeypatch.setattr(
        "nexus.langgraph.llm_pipeline._autoindex_case",
        lambda _case_dir: ["N3 auto-index failed (CSV pack remains usable): connection refused"],
    )
    with patch("nexus.dashboard.app._get_case_dir", return_value=case):
        client = _client()
        fail_response = client.post("/portal/api/ingest", json={"path": str(source)})
    assert fail_response.status_code == 200, fail_response.text
    fail_body = fail_response.json()
    assert fail_body["index_ok"] is False
    assert "connection refused" in (fail_body["index_error"] or "")
    assert fail_body["result"]["success"] is True


def test_index_outcome_success_is_not_misread_when_index_name_contains_error():
    from nexus.dashboard.app import _index_outcome

    ok, err = _index_outcome(["N3 auto-index: 5 docs -> nexus-case-case-error-1"])
    assert ok is True and err is None
    ok, err = _index_outcome(["N3 auto-index skipped (NEXUS_ES_URL empty — CSV pack remains the backend)"])
    assert ok is False and err is None
    ok, err = _index_outcome(
        ["N3 auto-index: 4 docs -> idx; 2 row(s) of 1 file(s) REJECTED by Elasticsearch, not indexed (e.g. a.csv: bad)"]
    )
    assert ok is False and "REJECTED" in (err or "")


def test_mark_events_stale_marks_even_when_store_never_built(tmp_path: Path):
    from nexus.langgraph.timeline_events import mark_events_stale, needs_rebuild, read_events_state

    case = tmp_path / "CASE-NEVER-BUILT"
    case.mkdir()
    assert mark_events_stale(case) is True
    state = read_events_state(case)
    assert state.get("stale") is True
    assert needs_rebuild(case) is True
