"""Empty-state status contracts for the dashboard's run-tracking endpoints.

A fresh case has no pipeline/Mode 2/Mode 3 run yet. The UI probes these
endpoints on mount to re-attach to an in-flight run, so "no run yet" must be
a 200 idle record, not a 404 that the browser logs as a console/network error.
An explicitly named unknown run id still returns 404.
"""
from __future__ import annotations

import pytest


@pytest.fixture()
def client():
    from starlette.applications import Starlette
    from starlette.testclient import TestClient

    from nexus.dashboard.app import create_dashboard

    with TestClient(Starlette(routes=create_dashboard())) as c:
        yield c


def _case(client) -> str:
    r = client.post("/portal/api/case/create", json={
        "name": "empty-state probe", "mode": "2", "activate": True,
    })
    assert r.status_code == 200, r.text
    cid = r.json().get("case_id") or r.json().get("id")
    assert cid
    return cid


def test_fresh_case_latest_pipeline_status_is_idle_200(client):
    cid = _case(client)
    r = client.get("/portal/api/pipeline/status", params={"case_id": cid})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["run_id"] == ""
    assert body["status"] == "idle"
    assert body["case_id"] == cid
    assert body["stages"] == []


def test_fresh_case_mode2_status_is_idle_200(client):
    cid = _case(client)
    r = client.get("/portal/api/mode2/run/status", headers={"X-Nexus-Case": cid})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["run_id"] == ""
    assert body["status"] == "idle"
    assert body["orders"] == 0
    assert body["verdicts"] == []
    assert body["candidate_findings"] == []


def test_fresh_case_mode3_status_and_board_are_idle_200(client):
    cid = _case(client)
    headers = {"X-Nexus-Case": cid}
    st = client.get("/portal/api/mode3/run/status", headers=headers)
    assert st.status_code == 200, st.text
    assert st.json()["run_id"] == ""
    assert st.json()["status"] == "idle"
    assert st.json()["board"] == 0

    br = client.get("/portal/api/mode3/run/board", headers=headers)
    assert br.status_code == 200, br.text
    body = br.json()
    assert body["run_id"] == ""
    assert body["board"] == []
    assert body["active"] == []
    assert body["timeline"] == []


def test_explicit_unknown_run_ids_still_return_404(client):
    cid = _case(client)
    headers = {"X-Nexus-Case": cid}
    for path in (
        "/portal/api/pipeline/status?run_id=nonexistent",
        "/portal/api/mode2/run/status?run_id=M2-NOPE",
        "/portal/api/mode3/run/status?run_id=M3-NOPE",
        "/portal/api/mode3/run/board?run_id=M3-NOPE",
    ):
        r = client.get(path, headers=headers)
        assert r.status_code == 404, f"{path}: {r.status_code} {r.text[:160]}"
