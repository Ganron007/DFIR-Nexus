"""M2: timeline event-store status endpoint for the stale-ingest banner."""
from __future__ import annotations

import json
from pathlib import Path

from starlette.applications import Starlette
from starlette.testclient import TestClient

from nexus.dashboard.timeline_api import timeline_api_routes
from nexus.langgraph.timeline_events import TIMELINE_SCHEMA_VERSION


def _client() -> TestClient:
    return TestClient(Starlette(routes=timeline_api_routes()))


def test_status_reports_stale_event_store_state(tmp_path: Path):
    from nexus.config import settings

    case = settings.cases_root / "CASE-TL-STATUS"
    (case / "analysis").mkdir(parents=True)
    (case / "analysis" / "timeline_events.json").write_text(
        json.dumps({
            "schema_version": TIMELINE_SCHEMA_VERSION,
            "events": 12,
            "built_at": "2026-12-16T00:00:00+00:00",
            "stale": True,
            "stale_reason": "new artifacts ingested",
            "stale_at": "2026-12-16T01:00:00+00:00",
        }),
        encoding="utf-8",
    )
    response = _client().get(f"/portal/api/timeline/events/status?case_id={case.name}")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["case_id"] == case.name
    assert body["stale"] is True
    assert body["stale_reason"] == "new artifacts ingested"
    assert body["needs_rebuild"] is True
    assert body["schema_version"] == TIMELINE_SCHEMA_VERSION
    assert body["events"] == 12


def test_status_for_unbuilt_case_is_not_stale_but_needs_rebuild(tmp_path: Path):
    from nexus.config import settings

    case = settings.cases_root / "CASE-TL-UNBUILT"
    case.mkdir(parents=True)
    response = _client().get(f"/portal/api/timeline/events/status?case_id={case.name}")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["stale"] is False
    assert body["needs_rebuild"] is True
    assert body["schema_version"] == 0


def test_status_validates_case_id_and_existence():
    client = _client()
    assert client.get("/portal/api/timeline/events/status").status_code == 400
    assert (
        client.get("/portal/api/timeline/events/status?case_id=../escape").status_code
        == 400
    )
    assert (
        client.get("/portal/api/timeline/events/status?case_id=CASE-NOPE").status_code
        == 404
    )
