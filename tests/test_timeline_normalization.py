"""M3 Step 3: timeline normalization and idempotent rebuild contract.

A timeline row with multiple timestamps (MACB / multi-date families) expands
to one event per timestamp column, every timestamp is normalized to UTC with
its precision and source retained, ids are content-derived so re-indexing is a
no-op, and both the ES event-store build and ``timeline.json`` rebuild are
idempotent while preserving ledger events and deduplicating artifact rows.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from nexus.langgraph.timeline_events import (
    TIMELINE_SCHEMA_VERSION,
    build_events,
    expand_doc,
    read_events_state,
)
from nexus.langgraph.timeline_merge import rebuild_case_timeline


def _mft_doc(**overrides) -> dict:
    doc = {
        "case_id": "CASE-TLNORM",
        "family": "mftecmd",
        "file": "mft/mftecmd.csv",
        "line": 42,
        "host": "WS01",
        "user": "alice",
        "ts_src": "event",
        "ts": "2026-09-29T13:04:07Z",
        "ts_raw": "2026-09-29 13:04:07",
        "ts_precision": "second",
        "audit_id": "mftecmd-test-0001",
        "fields": {
            "Created0x10": "2026-09-29 13:04:07.123",
            "LastModified0x10": "2026-09-29 13:04:08.001",
            "LastModified0x30": "2026-09-29 13:05:00.500",
            "LastRecordChange0x10": "2026-09-29 13:06:01.250",
            "LastAccess0x10": "2026-09-29 13:07:02.750",
            "FileName": "a.exe",
            "FileSize": 4096,
        },
    }
    doc.update(overrides)
    return doc


def test_multi_timestamp_row_expands_each_macb_column_with_utc_normalization():
    events = expand_doc(_mft_doc())
    columns = {e["ts_desc"] for e in events}
    assert {
        "Created0x10", "LastModified0x10", "LastModified0x30",
        "LastRecordChange0x10", "LastAccess0x10",
    } <= columns
    assert "ingest" in columns
    assert "FileName" not in columns and "FileSize" not in columns
    for event in events:
        assert event["ts"].endswith("+00:00"), event
        assert event["family"] == "mftecmd"
        assert event["host"] == "WS01"
        assert event["source_line"] == 42
        assert event["audit_id"] == "mftecmd-test-0001"
        # every event keeps its provenance and the row fields minus its own ts
        assert event["ts_desc"] not in event["fields"]
        assert "FileName" in event["fields"]
    created = next(e for e in events if e["ts_desc"] == "Created0x10")
    assert created["ts"] == "2026-09-29T13:04:07.123000+00:00"
    assert created["ts_src"] == "column"
    assert created["ts_precision"] == "millisecond"
    ingest = next(e for e in events if e["ts_desc"] == "ingest")
    assert ingest["ts"] == "2026-09-29T13:04:07+00:00"
    assert ingest["ts_src"] == "event"


def test_offsets_naive_values_and_datetime_objects_normalize_to_utc():
    doc = _mft_doc(
        fields={
            "Created0x10": "2026-09-29 13:04:07.123+02:00",
            "LastModified0x10": "2026-09-29 13:04:08",
            "LastAccess0x10": datetime(
                2026, 9, 29, 15, 7, 2,
                tzinfo=timezone(timedelta(hours=2)),
            ),
        },
        ts_src="synthesized",
    )
    events = {e["ts_desc"]: e for e in expand_doc(doc)}
    assert "ingest" not in events, "synthesized ingest time must not become an event"
    assert events["Created0x10"]["ts"] == "2026-09-29T11:04:07.123000+00:00"
    assert events["LastModified0x10"]["ts"] == "2026-09-29T13:04:08+00:00"
    assert events["LastAccess0x10"]["ts"] == "2026-09-29T13:07:02+00:00"


def test_expansion_ids_are_deterministic_and_idempotent_for_every_family():
    first = expand_doc(_mft_doc())
    again = expand_doc(_mft_doc())
    assert first == again
    assert [e["event_id"] for e in first] == [e["event_id"] for e in again]
    assert len({e["event_id"] for e in first}) == len(first)

    other_line = expand_doc(_mft_doc(line=43))
    assert {e["event_id"] for e in first}.isdisjoint({e["event_id"] for e in other_line})
    # A changed non-timestamp field does not change the event identity.
    changed = _mft_doc(fields={**_mft_doc()["fields"], "FileSize": 9999})
    assert [e["event_id"] for e in expand_doc(changed)] == [
        e["event_id"] for e in first
    ]

    plaso = {
        "family": "plaso", "file": "plaso/l2tcsv.csv", "line": 1, "host": "WS01",
        "ts_src": "synthesized", "ts": "2026-09-29T13:04:07Z",
        "fields": {"date": "2026-09-29", "time": "13:04:07+02:00",
                   "timezone": "UTC", "MACB": "M..."},
    }
    ev = expand_doc(plaso)
    assert len(ev) == 1 and ev[0]["ts_desc"] == "event"
    assert ev[0]["ts"] == "2026-09-29T11:04:07+00:00"
    assert ev[0]["fields"]["MACB"] == "M..."
    assert ev == expand_doc(plaso)
    assert expand_doc({"family": "unknown", "file": "x", "line": 1}) == []


def test_build_events_force_rebuild_is_idempotent(tmp_path, monkeypatch):
    import nexus.langgraph.case_index as ci
    import nexus.langgraph.timeline_events as te

    case = tmp_path / "CASE-TLNORM"
    (case / "analysis").mkdir(parents=True)
    docs = [_mft_doc(), _mft_doc(line=43)]
    stored: dict[str, dict] = {}
    bulk_calls: list[int] = []

    class _Resp:
        status_code = 200
        text = ""

    class _Client:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, *_args, **_kwargs):
            return _Resp()

    def fake_bulk(_client, _index, pending, chunk=2000, id_field="id", **_kw):
        bulk_calls.append(len(pending))
        for doc in pending:
            stored[doc[id_field]] = doc
        return 0

    monkeypatch.setattr(te, "ensure_events_index", lambda cid: te.events_index_name(cid))
    monkeypatch.setattr(ci, "_client", lambda: _Client())
    monkeypatch.setattr(ci, "_bulk_insert", fake_bulk)
    monkeypatch.setattr(ci, "iter_index_docs", lambda _case: iter(docs))

    first = build_events(case, force=True)
    first_ids = set(stored)
    first_events = dict(stored)
    assert first["built"] is True
    assert first["events"] == len(first_events)
    assert read_events_state(case)["schema_version"] == TIMELINE_SCHEMA_VERSION

    second = build_events(case, force=True)
    assert second["events"] == first["events"]
    assert set(stored) == first_ids
    assert stored == first_events
    assert sum(bulk_calls) == first["events"] * 2
    # Non-forced rebuild sees a current schema and skips without re-writing.
    before = sum(bulk_calls)
    skipped = build_events(case)
    assert skipped["built"] is False
    assert sum(bulk_calls) == before


def test_timeline_rebuild_is_idempotent_and_preserves_ledger_events(tmp_path):
    case = tmp_path / "CASE-TLREBUILD"
    case.mkdir()
    (case / "CASE.yaml").write_text("intake: {}\n", encoding="utf-8")
    ledger = {
        "id": "T-EV-001",
        "status": "APPROVED",
        "timestamp": "2026-09-29T08:00:00Z",
        "description": "portal register",
        "event_type": "evidence",
        "source": "Security.evtx",
    }
    (case / "timeline.json").write_text(json.dumps([ledger]), encoding="utf-8")
    hits = [
        {
            "family": "hayabusa",
            "file": "hayabusa/evtx-timeline.csv",
            "line": "7",
            "terms": "rundll32",
            "text": "2026-09-29 13:04:07 +02:00 rundll32.exe",
            "fields": {"TimeCreated": "2026-09-29 13:04:07+02:00",
                       "Computer": "WS01"},
            "ts": "2026-09-29T11:04:07Z",
        },
        # The same artifact row matched by another needle is one event.
        {
            "family": "hayabusa",
            "file": "hayabusa/evtx-timeline.csv",
            "line": "7",
            "terms": "mshta",
            "text": "2026-09-29 13:04:07 +02:00 rundll32.exe",
            "fields": {"TimeCreated": "2026-09-29 13:04:07+02:00",
                       "Computer": "WS01"},
            "ts": "2026-09-29T11:04:07Z",
        },
    ]

    first = rebuild_case_timeline(case, hits=hits)
    second = rebuild_case_timeline(case, hits=hits)
    assert first == second
    assert json.loads((case / "timeline.json").read_text(encoding="utf-8")) == second
    assert (case / "analysis" / "chronology.md").read_text(encoding="utf-8") == (
        "# N7 chronology\n\n"
        "Host N4 hits merged with I1 importer events. Empty timestamp = keyword hit without a date.\n\n"
        f"Events: {len(second)}\n\n"
        + "".join(
            f"- `{ev.get('timestamp') or '(no ts)'}` [{ev.get('source')}] {ev.get('description')}\n"
            for ev in second
        )
    )
    assert sum(1 for e in second if e.get("id") == "T-EV-001") == 1
    rows = [e for e in second if e.get("file") == "hayabusa/evtx-timeline.csv"]
    assert len(rows) == 1
    assert rows[0]["timestamp"] == "2026-09-29T11:04:07Z"
    assert set(rows[0]["terms_list"]) == {"rundll32", "mshta"}
