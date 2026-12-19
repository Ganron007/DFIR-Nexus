"""Phase 2B knowledge acceptance and needle-hygiene regression gates."""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
PACK = REPO / "src/nexus/data/knowledge/needles/generated_needles.yaml"


def _run(script: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(REPO / script)],
        cwd=REPO,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def _module(rel: str, name: str):
    spec = importlib.util.spec_from_file_location(name, REPO / rel)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_audit_acceptance_passes_current_live_schema() -> None:
    result = _run("devtools/knowledge/audit_acceptance.py")
    assert result.returncode == 0, result.stdout + "\n" + result.stderr
    assert "ALL ACCEPTANCE CHECKS PASS: True" in result.stdout


def test_generated_needles_have_no_bare_numeric_non_event_id_terms() -> None:
    terms = (yaml.safe_load(PACK.read_text(encoding="utf-8")) or {}).get("terms") or []
    numeric_non_event = [
        t for t in terms
        if str(t.get("term") or "").strip().isdigit()
        and str(t.get("kind") or "").strip().lower() != "event_id"
    ]
    assert numeric_non_event == [], numeric_non_event[:20]

    report = json.loads((REPO / "devtools/knowledge/needle-fp-report.json").read_text(encoding="utf-8"))
    noisy_numeric_non_event = [
        t for t in report.get("terms") or []
        if str(t.get("term") or "").strip().isdigit()
        and str(t.get("kind") or "").strip().lower() != "event_id"
        and float(t.get("file_rate") or 0) > float(report.get("max_file_rate") or 0.05)
    ]
    assert noisy_numeric_non_event == [], noisy_numeric_non_event


def test_no_free_text_consumer_emits_bare_sysmon_event_ids() -> None:
    from nexus.knowledge.loader import get_generated_needle_terms, get_generated_needles

    packs = get_generated_needles()
    emitted = {
        str(value).strip()
        for pack in packs
        for event in pack.get("events") or []
        for value in (event.get("fields") or {}).values()
    }
    assert not ({"1", "5", "10"} & emitted), sorted({"1", "5", "10"} & emitted)

    terms = get_generated_needle_terms()
    spec = importlib.util.spec_from_file_location(
        "measure_needle_fp_p2b", REPO / "devtools/knowledge/measure_needle_fp.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    free_text, event_ids = module.split_terms(terms)
    assert not ({"1", "5", "10"} & {str(t.get("term")) for t in free_text})
    assert {"1", "5", "10"} <= {str(t.get("term")) for t in event_ids}
    assert all(str(t.get("kind") or "").lower() != "event_id" for t in get_generated_needle_terms(free_text_only=True))


def test_windows_guids_are_not_misreported_as_sigma_ids() -> None:
    result = _run("devtools/knowledge/audit_provenance.py")
    assert result.returncode == 0, result.stdout + "\n" + result.stderr
    rows = json.loads((REPO / "devtools/knowledge/provenance-audit.json").read_text(encoding="utf-8"))
    by_path = {r["path"]: r for r in rows}
    for rel in (
        "skills/credential_access_sam_ntds.yaml",
        "skills/ad_credential_attacks.yaml",
        "discipline/playbooks/usb_activity.yaml",
    ):
        row = by_path[rel]
        assert "sigma" not in row.get("ids"), row
        assert row.get("descriptive_guids"), row


def test_procedure_acceptance_requires_no_executable_search_and_a_reason() -> None:
    module = _module("devtools/knowledge/acceptance_contracts.py", "acceptance_contracts_p2b")
    good = {"kind": "procedure", "procedure_reason": "method only"}
    assert module.procedure_step_ok(good)
    assert not module.procedure_step_ok({"kind": "procedure"})
    assert not module.procedure_step_ok({**good, "search": {"term": {"family": "evtx"}}})
    assert not module.procedure_step_ok({**good, "es": {"term": {"family": "evtx"}}})


def test_provenance_classifies_sigma_uuid_from_structure_not_proximity() -> None:
    module = _module("devtools/knowledge/audit_provenance.py", "audit_provenance_p2b")
    sigma_id = "12345678-1234-1234-1234-123456789abc"
    windows_guid = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
    doc = {
        "alpha": "x" * 1000,
        "rule": {"sigma_id": sigma_id},
        "omega": "y" * 1000,
        "descriptive": [windows_guid],
    }
    assert module._sigma_uuids(doc) == [sigma_id]


def test_event_id_measurement_counts_events_and_files_separately(tmp_path: Path, monkeypatch) -> None:
    module = _module("devtools/knowledge/measure_needle_fp.py", "measure_needle_fp_p2b")
    (tmp_path / "sample.evtx").write_bytes(b"")
    monkeypatch.setattr(module, "render_records", lambda *_a, **_k: (["row", "row", "row"], 3, ["1", "1", "5"]))
    report = module.measure(tmp_path, 0, [{"term": "1", "kind": "event_id"}], 0)
    [fact] = report["event_id_facts"]
    assert fact["events_present"] == 2
    assert fact["files_present"] == 1


def test_legacy_generated_pack_drops_whole_typed_event_id_row(monkeypatch) -> None:
    from nexus.knowledge import loader

    legacy = {"packs": [{"name": "legacy", "events": [
        {"fields": {"Term": "1", "Kind": "event_id"}},
        {"fields": {"Term": "bad.exe", "Kind": "artifact"}},
    ]}]}
    monkeypatch.setattr(loader, "_load_yaml", lambda _name: legacy)
    packs = loader.get_generated_needles()
    assert packs[0]["events"] == [{"fields": {"Term": "bad.exe", "Kind": "artifact"}}]
