"""Dashboard domain router: cases (T2-30)."""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac as hmac_mod
import json
import logging
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from starlette.responses import (
    JSONResponse,
    StreamingResponse,
)

from nexus.case.locks import case_lock

logger = logging.getLogger(__name__)

from nexus.dashboard.routers.explore import _explore_query_from_body
from nexus.dashboard.routers.shared import (
    _CHALLENGE_TTL,
    _COMMIT_LOCKOUT_SECONDS,
    _MAX_COMMIT_ATTEMPTS,
    _atomic_write_json,
    _cached_briefing,
    _challenge_lock,
    _challenges,
    _check_commit_lockout,
    _clear_commit_failures,
    _commit_failure_count,
    _evidence_items,
    _get_case_dir,
    _lane_gate_error,
    _load_password_entry,
    _record_commit_failure,
    _resolve_case_dir_for,
    _resolve_examiner,
    _sealed_case_error,
    _transition_case_status,
)


def _list_case_ids() -> list[str]:
    from nexus.config import settings
    root = settings.cases_root
    if not root.is_dir():
        return []
    return sorted(p.name for p in root.iterdir() if p.is_dir() and (p / "CASE.yaml").is_file())


def _active_case_id() -> str:
    # Deliberately pointer-only: "active" means the server-side current case.
    case_dir = _get_case_dir()
    return case_dir.name if case_dir else ""


def _case_summary(case_id: str, mgr) -> dict[str, Any]:
    """Dashboard row summary: name/status/mode/counts/pipeline/report."""
    from nexus.config import settings

    case_dir = settings.cases_root / case_id
    summary: dict[str, Any] = {"case_id": case_id, "name": case_id, "status": "", "mode": ""}

    case = None
    if mgr is not None:
        try:
            case = mgr.get_case(case_id)
        except Exception:  # noqa: BLE001
            case = None
    if case is not None:
        summary["name"] = case.name or case_id
        summary["status"] = case.status.value
        summary["synthetic"] = bool((case.metadata or {}).get("synthetic"))
    else:
        summary["status"] = "unknown"
        summary["synthetic"] = False

    case_yaml = case_dir / "CASE.yaml"
    if case_yaml.is_file():
        try:
            import yaml

            meta = yaml.safe_load(case_yaml.read_text(encoding="utf-8")) or {}
            if isinstance(meta, dict):
                summary["name"] = str(meta.get("name") or summary["name"])
                if not summary["status"] or summary["status"] == "unknown":
                    summary["status"] = str(meta.get("status") or "")
                from nexus.langgraph.mode_mapping import (
                    mode_label,
                    resolve_stored_mode,
                )

                canonical = resolve_stored_mode(
                    meta.get("investigation_mode"), meta.get("mode_scheme"))
                summary["mode"] = str(canonical) if canonical else ""
                summary["mode_label"] = mode_label(canonical)
        except Exception:  # noqa: BLE001
            pass

    evidence_count = 0
    findings_count = 0
    approved_count = 0
    if mgr is not None:
        try:
            evidence_count = len(mgr.list_evidence(case_id))
            findings = mgr.list_findings(case_id)
            findings_count = len(findings)
            approved_count = sum(1 for f in findings if f.approval_state.value == "approved")
        except Exception:  # noqa: BLE001
            pass

    # Prefer canonical case_records / findings.json so portal dashboard counts
    # cannot lag behind CLI/approval_service approvals or rejections.
    canon_findings: list[dict[str, Any]] = []
    try:
        from nexus.case.records import load_records

        canon_findings = load_records(case_dir, "finding")
    except Exception:  # noqa: BLE001
        canon_findings = []
    if not canon_findings:
        findings_file = case_dir / "findings.json"
        if findings_file.is_file():
            try:
                loaded = json.loads(findings_file.read_text(encoding="utf-8"))
                if isinstance(loaded, list):
                    canon_findings = [x for x in loaded if isinstance(x, dict)]
            except Exception:  # noqa: BLE001
                canon_findings = []
    if canon_findings:
        findings_count = len(canon_findings)
        approved_count = sum(
            1
            for f in canon_findings
            if str(f.get("status") or f.get("approval_state") or "").strip().upper() == "APPROVED"
        )
    if evidence_count == 0:
        # Legacy flat-only case: go through the one evidence service so the
        # legacy registry is imported once and SQLite stays authoritative.
        from nexus.case import evidence_service

        try:
            evidence_count = len(evidence_service.list_evidence(case_dir))
        except Exception:  # noqa: BLE001 — dashboard must still render
            evidence_count = 0

    summary["evidence_count"] = evidence_count
    summary["findings_count"] = findings_count
    summary["approved_count"] = approved_count
    summary.update(_case_artifact_flags(case_dir))
    try:
        from nexus.langgraph.pipeline_runs import case_mode_outcomes

        outcomes = case_mode_outcomes(case_dir)
        summary["modes_ran"] = outcomes.get("modes_ran") or []
        summary["mode_outcomes"] = outcomes
    except Exception:  # noqa: BLE001 — dashboard must still render
        summary["modes_ran"] = []
    return summary


def _case_artifact_flags(case_dir: Path) -> dict[str, bool]:
    """N2/N8 presence flags that match where the writers actually write.

    Reports land in ``reports/REPORT.md`` (the legacy ``REPORT.md`` is only
    a demo-seed artifact) and TOOL-RUN.md lives in the active run directory —
    checking the legacy paths made the cockpit stepper disagree with a
    completed pipeline/report on every real case.
    """
    report = (case_dir / "reports" / "REPORT.md").is_file() or (
        case_dir / "REPORT.md"
    ).is_file()
    pipeline = (case_dir / "analysis" / "TOOL-RUN.md").is_file()
    if not pipeline:
        runs_dir = case_dir / "runs"
        try:
            if runs_dir.is_dir():
                for run_dir in runs_dir.iterdir():
                    if not run_dir.is_dir():
                        continue
                    if (run_dir / "reports" / "TOOL-RUN.md").is_file() or (
                        run_dir / "manifest.json"
                    ).is_file():
                        pipeline = True
                        break
        except OSError:
            pass
    return {
        "pipeline_complete": pipeline,
        "report_exists": report,
        "digest_exists": (case_dir / "analysis" / "case_digest.json").is_file(),
    }


async def api_cases(request):
    cases = _list_case_ids()
    active = _active_case_id()
    details: dict[str, Any] = {}
    mgr = None
    try:
        from nexus.case import CaseManager
        from nexus.config import settings

        mgr = CaseManager(settings.cases_root / "cases.db")
        for case_id in cases:
            details[case_id] = _case_summary(case_id, mgr)
    except Exception as exc:  # noqa: BLE001 — dashboard must still render
        logger.warning("case summaries failed: %s", exc)
        for case_id in cases:
            details.setdefault(
                case_id,
                {"case_id": case_id, "name": case_id, "status": "", "mode": ""},
            )
    finally:
        if mgr is not None:
            mgr.close()
    return JSONResponse({"cases": cases, "active": active, "details": details})


async def api_activate_case(request):
    body = await request.json()
    case_id = str(body.get("case_id") or "").strip()
    from nexus.discipline import validate_case_id

    if validate_case_id(case_id):
        return JSONResponse({"ok": False, "error": "invalid case id"}, status_code=400)
    from nexus.config import settings
    path = settings.cases_root / case_id
    if not path.is_dir():
        return JSONResponse({"ok": False, "error": "case not found"}, status_code=404)

    active = Path(
        os.environ.get("NEXUS_ACTIVE_CASE_FILE", str(Path.home() / ".nexus" / "active_case"))
    )
    active.parent.mkdir(parents=True, exist_ok=True)
    active.write_text(case_id, encoding="utf-8")
    return JSONResponse({"ok": True, "active": case_id})


async def api_intake(request):
    body = await request.json()
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"ok": False, "error": "no active case"}, status_code=400)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    from nexus.langgraph.case_intake import INTAKE_KEYS, persist_case_intake
    written = persist_case_intake(case_dir, {
        key: str(body.get(key) or "")
        for key in INTAKE_KEYS
        if body.get(key)
    })
    return JSONResponse({"ok": True, "intake": written})


async def api_query_rerun(request):
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"ok": False, "error": "no active case"}, status_code=400)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    gated = _lane_gate_error(case_dir)
    if gated:
        return gated
    from nexus.langgraph.query_pack import _parse_needles, run_ad_hoc_query, write_query_pack

    try:
        body = await request.json()
    except Exception:
        body = {}
    needles = _parse_needles(str(body.get("needles") or ""))
    persist = bool(body.get("persist")) if needles else False
    if needles:
        result = run_ad_hoc_query(
            case_dir, extra_needles=needles, persist=persist,
            limit=int(body["limit"]) if body.get("limit") is not None else None,
        )
        return JSONResponse({"ok": True, **result})
    path = write_query_pack(case_dir)
    return JSONResponse({"ok": True, "query_pack": str(path)})


async def api_case_create(request):
    """POST /portal/api/case/create — create a new investigation case.

    Body: {name, description?, examiner?, mode?, activate?}
    Creates the case via CaseManager. Does NOT switch the active-case pointer
    unless ``activate: true`` is explicitly passed — the case-setup wizard
    registers evidence/mode against the returned ``case_id`` and activates on
    "Enter Cockpit". CLI ``nexus case init`` / MCP ``case_init`` keep their
    create+activate behavior (they are separate paths).
    """
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)

    name = str(body.get("name") or "").strip()
    if not name:
        return JSONResponse({"error": "name is required"}, status_code=400)

    description = str(body.get("description") or f"Case: {name}")
    examiner = str(body.get("examiner") or "system")
    mode = str(body.get("mode") or "").strip()

    from nexus.case import CaseManager
    from nexus.config import settings

    db_path = settings.cases_root / "cases.db"
    mgr = CaseManager(db_path)
    try:
        case = mgr.create_case(name=name, description=description, created_by=examiner)
    except ValueError as exc:
        mgr.close()
        return JSONResponse({"error": str(exc)}, status_code=400)
    mgr.close()

    # Activate only when explicitly requested (legacy/machine callers).
    activate = bool(body.get("activate") or False)
    if activate:
        import os

        active = Path(
            os.environ.get("NEXUS_ACTIVE_CASE_FILE", str(Path.home() / ".nexus" / "active_case"))
        )
        active.parent.mkdir(parents=True, exist_ok=True)
        active.write_text(case.id, encoding="utf-8")

    # Store mode in CASE.yaml if provided (canonical 1–3 + scheme marker;
    # legacy "4" is accepted and stored as canonical 3).
    from nexus.langgraph.mode_mapping import MODE_SCHEME, canonical_for_write

    canonical_mode = canonical_for_write(mode)
    if canonical_mode is not None:
        try:
            case_dir = settings.cases_root / case.id
            case_yaml = case_dir / "CASE.yaml"
            with case_lock(case_dir):
                if case_yaml.is_file():
                    import yaml
                    meta = yaml.safe_load(case_yaml.read_text(encoding="utf-8")) or {}
                    if not isinstance(meta, dict):
                        meta = {}
                    meta["investigation_mode"] = str(canonical_mode)
                    meta["mode_scheme"] = MODE_SCHEME
                    case_yaml.write_text(yaml.safe_dump(meta, sort_keys=False), encoding="utf-8")
        except Exception:
            pass

    return JSONResponse({
        "ok": True,
        "case_id": case.id,
        "name": case.name,
        "active": _active_case_id(),
    })


async def api_case_deactivate(request):
    """POST /portal/api/case/deactivate — clear the active-case pointer.

    "Exit to Dashboard": the case stays on disk untouched; the cockpit simply
    detaches so the dashboard can preview/enter cases without ambiguity.
    """

    active = Path(
        os.environ.get("NEXUS_ACTIVE_CASE_FILE", str(Path.home() / ".nexus" / "active_case"))
    )
    active.parent.mkdir(parents=True, exist_ok=True)
    active.write_text("", encoding="utf-8")
    return JSONResponse({"ok": True, "active": ""})


async def api_case_reopen(request):
    """POST /portal/api/case/reopen — reopen a sealed/closed case for more work.

    Sealing is the completion gate: sealed cases reject mutating actions
    (409) until the examiner explicitly reopens them. Reopen is
    audit-chained and returns the case to ACTIVE.
    """
    try:
        body = await request.json()
    except Exception:
        body = {}
    case_dir = _resolve_case_dir_for(str(body.get("case_id") or ""), request)
    if not case_dir:
        return JSONResponse({"error": "No case specified"}, status_code=404)

    from nexus.case import CaseManager
    from nexus.case.schemas import CaseStatus
    from nexus.config import settings

    mgr = CaseManager(settings.cases_root / "cases.db")
    try:
        case = mgr.get_case(case_dir.name)
        if case is None:
            return JSONResponse({"error": "Case not found"}, status_code=404)
        if case.status not in (CaseStatus.SEALED, CaseStatus.CLOSED, CaseStatus.ARCHIVED):
            return JSONResponse(
                {"ok": True, "status": case.status.value, "note": "already open"}
            )
        reopened_from = case.status.value
        updated = mgr.update_status(case_dir.name, CaseStatus.ACTIVE, actor="portal")
        return JSONResponse({
            "ok": True,
            "status": updated.status.value if updated else CaseStatus.ACTIVE.value,
            "reopened_from": reopened_from,
        })
    finally:
        mgr.close()


async def api_case_details(request):
    """GET /portal/api/case/details[?case_id=ID] or /case/{id}/details.

    Returns case info from CASE.yaml, evidence count, findings count,
    the investigation mode, and the SQLite status (system of record).
    Without an explicit id it falls back to the active case.
    """
    import yaml

    from nexus.config import settings

    case_id = str(
        request.path_params.get("case_id")
        or request.query_params.get("case_id")
        or ""
    ).strip()
    if case_id:
        case_dir = _resolve_case_dir_for(case_id)
        if case_dir is None:
            return JSONResponse({"error": "Case not found"}, status_code=404)
    else:
        case_dir = _get_case_dir(request)
        if case_dir is None:
            return JSONResponse({"error": "No case specified"}, status_code=404)
        case_id = case_dir.name

    details: dict[str, Any] = {"case_id": case_id}
    case_yaml = case_dir / "CASE.yaml"
    if case_yaml.is_file():
        try:
            meta = yaml.safe_load(case_yaml.read_text(encoding="utf-8")) or {}
            if isinstance(meta, dict):
                details["name"] = meta.get("name", "")
                details["description"] = meta.get("description", "")
                details["status"] = meta.get("status", "")
                from nexus.langgraph.mode_mapping import (
                    mode_label,
                    resolve_stored_mode,
                )

                canonical = resolve_stored_mode(
                    meta.get("investigation_mode"), meta.get("mode_scheme"))
                details["investigation_mode"] = str(canonical) if canonical else ""
                details["mode_scheme"] = meta.get("mode_scheme", "")
                details["mode_label"] = mode_label(canonical)
                intake = meta.get("intake")
                if not isinstance(intake, dict) or not intake.get("question"):
                    try:
                        from nexus.langgraph.case_intake import load_case_intake

                        loaded_intake = load_case_intake(case_dir)
                        if loaded_intake:
                            intake = loaded_intake
                    except Exception:
                        pass
                if isinstance(intake, dict) and intake:
                    details["intake"] = intake
        except Exception:
            pass

    # Status: SQLite is the system of record; CASE.yaml is only the mirror.
    try:
        from nexus.case import CaseManager

        mgr = CaseManager(settings.cases_root / "cases.db")
        try:
            case = mgr.get_case(case_id)
            if case is not None:
                details["status"] = case.status.value
                details["synthetic"] = bool((case.metadata or {}).get("synthetic"))
                if not details.get("name"):
                    details["name"] = case.name
        finally:
            mgr.close()
    except Exception:  # noqa: BLE001 — details must still render
        pass

    # Evidence count from the SQLite registry (system of record).
    details["evidence_count"] = len(_evidence_items(request, case_dir))

    # Findings count + approval split (WP 4d.5 stage states)
    findings_file = case_dir / "findings.json"
    details["findings_count"] = 0
    details["approved_count"] = 0
    if findings_file.is_file():
        try:
            f = json.loads(findings_file.read_text(encoding="utf-8"))
            if isinstance(f, list):
                details["findings_count"] = len(f)
                details["approved_count"] = len(
                    [x for x in f if str(x.get("status", "")).upper() == "APPROVED"]
                )
        except Exception:
            pass

    # N8/N2 presence — matches the real writer paths (runs/…/reports, reports/)
    details.update(_case_artifact_flags(case_dir))
    try:
        from nexus.langgraph.pipeline_runs import case_mode_outcomes

        outcomes = case_mode_outcomes(case_dir)
        details["modes_ran"] = outcomes.get("modes_ran") or []
        details["mode_outcomes"] = outcomes
    except Exception:  # noqa: BLE001
        details["modes_ran"] = []

    return JSONResponse(details)


def _cached_cross_mode(case_dir: Path) -> dict[str, Any]:
    """Cached wrapper over check_cross_mode keyed by overlay + ES signatures."""
    from nexus.analysis.cross_mode import check_cross_mode
    from nexus.langgraph.briefing import (
        _briefing_overlay_fingerprint,
        _es_index_signature,
    )

    fp = f"{_briefing_overlay_fingerprint(case_dir)}:{_es_index_signature(case_dir)}"
    cache_path = case_dir / "analysis" / "cross_mode_cache.json"
    if cache_path.is_file():
        try:
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
            if (
                isinstance(cached, dict)
                and cached.get("fingerprint") == fp
                and isinstance(cached.get("report"), dict)
            ):
                return cached["report"]
        except (OSError, ValueError):
            pass
    report = check_cross_mode(case_dir)
    payload = json.loads(json.dumps(report, default=str))
    if isinstance(payload, dict) and not payload.get("error") and not _sealed_case_error(case_dir.name):
        with contextlib.suppress(OSError):
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            _atomic_write_json(cache_path, {"fingerprint": fp, "report": payload})
    return payload


async def api_cross_mode(request):
    """GET /portal/api/cross-mode - shared conclusions and contradictions across this case's modes.

    WO-1C item 5: the cross-mode view inside the case. The same comparison the CLI
    (`nexus cross-mode --case`) makes, over this case's runs and DRAFTs. A failure is
    reported with its reason, never shown as an empty comparison.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    try:
        report = await asyncio.to_thread(_cached_cross_mode, case_dir)
    except Exception as exc:  # noqa: BLE001 - the view names the reason
        return JSONResponse({"error": f"{type(exc).__name__}: {exc}"}, status_code=500)
    return JSONResponse(report)


async def api_case_absence(request):
    """GET /portal/api/case/absence — WO-K7 absence honesty.

    Replaces "no findings" with what actually happened: which lead sources ran
    with their counts, which are disabled for this run, and which families were
    not examined. The work order requires this in the run record, the report and
    the API; this is the API surface.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    try:
        from nexus.analysis.absence import absence_statement

        families = None
        try:
            brief = await asyncio.to_thread(_cached_briefing, case_dir)
            families = sorted((brief.get("family_rows") or {}).keys())
        except Exception:  # noqa: BLE001 - families are a nicety, not required
            families = None
        payload = await asyncio.to_thread(absence_statement, case_dir, families=families)
    except Exception as exc:  # noqa: BLE001
        logger.exception("absence statement failed")
        return JSONResponse({"error": f"absence failed: {exc}"}, status_code=500)
    return JSONResponse(payload)


async def api_case_briefing(request):
    """GET /portal/api/case/briefing — WP 4i.1 deterministic case briefing.

    What was processed (inventory + parser ledger), what the signatures
    already caught (alert surface), where the signal density is (playbook
    auto-scan needle→hit counts), top entities, hosts, time range, and the
    intake echo. One bounded extraction scan powers it; no LLM required.

    WP 4i.5: when an LLM is configured, an optional `directions` block adds
    plain-English investigation starting points grounded in the deterministic
    numbers. Directions moved to a lazy endpoint (``/case/briefing/directions``)
    so a slow local LLM never blocks the deterministic briefing.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)

    try:
        # EH-10: the first (cache-miss) build scans every extraction file —
        # never on the event loop, or a big case stalls every other request.
        payload = await asyncio.to_thread(_cached_briefing, case_dir)
    except Exception as exc:  # noqa: BLE001
        logger.exception("briefing failed")
        return JSONResponse({"error": f"briefing failed: {exc}"}, status_code=500)

    # WP 10.2: the persisted coverage audit rides along (cheap file read, no
    # rescan) so the briefing shows what was NOT covered. A missing audit simply
    # omits the key — it never blocks the briefing.
    try:
        from nexus.analysis.coverage_audit import load_coverage_audit, summary_lines

        audit = await asyncio.to_thread(load_coverage_audit, case_dir)
        if audit:
            payload = dict(payload or {})
            payload["coverage_audit"] = {
                "overall": audit.get("overall"),
                "summary": summary_lines(audit, limit=4),
            }
    except Exception:  # noqa: BLE001
        logger.debug("coverage audit attach failed", exc_info=True)

    return JSONResponse(payload)


async def api_case_briefing_directions(request):
    """GET /portal/api/case/briefing/directions — optional LLM layer.

    Runs ``llm_directions`` on demand so the deterministic briefing returns
    immediately and the LLM block loads lazily. A slow/absent local model
    returns an empty list rather than holding the page hostage.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    directions_path = case_dir / "analysis" / "briefing_directions.json"
    force_refresh = str(request.query_params.get("refresh") or "").strip().lower() in ("1", "true", "yes")
    if not force_refresh and directions_path.is_file():
        try:
            stored = json.loads(directions_path.read_text(encoding="utf-8"))
            cached_dirs = stored.get("directions") if isinstance(stored, dict) else None
            if isinstance(cached_dirs, list) and cached_dirs:
                return JSONResponse({"directions": cached_dirs, "cached": True})
        except (OSError, ValueError):
            pass
    from nexus.langgraph.briefing import llm_directions

    def _resolve_model():
        try:
            from nexus.langgraph.llm_pipeline import get_model

            return get_model()
        except Exception:  # noqa: BLE001
            return None

    try:
        # The briefing build AND the LLM call are blocking — never on the loop.
        model = await asyncio.to_thread(_resolve_model)
        if model is None:
            return JSONResponse({"directions": []})
        brief = await asyncio.to_thread(_cached_briefing, case_dir)
        directions = await asyncio.to_thread(llm_directions, case_dir, brief, model)
        if directions and not sealed:
            # Persist so REPORT.md can carry the same directions as next steps
            # without regenerating them (report generation may run offline).
            # Sealed cases are read-only: generate/return but never write.
            await asyncio.to_thread(
                _atomic_write_json,
                case_dir / "analysis" / "briefing_directions.json",
                {
                    "generated_at": datetime.now(UTC).isoformat(),
                    "source": "llm",
                    "directions": directions,
                },
            )
    except Exception as exc:  # noqa: BLE001
        logger.exception("briefing directions failed")
        return JSONResponse({"error": f"directions failed: {exc}"}, status_code=500)
    return JSONResponse({"directions": directions})


async def api_case_digest(request):
    """GET /portal/api/case/digest — deterministic Case Digest (Mode 2/3).

    Everything the interpretation loop consumes: scope (what IS and is NOT in
    evidence), inventory + ledger, alerts,
    entities with first/last seen, timeline shape, TI context. Built fresh if
    the persisted digest is missing.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    digest_path = case_dir / "analysis" / "case_digest.json"

    def _load_digest() -> dict:
        if digest_path.is_file():
            return json.loads(digest_path.read_text(encoding="utf-8"))
        from nexus.langgraph.case_digest import build_case_digest, write_case_digest

        brief = None
        with contextlib.suppress(Exception):
            brief = _cached_briefing(case_dir)  # 45 s cache — no full re-scan
        payload = build_case_digest(case_dir, brief=brief)
        write_case_digest(case_dir, payload)
        return payload

    try:
        # Building the digest can run a full extraction scan — never on the
        # event loop (a big case would stall every request).
        payload = await asyncio.to_thread(_load_digest)
        md_path = case_dir / "analysis" / "case_digest.md"
        return JSONResponse({
            "digest": payload,
            "markdown": md_path.read_text(encoding="utf-8", errors="replace")
            if md_path.is_file() else "",
        })
    except Exception as exc:  # noqa: BLE001
        logger.exception("case digest failed")
        return JSONResponse({"error": f"digest failed: {exc}"}, status_code=500)


async def api_case_export(request):
    """GET /portal/api/case/export — stream EVERY matching row (EH-12).

    Query params mirror the Explore search body (``query`` DSL, ``needles``,
    ``family``, ``host``, ``start``, ``end``) plus ``format=csv|jsonl``.
    Unlike /explore/search this endpoint has NO result caps — it streams the
    exhaustive enumeration (ES ``search_after`` / CSV row stream) so "export
    all" actually exports all. Evidence-complete by construction.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)

    from nexus.langgraph.query_pack import (
        collect_playbook_query_terms,
        collect_query_terms,
        iter_all_hits,
        load_case_intake,
    )

    params = {k: request.query_params.get(k, "") for k in
              ("query", "needles", "family", "host", "start", "end")}
    params["match_all"] = request.query_params.get("match_all", "")
    query_text, window, family_filter, _host_filter = _explore_query_from_body(
        case_dir, params
    )
    fmt = (request.query_params.get("format") or "csv").strip().lower()
    if fmt not in {"csv", "jsonl"}:
        return JSONResponse({"error": "format must be csv or jsonl"}, status_code=400)

    from nexus.langgraph.query_dsl import QuerySyntaxError, parse_query

    parsed = None
    if query_text:
        try:
            from nexus.langgraph.field_catalog import case_field_catalog

            _cat = case_field_catalog(case_dir)
        except Exception:  # noqa: BLE001 — catalog is best-effort
            _cat = None
        try:
            parsed = parse_query(query_text, catalog=_cat)
        except QuerySyntaxError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
    intake = load_case_intake(case_dir)
    do_match_all = bool(params["match_all"]) and (parsed is None or parsed.is_empty())
    dsl_terms = parsed.all_needles() if parsed else []
    terms = [] if do_match_all else list(
        dict.fromkeys(list(dsl_terms) + collect_query_terms(intake))
    )
    priority = list(dict.fromkeys(
        collect_playbook_query_terms(intake) + list(dsl_terms)
    ))
    query_arg = parsed if (parsed is not None and not parsed.is_empty()) else None
    want_families = {f.lower() for f in family_filter}

    def _stream():
        yielded = 0
        header = ["family", "file", "line", "terms", "host", "user", "event_id", "ts", "text"]
        if fmt == "csv":
            import csv
            import io

            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(header)
            yield buf.getvalue()
            buf.seek(0)
            buf.truncate(0)
            for hit in iter_all_hits(
                case_dir, terms, window, priority_terms=priority,
                query=query_arg, match_all=do_match_all,
            ):
                if want_families and str(hit.get("family") or "").lower() not in want_families:
                    continue
                writer.writerow([hit.get(k, "") for k in header])
                yield buf.getvalue()
                buf.seek(0)
                buf.truncate(0)
                yielded += 1
        else:
            import json

            for hit in iter_all_hits(
                case_dir, terms, window, priority_terms=priority,
                query=query_arg, match_all=do_match_all,
            ):
                if want_families and str(hit.get("family") or "").lower() not in want_families:
                    continue
                yield json.dumps(hit, ensure_ascii=False) + "\n"
                yielded += 1
        logger.info("case export streamed %d rows", yielded)

    filename = f"{case_dir.name}-export.{'csv' if fmt == 'csv' else 'jsonl'}"
    return StreamingResponse(
        _stream(),
        media_type="text/csv" if fmt == "csv" else "application/x-ndjson",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


async def api_case_rounds(request):
    """GET /portal/api/case/rounds — GATE-B interpret round log.

    Returns the loop summary + every persisted round artifact
    (``analysis/interpret_rounds/*.json``) so the examiner can replay how the
    interpretation reached its conclusions.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    rounds_dir = case_dir / "analysis" / "interpret_rounds"
    if not rounds_dir.is_dir():
        return JSONResponse({"summary": None, "rounds": []})
    summary: dict | None = None
    rounds: list[dict] = []
    try:
        for path in sorted(rounds_dir.glob("*.json")):
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if path.name == "summary.json":
                summary = payload
            else:
                rounds.append(payload)
    except OSError as exc:
        return JSONResponse({"error": f"rounds unavailable: {exc}"}, status_code=500)
    return JSONResponse({"summary": summary, "rounds": rounds})


async def api_case_mode(request):
    """POST /portal/api/case/mode — set the investigation mode for a case.

    Body: {mode: "1"|"2"|"3", case_id?}. Explicit case_id (or the SPA
    X-Nexus-Case header) wins over the active-case pointer, so the wizard can
    configure a case that is not active yet.
    """
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)

    mode = str(body.get("mode") or "").strip()
    from nexus.langgraph.mode_mapping import MODE_SCHEME, canonical_for_write

    canonical_mode = canonical_for_write(mode)
    if canonical_mode is None:
        return JSONResponse({"error": "mode must be 1, 2, or 3"}, status_code=400)

    case_dir = _resolve_case_dir_for(str(body.get("case_id") or ""), request)
    if not case_dir:
        return JSONResponse({"error": "No case specified"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed

    # Segregation: once the case has been PROCESSED (a run exists) or has
    # findings, its mode is FIXED. Evidence registration alone still allows
    # the wizard's register-then-choose-mode order. Changing the mode later
    # would flip the Briefing surface, the pipeline gate and the steering
    # semantics mid-investigation — new mode = new case (same evidence).
    has_work = False
    runs_dir = case_dir / "runs"
    if runs_dir.is_dir():
        has_work = any(runs_dir.iterdir())
    if not has_work:
        try:
            findings_file = case_dir / "findings.json"
            if findings_file.is_file():
                has_work = bool(json.loads(findings_file.read_text(encoding="utf-8")))
        except Exception:
            has_work = False
    if has_work:
        return JSONResponse(
            {"error": "The investigation mode is fixed once the case has been "
                      "processed — create a new case from the same evidence to "
                      "run another mode."},
            status_code=409,
        )

    import yaml
    case_yaml = case_dir / "CASE.yaml"
    try:
        with case_lock(case_dir):
            meta = {}
            if case_yaml.is_file():
                meta = yaml.safe_load(case_yaml.read_text(encoding="utf-8")) or {}
                if not isinstance(meta, dict):
                    meta = {}
            meta["investigation_mode"] = str(canonical_mode)
            meta["mode_scheme"] = MODE_SCHEME
            case_yaml.write_text(yaml.safe_dump(meta, sort_keys=False), encoding="utf-8")
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=500)

    return JSONResponse({"ok": True, "mode": str(canonical_mode)})


async def api_get_case_mode(request):
    """GET /portal/api/case/mode — get the investigation mode for the active case."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)

    import yaml
    case_yaml = case_dir / "CASE.yaml"
    if not case_yaml.is_file():
        return JSONResponse({"mode": ""})

    try:
        meta = yaml.safe_load(case_yaml.read_text(encoding="utf-8")) or {}
        raw_mode = meta.get("investigation_mode", "") if isinstance(meta, dict) else ""
        scheme = meta.get("mode_scheme") if isinstance(meta, dict) else None
        from nexus.langgraph.mode_mapping import resolve_stored_mode

        canonical = resolve_stored_mode(raw_mode, scheme) if raw_mode else None
        mode = str(canonical) if canonical else ""
    except Exception:
        mode = ""

    return JSONResponse({"mode": mode})


async def api_case_seed_demo(request):
    """POST /portal/api/case/seed-demo — seed a populated demo investigation.

    Body: {name?, activate?}. By default the demo is created without switching
    the active case; the dashboard previews it and offers an explicit Enter.
    """
    try:
        body = await request.json()
    except Exception:
        body = {}
    name = str(body.get("name") or "Demo Investigation").strip()
    activate = bool(body.get("activate") or False)
    from nexus.case.seed import seed_demo_case

    try:
        res = seed_demo_case(case_name=name, activate=activate)
        return JSONResponse({**res, "active": _active_case_id()})
    except Exception as exc:
        logger.exception("Demo seed failed: %s", exc)
        return JSONResponse({"error": str(exc)}, status_code=500)


async def api_case_seal(request):
    """POST /portal/api/case/seal — case-file HMAC via challenge-response.

    Body: {challenge_id, response, examiner?}
    Reuses the same challenge-response flow as per-finding approval —
    the password never travels in plaintext. This is the general case-close
    action for every mode (registered at /mode3/seal as a back-compat alias).
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    blocked = _lane_gate_error(case_dir)
    if blocked:
        return blocked
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)

    challenge_id = body.get("challenge_id")
    response_hmac = body.get("response")
    if not challenge_id or not response_hmac:
        return JSONResponse(
            {"error": "Missing challenge_id or response — get a challenge from /portal/api/commit/challenge"},
            status_code=400,
        )

    from nexus.audit import normalize_examiner

    resolved_examiner = _resolve_examiner(request)
    raw_examiner = str(body.get("examiner") or "")
    examiner = normalize_examiner(raw_examiner) if raw_examiner.strip() else resolved_examiner
    if not examiner:
        return JSONResponse({"error": "No examiner identity"}, status_code=401)
    if resolved_examiner and examiner != resolved_examiner:
        return JSONResponse({"error": "Challenge/examiner mismatch"}, status_code=401)
    lockout_msg = _check_commit_lockout(examiner)
    if lockout_msg:
        return JSONResponse({"error": lockout_msg}, status_code=429)

    # Validate the challenge (same flow as post_commit)
    import time as _time

    with _challenge_lock:
        challenge = _challenges.pop(challenge_id, None)
    if not challenge:
        return JSONResponse({"error": "Invalid or expired challenge"}, status_code=401)
    if _time.time() - challenge["created_at"] > _CHALLENGE_TTL:
        return JSONResponse({"error": "Challenge expired"}, status_code=401)
    if normalize_examiner(str(challenge.get("examiner") or "")) != examiner:
        return JSONResponse({"error": "Challenge/examiner mismatch"}, status_code=401)

    entry = _load_password_entry(examiner)
    if not entry:
        return JSONResponse({"error": "No password configured"}, status_code=403)

    stored_hash_hex = entry.get("hash", "")
    try:
        stored_hash_bytes = bytes.fromhex(stored_hash_hex)
    except ValueError:
        return JSONResponse({"error": "Corrupted password entry"}, status_code=500)
    expected = hmac_mod.new(stored_hash_bytes, challenge["nonce"].encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac_mod.compare_digest(expected, response_hmac):
        _record_commit_failure(examiner)
        remaining = _MAX_COMMIT_ATTEMPTS - _commit_failure_count(examiner)
        if remaining <= 0:
            msg = f"Too many failed attempts. Locked for {_COMMIT_LOCKOUT_SECONDS // 60} minutes."
        else:
            msg = f"Incorrect password. {remaining} attempt(s) remaining."
        return JSONResponse({"error": msg}, status_code=401)

    _clear_commit_failures(examiner)

    # Challenge proved the examiner knows the password. Derive the
    # signing key from the stored hash (same as per-finding approval).
    from nexus.case.seal import seal_case

    result = seal_case(case_dir, examiner, "", skip_verify=True)
    if result.get("error"):
        return JSONResponse(result, status_code=400)
    # Case-file seal → lifecycle SEALED (SQLite is the record).
    _transition_case_status(case_dir.name, "sealed")
    return JSONResponse(result)

