"""Shared dashboard helpers, state, locks and monkeypatch-aware dispatch.

T2-30 extraction from ``nexus.dashboard.app``.  Handlers in the domain routers
resolve core helpers through this module; app.py re-exports every symbol for
compatibility with existing callers/tests.
"""
from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any

from starlette.responses import (
    JSONResponse,
)
from starlette.routing import Route

from nexus import auth as _nexus_auth
from nexus.utils import atomic

logger = logging.getLogger(__name__)


def _override(name: str, current):
    """Return a monkeypatched app-module override, if one is installed."""
    app = sys.modules.get("nexus.dashboard.app")
    if app is None:
        return None
    candidate = getattr(app, name, None)
    if candidate is not None and candidate is not current:
        return candidate
    return None


_CHALLENGE_TTL = 300  # 5 minutes


_CHALLENGE_MAX = 1000


_challenges: dict[str, dict] = {}


_challenge_lock = threading.Lock()


_MAX_COMMIT_ATTEMPTS = _nexus_auth._MAX_ATTEMPTS


_COMMIT_LOCKOUT_SECONDS = _nexus_auth._LOCKOUT_SECONDS


_LOCKOUT_FILE = _nexus_auth._LOCKOUT_FILE


_ANALYSIS_PIPELINE_MODES = frozenset({"coverage", "interpret", "design"})


_MODE_ROUTE_OWNERS: dict[str, int] = {
    "/portal/api/mode1/": 1,
    "/portal/api/mode2/": 2,
    "/portal/api/mode3/": 3,
}


_PIPELINE_RUN_ID_RE = None


def _replace_with_retry(tmp: str, path: Path) -> None:
    """``os.replace`` with a short retry.

    On Windows, replacing a file that another thread/process (or an AV/indexer)
    momentarily holds open raises ``PermissionError``. The Mode 1 run record is
    written by both the POST handler and the background worker, so a transient
    collision must not fail the run.
    """
    last: Exception | None = None
    for attempt in range(6):
        try:
            atomic.replace(tmp, path)
            return
        except PermissionError as exc:  # transient on Windows
            last = exc
            time.sleep(0.05 * (attempt + 1))
    if last is not None:
        raise last


def _atomic_write_json(path: Path, data: Any) -> None:
    """Write JSON atomically to avoid corruption on crash."""
    import tempfile
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    try:
        os.close(fd)
        with open(tmp, "w") as f:
            json.dump(data, f, indent=2, default=str)
        _replace_with_retry(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _atomic_write_text(path: Path, text: str) -> None:
    """Write UTF-8 text atomically to avoid corruption on crash."""
    import tempfile
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    try:
        os.close(fd)
        with open(tmp, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        _replace_with_retry(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _request_case_id(request=None) -> str:
    """Explicit case identity supplied by the SPA (header or query param).

    Returns "" when absent or invalid so callers fall back to the active-case
    pointer (CLI / MCP / legacy HTML keep working unchanged).
    """
    if request is None:
        return ""
    cid = ""
    try:
        cid = str(request.query_params.get("case_id") or "").strip()
    except Exception:  # noqa: BLE001 — non-HTTP request objects
        cid = ""
    if not cid:
        try:
            cid = str(request.headers.get("X-Nexus-Case") or "").strip()
        except Exception:  # noqa: BLE001
            cid = ""
    if not cid:
        return ""
    from nexus.discipline import validate_case_id

    if validate_case_id(cid):
        return ""
    return cid


def _get_case_dir(*args, **kwargs):
    _o = _override("_get_case_dir", _get_case_dir)
    if _o is not None:
        return _o(*args, **kwargs)
    return _get_case_dir_impl(*args, **kwargs)


def _get_case_dir_impl(request=None) -> Path | None:
    """Resolve the case for a request.

    Explicit case identity (``X-Nexus-Case`` header or ``?case_id=``) always
    wins over the server-side active-case pointer. The pointer remains the
    fallback for CLI, MCP, and legacy HTML consumers.
    """
    cid = _request_case_id(request)
    if cid:
        from nexus.config import settings

        candidate = settings.cases_root / cid
        return candidate if candidate.is_dir() else None
    from nexus.case.outputs import resolve_active_case_dir

    return resolve_active_case_dir()


def _resolve_case_dir_for(*args, **kwargs):
    _o = _override("_resolve_case_dir_for", _resolve_case_dir_for)
    if _o is not None:
        return _o(*args, **kwargs)
    return _resolve_case_dir_for_impl(*args, **kwargs)


def _resolve_case_dir_for_impl(case_id: str, request=None) -> Path | None:
    """Resolve an explicitly named case (body ``case_id`` preferred)."""
    from nexus.config import settings

    cid = (case_id or "").strip()
    if cid:
        from nexus.discipline import validate_case_id

        if validate_case_id(cid):
            return None
        candidate = settings.cases_root / cid
        return candidate if candidate.is_dir() else None
    return _get_case_dir(request)


def _transition_case_status(*args, **kwargs):
    _o = _override("_transition_case_status", _transition_case_status)
    if _o is not None:
        return _o(*args, **kwargs)
    return _transition_case_status_impl(*args, **kwargs)


def _transition_case_status_impl(
    case_id: str,
    target: str,
    allowed_from: set[str] | None = None,
) -> None:
    """Best-effort audit-chained status transition (SQLite is the record).

    ``allowed_from`` gates the transition so e.g. registering late evidence
    cannot drag an ACTIVE case back to INTAKE. SEALED is never downgraded.
    """
    from nexus.case import CaseManager
    from nexus.case.schemas import CaseStatus
    from nexus.config import settings

    try:
        target_status = CaseStatus(target)
    except ValueError:
        return
    try:
        mgr = CaseManager(settings.cases_root / "cases.db")
    except Exception as exc:  # noqa: BLE001
        logger.warning("status transition: manager init failed: %s", exc)
        return
    try:
        case = mgr.get_case(case_id)
        if case is None:
            return
        if case.status == CaseStatus.SEALED and target_status != CaseStatus.SEALED:
            return
        if case.status == target_status:
            return
        if allowed_from is not None and case.status.value not in allowed_from:
            return
        mgr.update_status(case_id, target_status, actor="portal")
    except Exception as exc:  # noqa: BLE001 — status is best-effort
        logger.warning("status transition %s -> %s failed: %s", case_id, target, exc)
    finally:
        mgr.close()


def _sealed_case_error(*args, **kwargs):
    _o = _override("_sealed_case_error", _sealed_case_error)
    if _o is not None:
        return _o(*args, **kwargs)
    return _sealed_case_error_impl(*args, **kwargs)


def _sealed_case_error_impl(case_id: str):
    """409 response when the case is sealed (completed) — reopen required."""
    if not case_id:
        return None
    from nexus.case import CaseManager
    from nexus.case.schemas import CaseStatus
    from nexus.config import settings

    try:
        mgr = CaseManager(settings.cases_root / "cases.db")
        try:
            case = mgr.get_case(case_id)
        finally:
            mgr.close()
    except Exception:  # noqa: BLE001 — never block on a lookup failure
        return None
    if case is not None and case.status == CaseStatus.SEALED:
        return JSONResponse(
            {"error": "Case is sealed (completed) — reopen it to run more actions"},
            status_code=409,
        )
    return None


def _busy_run_error(*args, **kwargs):
    _o = _override("_busy_run_error", _busy_run_error)
    if _o is not None:
        return _o(*args, **kwargs)
    return _busy_run_error_impl(*args, **kwargs)


def _busy_run_error_impl(case_dir: Path, own_run_id: str = ""):
    """409 while another analysis run is already running on this case.

    WO-1C item 2: a case may run any mode, but only ONE analysis run at a time
    per case. The old rule (one mode per case, enforced by ``mode_guard``) is
    gone — D5 = C says all three modes run on one case, in any order the
    examiner picks. What remains is the writer race: staging two runs at once
    would interleave writes into findings.json.

    Mode 1 was the hole (fixed here): its run records
    (``analysis/pipeline_runs/M1-*.json``) were invisible, so a Mode 2/3 start
    returned 202 while a Mode 1 run was staging into the same findings.json.
    Every mode now contributes.

    ``own_run_id`` is the run the CALLER is already running: it is not
    "another" run.

    Read from the run records themselves (a live status), not from a lock
    file, so a crashed process cannot wedge a case forever: a record left
    live is reaped at server startup. The Mode 2/3 half of the list comes
    from ``nexus.modes.multi_role.busy_runs`` — one source of truth, so the
    CLI and this handler cannot disagree about whether a case is free.
    """
    running: list[dict[str, str]] = []

    def _note(run_id: str, sub: str) -> None:
        running.append({"run_id": run_id, "status": "running", "source": sub})

    # Mode 2 / Mode 3 — one record per run.
    #
    # WO-1C / 36f: ``planned`` is a LIVE state, not a terminal one. Mode 2's
    # director writes ``planned`` as soon as the work orders exist and keeps
    # it for the whole investigation — worker, verify and assess all run in
    # that state (``multi_role.py`` sets it in ``director_node``). Checking
    # only ``running`` made every in-flight Mode 2 run invisible, so a second
    # ``nexus mode2 run`` started on the same case while the first was still
    # working: two writers interleaving into one findings.json, which is the
    # exact race this guard exists to stop. The guard must read the run's
    # status vocabulary, not its own idea of it.
    from nexus.modes.multi_role import busy_runs

    for entry in busy_runs(case_dir, own_run_id=own_run_id):
        _note(entry["run_id"], entry["source"])

    # Mode 1's interpret / coverage / design runs are in busy_runs above (D133): the CLI
    # reads the same list, so the two surfaces answer alike.

    if not running:
        return None
    return JSONResponse(
        {
            "error": (
                "another analysis run is already running on this case — "
                "wait for it to finish, or stop it, before starting another."
            ),
            "running_runs": running,
        },
        status_code=409,
    )


def _lane_gate_error(*args, **kwargs):
    _o = _override("_lane_gate_error", _lane_gate_error)
    if _o is not None:
        return _o(*args, **kwargs)
    return _lane_gate_error_impl(*args, **kwargs)


def _lane_gate_error_impl(case_dir: Path):
    """409 while the evidence gate is blocked (operator rule, 2026-09-29).

    N2 must finish every registered artifact before any analysis stage runs.
    The lane writes ``analysis/lane_gate.json``; unprocessed FAIL rows block
    Mode 1, Mode 2, Mode 3 and the interpret/coverage/design pipeline
    modes until the examiner re-runs the lane (so the item processes) or records
    an audited skip via ``/portal/api/lane/skip``.

    Also carries the **SIFT preflight** (operator 2026-09-29): a case that
    *selects* the SIFT lane refuses while the SIFT host is unreachable — the
    same guard, scoped to SIFT only. The tools lane never reaches this helper.
    """
    from nexus.langgraph.lane_gate import gate_message, lane_gate_blocked

    gate = lane_gate_blocked(case_dir)
    if not gate:
        # SIFT is optional: an analysis run waits for it only while the lane has work
        # waiting on SIFT (D141). One rule for the portal and the CLIs.
        from nexus.langgraph.analysis_preflight import sift_blocks_analysis

        sift_msg = sift_blocks_analysis(case_dir)
        if sift_msg:
            return JSONResponse(
                {"error": "sift_required_unreachable", "message": sift_msg},
                status_code=409,
            )
        return None
    return JSONResponse(
        {
            "error": "evidence gate blocked",
            "lane_gate": gate,
            "message": gate_message(gate),
        },
        status_code=409,
    )


def _mode_route(path: str, handler, methods: list[str]):
    """Register a mode-owned route (kept as one registration point)."""
    return Route(path, handler, methods=methods)


def _validate_pipeline_run_id(*args, **kwargs):
    _o = _override("_validate_pipeline_run_id", _validate_pipeline_run_id)
    if _o is not None:
        return _o(*args, **kwargs)
    return _validate_pipeline_run_id_impl(*args, **kwargs)


def _validate_pipeline_run_id_impl(run_id: str) -> str | None:
    """Validate a pipeline run ID for safe filesystem lookups (P0-3)."""

    global _PIPELINE_RUN_ID_RE
    if _PIPELINE_RUN_ID_RE is None:
        _PIPELINE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
    rid = (run_id or "").strip()
    if not rid or rid in (".", "..") or ".." in rid or not _PIPELINE_RUN_ID_RE.match(rid):
        return "invalid run_id"
    return None


def _pipeline_run_status_path(*args, **kwargs):
    _o = _override("_pipeline_run_status_path", _pipeline_run_status_path)
    if _o is not None:
        return _o(*args, **kwargs)
    return _pipeline_run_status_path_impl(*args, **kwargs)


def _pipeline_run_status_path_impl(case_dir: Path, run_id: str) -> Path:
    if _validate_pipeline_run_id(run_id):
        raise ValueError(f"invalid run_id: {run_id!r}")
    runs_dir = (case_dir / "analysis" / "pipeline_runs").resolve()
    target = (runs_dir / f"{run_id}.json").resolve()
    if target.parent != runs_dir:
        raise ValueError(f"run_id escapes pipeline_runs directory: {run_id!r}")
    return target


def _persist_pipeline_run(*args, **kwargs):
    _o = _override("_persist_pipeline_run", _persist_pipeline_run)
    if _o is not None:
        return _o(*args, **kwargs)
    return _persist_pipeline_run_impl(*args, **kwargs)


def _persist_pipeline_run_impl(case_dir: Path, record: dict[str, Any]) -> None:
    """Write-through pipeline run state so status survives reload/restart."""
    try:
        path = _pipeline_run_status_path(case_dir, str(record.get("run_id") or ""))
        path.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write_json(path, record)
    except Exception as exc:  # noqa: BLE001
        logger.warning("pipeline run state persist failed: %s", exc)


def _load_json(*args, **kwargs):
    _o = _override("_load_json", _load_json)
    if _o is not None:
        return _o(*args, **kwargs)
    return _load_json_impl(*args, **kwargs)


def _load_json_impl(name: str, request=None) -> list:
    case_dir = _get_case_dir(request)
    if not case_dir:
        return []
    path = case_dir / name
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text())
        return data if isinstance(data, list) else []
    except (json.JSONDecodeError, OSError):
        return []


def _evidence_items(*args, **kwargs):
    _o = _override("_evidence_items", _evidence_items)
    if _o is not None:
        return _o(*args, **kwargs)
    return _evidence_items_impl(*args, **kwargs)


def _evidence_items_impl(request=None, case_dir: Path | None = None) -> list:
    """Registered evidence for a case from the SQLite system of record.

    Falls back to the flat mirror only if the registry read fails, so legacy
    pages never break while the one true list is SQLite.
    """
    directory = case_dir or _get_case_dir(request)
    if not directory:
        return []
    from nexus.case import evidence_service

    try:
        return evidence_service.list_evidence(directory)
    except Exception as exc:  # noqa: BLE001 — legacy page must not 500
        logger.warning("evidence list failed for %s: %s", directory.name, exc)
        return _load_json("evidence.json", request)


def _load_password_entry(*args, **kwargs):
    _o = _override("_load_password_entry", _load_password_entry)
    if _o is not None:
        return _o(*args, **kwargs)
    return _load_password_entry_impl(*args, **kwargs)


def _load_password_entry_impl(examiner: str) -> dict | None:
    """Load the examiner password entry from the shared nexus.auth store.

    Single source with `nexus config --setup-password` and
    `mode3.seal_case` — the previous dashboard-local store could diverge
    from the store the seal path reads.
    """
    from nexus.auth import _load_password_entry as _auth_load_password_entry

    return _auth_load_password_entry(examiner)


def _resolve_examiner(*args, **kwargs):
    _o = _override("_resolve_examiner", _resolve_examiner)
    if _o is not None:
        return _o(*args, **kwargs)
    return _resolve_examiner_impl(*args, **kwargs)


def _resolve_examiner_impl(request) -> str:
    from nexus.audit import resolve_examiner
    return resolve_examiner()


def _lockout_target() -> Path:
    app = sys.modules.get("nexus.dashboard.app")
    if app is not None:
        candidate = getattr(app, "_LOCKOUT_FILE", None)
        if candidate is not None:
            return candidate
    return _LOCKOUT_FILE


def _commit_failure_count(*args, **kwargs):
    _o = _override("_commit_failure_count", _commit_failure_count)
    if _o is not None:
        return _o(*args, **kwargs)
    return _commit_failure_count_impl(*args, **kwargs)


def _commit_failure_count_impl(examiner: str) -> int:
    from nexus.auth import failure_count

    return failure_count(
        examiner,
        lockout_file=_lockout_target(),
        window_seconds=_COMMIT_LOCKOUT_SECONDS,
    )


def _record_commit_failure(*args, **kwargs):
    _o = _override("_record_commit_failure", _record_commit_failure)
    if _o is not None:
        return _o(*args, **kwargs)
    return _record_commit_failure_impl(*args, **kwargs)


def _record_commit_failure_impl(examiner: str) -> None:
    from nexus.auth import record_failure

    record_failure(
        examiner,
        lockout_file=_lockout_target(),
        window_seconds=_COMMIT_LOCKOUT_SECONDS,
    )


def _clear_commit_failures(*args, **kwargs):
    _o = _override("_clear_commit_failures", _clear_commit_failures)
    if _o is not None:
        return _o(*args, **kwargs)
    return _clear_commit_failures_impl(*args, **kwargs)


def _clear_commit_failures_impl(examiner: str) -> None:
    from nexus.auth import clear_failures

    clear_failures(examiner, lockout_file=_lockout_target())


def _check_commit_lockout(*args, **kwargs):
    _o = _override("_check_commit_lockout", _check_commit_lockout)
    if _o is not None:
        return _o(*args, **kwargs)
    return _check_commit_lockout_impl(*args, **kwargs)


def _check_commit_lockout_impl(examiner: str) -> str | None:
    if _commit_failure_count(examiner) >= _MAX_COMMIT_ATTEMPTS:
        return f"Too many failed attempts. Locked for {_COMMIT_LOCKOUT_SECONDS // 60} minutes."
    return None


def _case_key(*args, **kwargs):
    _o = _override("_case_key", _case_key)
    if _o is not None:
        return _o(*args, **kwargs)
    return _case_key_impl(*args, **kwargs)


def _case_key_impl(case_dir: Path | None) -> str:
    """Stable per-case key for in-memory state (run lock, briefing cache).

    Uses the resolved path, not the basename: two case stores can hold a case
    with the same id (e.g. separate roots / pytest tmp dirs), and a basename
    key would wrongly share locks and cached payloads between them.
    """
    if case_dir is None:
        return ""
    try:
        return str(Path(case_dir).resolve())
    except OSError:
        return str(case_dir)


_briefing_cache: dict[str, tuple[float, dict]] = {}


_briefing_lock = threading.Lock()


_BRIEFING_TTL = 45.0  # seconds


def _cached_briefing(*args, **kwargs):
    _o = _override("_cached_briefing", _cached_briefing)
    if _o is not None:
        return _o(*args, **kwargs)
    return _cached_briefing_impl(*args, **kwargs)


def _cached_briefing_impl(case_dir: Path) -> dict:
    from nexus.langgraph.briefing import cached_case_briefing

    key = _case_key(case_dir)
    with _briefing_lock:
        hit = _briefing_cache.get(key)
        if hit and time.time() - hit[0] < _BRIEFING_TTL:
            return hit[1]
    payload = cached_case_briefing(case_dir)
    with _briefing_lock:
        _briefing_cache[key] = (time.time(), payload)
    return payload


def _warm_briefing_async(case_dir: Path) -> None:
    """Best-effort pre-warm persisted briefing cache after N2+N3 completion."""
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return

    def _warm():
        with contextlib.suppress(Exception):
            payload = _cached_briefing(case_dir)
            if payload:
                logger.debug("pre-warmed briefing cache for %s", case_dir.name)

    threading.Thread(target=_warm, daemon=True).start()


def _invalidate_briefing(case_id: str) -> None:
    with _briefing_lock:
        _briefing_cache.pop(case_id, None)


def _invalidate_briefing_directions(case_dir: Path) -> None:
    """Directions are tied to the briefing; any reprocessing makes them stale."""
    try:
        path = Path(case_dir) / "analysis" / "briefing_directions.json"
        if path.is_file():
            path.unlink()
    except OSError:
        pass


def _index_outcome(*args, **kwargs):
    _o = _override("_index_outcome", _index_outcome)
    if _o is not None:
        return _o(*args, **kwargs)
    return _index_outcome_impl(*args, **kwargs)


def _index_outcome_impl(index_steps: list[str]) -> tuple[bool, str | None]:
    """Structured outcome of a post-ingest ``_autoindex_case`` call.

    ``index_ok`` is True only when the refresh actually indexed rows; a failed
    or rejected ES re-index returns False with the error text in ``index_error``.
    A deliberate skip (ES URL empty / auto-index disabled) returns False with
    ``index_error=None`` so callers never mistake "did not run" for a clean refresh.
    """
    steps = [str(step or "") for step in (index_steps or []) if str(step or "").strip()]
    if not steps:
        return False, "auto-index returned no status"
    for step in steps:
        low = step.lower()
        if (
            low.startswith("n3 auto-index failed")
            or low.startswith("auto-index unavailable")
            or "auto-index failed" in low
            or "rejected by elasticsearch" in low
        ):
            return False, step[:300]
    if any(step.startswith("N3 auto-index:") for step in steps):
        return True, None
    return False, None


def _mark_timeline_stale(*args, **kwargs):
    _o = _override("_mark_timeline_stale", _mark_timeline_stale)
    if _o is not None:
        return _o(*args, **kwargs)
    return _mark_timeline_stale_impl(*args, **kwargs)


def _mark_timeline_stale_impl(case_dir: Path) -> bool:
    """Flag the case's timeline event store stale after new artifacts are ingested."""
    try:
        from nexus.langgraph.timeline_events import mark_events_stale

        return bool(mark_events_stale(case_dir, reason="new artifacts ingested"))
    except Exception:  # noqa: BLE001 - a stale flag must never fail the ingest
        return False

