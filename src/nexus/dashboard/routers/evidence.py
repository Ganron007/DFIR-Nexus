"""Dashboard domain router: evidence (T2-30)."""
from __future__ import annotations

import asyncio
import hashlib
import hmac as hmac_mod
import logging
import os
import time
from pathlib import Path

from starlette.responses import (
    JSONResponse,
    Response,
)

logger = logging.getLogger(__name__)

from nexus.dashboard.routers.shared import (
    _CHALLENGE_TTL,
    _COMMIT_LOCKOUT_SECONDS,
    _MAX_COMMIT_ATTEMPTS,
    _challenge_lock,
    _challenges,
    _check_commit_lockout,
    _clear_commit_failures,
    _commit_failure_count,
    _evidence_items,
    _get_case_dir,
    _index_outcome,
    _invalidate_briefing_directions,
    _load_password_entry,
    _mark_timeline_stale,
    _record_commit_failure,
    _resolve_case_dir_for,
    _resolve_examiner,
    _sealed_case_error,
    _transition_case_status,
)
from nexus.dashboard.routers.system import _SIFT_PROBE_CACHE


async def api_evidence(request):
    """GET /portal/api/evidence"""
    from nexus.ingest.fingerprint import propose_pairs

    ev = _evidence_items(request)
    return JSONResponse({
        "evidence": ev,
        "total": len(ev),
        "pair_proposals": propose_pairs(ev),
    })


async def api_evidence_pair(request):
    """POST /portal/api/evidence/pair — confirm a pre-processed output covers a raw artifact."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)
    raw_name = str(body.get("raw_name") or "").strip()
    output_name = str(body.get("output_name") or "").strip()
    output_sha256 = str(body.get("output_sha256") or "").strip().lower()
    if not raw_name or not output_name or not output_sha256:
        return JSONResponse(
            {"error": "raw_name, output_name, and output_sha256 are required"},
            status_code=400,
        )
    from nexus.audit import resolve_examiner
    from nexus.langgraph.lane_gate import confirm_preprocessed_pair

    gate = confirm_preprocessed_pair(
        case_dir,
        raw_name=raw_name,
        output_name=output_name,
        output_sha256=output_sha256,
        examiner=resolve_examiner(),
    )
    return JSONResponse({"status": gate.get("status", "recorded"), "gate": gate})


async def api_register_evidence(request):
    body = await request.json()
    # Strip surrounding quotes — examiners often paste "C:\path with spaces"
    path = str(body.get("path") or "").strip().strip('"').strip()
    case_dir = _resolve_case_dir_for(str(body.get("case_id") or ""), request)
    if not case_dir:
        return JSONResponse(
            {"ok": False, "error": "no case specified - create a case or select an active one"},
            status_code=400,
        )
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    if not path:
        return JSONResponse({"ok": False, "error": "path missing"}, status_code=400)
    # New evidence changes the index and the leads; old directions are stale.
    _invalidate_briefing_directions(case_dir)

    from nexus.audit import resolve_examiner
    from nexus.case import evidence_service

    if bool(body.get("sift_hosted")):
        # SIFT-hosted evidence (operator 2026-09-29): the path is remote; no
        # local read happens and the hash is supplied from the host or left
        # explicitly absent. Registration never refuses - the lane and the
        # SIFT preflight handle processing, and only a case that SELECTS SIFT
        # can ever be refused.
        try:
            result = evidence_service.register_remote_evidence(
                case_dir,
                path,
                sha256=str(body.get("sha256") or ""),
                description=str(body.get("description") or "portal register (SIFT-hosted)"),
                examiner=resolve_examiner(),
            )
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=409)
        _transition_case_status(case_dir.name, "intake", allowed_from={"created", "open"})
        return JSONResponse({"ok": True, "case_id": case_dir.name, **result})

    try:
        # B10: full-tree SHA-256 hashing is blocking IO — off the event loop.
        result = await asyncio.to_thread(
            evidence_service.register_evidence,
            case_dir,
            path,
            description=str(body.get("description") or "portal register"),
            examiner=resolve_examiner(),
        )
    except FileNotFoundError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    except ValueError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=409)

    # Evidence registered → intake. Never downgrades an ACTIVE case.
    _transition_case_status(case_dir.name, "intake", allowed_from={"created", "open"})
    return JSONResponse({"ok": True, "case_id": case_dir.name, **result})


async def api_evidence_verify(request):
    """POST /portal/api/evidence/verify — re-verify SHA-256 hashes of registered evidence."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)

    from nexus.case.evidence_service import verify_evidence

    # The canonical verifier hashes both files and registered directories.
    # Re-implementing it here treated a directory as a file and raised
    # PermissionError (Errno 13) on otherwise valid evidence registrations.
    result = await asyncio.to_thread(verify_evidence, case_dir)
    return JSONResponse(result)


async def api_sift_ingest(request):
    """POST /portal/api/sift/ingest — Option B: stage SIFT-produced outputs.

    The examiner ran SIFT tools elsewhere; this stages the outputs (file, dir,
    or .zip) into ``<case>/sift/extractions/<family>`` and refreshes the index
    so the rows are immediately queryable with the mapped fields. No SIFT host
    or MCP is required for this path.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)
    path = str(body.get("path") or "").strip().strip('"')
    family = str(body.get("family") or "").strip()
    if not path:
        return JSONResponse({"error": "path missing"}, status_code=400)

    from nexus.case.sift_ingest import stage_sift_outputs

    try:
        staged = await asyncio.to_thread(
            stage_sift_outputs, case_dir, [Path(path)], family=family
        )
    except FileNotFoundError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    except Exception as exc:  # noqa: BLE001 - a bad archive must read as 400
        return JSONResponse({"error": str(exc)[:300]}, status_code=400)

    _invalidate_briefing_directions(case_dir)
    index_steps: list[str] = []
    try:
        from nexus.langgraph.llm_pipeline import _autoindex_case

        index_steps = await asyncio.to_thread(_autoindex_case, case_dir)
    except Exception as exc:  # noqa: BLE001 - staging already succeeded
        index_steps = [f"auto-index unavailable: {exc}"]
    index_ok, index_error = _index_outcome(index_steps)
    timeline_stale = _mark_timeline_stale(case_dir)
    return JSONResponse({
        "ok": True,
        "staged": [str(p.relative_to(case_dir)) for p in staged],
        "index": index_steps,
        "index_ok": index_ok,
        "index_error": index_error,
        "timeline_stale": timeline_stale,
    })


async def api_sift_select(request):
    """POST /portal/api/sift/select — set/clear the SIFT lane selection.

    Operator 2026-09-29: the selector is the ONLY switch that can make a case
    refuse analysis while the SIFT host is unreachable — so selecting runs the
    online check immediately and reports it, and clearing is a first-class
    recovery path. Body: ``{case_id?, required: bool}``.
    """
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)
    case_dir = _resolve_case_dir_for(str(body.get("case_id") or ""), request)
    if not case_dir:
        return JSONResponse({"error": "no case specified"}, status_code=400)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed

    from nexus.langgraph.case_intake import clear_case_intake, persist_case_intake

    if bool(body.get("required")):
        persist_case_intake(case_dir, {"sift_required": "true"})
        from nexus.case.sift_sync import sift_reachable

        try:
            ok, msg = await asyncio.to_thread(sift_reachable)
        except Exception as exc:  # noqa: BLE001 - a failed probe reads as unreachable
            ok, msg = False, str(exc)
        _SIFT_PROBE_CACHE["result"] = (time.time(), bool(ok), str(msg)[:140])
        return JSONResponse(
            {"ok": True, "required": True, "reachable": bool(ok), "message": str(msg)[:200]}
        )

    clear_case_intake(case_dir, ("sift_required",))
    return JSONResponse({"ok": True, "required": False})


async def api_ingest(request):
    """POST /portal/api/ingest — importer lane on a path (post-N1–N8 stage).

    Auto-detects the format (or accepts ``source``) and imports the file/tree
    onto the same case index, then refreshes the index so N4–N8 see the rows.
    SIFT-produced outputs belong on ``/portal/api/sift/ingest`` instead.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)
    path = str(body.get("path") or "").strip().strip('"')
    source = str(body.get("source") or "").strip()
    if not path:
        return JSONResponse({"error": "path missing"}, status_code=400)
    if not Path(path).exists():
        return JSONResponse({"error": f"Path not found: {path}"}, status_code=400)

    from nexus.langgraph.timeline_merge import ingest_into_case

    try:
        # I1 must write artifacts to case/ingest/artifacts.jsonl before _autoindex_case
        # runs. ingest_auto only parses into memory, so the rows looked imported but
        # never became searchable in this case's index.
        result = await asyncio.to_thread(
            ingest_into_case, Path(path), case_dir, source or None)
    except Exception as exc:  # noqa: BLE001 - bad input reads as 400
        return JSONResponse({"error": str(exc)[:300]}, status_code=400)
    if not result.get("success"):
        return JSONResponse({"error": str(result.get("error") or "import failed")[:300]},
                            status_code=400)
    _invalidate_briefing_directions(case_dir)
    index_steps = []
    try:
        from nexus.langgraph.llm_pipeline import _autoindex_case

        index_steps = await asyncio.to_thread(_autoindex_case, case_dir)
    except Exception as exc:  # noqa: BLE001 - ingest already succeeded
        index_steps = [f"auto-index unavailable: {exc}"]
    index_ok, index_error = _index_outcome(index_steps)
    timeline_stale = _mark_timeline_stale(case_dir)
    return JSONResponse({
        "ok": True,
        "result": result,
        "index": index_steps,
        "index_ok": index_ok,
        "index_error": index_error,
        "timeline_stale": timeline_stale,
    })


async def api_lane_skip(request):
    """POST /portal/api/lane/skip - audited examiner skip for unprocessed evidence.

    Clears the evidence gate for the selected unprocessed jobs (or all of them
    when ``items`` is omitted) through the same HMAC challenge-response path as
    finding approvals. The rule it serves: never skip evidence processing - a
    skip is an explicit, attributable examiner decision, never a silent
    omission. Body: {challenge_id, response, reason, items?}.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    examiner = _resolve_examiner(request)
    if not examiner:
        return JSONResponse({"error": "No examiner identity"}, status_code=401)
    lockout_msg = _check_commit_lockout(examiner)
    if lockout_msg:
        return JSONResponse({"error": lockout_msg}, status_code=429)
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)
    challenge_id = body.get("challenge_id")
    response_hmac = body.get("response")
    reason = str(body.get("reason") or "").strip()
    items = body.get("items") or None
    if not challenge_id or not response_hmac:
        return JSONResponse({"error": "Missing challenge_id or response"}, status_code=400)
    if not reason:
        return JSONResponse(
            {"error": "reason is required - an evidence skip is an examiner "
                      "decision and must say why"}, status_code=400)
    with _challenge_lock:
        challenge = _challenges.pop(challenge_id, None)
    if not challenge:
        return JSONResponse({"error": "Invalid or expired challenge"}, status_code=401)
    now = time.time()
    if now - challenge["created_at"] > _CHALLENGE_TTL:
        return JSONResponse({"error": "Challenge expired"}, status_code=401)
    if challenge["examiner"] != examiner:
        return JSONResponse({"error": "Challenge/examiner mismatch"}, status_code=401)
    entry = _load_password_entry(examiner)
    if not entry:
        return JSONResponse({"error": "No password configured"}, status_code=403)
    try:
        stored_hash_bytes = bytes.fromhex(entry.get("hash", ""))
    except ValueError:
        return JSONResponse({"error": "Corrupted password entry"}, status_code=500)
    expected = hmac_mod.new(
        stored_hash_bytes, challenge["nonce"].encode("utf-8"), hashlib.sha256,
    ).hexdigest()
    if not hmac_mod.compare_digest(expected, response_hmac):
        _record_commit_failure(examiner)
        remaining = _MAX_COMMIT_ATTEMPTS - _commit_failure_count(examiner)
        msg = (f"Too many failed attempts. Locked for {_COMMIT_LOCKOUT_SECONDS // 60} minutes."
               if remaining <= 0 else f"Incorrect password. {remaining} attempt(s) remaining.")
        return JSONResponse({"error": msg}, status_code=401)
    _clear_commit_failures(examiner)

    from nexus.langgraph.lane_gate import examiner_skip

    out = examiner_skip(case_dir, examiner=examiner, reason=reason, items=items)
    try:
        from nexus.audit import AuditWriter

        AuditWriter("nexus", audit_dir=case_dir / "audit").log(
            tool="lane_gate_skip",
            params={"examiner": examiner, "reason": reason[:200],
                    **({"items": items} if items else {"scope": "all"})},
            result_summary={"added": out.get("added"),
                            "status": (out.get("gate") or {}).get("status")},
            source="portal",
        )
    except Exception:  # noqa: BLE001 - the skip itself already succeeded
        pass
    return JSONResponse({"ok": True, "added": out.get("added"),
                         "lane_gate": out.get("gate")})


async def api_fs_list(request):
    """GET /portal/api/fs/list?path=... — filesystem browsing for the
    evidence picker (WP: evidence path selection UI).

    No path → list drives (Windows) or root (POSIX). Read-only listing;
    never returns file contents.
    """
    import string as _string

    raw = (request.query_params.get("path") or "").strip().strip('"').strip()
    try:
        if not raw.strip():
            if os.name == "nt":
                drives = []
                for letter in _string.ascii_uppercase:
                    drive = f"{letter}:\\"
                    if Path(drive).exists():
                        drives.append(drive)
                entries = [
                    {"name": f"{d} Drive", "path": d, "is_dir": True, "size": None}
                    for d in drives
                ]
                return JSONResponse({"path": "", "parent": "", "drives": True, "entries": entries})
            return _list_dir(Path("/"))
        p = Path(raw)
        if not p.exists():
            return JSONResponse({"error": "path not found"}, status_code=404)
        if p.is_file():
            # Return file info so the picker can offer to add it directly
            return JSONResponse({
                "path": str(p.parent),
                "parent": str(p.parent.parent) if p.parent.parent != p.parent else "",
                "drives": False,
                "is_file": True,
                "file_entry": {"name": p.name, "path": str(p), "is_dir": False, "size": p.stat().st_size},
                "entries": [],
            })
        return _list_dir(p)
    except (OSError, ValueError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)


def _list_dir(p: Path) -> Response:
    """List one directory for the evidence picker (read-only)."""
    try:
        entries_raw = list(p.iterdir())
    except OSError as exc:
        return JSONResponse({"error": f"cannot list: {exc}"}, status_code=400)
    dirs, files = [], []
    for entry in entries_raw:
        try:
            is_dir = entry.is_dir()
        except OSError:
            continue
        if is_dir:
            dirs.append(entry)
        else:
            files.append(entry)
    dirs.sort(key=lambda x: x.name.lower())
    files.sort(key=lambda x: x.name.lower())

    def _size(path: Path) -> int | None:
        try:
            return path.stat().st_size
        except OSError:
            return None

    out = [
        {"name": d.name, "path": str(d), "is_dir": True, "size": None}
        for d in dirs
    ] + [
        {"name": f.name, "path": str(f), "is_dir": False, "size": _size(f)}
        for f in files
    ]
    parent = str(p.parent) if p.parent != p else ""
    return JSONResponse({"path": str(p), "parent": parent, "drives": False, "entries": out})

