"""Dashboard domain router: findings (T2-30)."""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac as hmac_mod
import json
import logging
import secrets
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from starlette.responses import (
    JSONResponse,
)

from nexus.case.locks import case_lock, lock_case_writes

logger = logging.getLogger(__name__)

from nexus.dashboard.routers.shared import (
    _CHALLENGE_MAX,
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
    _load_json,
    _load_password_entry,
    _override,
    _record_commit_failure,
    _resolve_examiner,
    _sealed_case_error,
)


async def get_commit_challenge(request) -> JSONResponse:
    """Issue a challenge nonce + salt for password verification."""
    examiner = _resolve_examiner(request)
    if not examiner:
        return JSONResponse({"error": "No examiner identity"}, status_code=401)

    lockout_msg = _check_commit_lockout(examiner)
    if lockout_msg:
        return JSONResponse({"error": lockout_msg}, status_code=429)

    entry = _load_password_entry(examiner)
    if not entry:
        return JSONResponse(
            {"error": "No password configured. Run: nexus config --setup-password"},
            status_code=403,
        )

    # Purge expired challenges
    now = time.time()
    with _challenge_lock:
        expired = [k for k, v in _challenges.items() if now - v["created_at"] > _CHALLENGE_TTL]
        for k in expired:
            del _challenges[k]
        if len(_challenges) >= _CHALLENGE_MAX:
            return JSONResponse({"error": "Too many active challenges"}, status_code=429)

        challenge_id = secrets.token_hex(16)
        nonce = secrets.token_hex(32)
        _challenges[challenge_id] = {
            "nonce": nonce,
            "examiner": examiner,
            "created_at": now,
        }

    return JSONResponse({
        "challenge_id": challenge_id,
        "nonce": nonce,
        "salt": entry["salt"],
        "iterations": 600000,
        "hash_algorithm": "SHA-256",
    })


async def get_commit_status(request) -> JSONResponse:
    """Probe approval readiness — no side effects (no challenge issued).

    Lets the UI explain up front whether the examiner password is configured
    and which identity it belongs to, instead of failing on Approve click.
    """
    examiner = _resolve_examiner(request)
    if not examiner:
        return JSONResponse({"examiner": None, "password_configured": False})
    entry = _load_password_entry(examiner)
    return JSONResponse({
        "examiner": examiner,
        "password_configured": bool(entry),
        "setup_hint": None if entry else "nexus config --setup-password",
    })


async def post_commit(request) -> JSONResponse:
    """Apply finding approvals with challenge-response authentication."""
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
    finding_ids = body.get("finding_ids", [])

    if not challenge_id or not response_hmac:
        return JSONResponse({"error": "Missing challenge_id or response"}, status_code=400)

    # Validate challenge
    with _challenge_lock:
        challenge = _challenges.pop(challenge_id, None)

    if not challenge:
        return JSONResponse({"error": "Invalid or expired challenge"}, status_code=401)

    now = time.time()
    if now - challenge["created_at"] > _CHALLENGE_TTL:
        return JSONResponse({"error": "Challenge expired"}, status_code=401)

    if challenge["examiner"] != examiner:
        return JSONResponse({"error": "Challenge/examiner mismatch"}, status_code=401)

    # Verify response: HMAC(stored_hash_bytes, nonce_bytes)
    entry = _load_password_entry(examiner)
    if not entry:
        return JSONResponse({"error": "No password configured"}, status_code=403)

    stored_hash_hex = entry.get("hash", "")
    try:
        stored_hash_bytes = bytes.fromhex(stored_hash_hex)
    except ValueError:
        return JSONResponse({"error": "Corrupted password entry"}, status_code=500)

    expected = hmac_mod.new(
        stored_hash_bytes,
        challenge["nonce"].encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    if not hmac_mod.compare_digest(expected, response_hmac):
        _record_commit_failure(examiner)
        remaining = _MAX_COMMIT_ATTEMPTS - _commit_failure_count(examiner)
        if remaining <= 0:
            msg = f"Too many failed attempts. Locked for {_COMMIT_LOCKOUT_SECONDS // 60} minutes."
        else:
            msg = f"Incorrect password. {remaining} attempt(s) remaining."
        return JSONResponse({"error": msg}, status_code=401)

    _clear_commit_failures(examiner)

    # If finding_ids is empty, reject — do not auto-approve all DRAFTs
    if not finding_ids:
        return JSONResponse(
            {"error": "finding_ids is required — select at least one finding"},
            status_code=400,
        )

    # WO-2: the examiner decides, but signs with the L1 verdict in front of
    # them. A DRAFT the verifier did not prove needs an explicit override
    # reason — recorded with the approval, never inferred.
    override_reasons = body.get("override_reasons") or {}
    if not isinstance(override_reasons, dict):
        return JSONResponse({"error": "override_reasons must be an object"}, status_code=400)
    verdicts: dict = {}
    with contextlib.suppress(Exception):
        from nexus.analysis.claim_verification import verify_drafts

        verdicts = await asyncio.to_thread(verify_drafts, case_dir)
    # WO-10: a finding with no verdict row (verification raised, or the id is
    # absent from the map) is UNVERIFIABLE - the CLI already requires a reason
    # for that class; the old `fid in verdicts` filter let exactly those
    # findings approve with no reason while recording the UNVERIFIABLE label.
    missing = [
        fid for fid in finding_ids
        if str((verdicts.get(fid) or {}).get("verdict") or "") != "PROVEN"
        and not str(override_reasons.get(fid) or "").strip()
    ]
    if missing:
        return JSONResponse(
            {
                "error": (
                    f"{len(missing)} finding(s) are not L1-PROVEN and need an "
                    f"override_reason: {', '.join(missing)}"
                ),
                "findings": {
                    fid: {
                        "verdict": str(
                            (verdicts.get(fid) or {}).get("verdict") or "UNVERIFIABLE"
                        ),
                        "failing_checks": [
                            {"id": key, "detail": (entry or {}).get("detail", "")}
                            for key, entry in (
                                (verdicts.get(fid) or {}).get("checks") or {}
                            ).items()
                            if (entry or {}).get("status") == "fail"
                        ],
                    }
                    for fid in missing
                },
            },
            status_code=400,
        )

    # Approve findings and write HMAC verification ledger
    approved = []
    errors = []
    for fid in finding_ids:
        try:
            row = verdicts.get(fid) or {}
            result = await asyncio.to_thread(
                _approve_finding,
                case_dir, fid, examiner, stored_hash_hex, entry.get("salt", ""),
                l1_verdict=str(row.get("verdict") or ""),
                override_reason=str(override_reasons.get(fid) or ""),
            )
            if result.get("status") == "APPROVED":
                approved.append(fid)
            else:
                errors.append({"id": fid, "error": result.get("message", "Unknown error")})
        except Exception as e:
            errors.append({"id": fid, "error": str(e)})

    # Finding-sourced timeline events carry the finding's status — refresh
    # after commit so approved evidence flips DRAFT → APPROVED on the wire.
    timeline_events = 0
    if approved:
        with contextlib.suppress(Exception):
            from nexus.langgraph.timeline_merge import rebuild_case_timeline

            timeline_events = len(await asyncio.to_thread(rebuild_case_timeline, case_dir))

    return JSONResponse({
        "status": "committed",
        "approved": approved,
        "errors": errors,
        "examiner": examiner,
        "timeline_events": timeline_events,
    })


def _approve_finding(*args, **kwargs):
    _o = _override("_approve_finding", _approve_finding)
    if _o is not None:
        return _o(*args, **kwargs)
    return _approve_finding_impl(*args, **kwargs)


@lock_case_writes
def _approve_finding_impl(
    case_dir: Path,
    finding_id: str,
    examiner: str,
    stored_hash_hex: str,
    salt: str,
    *,
    l1_verdict: str = "",
    override_reason: str = "",
) -> dict:
    """Approve one finding through the shared examiner service."""
    from nexus.case.approval_service import commit_approval, signing_key_from_stored_hash

    result = commit_approval(
        case_dir,
        finding_id,
        examiner,
        l1_verdict=l1_verdict,
        override_reason=override_reason,
        signing_key=signing_key_from_stored_hash(stored_hash_hex),
        salt=salt,
    )
    if result.get("status") != "APPROVED":
        return {
            "status": "error",
            "message": result.get("message") or result.get("error") or "Unknown error",
            "seal_reason": result.get("seal_reason"),
        }
    return result


async def api_findings(request):
    """GET /portal/api/findings?status=DRAFT&limit=20

    DRAFT rows carry their Level 1 verdict (WO-2) so the approval desk shows
    which claims hold before the examiner signs. Best-effort: if verification
    cannot run, the rows are returned without an ``l1`` block and the commit
    path treats them as UNVERIFIABLE.
    """
    findings = _load_json("findings.json", request)
    status = request.query_params.get("status")
    limit = int(request.query_params.get("limit", "0"))
    if status:
        findings = [f for f in findings if f.get("status", "").upper() == status.upper()]
    if limit > 0:
        findings = findings[:limit]
    if findings and status and status.upper() == "DRAFT":
        case_dir = _get_case_dir(request)
        if case_dir:
            with contextlib.suppress(Exception):
                from nexus.analysis.claim_verification import verify_drafts

                verdicts = await asyncio.to_thread(verify_drafts, case_dir)
                for f in findings:
                    row = verdicts.get(str(f.get("id") or ""))
                    if not row:
                        continue
                    f["l1"] = {
                        "verdict": row.get("verdict"),
                        "counts": row.get("counts") or {},
                        "failing_checks": [
                            {"id": key, "detail": (entry or {}).get("detail", "")}
                            for key, entry in (row.get("checks") or {}).items()
                            if (entry or {}).get("status") == "fail"
                        ],
                    }
    return JSONResponse({"findings": findings, "total": len(findings)})


async def api_audit_for_finding(request):
    """GET /portal/api/audit/{finding_id}"""
    finding_id = request.path_params.get("finding_id", "")
    if not finding_id:
        return JSONResponse({"error": "Missing finding_id"}, status_code=400)
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    audit_dir = case_dir / "audit"
    if not audit_dir.exists():
        return JSONResponse({"entries": [], "finding_id": finding_id})
    entries = []
    for jsonl_file in sorted(audit_dir.glob("*.jsonl")):
        for line in jsonl_file.read_text().splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
                if finding_id in json.dumps(entry):
                    entries.append(entry)
            except json.JSONDecodeError:
                continue
    return JSONResponse({"entries": entries, "finding_id": finding_id, "total": len(entries)})


async def api_timeline(request):
    """GET /portal/api/timeline?event_type=execution&limit=50"""
    events = _load_json("timeline.json", request)
    ev_type = request.query_params.get("event_type")
    limit = int(request.query_params.get("limit", "0"))
    if ev_type:
        events = [e for e in events if e.get("event_type", "") == ev_type]
    if limit > 0:
        events = events[:limit]
    return JSONResponse({"events": events, "total": len(events)})


async def api_summary(request):
    """GET /portal/api/summary"""
    findings = _load_json("findings.json", request)
    timeline = _load_json("timeline.json", request)
    evidence = _evidence_items(request)
    todos = _load_json("todos.json", request)
    gate: dict[str, Any] = {}
    n_stages: list[dict[str, Any]] = []
    case_dir = _get_case_dir(request)
    freshness: dict[str, Any] = {"verified_at": "", "result": "unknown", "items": []}
    if case_dir is not None:
        from nexus.langgraph.lane_gate import lane_stages, read_lane_gate

        gate = read_lane_gate(case_dir)
        n_stages = lane_stages(case_dir)
        # WO-A5: the freshness word captured at lane start/end (ok / modified
        # / missing / unknown) — additive, the summary never re-hashes.
        try:
            from nexus.analysis.freshness import freshness_brief

            freshness = freshness_brief(case_dir)
        except Exception:  # noqa: BLE001 - surfaces never break the summary
            pass
    return JSONResponse({
        "findings": {"total": len(findings), "draft": sum(1 for f in findings if f.get("status") == "DRAFT"),
                      "approved": sum(1 for f in findings if f.get("status") == "APPROVED"),
                      "rejected": sum(1 for f in findings if f.get("status") == "REJECTED")},
        "timeline": len(timeline),
        "evidence": len(evidence),
        "todos": {"total": len(todos), "open": sum(1 for t in todos if t.get("status") != "completed")},
        # Evidence gate + N1-N8 stage control (operator rule, 2026-09-29):
        # an unprocessed artifact is visible here, not only in a log.
        "lane_gate": gate,
        "n_stages": n_stages,
        # WO-A5: evidence freshness for the UI chip.
        "freshness": {
            "verified_at": freshness.get("verified_at", ""),
            "result": freshness.get("result", "unknown"),
        },
    })


async def api_transparency(request):
    """GET /portal/api/transparency"""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    from nexus.transparency import transparency_verify
    result = transparency_verify(case_dir.name)
    return JSONResponse(result)


async def api_iocs(request):
    """GET /portal/api/iocs — unified case IOC store.

    iocs.json is the canonical store: evidence-registered indicators (via
    the SQLite→flat mirror) plus finding IOCs merged at stage time
    (auto-extracted hashes/IPs/URLs/domains/emails + explicit entries).
    Explicit finding-level IOCs not yet in the store are merged in here so
    the page always shows the full picture.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    from nexus.case_manager import CaseManager as FlatCaseManager

    iocs = FlatCaseManager()._load_iocs(case_dir)
    findings = _load_json("findings.json", request)
    findings_by_id = {f.get("id"): f for f in findings}

    seen = {str(i.get("value") or "").lower() for i in iocs}
    for f in findings:
        for ioc in f.get("iocs") or []:
            if not isinstance(ioc, dict):
                continue
            val = str(ioc.get("value", ioc.get("indicator", ""))).lower()
            if not val or val in seen:
                continue
            seen.add(val)
            rec = dict(ioc)
            rec["source_findings"] = list(
                dict.fromkeys((rec.get("source_findings") or []) + [f.get("id")])
            )
            iocs.append(rec)

    for ioc in iocs:
        linked = [
            findings_by_id[fid] for fid in (ioc.get("source_findings") or [])
            if fid in findings_by_id
        ]
        ioc["finding_title"] = "; ".join(f.get("title", "") for f in linked)
        ioc["finding_status"] = "; ".join(
            sorted({f.get("status", "DRAFT") for f in linked})
        )
    return JSONResponse({"iocs": iocs, "total": len(iocs)})


async def api_todos(request):
    """GET /portal/api/todos?status=open"""
    todos = _load_json("todos.json", request)
    status = request.query_params.get("status", "")
    if status:
        todos = [t for t in todos if t.get("status", "open") == status]
    return JSONResponse({"todos": todos, "total": len(todos)})


async def api_todos_add(request):
    """POST /portal/api/todos — {description, assignee?, priority?,
    related_findings?}. Examiner follow-ups; not signed — same trust level
    as workbench bookmarks."""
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
    desc = str(body.get("description") or "").strip()
    if not desc:
        return JSONResponse({"error": "Missing description"}, status_code=400)
    related = body.get("related_findings")
    if related is not None and not (
        isinstance(related, list) and all(isinstance(r, str) for r in related)
    ):
        return JSONResponse(
            {"error": "related_findings must be a list of finding IDs"},
            status_code=400,
        )
    from nexus.case_manager import CaseManager as FlatCaseManager

    try:
        result = FlatCaseManager().add_todo(
            desc,
            assignee=str(body.get("assignee") or ""),
            priority=str(body.get("priority") or "medium"),
            related_findings=related,
            examiner_override=_resolve_examiner(request),
            case_dir=case_dir,
        )
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse(result)


async def api_todos_update(request):
    """POST /portal/api/todos/update — {todo_id, status?, note?, assignee?,
    priority?}. Status 'completed' stamps completed_at; 'open' reopens."""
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
    todo_id = str(body.get("todo_id") or body.get("id") or "").strip()
    if not todo_id:
        return JSONResponse({"error": "Missing todo_id"}, status_code=400)
    status = str(body.get("status") or "").strip().lower()
    if status and status not in ("open", "in_progress", "completed"):
        return JSONResponse(
            {"error": "status must be open|in_progress|completed"},
            status_code=400,
        )
    if not status and not str(body.get("note") or "").strip() \
            and not str(body.get("assignee") or "").strip() \
            and not str(body.get("priority") or "").strip():
        return JSONResponse({"error": "Nothing to update"}, status_code=400)
    from nexus.case_manager import CaseManager as FlatCaseManager

    try:
        result = FlatCaseManager().update_todo(
            todo_id,
            status=status,
            note=str(body.get("note") or ""),
            assignee=str(body.get("assignee") or ""),
            priority=str(body.get("priority") or ""),
            examiner_override=_resolve_examiner(request),
            case_dir=case_dir,
        )
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    if result.get("status") == "not_found":
        return JSONResponse({"error": f"TODO not found: {todo_id}"}, status_code=404)
    return JSONResponse(result)


async def api_findings_reject(request):
    """POST /portal/api/findings/reject — reject DRAFT findings with a reason.

    Intentionally does NOT require HMAC challenge-response: rejection is a
    non-cryptographic state transition (DRAFT → REJECTED), not an attestation.
    Approval (DRAFT → APPROVED) always requires HMAC via POST /portal/api/commit.
    Rejection is logged with examiner identity, timestamp, and reason in both
    findings.json and the SQLite store for audit traceability.
    """
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)
    raw_ids = body.get("finding_ids", [])
    if not isinstance(raw_ids, list):
        return JSONResponse({"error": "finding_ids must be a list"}, status_code=400)
    finding_ids = list(dict.fromkeys(
        s for s in (str(fid).strip() for fid in raw_ids) if s))
    reason = str(body.get("reason") or "").strip()
    if not finding_ids:
        return JSONResponse({"error": "finding_ids is required"}, status_code=400)
    if not reason:
        return JSONResponse({"error": "reason is required"}, status_code=400)

    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed

    examiner = str(body.get("examiner") or "").strip() or _resolve_examiner(request)

    findings_path = case_dir / "findings.json"
    findings: list[dict[str, Any]] = []
    if findings_path.is_file():
        try:
            data = json.loads(findings_path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                findings = data
        except Exception:
            findings = []
    by_id = {}
    for f in findings:
        fid = f.get("id") or f.get("finding_id", "")
        if fid:
            by_id[fid] = f
    missing = [fid for fid in finding_ids if fid not in by_id]
    if missing:
        return JSONResponse(
            {"error": "finding_ids not found", "missing": missing},
            status_code=404)
    blocked = [
        {
            "finding_id": fid,
            "status": str(by_id[fid].get("status") or ""),
        }
        for fid in finding_ids
        if str(by_id[fid].get("status") or "").upper() != "DRAFT"
    ]
    try:
        from nexus.case import CaseManager
        from nexus.case.schemas import ApprovalState
        from nexus.config import settings
        mgr = CaseManager(settings.cases_root / "cases.db")
        try:
            for fid in finding_ids:
                if any(b["finding_id"] == fid for b in blocked):
                    continue
                f_obj = mgr.store.get_finding(fid, case_id=case_dir.name)
                if (f_obj is not None
                        and f_obj.approval_state != ApprovalState.DRAFT):
                    blocked.append({
                        "finding_id": fid,
                        "status": str(f_obj.approval_state).upper(),
                    })
        finally:
            mgr.close()
    except Exception as exc:
        logger.warning("Failed prevalidating SQLite states on reject: %s", exc)
    if blocked:
        return JSONResponse(
            {"error": "only DRAFT findings can be rejected", "blocked": blocked},
            status_code=409)

    rejected = []
    # Update findings.json. WO-14: re-read under the case lock so a writer
    # between the prevalidation read and this write cannot lose an update.
    try:
        with case_lock(case_dir):
            from nexus.case.approval_service import commit_rejection

            for fid in finding_ids:
                result = commit_rejection(case_dir, fid, examiner, reason)
                if result.get("status") == "REJECTED":
                    rejected.append(fid)
    except Exception as exc:
        logger.warning("Failed updating findings.json on reject: %s", exc)
        return JSONResponse(
            {"error": f"could not update findings.json: {exc}"},
            status_code=500)

    # Best-effort sync to SQLite store
    try:
        from nexus.case import CaseManager
        from nexus.case.schemas import ApprovalState
        from nexus.config import settings
        mgr = CaseManager(settings.cases_root / "cases.db")
        for fid in rejected:
            f_obj = mgr.store.get_finding(fid, case_id=case_dir.name)
            if f_obj and f_obj.approval_state == ApprovalState.DRAFT:
                f_obj.approval_state = ApprovalState.REJECTED
                f_obj.rejected_by = examiner
                f_obj.rejected_at = datetime.now(UTC)
                f_obj.rejection_reason = reason
                mgr.store.save_finding(f_obj)
            elif f_obj:
                logger.warning(
                    "Skipping SQLite reject for %s: state %s is not DRAFT",
                    fid, f_obj.approval_state)
        mgr.close()
    except Exception as exc:
        logger.warning("Failed updating SQLite on reject: %s", exc)

    return JSONResponse({"ok": True, "rejected": rejected})


async def api_finding_peer_review(request):
    """POST /portal/api/finding/peer-review — record independent technical peer review.

    Requires password authentication for the peer reviewer and verifies that the
    reviewer is distinct from the original approver (WP 13.13 / ISO 17025).
    """
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)

    finding_id = str(body.get("finding_id") or "").strip()
    reviewer = str(body.get("reviewer") or "").strip()
    password = str(body.get("password") or "")

    if not finding_id:
        return JSONResponse({"error": "finding_id is required"}, status_code=400)
    if not reviewer:
        return JSONResponse({"error": "reviewer is required"}, status_code=400)
    if not password:
        return JSONResponse({"error": "password is required"}, status_code=400)

    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)

    findings_path = case_dir / "findings.json"
    if not findings_path.is_file():
        return JSONResponse({"error": "Case has no findings.json"}, status_code=404)

    try:
        findings = json.loads(findings_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return JSONResponse({"error": f"Failed reading findings: {exc}"}, status_code=500)

    target_finding = next((f for f in findings if f.get("id") == finding_id), None)
    if not target_finding:
        return JSONResponse({"error": f"Finding {finding_id} not found"}, status_code=404)

    from nexus.auth import sign_peer_review

    try:
        review_record = sign_peer_review(
            case_id=case_dir.name,
            finding_id=finding_id,
            reviewer=reviewer,
            password=password,
            finding_data=target_finding,
        )
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    except Exception as exc:
        return JSONResponse({"error": f"Peer review failed: {exc}"}, status_code=500)

    target_finding["peer_review"] = {
        "status": "VERIFIED",
        "reviewed_by": review_record["reviewed_by"],
        "reviewed_at": review_record["reviewed_at"],
        "revision_id": review_record["revision_id"],
    }
    findings_path.write_text(json.dumps(findings, indent=2), encoding="utf-8")

    return JSONResponse({
        "status": "ok",
        "finding_id": finding_id,
        "peer_review": target_finding["peer_review"],
    })


def _slim_chat_hits(hits: list) -> list[dict]:
    """Compact hits for the persisted transcript — the chat file must not grow
    by ~40 KB per turn (full rows stay available via Explore/ES)."""
    out: list[dict] = []
    for h in hits or []:
        if not isinstance(h, dict):
            continue
        item: dict = {}
        for key in ("family", "file", "line", "host", "user", "event_id", "ts", "terms"):
            value = h.get(key)
            if value not in (None, ""):
                item[key] = str(value)[:200]
        item["text"] = str(h.get("text") or "")[:400]
        out.append(item)
    return out

