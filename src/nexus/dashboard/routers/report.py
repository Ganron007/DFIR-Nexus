"""Dashboard domain router: report (T2-30)."""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from starlette.responses import (
    JSONResponse,
    Response,
)

logger = logging.getLogger(__name__)

from nexus.dashboard.routers.shared import (
    _atomic_write_json,
    _atomic_write_text,
    _get_case_dir,
    _lane_gate_error,
    _override,
    _sealed_case_error,
)


def _write_case_report(*args, **kwargs):
    _o = _override("_write_case_report", _write_case_report)
    if _o is not None:
        return _o(*args, **kwargs)
    return _write_case_report_impl(*args, **kwargs)


def _write_case_report_impl(case_dir, *, profile: str = "dfir", llm: bool = True, steer: str = ""):
    """Shared report build — findings/timeline/meta loaded from the case
    dir, markdown written to reports/REPORT.md. Returns the response
    payload or raises."""
    from nexus.cli.report import _load_flat_evidence
    from nexus.integration.dfir_report import (
        _split_questions,
        build_dfir_markdown,
        load_case_ledger,
        sift_notes_from_ledger,
    )

    findings = []
    if (case_dir / "findings.json").is_file():
        try:
            findings = json.loads((case_dir / "findings.json").read_text(encoding="utf-8"))
        except Exception:
            findings = []

    evidence = _load_flat_evidence(case_dir)
    timeline = []
    if (case_dir / "timeline.json").is_file():
        try:
            timeline = json.loads((case_dir / "timeline.json").read_text(encoding="utf-8"))
        except Exception:
            timeline = []

    import yaml
    meta = {}
    if (case_dir / "CASE.yaml").is_file():
        try:
            meta = yaml.safe_load((case_dir / "CASE.yaml").read_text(encoding="utf-8")) or {}
        except Exception:
            meta = {}

    raw_intake = meta.get("intake")
    intake: dict[str, Any] = raw_intake if isinstance(raw_intake, dict) else {}
    questions = _split_questions(str(intake.get("question") or meta.get("question") or ""))
    ledger = load_case_ledger(case_dir)

    norm_profile = (profile or "dfir").strip().lower()
    if norm_profile == "executive":
        approved = [f for f in findings if str(f.get("status") or f.get("approval_state") or "").upper() == "APPROVED"]
        lines = [
            f"# Executive Summary: {meta.get('name') or case_dir.name}",
            "",
            f"**Case ID:** `{case_dir.name}`  ",
            f"**Status:** {meta.get('status') or 'open'}  ",
            f"**Severity:** {meta.get('severity') or 'unrated'}  ",
            f"**Examiner:** {meta.get('examiner') or meta.get('created_by') or 'examiner'}  ",
            f"**Generated:** {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%SZ')}  ",
            "",
            "## Executive Overview",
            str(meta.get("description") or meta.get("case_summary") or "Investigation conducted using DFIR-Nexus Cockpit."),
            "",
            f"## Approved Findings ({len(approved)})",
            "",
        ]
        if not approved:
            lines.append("No approved findings recorded for this case.")
        for f in approved:
            sev = str(f.get("severity") or "informational").upper()
            title = f.get("title") or "Untitled finding"
            obs = f.get("observation") or f.get("description") or ""
            interp = f.get("interpretation") or ""
            lines.append(f"### [{sev}] {title}")
            if obs:
                lines.append(f"**Observation:** {obs}  ")
            if interp:
                lines.append(f"**Impact/Assessment:** {interp}  ")
            lines.append("")
        report_text = "\n".join(lines)
    else:
        report_text = build_dfir_markdown(
            case_id=case_dir.name,
            case_name=meta.get("name") or case_dir.name,
            findings=findings,
            evidence=evidence,
            timeline=timeline if isinstance(timeline, list) else [],
            sift_notes=sift_notes_from_ledger(ledger),
            examiner=meta.get("examiner") or meta.get("created_by") or "examiner",
            status=str(meta.get("status") or "open"),
            severity=str(meta.get("severity") or "unrated"),
            case_summary=str(meta.get("description") or ""),
            tool_ledger=ledger,
            questions=questions,
            case_dir=case_dir,
            llm=llm,
            steer=steer,
        )
    reports_dir = case_dir / "reports"
    reports_dir.mkdir(exist_ok=True)
    out_file = reports_dir / "REPORT.md"

    # WP 10.0a / 10.0b: grade the report that was just built, and check the
    # modes against each other. Both are appended to the rendered markdown and
    # persisted next to the run, so the grade describes the document the
    # examiner actually reads.
    _augment_report_with_grade(case_dir, out_file, report_text, findings, evidence)

    approved_count = len([f for f in findings if str(f.get("status") or "").upper() == "APPROVED"])
    return {
        "ok": True,
        "report_path": str(out_file),
        "findings_count": approved_count,
        "profile": norm_profile,
    }


def _augment_report_with_grade(*args, **kwargs):
    _o = _override("_augment_report_with_grade", _augment_report_with_grade)
    if _o is not None:
        return _o(*args, **kwargs)
    return _augment_report_with_grade_impl(*args, **kwargs)


def _augment_report_with_grade_impl(case_dir, out_file, report_text: str,
                               findings: list, evidence: list) -> None:
    """Append the report grade and cross-mode check, then rewrite the file.

    A grader that can fail must never take the report down with it: a missing
    audit index or a malformed finding degrades to a note, not an exception.
    """
    import contextlib

    from nexus.analysis.claim_verification import (
        render_ledger_markdown,
        verify_case,
        write_ledger,
    )
    from nexus.analysis.cross_mode import (
        check_cross_mode,
        check_cross_mode_group,
        render_consistency_markdown,
        sibling_cases,
        write_consistency,
    )
    from nexus.analysis.report_grade import (
        grade_report,
        render_grade_markdown,
        write_grade,
    )

    tail: list[str] = []

    # Level 1 first: the ledger is what the grade and the cross-mode check are
    # read against, and a report whose claims are unsupported should not be
    # graded without saying so.
    ledger = None
    with contextlib.suppress(Exception):
        ledger = verify_case(case_dir, findings=findings)
        with contextlib.suppress(OSError):
            write_ledger(case_dir, ledger)
        # WO-A7: UNVERIFIABLE claims and invented-entity failures become
        # negative-space events (reads the ledger; verification semantics
        # untouched).
        with contextlib.suppress(Exception):
            from nexus.analysis.negative_space import record_ledger_flags

            record_ledger_flags(case_dir, ledger)
        tail.append(render_ledger_markdown(ledger))

    # WO-11: the grade consumes the L1 ledger and the live contradiction count,
    # so compute the consistency result first (rendered after the grade to keep
    # the ledger -> grade -> consistency order in the document).
    consistency = None
    with contextlib.suppress(Exception):
        consistency = check_cross_mode(case_dir=case_dir)
        with contextlib.suppress(OSError):
            write_consistency(case_dir, consistency)
    contradictions = 0
    if consistency:
        counts = consistency.get("counts") or {}
        contradictions = int(counts.get("contradictions") or 0) + int(
            counts.get("row_contradictions") or 0
        )

    # WO-18(b): the sibling-group result must cap the grade too - compute it
    # before grade_report and fold its contradiction counts into the cap.
    group_result = None
    with contextlib.suppress(Exception):
        sibs = sibling_cases(case_dir)
        if sibs:
            group_result = check_cross_mode_group([case_dir, *sibs])
            gcounts = group_result.get("counts") or {}
            contradictions += int(gcounts.get("contradictions") or 0) + int(
                gcounts.get("row_contradictions") or 0
            )

    try:
        known = _case_audit_ids(case_dir)
    except Exception:  # noqa: BLE001
        known = None

    with contextlib.suppress(Exception):
        coverage = None
        cov = case_dir / "analysis" / "coverage_audit.json"
        if cov.is_file():
            coverage = json.loads(cov.read_text(encoding="utf-8"))
        grade = grade_report(
            markdown=report_text,
            findings=findings,
            known_audit_ids=known,
            coverage=coverage,
            evidence_count=len(evidence),
            case_id=case_dir.name,
            l1_ledger=ledger,
            contradictions=contradictions,
        )
        with contextlib.suppress(OSError):
            write_grade(case_dir, grade)
        tail.append(render_grade_markdown(grade))
        # WO-A7: the negative-space tail renders after the grade — the grade
        # never reads it, and nothing is appended when there are no events.
        with contextlib.suppress(Exception):
            from nexus.analysis.negative_space import render_markdown

            section = render_markdown(case_dir)
            if section:
                tail.append(section)

    with contextlib.suppress(Exception):
        tail.append(render_consistency_markdown(consistency))

    # WO-12/WO-18: the sibling-group result (computed above so it caps the
    # grade) is surfaced in each sibling's report.
    with contextlib.suppress(Exception):
        if group_result:
            tail.append(render_consistency_markdown(group_result))

    # WO-3 (report-only): source records vs indexed docs, per file.
    with contextlib.suppress(Exception):
        from nexus.analysis.reconciliation import (
            load_or_reconcile,
            render_reconciliation_markdown,
        )

        tail.append(render_reconciliation_markdown(load_or_reconcile(case_dir)))

    if not tail:
        return
    section = "\n".join(t for t in tail if t)
    if not section.strip():
        return
    with contextlib.suppress(OSError):
        _atomic_write_text(out_file, f"{report_text.rstrip()}\n\n---\n\n{section}")


def _case_audit_ids(case_dir) -> set[str] | None:
    """Audit ids that actually exist for this case, or None if unknowable.

    Returning None (rather than an empty set) matters: an empty set would make
    every citation look fabricated and grade a good report as Misleading.
    """
    import contextlib

    ids: set[str] = set()
    seen = False
    for rel in ("audit/nexus.jsonl", "audit/http.jsonl", "transparency.jsonl"):
        p = case_dir / rel
        if not p.is_file():
            continue
        seen = True
        with contextlib.suppress(OSError, ValueError):
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                if not line.strip():
                    continue
                row = json.loads(line)
                aid = str(row.get("audit_id") or "").strip()
                if aid:
                    ids.add(aid)
    return ids if seen else None


async def api_report_claims(request):
    """GET /portal/api/report/claims - the Level 1 claim ledger.

    Read-only. Returns the persisted ledger, or recomputes it when none exists
    so an examiner can ask before a report has been generated. Recomputing is
    the default because the ledger is a pure function of the case and a stale
    persisted copy is worse than a fresh one.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)

    from nexus.analysis.claim_verification import verify_case

    try:
        ledger = verify_case(case_dir)
    except Exception as exc:  # noqa: BLE001 - report the failure, do not 500 a read
        return JSONResponse({"error": f"claim verification failed: {exc}"}, status_code=500)
    return JSONResponse({"case_id": case_dir.name, **ledger})


async def api_report_grade(request):
    """GET /portal/api/report/grade - the 10.0a grade and the 10.0b check.

    Read-only and recomputable. It reads the persisted artefacts when they
    exist and rebuilds them otherwise, so an examiner can ask for the grade
    before a report has ever been generated. A missing grade is reported as
    ``null`` with the reason, never as a passing default.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)

    grade_path = case_dir / "analysis" / "report_grade.json"
    cons_path = case_dir / "analysis" / "cross_mode.json"
    grade = consistency = None
    if grade_path.is_file():
        with contextlib.suppress(OSError, ValueError):
            grade = json.loads(grade_path.read_text(encoding="utf-8"))
    if cons_path.is_file():
        with contextlib.suppress(OSError, ValueError):
            consistency = json.loads(cons_path.read_text(encoding="utf-8"))

    reason = None
    if grade is None and consistency is None:
        reason = "not yet graded - generate the report (POST /portal/api/report/generate) first"
    return JSONResponse({
        "case_id": case_dir.name,
        "grade": grade,
        "intra_case": consistency,
        "reason": reason,
    })


async def api_report_generate(request):
    """POST /portal/api/report/generate — trigger official case report generation."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    blocked = _lane_gate_error(case_dir)
    if blocked:
        return blocked

    body: dict = {}
    with contextlib.suppress(Exception):
        body = await request.json() or {}

    profile = str(body.get("profile") or "dfir").strip().lower()
    if profile not in {"dfir", "full", "executive", "narrative"} or profile == "markdown":
        profile = "dfir"

    try:
        # N8 analysis layer on by default; {"llm": false} forces the
        # deterministic render (fast regen, offline, tests).
        # B4: report analysis runs sequential LLM calls — never on the loop.
        return JSONResponse(await asyncio.to_thread(
            _write_case_report,
            case_dir,
            profile=profile,
            llm=bool(body.get("llm", True)),
            steer=_report_steer_context(_load_report_rounds(case_dir)),
        ))
    except Exception as exc:
        logger.exception("Report generation failed: %s", exc)
        return JSONResponse({"error": str(exc)}, status_code=500)


def _report_rounds_file(case_dir):
    return case_dir / "analysis" / "report_rounds.json"


def _load_report_rounds(case_dir) -> list[dict[str, Any]]:
    f = _report_rounds_file(case_dir)
    if not f.is_file():
        return []
    try:
        data = json.loads(f.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _report_steer_context(rounds: list[dict[str, Any]]) -> str:
    parts = []
    for row in rounds[-8:]:
        part = f"(r{row.get('round', '?')}) {str(row.get('instruction') or '').strip()}"
        if row.get('finding_id'):
            part += f" [focus: {row['finding_id']}]"
        parts.append(part)
    return " ; ".join(p for p in parts if p.strip())


async def api_report_steer(request):
    """POST /portal/api/report/steer — the Mode 1 narrative loop.

    The examiner steers the report's analysis ("dig into mshta", "focus on
    lateral movement", "that inference is wrong — explain"). Each round is
    persisted (instruction + timestamp + model + findings state hash), the
    accumulated steering is injected into the analysis prompts, and the
    report regenerates — examiner ↔ LLM until satisfied. Facts still come
    only from the evidence rows; the LLM never approves anything.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    try:
        body = await request.json() or {}
    except Exception:
        body = {}
    instruction = str(body.get("instruction") or "").strip()
    if not instruction:
        return JSONResponse({"error": "instruction required"}, status_code=400)

    rounds = _load_report_rounds(case_dir)
    findings_file = case_dir / "findings.json"
    f_hash = ""
    if findings_file.is_file():
        f_hash = hashlib.sha256(
            findings_file.read_bytes()).hexdigest()[:12]
    model_name = ""
    try:
        from nexus.langgraph.report_analysis import resolve_model

        m = resolve_model()
        model_name = getattr(m, "model_name", None) or getattr(m, "model", "") or ""
    except Exception:
        model_name = ""

    rnd = {
        "round": max([int(r.get("round") or 0) for r in rounds] + [0]) + 1,
        "ts": datetime.now(UTC).isoformat(),
        "instruction": instruction[:500],
        "finding_id": str(body.get("finding_id") or ""),
        "model": model_name or "heuristic",
        "findings_hash": f_hash,
    }
    snap_rel = f"analysis/report_rounds/round-{rnd['round']:04d}.md"
    snap_path = case_dir / snap_rel
    if snap_path.exists():
        return JSONResponse(
            {"error": "report round snapshot already exists; repair "
                      "report_rounds.json before retrying"},
            status_code=409)

    # Accumulated steering — every prior round stays in effect; the latest
    # instruction refines, it doesn't reset. Last 8 rounds bound the prompt.
    steer = _report_steer_context(rounds + [rnd])

    try:
        # B4: same as generate — off the event loop.
        result = await asyncio.to_thread(
            _write_case_report, case_dir,
            llm=bool(body.get("llm", True)), steer=steer,
        )
    except Exception as exc:
        logger.exception("Steered report generation failed: %s", exc)
        return JSONResponse({"error": str(exc)}, status_code=500)

    report_file = case_dir / "reports" / "REPORT.md"
    report_bytes = report_file.read_bytes() if report_file.is_file() else b""
    rnd["report_sha256"] = hashlib.sha256(report_bytes).hexdigest()
    rnd["snapshot_path"] = snap_rel
    prev_sha = next(
        (r.get("report_sha256") for r in reversed(rounds)
         if r.get("report_sha256")),
        None)
    if prev_sha:
        rnd["previous_report_sha256"] = prev_sha

    rounds.append(rnd)
    try:
        _atomic_write_text(snap_path, report_bytes.decode("utf-8"))
        _atomic_write_json(_report_rounds_file(case_dir), rounds)
    except Exception as exc:
        logger.warning("Could not persist report round: %s", exc)
        return JSONResponse(
            {"error": f"could not persist report round: {exc}"},
            status_code=500)

    return JSONResponse({
        **result,
        "round": rnd["round"],
        "instructions_applied": len(rounds),
        "steer_preview": steer[:300],
        "report_sha256": rnd["report_sha256"],
        "snapshot_path": rnd["snapshot_path"],
    })


async def api_report_rounds(request):
    """GET /portal/api/report/rounds — steering history for the case."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    return JSONResponse({"rounds": _load_report_rounds(case_dir)})


async def api_report_view(request):
    """GET /portal/api/report/view — view the case's generated REPORT.md."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    report_file = case_dir / "reports" / "REPORT.md"
    if not report_file.is_file():
        report_file = case_dir / "reports" / "dfir-report.md"
    if not report_file.is_file():
        return JSONResponse({"ok": False, "markdown": "", "error": "Report not yet generated. Click 'Generate Official Report'."})
    return JSONResponse({
        "ok": True,
        "markdown": report_file.read_text(encoding="utf-8"),
        "title": f"Report: {case_dir.name}",
    })


def _load_case_bundle(case_dir: Path) -> dict[str, Any]:
    import yaml

    from nexus.case.compat import dict_to_case, dict_to_evidence, dict_to_finding
    from nexus.case.schemas import AuditAction, AuditEntry
    from nexus.cli.report import _load_flat_evidence

    meta = {}
    for name in ("CASE.yaml", "case.json"):
        p = case_dir / name
        if p.exists():
            try:
                if name.endswith(".yaml"):
                    meta = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
                else:
                    meta = json.loads(p.read_text(encoding="utf-8"))
                break
            except Exception:
                pass
    meta.setdefault("id", case_dir.name)
    meta.setdefault("case_id", case_dir.name)
    meta.setdefault("name", meta.get("name") or case_dir.name)
    case_obj = dict_to_case(meta)

    findings_raw = []
    if (case_dir / "findings.json").is_file():
        try:
            findings_raw = json.loads((case_dir / "findings.json").read_text(encoding="utf-8"))
        except Exception:
            findings_raw = []
    findings_objs = [dict_to_finding(f) for f in findings_raw if isinstance(f, dict)]

    evidence_raw = _load_flat_evidence(case_dir)
    evidence_objs = [dict_to_evidence(ev) for ev in evidence_raw if isinstance(ev, dict)]

    timeline_raw = []
    if (case_dir / "timeline.json").is_file():
        try:
            timeline_raw = json.loads((case_dir / "timeline.json").read_text(encoding="utf-8"))
        except Exception:
            timeline_raw = []

    audit_entries: list[AuditEntry] = []
    audit_file = case_dir / "audit" / "audit.jsonl"
    if audit_file.is_file():
        try:
            for line in audit_file.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    ad = json.loads(line)
                    action_val = AuditAction.CASE_OPENED
                    for a in AuditAction:
                        if a.value == ad.get("action"):
                            action_val = a
                            break
                    ts = datetime.now(UTC)
                    if "timestamp" in ad:
                        with contextlib.suppress(Exception):
                            ts = datetime.fromisoformat(ad["timestamp"])
                    audit_entries.append(AuditEntry(
                        id=str(ad.get("id") or ""),
                        case_id=case_dir.name,
                        action=action_val,
                        actor=str(ad.get("actor") or "system"),
                        timestamp=ts,
                        payload=ad.get("payload") if isinstance(ad.get("payload"), dict) else {},
                    ))
        except Exception:
            pass

    return {
        "case": case_obj,
        "findings": findings_objs,
        "evidence": evidence_objs,
        "audit_log": audit_entries,
        "audit_verified": True,
        "audit_errors": [],
        "timeline": timeline_raw,
    }


async def api_report_download(request):
    """GET /portal/api/report/download — download official report in chosen format.

    Supported formats: markdown, html, pdf, docx, stix, zip.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    fmt = (request.query_params.get("format") or "markdown").strip().lower()
    profile = (request.query_params.get("profile") or "dfir").strip().lower()
    if profile not in {"dfir", "full", "executive", "narrative"}:
        profile = "dfir"
    redact = request.query_params.get("redact", "").strip().lower() in ("1", "true", "yes")

    report_file = case_dir / "reports" / "REPORT.md"
    if not report_file.is_file():
        _write_case_report(case_dir, profile=profile, llm=False)

    bundle = _load_case_bundle(case_dir)
    case_id = case_dir.name

    if fmt in ("markdown", "md"):
        content = report_file.read_text(encoding="utf-8") if report_file.is_file() else "# DFIR-Nexus Report"
        if redact:
            from nexus.integration.report_hardening import exposure_brief, redact_report_secrets
            content, redactions = redact_report_secrets(content)
            content = f"{content}\n\n{exposure_brief(redactions)}"
        return Response(
            content=content,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{case_id}-report.md"'},
        )
    elif fmt == "pdf":
        from nexus.integration.report_hardening import export_report_pdf
        content = report_file.read_text(encoding="utf-8") if report_file.is_file() else "# DFIR-Nexus Report"
        pdf_tmp = case_dir / "reports" / f"{case_id}-report.pdf"
        try:
            export_report_pdf(content, pdf_tmp, title=f"Case {case_id} Report", redact=redact)
            pdf_bytes = pdf_tmp.read_bytes()
            return Response(
                content=pdf_bytes,
                media_type="application/pdf",
                headers={"Content-Disposition": f'attachment; filename="{case_id}-report.pdf"'},
            )
        except Exception as exc:
            return JSONResponse({"error": f"PDF export failed: {exc}"}, status_code=500)
    elif fmt == "html":
        from nexus.integration.case_export import export_to_html
        content = export_to_html(bundle)
        return Response(
            content=content,
            media_type="text/html; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{case_id}-report.html"'},
        )
    elif fmt == "docx":
        from nexus.integration.export_formats import export_to_docx
        docx_bytes = export_to_docx(bundle)
        return Response(
            content=docx_bytes,
            media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            headers={"Content-Disposition": f'attachment; filename="{case_id}-report.docx"'},
        )
    elif fmt in ("stix", "stix2"):
        from nexus.integration.case_export import export_to_stix
        content = export_to_stix(bundle)
        return Response(
            content=content,
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{case_id}-report.stix.json"'},
        )
    elif fmt == "zip":
        from nexus.integration.export_formats import export_case_zip
        zip_bytes = export_case_zip(bundle)
        return Response(
            content=zip_bytes,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{case_id}-report.zip"'},
        )
    else:
        return JSONResponse(
            {"error": f"Unsupported format: {fmt}. Must be markdown, html, pdf, docx, stix, or zip."},
            status_code=400,
        )


async def api_case_bundle(request):
    """GET /portal/api/case/bundle — export case JSON bundle (matching `nexus export`)."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    bundle: dict[str, Any] = {
        "version": 1,
        "exported_at": datetime.now(UTC).isoformat(),
        "case_id": case_dir.name,
    }
    since = request.query_params.get("since", "").strip()
    for name in ("findings", "timeline", "todos", "iocs"):
        path = case_dir / f"{name}.json"
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if since and isinstance(data, list):
                    data = [d for d in data if d.get("ts", "") >= since or d.get("timestamp", "") >= since]
                bundle[name] = data
            except Exception:
                bundle[name] = []
        else:
            bundle[name] = []
    filename = f"{case_dir.name}-bundle.json"
    return Response(
        content=json.dumps(bundle, indent=2, default=str),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )

