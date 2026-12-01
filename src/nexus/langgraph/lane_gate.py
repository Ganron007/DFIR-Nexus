"""Evidence gate - N2 must finish before any analysis. HARD RULE (operator, 2026-09-29).

The rule, encoded here and enforced at every analysis entry point:

1. Never skip evidence processing.
2. The tool lane (any mode) finishes every registered artifact before anything
   downstream proceeds; it never stops early on a failure and never claims
   completion while an artifact is unprocessed.
3. When a tool cannot finish (timeout / failure), the lane finishes all
   remaining evidence, then HALTS and alerts: the gate is written as
   ``blocked`` and every analysis stage refuses to start.
4. No analysis stage (Mode 1, Mode 2, Mode 3, interpret / coverage /
   design) runs until the examiner either re-runs the lane so the item
   processes, or explicitly skips it through an **audited** decision (HMAC
   challenge, same path as finding approvals).
5. The gate and the N1-N8 stage states are visible on the portal and in the
   CLI.

Why this exists: `$I30` was routed to the Recycle Bin parser and `$LogFile`
carried a SKIP although a validated parser sat in the tree. Both were claims
about our own routing that no test contradicted; this gate makes an
unprocessed artifact a visible, blocking, examiner-owned decision instead.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from nexus.utils import atomic

GATE_FILENAME = "lane_gate.json"

#: N1-N8 spine (Docs/NEXUS-MODE.md). Used for the stage panel.
N_STAGES: tuple[tuple[str, str], ...] = (
    ("N1", "Intake - question, window, playbooks"),
    ("N2", "Process - every registered artifact parsed (evidence gate)"),
    ("N3", "Index - this case's N2 output only"),
    ("N4", "Query - code search, hits only, no LLM"),
    ("N5", "Interpret - modes narrate N4 hits"),
    ("N6", "Approve - human HMAC, DRAFT -> APPROVED"),
    ("N7", "Timeline - hits + ingest chronology"),
    ("N8", "Export - template from APPROVED, no new facts"),
)


def _now() -> str:
    return datetime.now(UTC).isoformat()


def gate_path(case_dir: Path | str) -> Path:
    return Path(case_dir) / "analysis" / GATE_FILENAME


def read_lane_gate(case_dir: Path | str) -> dict[str, Any]:
    path = gate_path(case_dir)
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _key(item: dict[str, Any]) -> tuple[str, str]:
    return (str(item.get("tool") or ""), str(item.get("purpose") or ""))


#: How a registered memory image is planned (WO-R2F item 4 / D43). A memory
#: image is not a Windows artifact: the Windows lane only ever sees extracted
#: files, so the image itself reaches the index through Volatility 3 (or
#: MemProcFS) on a host that can open it. If no such job ran, the image is
#: unprocessed evidence and the gate must say so instead of reporting `clear`.
_MEMORY_JOB_TOOLS = ("vol", "volatility", "memprocfs")


def _registered_evidence_gaps(
    registered: list[dict[str, Any]],
    ledger: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Registered items the lane never planned a job for (D43).

    Each returned row is an ``unprocessed`` entry, so the gate blocks and the
    examiner sees which evidence was dropped and why. A registered memory image
    with no ``vol`` / ``memprocfs`` job in the ledger is the canonical case:
    SC1's three registries all held ``rd01-memory.img``, not one ``vol`` job
    ran, and ``lane_gate.json`` read ``clear``.
    """
    gaps: list[dict[str, Any]] = []
    for item in registered:
        if not isinstance(item, dict):
            continue
        path = str(item.get("path") or "").strip()
        name = str(item.get("name") or Path(path).name if path else "").strip()
        kind = str(item.get("kind") or "").strip()
        # Only a memory image has a planner that can be absent this way. Every
        # other registered item is planned by the Windows / SIFT / network
        # lanes, which the ledger already accounts for.
        if kind not in ("header", "suffix", "memory"):
            continue
        planned = [
            row for row in ledger
            if str(row.get("tool") or "").strip().lower() in _MEMORY_JOB_TOOLS
        ]
        if not planned:
            gaps.append({
                "tool": "vol",
                "purpose": f"memory image {name}",
                "reason": (
                    f"registered evidence {path or name} is a memory image and "
                    "the lane planned no memory job (Volatility 3 / MemProcFS); "
                    "declare sift_memory_file or register the image where the "
                    "SIFT lane can read it"
                )[:300],
                "registered_evidence": path,
                "evidence_kind": "memory",
            })
    return gaps


def _is_sift_row(row: dict[str, Any]) -> bool:
    """A SIFT-host row.

    SIFT is the **one** exception to "never skip evidence" (operator rule): when
    the SIFT host is unavailable, SIFT-relevant evidence *waits* for it and the
    examiner is shown it as evidence to add. Every other lane must process its
    evidence - late is allowed, skipped is not.
    """
    return str(row.get("host") or "").strip().lower() == "sift"


def _pending_entry(row: dict[str, Any]) -> dict[str, Any]:
    entry = {
        "tool": str(row.get("tool") or ""),
        "purpose": str(row.get("purpose") or ""),
        "reason": str(row.get("reason") or "")[:300],
    }
    if row.get("pass"):
        entry["pass"] = str(row["pass"])
    return entry


def _recompute(gate: dict[str, Any]) -> dict[str, Any]:
    skipped = {_key(s) for s in (gate.get("examiner_skips") or [])}
    pending = [u for u in (gate.get("unprocessed") or []) if _key(u) not in skipped]
    waiting = [w for w in (gate.get("waiting_sift") or []) if _key(w) not in skipped]
    # A pass that processed nothing has not examined the evidence, which is not a
    # clean result either. A SKIP row (e.g. discovery skipped because no evidence
    # root was set) used to leave `unprocessed` empty, so the gate reported
    # `clear` while nothing had run and a no-op read as a clean case.
    processed = sum(
        1 for job in (gate.get("jobs") or []) if str(job.get("state") or "") == "processed"
    )
    # An audited examiner skip is a decision, not a no-op, so it clears the
    # nothing-processed case too (the examiner has accounted for the items).
    no_evidence_processed = processed == 0 and not skipped

    if pending:
        status = "blocked"
    elif waiting:
        # SIFT work is deferred, not skipped: the evidence waits for the host and
        # the examiner is shown it. It is not "clear" (that work has not run) and
        # it is not "blocked" (no examiner decision is required to continue).
        status = "waiting"
    elif no_evidence_processed:
        status = "blocked"
    else:
        status = "clear"

    gate["status"] = status
    gate["blocked_count"] = len(pending)
    gate["waiting_count"] = len(waiting)
    gate["processed_count"] = processed
    gate["no_evidence_processed"] = no_evidence_processed
    return gate


def _atomic_write(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    atomic.replace(tmp, path)


def _job_state(status: str) -> str:
    mapped = {
        "OK": "processed",
        "PASS": "processed",
        "WARN": "processed",
        "FAIL": "failed",
        "ERROR": "failed",
        "RUNNING": "running",
        "SKIP": "skipped",
        "SKIPPED": "skipped",
        # A parser that cannot run on evidence that is present (D43/D53). Not a SKIP:
        # the gate treats it as unprocessed, so it never reads as clear.
        "BLOCKED": "blocked",
        "NOT_RUN": "interrupted",
        "DEFERRED": "deferred",
    }
    return mapped.get(str(status or "").upper(), "unknown")


def _jobs_from_ledger(ledger: list[dict[str, Any]]) -> list[dict[str, str]]:
    jobs: list[dict[str, str]] = []
    for row in ledger:
        job = {
            "tool": str(row.get("tool") or ""),
            "purpose": str(row.get("purpose") or ""),
            "family": str(row.get("family") or ""),
            "state": _job_state(str(row.get("status") or "")),
        }
        for key in ("importer", "pass"):
            if row.get(key):
                job[key] = str(row[key])
        if row.get("pass") and row.get("reason"):
            # An importer-pass row's reason is its lineage (what it read; Suricata's rules loaded and disabled, D123).
            job["reason"] = str(row["reason"])[:300]
        jobs.append(job)
    return jobs


def coverage_snapshot(case_dir: Path | str) -> dict[str, Any]:
    """Counts from the last gate, for a run record or a model prompt."""
    gate = read_lane_gate(case_dir)
    jobs = list(gate.get("jobs") or [])
    counts = {"processed": 0, "failed": 0, "running": 0, "skipped": 0, "unknown": 0}
    pending: list[str] = []
    for job in jobs:
        state = str(job.get("state") or "unknown")
        counts[state] = counts.get(state, 0) + 1
        if state in ("failed", "running", "unknown"):
            name = str(job.get("family") or job.get("purpose") or job.get("tool") or "")
            if name:
                pending.append(name)
    for item in gate.get("unprocessed") or []:
        name = str(item.get("purpose") or item.get("tool") or "")
        if name:
            pending.append(name)
    # Waiting-on-SIFT work is not processed either, so a model must no more claim
    # those families absent than it may claim a failed one absent.
    waiting: list[str] = []
    for item in gate.get("waiting_sift") or []:
        name = str(item.get("purpose") or item.get("tool") or "")
        if name:
            waiting.append(name)
            pending.append(name)
    return {
        "status": gate.get("status") or "absent",
        "counts": counts,
        "pending": list(dict.fromkeys(pending)),
        "waiting_sift": list(dict.fromkeys(waiting)),
    }


def pending_family_notice(case_dir: Path | str) -> str:
    """One line for a model prompt. Empty when nothing is still outstanding."""
    pending = coverage_snapshot(case_dir)["pending"]
    if not pending:
        return ""
    shown = ", ".join(pending[:12])
    return (
        "PENDING EVIDENCE (not yet in the index): "
        f"{shown}. Do not claim these families are absent.\n"
    )


def _announce_processed(case_dir: Path | str, jobs: list[dict[str, str]]) -> None:
    """Tell a running Mode 2 or Mode 3 run that a family finished."""
    landed = [
        str(job.get("family") or job.get("purpose") or job.get("tool") or "")
        for job in jobs
        if job.get("state") == "processed"
    ]
    names = [name for name in dict.fromkeys(landed) if name]
    if not names:
        return
    text = "Evidence landed: " + ", ".join(names)
    root = Path(case_dir)
    targets = (
        ("analysis/mode2_runs", "nexus.modes.multi_role", "append_steering"),
        ("analysis/mode3_runs", "nexus.modes.multi_agent", "append_mode3_steering"),
    )
    for folder, module_name, fn_name in targets:
        directory = root / folder
        if not directory.is_dir():
            continue
        for path in directory.glob("*.json"):
            try:
                state = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(state, dict) or str(state.get("status") or "") != "running":
                continue
            run_id = str(state.get("run_id") or path.stem)
            try:
                import importlib

                module = importlib.import_module(module_name)
                getattr(module, fn_name)(root, run_id, text)
            except Exception:  # noqa: BLE001 — a notice must not fail the gate
                continue


_COMPLETENESS_REASONS = {
    "PRESENT_NO_PARSER": "present on the evidence with no parser in the lane",
    "STAGED": "staged for a tool that did not process it",
    "FAIL": "the parser ran and failed",
}


def _completeness_gaps(
    completeness: list[dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    """Completeness rows the gate must not call `clear` (WO-TA item 9).

    The lane already writes ``_artifact_completeness.json`` - one row per
    discovered artifact, marked parsed / fail / staged / no parser - but nothing
    consumed it, so a volume full of ``PRESENT_NO_PARSER`` artifacts still
    produced a ``clear`` gate. That is D43's shape exactly: the gate audited the
    jobs that ran, not the evidence that exists.

    Counted as unprocessed: ``PRESENT_NO_PARSER`` (there, no tool parses it),
    ``STAGED`` (copied for a tool that never ran it) and ``FAIL`` (a parser ran
    and failed). Not counted: ``ABSENT`` (nothing to process), ``OK`` /
    ``PARSED``, and ``PENDING`` (the lane is still going).
    """
    gaps: list[dict[str, Any]] = []
    for row in completeness or []:
        if not isinstance(row, dict):
            continue
        status = str(row.get("status") or "").strip().upper()
        if status not in _COMPLETENESS_REASONS:
            continue
        name = str(row.get("artifact") or "").strip()
        if not name:
            continue
        gaps.append({
            "tool": str(row.get("tool") or "none"),
            "purpose": f"{name} [{status}]",
            "reason": str(row.get("reason") or "")[:200]
            or _COMPLETENESS_REASONS[status],
            "kind": "completeness",
            "status": status,
        })
    return gaps


def _index_warnings(unindexed_field_values: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """The gate's `index_warnings` rows, largest first (D399, D403)."""
    from nexus.langgraph.field_registry import KEYWORD_IGNORE_ABOVE

    rows = []
    for field, entry in unindexed_field_values.items():
        kind = str(entry.get("type") or "")
        if kind == "keyword":
            reason = (f"values longer than {KEYWORD_IGNORE_ABOVE:,} characters (the keyword limit); an exact or "
                      "wildcard query on this field misses them (the text field and the row text have them)")
        else:
            reason = (f"values this field's type{f' ({kind})' if kind else ''} cannot hold; a query on the field "
                      "misses them (the row text has them)")
        rows.append({"field": field, "docs": int(entry.get("docs") or 0), "type": kind, "reason": reason})
    return sorted(rows, key=lambda row: -row["docs"])


def write_lane_gate(
    case_dir: Path | str,
    run_id: str,
    ledger: list[dict[str, Any]],
    *,
    ts: str | None = None,
    registered_evidence: list[dict[str, Any]] | None = None,
    completeness: list[dict[str, Any]] | None = None,
    unindexed_field_values: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Persist the gate after a tool-lane pass. Unprocessed = FAIL rows.

    ``unindexed_field_values`` (from the index build, D399) becomes ``index_warnings``: values a typed column could
    not hold. They do not block (the rows are whole and searchable as text) but are never silent.

    Examiner skips from the previous gate survive here only for items that are
    *still* unprocessed; an item that now parses simply disappears from the
    unprocessed list and any stale skip for it is dropped.

    ``registered_evidence`` is the examiner's ORIGINAL registered items (never
    the lane's own derived outputs, D57). Any item that no job in the ledger
    addressed is unprocessed evidence, which is exactly what D43 was: a memory
    image in the registry, no ``vol`` job anywhere, and a gate that said
    ``clear`` under its own "never skip evidence processing" rule. The gate
    audits the evidence that was **registered**, not only the jobs that were
    **planned**.
    """
    prior = read_lane_gate(case_dir)
    # Rows that mean the *evidence* was not examined. Two kinds, kept apart:
    #
    # * FAIL - a tool that should have parsed this evidence did not.
    # * SKIP on the SIFT lane - SIFT work waits for the host (the one exception
    #   to "never skip evidence"); it is surfaced, not dropped.
    #
    # A SKIP from any other lane is a tool that does not apply to this evidence
    # (Suzaku 2.x is cloud-log only; prefetch is absent; Plaso is opt-in), or an
    # operator-designated optional parser excluded by default (DeepBlueCLI; LogFileParser
    # until TA-Z moved $LogFile to MFTECmd). That is not evidence being skipped, so it must not block - it
    # stays visible in `jobs`/`not_applicable`. What guards "evidence was skipped" is a pass that processed
    # *nothing*, which `_recompute` blocks.
    unprocessed: list[dict[str, Any]] = []
    waiting_sift: list[dict[str, Any]] = []
    not_applicable: list[dict[str, Any]] = []
    best_effort_warnings: list[dict[str, Any]] = []
    from nexus.langgraph.tool_lane import BEST_EFFORT_TOOLS

    for row in ledger:
        state = _job_state(str(row.get("status") or ""))
        tool_name = str(row.get("tool") or "").strip().lower()
        if _is_sift_row(row):
            # Waiting is SIFT work that did not run: a job planned with its command that the host could not take.
            # A SIFT row skipped at planning, with no command (no memory image declared, a tool not opted in),
            # does not apply and waits for nothing (D270): sample S04 waited on two such rows, so every analysis
            # run asked for the SIFT host, and with the VM off the case could not be analysed at all.
            if state == "skipped" and not row.get("argv"):
                not_applicable.append(_pending_entry(row))
            elif state in {"failed", "skipped"}:
                waiting_sift.append(_pending_entry(row))
            continue
        if state == "failed":
            if tool_name in BEST_EFFORT_TOOLS:
                best_effort_warnings.append(_pending_entry(row))
            else:
                unprocessed.append(_pending_entry(row))
        elif state == "blocked":
            unprocessed.append(_pending_entry(row))
        elif state == "skipped":
            not_applicable.append(_pending_entry(row))
    # WO-R2F item 4 (D43): reconcile what the EXAMINER registered against the
    # jobs the lane actually ran. An item that produced no job is unprocessed
    # evidence even though every planned job succeeded.
    unregistered_gaps = _registered_evidence_gaps(registered_evidence or [], ledger)
    unprocessed.extend(unregistered_gaps)
    # WO-TA item 9: the completeness table the lane already writes. A volume
    # holding artifacts no tool parses must not produce a `clear` gate - that is
    # D43's shape, one artifact at a time instead of one memory image.
    completeness_gaps = _completeness_gaps(completeness)
    unprocessed.extend(completeness_gaps)
    # `not_applicable` is listed so the examiner can see it and, if the pass
    # processed nothing, settle the gate deliberately rather than hit a dead end.
    still_bad = (
        {_key(u) for u in unprocessed}
        | {_key(w) for w in waiting_sift}
        | {_key(n) for n in not_applicable}
    )
    skips = [s for s in (prior.get("examiner_skips") or []) if _key(s) in still_bad]
    jobs = _jobs_from_ledger(ledger)
    gate: dict[str, Any] = {
        "schema": 1,
        "run_id": str(run_id or ""),
        "ts": ts or _now(),
        "rule": "never skip evidence processing (operator, 2026-09-29)",
        "unprocessed": unprocessed,
        "waiting_sift": waiting_sift,
        "not_applicable": not_applicable,
        "best_effort_warnings": best_effort_warnings,
        "examiner_skips": skips,
        "jobs": jobs,
    }
    if unindexed_field_values is not None:
        gate["index_warnings"] = _index_warnings(unindexed_field_values)
    elif prior.get("run_id") == str(run_id or "") and prior.get("index_warnings") is not None:
        gate["index_warnings"] = prior["index_warnings"]
    _recompute(gate)
    _atomic_write(gate_path(case_dir), gate)
    _announce_processed(case_dir, jobs)
    return gate


#: An importer-pass row is named for the source that read its file, ``import:<source>``, and ``import`` alone when no
#: importer recognised the file (an empty one). Every reader of the gate tells the pass's files from tools by it.
IMPORT_TOOL = "import"


def import_source(tool: str) -> str | None:
    """The source an importer-pass row names ("" when no importer read the file); None for a tool's row."""
    if tool == IMPORT_TOOL:
        return ""
    prefix = f"{IMPORT_TOOL}:"
    return tool[len(prefix):] if tool.startswith(prefix) else None


def import_row(path: Path | str, info: dict[str, Any] | None, network: dict[str, Any] | None = None) -> dict[str, str]:
    """The gate row for one file of the importer pass (I1): read, empty, or not read.

    A file is processed when its importer stored rows from it (or, for a capture, the flow projection did) and
    when it is empty; a file with content that no importer read, or read to nothing, is unprocessed.
    """
    path = Path(path)
    info = info or {}
    rows = int(info.get("artifacts") or 0)
    flows = int((network or {}).get("flows_rows") or 0)
    source = str(info.get("source") or "")
    row = {"tool": f"{IMPORT_TOOL}:{source}" if source else IMPORT_TOOL, "purpose": f"import {path}", "family": source}
    if info.get("importer"):
        # TA-5.3: the class that read the file, as the importer registry names it; one source has several.
        row["importer"] = str(info["importer"])
    try:
        empty = path.stat().st_size == 0
    except OSError:
        empty = False
    if rows or flows:
        parts = [f"{rows} row(s)" if rows else "", f"{flows} flow(s)" if flows else ""]
        return {**row, "status": "OK", "reason": ", ".join(p for p in parts if p)}
    if empty:
        return {**row, "status": "OK", "reason": "empty file"}
    if info.get("placed_at"):
        # A tool's own CSV, placed for the index as that tool's output (D283), that holds its header only: the tool
        # ran and found nothing, which is a result, not a file left unread (D289).
        return {**row, "status": "OK", "reason": f"a {source} output with no records"}
    problem = str(info.get("error") or "; ".join(str(e) for e in info.get("errors") or []) or "").strip()
    return {**row, "status": "FAIL",
            "reason": problem or f"{source or 'no importer'} read 0 rows from a file with content"}


def record_import_results(case_dir: Path | str, rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Add the importer pass to the gate the tool lane wrote (2026-10-18).

    The importer pass reads what the tool lane does not (captures, text logs, reports) and runs after the gate is
    written, so a network-only case read as "nothing processed" and was blocked with nothing unprocessed (sample
    S03: 19,911 rows indexed), and a file no importer read was never unprocessed. Each file is now a job of the
    pass; one it could not read is unprocessed, and an examiner skip of it still holds.

    Every row recorded here is the pass's, and is marked so: each file, each capture's local network tool, each
    archive expanded and each AXIOM case part. The post-index re-derivation keeps the rows so marked (TA-5.3); an
    archive's row carried no mark and would have been dropped on a drive tree, a failed expansion with it (D494).
    """
    gate = dict(read_lane_gate(case_dir))
    if not gate or not rows:
        return gate
    rows = [{**r, "pass": "importer"} for r in rows]
    keys = {_key(r) for r in rows}
    gate["jobs"] = [j for j in gate.get("jobs") or [] if _key(j) not in keys] + _jobs_from_ledger(rows)
    gate["unprocessed"] = [u for u in gate.get("unprocessed") or [] if _key(u) not in keys] + [
        _pending_entry(r) for r in rows if _job_state(str(r.get("status") or "")) in ("failed", "blocked")]
    _recompute(gate)
    _atomic_write(gate_path(case_dir), gate)
    return gate


def record_index_rejections(case_dir: Path | str, rejected: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Hold each file whose rows Elasticsearch refused as unprocessed (D271).

    Parsed rows that are not in the index are evidence no mode can search. The index's earlier rejections are
    replaced by this pass's, so a file that now indexes whole clears.
    """
    gate = dict(read_lane_gate(case_dir))
    if not gate:
        return gate
    rows = [{"tool": "index", "purpose": f"index {name}", "status": "FAIL", "pass": "index",
             "reason": f"{entry.get('rows')} row(s) rejected by Elasticsearch: {entry.get('reason')}"}
            for name, entry in (rejected or {}).items()]
    gate["jobs"] = [j for j in gate.get("jobs") or [] if j.get("tool") != "index"] + _jobs_from_ledger(rows)
    gate["unprocessed"] = [u for u in gate.get("unprocessed") or [] if u.get("tool") != "index"] + [
        _pending_entry(r) for r in rows]
    _recompute(gate)
    _atomic_write(gate_path(case_dir), gate)
    return gate


def examiner_skip(
    case_dir: Path | str,
    *,
    examiner: str,
    reason: str,
    items: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Record an audited examiner skip for unprocessed items.

    The caller is responsible for identity (HMAC challenge-response, the same
    path as finding approvals). Every skip keeps who / when / why.
    """
    gate = dict(read_lane_gate(case_dir))
    if not gate:
        gate = {"schema": 1, "unprocessed": []}
    skips = list(gate.get("examiner_skips") or [])
    wanted = {_key(i) for i in items} if items else None
    added = 0
    # Waiting-on-SIFT items are includable: an examiner may decide this evidence
    # genuinely has nothing for SIFT (e.g. no memory image), which is a different
    # call from "wait for the host". Not-applicable rows are includable too, so a
    # pass that processed nothing is not a dead end.
    candidates = (
        list(gate.get("unprocessed") or [])
        + list(gate.get("waiting_sift") or [])
        + list(gate.get("not_applicable") or [])
    )
    for unproc in candidates:
        key = _key(unproc)
        if wanted is not None and key not in wanted:
            continue
        if any(_key(s) == key for s in skips):
            continue
        skips.append({
            **unproc,
            "examiner": examiner,
            "reason": str(reason or "")[:300],
            "ts": _now(),
        })
        added += 1
    gate["examiner_skips"] = skips
    _recompute(gate)
    _atomic_write(gate_path(case_dir), gate)
    return {"gate": gate, "added": added}


def confirm_preprocessed_pair(
    case_dir: Path | str,
    *,
    raw_name: str,
    output_name: str,
    output_sha256: str,
    examiner: str,
) -> dict[str, Any]:
    """Record that a pre-processed output stands in for its raw artifact.

    The raw job is an audited skip only when it is still on the unprocessed
    list. The pairing itself is always stored.
    """
    gate = dict(read_lane_gate(case_dir))
    if not gate:
        gate = {"schema": 1, "unprocessed": [], "examiner_skips": []}
    reason = f"pre-processed output supplied: {output_name} {output_sha256}"
    pairs = list(gate.get("pairs") or [])
    pairs.append({
        "raw": raw_name,
        "output": output_name,
        "output_sha256": output_sha256,
        "examiner": examiner,
        "reason": reason[:300],
        "ts": _now(),
    })
    gate["pairs"] = pairs
    _atomic_write(gate_path(case_dir), gate)
    skipped = examiner_skip(
        case_dir,
        examiner=examiner,
        reason=reason,
        items=[{"tool": raw_name, "purpose": raw_name}],
    )
    gate = skipped["gate"]
    gate["pairs"] = pairs
    _atomic_write(gate_path(case_dir), gate)
    return gate


def lane_gate_blocked(case_dir: Path | str) -> dict[str, Any]:
    """The gate when it is blocking, {} otherwise."""
    gate = read_lane_gate(case_dir)
    return gate if gate.get("status") == "blocked" else {}


def gate_message(gate: dict[str, Any]) -> str:
    items = gate.get("unprocessed") or []
    lines = [
        "EVIDENCE GATE BLOCKED - never skip evidence processing (operator rule).",
        f"{len(items)} artifact job(s) were left unprocessed by the tool lane:",
    ]
    for item in items[:10]:
        lines.append(
            f"  - {item.get('tool')}: {item.get('purpose')} "
            f"({str(item.get('reason') or '')[:80]})"
        )
    lines.append(
        "Analysis stages (N4+) will not start. Re-run the tools lane so the "
        "item processes, or record an audited examiner skip: "
        "POST /portal/api/lane/skip (HMAC challenge, same as approvals) / "
        "`nexus lane skip`."
    )
    return "\n".join(lines)


def sift_waiting_message(gate: dict[str, Any]) -> str:
    """One line for the examiner: SIFT work is queued, not skipped."""
    waiting = gate.get("waiting_sift") or []
    if not waiting:
        return ""
    shown = ", ".join(
        str(w.get("purpose") or w.get("tool") or "") for w in waiting[:8]
    )
    return (
        f"WAITING ON SIFT - {len(waiting)} item(s) queued for the SIFT host "
        f"(nothing skipped): {shown}. They process when the host is available; "
        "add the missing evidence if that is the cause."
    )


#: Artifacts the lane copies into a family as text (WO-TA item 9). The copy is the parse for these:
#: the indexer reads the text directly, so once that family holds documents the artifact is parsed,
#: whatever tool row the completeness table names for it.
STAGED_FAMILY = {
    "PowerShell Transcript Logs": "pstranscript",
    "Scheduled Tasks": "scheduled_tasks",
    "SetupAPI Device Log": "setupapi",
    "Windows Error Reporting": "wer",
}


def _read_json_list(path: Path) -> list[Any]:
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return loaded if isinstance(loaded, list) else []


def reconcile_after_index(
    case_dir: Path | str,
    file_counts: dict[str, Any],
    run_id: str = "",
    unindexed_field_values: dict[str, dict[str, Any]] | None = None,
) -> dict[str, int]:
    """Re-derive the gate from what the index now holds (WO-TA item 9).

    The completeness table is built before anything is indexed, so an artifact the lane copied into
    an indexed family reads STAGED forever and blocks the gate. After an index pass, a staged
    artifact whose family holds documents is PARSED, with the family and the count written into its
    row. An artifact whose family holds nothing keeps its status. The gate is then written again from
    the completeness rows as they now stand.
    """
    from nexus.langgraph.pipeline_runs import resolve_tools_extractions

    case_dir = Path(case_dir)
    # D399: recorded first, so a pass that returns early below (no completeness rows) still shows them.
    current = read_lane_gate(case_dir)
    if unindexed_field_values is not None and current:
        _atomic_write(gate_path(case_dir), {**current, "index_warnings": _index_warnings(unindexed_field_values)})
    try:
        extractions = resolve_tools_extractions(case_dir, run_id=run_id)
    except ValueError:
        return {"changed": 0}
    comp_path = extractions / "_artifact_completeness.json"
    rows = _read_json_list(comp_path)
    if not rows:
        return {"changed": 0}
    docs_by_family: dict[str, int] = {}
    for key, entry in (file_counts or {}).items():
        name = str(key)
        family = name.split("/", 1)[0] if "/" in name else ""
        docs_by_family[family] = docs_by_family.get(family, 0) + int((entry or {}).get("docs") or 0)
    changed = 0
    for row in rows:
        if not isinstance(row, dict):
            continue
        family = STAGED_FAMILY.get(str(row.get("artifact") or ""))
        if not family or str(row.get("status") or "").upper() not in ("STAGED", "PRESENT_NO_PARSER"):
            continue
        docs = docs_by_family.get(family, 0)
        if docs:
            row["status"] = "PARSED"
            row["reason"] = f"copied into family {family} and indexed ({docs} docs)"
            changed += 1
    if changed:
        _atomic_write(comp_path, rows)
    # The gate also audits the examiner's registered items. Without them it cannot be re-derived
    # honestly (an empty list would hide an unprocessed memory image), so it is left as it was.
    try:
        loaded = json.loads((case_dir / "evidence.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"changed": changed}
    evidence = loaded.get("evidence") if isinstance(loaded, dict) else loaded
    if not isinstance(evidence, list):
        return {"changed": changed}
    ledger = _read_json_list(extractions / "_tool_lane_ledger.json")
    gate_run = run_id or extractions.parent.name
    gate = write_lane_gate(
        case_dir, gate_run, ledger,
        registered_evidence=evidence, completeness=rows,
        unindexed_field_values=unindexed_field_values,
    )
    # TA-5.3: the importer pass's files (and the index's rejections) are jobs of this run that the tool ledger does
    # not hold. Re-deriving the gate from the ledger dropped them, so on a drive tree (the only gate with completeness
    # rows) T07's 60 task files read as never imported, and a file no importer could read left `unprocessed`.
    if current.get("run_id") == gate_run:
        def other_pass(item: dict[str, Any]) -> bool:
            # The importer pass marks its rows (each file, and each capture's local network tool); the index its own.
            return item.get("pass") in ("importer", "index")

        keys = {_key(job) for job in gate.get("jobs") or []}
        carried = [job for job in current.get("jobs") or [] if other_pass(job) and _key(job) not in keys]
        pending = {_key(item) for item in gate.get("unprocessed") or []}
        carried_pending = [item for item in current.get("unprocessed") or []
                           if other_pass(item) and _key(item) not in pending]
        if carried or carried_pending:
            gate["jobs"] = list(gate.get("jobs") or []) + carried
            gate["unprocessed"] = list(gate.get("unprocessed") or []) + carried_pending
            _recompute(gate)
            _atomic_write(gate_path(case_dir), gate)
    return {"changed": changed}


def lane_stages(case_dir: Path | str) -> list[dict[str, Any]]:
    """N1-N8 stage states derived from case artifacts (no invented states)."""
    case_dir = Path(case_dir)
    out: list[dict[str, Any]] = []

    def add(code: str, status: str, detail: str) -> None:
        out.append({"stage": code, "status": status, "detail": detail})

    # N1 intake
    intake_q = ""
    case_yaml = case_dir / "CASE.yaml"
    if case_yaml.is_file():
        try:
            import yaml

            meta = yaml.safe_load(case_yaml.read_text(encoding="utf-8")) or {}
            intake = meta.get("intake") or {}
            intake_q = str(intake.get("question") or "")
        except Exception:  # noqa: BLE001
            intake_q = ""
    ev = case_dir / "evidence.json"
    ev_count = 0
    if ev.is_file():
        try:
            data = json.loads(ev.read_text(encoding="utf-8"))
            ev_count = len(data if isinstance(data, list) else (data.get("evidence") or []))
        except (OSError, ValueError):
            ev_count = 0
    add("N1", "done" if intake_q else "pending",
        f"{ev_count} evidence item(s); question {'set' if intake_q else 'missing'}")

    # N2 process (the gate)
    gate = read_lane_gate(case_dir)
    ledger = sorted(case_dir.rglob("runs/*/extractions/_tool_lane_ledger.json"))
    if gate:
        status = str(gate.get("status") or "")
        n2 = "blocked" if status == "blocked" else ("waiting" if status == "waiting" else "done")
        add("N2", n2,
            f"run {gate.get('run_id')}: {len(gate.get('unprocessed') or [])} unprocessed, "
            f"{len(gate.get('waiting_sift') or [])} waiting on SIFT, "
            f"{len(gate.get('examiner_skips') or [])} examiner skip(s)")
    elif ledger:
        add("N2", "done", f"ledger present ({ledger[-1].parent.parent.parent.name})")
    else:
        add("N2", "pending", "no tool lane ledger yet")

    # N3 index
    index_state = case_dir / "analysis" / "index_state.json"
    docs = 0
    if index_state.is_file():
        try:
            docs = int(json.loads(index_state.read_text(encoding="utf-8")).get("docs") or 0)
        except (OSError, ValueError):
            docs = 0
    add("N3", "done" if docs else "pending", f"{docs} indexed doc(s)")

    # N4 query — either the deterministic query pack or a real examiner/agent
    # search executed against the index. A query pack is not the only way to
    # query evidence (Explore, Mode 1/2/3 all execute N4 reads).
    query_pack = (case_dir / "analysis" / "query_pack.md").is_file()
    query_state = case_dir / "analysis" / "n4_query_state.json"
    if query_pack:
        add("N4", "done", "examiner query pack written")
    elif query_state.is_file():
        add("N4", "done", "N4 query executed against the case index")
    else:
        add("N4", "pending", "no query pack or executed query yet")

    # N5 interpret — any executed Mode 1, Mode 2, or Mode 3 run clears N5.
    from nexus.langgraph.pipeline_runs import case_mode_outcomes

    outcomes = case_mode_outcomes(case_dir)
    modes_ran = outcomes.get("modes_ran") or []
    runs_total = sum(
        int((outcomes.get("modes") or {}).get(str(m), {}).get("runs_count") or 0)
        for m in modes_ran
    )
    n5_detail = (
        f"Modes {', '.join(str(m) for m in modes_ran)} ({runs_total or len(modes_ran)} run(s))"
        if modes_ran
        else "0 mode run record(s)"
    )
    add("N5", "done" if modes_ran else "pending", n5_detail)

    # N6 approve
    findings = case_dir / "findings.json"
    approved = drafts = 0
    if findings.is_file():
        try:
            rows = json.loads(findings.read_text(encoding="utf-8")) or []
            approved = sum(1 for f in rows if str(f.get("status")) == "APPROVED")
            drafts = sum(1 for f in rows if str(f.get("status")) == "DRAFT")
        except (OSError, ValueError):
            pass
    add("N6", "done" if approved else ("in_progress" if drafts else "pending"),
        f"{approved} approved / {drafts} draft")

    # N7 timeline
    timeline = case_dir / "timeline.json"
    events = 0
    if timeline.is_file():
        try:
            data = json.loads(timeline.read_text(encoding="utf-8"))
            events = len(data if isinstance(data, list) else (data.get("events") or []))
        except (OSError, ValueError):
            events = 0
    add("N7", "done" if events else "pending", f"{events} timeline event(s)")

    # N8 export
    report = case_dir / "reports" / "REPORT.md"
    add("N8", "done" if report.is_file() else "pending",
        "REPORT.md generated" if report.is_file() else "no report yet")
    return out
