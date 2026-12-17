"""Dashboard domain router: explore (T2-30)."""
from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from starlette.responses import (
    JSONResponse,
)

logger = logging.getLogger(__name__)

from nexus.dashboard.routers.shared import _atomic_write_json, _get_case_dir, _sealed_case_error


def _available_families(case_dir: Path) -> list[str]:
    from nexus.langgraph.pipeline_runs import resolve_tools_extractions
    extractions = resolve_tools_extractions(case_dir)
    if not extractions.is_dir():
        return []
    return sorted({p.parent.name for p in extractions.rglob("*.csv")})


def _bucket_times(hits: list[dict], bucket_minutes: int = 60) -> dict[str, int]:
    from nexus.langgraph.query_pack import _DATE_RE
    buckets: dict[str, int] = {}
    for h in hits:
        text = str(h.get('text', ''))
        for m in _DATE_RE.finditer(text):
            ts = m.group(1)
            try:
                d = datetime.strptime(ts, '%Y-%m-%d').replace(tzinfo=UTC)
            except ValueError:
                continue
            key = ts if bucket_minutes == 1440 else f'{ts}T{d.hour:02d}:00'
            buckets[key] = buckets.get(key, 0) + 1
    return dict(sorted(buckets.items()))


def _case_default_needles(case_dir) -> list[str]:
    """The 'no query given' vocabulary: the examiner's query pack (intake and playbook terms).

    The query pack is the one place keyword needles are kept (Part 12 FM-3, D460); it lets the Timeline show
    matched rows for portal cases whose intake names no term.
    """
    try:
        from nexus.langgraph.query_pack import _dedupe, load_case_intake, query_pack_terms

        terms, priority = query_pack_terms(Path(case_dir), load_case_intake(Path(case_dir)))
        return _dedupe([*priority, *terms])
    except Exception:  # noqa: BLE001
        return []


def _needle_dsl(needle: str) -> str:
    """Render one needle for the N4 DSL.

    A comma/space inside a needle ("sc.exe, net.exe") would re-tokenize as
    several OR terms — quote it so Explore/workbench search exactly the term
    the examiner or LLM supplied (EH-8).
    """
    term = str(needle or "").strip()
    if not term:
        return ""
    if any(ch in term for ch in (",", " ", "\t")):
        return '"' + term.replace('"', " ").strip() + '"'
    return term


def _explore_query_from_body(case_dir, body):
    """Shared needle→DSL construction for /explore/search and
    /workbench/add_many — both endpoints must see the identical result set.

    Returns (query_text, window, family_filter, host_filter). Single-value
    family + host are pushed INTO the DSL (true totals); multi-family lists
    and host stay for post-filtering.
    """
    from nexus.langgraph.query_pack import (
        _parse_needles,
        load_case_intake,
        parse_intake_window,
        persistable_needles,
    )

    needles = _parse_needles(str(body.get('needles') or ''))
    query_text = str(body.get('query') or '').strip()
    family_filter = [f.strip() for f in str(body.get('family') or '').split(',') if f.strip()]
    start = str(body.get('start') or '').strip()
    end = str(body.get('end') or '').strip()

    intake = load_case_intake(case_dir)
    if needles:
        merged = persistable_needles(_parse_needles(intake.get('query_extra', '')) + needles)
        intake['query_extra'] = '\n'.join(merged) + ('\n' if merged else '')
    window = parse_intake_window(intake)
    if start or end:
        parts = [p for p in (start, end) if p]
        intake['window'] = '..'.join(parts)
        window = parse_intake_window(intake)

    # Merge plain needles into the DSL text so n4_query sees both
    # (it reloads CASE.yaml internally and would otherwise drop them).
    if needles and query_text:
        query_text = query_text + ' ' + ' '.join(
            _needle_dsl(n) for n in needles if _needle_dsl(n)
        )
    elif needles and not query_text:
        query_text = ' OR '.join(_needle_dsl(n) for n in needles if _needle_dsl(n))

    # Push single-value family + host filters into the DSL so n4_query's
    # `count` is the TRUE filtered total — post-filtering a 400-row page
    # under-reports and breaks pagination vs. the briefing's chip counts.
    host_filter = str(body.get('host') or '').strip().lower()
    if len(family_filter) == 1:
        query_text = f"{query_text} family:{family_filter[0].lower()}".strip()
        family_filter = []
    if host_filter:
        query_text = f"{query_text} host:{host_filter}".strip()

    return query_text, window, family_filter, host_filter


def _post_filter_hits(hits, family_filter, host_filter):
    """Apply the residual filters the DSL push-down left behind
    (multi-family lists, host re-check on attached fields)."""
    if family_filter:
        want = {f.lower() for f in family_filter}
        hits = [h for h in hits if (h.get('family') or '').lower() in want]
    if host_filter:
        hits = [h for h in hits if (h.get('host') or '').lower() == host_filter]
    return hits


async def api_explore_search(request):
    """POST /portal/api/explore/search — faceted N4 search.

    Body: {query?: "<DSL>", needles?: "a,b", family?: "evtx,prefetch",
           start?, end?, limit?, offset?}. When ``query`` (DSL) is provided
    it takes precedence over plain needles.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({'error': 'No active case'}, status_code=404)

    body = await request.json()
    try:
        limit = max(1, int(body.get('limit') or 80))
        offset = max(0, int(body.get('offset') or 0))
    except (TypeError, ValueError):
        return JSONResponse({'error': 'limit/offset must be integers'}, status_code=400)

    def _do_search():
        from nexus.langgraph.query_pack import (
            attach_hit_fields,
            collect_query_terms,
            load_case_intake,
            n4_query,
        )

        query_text, window, family_filter, host_filter = _explore_query_from_body(case_dir, body)

        defaulted = 0
        if not query_text and body.get('default_needles'):
            # Timeline events panel opt-in: no query = "rows the investigation
            # flagged". Term lists go straight to n4_hits so every case needle
            # participates in the exhaustive scan.
            vocab = _case_default_needles(case_dir)
            if vocab:
                from nexus.langgraph.query_pack import _incomplete_reasons, n4_hits

                scan_stats: dict[str, Any] = {}
                all_hits, backend_used = n4_hits(
                    case_dir, vocab, window, priority_terms=vocab, stats=scan_stats)
                incomplete_reasons = _incomplete_reasons(scan_stats)
                scan_complete = not incomplete_reasons
                result = {
                    'count': len(all_hits),
                    'hits': all_hits[offset:offset + limit],
                    'backend': backend_used,
                    'query': f'{len(vocab)} case needles (auto)',
                    'count_exact': scan_complete,
                    'count_lower_bound': not scan_complete,
                    'scan_complete': scan_complete,
                    'incomplete_reasons': incomplete_reasons,
                }
                defaulted = len(vocab)
            else:
                result = {'count': 0, 'hits': [], 'backend': '', 'query': ''}
        else:
            result = n4_query(case_dir, query_text, window=window, limit=limit, offset=offset)
        if result.get('error'):
            return {'error': result['error'], '_status': 400}
        hits = list(result.get('hits') or [])
        total = int(result.get('count') or 0)

        hits = _post_filter_hits(hits, family_filter, "")
        if family_filter:
            # Multi-family lists are page-level post-filtered: the count is a
            # lower bound, and the UI must say so (review fix).
            total = len(hits)
            result["count_lower_bound"] = True
            result["count_exact"] = False

        # WP 4d.1: parsed CSV fields + best-effort host per hit for type-aware UI.
        # The host re-check runs AFTER attach (raw hits may not carry `host`).
        hits = attach_hit_fields(case_dir, hits)
        hits = _post_filter_hits(hits, [], host_filter)

        # N4 is a real executed query, not only a persisted query-pack file.
        # Record the successful search so the case status tells the truth.
        _atomic_write_json(case_dir / "analysis" / "n4_query_state.json", {
            "queried_at": datetime.now(UTC).isoformat(),
            "query": query_text or str(result.get("query") or ""),
            "count": total,
            "backend": result.get("backend") or "",
            "families": _available_families(case_dir),
        })

        return {
            'hits': hits,
            'count': total,
            'count_exact': bool(result.get('count_exact')),
            'count_lower_bound': bool(result.get('count_lower_bound')),
            'incomplete_reasons': list(result.get('incomplete_reasons') or []),
            'total_before_family_filter': total,
            'backend': result.get('backend', ''),
            'families': _available_families(case_dir),
            'needles': collect_query_terms(load_case_intake(case_dir)),
            'query': result.get('query', ''),
            'offset': offset,
            'complete': offset + len(hits) >= total,
            'next_offset': offset + len(hits) if offset + len(hits) < total else None,
            'scan_complete': bool(result.get('scan_complete', True)),
            'default_needles': defaulted,
        }

    payload = await asyncio.to_thread(_do_search)
    if '_status' in payload:
        status = payload.pop('_status')
        return JSONResponse(payload, status_code=status)
    return JSONResponse(payload)


async def api_explore_aggregate(request):
    """POST /portal/api/explore/aggregate — hit counts by family/host/hour/day.

    Body: {query?: "<DSL>", group_by: family|host|hour|day|file}
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({'error': 'No active case'}, status_code=404)
    body = await request.json()
    from nexus.langgraph.query_pack import n4_aggregate

    result = await asyncio.to_thread(
        n4_aggregate,
        case_dir,
        str(body.get('query') or ''),
        group_by=str(body.get('group_by') or 'family'),
    )
    if result.get('error'):
        return JSONResponse({'error': result['error']}, status_code=400)
    return JSONResponse(result)


async def api_explore_histogram(request):
    """POST /portal/api/explore/histogram — time buckets for current hits."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({'error': 'No active case'}, status_code=404)
    body = await request.json()

    def _do_histogram():
        from nexus.langgraph.query_pack import (
            _parse_needles,
            collect_query_terms,
            load_case_intake,
            n4_hits,
            parse_intake_window,
            persistable_needles,
        )
        needles = _parse_needles(str(body.get('needles') or ''))
        family_filter = [f.strip() for f in str(body.get('family') or '').split(',') if f.strip()]
        start = str(body.get('start') or '').strip()
        end = str(body.get('end') or '').strip()
        intake = load_case_intake(case_dir)
        if needles:
            merged = persistable_needles(_parse_needles(intake.get('query_extra', '')) + needles)
            intake['query_extra'] = '\n'.join(merged)
        if start or end:
            parts = []
            if start:
                parts.append(start)
            if end:
                parts.append(end)
            intake['window'] = '..'.join(parts)
        window = parse_intake_window(intake)
        hits, _ = n4_hits(case_dir, collect_query_terms(intake), window)
        if family_filter:
            want = {f.lower() for f in family_filter}
            hits = [h for h in hits if (h.get('family') or '').lower() in want]
        buckets = _bucket_times(hits, bucket_minutes=int(body.get('bucket') or 60))
        return {'buckets': buckets, 'count': len(hits)}

    payload = await asyncio.to_thread(_do_histogram)
    return JSONResponse(payload)


async def api_workbench(request):
    """GET /portal/api/workbench — list bookmarked hits."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    from nexus.case.workbench import load_bookmarks

    return JSONResponse({"bookmarks": load_bookmarks(case_dir), "total": len(load_bookmarks(case_dir))})


async def api_workbench_add(request):
    """POST /portal/api/workbench/add — bookmark one hit {hit: {...}, note?}."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    body = await request.json()
    hit = body.get("hit") or {}
    if not isinstance(hit, dict) or not (hit.get("file") or hit.get("text")):
        return JSONResponse({"error": "Missing hit data"}, status_code=400)
    from nexus.case.workbench import add_bookmark

    return JSONResponse(add_bookmark(case_dir, hit, note=str(body.get("note") or "")))


async def api_workbench_add_many(request):
    """POST /portal/api/workbench/add_many — bookmark every hit matching the
    current Explore query. Body takes the same fields as /explore/search
    {needles?, query?, family?, host?, start?, end?, note?} so "bookmark all"
    means the FULL result set, not just the rendered page. Re-runs the exhaustive
    N4 query server-side; only a failed scan can leave the result incomplete.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed

    from nexus.case.workbench import add_bookmarks
    from nexus.langgraph.query_pack import attach_hit_fields, n4_query

    body = await request.json()
    query_text, window, family_filter, host_filter = _explore_query_from_body(case_dir, body)

    result = n4_query(case_dir, query_text, window=window, limit=None, offset=0)
    if result.get('error'):
        return JSONResponse({'error': result['error']}, status_code=400)
    hits = _post_filter_hits(list(result.get('hits') or []), family_filter, "")
    matched = int(result.get('count') or 0)
    if family_filter:
        # multi-family residual post-filter — count only covers query+host,
        # so the page-filtered length is the honest (lower-bound) matched.
        matched = len(hits)

    hits = attach_hit_fields(case_dir, hits)
    hits = _post_filter_hits(hits, [], host_filter)
    # host is ALWAYS pushed into the DSL — result["count"] is already the
    # true host-filtered total; overwriting with len(hits) would hide page
    # truncation. The post-filter above is only a belt re-check on attached
    # fields.

    r = add_bookmarks(case_dir, hits, note=str(body.get("note") or ""))
    r["matched"] = matched
    r["truncated"] = not bool(result.get("scan_complete", True))
    r["incomplete_reasons"] = list(result.get("incomplete_reasons") or [])
    return JSONResponse(r)


async def api_workbench_remove(request):
    """POST /portal/api/workbench/remove — {bookmark_id}."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    body = await request.json()
    from nexus.case.workbench import remove_bookmark

    return JSONResponse(remove_bookmark(case_dir, str(body.get("bookmark_id") or "")))


async def api_workbench_clear(request):
    """POST /portal/api/workbench/clear."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    from nexus.case.workbench import clear_bookmarks

    return JSONResponse(clear_bookmarks(case_dir))


async def api_workbench_promote(request):
    """POST /portal/api/workbench/promote - bookmarked hits -> DRAFT finding.

    Body: {bookmark_ids: ["B-001", ...], title, scribe?, interpretation?,
           confidence?, confidence_justification?}
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    body = await request.json()
    title = str(body.get("title") or "").strip()
    wanted = [str(b) for b in (body.get("bookmark_ids") or []) if str(b).strip()]
    confidence = str(body.get("confidence") or "").strip().upper()
    if confidence and confidence not in {"LOW", "MEDIUM", "HIGH", "SPECULATIVE"}:
        return JSONResponse(
            {"error": "confidence must be one of LOW|MEDIUM|HIGH|SPECULATIVE"},
            status_code=400)
    confidence_justification = str(body.get("confidence_justification") or "").strip()
    if not title:
        return JSONResponse({"error": "Missing title"}, status_code=400)
    if not wanted:
        return JSONResponse({"error": "No bookmarks selected"}, status_code=400)

    from nexus.case.workbench import load_bookmarks
    from nexus.langgraph.llm_pipeline import get_model
    from nexus.modes.llm_desk import promote_hits_to_draft, save_draft_finding, scribe_finding

    bookmarks = load_bookmarks(case_dir)
    by_id = {str(b.get("id")): b for b in bookmarks}
    selected = []
    for bid in wanted:
        if hit := by_id.get(bid):
            selected.append(hit)
    if not selected:
        return JSONResponse({"error": "Bookmark IDs not found"}, status_code=400)

    # Bookmarks store only raw text — re-attach parsed fields so the draft
    # evidence rows render 'RuleTitle: X · Details: Y' instead of CSV lines.
    from nexus.langgraph.query_pack import attach_hit_fields

    selected = attach_hit_fields(case_dir, selected)

    from nexus.audit import resolve_examiner

    examiner = resolve_examiner()
    draft = promote_hits_to_draft(
        case_dir,
        hits=selected,
        title=title,
        examiner=examiner,
        interpretation_hint=str(body.get("interpretation") or ""),
    )
    if body.get("scribe", True):
        try:
            model = get_model()
        except Exception:
            model = None
        draft = scribe_finding(draft, hits=selected, model=model, case_dir=case_dir)
    else:
        # WP 4j.5d: scribe=false is the fast path — deterministic heuristic
        # fill, no LLM. Never leave the draft empty: a skipped scribe used
        # to produce a bare skeleton with no observation.
        from nexus.modes.llm_desk import _heuristic_scribe

        draft = _heuristic_scribe(draft, selected, case_dir=case_dir)

    if confidence:
        draft["confidence"] = confidence
    if confidence_justification:
        draft["confidence_justification"] = confidence_justification

    result = save_draft_finding(case_dir, draft)
    if result.get("status") == "STAGED":
        resp: dict = {
            "finding_id": result.get("finding_id"),
            "status": "DRAFT",
            "title": title,
            "bookmark_count": len(selected),
        }
        if result.get("confidence_adjusted"):
            resp["confidence_adjusted"] = result["confidence_adjusted"]
        # Promoted evidence belongs on the timeline the moment it becomes a
        # DRAFT — approval changes state, not existence.
        with contextlib.suppress(Exception):
            from nexus.langgraph.timeline_merge import rebuild_case_timeline

            resp["timeline_events"] = len(rebuild_case_timeline(case_dir))
        return JSONResponse(resp)
    detail: list = list(result.get("errors") or [])
    if result.get("error"):
        detail.append(str(result["error"]))
    if result.get("missing_audit_ids"):
        detail.append("missing audit_ids: " + ", ".join(str(a) for a in result["missing_audit_ids"][:5]))
    if not detail:
        detail = [str(result.get("status", "failed"))]
    return JSONResponse({"error": detail})


async def api_workbook(request):
    """GET /portal/api/workbench — list bookmarks."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    from nexus.case.workbench import load_bookmarks

    bookmarks = load_bookmarks(case_dir)
    return JSONResponse({"bookmarks": bookmarks, "total": len(bookmarks)})


async def api_hit_interpret(request):
    """POST /portal/api/hit/interpret — WP 4j.1 hit interpretation layer.

    Body: {hit: {family, file, line, terms, text, fields?, host?}, rag?: bool}.
    Returns what the row means + what to check next — matched skills
    (look_for / corroborate / negative / caveats / confidence_rules),
    playbook caveats for the family, and a RAG methodology chunk when
    ``rag`` is true (default) and the index is available.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "invalid JSON body"}, status_code=400)
    hit = body.get("hit")
    if not isinstance(hit, dict) or not str(hit.get("family") or hit.get("file") or "").strip():
        return JSONResponse({"error": "hit object required (family/file)"}, status_code=400)
    include_rag = bool(body.get("rag", True))
    from nexus.langgraph.interpret import interpret_hit

    return JSONResponse(interpret_hit(case_dir, hit, include_rag=include_rag))


def _gate_suggestion_vocabulary(suggestion: dict[str, Any]) -> None:
    """Split raw suggestion needles into scannable terms + typed hints (F6).

    The Explore suggestion list is the promotable needle surface: bare numbers
    (event IDs) and container file names must not be offered as needles. They
    ride along as ``event_ids`` / ``artifacts`` so nothing is lost.
    """
    from nexus.knowledge.needle_terms import split_terms

    event_ids: list[str] = []
    artifacts: list[str] = []
    for key, cap in (("needles", 20), ("strong_needles", 12)):
        scan, context = split_terms(suggestion.get(key) or [])
        suggestion[key] = scan[:cap]
        event_ids.extend(context["event_ids"])
        artifacts.extend(context["artifacts"])
    if event_ids:
        suggestion["event_ids"] = list(dict.fromkeys(event_ids))
    if artifacts:
        suggestion["artifacts"] = list(dict.fromkeys(artifacts))


async def api_playbook_needles(request):
    """GET /portal/api/playbook/needles?families=fam1,fam2 — suggested needles from playbooks.

    Returns playbook-suggested search needles for the given evidence families
    (or all playbooks if no families specified).
    """
    from nexus.knowledge.loader import get_playbook, list_playbook_slugs

    families_param = request.query_params.get("families") or ""
    families_filter = {f.strip().lower() for f in families_param.split(",") if f.strip()}

    slugs = list_playbook_slugs()
    suggestions: list[dict[str, Any]] = []

    for slug in slugs:
        pb = get_playbook(slug)
        if not isinstance(pb, dict):
            continue
        terms = pb.get("query_terms") or []
        if not isinstance(terms, list):
            continue

        # Filter by family if specified
        if families_filter:
            term_lower = {str(t).lower() for t in terms}
            pb_text = (
                str(pb.get("name", "")) + " " + str(pb.get("description", ""))
            ).lower()
            if not any(f in term_lower or f in pb_text for f in families_filter):
                continue

        suggestions.append({
            "playbook": pb.get("name", slug),
            "slug": slug,
            "needles": [str(t) for t in terms[:20]],
            "strong_needles": [str(t) for t in (pb.get("query_terms_strong") or [])[:12]],
            "caveats": [str(c)[:200] for c in (pb.get("caveats") or [])[:3]],
            "triggers": [str(t)[:200] for t in (pb.get("triggers") or [])[:3]],
            "source": "playbook",
        })

    # Phase 4g: MITRE ATT&CK packs for the case's evidence families (and the
    # techniques those families' playbooks declare). Same needle vocabulary the
    # grounded scribe uses, so Explore and the chat agree.
    attack_suggestions: list[dict[str, Any]] = []
    try:
        from nexus.knowledge.attack_needles import attack_packs_for
        from nexus.langgraph.query_pack import playbook_techniques_for_families

        techniques = (
            set(playbook_techniques_for_families(families_filter))
            if families_filter
            else set()
        )
        for pack in attack_packs_for(families_filter, techniques, limit=6):
            attack_suggestions.append({
                "playbook": f"{pack.get('technique', '')} {pack.get('name', '')}".strip(),
                "slug": f"mitre:{pack.get('technique', '')}",
                "needles": [str(n) for n in (pack.get("needles") or [])[:20]],
                "caveats": [str(c)[:200] for c in (pack.get("caveats") or [])[:2]],
                "triggers": [],
                "source": "mitre",
            })
    except Exception as exc:  # noqa: BLE001
        logger.debug("attack needle suggestions skipped: %s", exc)

    # Phase 4g-C: SigmaHQ-derived patterns for the families present.
    sigma_suggestions: list[dict[str, Any]] = []
    try:
        from nexus.knowledge.sigma_needles import sigma_packs_for

        for pack in sigma_packs_for(families_filter, limit=5):
            sigma_suggestions.append({
                "playbook": f"Sigma: {pack.get('name', '')}".strip(),
                "slug": f"sigma:{pack.get('id', '')}",
                "needles": [str(n) for n in (pack.get("needles") or [])[:20]],
                "strong_needles": [],
                "caveats": [str(c)[:200] for c in (pack.get("caveats") or [])[:2]],
                "triggers": [],
                "source": "sigma",
            })
    except Exception as exc:  # noqa: BLE001
        logger.debug("sigma needle suggestions skipped: %s", exc)

    # Phase 4g-F: examiner-promoted local overlay for the families present.
    overlay_suggestions: list[dict[str, Any]] = []
    try:
        from nexus.knowledge.needle_overlay import load_overlay

        overlay = load_overlay()
        for family in sorted(families_filter):
            terms = overlay.get(family) or []
            if terms:
                overlay_suggestions.append({
                    "playbook": f"Your promoted needles ({family})",
                    "slug": f"overlay:{family}",
                    "needles": [str(t) for t in terms[:20]],
                    "strong_needles": [str(t) for t in terms[:20]],
                    "caveats": ["Promoted by the examiner from case feedback."],
                    "triggers": [],
                    "source": "overlay",
                })
    except Exception as exc:  # noqa: BLE001
        logger.debug("overlay needle suggestions skipped: %s", exc)

    # Insider Threat Matrix packs (registry-validated hard artifacts) - the
    # insider counterpart of the ATT&CK packs above.
    itm_suggestions: list[dict[str, Any]] = []
    if families_filter:
        try:
            from nexus.knowledge.itm_needles import itm_packs_for

            for pack in itm_packs_for(families_filter, limit=6):
                itm_suggestions.append({
                    "playbook": f"ITM {pack.get('itm')} {pack.get('name')}".strip(),
                    "slug": f"itm:{pack.get('itm')}",
                    "needles": [str(t) for t in (pack.get("needles") or [])[:20]],
                    "strong_needles": [str(t) for t in (pack.get("strong") or [])[:12]],
                    "caveats": [str(pack.get("caveat") or "")[:200]],
                    "triggers": [],
                    "source": "itm",
                })
        except Exception as exc:  # noqa: BLE001
            logger.debug("itm needle suggestions skipped: %s", exc)

    # External-threat hard artifacts (ATT&CK-grounded packs).
    external_suggestions: list[dict[str, Any]] = []
    if families_filter:
        try:
            from nexus.knowledge.external_needles import external_packs_for

            for pack in external_packs_for(families_filter, limit=6):
                external_suggestions.append({
                    "playbook": f"ATT&CK {pack.get('attack')} {pack.get('name')}".strip(),
                    "slug": f"attack-ext:{pack.get('attack')}",
                    "needles": [str(t) for t in (pack.get("needles") or [])[:20]],
                    "strong_needles": [str(t) for t in (pack.get("strong") or [])[:12]],
                    "caveats": [str(pack.get("caveat") or "")[:200]],
                    "triggers": [],
                    "source": "external",
                })
        except Exception as exc:  # noqa: BLE001
            logger.debug("external needle suggestions skipped: %s", exc)

    combined = (
        overlay_suggestions + attack_suggestions + sigma_suggestions
        + itm_suggestions + external_suggestions + suggestions
    )
    # F6: no promotable suggestion may offer a bare number or container name.
    for suggestion in combined:
        _gate_suggestion_vocabulary(suggestion)
    return JSONResponse({
        "suggestions": combined,
        "total": len(combined),
        "families": sorted(families_filter),
    })


async def api_needle_feedback(request):
    """POST /portal/api/needles/feedback — examiner verdict on suggested needles.

    Body: {needle?: str, needles?: [str], family?, source?, verdict: "accept"|"reject"|"promote"}
    Records the verdict in ``<case>/needle_feedback.jsonl`` (when a case is
    resolved). ``promote`` additionally merges the terms into the examiner's
    LOCAL overlay (~/.nexus/knowledge/needles/overlay.yaml) — never the repo.
    """
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)

    verdict = str(body.get("verdict") or "").strip().lower()
    if verdict not in ("accept", "reject", "promote"):
        return JSONResponse({"error": "verdict must be accept|reject|promote"}, status_code=400)

    family = str(body.get("family") or "").strip().lower()
    source = str(body.get("source") or "").strip()
    raw_terms = body.get("needles")
    if not isinstance(raw_terms, list):
        single = str(body.get("needle") or "").strip()
        raw_terms = [single] if single else []
    terms = [str(t).strip() for t in raw_terms if str(t).strip()]
    if not terms:
        return JSONResponse({"error": "needle or needles is required"}, status_code=400)

    case_dir = _get_case_dir(request)
    if case_dir is not None:
        from nexus.audit import resolve_examiner

        entry = {
            "ts": datetime.now(UTC).isoformat(),
            "examiner": resolve_examiner(),
            "verdict": verdict,
            "family": family,
            "source": source,
            "needles": terms,
        }
        try:
            with (case_dir / "needle_feedback.jsonl").open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, default=str) + "\n")
        except OSError as exc:
            logger.warning("needle feedback write failed: %s", exc)

    promoted: dict[str, Any] = {}
    if verdict == "promote":
        from nexus.knowledge.needle_overlay import promote_needles

        promoted = promote_needles(family or "general", terms)

    return JSONResponse({"ok": True, "verdict": verdict, "terms": terms, "promoted": promoted})


async def api_entities(request):
    """POST /portal/api/entities — the typed entities of the rows a query matches.

    Body: {query?: "<DSL>", needles?: "a,b,c"} — needles merge into the DSL
    like /explore/search. An empty request covers every row so the pivot page
    populates on arrival. Values come from the typed fields (the envelope host
    and user, ECS process, address, DNS, URL and hash fields) by aggregation,
    never from patterns over the rows' text (Part 12 FM-7).
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    body = await request.json()
    from nexus.langgraph.case_index import es_aggregate
    from nexus.langgraph.query_pack import _parse_needles
    from nexus.langgraph.typed_entities import OBSERVABLE_KINDS, typed_fields, typed_value

    query_text = str(body.get("query") or "").strip()
    needles = _parse_needles(str(body.get("needles") or ""))
    if needles and query_text:
        query_text = query_text + " " + " ".join(needles)
    elif needles:
        query_text = " OR ".join(needles)

    entities: dict[str, dict[str, int]] = {}
    total = 0
    skipped_fields: list[str] = []
    fields_by_kind = typed_fields(Path(case_dir).name)
    if not any(fields_by_kind.values()):
        return JSONResponse({"entities": {}, "total": 0,
                             "note": "typed entities need the case's Elasticsearch index"})
    for kind, fields in fields_by_kind.items():
        counts: dict[str, int] = {}
        for field in fields:
            result = es_aggregate(Path(case_dir), query_text, field=field, top=0, match_all=not query_text)
            if result is None:
                # A case index does not necessarily carry every typed field.
                # One unavailable field must not erase the entities that the
                # remaining mapped fields can still provide.
                skipped_fields.append(field)
                continue
            total = max(total, int(result.get("rows_scanned") or 0))
            for item in result.get("top") or []:
                raw = item.get("value")
                value = typed_value(kind, raw) if kind in OBSERVABLE_KINDS else str(raw or "").strip()
                if value:
                    counts[value] = counts.get(value, 0) + int(item.get("count") or 0)
        if counts:
            entities[kind] = dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:12])
    payload: dict[str, Any] = {"entities": entities, "total": total}
    if skipped_fields:
        payload["skipped_fields"] = skipped_fields
    if not entities and skipped_fields:
        payload["note"] = "no typed field could be aggregated for this query"
    return JSONResponse(payload)


async def api_timeline_lanes(request):
    """POST /portal/api/timeline/lanes — per-family time buckets for lanes.

    Body: {query?: "<DSL>", needles?, family?, start?, end?, bucket?: hour|day}
    Returns {families: [{family, buckets: {ts: count}}], total}
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    body = await request.json()

    def _do_timeline_lanes():
        from nexus.langgraph.query_pack import _DATE_RE, n4_query

        query_text = str(body.get("query") or "")
        hits: list[dict] = []
        count = 0
        defaulted = 0
        if query_text.strip():
            result = n4_query(case_dir, query_text, limit=None)
            if result.get("error"):
                return {"error": result["error"], "_status": 400}
            hits = list(result.get("hits") or [])
            count = int(result.get("count") or 0)
        else:
            # Empty query = the examiner's query-pack vocabulary (intake and
            # playbook terms). Term lists go straight to n4_hits so all of it
            # participates in the scan.
            # Without this a portal case with empty
            # intake renders a blank timeline.
            from nexus.langgraph.query_pack import _parse_needles

            user_vocab = _parse_needles(str(body.get("needles") or ""))
            vocab = user_vocab or _case_default_needles(case_dir)
            if vocab:
                from nexus.langgraph.query_pack import (
                    load_case_intake,
                    n4_hits,
                    parse_intake_window,
                )

                window = parse_intake_window(load_case_intake(case_dir))
                all_hits, _be = n4_hits(case_dir, vocab, window)
                count = len(all_hits)
                hits = all_hits
                defaulted = 0 if user_vocab else len(vocab)
        from nexus.langgraph.query_pack import attach_hit_fields
        from nexus.modes.llm_desk import _SEV_ORDER, _severity_from_hits

        hits = attach_hit_fields(case_dir, hits)
        bucket = "day" if str(body.get("bucket") or "hour") == "day" else "hour"

        families: dict[str, dict[str, int]] = {}
        sev_lanes: dict[str, dict[str, str]] = {}
        for h in hits:
            fam = h.get("family") or "other"
            m = _DATE_RE.search(h.get("text", ""))
            if not m:
                key = "(no timestamp)"
            elif bucket == "day":
                key = m.group(1)
            else:
                key = f"{m.group(1)}T{(m.group(2) or '00:00:00')[:2]}:00"
            lanes = families.setdefault(fam, {})
            lanes[key] = lanes.get(key, 0) + 1
            # Bucket severity = highest detection level seen in the bucket —
            # examiner reads "worst thing in this hour" at a glance.
            sev = _severity_from_hits([h])
            sb = sev_lanes.setdefault(fam, {})
            prev = sb.get(key, "informational")
            if sev in _SEV_ORDER and _SEV_ORDER.index(sev) < _SEV_ORDER.index(prev):
                sb[key] = sev

        ordered = [
            {
                "family": fam,
                "buckets": dict(sorted(lanes.items())),
                "buckets_sev": sev_lanes.get(fam, {}),
            }
            for fam, lanes in sorted(families.items(), key=lambda kv: -sum(kv[1].values()))
        ]
        return {
            "families": ordered,
            "total": count,
            "bucket": bucket,
            "default_needles": defaulted,
        }

    payload = await asyncio.to_thread(_do_timeline_lanes)
    if "_status" in payload:
        status = payload.pop("_status")
        return JSONResponse(payload, status_code=status)
    return JSONResponse(payload)


async def api_timeline_rebuild(request):
    """POST /portal/api/timeline/rebuild — regenerate timeline.json (N7).

    Merges N4 hits (the query pack's intake and playbook terms), finding evidence rows, ingest artifacts, and existing
    ledger events (T-*) — which are never dropped. Bookmarks are the
    examiner's curated subset of those hits, so this is what "approving
    bookmarks" is expected to surface.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    from nexus.langgraph.timeline_merge import rebuild_case_timeline

    events = rebuild_case_timeline(case_dir)
    return JSONResponse({"events": len(events), "status": "rebuilt"})

