"""Dashboard domain router: modes (T2-30)."""
from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import math
import os
import re
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from starlette.responses import (
    JSONResponse,
    StreamingResponse,
)

logger = logging.getLogger(__name__)

from nexus.dashboard.routers.cases import _active_case_id
from nexus.dashboard.routers.findings import _slim_chat_hits
from nexus.dashboard.routers.shared import (
    _ANALYSIS_PIPELINE_MODES,
    _busy_run_error,
    _case_key,
    _get_case_dir,
    _invalidate_briefing,
    _invalidate_briefing_directions,
    _lane_gate_error,
    _override,
    _persist_pipeline_run,
    _pipeline_run_status_path,
    _sealed_case_error,
    _transition_case_status,
    _validate_pipeline_run_id,
    _warm_briefing_async,
)


def _capa_rule_names_from_case(case_dir: Path, limit: int = 200) -> list[str]:
    """capa/YARA rule names from this case's capa extraction files (bounded).

    Best-effort: JSON/JSONL rows (``rule``/``name``/``rule_name`` keys) and
    plain-text/csv rule lines. Returns [] when no capa output exists.
    """
    case = Path(case_dir)
    names: list[str] = []
    seen: set[str] = set()
    token = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\- ]{3,80}$")
    for root in (case / "extractions", case / "runs"):
        if not root.is_dir():
            continue
        for path in root.rglob("*capa*"):
            if not path.is_file():
                continue
            if path.suffix.lower() not in {".txt", ".log", ".csv", ".json", ".jsonl", ".out"}:
                continue
            try:
                with path.open(encoding="utf-8", errors="replace") as fh:
                    for i, line in enumerate(fh):
                        if i > 4000 or len(names) >= limit:
                            break
                        line = line.strip()
                        if not line:
                            continue
                        candidate = ""
                        if line.startswith("{"):
                            try:
                                obj = json.loads(line)
                            except ValueError:
                                continue
                            if isinstance(obj, dict):
                                for key in ("rule", "name", "rule_name"):
                                    value = obj.get(key)
                                    if isinstance(value, str) and value.strip():
                                        candidate = value.strip()
                                        break
                        elif "," in line:
                            candidate = line.split(",", 1)[0].strip()
                        else:
                            candidate = line
                        if candidate and token.match(candidate):
                            key = candidate.lower()
                            if key not in seen:
                                seen.add(key)
                                names.append(candidate)
            except OSError:
                continue
            if len(names) >= limit:
                break
    return names


def _mode1_ask_context(case_dir: Path, question: str) -> dict[str, Any]:
    """Ground the Mode 1 scribe with case material (WP 4g-A).

    Evidence families present, playbook terms + caveats for those families,
    RAG methodology, already-searched needles, and the case intake. Every
    item is best-effort — a missing index just yields a thinner prompt.
    """
    from nexus.langgraph.query_pack import (
        _parse_needles,
        load_case_intake,
        n4_aggregate,
        playbook_techniques_for_families,
        playbook_terms_for_families,
    )

    context: dict[str, Any] = {"sources": []}
    try:
        intake = load_case_intake(case_dir)
    except Exception:  # noqa: BLE001
        intake = {}
    context["searched"] = _parse_needles(str(intake.get("query_extra") or ""))
    context["intake"] = {
        key: str(intake.get(key) or "").strip()
        for key in ("question", "subjects", "hypothesis")
        if str(intake.get(key) or "").strip()
    }

    families: set[str] = set()
    try:
        agg = n4_aggregate(case_dir, group_by="family")
        families = {str(k) for k in (agg.get("buckets") or {}) if str(k).strip()}
        if families:
            context["sources"].append("n4-families")
    except Exception:  # noqa: BLE001
        families = set()
    context["families"] = sorted(families)

    if families:
        try:
            terms = playbook_terms_for_families(families)
            if terms:
                context["playbook_terms"] = terms
                context["sources"].append("playbooks")
        except Exception:  # noqa: BLE001
            pass
        try:
            from nexus.modes.llm_guided import (
                _playbook_context_for_families,
                _rag_methodology_for_proposal,
            )

            playbook_context = _playbook_context_for_families(families)
            if playbook_context:
                context["playbook_context"] = playbook_context
                context["sources"].append("playbook-caveats")
            rag_text, rag_provenance = _rag_methodology_for_proposal(families)
            if rag_text:
                context["rag"] = rag_text
                context["rag_provenance"] = rag_provenance
                context["sources"].append("rag")
        except Exception:  # noqa: BLE001
            pass

    # MITRE ATT&CK packs (WP 4g-B): techniques named in intake or implied by
    # the playbooks matched to the evidence families present.
    from nexus.knowledge.attack_needles import (
        attack_context_for,
        attack_needles_for,
        attack_packs_for,
        extract_techniques,
    )

    technique_text = " ".join(
        [question]
        + [str(intake.get(k) or "") for k in ("question", "subjects", "hypothesis")]
    )
    techniques = set(extract_techniques(technique_text))
    if families:
        with contextlib.suppress(Exception):
            techniques.update(playbook_techniques_for_families(families))
    context["techniques"] = sorted(techniques)
    if families or techniques:
        try:
            packs = attack_packs_for(families, techniques, limit=4)
            if packs:
                context["attack_packs"] = packs
                context["attack_needles"] = attack_needles_for(
                    families, techniques, limit=4
                )
                context["attack_context"] = attack_context_for(packs)
                context["sources"].append("attack-packs")
        except Exception:  # noqa: BLE001
            pass

    # Insider Threat Matrix lens (registry-validated ids) + the AI/malware
    # registries (ATLAS/MBC) matched against the same case text.
    try:
        from nexus.langgraph.itm import itm_prompt_block

        itm_ctx = itm_prompt_block(
            question=question, families=families, limit=5, full_taxonomy=False
        )
        if itm_ctx:
            context["itm_context"] = itm_ctx
            context["sources"].append("itm")
    except Exception:  # noqa: BLE001
        pass
    try:
        from nexus.knowledge.registry_context import (
            atlas_context_for,
            mbc_context_for,
        )

        atlas_ctx = atlas_context_for(technique_text)
        if atlas_ctx:
            context["atlas_context"] = atlas_ctx
            context["sources"].append("atlas")
        mbc_ctx = mbc_context_for(technique_text)
        if mbc_ctx:
            context["mbc_context"] = mbc_ctx
            context["sources"].append("mbc")
    except Exception:  # noqa: BLE001
        pass
    # capa output -> MBC behaviors (ties the malware-capability tool to the
    # registry; only when the case actually holds capa rule hits).
    try:
        from nexus.knowledge.mbc import mbc_capa_context

        capa_names = _capa_rule_names_from_case(case_dir, limit=200)
        capa_ctx = mbc_capa_context(capa_names, cap=6) if capa_names else ""
        if capa_ctx:
            context["mbc_capa_context"] = capa_ctx
            context["sources"].append("mbc-capa")
    except Exception:  # noqa: BLE001
        pass

    # Phase 4g-D/C/F: SigmaHQ-derived patterns + the examiner's local overlay.
    try:
        from nexus.knowledge.needle_overlay import overlay_terms_for_families
        from nexus.knowledge.sigma_needles import (
            sigma_context_for,
            sigma_needles_for,
            sigma_packs_for,
        )

        sigma_packs = sigma_packs_for(families, limit=4)
        if sigma_packs:
            context["sigma_needles"] = sigma_needles_for(families, limit=4)
            context["sigma_context"] = sigma_context_for(sigma_packs)
            context["sources"].append("sigma")
        overlay = overlay_terms_for_families(families)
        if overlay:
            context["overlay_needles"] = overlay
            context["sources"].append("needle-overlay")
    except Exception as exc:  # noqa: BLE001
        logger.debug("sigma/overlay context skipped: %s", exc)

    # WP 3.27a: LOLBAS + Atomic Red Team needle packs.
    try:
        from nexus.knowledge.loader import get_atomic_red_team, get_lolbas_needles

        lolbas_packs = get_lolbas_needles()
        if lolbas_packs:
            # Filter LOLBAS packs to families present in the case
            relevant = [
                p for p in lolbas_packs
                if any(f.lower() in (p.get("binary") or "").lower() for f in families)
                or any(m.lower() in (p.get("binary") or "").lower() for m in techniques)
            ]
            if relevant:
                context["lolbas_needles"] = [
                    str(n) for p in relevant[:6]
                    for n in (p.get("needles") or [])
                ]
                context["lolbas_context"] = "\n".join(
                    f"- {p.get('name', '')}: {', '.join(p.get('needles', [])[:5])}"
                    for p in relevant[:4]
                )
                context["sources"].append("lolbas")
        atomic_packs = get_atomic_red_team()
        if atomic_packs:
            relevant_atomic = [
                p for p in atomic_packs
                if any(t.lower() in (p.get("technique") or "").lower() for t in techniques)
            ]
            if relevant_atomic:
                context["atomic_needles"] = [
                    str(a) for p in relevant_atomic[:6]
                    for t in (p.get("tests") or [])
                    for a in (t.get("artifacts") or [])
                ]
                context["atomic_context"] = "\n".join(
                    f"- {p.get('name', '')}: {p.get('technique', '')}"
                    for p in relevant_atomic[:4]
                )
                context["sources"].append("atomic-red-team")
    except Exception as exc:  # noqa: BLE001
        logger.debug("lolbas/atomic context skipped: %s", exc)

    # WP 3.27c: CAR analytics + OSSEM + EVTX-ATTACK-SAMPLES.
    try:
        from nexus.knowledge.loader import (
            get_car_analytics,
              get_generated_needles,
            get_ossem_events,
        )

        car_packs = get_car_analytics()
        if car_packs:
            relevant_car = [
                p for p in car_packs
                if any(t.lower() in (p.get("technique") or "").lower() for t in techniques)
                or any(f.lower() in (p.get("data_model") or []) for f in families)
            ]
            if relevant_car:
                context["car_needles"] = [
                    str(n) for p in relevant_car[:6]
                    for n in (p.get("needles") or [])
                ]
                context["car_context"] = "\n".join(
                    f"- {p.get('name', '')}: {', '.join(p.get('data_model', [])[:5])}"
                    for p in relevant_car[:4]
                )
                context["sources"].append("car")
        ossem_events = get_ossem_events()
        if ossem_events:
            relevant_ossem = [
                e for e in ossem_events
                if any(f.lower() in (e.get("name") or "").lower() for f in families)
            ]
            if relevant_ossem:
                context["ossem_needles"] = [
                    str(f.get("name")) for e in relevant_ossem[:6]
                    for f in (e.get("fields") or [])
                ]
                context["ossem_context"] = "\n".join(
                    f"- {e.get('name', '')}: {', '.join(str(f.get('name', '')) for f in (e.get('fields') or [])[:5])}"
                    for e in relevant_ossem[:4]
                )
                context["sources"].append("ossem")
                evtx_packs = get_generated_needles()
                if evtx_packs:
                    relevant_evtx = [
                        p for p in evtx_packs
                        if any(t.lower() in (p.get("technique") or "").lower() for t in techniques)
                    ]
                    if relevant_evtx:
                        from nexus.knowledge.needle_terms import filter_scannable

                        context["evtx_needles"] = filter_scannable([
                            str(v) for p in relevant_evtx[:6]
                            for e in (p.get("events") or [])
                            for v in (e.get("fields") or {}).values()
                        ])
                        context["evtx_context"] = "\n".join(
                            f"- {p.get('name', '')}: {p.get('technique', '')}"
                            for p in relevant_evtx[:4]
                        )
                        context["sources"].append("generated-needles")
    except Exception as exc:  # noqa: BLE001
        logger.debug("car/ossem/evtx context skipped: %s", exc)

    # WP 3.27d: Incident reports + threat feeds + vendor guides + Sysmon + YARA + KEV + MISP.
    try:
        from nexus.knowledge.loader import (
            get_cisa_kev,
            get_incident_reports,
            get_misp_opencti,
            get_sysmon_configs,
            get_threat_feeds,
            get_vendor_guides,
            get_yara_rules,
        )

        # Incident reports — APT group IOCs and TTPs
        incident_packs = get_incident_reports()
        if incident_packs:
            relevant_incidents = [
                p for p in incident_packs
                if any(t.lower() in (p.get("group") or "").lower() for t in techniques)
                or any(m.lower() in (p.get("group") or "").lower() for m in techniques)
            ]
            if relevant_incidents:
                context["incident_needles"] = [
                    str(n) for p in relevant_incidents[:6]
                    for n in (p.get("needles") or [])
                ]
                context["incident_context"] = "\n".join(
                    f"- {p.get('group', '')}: {', '.join(p.get('needles', [])[:5])}"
                    for p in relevant_incidents[:4]
                )
                context["sources"].append("incident-reports")

        # Threat feeds — current known-bad IOCs
        threat_feeds = get_threat_feeds()
        if threat_feeds:
            context["threat_feeds"] = [
                f.get("name") for f in threat_feeds[:8]
            ]
            context["threat_needles"] = [
                str(n) for f in threat_feeds[:8]
                for n in (f.get("needles") or [])
            ]
            context["sources"].append("threat-feeds")

        # Vendor guides — detection logic and field names
        vendor_guides = get_vendor_guides()
        if vendor_guides:
            context["vendor_guides"] = [
                v.get("vendor") for v in vendor_guides[:6]
            ]
            context["vendor_needles"] = [
                str(n) for v in vendor_guides[:6]
                for d in (v.get("detection_logic") or [])
                for n in (d.get("needles") or [])
            ]
            context["sources"].append("vendor-guides")

        # Sysmon configs — event coverage and field names
        sysmon_configs = get_sysmon_configs()
        if sysmon_configs:
            context["sysmon_configs"] = [
                c.get("name") for c in sysmon_configs[:4]
            ]
            context["sysmon_needles"] = [
                str(n) for c in sysmon_configs[:4]
                for e in (c.get("events") or [])
                for n in (e.get("needles") or [])
            ]
            context["sources"].append("sysmon")

        # YARA rules — malware family detection
        yara_rules = get_yara_rules()
        if yara_rules:
            context["yara_rules"] = [
                r.get("family") for r in yara_rules[:6]
            ]
            context["yara_needles"] = [
                str(s) for r in yara_rules[:6]
                for ru in (r.get("rules") or [])
                for s in (ru.get("strings") or [])
            ]
            context["sources"].append("yara")

        # CISA KEV — actively exploited CVEs
        cisa_kev = get_cisa_kev()
        if cisa_kev:
            context["cisa_kev"] = [
                c.get("cve") for c in cisa_kev[:8]
            ]
            context["cisa_needles"] = [
                str(n) for c in cisa_kev[:8]
                for n in (c.get("needles") or [])
            ]
            context["sources"].append("cisa-kev")

        # MISP / OpenCTI — structured threat intel
        misp_opencti = get_misp_opencti()
        if misp_opencti:
            context["misp_opencti"] = [
                p.get("name") for p in misp_opencti[:4]
            ]
            context["misp_needles"] = [
                str(n) for p in misp_opencti[:4]
                for f in (p.get("feed_types") or [])
                for n in (f.get("needles") or [])
            ]
            context["sources"].append("misp-opencti")
    except Exception as exc:  # noqa: BLE001
        logger.debug("incident/threat/vendor/sysmon/yara/kev/misp context skipped: %s", exc)

    return context


async def api_ask(request):
    """POST /portal/api/mode1/ask — NL → needles + N4 hits."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    body = await request.json()
    question = str(body.get("question") or "").strip()
    if not question:
        return JSONResponse({"error": "Missing question"}, status_code=400)

    from nexus.langgraph.llm_pipeline import get_model
    from nexus.langgraph.query_pack import run_ad_hoc_query
    from nexus.modes.llm_desk import nl_to_needles

    try:
        model = get_model()
    except Exception:
        model = None

    context = _mode1_ask_context(case_dir, question)
    parsed = nl_to_needles(question, model=model, context=context)
    needles = parsed.get("needles", [])
    window = parsed.get("window", "")
    dsl_query = str(parsed.get("dsl_query") or "").strip()
    if not needles and not dsl_query:
        return JSONResponse({"needles": [], "window": window, "error": "No needles extracted"})

    # WP 4j.11: prefer the structured query verbatim; degrade to terms.
    query_text = dsl_query or " ".join(needles)
    n4_result = run_ad_hoc_query(
        case_dir,
        extra_needles=needles,
        query_override=query_text,
        persist=True,
        limit=int(body["limit"]) if body.get("limit") is not None else None,
    )
    return JSONResponse({
        "needles": needles,
        "query": query_text,
        "dsl": bool(dsl_query),
        "dsl_fallback": (parsed.get("dsl") or {}).get("fallback", False),
        "window": window,
        "hits": n4_result.get("hits", []),
        "count": n4_result.get("count", 0),
        "backend": n4_result.get("backend", ""),
        "rationale": parsed.get("rationale", ""),
        "entities": parsed.get("entities", {}),
        "families": context.get("families", []),
        "techniques": context.get("techniques", []),
        "context_sources": context.get("sources", []),
        "source": parsed.get("source", ""),
    })


async def api_select(request):
    """POST /portal/api/mode1/select — promote selected hit indices to DRAFT."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed

    body = await request.json()
    raw_indices = body.get("hits", [])
    raw_rows = body.get("rows")
    has_rows = isinstance(raw_rows, list) and bool(raw_rows)
    title = str(body.get("title") or "").strip()
    use_scribe = bool(body.get("scribe", True))

    if not title:
        return JSONResponse({"error": "Missing title"}, status_code=400)
    if not raw_indices and not has_rows:
        return JSONResponse({"error": "No hits selected"}, status_code=400)

    from nexus.langgraph.llm_pipeline import get_model
    from nexus.langgraph.query_pack import (
        _parse_needles,
        collect_playbook_query_terms,
        collect_query_terms,
        load_case_intake,
        n4_hits,
        parse_intake_window,
    )
    from nexus.modes.llm_desk import promote_hits_to_draft, save_draft_finding, scribe_finding

    intake = load_case_intake(case_dir)
    pb_terms = collect_playbook_query_terms(intake)

    # If the client sent the current explore filters, run the same query
    # so that indices are stable against the displayed hit list.
    explore_needles = _parse_needles(str(body.get("needles") or ""))
    if body.get("family") or body.get("start") or body.get("end") or explore_needles:
        if explore_needles:
            from nexus.langgraph.query_pack import persistable_needles

            merged = persistable_needles(
                _parse_needles(intake.get("query_extra", "")) + explore_needles
            )
            intake["query_extra"] = "\n".join(merged) + ("\n" if merged else "")
        start = str(body.get("start") or "").strip()
        end = str(body.get("end") or "").strip()
        if start or end:
            parts = []
            if start:
                parts.append(start)
            if end:
                parts.append(end)
            intake["window"] = "..".join(parts)
        terms = collect_query_terms(intake)
        window = parse_intake_window(intake)
        all_hits, _ = n4_hits(case_dir, terms, window, priority_terms=pb_terms)
        family_filter = [f.strip() for f in str(body.get("family") or "").split(",") if f.strip()]
        if family_filter:
            want = {f.lower() for f in family_filter}
            all_hits = [h for h in all_hits if (h.get("family") or "").lower() in want]
    else:
        # Fallback to the persisted intake query (ask flow)
        terms = collect_query_terms(intake)
        window = parse_intake_window(intake)
        all_hits, _ = n4_hits(case_dir, terms, window, priority_terms=pb_terms)

    if not all_hits:
        return JSONResponse({"error": "No hits loaded. Run ask first."}, status_code=400)

    def _hit_key(h: dict) -> tuple[str, str, str]:
        return (
            str(h.get("family") or ""),
            str(h.get("file") or "").replace("\\", "/"),
            str(h.get("line") or ""),
        )

    if has_rows:
        # EH-6: select by STABLE row identity. The displayed list came from the
        # search path; index-based selection could attach a different row after
        # any drift. Missing identities are reported (409), never substituted.
        wanted = {
            (
                str(r.get("family") or ""),
                str(r.get("file") or "").replace("\\", "/"),
                str(r.get("line") or ""),
            )
            for r in raw_rows if isinstance(r, dict)
        }
        selected = [h for h in all_hits if _hit_key(h) in wanted]
        found = {_hit_key(h) for h in selected}
        missing = [f"{f}:{ln}" for _fam, f, ln in wanted - found]
        if missing:
            return JSONResponse({
                "error": "selected rows are not in the current result — re-run the search",
                "missing": sorted(missing)[:10],
            }, status_code=409)
    else:
        try:
            indices = sorted({int(i) - 1 for i in raw_indices if str(i).strip()})
        except (ValueError, TypeError):
            return JSONResponse({"error": "Invalid hit indices"}, status_code=400)

        bad = [i + 1 for i in indices if i < 0 or i >= len(all_hits)]
        if bad:
            return JSONResponse({"error": f"Hit indices out of range: {bad}"}, status_code=400)

        selected = [all_hits[i] for i in indices]
    from nexus.audit import resolve_examiner
    from nexus.langgraph.query_pack import attach_hit_fields
    selected = attach_hit_fields(case_dir, selected)  # re-parse fields for the report
    examiner = resolve_examiner()
    draft = promote_hits_to_draft(
        case_dir,
        hits=selected,
        title=title,
        examiner=examiner,
        interpretation_hint=str(body.get("interpretation") or ""),
    )

    if use_scribe:
        try:
            model = get_model()
        except Exception:
            model = None
        draft = scribe_finding(draft, hits=selected, model=model, case_dir=case_dir)
    else:
        # scribe=false = fast deterministic fill, not "no scribe" — a bare
        # skeleton with empty observation used to reach findings.json.
        from nexus.modes.llm_desk import _heuristic_scribe

        draft = _heuristic_scribe(draft, selected, case_dir=case_dir)

    result = save_draft_finding(case_dir, draft)
    if result.get("status") == "STAGED":
        resp: dict = {
            "finding_id": result.get("finding_id"),
            "title": title,
            "status": "DRAFT",
            "audit_ids": draft.get("audit_ids", []),
        }
        if result.get("confidence_adjusted"):
            resp["confidence_adjusted"] = result["confidence_adjusted"]
        return JSONResponse(resp)
    # Surface the real rejection reason (validation errors, provenance
    # detail, missing audit_ids) instead of a bare status code.
    detail: list = list(result.get("errors") or [])
    if result.get("error"):
        detail.append(str(result["error"]))
    if result.get("missing_audit_ids"):
        detail.append("missing audit_ids: " + ", ".join(str(a) for a in result["missing_audit_ids"][:5]))
    if not detail:
        detail = [str(result.get("status", "failed"))]
    return JSONResponse({"error": detail})


async def api_chat_get(request):
    """GET /portal/api/chat — steer-chat transcript for the active case."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    from nexus.case.chat import load_chat

    messages = load_chat(case_dir)
    return JSONResponse({"messages": messages, "total": len(messages)})


async def api_chat_post(request):
    """POST /portal/api/chat — examiner message -> Mode 1 ask flow -> logged reply."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    body = await request.json()
    message = str(body.get("message") or "").strip()
    if not message:
        return JSONResponse({"error": "Empty message"}, status_code=400)

    from nexus.case.chat import append_chat
    from nexus.langgraph.llm_pipeline import get_model
    from nexus.langgraph.query_pack import load_case_intake, n4_query, parse_intake_window
    from nexus.modes.llm_desk import nl_to_needles

    append_chat(case_dir, "examiner", "ask", message)

    try:
        model = get_model()
    except Exception:
        model = None

    parsed = nl_to_needles(message, model=model)
    needles = parsed.get("needles", [])
    window_str = parsed.get("window", "")
    # WP 4j.11: prefer the structured query from the entry point
    dsl_query = str(parsed.get("dsl_query") or "").strip()
    query_text = dsl_query or " ".join(needles)

    if not needles and not dsl_query:
        reply = "No needles extracted. Refine the question (name an artifact, tool, or event ID)."
        append_chat(case_dir, "llm", "needles_empty", reply, {"source": parsed.get("source", "")})
        return JSONResponse({"reply": reply, "needles": [], "count": 0})

    window = parse_intake_window(load_case_intake(case_dir))
    result = n4_query(case_dir, query_text, window=window, limit=None)
    if result.get("error"):
        append_chat(case_dir, "llm", "error", result["error"])
        return JSONResponse({"reply": f"Query error: {result['error']}"}, status_code=400)

    query_note = f"Query: {query_text} | " if dsl_query else ""
    reply = (
        f"{query_note}Needles: {', '.join(needles)} | hits: {result.get('count', 0)}"
        + (f" | {result.get('query')}" if result.get("query") else "")
    )
    append_chat(case_dir, "llm", "query_run", reply, {
        "needles": ",".join(needles),
        "query": query_text,
        "dsl": bool(dsl_query),
        "hits": result.get("count", 0),
        "backend": result.get("backend", ""),
        "window": window_str,
    })
    return JSONResponse({
        "reply": reply,
        "needles": needles,
        "window": window_str,
        "hits": result.get("hits", []),
        "count": result.get("count", 0),
        "offset": result.get("offset", 0),
        "complete": result.get("complete", False),
        "next_offset": result.get("next_offset"),
        "backend": result.get("backend", ""),
    })


async def api_chat_clear(request):
    """POST /portal/api/chat/clear — wipe the transcript."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    from nexus.case.chat import clear_chat

    return JSONResponse(clear_chat(case_dir))


def _hits_for_transcript(hits: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Preserve every complete evidence row in the streamed chat result."""
    return [dict(hit) for hit in hits]


def _slim_tool_calls(calls: list[dict[str, Any]], limit: int = 12) -> list[dict[str, Any]]:
    """Transcript-safe tool-call view: never persist full schemas/row sets."""
    out: list[dict[str, Any]] = []
    for call in (calls or [])[:limit]:
        if not isinstance(call, dict):
            continue
        summary = call.get("summary") if isinstance(call.get("summary"), dict) else {}
        keep = {
            key: summary.get(key)
            for key in ("total", "returned", "matched", "sampled", "error",
                        "available", "bucket_count", "counts", "family_count",
                        "parsed_columns_count")
            if summary.get(key) is not None
        }
        out.append({
            "tool": str(call.get("tool") or "")[:60],
            "why": str(call.get("why") or "")[:200],
            "audit_id": str(call.get("audit_id") or "")[:80],
            "elapsed_ms": call.get("elapsed_ms"),
            "summary": keep,
        })
    return out


def _mode1_turn_budget() -> float:
    # Must stay strictly above the loop's own soft budget (default 360 s) +
    # one model call; 900 s is the documented production default. The legacy
    # NEXUS_MODE2_TURN_TIMEOUT name is still accepted (it predates the
    # final 1/2/3 mode numbering).
    try:
        value = float(
            os.environ.get(
                "NEXUS_MODE1_TURN_TIMEOUT",
                os.environ.get("NEXUS_MODE2_TURN_TIMEOUT", "900"),
            )
        )
    except ValueError:
        return 900.0
    if not math.isfinite(value):
        return 900.0
    return max(1.0, min(value, 1800.0))


_mode1_turn_active: set[str] = set()


_mode1_turn_lock = threading.Lock()


async def api_mode1_chat(request):
    """POST /portal/api/mode1/chat — the Mode 1 (LLM) conversational evidence agent (WP 4j.13).

    Body: {message, history?: [{role, text}]}
    The agent: reads the evidence landscape → formulates N4 DSL queries →
    executes through the case-gated backbone → reads results → iterates
    (bounded) → returns a natural-language answer with the queries it ran.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    wrong = _busy_run_error(case_dir)
    if wrong:
        return wrong
    gated = _lane_gate_error(case_dir)
    if gated:
        return gated

    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)
    message = str(body.get("message") or "").strip()
    history = body.get("history") or []
    if not message:
        return JSONResponse({"error": "message is required"}, status_code=400)

    from nexus.case.chat import append_chat
    from nexus.langgraph.steer_agent import run_steer_agent

    case_key = case_dir.name
    with _mode1_turn_lock:
        if case_key in _mode1_turn_active:
            return JSONResponse(
                {
                    "error": "a steering turn is already running for this case",
                    "reply": (
                        "A steering turn is already running for this case — wait "
                        "for it to finish before asking again."
                    ),
                    "queries_executed": [], "total_hits": 0, "confidence": "low",
                    "timings_ms": {}, "stages": [],
                },
                status_code=409,
            )
        _mode1_turn_active.add(case_key)

    # Persist the examiner's message BEFORE the turn runs — a slow or failed
    # turn must never make the question vanish from the transcript.
    append_chat(case_dir, "examiner", "steer_question", message[:2000])

    # WP 4j.33: never block the event loop on the LLM turn — run the agent in
    # a worker thread with a hard turn budget (the LLM client itself carries
    # NEXUS_LLM_TIMEOUT; this is the backstop).
    import asyncio

    def _run_turn() -> dict:
        try:
            return run_steer_agent(case_dir, message, history=history)
        finally:
            # Released when the WORK finishes, so a retry cannot overlap an
            # orphaned (timed-out) turn still writing to the case.
            with _mode1_turn_lock:
                _mode1_turn_active.discard(case_key)

    turn_budget = _mode1_turn_budget()
    try:
        result = await asyncio.wait_for(
            asyncio.to_thread(_run_turn),
            timeout=turn_budget,
        )
    except TimeoutError:
        result = {
            "error": f"turn exceeded {turn_budget:.0f}s",
            "reply": (
                f"Steering turn timed out after {turn_budget:.0f}s — the model "
                "or a data provider stalled. Try again or narrow the question."
            ),
            "queries_executed": [], "total_hits": 0, "confidence": "low",
            "timings_ms": {}, "stages": [],
        }
    except Exception:  # noqa: BLE001
        logger.exception("Mode 1 steering turn failed")
        result = {
            "error": "steering turn failed",
            "reply": (
                "The steering turn failed before an answer was produced. "
                "The examiner question remains in the transcript; retry or narrow it."
            ),
            "queries_executed": [], "total_hits": 0, "confidence": "low",
            "timings_ms": {}, "stages": [],
        }

    timings = result.get("timings_ms") or {}
    append_chat(case_dir, "llm", "steer_answer", result.get("reply", "")[:3000], {
        "total_hits": str(result.get("total_hits", 0)),
        "confidence": result.get("confidence", ""),
        "timings": " ".join(f"{k}={round(v / 1000, 1)}s" for k, v in timings.items()),
    }, {
        "queries": result.get("queries_executed", [])[:8],
        "aggregations": result.get("aggregations", [])[:5],
        # Cited rows + drill-down chips persist so the transcript stays
        # bookmarkable/explorable after reload (hits slimmed — Explore owns
        # the full rows).
        "hits": _slim_chat_hits(result.get("hits", [])[:10]),
        "followups": result.get("followups", []),
    })

    return JSONResponse(result)


async def api_chat_stream(request):
    """POST /portal/api/chat/stream — live steer-chat (WP 4d.3).

    Body: {message, mode: "mode1"|"mode1-ask"|"ask"|"mode2", max_iterations?}
    Returns text/event-stream with events:
      status   — {stage: "translating"|"querying", ...}
      iteration — ask-flow step (needles, hits, rationale)
      hits     — {hits: [...]} top hits for the transcript
      done     — {reply, needles, count, backend}
      error    — {error}
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    wrong = _busy_run_error(case_dir)
    if wrong:
        return wrong
    gated = _lane_gate_error(case_dir)
    if gated:
        return gated
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)
    message = str(body.get("message") or "").strip()
    mode = str(body.get("mode") or "mode1").strip()
    history = body.get("history") if isinstance(body.get("history"), list) else []
    if not message:
        return JSONResponse({"error": "Empty message"}, status_code=400)
    if mode not in ("mode1", "mode1-ask", "ask", "mode2"):
        return JSONResponse({"error": f"Unsupported stream mode: {mode}"}, status_code=400)
    # ``max_iterations`` bounds this turn's tool loop. Absent or invalid, the
    # env default applies (NEXUS_CONTEXT_LOOP_ROUNDS).
    try:
        max_rounds = max(1, min(int(body.get("max_iterations") or 0), 30))
    except (TypeError, ValueError):
        max_rounds = 0

    import queue as _queue

    from nexus.case.chat import append_chat

    append_chat(case_dir, "examiner", "ask", message)
    q: _queue.Queue = _queue.Queue()

    def _worker_ask() -> tuple[str, dict[str, Any]]:
        from nexus.langgraph.query_pack import (
            attach_hit_fields,
            load_case_intake,
            n4_query,
            parse_intake_window,
        )
        from nexus.modes.llm_desk import nl_to_needles

        q.put(("status", {"stage": "translating", "detail": "translating question to needles"}))
        try:
            from nexus.langgraph.llm_pipeline import get_model
            model = get_model()
        except Exception:
            model = None
        # Phase 4g: the UI chat path gets the same grounded context as /mode1/ask.
        context = _mode1_ask_context(case_dir, message)
        parsed = nl_to_needles(message, model=model, context=context)
        needles = parsed.get("needles", [])
        # WP 4j.11: prefer the structured query from the entry point
        dsl_query = str(parsed.get("dsl_query") or "").strip()
        query_text = dsl_query or " ".join(needles)
        if not needles and not dsl_query:
            q.put(("done", {"reply": "No needles extracted. Refine the question (name an artifact, tool, or event ID).", "needles": [], "count": 0}))
            return "needles_empty", {}
        window = parse_intake_window(load_case_intake(case_dir))
        q.put(("status", {"stage": "querying", "needles": needles, "query": query_text}))
        result = n4_query(case_dir, query_text, window=window, limit=None)
        if result.get("error"):
            q.put(("error", {"error": result["error"]}))
            return "error", {}
        hits = attach_hit_fields(case_dir, result.get("hits", []))
        rationale = str(parsed.get("rationale") or "").strip()
        query_note = f"Query: {query_text} | " if dsl_query else ""
        reply = (
            f"{query_note}Needles: {', '.join(needles)} | hits: {result.get('count', 0)}"
            + (f" | {result.get('query')}" if result.get("query") else "")
            + (f" | why: {rationale}" if rationale else "")
        )
        q.put(("hits", {
            "hits": _hits_for_transcript(hits),
            "count": result.get("count", 0),
            "offset": result.get("offset", 0),
            "complete": result.get("complete", False),
            "next_offset": result.get("next_offset"),
        }))
        return "query_run", {
            "reply": reply,
            "needles": needles,
            "count": result.get("count", 0),
            "backend": result.get("backend", ""),
            "hits": hits,
            "rationale": rationale,
            "techniques": context.get("techniques", []),
            "families": context.get("families", []),
        }

    def _finalize(action: str, final: dict[str, Any]) -> None:
        if action == "error":
            q.put(("error", final))
            q.put((None, None))
            return
        hits = final.get("hits", [])
        reply = final.get("reply", "")
        if action == "steer_answer":
            # WP 10.53: keep the tool chain + partial state in the transcript,
            # so a budget stop is visible and revisitable after reload.
            timings = final.get("timings_ms") or {}
            append_chat(case_dir, "llm", "steer_answer", reply[:16000], {
                "total_hits": str(final.get("total_hits", 0)),
                "confidence": str(final.get("confidence", "")),
                "partial": str(bool(final.get("partial"))),
                "timings": " ".join(
                    f"{k}={round(float(v) / 1000, 1)}s"
                    for k, v in timings.items()
                    if isinstance(v, (int, float))
                ),
            }, {
                "queries": final.get("queries_executed", [])[:8],
                "tool_calls": _slim_tool_calls(final.get("tool_calls") or []),
                "aggregations": final.get("aggregations", [])[:5],
                "hits": _hits_for_transcript(hits[:10]),
                "followups": final.get("followups", []),
                "partial": bool(final.get("partial")),
                "skills_consulted": final.get("skills_consulted", []),
            })
            q.put(("done", {
                "reply": reply,
                "queries_executed": final.get("queries_executed", []),
                "tool_calls": _slim_tool_calls(final.get("tool_calls") or []),
                "total_hits": final.get("total_hits", 0),
                "partial": bool(final.get("partial")),
                "partial_reason": str(final.get("partial_reason") or ""),
                "timings_ms": final.get("timings_ms", {}),
                "hits": _hits_for_transcript(hits),
                "followups": final.get("followups", []),
                "skills_consulted": final.get("skills_consulted", []),
            }))
            q.put((None, None))
            return
        append_chat(case_dir, "llm", action, reply, {
            "needles": ",".join(final.get("needles", [])[:12]),
            "hits": str(final.get("count", len(hits))),
            "rationale": str(final.get("rationale") or "")[:400],
            "techniques": ",".join(final.get("techniques", [])[:8]),
        }, data={"hits": _hits_for_transcript(hits)})
        q.put(("done", {
            "reply": reply,
            "needles": final.get("needles", []),
            "count": final.get("count", 0) or len(hits),
            "backend": final.get("backend", ""),
            "hits": _hits_for_transcript(hits),
            "rationale": final.get("rationale", ""),
            "techniques": final.get("techniques", []),
            "families": final.get("families", []),
        }))
        q.put((None, None))

    async def _run():
        try:
            if mode in ("mode1-ask", "ask"):
                action, final = await asyncio.to_thread(_worker_ask)
                if action != "error":
                    final["backend"] = final.get("backend", "")
                _finalize(action, final)
            else:
                # WP 10.53/10.54: the model-driven bounded tool loop. The
                # same one-turn-per-case guard as /mode1/chat applies here;
                # tool events stream through the queue and the final result
                # is still a normal chat answer (partial on budget).
                case_key = case_dir.name
                with _mode1_turn_lock:
                    if case_key in _mode1_turn_active:
                        q.put(("error", {
                            "error": "a steering turn is already running "
                                     "for this case",
                        }))
                        q.put((None, None))
                        return
                    _mode1_turn_active.add(case_key)

                def _guided_worker():
                    try:
                        from nexus.langgraph.steer_agent import run_steer_agent

                        return run_steer_agent(
                            case_dir, message, history=history,
                            max_turns=max_rounds,
                            on_event=lambda event: q.put(
                                (str(event.get("event") or "context"), event)),
                        )
                    finally:
                        with _mode1_turn_lock:
                            _mode1_turn_active.discard(case_key)

                try:
                    result = await asyncio.wait_for(
                        asyncio.to_thread(_guided_worker),
                        timeout=_mode1_turn_budget(),
                    )
                except TimeoutError:
                    q.put(("error", {
                        "error": f"turn exceeded {_mode1_turn_budget():.0f}s",
                    }))
                    q.put((None, None))
                    return
                if result.get("error"):
                    q.put(("error", {"error": result["error"]}))
                    q.put((None, None))
                else:
                    hits = result.get("hits", [])
                    q.put(("hits", {"hits": _hits_for_transcript(hits)}))
                    _finalize("steer_answer", result)
        except Exception as exc:
            q.put(("error", {"error": str(exc)}))
            q.put((None, None))

    async def _stream():
        task = asyncio.create_task(_run())
        while True:
            try:
                kind, payload = await asyncio.to_thread(q.get, timeout=30)
            except _queue.Empty:
                yield "event: ping\ndata: {}\n\n"
                continue
            if kind is None:
                break
            yield f"event: {kind}\ndata: {json.dumps(payload, default=str)}\n\n"
        with contextlib.suppress(Exception):
            await task

    return StreamingResponse(_stream(), media_type="text/event-stream")


_MODE1_SUGGEST_TTL = 120.0


_mode1_suggest_cache: dict[str, tuple[float, dict]] = {}


_mode1_suggest_lock = threading.Lock()


def _mode1_chat_entries(case_dir: Path) -> list[dict]:
    """Read chat.jsonl (append-only transcript) — best-effort, never raises.

    Delegates to the shared loader so pre-rename action ids are normalized to
    the canonical ones for every dashboard consumer.
    """
    from nexus.case.chat import load_chat

    return load_chat(case_dir, limit=0)


def _mode1_suggest_context(case_dir: Path) -> dict[str, Any]:
    """Small, cheap case context for question suggestions (no needle scan)."""
    ctx: dict[str, Any] = {
        "families": [], "hosts": [], "users": [], "processes": [], "last_question": "",
    }
    try:
        from nexus.tools.evidence_index import do_index_mappings

        mappings = do_index_mappings(case_id=Path(case_dir).name)
        ctx["families"] = [str(f) for f in (mappings.get("families") or [])][:12]
    except Exception:  # noqa: BLE001 — suggestions are best-effort
        pass
    try:
        inv = json.loads(
            (Path(case_dir) / "analysis" / "entity_inventory.json").read_text(
                encoding="utf-8"
            )
        )
        for key, kind in (("hosts", "host"), ("users", "user"), ("processes", "process")):
            ctx[key] = [str(item.get("value")) for item in (inv.get(kind) or [])[:5]
                        if isinstance(item, dict) and item.get("value")]
    except Exception:  # noqa: BLE001
        pass
    for entry in reversed(_mode1_chat_entries(case_dir)):
        if entry.get("role") == "examiner" and entry.get("text"):
            ctx["last_question"] = str(entry["text"])[:200]
            break
    try:
        from nexus.knowledge.itm_needles import itm_packs_for

        ctx["itm_sections"] = [
            f"{p.get('itm')} {p.get('name')}".strip()
            for p in itm_packs_for(set(ctx.get("families") or []), limit=4)
        ]
    except Exception:  # noqa: BLE001 — suggestions are best-effort
        pass
    return ctx


def _mode1_deterministic_suggestions(ctx: dict[str, Any]) -> list[dict[str, str]]:
    """Question ideas from what the case actually holds (never guesswork)."""
    out: list[dict[str, str]] = []

    def add(text: str) -> None:
        text = text.strip()
        if text and all(text.lower() != s["text"].lower() for s in out):
            out.append({"text": text, "source": "case"})

    if ctx.get("hosts"):
        add(f"What else happened on host {ctx['hosts'][0]}?")
    if ctx.get("users"):
        add(f"What did user {ctx['users'][0]} do in this case?")
    if ctx.get("processes"):
        add(f"Trace {ctx['processes'][0]} across the case")
    if ctx.get("families"):
        add(f"What are the top detections in {ctx['families'][0]} evidence?")
    if ctx.get("itm_sections"):
        add(
            "Check insider preparation evidence: "
            f"{ctx['itm_sections'][0]} - any rows?"
        )
    add("List all hosts seen in this case")
    add("List all users seen in this case")
    add("Show the highest-severity detections")
    return out[:6]


def _validate_mode1_suggestions(
    raw: Any, ctx: dict[str, Any], last_q: str = ""
) -> list[dict[str, str]]:
    """Keep only grounded, sane questions (LLM output is untrusted input)."""
    out: list[dict[str, str]] = []
    tokens = {
        str(t).lower()
        for key in ("hosts", "users", "processes", "families")
        for t in (ctx.get(key) or [])
        if str(t).strip()
    }
    generic = re.compile(
        r"\b(list|show|which|what|who|count|trace|summari[sz]e|find|seen|involved|happened)\b",
        re.IGNORECASE,
    )
    for item in raw if isinstance(raw, list) else []:
        text = str(item.get("text") if isinstance(item, dict) else item or "").strip().strip("-•*")
        if not text or len(text) > 140:
            continue
        if last_q and text.lower() == last_q.lower():
            continue
        if any(text.lower() == s["text"].lower() for s in out):
            continue
        low = text.lower()
        if not (any(tok in low for tok in tokens) or generic.search(text)):
            continue
        out.append({"text": text, "source": "llm"})
        if len(out) >= 6:
            break
    return out


async def api_mode1_suggestions(request):
    """POST /portal/api/mode1/suggestions — examiner question ideas for the chat.

    The LLM proposes questions grounded in the case's families/entities; every
    suggestion is validated and the deterministic set fills any gap (or the
    whole panel when no model is configured). Cached per case for 120 s.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)

    key = case_dir.name
    now = time.time()
    with _mode1_suggest_lock:
        hit = _mode1_suggest_cache.get(key)
        if hit and (now - hit[0]) < _MODE1_SUGGEST_TTL:
            payload = dict(hit[1])
            payload["cached"] = True
            return JSONResponse(payload)

    ctx = await asyncio.to_thread(_mode1_suggest_context, case_dir)
    fallback = _mode1_deterministic_suggestions(ctx)
    suggestions: list[dict[str, str]] = []
    generated_by = "deterministic"
    try:
        from nexus.langgraph.llm_pipeline import get_model

        model = get_model()
        prompt = (
            "You help a DFIR examiner interrogate a case index.\n"
            f"Evidence families present: {', '.join(ctx['families']) or 'none'}.\n"
            f"Top hosts: {', '.join(ctx['hosts']) or 'none'}. "
            f"Top users: {', '.join(ctx['users']) or 'none'}. "
            f"Top processes: {', '.join(ctx['processes']) or 'none'}.\n"
            f"Insider Threat Matrix sections relevant to these families: "
            f"{', '.join(ctx.get('itm_sections') or ['none'])}\n"
            f"Last examiner question: {ctx['last_question'] or 'none'}\n\n"
            "Propose 4 to 6 SHORT investigation questions (max 120 chars each) that "
            "the examiner could ask this case next. Use only entities from the lists "
            "above; prefer pivots (drill into a host/user/process, list hosts or users, "
            "highest-severity detections, activity around a family, and an "
            "insider-preparation check when ITM sections are listed). "
            'Reply ONLY with JSON: {"questions": ["...", "..."]}'
        )

        def _ask() -> str:
            response = model.invoke([{"role": "user", "content": prompt}])
            return str(getattr(response, "content", response))

        raw_text = await asyncio.wait_for(asyncio.to_thread(_ask), timeout=45.0)
        match = re.search(r"\{.*\}", raw_text, re.DOTALL)
        parsed = json.loads(match.group(0)) if match else {}
        candidates = parsed.get("questions") if isinstance(parsed, dict) else parsed
        suggestions = _validate_mode1_suggestions(
            candidates, ctx, str(ctx["last_question"])
        )
        if len(suggestions) >= 3:
            generated_by = "llm"
            for extra in fallback:  # top up coverage without duplicates
                if len(suggestions) >= 6:
                    break
                if all(extra["text"].lower() != s["text"].lower() for s in suggestions):
                    suggestions.append(extra)
        else:
            suggestions = []
    except Exception:  # noqa: BLE001 — deterministic panel is the fallback
        suggestions = []

    if not suggestions:
        suggestions = fallback
    payload = {"suggestions": suggestions, "generated_by": generated_by, "cached": False}
    with _mode1_suggest_lock:
        _mode1_suggest_cache[key] = (now, payload)
    return JSONResponse(payload)


async def api_mode1_save_answer(request):
    """POST /portal/api/mode1/save-answer — bookmark an LLM answer for the report.

    Body: {entry_ts, note?}. Bookmarks the answer's cited rows to the Workbench,
    appends an ``answer_saved`` transcript entry, and records the answer in
    ``analysis/mode1_saved_answers.json`` (the report's Saved-answers section;
    legacy ``mode2_saved_answers.json`` is still read).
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
    entry_ts = str(body.get("entry_ts") or "").strip()
    if not entry_ts:
        return JSONResponse({"error": "entry_ts is required"}, status_code=400)

    entries = _mode1_chat_entries(case_dir)
    target = next(
        (e for e in entries if str(e.get("ts") or "") == entry_ts and e.get("role") == "llm"),
        None,
    )
    if target is None:
        return JSONResponse({"error": "chat entry not found"}, status_code=404)
    question = ""
    for entry in entries:
        if str(entry.get("ts") or "") == entry_ts:
            break
        if entry.get("role") == "examiner" and entry.get("text"):
            question = str(entry["text"])[:500]

    data = target.get("data") or {}
    hits = [h for h in (data.get("hits") or []) if isinstance(h, dict)][:20]
    note = str(body.get("note") or "").strip()[:200]
    added = skipped = total = 0
    if hits:
        from nexus.case.workbench import add_bookmarks

        bm = add_bookmarks(
            case_dir, hits,
            note=note or f"Mode 1 answer: {question[:120]}"[:300],
        )
        added = int(bm.get("added") or 0)
        skipped = int(bm.get("skipped") or 0)
        total = int(bm.get("total") or 0)

    from datetime import UTC, datetime

    from nexus.case.saved_answers import append_saved_answer

    existing = append_saved_answer(case_dir, {
        "ts": entry_ts,
        "saved_at": datetime.now(UTC).isoformat(),
        "question": question,
        "reply": str(target.get("text") or "")[:2000],
        "queries": [q for q in (data.get("queries") or []) if isinstance(q, dict)][:8],
        "cited_rows": len(hits),
    })

    from nexus.case.chat import append_chat

    append_chat(
        case_dir, "system", "answer_saved",
        f"Mode 1 answer saved for the report ({len(hits)} cited row(s) bookmarked)",
        {"entry_ts": entry_ts},
    )
    return JSONResponse({
        "saved": True,
        "entry_ts": entry_ts,
        "bookmarked": added,
        "existed": skipped,
        "total": total,
        "saved_answers": len(existing),
    })


async def api_mode1_iterate(request):
    """POST /portal/api/mode1/iterate - Mode 1 iterative loop (logged).

    Body: {question, max_iterations? (default 2, hard cap 8), limit?}
    Every iteration is logged to chat.jsonl. Returns the iteration log;
    the examiner reviews proposals - nothing is auto-staged.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    body = await request.json()
    question = str(body.get("question") or "").strip()
    if not question:
        return JSONResponse({"error": "Missing question"}, status_code=400)
    try:
        max_iterations = max(1, min(int(body.get("max_iterations") or 2), 8))
    except (TypeError, ValueError):
        return JSONResponse({"error": "max_iterations must be an integer"}, status_code=400)
    try:
        limit = max(1, int(body.get("limit") or 80))
    except (TypeError, ValueError):
        return JSONResponse({"error": "limit must be an integer"}, status_code=400)

    from nexus.case.chat import append_chat
    from nexus.langgraph.llm_pipeline import get_model
    from nexus.modes.llm_guided import run_iterative_loop

    try:
        model = get_model()
    except Exception:
        model = None

    case_key = case_dir.name
    with _mode1_turn_lock:
        if case_key in _mode1_turn_active:
            return JSONResponse(
                {"error": "a Mode 1 turn is already running for this case"},
                status_code=409,
            )
        _mode1_turn_active.add(case_key)

    def _run_iterative() -> dict:
        try:
            return run_iterative_loop(
                case_dir, question,
                model=model, max_iterations=max_iterations, limit=limit,
            )
        finally:
            # Release when the WORK finishes — a timed-out handler must not
            # unlock while the orphaned thread is still running.
            with _mode1_turn_lock:
                _mode1_turn_active.discard(case_key)

    append_chat(case_dir, "examiner", "mode1_start", question, {"max_iterations": max_iterations})
    turn_budget = _mode1_turn_budget()
    try:
        result = await asyncio.wait_for(
            asyncio.to_thread(_run_iterative),
            timeout=turn_budget,
        )
    except TimeoutError:
        message = f"iterative loop timed out after {turn_budget:.0f}s"
        append_chat(case_dir, "llm", "mode1_error", message)
        return JSONResponse({"error": message}, status_code=504)
    except Exception:  # noqa: BLE001
        logger.exception("Mode 1 iterative loop failed")
        message = "iterative loop failed"
        append_chat(case_dir, "llm", "mode1_error", message)
        return JSONResponse({"error": message}, status_code=500)
    if result.get("error"):
        append_chat(case_dir, "llm", "mode1_error", result["error"])
        return JSONResponse({"error": result["error"]}, status_code=400)
    # Per-iteration transcript entries are written by run_iterative_loop itself
    # (single writer) — only the summary is added here.
    append_chat(case_dir, "llm", "mode1_done", f"Iterative loop complete: {result.get('total_hits', 0)} total hits.", {
        "iterations": len(result.get("iterations", [])),
        "capped": result.get("capped", False),
    })
    return JSONResponse(result)


async def api_mode1_corroborate(request):
    """POST /portal/api/mode1/corroborate — FD-006/007 check on a finding.

    Body: {finding_id} or a full {finding} dict.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    body = await request.json()
    from nexus.modes.llm_guided import corroboration_check

    finding = body.get("finding")
    if not finding and body.get("finding_id"):
        fid = str(body.get("finding_id"))
        findings_path = case_dir / "findings.json"
        if findings_path.is_file():
            try:
                all_f = json.loads(findings_path.read_text(encoding="utf-8"))
                finding = next((f for f in all_f if f.get("id") == fid), None)
            except (OSError, ValueError):
                finding = None
    if not finding:
        return JSONResponse({"error": "Finding not found"}, status_code=404)
    return JSONResponse(corroboration_check(finding))


async def api_mode1_propose_draft(request):
    """POST /portal/api/mode1/propose-draft - LLM drafts a finding from hits.

    Body: {title, hits: [...]} or {title, query} (hits from the query).
    The draft stages as DRAFT (examiner_selected=False); HMAC approval
    stays with the examiner.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    body = await request.json()
    title = str(body.get("title") or "").strip()
    if not title:
        return JSONResponse({"error": "Missing title"}, status_code=400)

    from nexus.case.chat import append_chat
    from nexus.langgraph.llm_pipeline import get_model
    from nexus.langgraph.query_pack import n4_query
    from nexus.modes.llm_guided import propose_draft_finding

    # WP 4j.33: sync ES query + LLM scribe must not block the event loop.
    def _draft() -> dict:
        hits = body.get("hits")
        if not hits and body.get("query") is not None:
            hits = n4_query(case_dir, str(body.get("query")), limit=None).get("hits", [])
        if not hits:
            return {"error": "No hits to draft from", "http": 400}
        try:
            model = get_model()
        except Exception:
            model = None
        outcome = propose_draft_finding(case_dir, hits, title, model=model)
        if outcome.get("error"):
            return {"error": outcome["error"], "http": 400}
        draft = outcome["draft"]
        from nexus.modes.llm_desk import save_draft_finding

        saved = save_draft_finding(case_dir, draft)
        if saved.get("status") == "STAGED":
            append_chat(case_dir, "llm", "mode1_draft", f"Proposed DRAFT '{title}' from {len(hits)} hits (examiner approval required)", {
                "finding_id": saved.get("finding_id", ""),
                "confidence": draft.get("confidence", ""),
            })
            resp: dict = {
                "finding_id": saved.get("finding_id"),
                "status": "DRAFT",
                "corroboration": outcome.get("corroboration", {}),
            }
            if saved.get("confidence_adjusted"):
                resp["confidence_adjusted"] = saved["confidence_adjusted"]
            return resp
        detail: list = list(saved.get("errors") or [])
        if saved.get("error"):
            detail.append(str(saved["error"]))
        if not detail:
            detail = [str(saved.get("status", "failed"))]
        return {"error": detail, "http": 400}

    result = await asyncio.to_thread(_draft)
    if result.get("error"):
        return JSONResponse({"error": result["error"]}, status_code=int(result.get("http") or 400))
    return JSONResponse(result)


async def api_rag_status(request):
    """GET /portal/api/rag/status — RAG preflight: embedder + Chroma + test query.

    WP 3.13: Exposes RAG readiness to the UI and API clients. The
    orchestrator and any RAG-dependent workflow should check this before
    starting. Returns {ready, embedding_model, document_count, ...}.
    """
    from nexus.tools.rag_preflight import rag_preflight

    try:
        result = rag_preflight()
        return JSONResponse(result)
    except Exception as exc:
        return JSONResponse(
            {"ready": False, "error": str(exc), "errors": [str(exc)]},
            status_code=500,
        )


async def api_mode2_plan(request):
    """POST /portal/api/mode2/plan - RETIRED legacy Mode 2 plan shim (410)."""
    return JSONResponse(
        {"error": "Retired: the legacy Mode 2 plan shim is gone; use /portal/api/mode2/run/plan and /portal/api/mode2/run"},
        status_code=410,
    )




async def api_mode2_execute(request):
    """POST /portal/api/mode2/execute - RETIRED legacy Mode 2 execute shim (410)."""
    return JSONResponse(
        {"error": "Retired: the legacy Mode 2 execute shim is gone; use /portal/api/mode2/run and /portal/api/mode2/run/stage"},
        status_code=410,
    )




async def api_mode2_draft_finding(request):
    """POST /portal/api/mode2/draft-finding - RETIRED legacy Phase-3 shim (410)."""
    return JSONResponse(
        {"error": "Retired: use /portal/api/mode1/propose-draft or the Mode 2 Agent Run staging flow"},
        status_code=410,
    )




def _parse_iso_ts(value: object):
    """Parse an ISO timestamp to an aware datetime; None when unparseable."""
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def _latest_pipeline_run_id(case_dir: Path | None) -> str:
    """Newest pipeline run for a case (prefers a still-running one).

    Used when the UI re-attaches after a reload: the run id lives in React
    state client-side, but the server still knows the active/last run.
    """
    if case_dir is None:
        return ""
    runs_dir = Path(case_dir) / "analysis" / "pipeline_runs"
    if not runs_dir.is_dir():
        return ""
    newest = ""
    newest_mtime = -1.0
    running = ""
    for path in runs_dir.glob("*.json"):
        if path.name.endswith(".progress.jsonl"):
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        rid = str(data.get("run_id") or path.stem)
        if str(data.get("status") or "") == "running" and not running:
            running = rid
        try:
            mtime = path.stat().st_mtime
        except OSError:
            continue
        if mtime > newest_mtime:
            newest_mtime = mtime
            newest = rid
    return running or newest


_pipeline_runs: dict[str, dict[str, Any]] = {}


_pipeline_threads: dict[str, threading.Thread] = {}


async def api_pipeline_run(request):
    """POST /portal/api/pipeline/run — trigger the N2 processing lane.

    Body: {mode: "tools"|"interpret"|"coverage"|"design", case_id?,
           question?, window?, host?, notes?}
    Runs the pipeline asynchronously and returns a run_id.
    The pipeline runs in a background thread; status is polled via
    GET /portal/api/pipeline/status.

    Examiner intake (question / incident window) flows into the pipeline's
    ``case_context`` — without it the N1 gate degrades coverage/design to
    TOOL-RUN only and the LLM interpret node never runs. When the request
    carries no intake, the case's own description is used as the question.
    """
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)

    pipeline_mode = str(body.get("mode") or "tools").strip().lower()
    if pipeline_mode not in ("tools", "interpret", "coverage", "design"):
        return JSONResponse({"error": f"Invalid mode: {pipeline_mode}"}, status_code=400)

    case_id = str(body.get("case_id") or "").strip() or _active_case_id()
    if not case_id:
        return JSONResponse({"error": "No active case"}, status_code=404)
    from nexus.discipline import validate_case_id

    if validate_case_id(case_id):
        return JSONResponse({"error": "invalid case id"}, status_code=400)

    from nexus.config import settings
    case_dir = settings.cases_root / case_id
    if not case_dir.is_dir():
        return JSONResponse({"error": "Case not found"}, status_code=404)
    sealed = _sealed_case_error(case_id)
    if sealed:
        return sealed
    # The tools lane itself must always run - it is what clears the gate.
    if pipeline_mode != "tools":
        gated = _lane_gate_error(case_dir)
        if gated:
            return gated
    # A pipeline run reprocesses/reindexes evidence; directions built from the
    # previous briefing are stale once it starts.
    _invalidate_briefing_directions(case_dir)

    # ES is mandatory for the LLM stages (coverage/design); the lane alone can
    # still produce CSVs. WO-1C item 1 removed the per-case mode whitelist - any
    # pipeline mode may run on any case, and `investigation_mode` is only the
    # UI default pick. What remains is the one-analysis-run-at-a-time check.
    import yaml

    case_yaml = case_dir / "CASE.yaml"
    requires_es = pipeline_mode in ("coverage", "design")
    if requires_es:
        from nexus.langgraph.case_index import es_available

        if not (os.environ.get("NEXUS_ES_URL") or "").strip():
            return JSONResponse({
                "error": (
                    f"pipeline mode {pipeline_mode!r} requires Elasticsearch — set "
                    "NEXUS_ES_URL so parsed evidence lands in the N3 index the LLM queries."
                )
            }, status_code=409)
        if not es_available():
            return JSONResponse({
                "error": (
                    f"pipeline mode {pipeline_mode!r} requires Elasticsearch — "
                    "NEXUS_ES_URL is set but the cluster is unreachable. Start ES and retry."
                )
            }, status_code=409)

    # Resolve the case's registered evidence so the N2 lane has data to parse.
    # Without this the pipeline would run against an empty evidence list.
    evidence_paths: list[str] = []
    from nexus.case import CaseManager
    mgr = CaseManager(settings.cases_root / "cases.db")
    try:
        for rec in mgr.list_evidence(case_id):
            fp = (rec.file_path or "").strip()
            if fp and Path(fp).exists():
                evidence_paths.append(fp)
    finally:
        mgr.close()
    if not evidence_paths:
        return JSONResponse({
            "error": "No registered evidence for this case — register evidence first (wizard step 2)"
        }, status_code=400)
    # Interpret reads a finished tools run. With none, the run would call the model over an
    # empty case and report nothing: it is refused here, before any run record exists.
    if pipeline_mode == "interpret":
        from nexus.langgraph.pipeline_runs import has_completed_tools_run

        if not has_completed_tools_run(case_dir):
            return JSONResponse(
                {"error": "No completed tools run in this case to interpret. Run the evidence "
                           "lane first (Evidence page), then start Mode 1."},
                status_code=409,
            )

    # ── Examiner intake → pipeline case_context (N1 gate) ──
    # Coverage/design only reach the LLM interpret node when a real question
    # or incident window is present (llm_pipeline._route_after_tool_lane).
    case_context: dict[str, str] = {}
    for key in ("question", "window", "host", "notes", "hypothesis", "subjects"):
        value = str(body.get(key) or "").strip()
        if value:
            case_context[key] = value
    meta: dict = {}
    if case_yaml.is_file():
        try:
            loaded = yaml.safe_load(case_yaml.read_text(encoding="utf-8")) or {}
            if isinstance(loaded, dict):
                meta = loaded
        except Exception:
            meta = {}
    if "question" not in case_context:
        # Fall back to the case's own narrative so existing cases get the
        # LLM interpretation instead of a silent TOOL-RUN-only degrade.
        description = str(meta.get("description") or "").strip()
        if description:
            case_context["question"] = f"{description} — triage this case"
    if str(meta.get("name") or "").strip():
        case_context.setdefault("name", str(meta["name"]).strip())
    if str(meta.get("created_by") or "").strip():
        case_context.setdefault("examiner", str(meta["created_by"]).strip())

    # ── Mode 1 interpret options (operator decides BEFORE the run) ──
    # interpret_rounds: how many interpretation rounds the loop runs (1–5,
    # default 3). context_window: the model's max context window — the budget
    # allocator packs window × fill (NEXUS_CONTEXT_FILL_RATIO, default 0.7).
    try:
        rounds = int(body.get("interpret_rounds") or 0)
    except (TypeError, ValueError):
        rounds = 0
    if not rounds:
        try:
            rounds = int(os.environ.get("NEXUS_INTERPRET_ROUNDS") or 3)
        except ValueError:
            rounds = 3
    rounds = max(1, min(rounds, 5))
    try:
        window = int(body.get("context_window") or 0)
    except (TypeError, ValueError):
        window = 0
    from nexus.langgraph.prompt_budget import context_window as _ctx_window

    if not window:
        window = _ctx_window()
    window = max(8_000, window)
    case_context["interpret_rounds"] = str(rounds)
    case_context["context_window"] = str(window)
    run_options = {"interpret_rounds": rounds, "context_window": window}
    # NOTE: deliberately NOT written to os.environ — the allocator reads the
    # per-case options file (prompt_budget.case_window), so two cases with
    # different windows can never race over a process-wide value.
    with contextlib.suppress(OSError):
        from nexus.case.run_options import save_run_options

        save_run_options(case_dir, run_options)

    import threading
    import uuid

    # WO-1C item 2: an analysis run has an id like Modes 2 and 3, so the run
    # record, the family ledger and the lineage all say which run did the
    # work — and so the busy guard can see a Mode 1 run in progress. Tools
    # /lane runs keep their own (non-analysis) id.
    if pipeline_mode in _ANALYSIS_PIPELINE_MODES:
        run_id = (
            "M1-"
            + datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
            + f"-{uuid.uuid4().hex[:6]}"
        )
    else:
        run_id = str(uuid.uuid4())[:8]

    # WO-1C item 3: the context policy is decided BEFORE the run and recorded
    # on it. `independent` (default) sees evidence/leads/digest only;
    # `informed` passes prior reports and draft summaries as labelled examiner
    # context — never as evidence.
    context_policy = str(body.get("context") or "").strip().lower()
    if context_policy not in ("independent", "informed"):
        context_policy = str(
            os.environ.get("NEXUS_CONTEXT_POLICY") or "independent"
        ).strip().lower()
    if context_policy not in ("independent", "informed"):
        context_policy = "independent"

    # WO-1C item 2 / D48: record the model this run actually calls. A run that
    # has not built a model yet records ``none`` — that is "no model ran",
    # not "an unnamed model ran", and it is never read as a model having run.
    from nexus.langgraph.pipeline_runs import configured_model

    run_model: dict[str, str] = {}
    with contextlib.suppress(Exception):
        run_model = dict(configured_model() or {})
    if not run_model:
        run_model = {"provider": "none", "model": "none"}

    # Store run state (memory cache + write-through to the case dir)
    _pipeline_runs[run_id] = {
        "run_id": run_id,
        "case_id": case_id,
        "mode": pipeline_mode,
        "status": "running",
        "started_at": datetime.now(UTC).isoformat(),
        "completed_at": "",
        "error": "",
        "stages": [],
        "intake": bool(case_context.get("question") or case_context.get("window")),
        "options": run_options,
        "context_policy": context_policy,
        "model": run_model,
    }
    _persist_pipeline_run(case_dir, _pipeline_runs[run_id])
    # Fresh stage feed for this run (a re-run must not replay old stages)
    with contextlib.suppress(OSError):
        _pipeline_run_status_path(case_dir, run_id).with_suffix(
            ".progress.jsonl"
        ).unlink(missing_ok=True)
    _transition_case_status(
        case_id,
        "processing",
        allowed_from={"created", "open", "intake", "active", "in_progress"},
    )

    def _run_in_thread():
        import asyncio

        record = _pipeline_runs[run_id]
        try:
            from nexus.langgraph.llm_pipeline import run_pipeline

            progress_path = _pipeline_run_status_path(case_dir, run_id).with_suffix(
                ".progress.jsonl"
            )
            result = asyncio.run(run_pipeline(
                evidence_path=evidence_paths[0],
                mode=pipeline_mode,
                case_id=case_id,
                evidence_paths=evidence_paths,
                case_context=case_context,
                progress_path=str(progress_path),
                # WO-1C item 3: the context policy decided before the run.
                context_policy=context_policy,
            ))
            # A node that failed (e.g. no completed tools run to interpret) ends the run as
            # failed with its reason, never as complete.
            node_error = str(result.get("error") or "").strip() if isinstance(result, dict) else ""
            if node_error:
                raise RuntimeError(node_error[:400])
            # The case moves first and the terminal status is published last: a poller that
            # reads "complete" must find the case already active. Publishing first left a
            # window in which "complete" was visible while the case still said "processing"
            # (seen under load in tests/test_flow_e2e.py, 2026-10-14).
            _transition_case_status(case_id, "active", allowed_from={"processing"})
            record["completed_at"] = datetime.now(UTC).isoformat()
            record["status"] = "complete"
        except Exception as exc:
            _transition_case_status(case_id, "intake", allowed_from={"processing"})
            record["error"] = str(exc)
            record["completed_at"] = datetime.now(UTC).isoformat()
            record["status"] = "error"
        finally:
            # D48: the record was written at run creation, before this process
            # had built any model, so it still says "none". Refresh it now that
            # run_pipeline has constructed and called the model, otherwise a
            # completed LLM run names no model while a deterministic run does
            # say "none" — the two become indistinguishable in the record.
            with contextlib.suppress(Exception):
                from nexus.langgraph.pipeline_runs import configured_model

                built = dict(configured_model() or {})
                if built.get("model") not in ("", "none"):
                    record["model"] = built
            _persist_pipeline_run(case_dir, record)
            _invalidate_briefing(_case_key(case_dir))
            if pipeline_mode == "tools" and record.get("status") == "complete":
                _warm_briefing_async(case_dir)

    thread = threading.Thread(target=_run_in_thread, daemon=True)
    _pipeline_threads[run_id] = thread
    thread.start()

    return JSONResponse({
        "run_id": run_id,
        "case_id": case_id,
        "mode": pipeline_mode,
        "status": "running",
        "options": run_options,
        "context_policy": context_policy,
        "model": run_model,
    })


async def api_pipeline_status(request):
    """GET /portal/api/pipeline/status?run_id=ID — poll pipeline run status.

    Memory cache first; falls back to the write-through record under
    ``<case>/analysis/pipeline_runs/<run_id>.json`` so a reload or server
    restart keeps the examiner's run state. Without ``run_id`` the newest
    (or still-running) record for the case is used — that is how the UI
    re-attaches to an in-flight run after a page reload.
    """
    run_id = (request.query_params.get("run_id") or "").strip()
    if run_id and _validate_pipeline_run_id(run_id):
        return JSONResponse({"error": "invalid run_id"}, status_code=400)
    case_dir = _get_case_dir(request)
    if not run_id:
        run_id = _latest_pipeline_run_id(case_dir)
    if not run_id:
        # A case with no pipeline run yet is a normal empty state, not an
        # error: the UI probes the latest run on load (Evidence, CaseSetup)
        # and a 404 surfaced as a console/network error on every fresh case.
        # An explicit unknown run_id still returns 404 below.
        if case_dir is None:
            return JSONResponse({"error": "run_id not found"}, status_code=404)
        return JSONResponse({
            "run_id": "",
            "case_id": case_dir.name,
            "mode": "",
            "status": "idle",
            "started_at": "",
            "completed_at": "",
            "error": "",
            "stages": [],
        })
    if _validate_pipeline_run_id(run_id):
        return JSONResponse({"error": "invalid run_id"}, status_code=400)

    record = _pipeline_runs.get(run_id)

    if record is None:
        candidates: list[Path] = []
        if case_dir is not None:
            candidates.append(_pipeline_run_status_path(case_dir, run_id))
        else:
            from nexus.config import settings

            root = settings.cases_root
            if root.is_dir():
                for child in root.iterdir():
                    if not child.is_dir():
                        continue
                    candidate = _pipeline_run_status_path(child, run_id)
                    if candidate.is_file():
                        candidates.append(candidate)
        for candidate in candidates:
            if not candidate.is_file():
                continue
            try:
                loaded = json.loads(candidate.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(loaded, dict):
                record = loaded
                if case_dir is None:
                    case_dir = candidate.parent.parent.parent
                break

    if record is None:
        return JSONResponse({"error": "run_id not found"}, status_code=404)

    # Reconcile a stale "running" record against the pipeline's own manifest
    # (server restart mid-run: the thread is gone, the run dir is not).
    # Guard: only a manifest created at/after THIS record's start time may
    # speak for it — a previous run for the same mode must never mark a
    # live run complete (the "status lies complete" bug).
    worker = _pipeline_threads.get(run_id)
    owned_by_live_thread = bool(worker and worker.is_alive())
    # A live worker publishes its own terminal status after the case transition. Reading the
    # manifest instead reported "complete" while the worker was still closing the run and the
    # case still said "processing" (seen under load, tests/test_flow_e2e.py, 2026-10-14).
    if record.get("status") == "running" and case_dir is not None and not owned_by_live_thread:
        try:
            from nexus.langgraph.pipeline_runs import resolve_run

            run = resolve_run(case_dir, str(record.get("mode") or "tools"))
            manifest = json.loads((run.path / "manifest.json").read_text(encoding="utf-8"))
            manifest_started = _parse_iso_ts(manifest.get("created_at"))
            record_started = _parse_iso_ts(record.get("started_at"))
            stale_manifest = bool(
                manifest_started and record_started and manifest_started < record_started
            )
            if not stale_manifest:
                manifest_status = str(manifest.get("status") or "")
                if manifest_status == "completed":
                    record["status"] = "complete"
                    record["completed_at"] = str(manifest.get("completed_at") or "")
                elif manifest_status == "failed":
                    record["status"] = "error"
                    record["error"] = str(manifest.get("error") or "pipeline failed")
                    record["completed_at"] = str(manifest.get("completed_at") or "")
        except Exception:  # noqa: BLE001 — reconciliation is best-effort
            pass

    # WP 4j.13: live pipeline stage feed — every graph node announces
    # running/done/error to analysis/pipeline_runs/<run_id>.progress.jsonl.
    if case_dir is not None:
        try:
            stage_path = _pipeline_run_status_path(case_dir, run_id).with_suffix(".progress.jsonl")
        except ValueError:
            stage_path = None
        if stage_path is not None and stage_path.is_file():
            try:
                entries: list[dict[str, Any]] = []
                for line in stage_path.read_text(encoding="utf-8").splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(entry, dict):
                        entries.append(entry)
                seen = int(record.get("_stages_loaded") or 0)
                if len(entries) > seen:
                    record["stages"] = (record.get("stages") or []) + entries[seen:]
                    record["_stages_loaded"] = len(entries)
            except OSError:
                pass

    # WP 4j.5d: live per-tool progress — the tool lane writes
    # _tool_lane_progress.json after every job; surface it while running.
    # The file lives under runs/<run_id>/extractions/ (per-run dir), so
    # resolve it through resolve_run — the case-level paths are a legacy
    # fallback only.
    if record.get("status") == "running" and case_dir is not None:
        prog_paths: list[Path] = []
        with contextlib.suppress(Exception):
            from nexus.langgraph.pipeline_runs import resolve_run

            prog_paths.append(
                resolve_run(
                    case_dir, str(record.get("mode") or "tools"), run_id=run_id
                ).extractions / "_tool_lane_progress.json"
            )
        prog_paths += [
            case_dir / "extractions" / "_tool_lane_progress.json",
            case_dir / "ledger" / "_tool_lane_progress.json",
        ]
        # The record carries the SHORT run id ('51cf63cc') while run dirs are
        # 'RUN-…-<short>': resolve_run rejects the short form, so the tool feed
        # silently vanished. Match the run dir by suffix as the reliable path.
        runs_dir = case_dir / "runs"
        if runs_dir.is_dir() and run_id:
            with contextlib.suppress(OSError):
                for rdir in sorted(runs_dir.iterdir(), reverse=True):
                    if rdir.is_dir() and rdir.name.endswith(f"-{run_id}"):
                        prog_paths.insert(
                            0, rdir / "extractions" / "_tool_lane_progress.json"
                        )
                        break
        for prog_path in prog_paths:
            if not prog_path.is_file():
                continue
            try:
                prog = json.loads(prog_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(prog, dict):
                progress: dict[str, Any] = {
                    "done": prog.get("done", 0),
                    "total": prog.get("total", 0),
                    "current": prog.get("current", ""),
                }
                running = prog.get("running")
                if isinstance(running, dict) and running.get("tool"):
                    progress["running"] = {
                        "tool": str(running.get("tool") or ""),
                        "host": str(running.get("host") or ""),
                        "purpose": str(running.get("purpose") or "")[:200],
                        "command": str(running.get("command") or "")[:400],
                    }
                record["progress"] = progress
                tool_entries = list(prog.get("entries") or [])
                seen_tool = int(record.get("_tool_stages_loaded") or 0)
                if len(tool_entries) > seen_tool:
                    record["stages"] = (record.get("stages") or []) + tool_entries[seen_tool:]
                    record["_tool_stages_loaded"] = len(tool_entries)
            break

    # Evidence gate + N1-N8 stage control (operator rule, 2026-09-29): the
    # portal renders the blocked gate and the stage states from here, so
    # unprocessed evidence stops analysis on screen, not only in the log.
    if case_dir is not None:
        try:
            from nexus.langgraph.lane_gate import lane_stages, read_lane_gate

            record["lane_gate"] = read_lane_gate(case_dir)
            record["n_stages"] = lane_stages(case_dir)
        except Exception:  # noqa: BLE001 - visibility must not break polling
            pass

    return JSONResponse(record)


async def api_pipeline_ledger(request):
    """GET /portal/api/pipeline/ledger — tool-lane ledger for the active case.

    Returns the per-parser run status from the active tools run ledger so
    the UI can show exactly which parsers ran, were skipped, or failed.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    from nexus.langgraph.pipeline_runs import resolve_run, resolve_tools_extractions

    ledger: list[dict[str, Any]] = []
    run_id = ""
    evidence_paths: list[str] = []
    run_status = ""
    try:
        run = resolve_run(case_dir, "tools")
        run_id = run.run_id
        candidates = [
            run.extractions / "_tool_lane_ledger.json",
            run.path / "ledger" / "_tool_lane_ledger.json",
        ]
        for lp in candidates:
            if lp.is_file():
                try:
                    parsed = json.loads(lp.read_text(encoding="utf-8"))
                    if isinstance(parsed, list):
                        ledger = parsed
                    break
                except (json.JSONDecodeError, OSError):
                    continue
        try:
            manifest = json.loads((run.path / "manifest.json").read_text(encoding="utf-8"))
            evidence_paths = [str(p) for p in (manifest.get("evidence_paths") or [])]
            run_status = str(manifest.get("status") or "")
        except (OSError, json.JSONDecodeError):
            pass
    except ValueError:
        pass
    return JSONResponse({
        "run_id": run_id,
        "run_status": run_status,
        "evidence_paths": evidence_paths,
        "ledger": ledger,
        "total": len(ledger),
        "extractions": str(resolve_tools_extractions(case_dir)),
    })


_mode2_threads: dict[str, threading.Thread] = {}


_mode2_thread_lock = threading.Lock()


def _mode2_thread_alive(*args, **kwargs):
    _o = _override("_mode2_thread_alive", _mode2_thread_alive)
    if _o is not None:
        return _o(*args, **kwargs)
    return _mode2_thread_alive_impl(*args, **kwargs)


def _mode2_thread_alive_impl(run_id: str) -> bool:
    with _mode2_thread_lock:
        thread = _mode2_threads.get(run_id)
    return thread is not None and thread.is_alive()


def _mode2_worker_thread(
    case_dir: Path, question: str, model: Any, run_id: str, resume: bool,
    context_policy: str = "independent",
    job_id: str | None = None,
) -> None:
    from nexus.case.jobs import update_job_status

    if job_id:
        update_job_status(job_id, "running")
    try:
        from nexus.modes.multi_role import run_mode2

        run_mode2(case_dir, question, model=model, run_id=run_id, resume=resume,
                  context_policy=context_policy)
        if job_id:
            update_job_status(job_id, "completed")
    except Exception as exc:  # noqa: BLE001 — the run record carries the failure
        logger.exception("Mode 2 run %s failed", run_id)
        if job_id:
            update_job_status(job_id, "failed", error=str(exc)[:300])
    finally:
        with _mode2_thread_lock:
            _mode2_threads.pop(run_id, None)


def _start_mode2_thread(*args, **kwargs):
    _o = _override("_start_mode2_thread", _start_mode2_thread)
    if _o is not None:
        return _o(*args, **kwargs)
    return _start_mode2_thread_impl(*args, **kwargs)


def _start_mode2_thread_impl(
    case_dir: Path, question: str, model: Any, run_id: str, resume: bool,
    context_policy: str = "independent",
) -> str:
    from nexus.case.jobs import create_job

    job = create_job(case_dir.name, "mode2", run_id, question=question, context_policy=context_policy)
    job_id = job["job_id"]
    with _mode2_thread_lock:
        live = _mode2_threads.get(run_id)
        if live is not None and live.is_alive():
            raise RuntimeError("run already in progress")
        thread = threading.Thread(
            target=_mode2_worker_thread,
            args=(case_dir, question, model, run_id, resume, context_policy, job_id),
            daemon=True,
            name=f"mode2-{run_id[-8:]}",
        )
        _mode2_threads[run_id] = thread
        thread.start()
    return job_id


_mode3_threads: dict[str, threading.Thread] = {}


_mode3_thread_lock = threading.Lock()


def _mode3_worker_thread(
    case_dir: Path, question: str, model: Any, run_id: str, resume: bool,
    context_policy: str = "independent",
    job_id: str | None = None,
) -> None:
    from nexus.case.jobs import update_job_status

    if job_id:
        update_job_status(job_id, "running")
    try:
        from nexus.modes.multi_agent import resume_mode3, run_mode3

        if resume:
            resume_mode3(case_dir, run_id, model=model,
                         context_policy=context_policy)
        else:
            run_mode3(case_dir, question, model=model, run_id=run_id,
                      context_policy=context_policy)
        if job_id:
            update_job_status(job_id, "completed")
    except Exception as exc:  # noqa: BLE001 — the run record carries the failure
        logger.exception("Mode 3 run %s failed", run_id)
        if job_id:
            update_job_status(job_id, "failed", error=str(exc)[:300])
    finally:
        with _mode3_thread_lock:
            _mode3_threads.pop(run_id, None)


def _start_mode3_thread(*args, **kwargs):
    _o = _override("_start_mode3_thread", _start_mode3_thread)
    if _o is not None:
        return _o(*args, **kwargs)
    return _start_mode3_thread_impl(*args, **kwargs)


def _start_mode3_thread_impl(
    case_dir: Path, question: str, model: Any, run_id: str, resume: bool,
    context_policy: str = "independent",
) -> str:
    from nexus.case.jobs import create_job

    job = create_job(case_dir.name, "mode3", run_id, question=question, context_policy=context_policy)
    job_id = job["job_id"]
    with _mode3_thread_lock:
        live = _mode3_threads.get(run_id)
        if live is not None and live.is_alive():
            raise RuntimeError("run already in progress")
        thread = threading.Thread(
            target=_mode3_worker_thread,
            args=(case_dir, question, model, run_id, resume, context_policy, job_id),
            daemon=True,
            name=f"mode3-{run_id[-8:]}",
        )
        _mode3_threads[run_id] = thread
        thread.start()
    return job_id


async def api_mode3_run(request):
    """POST /portal/api/mode3/run — start the concurrent multi-agent team.

    Runs in the background so the caller gets the run id and consumes the
    SSE stream at ``/mode3/run/events``.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    wrong = _busy_run_error(case_dir)
    if wrong:
        return wrong
    gated = _lane_gate_error(case_dir)
    if gated:
        return gated
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        body = {}
    question = str(body.get("question") or "").strip()
    if not question:
        try:
            from nexus.langgraph.query_pack import load_case_intake

            question = str(load_case_intake(case_dir).get("question") or "")
        except Exception:  # noqa: BLE001
            question = ""
    run_id = str(body.get("run_id") or "").strip() or (
        f"M3-{datetime.now(UTC).strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:6]}")
    from nexus.analysis.context_policy import policy_from_body

    context_policy = policy_from_body(body)
    model, no_model = await asyncio.to_thread(_resolve_run_model)
    if no_model:
        return _no_model_response(no_model)
    try:
        _start_mode3_thread(case_dir, question, model, run_id, resume=False,
                            context_policy=context_policy)
    except RuntimeError:
        return JSONResponse(
            {"error": "a Mode 3 run with this id is already in progress",
             "run_id": run_id},
            status_code=409,
        )
    return JSONResponse(
        {"run_id": run_id, "status": "running", "question": question},
        status_code=202,
    )


async def api_mode3_run_steer(request):
    """POST /portal/api/mode3/run/steer — queue a steer line for the supervisor."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "invalid JSON"}, status_code=400)
    run_id = str(body.get("run_id") or "").strip()
    text = str(body.get("text") or "").strip()
    if not run_id or not text:
        return JSONResponse({"error": "run_id and text are required"},
                            status_code=400)
    from nexus.modes.multi_agent import (
        append_mode3_steering,
        emit_event,
        new_event,
        read_run_record,
    )

    record = await asyncio.to_thread(read_run_record, case_dir, run_id)
    if record is None:
        return JSONResponse({"error": "run not found", "run_id": run_id},
                            status_code=404)
    entry = await asyncio.to_thread(append_mode3_steering, case_dir, run_id, text)
    emit_event(case_dir, run_id, new_event(
        run_id, "steering.injected", actor="examiner", detail=text,
        data={"steering": entry}))
    return JSONResponse({"run_id": run_id, "steering": entry})


async def api_mode3_run_pause(request):
    """POST /portal/api/mode3/run/pause — cooperative pause at superstep boundary."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "invalid JSON"}, status_code=400)
    run_id = str(body.get("run_id") or "").strip()
    paused = bool(body.get("paused", True))
    if not run_id:
        return JSONResponse({"error": "run_id is required"}, status_code=400)
    from nexus.modes.multi_agent import mark_paused

    ok = await asyncio.to_thread(mark_paused, case_dir, run_id, paused)
    if not ok:
        return JSONResponse({"error": "run not found", "run_id": run_id},
                            status_code=404)
    return JSONResponse({"run_id": run_id, "paused": paused})


async def api_mode3_run_resume(request):
    """POST /portal/api/mode3/run/resume — continue a paused run from its snapshot."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "invalid JSON"}, status_code=400)
    run_id = str(body.get("run_id") or "").strip()
    if not run_id:
        return JSONResponse({"error": "run_id is required"}, status_code=400)
    from nexus.modes.multi_agent import read_run_record

    record = await asyncio.to_thread(read_run_record, case_dir, run_id)
    if record is None:
        return JSONResponse({"error": "run not found", "run_id": run_id},
                            status_code=404)
    status = str(record.get("status") or "")
    if status != "paused":
        return JSONResponse(
            {"error": f"run is {status}; nothing to resume", "run_id": run_id},
            status_code=409,
        )
    model, no_model = await asyncio.to_thread(_resolve_run_model)
    if no_model:
        return _no_model_response(no_model)
    try:
        _start_mode3_thread(
            case_dir, str(record.get("question") or ""), model, run_id, resume=True,
            context_policy=str(record.get("context_policy") or "independent"))
    except RuntimeError:
        return JSONResponse({"error": "run already in progress", "run_id": run_id},
                            status_code=409)
    return JSONResponse({"run_id": run_id, "status": "running"}, status_code=202)


async def _iter_run_event_sse(case_dir: Path, run_id: str, read_events_fn, read_record_fn):
    """Yield bounded SSE event frames and terminate immediately if the run is already terminal."""
    emitted: int | None = None
    terminal_seen = 0
    initial_tail = 300
    while True:
        is_first_tick = emitted is None
        events = await asyncio.to_thread(read_events_fn, case_dir, run_id, limit=100000)
        if emitted is None:
            emitted = max(0, len(events) - initial_tail)
        for event in events[emitted:]:
            yield f"event: agent\ndata: {json.dumps(event, default=str)}\n\n"
        emitted = len(events)
        record = await asyncio.to_thread(read_record_fn, case_dir, run_id)
        status = str((record or {}).get("status") or "")
        if status in ("completed", "failed", "paused", "stopped", "capped", "interrupted"):
            terminal_seen += 1
            if terminal_seen >= 2 or is_first_tick:
                yield f"event: run\ndata: {json.dumps({'status': status}, default=str)}\n\n"
                break
        else:
            terminal_seen = 0
        yield "event: ping\ndata: {}\n\n"
        await asyncio.sleep(1.0)


async def api_mode3_run_events(request):
    """GET /portal/api/mode3/run/events — SSE tail of the run event log."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    from nexus.modes.multi_agent import (
        latest_run_id,
        read_run_events,
        read_run_record,
    )

    run_id = str(request.query_params.get("run_id") or "").strip()
    run_id = run_id or latest_run_id(case_dir)
    if not run_id:
        return JSONResponse({"error": "no Mode 3 run found"}, status_code=404)

    return StreamingResponse(
        _iter_run_event_sse(case_dir, run_id, read_run_events, read_run_record),
        media_type="text/event-stream",
    )


def _mode3_thread_alive(*args, **kwargs):
    _o = _override("_mode3_thread_alive", _mode3_thread_alive)
    if _o is not None:
        return _o(*args, **kwargs)
    return _mode3_thread_alive_impl(*args, **kwargs)


def _mode3_thread_alive_impl(run_id: str) -> bool:
    with _mode3_thread_lock:
        thread = _mode3_threads.get(run_id)
    return thread is not None and thread.is_alive()


async def api_mode3_run_status(request):
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    from nexus.modes.multi_agent import latest_run_id, read_run_record

    run_id = str(request.query_params.get("run_id") or "").strip() or latest_run_id(case_dir)
    record = await asyncio.to_thread(read_run_record, case_dir, run_id) if run_id else None
    if record is None:
        # The POST returns before the worker persists its first record. While
        # that worker is alive, "starting" is the honest state - not a 404.
        if run_id and _mode3_thread_alive(run_id):
            return JSONResponse({
                "run_id": run_id,
                "status": "starting",
                "stop_reason": "",
                "question": "",
                "superstep": 0,
                "board": 0,
                "disputes": 0,
                "candidates": 0,
                "gaps": [],
                "agents_running": 0,
                "agents_active": [],
                "roles": [],
                "skills_used": 0,
                "events": 0,
            })
        if not run_id:
            # Fresh Mode 3 case: the AgentRun board probes the latest run on
            # mount. Empty state is 200 idle, not a 404 console error.
            return JSONResponse({
                "run_id": "",
                "status": "idle",
                "stop_reason": "",
                "question": "",
                "superstep": 0,
                "board": 0,
                "disputes": 0,
                "candidates": 0,
                "gaps": [],
                "agents_running": 0,
                "agents_active": [],
                "roles": [],
                "skills_used": 0,
                "events": 0,
            })
        return JSONResponse({"error": "no Mode 3 run found"}, status_code=404)
    from nexus.modes.multi_agent import active_seats, read_run_events

    events = await asyncio.to_thread(read_run_events, case_dir, run_id)
    live = str(record.get("status") or "") in {"running", "planned", "settled"}
    active = active_seats(case_dir, run_id, events=events) if live else []
    return JSONResponse({
        "run_id": run_id,
        "status": record.get("status"),
        "stop_reason": record.get("stop_reason"),
        "model": record.get("model") or {},
        "question": record.get("question") or "",
        "superstep": record.get("superstep"),
        "board": len(record.get("board") or []),
        "disputes": len(record.get("disputes") or []),
        "candidates": len(record.get("candidates") or []),
        "gaps": record.get("gaps") or [],
        # How many agents are working right now, and what each one is doing.
        # The board alone cannot answer this: it only holds seats that have
        # already reported, so a run with three agents in flight looks empty.
        "agents_running": len(active) if live else 0,
        "agents_active": active,
        "roles": sorted({str(s.get("role") or "") for s in (record.get("board") or [])
                         if s.get("role")}),
        "skills_used": len(record.get("skills_used") or []),
        "events": len(events),
    })


async def api_mode3_run_board(request):
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    from nexus.modes.multi_agent import (
        active_seats,
        interaction_timeline,
        latest_run_id,
        read_run_events,
        read_run_record,
    )

    run_id = str(request.query_params.get("run_id") or "").strip() or latest_run_id(case_dir)
    record = await asyncio.to_thread(read_run_record, case_dir, run_id) if run_id else None
    if record is None:
        if run_id and _mode3_thread_alive(run_id):
            return JSONResponse({
                "run_id": run_id,
                "status": "starting",
                "board": [],
                "disputes": [],
                "candidates": [],
                "active": [],
                "timeline": [],
                "skills_used": [],
            })
        if not run_id:
            # The board is fetched right after an idle status probe on a fresh
            # case; keep the same 200 empty-state contract.
            return JSONResponse({
                "run_id": "",
                "board": [],
                "disputes": [],
                "candidates": [],
                "active": [],
                "timeline": [],
                "skills_used": [],
            })
        return JSONResponse({"error": "no Mode 3 run found"}, status_code=404)
    events = await asyncio.to_thread(read_run_events, case_dir, run_id)
    live = str(record.get("status") or "") in {"running", "planned", "settled"}
    return JSONResponse({
        "run_id": run_id,
        "board": record.get("board") or [],
        "disputes": record.get("disputes") or [],
        "candidates": record.get("candidates") or [],
        # Who is running, and the ordered log of how they interacted - the two
        # things the board could not previously show.
        "active": active_seats(case_dir, run_id, events=events) if live else [],
        "timeline": interaction_timeline(events),
        "skills_used": record.get("skills_used") or [],
    })


async def api_mode3_run_stop(request):
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        body = {}
    from nexus.modes.multi_agent import latest_run_id, request_stop_run

    run_id = str(body.get("run_id") or "").strip() or latest_run_id(case_dir)
    if not run_id or not await asyncio.to_thread(request_stop_run, case_dir, run_id):
        return JSONResponse({"error": "run not found"}, status_code=404)
    return JSONResponse({"run_id": run_id, "stop_requested": True})


async def api_mode3_run_stage(request):
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        body = {}
    from nexus.modes.multi_agent import latest_run_id, stage_mode3

    run_id = str(body.get("run_id") or "").strip() or latest_run_id(case_dir)
    if not run_id:
        return JSONResponse({"error": "no Mode 3 run found"}, status_code=404)
    result = await asyncio.to_thread(stage_mode3, case_dir, run_id)
    return JSONResponse(result)


def _resolve_run_model(*args, **kwargs):
    _o = _override("_resolve_run_model", _resolve_run_model)
    if _o is not None:
        return _o(*args, **kwargs)
    return _resolve_run_model_impl(*args, **kwargs)


def _resolve_run_model_impl() -> tuple[Any, str]:
    """``(model, "")``, or ``(None, reason)`` when the configured model cannot be built.

    Modes 2 and 3 are LLM runs. Starting one with no model used to run "deterministic
    fallback" seats that investigated nothing and still completed (D132); the route now
    answers with the reason instead.
    """
    try:
        from nexus.langgraph.llm_pipeline import get_model

        return get_model(), ""
    except Exception as exc:  # noqa: BLE001 - the reason goes back to the examiner
        return None, str(exc) or type(exc).__name__


def _no_model_response(reason: str) -> JSONResponse:
    return JSONResponse({"error": f"No model: {reason}"}, status_code=503)


async def api_mode2_run_plan(request):
    """POST /portal/api/mode2/run/plan — director work orders before execution."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    wrong = _busy_run_error(case_dir)
    if wrong:
        return wrong
    gated = _lane_gate_error(case_dir)
    if gated:
        return gated
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        body = {}
    question = str(body.get("question") or "").strip()
    if not question:
        try:
            from nexus.langgraph.query_pack import load_case_intake

            question = str(load_case_intake(case_dir).get("question") or "")
        except Exception:  # noqa: BLE001
            question = ""
    max_orders = 6
    with contextlib.suppress(TypeError, ValueError):
        max_orders = max(1, min(int(body.get("max_orders") or 6), 12))
    from nexus.modes.multi_role import (
        EventSink,
        examiner_feedback,
        plan_work_orders,
    )

    run_id = f"M2-plan-{uuid.uuid4().hex[:8]}"
    sink = EventSink(case_dir, run_id)
    feedback = await asyncio.to_thread(examiner_feedback, case_dir)
    orders = await asyncio.to_thread(
        plan_work_orders, case_dir, question,
        run_id=run_id, sink=sink, max_orders=max_orders,
        known_findings=feedback,
    )
    return JSONResponse({
        "run_id": run_id,
        "question": question,
        "orders": [o.to_dict() for o in orders],
    })


async def api_mode2_run(request):
    """POST /portal/api/mode2/run — start a supervised Mode 2 (multi-role) run.

    Body: {question?, max_orders?, run_id?} — returns 202 + run_id. Work orders
    execute through the shared read-only tool loop; candidates are returned but
    never staged or approved here.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    wrong = _busy_run_error(case_dir)
    if wrong:
        return wrong
    gated = _lane_gate_error(case_dir)
    if gated:
        return gated
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        body = {}
    question = str(body.get("question") or "").strip()
    if not question:
        try:
            from nexus.langgraph.query_pack import load_case_intake

            question = str(load_case_intake(case_dir).get("question") or "")
        except Exception:  # noqa: BLE001
            question = ""
    run_id = str(body.get("run_id") or "").strip() or (
        f"M2-{datetime.now(UTC).strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:6]}")
    model, no_model = await asyncio.to_thread(_resolve_run_model)
    if no_model:
        return _no_model_response(no_model)
    # WO-1C item 3: the context policy the operator picked, recorded on the run.
    from nexus.analysis.context_policy import policy_from_body

    context_policy = policy_from_body(body)
    try:
        _start_mode2_thread(case_dir, question, model, run_id, resume=False,
                            context_policy=context_policy)
    except RuntimeError:
        return JSONResponse(
            {"error": "a Mode 2 run with this id is already in progress",
             "run_id": run_id},
            status_code=409,
        )
    return JSONResponse({"run_id": run_id, "status": "running",
                         "question": question,
                         "context_policy": context_policy}, status_code=202)


def late_evidence(case_dir: Path, record: dict) -> dict:
    """WO-B4: families this run saw as pending that the lane has since processed.

    An empty answer is honest twice over: a run that started with nothing
    pending has no delta, and a run recorded before coverage snapshots existed
    cannot claim one.
    """
    pending = {
        str(name)
        for name in (record.get("evidence_coverage") or {}).get("pending") or []
        if str(name)
    }
    if not pending:
        return {}
    from nexus.langgraph.lane_gate import read_lane_gate

    gate = read_lane_gate(case_dir)
    processed = {
        str(job.get("family") or job.get("purpose") or job.get("tool") or "")
        for job in (gate.get("jobs") or [])
        if job.get("state") == "processed"
    }
    arrived = sorted(pending & processed)
    if not arrived:
        return {}
    return {"count": len(arrived), "families": arrived, "since": record.get("created_at") or ""}


async def api_mode2_run_status(request):
    """GET /portal/api/mode2/run/status?run_id= — run record + counters."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    from nexus.modes.multi_role import (
        latest_run_id,
        read_controls,
        read_run_events,
        read_run_record,
    )

    run_id = str(request.query_params.get("run_id") or "").strip()
    run_id = run_id or latest_run_id(case_dir)
    if not run_id:
        # No run yet is the normal setup-card state (AgentRun probes the latest
        # run on mount); returning 404 logged a console error on every fresh
        # case. An explicit unknown run_id still returns 404 below.
        return JSONResponse({
            "run_id": "",
            "status": "idle",
            "stop_reason": "",
            "pause_requested": False,
            "stop_requested": False,
            "question": "",
            "model": {},
            "orders": 0,
            "order_index": 0,
            "followup_rounds": 0,
            "results": 0,
            "candidates": 0,
            "candidates_proposed": 0,
            "verdict_classes": {},
            "gaps": 0,
            "events": 0,
            "last_event": None,
            "verdicts": [],
            "candidate_findings": [],
            "orders_detail": [],
            "narrative": "",
        })
    record = await asyncio.to_thread(read_run_record, case_dir, run_id)
    if record is None:
        if run_id and _mode2_thread_alive(run_id):
            return JSONResponse({
                "run_id": run_id,
                "status": "starting",
                "stop_reason": "",
                "pause_requested": False,
                "stop_requested": False,
                "question": "",
                "model": {},
                "orders": 0,
                "order_index": 0,
                "followup_rounds": 0,
                "results": 0,
                "candidates": 0,
                "candidates_proposed": 0,
                "verdict_classes": {},
                "gaps": 0,
                "events": 0,
                "last_event": None,
                "verdicts": [],
                "candidate_findings": [],
                "orders_detail": [],
                "narrative": "",
            })
        return JSONResponse({"error": "run not found", "run_id": run_id},
                            status_code=404)
    controls = await asyncio.to_thread(read_controls, case_dir, run_id)
    events = await asyncio.to_thread(read_run_events, case_dir, run_id, limit=500)
    orders_raw = record.get("orders") or []
    results = record.get("results") or []
    results_by_order = {
        str(r.get("order_id") or ""): r
        for r in results
        if isinstance(r, dict) and r.get("order_id")
    }
    orders_detail: list[dict[str, Any]] = []
    for o in orders_raw:
        if not isinstance(o, dict):
            continue
        oid = str(o.get("order_id") or "")
        role_name = str(o.get("role") or "")
        res = results_by_order.get(oid) or {}
        skill_names = []
        for s in (o.get("skill_refs") or []):
            if isinstance(s, dict) and s.get("skill"):
                v = s.get("version")
                skill_names.append(f"{s['skill']} v{v}" if v else str(s["skill"]))
        orders_detail.append({
            "order_id": oid,
            "agent_id": f"{role_name}-{oid}" if role_name and oid else oid,
            "role": role_name,
            "family": str(o.get("family") or ""),
            "status": str(res.get("status") or o.get("status") or "pending"),
            "calls": len(res.get("tool_calls") or []),
            "max_calls": int(o.get("max_calls") or 0),
            "max_rounds": int(o.get("max_rounds") or 0),
            "rows": len(res.get("hits") or []),
            "partial": bool(res.get("partial")),
            "skills": skill_names,
            "error": str(res.get("error") or o.get("error") or ""),
        })
    candidates = record.get("candidates") or []
    verdicts = record.get("verdicts") or []
    # Candidates are proposed by workers and pooled by the verifier long before
    # synthesis assembles the final list; surfacing only `candidates` made a
    # healthy mid-run state read as "the run found nothing" (D37).
    candidates_proposed = 0
    for r in results:
        parsed = r.get("parsed") or {}
        candidates_proposed += len(parsed.get("candidate_findings") or [])
        candidates_proposed += len(parsed.get("findings") or [])
    verdict_classes: dict[str, int] = {}
    for v in verdicts:
        key = str(v.get("class") or "").strip().lower()
        if key:
            verdict_classes[key] = verdict_classes.get(key, 0) + 1
    return JSONResponse({
        "run_id": run_id,
        "status": record.get("status"),
        "stop_reason": record.get("stop_reason"),
        "pause_requested": controls["pause_requested"],
        "stop_requested": controls["stop_requested"],
        "question": record.get("question") or "",
        "model": record.get("model") or {},
        "orders": len(orders_raw),
        "orders_detail": orders_detail,
        "order_index": record.get("order_index") or 0,
        "followup_rounds": record.get("followup_rounds") or 0,
        "results": len(results),
        "candidates": len(candidates),
        "candidates_proposed": candidates_proposed,
        "verdict_classes": verdict_classes,
        "gaps": len(record.get("gaps") or []),
        "events": len(events),
        "last_event": events[-1] if events else None,
        "verdicts": verdicts[:50],
        "candidate_findings": candidates[:50],
        "narrative": str(record.get("narrative") or "")[:4000],
        "created_at": record.get("created_at"),
        "completed_at": record.get("completed_at"),
        "evidence_coverage": record.get("evidence_coverage") or {},
        "late_evidence": late_evidence(case_dir, record),
    })


async def api_mode2_run_events(request):
    """GET /portal/api/mode2/run/events?run_id= — SSE tail of the run event log."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    from nexus.modes.multi_role import (
        latest_run_id,
        read_run_events,
        read_run_record,
    )

    run_id = str(request.query_params.get("run_id") or "").strip()
    run_id = run_id or latest_run_id(case_dir)
    if not run_id:
        return JSONResponse({"error": "no Mode 2 run found"}, status_code=404)

    return StreamingResponse(
        _iter_run_event_sse(case_dir, run_id, read_run_events, read_run_record),
        media_type="text/event-stream",
    )


async def api_mode2_run_steer(request):
    """POST /portal/api/mode2/run/steer — inject an examiner directive."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "invalid JSON"}, status_code=400)
    run_id = str(body.get("run_id") or "").strip()
    text = str(body.get("text") or "").strip()
    if not run_id or not text:
        return JSONResponse({"error": "run_id and text are required"},
                            status_code=400)
    from nexus.modes.multi_role import (
        EventSink,
        append_steering,
        new_event,
        read_run_record,
    )

    record = await asyncio.to_thread(read_run_record, case_dir, run_id)
    if record is None:
        return JSONResponse({"error": "run not found", "run_id": run_id},
                            status_code=404)
    entry = await asyncio.to_thread(append_steering, case_dir, run_id, text)
    sink = EventSink(case_dir, run_id)
    sink.emit(new_event(run_id, "steering.injected", actor="examiner",
                        detail=text, data={"steering": entry}))
    return JSONResponse({"run_id": run_id, "steering": entry})


async def api_mode2_run_pause(request):
    """POST /portal/api/mode2/run/pause — cooperative pause between work orders."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "invalid JSON"}, status_code=400)
    run_id = str(body.get("run_id") or "").strip()
    paused = bool(body.get("paused", True))
    if not run_id:
        return JSONResponse({"error": "run_id is required"}, status_code=400)
    from nexus.modes.multi_role import (
        EventSink,
        mark_paused,
        new_event,
    )

    ok = await asyncio.to_thread(mark_paused, case_dir, run_id, paused)
    if not ok:
        return JSONResponse({"error": "run not found", "run_id": run_id},
                            status_code=404)
    EventSink(case_dir, run_id).emit(
        new_event(run_id, "run.pause_requested", actor="examiner",
                  status="paused" if paused else "running",
                  detail="pause" if paused else "resume"))
    return JSONResponse({"run_id": run_id, "paused": paused})


async def api_mode2_run_resume(request):
    """POST /portal/api/mode2/run/resume — clear pause and continue the run."""
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "invalid JSON"}, status_code=400)
    run_id = str(body.get("run_id") or "").strip()
    if not run_id:
        return JSONResponse({"error": "run_id is required"}, status_code=400)
    from nexus.modes.multi_role import mark_paused, read_run_record

    record = await asyncio.to_thread(read_run_record, case_dir, run_id)
    if record is None:
        return JSONResponse({"error": "run not found", "run_id": run_id},
                            status_code=404)
    status = str(record.get("status") or "")
    if status in ("stopped", "completed", "failed"):
        return JSONResponse(
            {"error": f"run is {status}; start a new run",
             "run_id": run_id},
            status_code=409,
        )
    model, no_model = await asyncio.to_thread(_resolve_run_model)
    if no_model:
        return _no_model_response(no_model)
    await asyncio.to_thread(mark_paused, case_dir, run_id, False)
    try:
        _start_mode2_thread(
            case_dir, str(record.get("question") or ""), model, run_id, resume=True,
            context_policy=str(record.get("context_policy") or "independent"))
    except RuntimeError:
        return JSONResponse({"error": "run already in progress", "run_id": run_id},
                            status_code=409)
    return JSONResponse({"run_id": run_id, "status": "running"}, status_code=202)


async def api_mode2_run_stop(request):
    """POST /portal/api/mode2/run/stop — halt the run at the next work order.

    Cooperative stop (like pause): the current order finishes, the supervisor
    does not start another, emits ``run.stopped``, and records
    ``stop_reason=examiner_stop``. Nothing is staged or approved by stopping.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "invalid JSON"}, status_code=400)
    run_id = str(body.get("run_id") or "").strip()
    if not run_id:
        return JSONResponse({"error": "run_id is required"}, status_code=400)
    from nexus.modes.multi_role import (
        EventSink,
        new_event,
        read_run_record,
        request_stop,
    )

    record = await asyncio.to_thread(read_run_record, case_dir, run_id)
    if record is None:
        return JSONResponse({"error": "run not found", "run_id": run_id},
                            status_code=404)
    ok = await asyncio.to_thread(request_stop, case_dir, run_id)
    if not ok:
        return JSONResponse({"error": "run not found", "run_id": run_id},
                            status_code=404)
    EventSink(case_dir, run_id).emit(
        new_event(run_id, "run.stop_requested", actor="examiner",
                  detail="stop requested — halts before the next work order"))
    return JSONResponse({"run_id": run_id, "stop_requested": True})


async def api_mode2_run_stage(request):
    """POST /portal/api/mode2/run/stage — examiner stages DRAFTs from a run.

    Only candidates with real audit_ids and no refuted verdict are staged;
    every staged finding carries run_id/input_call_ids lineage. Approval is
    untouched: staged findings remain DRAFT until the examiner approves them.
    """
    case_dir = _get_case_dir(request)
    if not case_dir:
        return JSONResponse({"error": "No active case"}, status_code=404)
    sealed = _sealed_case_error(case_dir.name)
    if sealed:
        return sealed
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "invalid JSON"}, status_code=400)
    run_id = str(body.get("run_id") or "").strip()
    if not run_id:
        return JSONResponse({"error": "run_id is required"}, status_code=400)
    from nexus.modes.multi_role import (
        read_run_record,
        stage_run_candidates,
    )

    record = await asyncio.to_thread(read_run_record, case_dir, run_id)
    if record is None:
        return JSONResponse({"error": "run not found", "run_id": run_id},
                            status_code=404)
    result = await asyncio.to_thread(stage_run_candidates, case_dir, run_id)
    return JSONResponse(result)

