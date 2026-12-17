"""Mode 2 steering agent — WP 4j.13 (conversational evidence agent, v3).

A reliable 3-step pipeline (NOT a fragile ReAct JSON loop):
  1. PLAN: LLM reads the NL question + the case's REAL evidence landscape
     (indexed families + row counts + their fields) → generates N4 DSL queries
  2. EXECUTE: the code runs them deterministically through the case-gated
     backbone (es_search / es_aggregate)
  3. ANSWER: LLM reads the ACTUAL result rows (+ deterministic extractions
     like distinct .exe names) → formulates a natural-language answer

If step 1 fails (no LLM or bad JSON), fall back to keyword extraction.
If step 3 fails, return the raw evidence rows as the reply.
The examiner gets: the answer, the queries that produced it, and cited rows.
"""
from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any

from nexus.audit import AuditWriter
from nexus.llm.egress import egress_bound

log = logging.getLogger(__name__)

_MAX_QUERIES = 4
# Row WINDOW sent to the answer LLM: no small artificial cap — the
# prompt_budget allocator (window × fill) decides how much fits. Row chars
# remain a per-row rendering choice so one giant CSV line cannot dominate.

_EXE_RE = re.compile(r"[A-Za-z0-9_\-.]+\.exe\b", re.IGNORECASE)
_USER_RE = re.compile(r"(?:user|account)[=:\s]+([A-Za-z0-9_.\\$-]{2,64})", re.IGNORECASE)

_STOP_WORDS = {
    "list", "all", "the", "from", "log", "logs", "what", "which", "who", "show",
    "find", "tell", "give", "me", "in", "of", "this", "case", "how", "many",
    "was", "were", "is", "are", "did", "does", "do", "and", "or", "to", "for",
    "with", "involved", "seen", "any", "there", "that", "those", "these",
    "have", "has", "been", "please", "can", "you", "about", "into", "during",
}

_FIELD_HINTS = {
    "user": "user", "users": "user", "account": "user", "accounts": "user",
    "username": "user", "usernames": "user",
    "machine": "host", "machines": "host", "host": "host", "hosts": "host",
    "computer": "host", "computers": "host", "endpoint": "host",
    "endpoints": "host", "system": "host", "systems": "host",
}


def _history_block(history: list[dict[str, str]] | None) -> str:
    """Prior turns as context. Size is the allocator's business (no small cap)."""
    if not isinstance(history, list):
        return ""
    lines: list[str] = []
    for entry in history[-20:]:
        if not isinstance(entry, dict):
            continue
        role = str(entry.get("role") or "").strip().lower()
        if role not in ("examiner", "llm"):
            continue
        text = re.sub(r"\s+", " ", str(entry.get("text") or "")).strip()[:2000]
        if not text:
            continue
        lines.append(f"{role}: {text}")
    if not lines:
        return ""
    return "Prior conversation context (context only; current question controls):\n" + "\n".join(lines)


def _format_hits_for_llm(hits: list[dict[str, Any]]) -> str:
    """Serialize every returned row; the shared prompt budget handles model limits."""
    return "\n".join(
        json.dumps(hit, ensure_ascii=False, sort_keys=True, default=str)
        for hit in hits
    ) or "(no results)"


def _extract_tokens(hits: list[dict[str, Any]], pattern: re.Pattern[str]) -> list[tuple[str, int]]:
    """Deterministic token census across ALL matched rows (not just the LLM's window).

    For "list all X" questions this gives the model a complete, verifiable list
    over every row returned by the paged search.
    """
    counts: dict[str, int] = {}
    for h in hits:
        blob = str(h.get("text") or "")
        fields = h.get("fields") or {}
        if isinstance(fields, dict):
            blob += " " + " ".join(str(v) for v in fields.values() if v)
        for m in pattern.findall(blob):
            key = m.lower() if isinstance(m, str) else str(m)
            if key:
                counts[key] = counts.get(key, 0) + 1
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return ranked


def _case_entity_vocabulary(case_dir: Path) -> dict[str, list[str]]:
    """Known host/user/executable values for planner grounding.

    Reads the deterministic artifacts already on disk (digest → inventory) —
    cheap, and it stops the planner from inventing entity values that exist
    nowhere in the evidence.
    """
    vocab: dict[str, list[str]] = {"hosts": [], "users": [], "executables": []}
    case_dir = Path(case_dir)
    digest_path = case_dir / "analysis" / "case_digest.json"
    if digest_path.is_file():
        try:
            digest = json.loads(digest_path.read_text(encoding="utf-8"))
            spans = digest.get("entity_spans") or {}
            vocab["hosts"] = [
                str(i.get("value")) for i in (spans.get("host") or []) if i.get("value")
            ][:8]
            vocab["users"] = [
                str(i.get("value")) for i in (spans.get("user") or []) if i.get("value")
            ][:8]
            procs = (digest.get("entities") or {}).get("executable") or (digest.get("entities") or {}).get("process") or []
            vocab["executables"] = [
                str(p.get("value")) for p in procs if p.get("value")
            ][:8]
            if not vocab["hosts"]:
                vocab["hosts"] = [str(h) for h in (digest.get("hosts") or [])][:8]
        except (OSError, ValueError, TypeError):
            pass
    if not any(vocab.values()):
        inv_path = case_dir / "analysis" / "entity_inventory.json"
        if inv_path.is_file():
            try:
                inv = json.loads(inv_path.read_text(encoding="utf-8"))
                vocab["hosts"] = [
                    str(h.get("value")) for h in (inv.get("host") or []) if h.get("value")
                ][:8]
                vocab["users"] = [
                    str(u.get("value")) for u in (inv.get("user") or []) if u.get("value")
                ][:8]
                vocab["executables"] = [
                    str(p.get("value")) for p in (inv.get("executable") or inv.get("process") or [])
                    if p.get("value")
                ][:8]
            except (OSError, ValueError, TypeError):
                pass
    return vocab


def _plan_queries(question: str, model: Any, families: list[str],
                  family_rows: dict[str, int],
                  family_fields: dict[str, list[str]],
                  history_block: str = "",
                  vocabulary: dict[str, list[str]] | None = None) -> list[dict[str, str]]:
    """Step 1: LLM translates the NL question into N4 DSL queries.

    Returns ``[{"dsl", "why"}]`` — the why powers the UI's "what was queried
    and why" transparency line. Tolerates bare-string query lists.
    """
    from nexus.knowledge.loader import dsl_prompt_block

    grammar = dsl_prompt_block(cap=8)
    usable = [f for f in families if int(family_rows.get(f, 0) or 0) > 0]
    empty = [f for f in families if f not in usable]

    fam_lines = []
    for fam in usable:
        fields = ", ".join((family_fields.get(fam) or [])[:10])
        fam_lines.append(
            f"  family:{fam} — {family_rows.get(fam, 0)} indexed rows; "
            f"fields: {fields or '(schema-on-read: free-text search)'}"
        )
    fam_block = "\n".join(fam_lines) or "  (no indexed rows yet)"
    empty_line = (
        f"\nFamilies with NO indexed rows — NEVER query these: {', '.join(empty)}\n"
        if empty else ""
    )
    vocab = vocabulary or {}
    vocab_lines = [
        f"  {label}: {', '.join(values)}"
        for label, values in (
            ("hosts", vocab.get("hosts") or []),
            ("users", vocab.get("users") or []),
            ("executables", vocab.get("executables") or []),
        )
        if values
    ]
    vocab_block = ""
    if vocab_lines:
        vocab_block = (
            "\nKNOWN ENTITY VALUES IN THIS CASE (exact, from the processed "
            "evidence — use these values in field filters, NEVER invent "
            "entity values):\n" + "\n".join(vocab_lines) + "\n"
        )

    system = (
        "You translate the examiner's natural-language question into "
        "Elasticsearch queries for forensic evidence (Mode 2/3 query the ES "
        "index directly).\n"
        "\nINDEXED FAMILIES IN THIS CASE — these are the ONLY family names "
        f"that exist. NEVER invent family names (no 'evtx', 'sysmon', "
        f"'prefetch', 'security' — only the list below):\n{fam_block}\n"
        f"{empty_line}"
        f"{vocab_block}"
        f"\nEVIDENCE INDEX FIELDS:\n{grammar}\n\n"
        "RULES:\n"
        '- Return ONLY JSON: {"queries": [{"es": {"query": {<ES query>}}, '
        '"why": "<one clause: what this verifies>"}, ...]}\n'
        "- Query JSON uses allowlisted ES clauses: bool/term/terms/range/"
        "match/match_phrase/multi_match/wildcard/exists/prefix/match_all.\n"
        "- Family is a term: {\"term\": {\"family\": \"<fam>\"}}; combine "
        "with bool must/filter. Bare search across text: {\"match_phrase\": "
        "{\"text\": \"<needle>\"}}. Parsed CSV columns live under "
        "fields.<Name> (e.g. {\"term\": {\"fields.Channel.kw\": "
        "\"Security\"}}) — only use columns that exist in the case.\n"
        "- Time filters: {\"range\": {\"ts\": {\"gte\": \"<ISO>\", "
        "\"lte\": \"<ISO>\"}}} (ts is canonical UTC).\n"
        "- When the question names a host/user/process, filter on the EXACT "
        "value from the known-values list (host/user are term fields).\n"
        "- For 'list all X' questions return an aggregation item instead: "
        '{"aggregations": [{"aggs": {"v": {"terms": {"field": "host", '
        '"size": 100}}}, "query": {<optional filter>}, "why": "..."}]}. '
        "Use composite for exact full enumeration of high-cardinality fields.\n"
        "- Generate 1-4 items that together answer the question.\n"
        "- Do NOT return methodology or explanations — ONLY the JSON."
    )
    try:
        user = f"Question: {question}"
        if history_block:
            user = f"{history_block}\n\n{user}"
        response = model.invoke([
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ])
        text = getattr(response, "content", str(response))
        start, end = text.find("{"), text.rfind("}")
        if start == -1 or end == -1:
            return []
        parsed = json.loads(text[start:end + 1])
        items = _norm_query_items(parsed.get("queries"))
        items.extend(_norm_query_items(parsed.get("aggregations")))
        return items[:_MAX_QUERIES]
    except Exception as exc:
        log.warning("Query planning failed: %s", exc)
        return []


def _norm_query_items(items: Any, default_why: str = "") -> list[dict[str, Any]]:
    """Normalize plan items into ES items (``es``/``aggs``) or legacy DSL."""
    out: list[dict[str, Any]] = []
    if not isinstance(items, list):
        return out
    for item in items:
        if isinstance(item, str) and item.strip():
            # Legacy DSL string (older transcripts / replay).
            out.append({"dsl": item.strip(), "why": default_why})
        elif isinstance(item, dict):
            why = str(item.get("why") or default_why)[:200]
            aggs = item.get("aggs")
            if isinstance(aggs, dict) and aggs:
                out.append({
                    "aggs": aggs,
                    "query": item.get("query") if isinstance(item.get("query"), dict) else None,
                    "why": why,
                })
                continue
            es = item.get("es")
            if isinstance(es, dict) and es:
                query = es.get("query") if isinstance(es.get("query"), dict) else es
                out.append({"es": {"query": query}, "why": why})
                continue
            q = item.get("dsl") or item.get("query")
            if isinstance(q, dict) and q:
                out.append({"es": {"query": q}, "why": why})
            elif isinstance(q, str) and q.strip():
                out.append({"dsl": q.strip(), "why": why})
    return out[:_MAX_QUERIES]


def _es_from_expr(expr: str) -> dict[str, Any]:
    """Deterministic DSL→ES for legacy strings (no agent in the loop)."""
    from nexus.langgraph.case_index import ast_to_es
    from nexus.langgraph.query_dsl import QuerySyntaxError, parse_query

    text = str(expr or "").strip()
    if not text:
        return {"match_all": {}}
    try:
        parsed = parse_query(text)
        return ast_to_es(parsed) if not parsed.is_empty() else {"match_all": {}}
    except QuerySyntaxError:
        return {"match_phrase": {"text": text[:200]}}


def _compact_query(query: Any) -> str:
    import json as _json

    try:
        return _json.dumps(query, sort_keys=True, default=str)[:300]
    except (TypeError, ValueError):
        return str(query)[:300]


def _looks_like_match_all(dsl: str) -> bool:
    return dsl.strip().lower() in ("", "match_all", "*", "all", "everything")


def _es_search_all(query: dict[str, Any], case_id: str, audit: AuditWriter,
                   case_dir: Path | None) -> dict[str, Any]:
    """Follow every ES response cursor; page size is only a transfer batch."""
    from nexus.langgraph.backbone import backbone_call

    hits: list[dict[str, Any]] = []
    cursor: list[Any] | None = None
    total = 0
    first_result: dict[str, Any] = {}
    while True:
        result = backbone_call(
            "es_search", audit=audit, case_id=case_id, case_dir=case_dir,
            query=query, size=1000, sort=["_doc"], search_after=cursor,
        )
        if result.get("error"):
            return result
        if not first_result:
            first_result = result
        page = [h for h in result.get("hits") or [] if isinstance(h, dict)]
        hits.extend(page)
        total = int(result.get("total") or total)
        if not result.get("has_more"):
            break
        next_cursor = result.get("next_search_after")
        if not isinstance(next_cursor, list) or not next_cursor or next_cursor == cursor:
            return {"error": "ES response was incomplete: missing or repeated search cursor"}
        cursor = next_cursor
    return {**first_result, "hits": hits, "returned": len(hits), "total": total,
            "has_more": False, "next_search_after": None}


def _execute_queries(queries: list[dict[str, str]], case_id: str, audit: AuditWriter,
                     case_dir: Path) -> tuple[
    list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]],
]:
    """Step 2: execute the planned queries through the case-gated backbone.

    ``queries`` items are ``{"dsl", "why"}``; the why is carried into
    ``queries_executed`` so the UI can show what was queried *and why*.
    """
    from nexus.langgraph.backbone import backbone_call

    all_hits: list[dict[str, Any]] = []
    queries_executed: list[dict[str, Any]] = []
    aggregations: list[dict[str, Any]] = []
    seen_rows: set[tuple[str, str, str]] = set()
    failures: list[str] = []

    for item in queries:
        why = str(item.get("why") or "")
        if isinstance(item.get("aggs"), dict) and item.get("aggs"):
            result = backbone_call(
                "es_aggregate", audit=audit, case_id=case_id, case_dir=case_dir,
                aggs=item["aggs"], query=item.get("query"),
            )
            if result.get("error"):
                log.warning("ES aggregation failed: %s", result["error"])
                continue
            buckets = []
            for spec in (result.get("aggregations") or {}).values():
                if isinstance(spec, dict):
                    buckets = spec.get("buckets") or []
                    break
            aggregations.append({
                "aggs": item["aggs"],
                "query": item.get("query") or {},
                "aggregations": result.get("aggregations") or {},
                "next_after_key": result.get("next_after_key"),
                # Legacy-renderer-compatible mirror (no KeyError downstream).
                "field": ", ".join(sorted((item["aggs"] or {}).keys())),
                "distinct": len(buckets),
                "distinct_approximate": False,
                "rows_scanned": 0,
                "top": [
                    {"value": b.get("key"), "count": b.get("doc_count", 0)}
                    for b in buckets[:10]
                ],
                "audit_id": (result.get("provenance") or {}).get("audit_id"),
            })
            queries_executed.append({
                "tool": "es_aggregate",
                "dsl": "es_aggregate " + ", ".join(sorted((item["aggs"] or {}).keys())),
                "why": why,
                "hits": 0,
                "audit_id": (result.get("provenance") or {}).get("audit_id"),
            })
            continue
        if isinstance(item.get("es"), dict) and item["es"]:
            es = item["es"]
            query = es.get("query") if isinstance(es.get("query"), dict) else es
            result = _es_search_all(query or {"match_all": {}}, case_id, audit, case_dir)
            if result.get("error"):
                log.warning("ES query failed: %s", result["error"])
                failures.append(str(result["error"]))
                continue
            for h in result.get("hits") or []:
                loc = (
                    str(h.get("family") or ""),
                    str(h.get("file") or "").replace("\\", "/"),
                    str(h.get("line") or ""),
                )
                if loc not in seen_rows:
                    seen_rows.add(loc)
                    all_hits.append(h)
            queries_executed.append({
                "tool": "es_search",
                "dsl": "es_search " + _compact_query(query),
                "why": why,
                "hits": result.get("total", 0),
                "audit_id": (result.get("provenance") or {}).get("audit_id"),
            })
            continue
        q = str(item.get("dsl") or "").strip()
        if not q:
            continue
        if q.upper().startswith("AGG:"):
            body = q[4:].strip()
            hit_field = re.search(r"field\s*[:=]\s*([A-Za-z0-9_]+)", body, re.IGNORECASE)
            agg_field = hit_field.group(1) if hit_field else "host"
            dsl_part = re.split(r"\|?\s*field\s*[:=]", body, flags=re.IGNORECASE)[0].strip()
            dsl_part = dsl_part.rstrip("|").strip()
            match_all = _looks_like_match_all(dsl_part)
            result = backbone_call(
                "es_aggregate", audit=audit, case_id=case_id, case_dir=case_dir,
                aggs=({"v": {"terms": {"field": agg_field, "size": 15}}}
                      if agg_field else {"v": {"terms": {"field": "host", "size": 15}}}),
                query=None if match_all else _es_from_expr(dsl_part),
            )
            if result.get("error"):
                log.warning("Aggregation failed: %s → %s", q, result["error"])
                continue
            buckets = []
            agg_payload = result.get("aggregations") or {}
            for spec in agg_payload.values():
                if isinstance(spec, dict):
                    buckets = spec.get("buckets") or []
                    break
            aggregations.append({
                "dsl": f"{dsl_part or 'match_all'} field={agg_field}",
                "field": agg_field,
                "distinct": len(buckets),
                "distinct_approximate": False,
                "rows_scanned": 0,
                "top": [
                    {"value": b.get("key"), "count": b.get("doc_count", 0)}
                    for b in buckets[:10]
                ],
                "audit_id": (result.get("provenance") or {}).get("audit_id"),
            })
            queries_executed.append({
                "tool": "es_aggregate",
                "dsl": f"{dsl_part or 'match_all'} field={agg_field}",
                "why": why,
                "hits": 0,
                "audit_id": (result.get("provenance") or {}).get("audit_id"),
            })
        else:
            match_all = _looks_like_match_all(q)
            result = _es_search_all(
                {"match_all": {}} if match_all else _es_from_expr(q),
                case_id, audit, case_dir,
            )
            if result.get("error"):
                log.warning("Query failed: %s → %s", q, result["error"])
                continue
            hits = result.get("hits") or []
            for h in hits:
                # Tuple identity: ':' inside a path/family must not make two
                # distinct rows look the same (EH-8).
                loc = (
                    str(h.get("family") or ""),
                    str(h.get("file") or "").replace("\\", "/"),
                    str(h.get("line") or ""),
                )
                if loc not in seen_rows:
                    seen_rows.add(loc)
                    all_hits.append(h)
            queries_executed.append({
                "tool": "es_search",
                "dsl": q if not q.strip().startswith("{") else "es_search",
                "why": why,
                "hits": result.get("total", 0),
                "audit_id": (result.get("provenance") or {}).get("audit_id"),
            })
    # Honesty: if every planned query failed on the backend, say so — never
    # let an ES outage read as "no evidence".
    if queries and not queries_executed and failures:
        raise RuntimeError(
            "Elasticsearch unavailable — Mode 2/3 require the ES index: "
            + failures[0][:200]
        )
    return all_hits, queries_executed, aggregations


def _gather_helper_context(question: str, audit: AuditWriter,
                           case_dir: Path | None = None) -> tuple[str, str]:
    """RAG methodology + TI context for the answer step.

    Helpers only — evidence comes from the ES index (es_search/es_aggregate).
    RAG gives methodology, TI gives provider verdicts for IOCs mentioned in
    the question or already swept into the case's analysis/ti_context.md.
    Never case evidence (FD-001).
    """
    rag_block = ""
    ti_block = ""
    try:
        from nexus.tools.rag import _get_index

        idx = _get_index()
        if not idx.is_loaded:
            idx.load()
        res = idx.search(query=question[:300], top_k=4)
        lines = []
        for d in (res.get("results") or [])[:4]:
            text = re.sub(r"\s+", " ", str(d.get("text") or ""))[:800]
            src = str(d.get("source") or "unknown")
            lines.append(f"[RAG {src}] {text}")
        rag_block = "\n".join(lines)
    except Exception as exc:  # noqa: BLE001 — helper is optional by design
        log.debug("RAG helper unavailable: %s", exc)
    try:
        from nexus.langgraph.backbone import backbone_call
        from nexus.langgraph.ti_context import extract_iocs

        lines = []
        iocs = extract_iocs([question])
        values = [
            v for kind in ("sha256", "sha1", "md5", "ipv4", "domain", "url")
            for v in (iocs.get(kind) or [])
        ][:3]
        for value in values:
            res = backbone_call("ti_lookup", audit=audit, value=value)
            if isinstance(res, dict) and not res.get("error"):
                lines.append(
                    f"[TI {value}] status={res.get('status', 'n/a')} "
                    f"malicious_count={res.get('malicious_count', 0)}"
                )
        if not lines and case_dir is not None:
            ti_path = Path(case_dir) / "analysis" / "ti_context.md"
            if ti_path.is_file():
                lines.append(ti_path.read_text(encoding="utf-8", errors="replace")[:900])
        ti_block = "\n".join(lines)
    except Exception as exc:  # noqa: BLE001 — TI is optional context
        log.debug("TI helper unavailable: %s", exc)
    return rag_block, ti_block


def _formulate_answer(question: str, model: Any, hits: list[dict[str, Any]],
                      aggregations: list[dict[str, Any]],
                      queries_executed: list[dict[str, Any]],
                      rag_block: str = "",
                      ti_block: str = "", history_block: str = "",
                      case_dir: Path | None = None) -> str:
    """Step 3: LLM reads the actual evidence rows and answers the question.

    Context is packed by the project-wide budget (window × fill, default
    1M × 0.7) — evidence rows outrank helper context, and every pack is
    persisted to analysis/llm_context/ for audit.
    """
    hits_block = _format_hits_for_llm(hits)
    agg_block = ""
    if aggregations:
        agg_block = "\nAggregations (grounded over ALL matched rows):\n" + "\n".join(
            f"  {a['field']}: {a['distinct']} distinct"
            f"{' (approximate)' if a.get('distinct_approximate') else ''} — top: "
            + ", ".join(f"{t['value']}({t['count']})" for t in (a.get("top") or [])[:10])
            for a in aggregations
        )
    exe_list = _extract_tokens(hits, _EXE_RE)
    exe_block = ""
    if exe_list:
        exe_block = (
            "\nDistinct executables observed across ALL matched rows "
            "(deterministic extraction — use this as the authoritative list):\n  "
            + ", ".join(f"{name} ({count})" for name, count in exe_list)
        )
    user_list = _extract_tokens(hits, _USER_RE)
    user_block = ""
    if user_list:
        user_block = (
            "\nUsers/accounts observed in the matched rows (deterministic "
            "extraction; excludes placeholders like 'n/a'):\n  "
            + ", ".join(f"{name} ({count})" for name, count in user_list
                        if name not in ("n/a", "na", "system"))
        )

    system = (
        "You are a DFIR analyst answering the examiner's question based on "
        "ACTUAL evidence rows that were just searched in this case.\n"
        "RULES:\n"
        "- Read the evidence below, then answer the examiner's question in "
        "clear natural language.\n"
        "- FORMAT (important): compact markdown, never a wall of text. For any "
        "list of 3+ rows use a **markdown table** with columns taken from the "
        "row fields (e.g. | Time | Host | Family | Key fields | Detail |). "
        "Use short bold bullets for conclusions and a one-line intro. Only use "
        "plain prose for a short single-fact answer.\n"
        "- When an authoritative extraction or aggregation is provided, USE it "
        "and enumerate its values (e.g. list every executable).\n"
        "- Cite specifics: family, timestamp, hostname, key fields.\n"
        "- Methodology context (RAG) is provided as "
        "HELPERS — use it for interpretation and caveats, never as evidence. "
        "If you lean on it, name the source (e.g. 'per RAG: <source>').\n"
        "- End with a one-line `Sources:` note naming the families/files the "
        "answer is based on.\n"
        "- If there are NO results, say so honestly.\n"
        "- Do NOT invent facts. Do NOT describe your methodology or the JSON "
        "you produced. Do NOT echo raw data structures."
    )
    helper_block = ""
    if rag_block:
        helper_block += f"\nMethodology context (RAG — helper, not evidence):\n{rag_block}\n"
    if ti_block:
        helper_block += f"\nThreat-intel context (helper, not evidence):\n{ti_block}\n"

    # Budget pack: evidence first, then deterministic extractions, then
    # helpers/history. No small caps — the window decides.
    try:
        from nexus.langgraph.prompt_budget import (
            case_window,
            log_usage,
            pack_sections,
            persist_context,
        )

        sections = [
            (0, "evidence_rows", hits_block),
            (1, "deterministic_extractions",
             f"{agg_block}{exe_block}{user_block}".strip()),
            (2, "threat_intel", ti_block),
            (3, "methodology_rag", rag_block),
            (4, "conversation_history", history_block),
        ]
        window = case_window(case_dir) if case_dir is not None else None
        packed, report = pack_sections(sections, window=window)
        if case_dir is not None:
            persist_context(
                Path(case_dir), "mode2-steer-answer", packed, report,
                meta={"question": question[:160]},
            )
        log_usage("mode2-steer-answer", report)
        evidence_block = packed
    except Exception as exc:  # noqa: BLE001 — packing must never break a turn
        log.warning("steer context pack failed (%s) — unbudgeted content", exc)
        evidence_block = (
            f"Evidence rows found ({len(hits)} total):\n{hits_block}\n"
            f"{agg_block}{exe_block}{user_block}{helper_block}"
        )

    try:
        response = model.invoke([
            {"role": "system", "content": system},
            {"role": "user", "content": (
                f"Question: {question}\n\n"
                f"Evidence rows found ({len(hits)} total):\n{evidence_block}\n\n"
                "Answer the question based on this evidence."
            )},
        ])
        return str(getattr(response, "content", str(response)))[:8000]
    except Exception as exc:
        log.warning("Answer formulation failed: %s", exc)
        return ""


def _fast_plan(question: str) -> list[str] | None:
    """Deterministic planner for clear intents (WP 4j.34).

    Skips the LLM plan call (~30-90 s on reasoning models) only when the
    question is a generic list/count ask or contains exact IOCs. ANY specific
    entity (a named executable, a named user, a quoted phrase) means the
    question needs the LLM planner — the fast path must never silently drop
    the examiner's pivot filter.
    """
    q = (question or "").lower().strip()
    if not q:
        return None
    from nexus.langgraph.ti_context import extract_iocs

    iocs = extract_iocs([question])
    ioc_values = [
        v for kind in ("sha256", "sha1", "md5", "ipv4", "domain", "url")
        for v in (iocs.get(kind) or [])
    ][:3]

    # Specific entity markers → LLM planner (filters must be expressible).
    if re.search(
        r"\b[a-z0-9_.-]+\.(exe|dll|sys|ps1|bat|cmd|vbs|js|docx?|xlsx?|pdf|zip|rar|7z)\b", q
    ):
        return None
    if re.search(
        r"\busers?\s+(?!(?:and|or|the|involved|on|from|with|in|who|that)\b)"
        r"[a-z0-9_.\\$-]{2,}",
        q,
    ) or '"' in q:
        return None

    if ioc_values:
        return ioc_values[:_MAX_QUERIES]

    if not re.search(
        r"\b(list|all|which|who|what|how many|count|name|show|involved|fired|seen)\b", q
    ):
        return None

    queries: list[str] = []
    if re.search(r"\b(user|users|account|accounts|username|usernames)\b", q):
        queries.append("AGG:match_all|field:user")
    if re.search(r"\b(machine|machines|host|hosts|computer|computers|endpoint|endpoints)\b", q):
        queries.append("AGG:match_all|field:host")
    if re.search(r"\b(exe|executable|executables|process|processes)\b", q):
        queries.append("exe")
    if re.search(r"\b(alert|alerts|detection|detections|rule|rules|signature)\b", q):
        queries.append("alert")
    if not queries:
        return None
    # A plain row query must accompany aggregations (answer step cites rows).
    if all(x.upper().startswith("AGG:") for x in queries):
        queries.append("match_all")
    return queries[:_MAX_QUERIES]


def _fallback_queries(question: str, families: list[str]) -> list[str]:
    """Deterministic planner used when the LLM is unavailable or fails."""
    words = re.findall(r"[a-zA-Z0-9_.]{3,}", question.lower())
    terms = [w for w in words if w not in _STOP_WORDS]
    queries: list[str] = []
    hinted: set[str] = set()
    for w in words:
        field = _FIELD_HINTS.get(w)
        if field and field not in hinted:
            hinted.add(field)
            queries.append(f"AGG:match_all|field:{field}")
    if terms:
        queries.append(" ".join(terms[:6]))
    if not queries:
        queries = ["match_all"]
    return queries[:_MAX_QUERIES]


def _suggest_followups(question: str, families: list[str],
                       all_hits: list[dict[str, Any]],
                       aggregations: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Deterministic drill-down chips for the next steer turn (4j-H.8).

    Built from what the turn actually surfaced (top host/user/executables),
    never from guesswork — clicking a chip simply asks that question.
    """
    q_low = (question or "").lower().strip()
    chips: list[dict[str, str]] = []

    def add(label: str, text: str) -> None:
        if len(chips) >= 4 or not text.strip():
            return
        if text.lower().strip() == q_low:
            return
        if any(c["label"] == label for c in chips):
            return
        chips.append({"label": label, "question": text})

    hosts: dict[str, int] = {}
    users: dict[str, int] = {}
    for h in all_hits:
        host = str(h.get("host") or "").strip()
        if host:
            hosts[host] = hosts.get(host, 0) + 1
    for a in aggregations:
        target = hosts if a.get("field") == "host" else users if a.get("field") == "user" else None
        if target is None:
            continue
        for t in a.get("top") or []:
            value = str(t.get("value") or "").strip()
            if value:
                target[value] = target.get(value, 0) + int(t.get("count") or 0)

    if hosts:
        top_host = max(hosts, key=lambda k: hosts[k])
        if top_host.lower() not in q_low:
            add(f"Drill into {top_host}", f"What else happened on host {top_host}?")
    exes = _extract_tokens(all_hits, _EXE_RE)
    if exes:
        name = exes[0][0]
        if name.lower() not in q_low:
            add(f"Trace {name}", f"What else did {name} do across the case?")
    if users:
        top_user = max(users, key=lambda k: users[k])
        if top_user.lower() not in q_low:
            add(f"Trace user {top_user}", f"What did user {top_user} do in this case?")
    if "list all users" not in q_low:
        add("List all users", "List all users seen in this case")
    if "list all hosts" not in q_low:
        add("List all hosts", "List all machines and hosts in this case")
    return chips[:4]


def _context_loop_enabled() -> bool:
    """WP 10.53 kill-switch: ``NEXUS_CONTEXT_LOOP=0`` uses the legacy pipeline.

    The switch exists for A/B comparison and as an operational rollback; the
    default is the new bounded tool loop. Delegates to the shared helper.
    """
    from nexus.langgraph.context_loop import context_loop_enabled

    return context_loop_enabled()


def _compact_skill_block(block: str, limit: int) -> str:
    """Take whole lines of the skill/method block up to ``limit`` characters."""
    text = str(block or "")
    if limit <= 0 or not text:
        return ""
    if len(text) <= limit:
        return text
    kept: list[str] = []
    used = 0
    omitted = 0
    for line in text.splitlines():
        if used + len(line) + 1 > limit:
            omitted += 1
            continue
        kept.append(line)
        used += len(line) + 1
    if omitted:
        kept.append(f"({omitted} more procedure line(s) withheld for budget)")
    return "\n".join(kept)


def _steer_skill_context(
    question: str,
    case_dir: Path,
    families: list[str] | None = None,
) -> tuple[list[dict[str, Any]], str]:
    """Presence-aware skills + ATT&CK method block for the steer context loop.

    Uses the shared Mode 2/3 retrieval and procedure renderer so IC-6 holds on
    the live chat surface too: a step whose log source the case does not hold is
    withheld rather than priming a hallucinated query. Any failure degrades to
    no skills, never to invented steps.
    """
    try:
        from nexus.langgraph.query_pack import (
            _present_families,
            playbook_techniques_for_families,
        )
        from nexus.modes.multi_role import (
            WorkOrder,
            _retrieve_skill_refs,
            _skill_procedure_block,
            attack_method_block,
        )

        present = [str(f) for f in (families or []) if str(f).strip()]
        if not present:
            try:
                present = [str(f) for f in _present_families(case_dir) if str(f).strip()]
            except Exception:  # noqa: BLE001 - presence is best-effort
                present = []
        keywords = re.findall(r"[A-Za-z0-9_.-]{3,}", str(question or ""))[:12]
        techniques: list[str] = []
        try:
            techniques = [
                str(t) for t in playbook_techniques_for_families(present) if str(t).strip()
            ][:12]
        except Exception:  # noqa: BLE001 - method block is an enhancement
            techniques = []
        refs = _retrieve_skill_refs(
            present or None,
            keywords,
            limit=3,
            techniques=techniques or None,
        )
        if not refs:
            return [], ""
        order = WorkOrder(
            order_id="steer",
            role="evidence",
            task=str(question or ""),
            skill_refs=refs,
            techniques=tuple(techniques),
        )
        block = _skill_procedure_block(order, case_dir) + attack_method_block(order, case_dir)
        consulted = [
            {
                "skill": str(ref.get("skill") or ""),
                "title": str(ref.get("title") or ""),
                "version": str(ref.get("version") or ""),
                "why": list(ref.get("why") or []),
                "citations": list(ref.get("citations") or []),
            }
            for ref in refs
            if isinstance(ref, dict) and str(ref.get("skill") or "").strip()
        ]
        return consulted, block
    except Exception:  # noqa: BLE001 - skills must never fail the turn
        log.debug("steer skill retrieval failed", exc_info=True)
        return [], ""


def _run_context_loop_turn(
    question: str,
    model: Any,
    history: list[dict[str, str]] | None,
    case_dir: Path,
    on_event: Any = None,
    max_rounds: int = 0,
    families: list[str] | None = None,
) -> dict[str, Any]:
    """The WP 10.53/10.54 path: bounded, audited, model-driven tool loop.

    This replaces pre-retrieved helper context for the model path. Evidence,
    schema, the run record and knowledge are pulled on demand by the model;
    the loop returns a partial result when a budget is exhausted.
    """
    from nexus.langgraph.context_loop import load_loop_budget, run_context_loop
    from nexus.langgraph.prompt_budget import budget_chars, case_window

    case_dir = Path(case_dir)
    audit = AuditWriter("nexus", audit_dir=case_dir / "audit")
    system_prompt = (
        "You are the Mode 2 evidence agent for this case. Answer the examiner's "
        "question using the READ-ONLY tools. Start with es_mappings when the "
        "question needs field knowledge; use es_search for rows, es_aggregate "
        "for counts/distributions, sample_rows to inspect row texture, "
        "run_record before claiming evidence is absent (distinguish never-parsed "
        "from not-found), and rag_search only for methodology. "
        "Answer in compact markdown; for 3+ rows use a markdown table; end with "
        "a Sources line naming the families/files cited. Never invent facts."
    )
    skills_consulted, skill_block = _steer_skill_context(question, case_dir, families)
    if skill_block:
        cap = max(1200, min(12_000, int(budget_chars(case_window(case_dir)) * 0.05)))
        compact = _compact_skill_block(skill_block, cap)
        if compact:
            system_prompt += "\n\n" + compact
    result = run_context_loop(
        case_dir=case_dir,
        case_id=case_dir.name,
        question=question,
        model=model,
        system_prompt=system_prompt,
        task="mode2-steer",
        history=history,
        on_event=on_event,
        budget=load_loop_budget(max_rounds),
        audit=audit,
    )
    tool_calls = result.get("tool_calls") or []
    queries_executed: list[dict[str, Any]] = []
    for call in tool_calls:
        # Only real evidence queries belong in queries_executed — its entries
        # feed the Stage-DRAFT form and "Open in Explore", which expect a DSL /
        # ES query, not a run-record or schema call.
        if str(call.get("tool") or "") not in ("es_search", "es_aggregate"):
            continue
        summary = call.get("summary") or {}
        queries_executed.append({
            "tool": str(call.get("tool") or ""),
            "dsl": _compact_query(call.get("args") or {}),
            "why": str(call.get("why") or ""),
            "hits": int(summary.get("total") or summary.get("returned") or 0),
            "audit_id": str(call.get("audit_id") or ""),
        })
    hits = result.get("hits") or []
    aggregations = result.get("aggregations") or []
    families = sorted({str(h.get("family") or "") for h in hits if h.get("family")})
    followups = _suggest_followups(question, families, hits, aggregations)
    return {
        "reply": result.get("reply", ""),
        "queries_executed": queries_executed,
        "total_hits": len(hits),
        "rows_scanned": 0,
        "aggregations": aggregations,
        "hits": hits,
        "turns": int(result.get("rounds") or 0),
        "confidence": (
            "low" if result.get("partial") or not hits else "medium"
        ),
        "stages": result.get("stages") or [],
        "followups": followups,
        "timings_ms": result.get("timings_ms") or {},
        "partial": bool(result.get("partial")),
        "partial_reason": str(result.get("partial_reason") or ""),
        "finish_reason": str(result.get("finish_reason") or ""),
        "tool_calls": tool_calls,
        "loop_audit_id": result.get("audit_id"),
        "skills_consulted": skills_consulted,
    }


@egress_bound
def run_steer_agent(
    case_dir: Path,
    question: str,
    model: Any = None,
    history: list[dict[str, str]] | None = None,
    max_turns: int = 0,  # the round cap for this turn; 0 = the env default
    on_event: Any = None,
) -> dict[str, Any]:
    """Conversational Mode 2 agent: NL → plan → execute → answer.

    Returns {reply, queries_executed, total_hits, aggregations, hits,
    timings_ms, stages} on success. The timings/stages fields feed the UI's
    progress line (4j.33) so an examiner sees where the turn spends time.
    """
    import time as _time

    from nexus.langgraph.backbone import backbone_call

    case_dir = Path(case_dir)
    case_id = case_dir.name
    audit = AuditWriter("nexus")
    stages: list[dict[str, Any]] = []

    def _stage(name: str, started: float, detail: str = "") -> None:
        stages.append({
            "stage": name,
            "ms": round((_time.monotonic() - started) * 1000),
            "detail": detail[:200],
        })

    # ── Evidence landscape (deterministic — no LLM needed) ──
    t0 = _time.monotonic()
    mappings = backbone_call("index_mappings", audit=audit, case_id=case_id, case_dir=case_dir)
    _stage("index_mappings", t0, str(mappings.get("error") or ""))
    if mappings.get("error"):
        return {"error": mappings["error"],
                "reply": f"Cannot access evidence: {mappings['error']}",
                "queries_executed": [], "total_hits": 0, "turns": 0,
                "confidence": "low", "stages": stages,
                "timings_ms": {"index_mappings": stages[-1]["ms"]}}

    families = mappings.get("families") or []
    family_rows = {str(k): int(v or 0) for k, v in (mappings.get("family_rows") or {}).items()}
    family_fields = {
        str(k): [str(f) for f in (v or [])]
        for k, v in (mappings.get("family_fields") or {}).items()
    }

    # ── Resolve the LLM (absent/broken config must not kill the turn) ──
    from nexus.langgraph.llm_pipeline import get_model

    if model is not None:
        llm = model
    else:
        try:
            llm = get_model()
        except Exception as exc:  # noqa: BLE001 — no LLM is a supported mode
            log.warning("steering: LLM unavailable (%s) — deterministic path", exc)
            llm = None
    history_context = _history_block(history)

    # ── WP 10.53/10.54: model-driven bounded tool loop ──
    # The model discovers the schema, pulls schema/ledger/RAG/rows on
    # demand and returns a partial result on budget expiry. The legacy
    # 3-step pipeline below remains the deterministic fallback (no model or
    # a loop failure), never the primary path.
    if llm is not None and _context_loop_enabled():
        try:
            loop_result = _run_context_loop_turn(
                question, llm, history, case_dir, on_event=on_event,
                max_rounds=max_turns,
                families=[f for f in families if int(family_rows.get(f, 0) or 0) > 0],
            )
            if loop_result.get("reply"):
                return loop_result
        except Exception as exc:  # noqa: BLE001 — legacy fallback must survive
            log.warning("context loop failed (%s) — legacy 3-step fallback", exc)

    # ── Step 1: plan queries ──
    t0 = _time.monotonic()
    queries: list[dict[str, str]] = []
    planned_by = "llm"
    fast = _fast_plan(question)
    if fast:
        queries = _norm_query_items(fast, "deterministic fast-path intent")
        planned_by = "deterministic"
    elif llm is not None:
        queries = _plan_queries(
            question, llm, families, family_rows, family_fields, history_context,
            vocabulary=_case_entity_vocabulary(case_dir),
        )
        if not queries:
            planned_by = "fallback"
    if not queries:
        planned_by = "fallback"
        queries = _norm_query_items(
            _fallback_queries(question, families), "deterministic keyword fallback"
        )
    def _label(q: dict[str, Any]) -> str:
        if q.get("aggs"):
            return "es_aggregate " + ", ".join(sorted((q["aggs"] or {}).keys()))
        if q.get("es"):
            return "es_search " + _compact_query(
                (q["es"] or {}).get("query") or q["es"]
            )
        return str(q.get("dsl") or "")

    if queries and all(str(q.get("dsl") or "").upper().startswith("AGG:") for q in queries):
        extra = [
            {"dsl": q, "why": "row evidence to accompany the aggregation"}
            for q in _fallback_queries(question, families)
            if not q.upper().startswith("AGG:")
        ]
        queries = (queries + extra)[:_MAX_QUERIES]
    _stage("plan", t0, f"{planned_by}: " + "; ".join(_label(q) for q in queries[:4]))

    # ── Step 2: execute ──
    t0 = _time.monotonic()
    all_hits, queries_executed, aggregations = _execute_queries(
        queries, case_id, audit, case_dir)
    _stage("execute", t0,
           f"{len(queries_executed)} quer(ies), {len(all_hits)} hits")

    # ── Step 3: answer ──
    followups = _suggest_followups(question, families, all_hits, aggregations)
    if not all_hits and not aggregations:
        searched = ", ".join(f for f in families if family_rows.get(f, 0) > 0) or "none"
        reply = (
            f"No evidence found for '{question[:100]}'. "
            f"Indexed families searched: {searched} "
            f"({sum(family_rows.values())} rows total; queries run: "
            f"{len(queries_executed)}). Try different search terms."
        )
        return {
            "reply": reply, "queries_executed": queries_executed,
            "total_hits": 0, "aggregations": [], "turns": 2,
            "confidence": "low", "stages": stages, "followups": followups,
            "timings_ms": {s["stage"]: s["ms"] for s in stages},
            # No model means no interpretation: say so, as the context-loop
            # path does with the same value. Without it a client cannot tell a
            # deterministic reply from a model answer (register D20 finding).
            "finish_reason": "model_error" if llm is None else "",
            "partial": llm is None,
            "partial_reason": "no model configured" if llm is None else "",
            "skills_consulted": [],
        }

    reply = ""
    rag_block = ""
    ti_block = ""
    if llm is not None:
        t0 = _time.monotonic()
        rag_block, ti_block = _gather_helper_context(question, audit, case_dir)
        _stage("helpers", t0,
               f"rag={len(rag_block)} ti={len(ti_block)} chars")
        t0 = _time.monotonic()
        reply = _formulate_answer(
            question, llm, all_hits, aggregations, queries_executed,
            rag_block, ti_block, history_context, case_dir,
        )
        _stage("answer", t0, f"{len(reply)} chars")
    if not reply:
        # Deterministic fallback — format the evidence rows directly
        reply = (
            f"Found {len(all_hits)} evidence row(s) from "
            f"{len(queries_executed)} query/queries.\n\n"
            + _format_hits_for_llm(all_hits)
        )
        if aggregations:
            reply += "\n\n" + "\n".join(
                f"Aggregation [{a['field']}]: {a['distinct']} distinct — "
                + ", ".join(f"{t['value']}({t['count']})" for t in (a.get("top") or [])[:5])
                for a in aggregations
            )

    agg_rows = max((int(a.get("rows_scanned") or 0) for a in aggregations), default=0)
    return {
        "reply": reply,
        "queries_executed": queries_executed,
        # Distinct rows returned (deduped); aggregation scans are reported
        # separately so the two units are never conflated.
        "total_hits": len(all_hits),
        "rows_scanned": agg_rows,
        "aggregations": aggregations,
        "hits": all_hits,
        "turns": 2,
        # The deterministic fallback formats the rows itself; that is a low
        # confidence result, not a medium one, and with no model it must not
        # present itself as an interpretation at all (register D20 finding).
        "confidence": "low" if llm is None else "medium",
        "stages": stages,
        "followups": followups,
        "timings_ms": {s["stage"]: s["ms"] for s in stages},
        "finish_reason": "model_error" if llm is None else "",
        "partial": llm is None,
        "partial_reason": "no model configured" if llm is None else "",
        "skills_consulted": [],
    }
