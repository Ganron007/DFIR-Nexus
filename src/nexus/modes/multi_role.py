"""Mode 2 — Multi-role agent runtime — M1/M2/M5 foundation.

This module is the real agentic execution layer, not the old
``run_orchestrator`` simulation:

- **Roles** are data (``AgentRole``): scoped read-only tool allowlists, system
  prompt, budget, and fallback behaviour.
- **Work orders** are the examiner-visible unit of agent work (``WorkOrder``):
  task, family, priority tools, expected artifact/event IDs, acceptance,
  negative-evidence rule and a bounded budget.
- **Workers** execute through the shared ``run_context_loop`` (WP 10.53/10.54):
  every tool call is audited through ``backbone_call``, budget expiry returns
  partial results, and no role can stage or approve a finding.
- **Events** use one envelope (``run_id``/``turn_id``/``agent_id``/``call_id``/
  ``input_call_ids``) persisted to ``analysis/mode2_runs/<run_id>.jsonl`` and
  streamed through an optional callback (SSE/CLI consume the same events).
- **Supervisor** is a LangGraph ``StateGraph``: director -> worker(s) ->
  verifier -> synthesis -> finalize, with persistent run state and bounded
  loops. Deterministic fallbacks exist for every role.

No hidden chain-of-thought is recorded: plans, tool calls, hypotheses, notes,
decisions and outputs only.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from nexus.audit import AuditWriter
from nexus.langgraph.case_index import elasticsearch_ready
from nexus.langgraph.context_loop import LoopBudget, _call_model, run_context_loop
from nexus.langgraph.model_json import loads_model_json
from nexus.langgraph.prompt_budget import budget_chars, case_window
from nexus.llm.egress import egress_bound
from nexus.utils import atomic

log = logging.getLogger(__name__)

_MODE2_DIR = "analysis/mode2_runs"


def _env_int(name: str, default: int, *, low: int, high: int) -> int:
    try:
        value = int(os.environ.get(name, "") or default)
    except (TypeError, ValueError):
        value = default
    return max(low, min(value, high))


def _env_float(name: str, default: float, *, low: float, high: float) -> float:
    try:
        value = float(os.environ.get(name, "") or default)
    except (TypeError, ValueError):
        value = default
    return max(low, min(value, high))


def mode2_loop_budget(case_dir: Path | None = None) -> LoopBudget:
    """Per-agent tool budget for a Mode 2 (multi-role) investigation.

    Rounds, calls and seconds are env-tunable and large enough for a
    cross-family corroboration pass. The character ceiling is the case
    context window (``NEXUS_LLM_CONTEXT_WINDOW`` × fill ratio), not a
    fixed few-thousand-character slice. Convergence and examiner stop
    end the run; this budget must not.
    """
    window = case_window(case_dir) if case_dir is not None else None
    return LoopBudget(
        rounds=_env_int("NEXUS_MODE2_ROUNDS", 24, low=1, high=80),
        seconds=_env_float("NEXUS_MODE2_SECONDS", 1800.0, low=30.0, high=7200.0),
        calls=_env_int("NEXUS_MODE2_CALLS", 48, low=1, high=200),
        call_chars=budget_chars(window),
    )


def _pack(text: str, case_dir: Path | None = None) -> str:
    """Keep investigation text up to the context-window budget."""
    window = case_window(case_dir) if case_dir is not None else None
    limit = budget_chars(window)
    body = text or ""
    if len(body) <= limit:
        return body
    return body[:limit] + "\n…[truncated at context-window budget]"


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _short(text: Any, limit: int = 500) -> str:
    return " ".join(str(text or "").split())[:limit]


#: How a worker or seat settles an open question (D208). One contract for Modes 2 and 3 (Part 12 FM-9):
#: a question is answered by its id, never by a later note whose text happens to contain it.
QUESTION_STATUSES = ("answered", "unanswerable", "duplicate")
QUESTION_ID_RE = re.compile(r"\bQ[0-9a-f]{6}\b", re.IGNORECASE)
QUESTION_CONTRACT = (
    'For an open question listed with its id that your work settles, return "question_dispositions":'
    '[{"question":"<its id>","status":"' + "|".join(QUESTION_STATUSES) + '","basis":"one clause",'
    '"audit_ids":["..."]}]: answered cites the calls that answer it, duplicate names in basis the question '
    'it repeats.'
)


def norm_key(value: Any) -> str:
    return " ".join(str(value or "").split()).lower()


def question_id(text: Any) -> str:
    """An open question's id: the same in every round, resume and order."""
    return "Q" + hashlib.sha1(norm_key(text).encode("utf-8")).hexdigest()[:6]


def settled_question_ids(parsed: Any) -> set[str]:
    """The question ids a worker's or seat's ``question_dispositions`` settle; an answer must cite calls."""
    settled: set[str] = set()
    for disp in (parsed.get("question_dispositions") or []) if isinstance(parsed, dict) else []:
        if not isinstance(disp, dict):
            continue
        status = str(disp.get("status") or "").strip().lower()
        if status not in QUESTION_STATUSES or (status == "answered" and not disp.get("audit_ids")):
            continue
        named = str(disp.get("question") or "")
        match = QUESTION_ID_RE.search(named)
        settled.add(("Q" + match.group(0)[1:].lower()) if match else question_id(named))
    return settled


_STOPWORDS = {
    "what", "when", "where", "which", "who", "whom", "whose", "why", "how",
    "does", "did", "was", "were", "has", "have", "had", "the", "and", "for",
    "with", "from", "into", "onto", "over", "under", "that", "this", "these",
    "those", "case", "evidence", "investigate", "trace", "check", "find",
    "look", "show", "tell", "about", "there", "their", "then", "than",
}


def _investigative_extras(
    case_dir: Path,
    *,
    allowed_tools: Sequence[str] | None = None,
) -> str:
    """The case field sheet + the ES query protocol, for every worker prompt.

    WO-R1F item 2b: measured in SC1, the per-case field catalog appeared in 0 of
    91 model calls, so the model guessed column names and a quarter of its queries
    were rejected. Both blocks are small (the sheet is capped at 4 KB) and are
    added to every investigative prompt — Mode 1's loop, every Mode 2 role and
    every Mode 3 seat.
    """
    out = ""
    try:
        from nexus.langgraph.field_catalog import field_sheet_block

        sheet = field_sheet_block(case_dir)
        if sheet:
            out += sheet + "\n\n"
    except Exception:  # noqa: BLE001 — a prompt extra must never break a run
        pass
    try:
        from nexus.langgraph.query_normalize import query_protocol_block

        proto = query_protocol_block(allowed_tools=allowed_tools)
        if proto:
            out += proto + "\n\n"
    except Exception:  # noqa: BLE001
        pass
    # D212: a machine renamed over its life is one host. Every mode read its names as separate hosts.
    try:
        from nexus.analysis.host_identity import host_identity_block

        block = host_identity_block(case_dir)
        if block:
            out += block + "\n\n"
    except Exception:  # noqa: BLE001
        pass
    # D224: what the examiner says the responders did, so no mode reads the acquisition as the incident.
    try:
        from nexus.langgraph.case_intake import responder_block

        block = responder_block(case_dir)
        if block:
            out += block + "\n\n"
    except Exception:  # noqa: BLE001
        pass
    # Surface relevant DET dictionary caveats/indicators for case leads & techniques when present.
    try:
        leads_file = Path(case_dir) / "analysis" / "leads.jsonl"
        if leads_file.is_file():
            from nexus.knowledge.attack_needles import extract_techniques
            from nexus.knowledge.loader import det_for

            fams: set[str] = set()
            techs: set[str] = set()
            for raw in leads_file.read_text(encoding="utf-8", errors="replace").splitlines()[:60]:
                if not raw.strip():
                    continue
                row = json.loads(raw)
                if row.get("family"):
                    fams.add(str(row["family"]))
                for t in row.get("techniques") or []:
                    techs.add(str(t))
                for t in extract_techniques(str(row.get("subject") or "") + " " + str(row.get("detail") or "")):
                    techs.add(t)
            det_entries = det_for(families=sorted(fams), techniques=sorted(techs), limit=4) if (fams or techs) else []
            if det_entries:
                lines = ["DOMAIN DETECTION NOTES (DET — methodology/caveats, NOT evidence):"]
                for entry in det_entries:
                    lines.append(
                        f"- {entry.get('name', entry.get('id', ''))}: "
                        f"{str(entry.get('look_for') or '').strip()[:220]} "
                        f"[Caveat: {str(entry.get('caveats') or '').strip()[:160]}]"
                    )
                out += "\n".join(lines)[:1600] + "\n\n"
    except Exception:  # noqa: BLE001
        pass
    return out


def _digest_summary(digest: dict[str, Any], *, limit: int = 2400) -> str:
    """What every Mode 2 worker is handed (WO-R1F item 7c, D467): the case facts, whole, and the top leads.

    The case facts are rendered as Mode 1's digest renders them (`case_digest.case_facts_markdown`: scope,
    timestamp coverage, parser ledger with the lane's caveats, alert surface) and are never cut: the alerts are
    the set every mode answers. The top-leads block keeps whole lines up to ``limit`` characters and says how
    many it left out. Never raises on a thin digest.
    """
    if not isinstance(digest, dict):
        return ""
    from nexus.langgraph.case_digest import case_facts_markdown, lead_citation

    facts = case_facts_markdown(digest)
    parts = [facts] if facts else []
    leads = digest.get("top_leads") or []
    lines: list[str] = []
    for lead in leads[:20]:
        # The digest's leads carry their level at the top; reading only `extra` dropped every
        # [CRIT]/[HIGH] tag from the Mode 2 worker prompts.
        level = str(lead.get("level") or (lead.get("extra") or {}).get("level") or "").upper()
        tag = f"[{level}] " if level else ""
        lines.append(f"- {tag}{lead.get('subject', '')}: "
                     f"{str(lead.get('detail') or '')[:160]}{lead_citation(lead)}")
    # Whole lines only: a slice at `limit` used to cut a lead mid-line, and its citation with it.
    kept: list[str] = []
    size = 0
    for line in lines:
        if size + 1 + len(line) > limit:
            break
        kept.append(line)
        size += 1 + len(line)
    if len(kept) < len(lines):
        kept.append(f"(+{len(lines) - len(kept)} more line(s) not shown here)")
    if kept:
        parts.append(f"TOP LEADS ({len(leads)}):\n" + "\n".join(kept))
    return "\n\n".join(parts)


def _result_pivots(parsed: dict[str, Any]) -> list[str]:
    """The declared entities carried by one result, shared by replanning and context routing."""
    entities = [" ".join(str(ent).split()) for ent in parsed.get("entities") or [] if str(ent).strip()]
    for candidate in (parsed.get("candidate_findings") or parsed.get("findings") or []):
        if isinstance(candidate, dict):
            entities.extend(" ".join(str(candidate.get(key)).split()) for key in ("host", "affected_account")
                            if candidate.get(key))
    return entities


def _followup_sources(
    state: dict[str, Any], questions: list[str], pivots: list[str], titles: list[str],
) -> tuple[str, ...] | None:
    """Explicit origins of dispatched work; unbound legacy work retains the broader run context."""
    qids = {m.group(0).lower() for q in questions if (m := QUESTION_ID_RE.search(q))}
    entities = {norm_key(p) for p in pivots}
    claims = {_title_key({"title": title}) for title in titles}
    found_q: set[str] = set()
    found_p: set[str] = set()
    found_c: set[str] = set()
    origins: set[str] = set()
    for result in state.get("results") or []:
        parsed = result.get("parsed") or {}
        refs = {question_id(q).lower() for q in parsed.get("next_questions") or []}
        refs.update(m.group(0).lower() for q in parsed.get("next_questions") or []
                    for m in QUESTION_ID_RE.finditer(str(q)))
        qp = qids & refs
        ep = entities & {norm_key(p) for p in _result_pivots(parsed)}
        cp = claims & {_title_key(c) for c in (parsed.get("candidate_findings") or parsed.get("findings") or [])
                       if isinstance(c, dict)}
        if qp or ep or cp or (claims and result.get("role") == "verifier"):
            origins.add(str(result.get("order_id") or ""))
        found_q.update(qp)
        found_p.update(ep)
        found_c.update(cp)
    if qids - found_q or entities - found_p or claims - found_c:
        return None
    return tuple(dict.fromkeys(str(r.get("order_id")) for r in state.get("results") or []
                               if r.get("order_id") in origins))


def _previous_results_for_order(state: dict[str, Any], order: WorkOrder) -> list[dict[str, Any]]:
    """Follow-up dependencies, or a family's work and the run's cross-family perspectives."""
    results = list(state.get("results") or [])
    if order.source_orders is not None:
        return [r for r in results if r.get("order_id") in order.source_orders]
    if not order.family:
        return results
    orders = {o["order_id"]: o for o in state.get("orders") or [] if isinstance(o, dict)}
    return [r for r in results if r.get("order_id") not in orders
            or norm_key(orders[r["order_id"]].get("family")) == norm_key(order.family)
            or orders[r["order_id"]].get("role") in {"correlation", "pattern"}]


def _replan_inputs(state: dict[str, Any]) -> tuple[list[str], list[str]]:
    """A worker's open questions, by id, and new pivot entities (WO-R1F item 7c).

    Read from the results already on the state — the same `parsed` bodies the
    assess node counts. A question is settled by a later worker's
    ``question_dispositions`` naming its id (Part 12 FM-9: it used to count as
    answered when any note's text contained it). An entity a later worker
    already used is not pivoted on twice. Each open question is returned as
    ``"<id>: <text>"`` so the follow-up order can be answered by id.
    """
    questions: dict[str, str] = {}
    settled: set[str] = set()
    entities: list[str] = []
    seen_entities: set[str] = set()
    orders = {o["order_id"]: o for o in state.get("orders") or [] if isinstance(o, dict) and o.get("order_id")}
    consumed: set[str] = set()
    investigated: set[str] = set()
    for result in state.get("results") or []:
        # Assignment is structured run state, never guessed from the worker's prose. A
        # failed, partial or blind order has not completed its assigned pivot work.
        if (result.get("status") == "ok" and not result.get("partial")
                and (result.get("hits") or any(c.get("read_evidence") for c in result.get("tool_calls") or []))):
            order = orders.get(result.get("order_id"), {})
            consumed.update(norm_key(ent) for ent in order.get("pivot_entities") or [])
            # A single-subject order explicitly completed that lead. A batch
            # order does not prove every listed subject was investigated.
            lead_subjects = order.get("lead_subjects") or []
            if len(lead_subjects) == 1:
                investigated.update(norm_key(ent) for ent in lead_subjects)
        parsed = result.get("parsed") or {}
        if not isinstance(parsed, dict):
            continue
        for q in parsed.get("next_questions") or []:
            text = " ".join(str(q).split())
            named = {"Q" + found[1:].lower() for found in QUESTION_ID_RE.findall(text)}
            if not text or named & questions.keys():
                continue  # it restates a question already open
            questions.setdefault(question_id(text), text)
        settled |= settled_question_ids(parsed)
        entities.extend(_result_pivots(parsed))
    open_q = [f"{qid}: {text}" for qid, text in questions.items() if qid not in settled]
    pivots: list[str] = []
    for ent in entities:
        key = norm_key(ent)
        if key in seen_entities or key in consumed or key in investigated:
            continue
        seen_entities.add(key)
        pivots.append(ent)
    return open_q[:8], pivots[:8]


def _question_keywords(question: str, limit: int = 12) -> list[str]:
    """Cheap keyword extraction for skill retrieval (no model call)."""
    words = re.findall(r"[a-zA-Z0-9_\-]{4,}", str(question or "").lower())
    out: list[str] = []
    for word in words:
        if word in _STOPWORDS or word in out:
            continue
        out.append(word)
        if len(out) >= limit:
            break
    return out


def _skill_lookup() -> dict[str, dict[str, Any]]:
    """All registered skills by id; {} when unavailable."""
    try:
        from nexus.knowledge.loader import get_skills

        return {
            str(skill.get("skill")): skill
            for skill in get_skills()
            if str(skill.get("skill") or "").strip()
        }
    except Exception:  # noqa: BLE001 — skills are an enhancement, not a gate
        log.debug("skill lookup failed", exc_info=True)
        return {}


# M3.2 — every shipped skill belongs to one supervisor role. Artifact
# procedures are evidence work; cross-source sequencing is correlation;
# attack-class procedures are pattern work. A skill missing from this map
# is an orphan and the mapping test fails.
SKILL_ROLES: dict[str, str] = {
    "windows_event_log_analysis": "evidence",
    "registry_artifact_analysis": "evidence",
    "usb_device_intrusion": "evidence",
    "lnk_jumplist_analysis": "evidence",
    "execution_artifact_analysis": "evidence",
    "deleted_file_recovery": "evidence",
    "browser_artifact_analysis": "evidence",
    "mft_file_activity": "evidence",
    "memory_process_analysis": "evidence",
    "email_phishing": "evidence",
    "windows_data_hiding": "evidence",
    "malware_analysis_triage": "evidence",
    "macos_forensics": "evidence",
    "mobile_forensics": "evidence",
    "ics_ot_forensics": "evidence",
    "container_forensics": "evidence",
    "cloud_identity_forensics": "evidence",
    "evidence_acquisition_handling": "evidence",
    "timeline_construction": "correlation",
    "ir_scoping_and_leads": "correlation",
    "network_session_analysis": "correlation",
    "lateral_movement": "correlation",
    "powershell_abuse": "pattern",
    "exfiltration": "pattern",
    "execution_anomaly": "pattern",
    "lsass_credential_access": "pattern",
    "sam_ntds_credential_theft": "pattern",
    "linux_compromise": "pattern",
    "ad_credential_attacks": "pattern",
    "webshell_investigation": "pattern",
    "persistence": "pattern",
    "log_clearing": "pattern",
    "impact_ransomware": "pattern",
    "initial_access": "pattern",
    "discovery_recon": "pattern",
    "defense_evasion": "pattern",
    "c2_beaconing": "pattern",
}


def skill_role(skill_id: str) -> str:
    """Role that owns a skill. Unknown ids raise — no silent orphan."""
    role = SKILL_ROLES.get(str(skill_id or "").strip())
    if role not in ROLES:
        raise KeyError(f"skill {skill_id!r} has no agent role")
    return role


def _retrieve_skill_refs(
    families: list[str],
    keywords: list[str],
    limit: int = 3,
    techniques: list[str] | None = None,
    family_groups: list[set[str]] | None = None,
) -> list[dict[str, Any]]:
    """Ranked skill provenance for a work order (M3.2).

    Returns ``[{skill, title, version, score, why, citations, mitre}]`` —
    the exact procedure version an agent may follow. A failure to load skills
    degrades to no skills, never to invented steps.

    WO-R1F-M3 item 6: when a lead hypothesis seat carries the lead's ATT&CK
    technique ids (`techniques`), skills are ranked by those techniques first,
    so the seat follows the procedure for the lead's own behaviour, not just
    the family's. Without `techniques` the ranking falls back to family +
    keywords as before.
    """
    try:
        from nexus.knowledge.skills import retrieve_skills

        refs = retrieve_skills(
            families=families,
            keywords=keywords,
            techniques=techniques,
            limit=limit,
            family_groups=family_groups,
        )
        for ref in refs:
            try:
                ref["role"] = skill_role(str(ref.get("skill") or ""))
            except KeyError:
                ref["role"] = ""
        return refs
    except Exception:  # noqa: BLE001
        log.debug("skill retrieval failed", exc_info=True)
        return []


def _skill_family_groups(
    evidence_groups: list[dict[str, Any]] | None,
    sources: Sequence[str] | None,
) -> list[set[str]] | None:
    """Measured evidence groups for a seat/work order, falling back to the case.

    A cross-family seat (family "") or a lead whose family is not an indexed
    source used to receive an empty group list. `_ranked_skills` then saw no
    families, inferred the case platform as ``any``, and matched cross-platform
    skills by keyword (GH-003 selected `container_forensics` and
    `linux_compromise` on a Windows EVTX case). Selection broadens to the whole
    case so platform and family evidence still constrain retrieval.
    """
    if evidence_groups is None:
        return None
    from nexus.knowledge.family_registry import selection_groups

    wanted = [str(s) for s in (sources or ()) if str(s).strip()]
    selected = selection_groups(evidence_groups, wanted) if wanted else []
    return selected or selection_groups(evidence_groups)


def _case_family_groups(case_dir: Path, sources: list[str]) -> list[set[str]] | None:
    """Measured groups for follow-up work orders on this case."""
    from nexus.langgraph.backbone import backbone_call

    index = backbone_call("index_mappings", audit=AuditWriter("nexus", audit_dir=case_dir / "audit"),
                          case_id=case_dir.name, case_dir=case_dir)
    if index.get("error"):
        raise RuntimeError(f"index_mappings failed: {index['error']}")
    groups = index.get("evidence_groups")
    if not isinstance(groups, list):
        raise RuntimeError("index mappings did not return measured evidence groups")
    # Whole-case groups: a follow-up order focused on one family still ranks
    # procedures against the case's complete evidence/platform.
    return _skill_family_groups(groups, None)


# ---------------------------------------------------------------------------
# Event envelope (M5.1)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AgentEvent:
    """One observable run event (never hidden reasoning)."""

    event_id: str
    ts: str
    run_id: str
    event_type: str
    actor: str
    turn_id: str = ""
    agent_id: str = ""
    call_id: str = ""
    parent_call_id: str = ""
    tool: str = ""
    why: str = ""
    audit_id: str = ""
    status: str = ""
    detail: str = ""
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def new_event(
    run_id: str,
    event_type: str,
    *,
    actor: str = "system",
    turn_id: str = "",
    agent_id: str = "",
    call_id: str = "",
    parent_call_id: str = "",
    tool: str = "",
    why: str = "",
    audit_id: str = "",
    status: str = "",
    detail: str = "",
    data: dict[str, Any] | None = None,
) -> AgentEvent:
    return AgentEvent(
        event_id=f"evt-{uuid4().hex[:16]}",
        ts=_now(),
        run_id=run_id,
        event_type=str(event_type)[:80],
        actor=str(actor)[:40],
        turn_id=str(turn_id)[:40],
        agent_id=str(agent_id)[:60],
        call_id=str(call_id)[:40],
        parent_call_id=str(parent_call_id)[:40],
        tool=str(tool)[:80],
        why=_short(why, 200),
        audit_id=str(audit_id)[:80],
        status=str(status)[:40],
        detail=_short(detail, 400),
        data=data or {},
    )


class EventSink:
    """Persist + optionally stream run events (M5.1/M5.3)."""

    def __init__(self, case_dir: Path, run_id: str,
                 callback: Callable[[dict[str, Any]], None] | None = None):
        self.case_dir = Path(case_dir)
        self.run_id = run_id
        self.callback = callback
        self.path = self.case_dir / _MODE2_DIR / f"{run_id}.jsonl"
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def emit(self, event: AgentEvent) -> None:
        payload = event.to_dict()
        try:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(payload, default=str) + "\n")
        except OSError as exc:  # noqa: BLE001 — observability must not kill a run
            log.warning("run event write failed: %s", exc)
        if self.callback is not None:
            try:
                self.callback(payload)
            except Exception:  # noqa: BLE001 — streaming must not kill a run
                log.debug("run event callback failed", exc_info=True)


# ---------------------------------------------------------------------------
# Roles (M2.1)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AgentRole:
    name: str
    description: str
    tools: tuple[str, ...]
    system_prompt: str
    #: Who the role is and how it works, with no return format: a Mode 3 seat defines its own
    #: output object, and Mode 2's schema in its system message contradicted it (D231).
    brief: str = ""
    max_rounds: int = 24
    max_calls: int = 48
    max_seconds: float = 1800.0

    def budget(self) -> LoopBudget:
        """Shared investigation budget. The context window is the character cap."""
        return mode2_loop_budget()


_EVIDENCE_BRIEF = (
    "You are an evidence agent. Answer the work order using ONLY the "
    "read-only tools for this case. Start from the assigned family, "
    "but check other families when corroboration is needed. Always use "
    "run_record before claiming something is absent. Do not invent evidence; "
    "a zero-hit search is not negative evidence until run_record shows the parser ran."
)
_CORRELATION_BRIEF = (
    "You are the correlation agent. Given the evidence notes, identify "
    "entities that appear across families and temporal chains worth "
    "investigating. Verify each link with a tool call before asserting it. "
    "A corroborated link MUST cite at least two distinct audit_ids whose "
    "returned rows come from at least two independent indexed artifact "
    "families; name both families and the shared entity/time relation. "
    "Re-summarizing one family is not cross-family corroboration."
)
_PATTERN_BRIEF = (
    "You are the pattern agent. Map the activity the evidence and correlation work established to MITRE "
    "ATT&CK techniques (and to the Insider Threat Matrix when the work order says the examiner names an "
    "insider case) through rag_search, and verify each technique's required evidence rows exist with "
    "es_search/es_aggregate. Map established activity only; mapping is a reporting step, not a hunt. Do not "
    "force a technique when the required evidence is missing. When you claim cross-family corroboration, "
    "cite distinct audit_ids from at least two independent artifact families and name them."
)
_VERIFIER_BRIEF = (
    "You are the verifier. Re-check each claim you are given with tools and classify "
    "it confirmed, inferred or refuted. A refuted claim must state the counter-evidence. "
    # D238: a confirmation is grounded as a refutation is (D42).
    "A confirmed claim's basis names only events (a log and event id) its audit_ids returned."
)

ROLES: dict[str, AgentRole] = {
      "evidence": AgentRole(
          name="evidence",
          description="Family-scoped evidence retrieval and hypothesis testing.",
          tools=("es_mappings", "es_search", "es_aggregate", "sample_rows", "run_record",
                 "check_file", "check_scheduled_task", "check_process_tree", "check_service",
                 "check_hash", "check_autorun", "check_registry", "analyze_filename_triage",
                 "check_lolbin", "check_hijackable_dll", "deobfuscate_command",
                 "check_driver", "check_lots_domain", "check_loobin",
                 # IC-12: the method knowledge (how to read a 4648, an SI<FN, a type-9 logon) for the
                 # seats that read the rows; run 4's evidence seats could not ask it.
                 "rag_search"),
        brief=_EVIDENCE_BRIEF,
        system_prompt=(
            _EVIDENCE_BRIEF + " Return JSON: "
            '{"notes":[{"statement":"...","evidence":["family/file:line ..."],'
            '"audit_ids":["..."]}],"entities":["..."],'
            '"candidate_findings":[{"title":"...","observation":"...",'
            '"interpretation":"...","benign_alternative":"...","refutation":"...",'
            '"confidence":"LOW|MEDIUM|HIGH",'
            '"severity":"LOW|MEDIUM|HIGH|CRITICAL",'
            '"audit_ids":["..."]}],"coverage":{"checked":["..."],'
            '"not_checked":["..."]},"next_questions":["..."],"question_dispositions":[...]}. '
            + QUESTION_CONTRACT + " "
            "A candidate is one positive, evidence-backed security claim (compromise, C2, delivery, "
            "suspicious execution, persistence, or anomaly). NEVER emit negative findings ('No DNS tunneling', "
            "'No lateral movement'), parser/timestamp/storage caveats, coverage gaps, or hypothesis refutations "
            "as candidate_findings — record those in notes, coverage.not_checked, or question_dispositions. "
            "The benign alternative you weighed and what would refute the claim go in that candidate's "
            "benign_alternative and refutation fields, never as candidates of their own."
        ),
    ),
      "correlation": AgentRole(
          name="correlation",
          description="Cross-family entity/temporal corroboration.",
          tools=("es_mappings", "es_search", "es_aggregate", "sample_rows", "run_record",
                 "check_file", "check_scheduled_task", "check_process_tree", "check_service",
                 "check_hash", "check_autorun", "analyze_filename_triage", "check_lolbin",
                 "deobfuscate_command", "rag_search"),
        brief=_CORRELATION_BRIEF,
        system_prompt=(
            _CORRELATION_BRIEF + " Return JSON with keys: corroborated_entities, chains, "
            "unexplained, next_questions, question_dispositions, coverage. " + QUESTION_CONTRACT
            + " Never emit negative absences, coverage/sensor caveats, timestamp offsets, or refutations "
            "as candidate_findings — record them in unexplained, coverage, or question_dispositions."
        ),
    ),
    "pattern": AgentRole(
        name="pattern",
        description="ATT&CK mapping of established activity (ITM for an insider case).",
        tools=("es_mappings", "es_search", "es_aggregate", "run_record", "rag_search"),
        brief=_PATTERN_BRIEF,
        system_prompt=(
            _PATTERN_BRIEF + " Return JSON with keys: patterns, evidence, "
            "caveats, next_questions, question_dispositions, coverage. " + QUESTION_CONTRACT
            + " Put technique exclusions, sensor/coverage limitations, and absence notes in caveats/coverage, "
            "never as candidate_findings."
        ),
    ),
    "verifier": AgentRole(
        name="verifier",
        description="Adversarial refutation of candidate findings.",
        tools=("es_mappings", "es_search", "es_aggregate", "sample_rows", "run_record",
               "check_file", "check_hash", "check_lolbin", "check_process_tree",
               "check_service", "check_scheduled_task", "check_autorun",
               "analyze_filename_triage", "rag_search"),
        brief=_VERIFIER_BRIEF,
        system_prompt=(
            "You are the verifier. For EACH candidate finding, re-check its "
            "cited claims with tools and classify it confirmed, inferred or "
            "refuted. A refuted finding must state the counter-evidence. Return "
            "JSON: {\"verdicts\":[{\"title\":\"...\",\"claim_kind\":"
            "\"presence|absence|attribution|time_order\",\"class\":"
            "\"confirmed|inferred|refuted\",\"basis\":\"...\","
            "\"audit_ids\":[\"...\"]}],\"coverage\":{...}}"
        ),
    ),
    "synthesis": AgentRole(
        name="synthesis",
        description="Case narrative + DRAFT candidate findings.",
        tools=("es_mappings", "es_aggregate", "sample_rows", "run_record", "rag_search"),
        system_prompt=(
            "You are the synthesis agent. Build the investigation narrative "
            "from the verified notes only, and propose DRAFT candidate findings "
            "with audit_ids. Return JSON: {\"narrative\":\"...\","
            "\"findings\":[{\"title\":\"...\",\"observation\":\"...\","
            "\"interpretation\":\"...\",\"confidence\":\"LOW|MEDIUM|HIGH\","
            "\"severity\":\"LOW|MEDIUM|HIGH|CRITICAL\","
            "\"confidence_justification\":\"...\",\"audit_ids\":[\"...\"],"
            "\"merges\":[\"<candidate_id>\"],"
            "\"attack_ids\":[\"...\"],\"itm_stage\":\"...\","
            "\"itm_objects\":\"...\"}],"
            "\"timeline\":[{\"ts\":\"...\",\"event\":\"...\",\"audit_ids\":[\"...\"]}],"
            "\"attack_chain\":[{\"tactic\":\"...\",\"technique\":\"T....\",\"what\":\"...\","
            "\"audit_ids\":[\"...\"]}],\"entities\":[{\"type\":\"...\",\"value\":\"...\","
            "\"role\":\"...\"}],\"open_questions\":[\"...\"]}. Compose the case an examiner reads: the timeline "
            "in time order, the attack chain stage by stage, who and what acted, and what the evidence has not "
            "answered. What the run examined is the coverage you are given (what the seats checked, did not "
            "check, could not answer, and their caveats): never say evidence was absent or unavailable unless "
            "it says so. An absence, an inventory, a row count, a parser/timestamp/storage caveat, a coverage gap, "
            "a scope boundary, or a refutation/exclusion note is context for the narrative and open_questions, "
            "NEVER a standalone finding — omit it from findings (or tag \"claim_kind\":\"absence\" or \"caveat\"). "
            "Keep findings strictly to positive compromise, payload/C2, or suspicious host/network activity. "
            "Benign alternatives or refutation tests belong in that finding's interpretation, never in a finding of their own. "
            "`merges` names the candidate_id of every candidate the finding is built from. Never approve anything."
        ),
    ),
}


def role_for(name: str) -> AgentRole:
    if name not in ROLES:
        raise KeyError(f"unknown agent role: {name!r}")
    return ROLES[name]


def _steering_path(case_dir: Path, run_id: str) -> Path:
    return Path(case_dir) / _MODE2_DIR / f"{run_id}.steering.jsonl"


def append_steering(case_dir: Path, run_id: str, text: str) -> dict[str, Any]:
    """Append an examiner directive for the next work-order turn."""
    entry = {"ts": _now(), "text": _short(text, 600)}
    path = _steering_path(case_dir, run_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, default=str) + "\n")
    return entry


def read_steering(case_dir: Path, run_id: str, limit: int = 50) -> list[dict[str, Any]]:
    path = _steering_path(case_dir, run_id)
    if not path.is_file():
        return []
    out: list[dict[str, Any]] = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(entry, dict):
                out.append(entry)
    except OSError:
        return []
    return out[-limit:]


def _control_path(case_dir: Path, run_id: str) -> Path:
    return Path(case_dir) / _MODE2_DIR / f"{run_id}.control.json"


def read_controls(case_dir: Path, run_id: str) -> dict[str, bool]:
    """Examiner control flags (pause/stop) — a sidecar the graph never writes."""
    path = _control_path(case_dir, run_id)
    out = {"pause_requested": False, "stop_requested": False}
    if not path.is_file():
        return out
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return out
    if isinstance(data, dict):
        for key in out:
            out[key] = bool(data.get(key))
    return out


def _update_controls(case_dir: Path, run_id: str, **changes: bool) -> bool:
    case_dir = Path(case_dir)
    if read_run_record(case_dir, run_id) is None:
        return False
    controls = read_controls(case_dir, run_id)
    controls.update({key: bool(value) for key, value in changes.items()})
    path = _control_path(case_dir, run_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(controls, indent=2), encoding="utf-8")
    atomic.replace(tmp, path)
    return True


def mark_paused(case_dir: Path, run_id: str, paused: bool = True) -> bool:
    """Set/clear the cooperative pause flag (sidecar; graph-safe)."""
    return _update_controls(case_dir, run_id, pause_requested=paused)


def request_stop(case_dir: Path, run_id: str) -> bool:
    """Set the cooperative stop flag — the run halts before the next order."""
    return _update_controls(case_dir, run_id, stop_requested=True)


def read_case_findings(case_dir: Path) -> list[dict[str, Any]]:
    """Examiner-visible findings for the next round (4j.16)."""
    path = Path(case_dir) / "findings.json"
    if not path.is_file():
        return []
    try:
        rows = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [row for row in rows if isinstance(row, dict)]


def examiner_feedback(case_dir: Path) -> dict[str, list[dict[str, Any]]]:
    """Approved/DRAFT/rejected findings as run feedback.

    Approved findings seed a deepen order; rejected findings become explicit
    exclusion constraints (no re-proposal without new independent evidence);
    pending DRAFTs are de-duplication context. Titles only — no agent reads or
    writes finding state, and nothing here approves.
    """
    out: dict[str, list[dict[str, Any]]] = {
        "approved": [], "draft": [], "rejected": [],
    }
    for row in read_case_findings(case_dir):
        status = str(row.get("status") or "").upper()
        item = {
            "id": str(row.get("id") or ""),
            "title": str(row.get("title") or ""),
            "confidence": str(row.get("confidence") or ""),
        }
        if status == "APPROVED":
            out["approved"].append(item)
        elif status == "REJECTED":
            out["rejected"].append(item)
        elif status == "DRAFT":
            out["draft"].append(item)
    return out


def _candidate_audit_ids(candidate: dict[str, Any]) -> list[str]:
    ids = candidate.get("audit_ids")
    if not ids and candidate.get("audit_id"):
        ids = [candidate.get("audit_id")]
    out: list[str] = []
    for item in ids or []:
        text = str(item or "").strip()
        if text and text not in out:
            out.append(text)
    return out


def _collect_audit_ids(value: Any) -> list[str]:
    """Every audit id in a parsed seat/result object, order preserved."""
    out: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, child in node.items():
                if key in {"audit_id", "audit_ids", "input_call_ids"}:
                    values = child if isinstance(child, list) else [child]
                    for item in values:
                        text = str(item or "").strip()
                        if text and text not in out:
                            out.append(text)
                else:
                    walk(child)
        elif isinstance(node, list):
            for child in node:
                walk(child)

    walk(value)
    return out


def _telemetry_items(payload: dict[str, Any]) -> list[tuple[str, int, dict[str, Any]]]:
    """Keep each claim/verdict separate; families may never be pooled across claims."""
    items: list[tuple[str, int, dict[str, Any]]] = []
    for key in (
        "claims", "candidate_findings", "findings", "verdicts",
        "question_dispositions", "corroborated_entities",
    ):
        for index, item in enumerate(payload.get(key) or []):
            if not isinstance(item, dict):
                continue
            if key == "verdicts" and str(item.get("class") or "").strip().lower() in {
                "unverifiable", "unknown", "",
            }:
                continue
            items.append((key, index, item))
    if not items and any(key in payload for key in ("audit_id", "audit_ids", "input_call_ids")):
        items.append(("payload", 0, payload))
    return items


def _independent_family_pair(
    families_by_id: dict[str, set[str]], ids: list[str],
) -> tuple[list[str], list[str]] | None:
    """Two distinct calls must each contribute a family the other does not.

    One broad call spanning two families plus a redundant same-family call is
    not independent corroboration. Requiring a unique family on each side
    prevents that shape from being promoted to cross-family evidence.
    """
    grounded = [aid for aid in dict.fromkeys(ids) if families_by_id.get(aid)]
    for index, first in enumerate(grounded):
        for second in grounded[index + 1:]:
            left, right = families_by_id[first], families_by_id[second]
            if left - right and right - left:
                return [first, second], sorted(left | right)
    return None


def _cross_family_telemetry(case_dir: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """Per-item distinct audit ids and the independent families their rows came from."""
    from nexus.langgraph.evidence_rows import cited_calls

    items = _telemetry_items(payload if isinstance(payload, dict) else {})
    ids = list(dict.fromkeys(
        aid for _kind, _index, item in items for aid in _collect_audit_ids(item)
    ))
    calls = cited_calls(case_dir, ids) if ids else {}
    families_by_id: dict[str, set[str]] = {}
    for aid in ids:
        rows = (calls.get(aid) or {}).get("rows") or []
        families: set[str] = set()
        for row in rows:
            if not isinstance(row, dict):
                continue
            source = str(row.get("source") or "").strip()
            family = str(row.get("family") or "").strip()
            if not family and source:
                family = source.split("/", 1)[0]
            if family:
                families.add(family)
        if families:
            families_by_id[aid] = families

    item_rows: list[dict[str, Any]] = []
    examples: list[dict[str, Any]] = []
    for kind, index, item in items:
        item_ids = [aid for aid in _collect_audit_ids(item) if aid in families_by_id]
        pair = _independent_family_pair(families_by_id, item_ids)
        item_families = sorted({family for aid in item_ids for family in families_by_id[aid]})
        item_rows.append({
            "kind": kind,
            "index": index,
            "audit_ids": sorted(set(item_ids)),
            "families": item_families,
            "cross_family": pair is not None,
        })
        if pair is not None and len(examples) < 12:
            pair_ids, pair_families = pair
            examples.append({
                "kind": kind,
                "index": index,
                "audit_ids": pair_ids,
                "families": pair_families,
            })
    return {
        "audit_ids": sorted(families_by_id),
        "families": sorted({family for values in families_by_id.values() for family in values}),
        "cross_family": bool(examples),
        "examples": examples,
        "items": item_rows,
    }


def _refresh_correlation_telemetry(case_dir: Path, state: dict[str, Any]) -> None:
    """Recompute telemetry from the candidates/verdicts the run finally kept."""
    from nexus.analysis.integrity import benign_claim_reason

    candidates: list[dict[str, Any]] = []
    for result in state.get("results") or []:
        if str(result.get("role") or "") in {"verifier", "synthesis"}:
            continue
        parsed = result.get("parsed") or {}
        if not isinstance(parsed, dict):
            continue
        for key in ("candidate_findings", "findings", "claims"):
            candidates.extend(item for item in parsed.get(key) or [] if isinstance(item, dict))
    candidates = [item for item in candidates if not benign_claim_reason(item)]
    verdicts = [
        item for item in state.get("verdicts") or []
        if isinstance(item, dict)
        and str(item.get("class") or "").strip().lower() not in {"unverifiable", "unknown", ""}
    ]
    state["correlation_telemetry"] = _cross_family_telemetry(
        case_dir, {"claims": candidates, "verdicts": verdicts},
    )
    for result in state.get("results") or []:
        parsed = result.get("parsed") or {}
        if str(result.get("role") or "") == "verifier":
            payload = {"verdicts": verdicts}
        elif isinstance(parsed, dict):
            payload = {
                "claims": [item for item in (parsed.get("claims") or []) if isinstance(item, dict)],
                "candidate_findings": [
                    item for item in (parsed.get("candidate_findings") or [])
                    if isinstance(item, dict) and not benign_claim_reason(item)
                ],
                "findings": [
                    item for item in (parsed.get("findings") or [])
                    if isinstance(item, dict) and not benign_claim_reason(item)
                ],
                "question_dispositions": parsed.get("question_dispositions") or [],
            }
        else:
            payload = {}
        result["correlation_telemetry"] = _cross_family_telemetry(case_dir, payload)


#: Where a seat's note or candidate states what a check answered.
_STATED_FIELDS = ("statement", "title", "observation", "interpretation", "confidence_justification")


def _mark_ungrounded(parsed: dict[str, Any], case_dir: Path) -> int:
    """Mark each note and candidate that credits a baseline check it does not cite, or with an answer the call
    did not give (D258); return how many.

    The mark (``ungrounded``) travels with the item into the earlier results every later seat reads. A work
    order wrote that check_file and check_lolbin "confirm STUN.exe is a legitimate Windows component", citing
    one memory search; later orders read it as "check_file prior WO confirmed" and "check_file EXPECTED", and
    two candidates called the implant a legitimate Defender component. The call that did run answered UNKNOWN.
    """
    from nexus.langgraph.evidence_rows import cited_calls
    from nexus.langgraph.named_verdicts import verdict_grounding

    items = [item for key in ("notes", "candidate_findings", "findings") for item in (parsed.get(key) or [])
             if isinstance(item, dict)]
    ids = sorted({a for item in items for a in _candidate_audit_ids(item)})
    calls = cited_calls(case_dir, ids) if ids else {}
    marked = 0
    for item in items:
        item.pop("ungrounded", None)
        text = "\n".join(str(item.get(k) or "") for k in _STATED_FIELDS)
        own = {a: calls[a] for a in _candidate_audit_ids(item) if a in calls}
        ungrounded = verdict_grounding(text, own)["ungrounded"]
        if ungrounded:
            item["ungrounded"] = [f"credits {u}" for u in ungrounded]
            marked += 1
    return marked


def _title_key(item: dict[str, Any]) -> str:
    return json.dumps(["title", " ".join(str(item.get("title") or "").split()).lower()])


def _convergence_key(case_dir: Path, item: dict[str, Any]) -> str:
    """Stable identity of a claim for convergence: its derived subject, not wording or citations.

    Follow-ups re-cite the same rows and reword titles; both used to make the
    convergence signature change every round and run all 8 follow-up rounds
    (GH-003/006/009 baseline). The subject is derived by the shared rule from
    the cited rows; if it yields no entity, the title is the fallback.
    """
    from nexus.langgraph.evidence_rows import subject_rows_for_audit_ids
    from nexus.langgraph.subject import derive_subject

    ids = _candidate_audit_ids(item)
    if ids:
        try:
            subject = derive_subject(subject_rows_for_audit_ids(Path(case_dir), ids))
        except Exception:  # noqa: BLE001 — convergence must not fail the run
            subject = {}
        entity = subject.get("entity") if isinstance(subject, dict) else None
        if isinstance(entity, dict) and str(entity.get("value") or "").strip():
            return json.dumps([
                "subject",
                str(entity.get("type") or "").strip().lower(),
                str(entity.get("value") or "").strip().lower(),
                str(subject.get("category") or "").strip().lower(),
            ])
    return _title_key(item)


def _claim_keys(case_dir: Path, items: list[dict[str, Any]]) -> list[str]:
    """The identity of each claim: the subject and rows its cited calls stored (D189).

    The rule a DRAFT is keyed by (``case_manager._duplicate_key``), so a follow-up round that
    re-words a claim's title is still the same claim. Keyed by title, Mode 2 run 3's 16 verdicts
    held one claim six times with different classes. An item whose calls stored no rows keeps its
    title. The audit log is read once for all the items.
    """
    from nexus.case_manager import _duplicate_key
    from nexus.langgraph.evidence_rows import all_rows, stored_rows_by_audit_id, unique_rows
    from nexus.langgraph.subject import derive_subject

    wanted = [a for item in items for a in _candidate_audit_ids(item)]
    stored = stored_rows_by_audit_id(Path(case_dir), wanted) if wanted else {}
    keys: list[str] = []
    for item in items:
        rows = unique_rows(stored, _candidate_audit_ids(item))
        if not rows:
            keys.append(_title_key(item))
            continue
        # The subject from every cited row, the evidence from the DRAFT's cut of them (D256).
        subject = derive_subject(all_rows(stored, _candidate_audit_ids(item)))
        keys.append(json.dumps(_duplicate_key({
            "title": item.get("title"), "entity": subject["entity"],
            "category": subject["category"], "evidence": rows,
        })))
    return keys


#: Seats whose reply composes the run's results rather than examining the evidence.
_COMPOSING_ROLES = ("synthesis",)


def run_coverage(results: list[dict[str, Any]]) -> dict[str, list[str]]:
    """What the run's examining seats said they checked, did not check, and qualified (D463).

    The one account of a run's coverage: the seats that ran the queries state it with the rows in hand.
    The synthesis seat composes the case from it and writes no second account. It used to, from the
    verdicts alone: T22-R1z3d Mode 2's record said "no network connection data was available" while its
    pattern seat had read all 36 ESTABLISHED connections in MemProcFS net.csv.
    """
    out: dict[str, list[str]] = {"checked": [], "not_checked": [], "caveats": []}

    def items(value: Any) -> list[str]:
        values = value if isinstance(value, list) else [value] if isinstance(value, str) else []
        return [" ".join(str(v).split()) for v in values if str(v).strip()]

    for result in results:
        if not isinstance(result, dict) or str(result.get("role") or "") in _COMPOSING_ROLES:
            continue
        parsed = result.get("parsed") if isinstance(result.get("parsed"), dict) else {}
        coverage = parsed.get("coverage") if isinstance(parsed.get("coverage"), dict) else {}
        out["checked"] += items(coverage.get("checked"))
        out["not_checked"] += items(coverage.get("not_checked"))
        out["caveats"] += items(parsed.get("caveats"))
    return {key: list(dict.fromkeys(values)) for key, values in out.items()}


#: Severity order, for the severity a merged claim carries.
_SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _carry_claim_tests(finals: list[dict[str, Any]], sources: list[dict[str, Any]]) -> int:
    """Give a final candidate the calls, benign alternatives, refutation tests and severity of the claims
    it absorbs.

    A worker candidate is absorbed when synthesis names it in `merges` (by the candidate_id it was
    given), or when every call it cites is cited by the final candidate: synthesis merges claims and
    re-words them, so neither a title nor one claim key matches. A named claim's calls join the
    final candidate's: synthesis cited fewer calls than the claims it merged rest on, and DRAFT 045
    carried the Defender detections but not the Task Scheduler query its task facts came from
    (D225). A field the final candidate already has is kept. A merged claim is as severe as the most
    severe claim it absorbs (D211). Returns how many fields were filled.
    """
    cited = [(set(_candidate_audit_ids(s)), s) for s in sources
             if isinstance(s, dict) and _candidate_audit_ids(s)]
    by_id = {str(s.get("candidate_id")): s for s in sources
             if isinstance(s, dict) and s.get("candidate_id")}
    filled = 0
    for final in finals:
        if not isinstance(final, dict):
            continue
        named = [by_id[str(c)] for c in (final.get("merges") or []) if str(c) in by_id]
        merged_ids = list(dict.fromkeys(
            [*_candidate_audit_ids(final), *(a for s in named for a in _candidate_audit_ids(s))]))
        if len(merged_ids) > len(_candidate_audit_ids(final)):
            final["audit_ids"] = merged_ids
            filled += 1
        ids = set(merged_ids)
        absorbed = [s for source_ids, s in cited if ids and source_ids <= ids]
        for key in ("benign_alternative", "refutation"):
            if str(final.get(key) or "").strip():
                continue
            texts = list(dict.fromkeys(
                str(s.get(key) or "").strip() for s in absorbed if str(s.get(key) or "").strip()))
            if texts:
                final[key] = "\n".join(texts)
                filled += 1
        if str(final.get("severity") or "").strip().upper() not in _SEVERITY_RANK:
            rated = [str(s.get("severity") or "").strip().upper() for s in absorbed]
            rated = [r for r in rated if r in _SEVERITY_RANK]
            if rated:
                final["severity"] = max(rated, key=_SEVERITY_RANK.__getitem__)
                filled += 1
    return filled


def _backfill_audit_ids(
    rows: list[dict[str, Any]], *sources: list[dict[str, Any]] | None,
) -> int:
    """Give rows without provenance the audit_ids of their title-matched source.

    The model is asked for ``audit_ids`` on every candidate/verdict/finding and
    complies intermittently. On the first full Mode 2 run 14 of 17 candidates
    reached synthesis without ids - FD-001 then (correctly) refused to stage
    them, but the claims were verified and evidence-backed. This carries ids
    forward deterministically: a row with no ids inherits them from the source
    row it names (case-insensitive exact title). Nothing is invented - a row
    with no title-matched source keeps no ids and stays unstageable.
    """
    def _norm_title(value: Any) -> str:
        return " ".join(str(value or "").split()).lower()

    def _index(items: list[dict[str, Any]] | None) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for item in items or []:
            if not isinstance(item, dict):
                continue
            key = _norm_title(item.get("title"))
            if key and key not in out:
                out[key] = item
        return out

    sources_idx = [_index(s) for s in sources]
    # Synthesis names the candidates it merges by candidate_id; carry their
    # provenance even when it re-words the title and omits audit_ids.
    by_candidate_id: dict[str, list[str]] = {}
    for items in sources:
        for item in items or []:
            if isinstance(item, dict) and item.get("candidate_id"):
                by_candidate_id.setdefault(str(item["candidate_id"]), _candidate_audit_ids(item))
    filled = 0
    for row in rows or []:
        if not isinstance(row, dict) or _candidate_audit_ids(row):
            continue
        merged = list(dict.fromkeys(
            aid for cid in (row.get("merges") or [])
            for aid in by_candidate_id.get(str(cid), [])
        ))
        if merged:
            row["audit_ids"] = merged
            filled += 1
            continue
        key = _norm_title(row.get("title"))
        if not key:
            continue
        for idx in sources_idx:
            ids = _candidate_audit_ids(idx.get(key) or {})
            if ids:
                row["audit_ids"] = ids
                filled += 1
                break
    return filled


def _cited_call_rows(case_dir: Path, audit_ids: list[str]) -> list[dict[str, Any]]:
    """The case's audit-log entries for the cited calls (WO-R2F item 3).

    A verdict or candidate cites audit ids. Whether that citation is evidence
    can only be answered by the case's own audit trail: it records
    ``result_summary.total`` / ``result_summary.returned`` per call, so a call
    that found nothing is visible as such. An id with no entry is unknown, not
    empty.
    """
    wanted = [str(a or "").strip() for a in (audit_ids or []) if str(a or "").strip()]
    if not wanted:
        return []
    try:
        entries = AuditWriter("nexus", audit_dir=Path(case_dir) / "audit").get_entries(
            Path(case_dir))
    except Exception:  # noqa: BLE001 — an unreadable log must not crash a run
        return []
    by_id = {str(e.get("audit_id") or ""): e for e in entries if e.get("audit_id")}
    return [by_id[a] for a in wanted if a in by_id]


def _zero_hit_citation(case_dir: Path, audit_ids: list[str]) -> bool:
    """True when EVERY cited call is known to the audit log and returned 0 rows.

    This is the positive control a refutation needs. "The parser ran and the
    query returned nothing" is negative evidence; "I looked and got 0 hits" on a
    lookup that could not resolve the row is a FAILED LOOKUP, and on SC1 it
    became a refutation of two critical Hayabusa detections whose rows were in
    the index all along. Unknown ids are not zero hits — they are unverifiable.
    """
    rows = _cited_call_rows(case_dir, audit_ids)
    if not rows or len(rows) != len({str(a) for a in (audit_ids or []) if str(a or "").strip()}):
        return False
    for entry in rows:
        summary = entry.get("result_summary") or {}
        if not isinstance(summary, dict):
            return False
        total = summary.get("total")
        returned = summary.get("returned")
        if total is None and returned is None:
            return False
        if int(total or 0) > 0 or int(returned or 0) > 0:
            return False
    return True


def _normalise_evidence(
    candidate: dict[str, Any], *, source: str = "mode2",
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in (candidate.get("evidence") or candidate.get("notes") or []):
        if isinstance(item, dict):
            row = dict(item)
            if not row.get("source"):
                row["source"] = str(
                    row.get("family") or row.get("file") or source)
            rows.append(row)
        elif isinstance(item, str) and item.strip():
            rows.append({"source": source, "detail": _short(item, 300)})
    return rows[:12]


def stage_run_candidates(
    case_dir: Path,
    run_id: str,
    *,
    candidates: list[dict[str, Any]] | None = None,
    record: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Stage a run's verified candidates as DRAFT findings (examiner action).

    This is the examiner's staging button, not an agent action: agents never
    call it. Only candidates that carry at least one real ``audit_id`` are
    staged (FD-001); refuted verdicts and evidence-free candidates are skipped
    with reasons. Every staged finding keeps ``run_id`` / ``input_call_ids``
    lineage so the run event stream is the provenance. Approval remains
    password-gated and examiner-only — nothing here approves or promotes.

    ``record`` is the run record when the caller holds it: Mode 3's lives in
    ``analysis/mode3_runs``, which this module does not read (D243).
    """
    from nexus.analysis.integrity import load_known_audit_ids, resolve_audit_ids
    from nexus.langgraph.evidence_rows import (
        evidence_rows_for_audit_ids,
        subject_rows_for_audit_ids,
    )
    from nexus.langgraph.subject import derive_subject
    from nexus.modes.llm_desk import save_draft_finding

    case_dir = Path(case_dir)
    known_audit_ids = load_known_audit_ids(case_dir)
    if record is None:
        record = read_run_record(case_dir, run_id)
    if record is None:
        return {"error": "run not found", "run_id": run_id,
                "staged": [], "skipped": []}
    # Staged candidates are labeled by the runtime that produced them: the
    # multi-agent record carries ``product_mode: multi-agent``, everything
    # else is the multi-role runtime (older records predate the field).
    run_mode = (
        "mode3" if str(record.get("product_mode") or "") == "multi-agent"
        else "mode2"
    )
    mode_label = "Mode 3" if run_mode == "mode3" else "Mode 2"
    verdicts = {
        str(v.get("title") or "").strip().lower(): v
        for v in (record.get("verdicts") or [])
    }
    # By claim first (D189): synthesis re-words titles, and a verdict looked up by title missed
    # the claim it ruled on. A record from before the claim key keeps the title lookup.
    verdicts_by_claim = {
        str(v.get("claim_key")): v for v in (record.get("verdicts") or []) if v.get("claim_key")
    }
    rows = candidates if candidates is not None else (record.get("candidates") or [])
    claim_keys = _claim_keys(case_dir, [c for c in rows if isinstance(c, dict)])
    claim_of_candidate = {
        id(c): k for c, k in zip([c for c in rows if isinstance(c, dict)], claim_keys, strict=True)
    }
    sink = EventSink(case_dir, run_id)
    if run_mode == "mode3":
        # Keep the staging event in the run's own stream so the Investigation
        # Board (which tails analysis/mode3_runs/<id>.jsonl) shows it.
        sink.path = Path(case_dir) / "analysis" / "mode3_runs" / f"{run_id}.jsonl"
    staged: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []

    for candidate in rows:
        title = str(candidate.get("title") or "").strip() or f"{mode_label} candidate"
        audit_ids, _resolved = resolve_audit_ids(_candidate_audit_ids(candidate), known_audit_ids)
        if not audit_ids:
            skipped.append({"title": title,
                            "reason": "FD-001: candidate has no audit_id"})
            continue
        verdict = (verdicts_by_claim.get(claim_of_candidate.get(id(candidate), ""))
                   or verdicts.get(title.lower(), {}))
        vclass = str(verdict.get("class") or "").lower()
        if vclass == "refuted":
            skipped.append({"title": title, "reason": "verifier refuted"})
            continue
        ckind = str(candidate.get("claim_kind") or "").strip().lower()
        if ckind in {"absence", "caveat", "scope", "coverage_gap"}:
            skipped.append({"title": title, "reason": f"non-finding ({ckind}) stays in narrative/gaps"})
            continue
        from nexus.analysis.integrity import benign_claim_reason

        benign = benign_claim_reason(candidate)
        if benign:
            skipped.append({"title": title, "reason": f"benign/non-finding: {benign}"})
            continue
        if candidate.get("ungrounded"):
            skipped.append({
                "title": title,
                "reason": "ungrounded: " + "; ".join(map(str, candidate.get("ungrounded") or [])),
            })
            continue
        observation = str(
            candidate.get("observation") or candidate.get("note") or "").strip()
        interpretation = str(candidate.get("interpretation") or "").strip()
        # The alternative the worker weighed and its refutation test reach the examiner with the
        # claim they belong to.
        for label, key in (("Benign alternative weighed", "benign_alternative"),
                           ("What would refute it", "refutation")):
            text = str(candidate.get(key) or "").strip()
            if interpretation and text:
                interpretation += f"\n\n{label}: {text}"
        if not observation or not interpretation:
            skipped.append({
                "title": title,
                "reason": "missing observation/interpretation (FD-005 shape)",
            })
            continue
        confidence = str(candidate.get("confidence") or "LOW").upper()
        if confidence not in ("LOW", "MEDIUM", "HIGH", "SPECULATIVE"):
            confidence = "LOW"
        # A severity no one assessed stays empty for the examiner, as Mode 1's does (D47); it used to
        # be LOW, so a CobaltStrike beacon whose synthesis dropped the rating staged LOW (D211).
        severity = str(candidate.get("severity") or verdict.get("severity") or "").strip().upper()
        if severity not in _SEVERITY_RANK:
            severity = ""
        justification = str(
            candidate.get("confidence_justification") or "").strip() or (
            f"{mode_label} run {run_id} synthesis candidate"
            + (f"; verifier class={vclass}" if vclass else "")
            + "; confidence auto-capped per FD-006/007 until corroborated."
        )
        mitre = [
            str(t) for t in (
                candidate.get("attack_ids")
                or candidate.get("mitre_ids")
                or candidate.get("mitre_techniques")
                or []
            ) if t
        ]
        # D70: the rows the cited calls stored; model text only when none were stored.
        audit_rows = evidence_rows_for_audit_ids(case_dir, audit_ids)
        subject = derive_subject(subject_rows_for_audit_ids(case_dir, audit_ids))  # every cited row (D256)
        staged_rows = audit_rows or _normalise_evidence(candidate, source=run_mode)
        draft = {
            "title": title,
            "observation": observation,
            "interpretation": interpretation,
            "confidence": confidence,
            "confidence_justification": justification,
            "severity": severity,
            "type": "finding",
            "audit_ids": audit_ids,
            # D70: the evidence is the rows the cited calls returned, the same rows Mode 1
            # drafts carry, so the duplicate rule sees one finding across modes. Model
            # text is the fallback only when no cited call stored rows.
            "evidence": staged_rows,
            # WO-1C item 4 (option b): the entity is what the cited rows are about, not the claim's wording.
            "entity": subject["entity"],
            "category": subject["category"],
            "status": "DRAFT",
            "source": run_mode,
            "run_id": run_id,
            # WO-1C item 5 / D40: a DRAFT names the mode that produced it, in the same
            # shape Mode 1 writes, so cross-mode lineage and the UI can read it.
            "provenance": {
                "mode": 3 if run_mode == "mode3" else 2,
                "origin": "llm",
                "path": "multi-agent" if run_mode == "mode3" else "multi-role",
                "run_id": run_id,
            },
            "input_call_ids": audit_ids,
            "mitre_ids": mitre,
            "itm_stage": str(candidate.get("itm_stage") or ""),
            "itm_objects": str(candidate.get("itm_objects") or ""),
            # Which documented procedure produced this finding, and at which
            # content version. Without it the examiner cannot tell whether an
            # agent followed a method or improvised, and skill usage cannot be
            # measured at all - which is the question Phase 6 will ask.
            "skill_provenance": list(candidate.get("skill_provenance") or []),
            "examiner_selected": False,
        }
        saved = save_draft_finding(case_dir, draft)
        if str(saved.get("status") or "") == "STAGED":
            entry = {
                "title": title,
                "finding_id": saved.get("finding_id"),
                "input_call_ids": audit_ids,
                "verifier_class": vclass,
            }
            staged.append(entry)
            sink.emit(new_event(
                run_id, "finding.staged", actor="examiner", status="DRAFT",
                detail=title, data=entry,
            ))
        else:
            reasons = [str(e) for e in (saved.get("errors") or [])]
            if not reasons:
                # A claim already on the case says which finding holds it (D223).
                reasons = [str(saved.get("note") or saved.get("status") or "failed")]
            skipped.append({"title": title, "reason": "; ".join(reasons)})

    return {
        "run_id": run_id,
        "staged": staged,
        "skipped": skipped,
        "staged_count": len(staged),
        "skipped_count": len(skipped),
    }


# ---------------------------------------------------------------------------
# Work orders (M3.1)
# ---------------------------------------------------------------------------


@dataclass
class WorkOrder:
    order_id: str
    role: str
    task: str
    family: str = ""
    why: str = ""
    # WO-K5: an order built from a lead states what is suspected, what innocent
    # explanation would look the same, and what would settle it. An order that
    # names none of those invites the agent to summarise rows instead of testing
    # a hypothesis.
    lead_kind: str = ""
    #: IC-3: the leads this order examines (a crit/high order carries several), and whether they are
    #: crit/high leads, which no plan may cut.
    lead_subjects: tuple[str, ...] = ()
    #: Entities explicitly assigned to this order; consumed only by a completed, evidence-reading result.
    pivot_entities: tuple[str, ...] = ()
    #: Explicit input work for a follow-up; None preserves a cross-family/legacy task's run context.
    source_orders: tuple[str, ...] | None = None
    crit_high: bool = False
    #: IC-5: the ATT&CK techniques and software (ids) the order's leads name; the seat gets ATT&CK's method
    #: for them (`attack_method_block`).
    techniques: tuple[str, ...] = ()
    software: tuple[str, ...] = ()
    hypothesis: str = ""
    benign_alternative: str = ""
    refutation: str = ""
    priority_tools: tuple[str, ...] = ()
    expected_artifact_ids: tuple[str, ...] = ()
    expected_event_ids: tuple[str, ...] = ()
    acceptance: str = ""
    negative_evidence_rule: str = (
        "A zero-hit query is not negative evidence until run_record shows the "
        "relevant parser ran."
    )
    skill_refs: list[dict[str, Any]] = field(default_factory=list)
    max_rounds: int = 0
    max_calls: int = 0
    max_seconds: float = 0.0
    status: str = "pending"
    result: dict[str, Any] | None = None
    error: str = ""
    director_source: str = ""

    @staticmethod
    def new_id() -> str:
        return f"wo-{uuid4().hex[:12]}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> WorkOrder:
        """Restore the writer's complete order contract, including on resume.

        A second handwritten list in worker_node dropped lead hypotheses and technique
        context. The dataclass is the one definition of the persisted order's fields.
        """
        return cls(**{key: value for key, value in raw.items() if key in cls.__dataclass_fields__})


def validate_work_order(order: WorkOrder) -> list[str]:
    """Return a list of validation problems (empty = valid)."""
    problems: list[str] = []
    if order.role not in ROLES:
        problems.append(f"unknown role {order.role!r}")
    if not str(order.task).strip():
        problems.append("task is required")
    role = ROLES.get(order.role)
    if role is not None:
        unknown = [t for t in order.priority_tools if t not in role.tools]
        if unknown:
            problems.append(
                f"priority tools outside {order.role} allowlist: {unknown}")
    if order.max_rounds < 0 or order.max_calls < 0 or order.max_seconds < 0:
        problems.append("budget cannot be negative")
    return problems


# ---------------------------------------------------------------------------
# Worker execution (M2.2)
# ---------------------------------------------------------------------------


@dataclass
class AgentResult:
    order_id: str
    role: str
    status: str
    reply: str = ""
    parsed: dict[str, Any] = field(default_factory=dict)
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    hits: list[dict[str, Any]] = field(default_factory=list)
    aggregations: list[dict[str, Any]] = field(default_factory=list)
    audit_id: str = ""
    partial: bool = False
    partial_reason: str = ""
    elapsed_ms: float = 0.0
    error: str = ""
    correlation_telemetry: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _parse_json_object(text: str) -> dict[str, Any]:
    raw = (text or "").strip()
    if not raw:
        return {}
    start, end = raw.find("{"), raw.rfind("}")
    candidates = [raw]
    if start != -1 and end > start:
        candidates.insert(0, raw[start:end + 1])
    for candidate in candidates:
        try:
            parsed = loads_model_json(candidate)
        except (json.JSONDecodeError, TypeError):
            continue
        if isinstance(parsed, dict):
            return parsed
    return {}


# Role answer schemas for the format-only turn (restructure, never invent).
_ROLE_SCHEMAS: dict[str, str] = {
    "evidence": (
        '{"notes":[{"statement":"...","evidence":["family/file:line ..."],'
        '"audit_ids":["..."]}],"entities":["..."],'
        '"candidate_findings":[{"title":"...","observation":"...",'
        '"interpretation":"...","benign_alternative":"...","refutation":"...",'
        '"confidence":"LOW|MEDIUM|HIGH",'
        '"severity":"LOW|MEDIUM|HIGH|CRITICAL",'
        '"audit_ids":["..."]}],"coverage":{"checked":["..."],'
        '"not_checked":["..."]},"next_questions":["..."],'
        '"question_dispositions":[{"question":"...","status":"answered|unanswerable|duplicate",'
        '"basis":"...","audit_ids":["..."]}]}'
    ),
    "correlation": (
        '{"corroborated_entities":["..."],"chains":[{"entities":["..."],'
        '"times":["..."],"evidence":["family/file:line ..."],'
        '"audit_ids":["..."]}],"unexplained":["..."],'
        '"candidate_findings":[{"title":"...","observation":"...",'
        '"interpretation":"...","benign_alternative":"...","refutation":"...",'
        '"confidence":"LOW|MEDIUM|HIGH",'
        '"severity":"LOW|MEDIUM|HIGH|CRITICAL",'
        '"audit_ids":["..."]}],"next_questions":["..."],'
        '"question_dispositions":[{"question":"...","status":"answered|unanswerable|duplicate",'
        '"basis":"...","audit_ids":["..."]}],'
        '"coverage":{"checked":["..."],"not_checked":["..."]}}'
    ),
    "pattern": (
        '{"patterns":[{"name":"...","technique_ids":["..."],'
        '"evidence":["family/file:line ..."],"audit_ids":["..."]}],'
        '"candidate_findings":[{"title":"...","observation":"...",'
        '"interpretation":"...","benign_alternative":"...","refutation":"...",'
        '"confidence":"LOW|MEDIUM|HIGH",'
        '"severity":"LOW|MEDIUM|HIGH|CRITICAL",'
        '"audit_ids":["..."]}],"caveats":["..."],"next_questions":["..."],'
        '"question_dispositions":[{"question":"...","status":"answered|unanswerable|duplicate",'
        '"basis":"...","audit_ids":["..."]}],'
        '"coverage":{"checked":["..."],"not_checked":["..."]}}'
    ),
    "verifier": (
        '{"verdicts":[{"subject":"<entity_type>=<entity_value>",'
        '"claim_kind":"presence|absence|attribution|time_order","title":"...",'
        '"class":"confirmed|inferred|refuted",'
        '"basis":"...","audit_ids":["..."]}],"coverage":{"checked":["..."],'
        '"not_checked":["..."]}}'
    ),
    "synthesis": (
        '{"narrative":"...","findings":[{"title":"...","observation":"...",'
        '"interpretation":"...","confidence":"LOW|MEDIUM|HIGH",'
        '"severity":"LOW|MEDIUM|HIGH|CRITICAL",'
        '"confidence_justification":"...","audit_ids":["..."],"merges":["<candidate_id>"],'
        '"attack_ids":["..."],"itm_stage":"...","itm_objects":"..."}],'
        '"timeline":[{"ts":"...","event":"...","audit_ids":["..."]}],'
        '"attack_chain":[{"tactic":"...","technique":"T....","what":"...","audit_ids":["..."]}],'
        '"entities":[{"type":"...","value":"...","role":"..."}],"open_questions":["..."]}'
    ),
}


def _format_final_answer(model: Any, role_name: str, reply: str) -> dict[str, Any]:
    """One bounded, tool-free turn: restructure a prose answer into role JSON.

    The agent already did the work; this only re-formats its own text. The
    prompt forbids adding, dropping or reinterpreting any evidence, number,
    file name or audit_id. Returns ``{}`` when the model is unavailable, the
    reply is an unexecuted tool call (DSML/XML/tool_calls JSON), or the
    conversion fails — the role result is then honestly marked unparsed.
    """
    raw_text = str(reply or "").strip()
    if model is None or not raw_text:
        return {}
    if re.search(r"DSML|<\|?invoke\b|\"tool_calls\"\s*:", raw_text, re.IGNORECASE):
        return {}
    from nexus.langgraph.model_json import json_error_note

    syntax_note = json_error_note(raw_text)
    schema = _ROLE_SCHEMAS.get(role_name, _ROLE_SCHEMAS["evidence"])
    hint = (
        f"\n\nFix this JSON syntax error while keeping all content intact: {syntax_note}"
        if syntax_note else ""
    )
    messages = [
        {
            "role": "system",
            "content": (
                "You convert a finished forensic agent answer into a JSON "
                "object. Do NOT add, drop, merge, rank or reinterpret evidence, "
                "claims, numbers, file names, hosts or audit_id values; only "
                "restructure the text that is already there. Keep audit ids "
                "verbatim and in place. Reply with ONE valid JSON object only."
            ),
        },
        {
            "role": "user",
            "content": (
                "Target JSON shape:\n" + schema
                + hint
                + "\n\nAgent answer to restructure:\n" + _pack(raw_text)
            ),
        },
    ]
    try:
        raw = _call_model(model, messages)
    except Exception:  # noqa: BLE001 — unparsed is honest; formatting is best-effort
        log.debug("answer formatting failed", exc_info=True)
        return {}
    parsed = _parse_json_object(raw)
    return parsed if isinstance(parsed, dict) else {}


def _fallback_result(order: WorkOrder, reason: str) -> AgentResult:
    """Deterministic honest fallback: no evidence invented, reason recorded."""
    return AgentResult(
        order_id=order.order_id,
        role=order.role,
        status="fallback",
        reply=(
            f"Work order {order.order_id} ({order.role}) could not run the "
            f"agent loop: {reason}. No evidence was retrieved by this order. "
            f"Task: {_short(order.task, 300)}"
        ),
        parsed={
            "notes": [],
            "coverage": {
                "checked": [],
                "not_checked": [order.task],
                "fallback_reason": reason,
            },
            "next_questions": [],
        },
        partial=True,
        partial_reason=reason,
    )


def _record_skill_steps(
    order: WorkOrder,
    case_dir: Path,
    *,
    case_families: list[str] | None = None,
    max_queries: int = 12,
) -> list[dict[str, Any]]:
    """WO-K6: record each applicable step's disposition for the run record.

    The work order asks a worker that carries skill refs to record each applicable
    step and its disposition. Stored ES queries execute in the lead builder (WO-KR3)
    so they surface as leads to all modes; on the Mode 2/3 agent surface the steps
    are recorded not_applicable with that reason.
    `max_queries` is retained so the signature is unchanged. Set
    `NEXUS_SKILL_STEP_RECORD=0` to skip recording entirely.
    """
    if os.environ.get("NEXUS_SKILL_STEP_RECORD", "1").strip().lower() in ("0", "false", "no"):
        return []
    if not order.skill_refs:
        return []

    from nexus.analysis.skill_steps import run_skill_steps

    reason = "stored queries execute in the lead builder (WO-KR3)"
    by_id = _skill_lookup()
    out: list[dict[str, Any]] = []
    for ref in order.skill_refs:
        skill_id = str(ref.get("skill") or "")
        skill = by_id.get(skill_id)
        if not skill:
            continue
        try:
            record = run_skill_steps(
                skill,
                es_search=None,
                case_families=case_families,
                no_search_reason=reason,
            )
        except Exception as exc:  # noqa: BLE001 - a skill must not fail the order
            record = {"skill": skill_id, "steps": [], "summary": {},
                      "error": f"{type(exc).__name__}: {exc}"[:200]}
        record["version"] = ref.get("version") or ""
        out.append(record)
    return out


def attack_method_block(order: WorkOrder, case_dir: Path | None) -> str:
    """ATT&CK's method for the order's techniques, and the hunt list of the software its leads detected (IC-5).

    From the pinned registry (ATT&CK v20.0): each technique's analytics on the case's platform (what to look
    for, which log sources and event codes, what makes an instance suspicious), and for detected software the
    techniques ATT&CK records it using. Empty when the order's leads name neither.
    """
    if not order.techniques and not order.software:
        return ""
    try:
        from nexus.knowledge.attack_method import (
            case_platforms_cached,
            method_block,
            software_block,
        )

        platforms = list(case_platforms_cached(str(case_dir))) if case_dir is not None else []
        return method_block(list(order.techniques), platforms=platforms) + software_block(list(order.software))
    except Exception as exc:  # noqa: BLE001 - an order without the method still runs
        log.warning("ATT&CK method block unavailable: %s", exc)
        return ""


def _skill_procedure_block(order: WorkOrder, case_dir: Path | None = None) -> str:
    """Render the procedure steps attached to a work order (M3.2).

    Steps are copied from the skill, never invented; each block carries the
    skill id, content version and chunk citations so an agent (and later a
    staged finding) can be traced to the exact procedure version.

    IC-6: each search step says what log it reads and, with the case named, whether the case holds that log.
    A step whose log the case does not hold is shown without its prose: its "look for Sysmon EventID 10"
    primed a Sysmon claim on a case with no Sysmon log (run 4 of CASE-C5B04D31). The step's query itself is
    never shown (WO-KR2): the seat writes its own.
    """
    if not order.skill_refs:
        return ""
    from nexus.analysis.skill_steps import step_source_present

    case_id = Path(case_dir).name if case_dir is not None else ""
    by_id = _skill_lookup()
    lines: list[str] = []
    for ref in order.skill_refs:
        skill_id = str(ref.get("skill") or "")
        skill = by_id.get(skill_id)
        if not skill:
            continue
        cites = ", ".join(str(c) for c in (ref.get("citations") or [])) or "none"
        lines.append(
            f"- {skill_id} v{ref.get('version') or '?'} "
            f"role={ref.get('role') or ''} (citations: {cites}): "
            f"{ref.get('title') or skill.get('title') or ''}"
        )
        for step in (skill.get("steps") or []):
            if not isinstance(step, dict):
                continue
            name = str(step.get("name") or "")
            fact_errors = [str(value) for value in (step.get("pinned_source_fact_errors") or [])]
            if fact_errors:
                lines.append(f"    * {name} | required pinned source facts unavailable: "
                             f"{', '.join(fact_errors)} - guidance withheld")
                continue
            look = str(step.get("look_for") or "")
            corrob = str(step.get("corroborate") or "")
            result = str(step.get("result") or "")
            parts = [f"    * {name}"]
            source = str(step.get("source") or "")
            if str(step.get("kind") or "search") == "procedure":
                parts.append("procedure (an order of method, no search)")
            elif source:
                present = step_source_present(step, case_id) if case_id else None
                if present is False:
                    lines.append(f"    * {name} | reads {source}: this case holds none of it - nothing to run, "
                                 f"and nothing to claim from this step")
                    continue
                parts.append(f"reads {source}" + (" (this case holds it)" if present else ""))
            for fact in (step.get("pinned_source_facts") or []):
                if not isinstance(fact, dict):
                    continue
                claim = str(fact.get("claim") or "").strip()
                cite = "@".join(part for part in (
                    str(fact.get("source") or "").strip(),
                    str(fact.get("source_version") or "").strip(),
                ) if part)
                key = str(fact.get("source_key") or "").strip()
                digest = str(fact.get("source_sha256") or "").strip()
                if claim:
                    parts.append(f"pinned source fact: {claim} [source: {cite}#{key}; source_sha256={digest}]")
            if look:
                parts.append(f"look_for: {look}")
            if corrob:
                parts.append(f"corroborate: {corrob}")
            if result:
                parts.append(f"result: {result}")
            lines.append(" | ".join(parts))
        caveats = [str(c) for c in (skill.get("caveats") or [])]
        negative = str(skill.get("negative") or "")
        if caveats:
            lines.append("    ! caveats: " + "; ".join(caveats))
        if negative:
            lines.append(f"    ! negative: {negative}")
    if not lines:
        return ""
    return (
        "PROCEDURES (follow the steps; keep the skill id + "
        "version + citations for anything you use):\n" + "\n".join(lines) + "\n"
    )


def _record_order_family_queries(
    case_dir: Path,
    run_id: str,
    tool_calls: list[dict[str, Any]],
) -> None:
    """Persist one work order's executed evidence queries (WO-1C item 7).

    The family ledger must be built from execution records only (KR4): a query
    the worker actually ran, with its audit id, the rows it returned and
    whether it failed. A planned-but-unexecuted query is never credited.
    """
    from nexus.analysis.family_ledger import families_read, record_queries

    entries: list[dict[str, Any]] = []
    for call in tool_calls or []:
        if not isinstance(call, dict):
            continue
        tool = str(call.get("tool") or "")
        if tool not in ("es_search", "es_aggregate", "es_sample", "sample_rows"):
            continue
        args = call.get("args") if isinstance(call.get("args"), dict) else {}
        query = args.get("query") if isinstance(args.get("query"), dict) else None
        if query is None:
            # es_aggregate/es_sample carry no query body: record the tool
            # call itself so the ledger can see the family was touched.
            query = {"__tool__": tool}
            family = str(args.get("family") or "").strip()
            if family:
                query = {"term": {"family": family}}
        summary = call.get("summary") if isinstance(call.get("summary"), dict) else {}
        status = "FAIL" if summary.get("error") else "OK"
        rows = 0
        for key in ("total", "matched", "returned", "bucket_count", "sampled"):
            value = summary.get(key)
            if isinstance(value, int) and value > 0:
                rows = value
                break
        entries.append({
            "run_id": run_id,
            "query": query,
            "status": status,
            "rows": rows,
            "audit_id": str(call.get("audit_id") or ""),
            "families": families_read(summary.get("hits")),
        })
    if entries:
        record_queries(case_dir, entries)


def run_work_order(
    order: WorkOrder,
    *,
    case_dir: Path,
    model: Any,
    run_id: str,
    sink: EventSink,
    agent_id: str = "",
    context: dict[str, Any] | None = None,
) -> AgentResult:
    """Execute one work order through the shared bounded tool loop.

    The role's tool allowlist is enforced by the shared loop; the work order
    cannot widen it. No finding is staged here — candidates are returned for
    the verifier/synthesis stages and the examiner's approval gate.
    """
    problems = validate_work_order(order)
    if problems:
        return AgentResult(
            order_id=order.order_id, role=order.role, status="invalid",
            error="; ".join(problems),
        )
    role = role_for(order.role)
    case_dir = Path(case_dir)
    agent_id = agent_id or f"{order.role}-{order.order_id}"
    turn_id = f"turn-{uuid4().hex[:10]}"
    started = time.monotonic()

    context_body = dict(context or {})
    # The shared case facts are rendered once, outside the task's structured payload.
    work_context_digest = _pack(str(context_body.pop("digest_summary", "") or ""), case_dir)
    work_context = _pack(json.dumps(context_body, default=str), case_dir)
    skill_block = _pack(_skill_procedure_block(order, case_dir) + attack_method_block(order, case_dir), case_dir)
    shared = mode2_loop_budget(case_dir)
    budget = LoopBudget(
        rounds=order.max_rounds or shared.rounds,
        seconds=order.max_seconds or shared.seconds,
        calls=order.max_calls or shared.calls,
        call_chars=shared.call_chars,
    )
    output_contract = (
        f"OUTPUT CONTRACT ({role.name}):\n"
        + _ROLE_SCHEMAS.get(role.name, _ROLE_SCHEMAS["evidence"])
        + "\nReturn the role JSON object as the final answer. Use the read-only "
        "tools; never claim evidence you did not retrieve."
    )
    question = (
        f"WORK ORDER {order.order_id}\n"
        f"Role: {role.name}\n"
        f"Task: {order.task}\n"
        f"Assigned family: {order.family or '(cross-family)'}\n"
        f"Why: {order.why or '(not stated)'}\n"
        f"Priority tools: {', '.join(order.priority_tools) or '(role default)'}\n"
        f"Expected artifact IDs: {', '.join(order.expected_artifact_ids) or '(none)'}\n"
        f"Expected event IDs: {', '.join(order.expected_event_ids) or '(none)'}\n"
        f"Lead kind: {order.lead_kind or '(coverage)'}\n"
        + (f"Lead subject(s): {', '.join(order.lead_subjects)}\n" if order.lead_subjects else "")
        + f"Hypothesis: {order.hypothesis or order.task}\n"
        + f"Benign alternative to weigh: {order.benign_alternative or '(state the strongest innocent explanation)'}\n"
        + f"Refutation test: {order.refutation or '(state what would refute the hypothesis)'}\n"
        + f"Acceptance: {order.acceptance or 'return evidence-linked notes'}\n"
        + f"Negative-evidence rule: {order.negative_evidence_rule}\n"
        + skill_block
        + f"Run context: {work_context}\n\n"
        + (str(work_context_digest) + "\n\n" if work_context_digest else "")
        + _investigative_extras(case_dir, allowed_tools=role.tools)
    )
    sink.emit(new_event(
        run_id, "work_order.started", actor="director", turn_id=turn_id,
        agent_id=agent_id, detail=order.task, data={
            "order_id": order.order_id, "role": order.role,
            "family": order.family, "why": order.why,
            "budget": {"rounds": budget.rounds, "calls": budget.calls,
                       "seconds": budget.seconds},
            "skills": [
                {"skill": r.get("skill"), "version": r.get("version")}
                for r in order.skill_refs
            ],
        },
    ))

    def _on_loop_event(event: dict[str, Any]) -> None:
        kind = str(event.get("event") or "event")
        if kind == "tool_call":
            sink.emit(new_event(
                run_id, "tool.call", actor="agent", turn_id=turn_id,
                agent_id=agent_id, tool=str(event.get("tool") or ""),
                why=str(event.get("why") or ""),
                data={"args": event.get("args") or {}},
            ))
        elif kind == "tool_result":
            summary = event.get("summary") or {}
            error = str(event.get("error") or (
                summary.get("error") if isinstance(summary, dict) else ""
            ) or "")
            sink.emit(new_event(
                run_id, "tool.result", actor="agent", turn_id=turn_id,
                agent_id=agent_id, tool=str(event.get("tool") or ""),
                audit_id=str(event.get("audit_id") or ""),
                status="error" if error else "ok",
                detail=error,
                data={"summary": summary, "replayed": bool(event.get("replayed")),
                      **({"requested_args": event["requested_args"],
                          "rejection_stage": event["rejection_stage"],
                          "allowed_tools": event["allowed_tools"]}
                         if "rejection_stage" in event else {})},
            ))
        elif kind == "round":
            sink.emit(new_event(
                run_id, "agent.round", actor="agent", turn_id=turn_id,
                agent_id=agent_id,
                detail=f"round {event.get('round')}/{event.get('max_rounds')}",
            ))
        elif kind in ("partial", "loop_done"):
            sink.emit(new_event(
                run_id, "agent.partial" if kind == "partial" else "agent.done",
                actor="agent", turn_id=turn_id, agent_id=agent_id,
                detail=str(event.get("reason") or event.get("partial") or ""),
            ))

    try:
        loop = run_context_loop(
            case_dir=case_dir,
            case_id=case_dir.name,
            question=question,
            model=model,
            system_prompt=role.system_prompt,
            task=f"mode2-{role.name}",
            on_event=_on_loop_event,
            budget=budget,
            audit=AuditWriter("nexus", audit_dir=case_dir / "audit"),
            terminal_keys=(
                "notes", "candidate_findings", "narrative", "verdicts",
                "patterns", "corroborated_entities", "summary",
            ),
            allowed_tools=role.tools,
            output_contract=output_contract,
        )
    except Exception as exc:  # noqa: BLE001 — every role has an honest fallback
        log.warning("work order failed (%s): %s", order.order_id, exc)
        result = _fallback_result(order, f"{type(exc).__name__}: {exc}")
        result.elapsed_ms = round((time.monotonic() - started) * 1000, 1)
        order.status = "fallback"
        order.error = result.error or result.partial_reason
        sink.emit(new_event(
            run_id, "work_order.failed", actor="agent", turn_id=turn_id,
            agent_id=agent_id, status="fallback", detail=result.partial_reason,
            data={"order_id": order.order_id},
        ))
        return result

    raw_reply = str(loop.get("reply") or "")
    parsed = _parse_json_object(raw_reply)
    if not parsed and raw_reply.strip():
        parsed = _format_final_answer(model, role.name, raw_reply)
        if parsed:
            sink.emit(new_event(
                run_id, "agent.formatted", actor="agent", turn_id=turn_id,
                agent_id=agent_id,
                detail="prose answer restructured into the role JSON envelope",
            ))
    if isinstance(parsed, dict):
        marked = _mark_ungrounded(parsed, case_dir)
        if marked:
            sink.emit(new_event(
                run_id, "agent.ungrounded", actor="agent", turn_id=turn_id, agent_id=agent_id,
                detail=f"{marked} note(s) or candidate(s) credit a check their cited calls did not return",
            ))
    result = AgentResult(
        order_id=order.order_id,
        role=order.role,
        status="ok" if parsed else "unparsed",
        reply=raw_reply,
        parsed=parsed,
        tool_calls=list(loop.get("tool_calls") or []),
        hits=list(loop.get("hits") or []),
        aggregations=list(loop.get("aggregations") or []),
        audit_id=str(loop.get("audit_id") or ""),
        partial=bool(loop.get("partial")),
        partial_reason=str(loop.get("partial_reason") or ""),
        elapsed_ms=round((time.monotonic() - started) * 1000, 1),
    )
    result.correlation_telemetry = _cross_family_telemetry(case_dir, parsed or {})
    order.status = result.status
    order.result = {
        "notes": len((parsed.get("notes") or []) if isinstance(parsed, dict) else []),
        "candidates": len((parsed.get("candidate_findings") or []) if isinstance(parsed, dict) else []),
        "audit_id": result.audit_id,
        "partial": result.partial,
        # WO-K6: what each skill step did (hit / none / not applicable), so the
        # run record shows whether a skill was actually exercised.
        "skill_steps": _record_skill_steps(order, case_dir),
    }
    # WO-1C item 7 (KR4 / D58): the executed evidence queries are written to
    # the family ledger from the tool calls themselves — never from the plan —
    # so the run's coverage is what ran, not what was intended.
    _record_order_family_queries(case_dir, run_id, result.tool_calls)
    sink.emit(new_event(
        run_id, "work_order.completed", actor="agent", turn_id=turn_id,
        agent_id=agent_id, status=result.status, audit_id=result.audit_id,
        detail=f"{len(result.tool_calls)} tool call(s), "
               f"{len(result.hits)} row(s)",
        data={"order_id": order.order_id, "partial": result.partial},
    ))
    return result


# ---------------------------------------------------------------------------
# Director (M1.2/M3.1)
# ---------------------------------------------------------------------------


def _model_supervisor_for_mode2(
    model: Any,
    *,
    case_dir: Path,
    question: str,
    families: list[tuple[str, int]],
    leads: list[Any],
    max_orders: int,
) -> list[dict[str, Any]]:
    """Mode 2 LLM Director: calls model supervisor in sequential, multi-role configuration (WO-KA5 / T2-34)."""
    from nexus.langgraph.context_loop import _call_model
    from nexus.modes.multi_agent import loads_model_json

    family_lines = "\n".join(f"- {name} ({rows} rows)" for name, rows in families[:30]) or "(no indexed families)"
    lead_lines = "\n".join(
        f"- [{getattr(ld, 'kind', 'lead')}] {getattr(ld, 'subject', '')}: {str(getattr(ld, 'detail', ''))[:140]}"
        for ld in leads[:20]
    ) or "(no leads)"

    messages = [
        {
            "role": "system",
            "content": (
                "You are the investigation director for Mode 2 (sequential multi-role DFIR investigation). "
                "Choose the sequence of work orders for workers to investigate one at a time. "
                "Available roles: evidence (examines one family), correlation (cross-family entity pivot), pattern (ATT&CK technique map). "
                'Reply with ONE JSON object only: {"orders": [{"role": "evidence|correlation|pattern", "family": "<family>", "task": "<investigation task>", "why": "<justification>"}]}. '
                f"Maximum {max_orders} orders. No prose outside the JSON."
            ),
        },
        {
            "role": "user",
            "content": (
                f"Objective: {question}\n\n"
                f"Indexed evidence families (ranked by forensic value):\n{family_lines}\n\n"
                f"Leads raised so far:\n{lead_lines}\n"
            ),
        },
    ]
    try:
        raw = _call_model(model, messages)
        start, end = raw.find("{"), raw.rfind("}")
        if start != -1 and end > start:
            parsed = loads_model_json(raw[start:end + 1])
            if isinstance(parsed, dict) and isinstance(parsed.get("orders"), list):
                valid = []
                for o in parsed["orders"]:
                    if not isinstance(o, dict):
                        continue
                    role = str(o.get("role") or "").strip().lower()
                    if role in ("evidence", "correlation", "pattern"):
                        valid.append({
                            "role": role,
                            "family": str(o.get("family") or "").strip(),
                            "task": str(o.get("task") or f"Investigate {role}"),
                            "why": str(o.get("why") or "model director plan"),
                        })
                return valid[:max_orders]
    except Exception as exc:  # noqa: BLE001 - fallback is the contract
        log.debug("Mode 2 model director call failed, falling back to rule director: %s", exc)
    return []


def plan_work_orders(
    case_dir: Path,
    question: str,
    *,
    run_id: str,
    sink: EventSink,
    model: Any = None,
    max_orders: int = 6,
    known_findings: dict[str, list[dict[str, Any]]] | None = None,
) -> list[WorkOrder]:
    """Director: model supervisor when model configured (WO-KA5), else deterministic rule fallback."""
    case_dir = Path(case_dir)
    audit = AuditWriter("nexus", audit_dir=case_dir / "audit")
    measured_groups = None
    index: dict[str, Any] = {}
    try:
        from nexus.langgraph.backbone import backbone_call

        index = backbone_call("index_mappings", audit=audit, case_id=case_dir.name,
                              case_dir=case_dir)
        families = {
            str(k): int(v or 0)
            for k, v in (index.get("family_rows") or {}).items()
        }
    except Exception as exc:  # noqa: BLE001 — planning must expose a failed index read
        raise RuntimeError(f"director index_mappings failed: {exc}") from exc
    if index.get("error"):
        raise RuntimeError(f"director index_mappings failed: {index['error']}")
    if index.get("es_available") and index.get("evidence_groups") is None:
        raise RuntimeError("director index_mappings did not return measured evidence groups")
    if index.get("evidence_groups") is not None:
        from nexus.knowledge.family_registry import selection_groups

        measured_groups = index["evidence_groups"]
        selection_groups(measured_groups)

    # WO-K5: rank by artifact value, never by row count. Volume is not value -
    # `$MFT` has a million rows on any host and rarely answers the question,
    # while prefetch holds a handful and often does. `rank_families` takes no
    # counts, so volume cannot creep back in.
    from nexus.analysis.work_orders import orders_from_leads, rank_families

    all_families = rank_families(families)
    all_groups = _skill_family_groups(measured_groups, all_families) if measured_groups is not None else None

    def groups_for(sources: list[str]) -> list[set[str]] | None:
        # Rank against the whole case so single-family work orders get the
        # second-family signal and the real case platform, not just one group.
        del sources
        return all_groups
    keywords = _question_keywords(question)
    from nexus.knowledge.attack_needles import extract_techniques as _extract_techs

    all_lead_techs: list[str] = []

    def _collect_techs(items: list[Any]) -> list[str]:
        seen: list[str] = []
        for item in items:
            raw_list = getattr(item, "techniques", None) if not isinstance(item, dict) else item.get("techniques")
            for t in raw_list or ():
                s = str(t).strip().upper()
                if s and s not in seen:
                    seen.append(s)
            text = (
                f"{getattr(item, 'subject', '')} {getattr(item, 'detail', '')}"
                if not isinstance(item, dict)
                else f"{item.get('subject', '')} {item.get('task', '')} {item.get('detail', '')}"
            )
            for t in _extract_techs(text):
                if t not in seen:
                    seen.append(t)
        return seen

    if model is not None:
        try:
            from nexus.analysis.leads import build_leads

            leads = build_leads(case_dir, write=False)
            all_lead_techs = _collect_techs(list(leads))
            families_tuples = [(f, families.get(f, 0)) for f in all_families]
            spawns = _model_supervisor_for_mode2(
                model,
                case_dir=case_dir,
                question=question,
                families=families_tuples,
                leads=leads,
                max_orders=max_orders,
            )
            if spawns:
                # Pair model spawns with matching lead metadata + preserve correlation/pattern/feedback guarantees.
                orders: list[WorkOrder] = []
                for sp in spawns:
                    fam = sp["family"]
                    sk_fams = [fam] if fam else all_families
                    matching_leads = [
                        ld for ld in leads
                        if (fam and str(getattr(ld, "family", "") or "").lower() == fam.lower())
                        or (str(getattr(ld, "subject", "") or "").lower() in sp["task"].lower() and getattr(ld, "subject", ""))
                    ]
                    sp_techs = _collect_techs(matching_leads) or all_lead_techs
                    lead_subjs = tuple(str(getattr(ld, "subject", "") or "") for ld in matching_leads if getattr(ld, "subject", ""))[:4]
                    is_crit = any(str(getattr(ld, "level", "") or "").lower() in ("critical", "high") for ld in matching_leads)
                    orders.append(WorkOrder(
                        order_id=WorkOrder.new_id(),
                        role=sp["role"],
                        task=sp["task"],
                        family=fam,
                        why=sp["why"],
                        lead_subjects=lead_subjs,
                        crit_high=is_crit,
                        techniques=tuple(sp_techs[:8]),
                        priority_tools=("es_mappings", "es_search", "es_aggregate", "run_record"),
                        acceptance="corroborated candidate findings with audit_ids or explicit none",
                        skill_refs=_retrieve_skill_refs(
                            sk_fams, keywords, limit=8,
                            techniques=sp_techs or None,
                            family_groups=groups_for(sk_fams),
                        ),
                        director_source="model",
                    ))
                present_roles = {o.role for o in orders}
                if leads and "correlation" not in present_roles:
                    orders.append(WorkOrder(
                        order_id=WorkOrder.new_id(),
                        role="correlation",
                        task=f"Correlate entities and times across all evidence families for: {question or '(no examiner question)'}",
                        why="Cross-family corroboration before pattern matching",
                        techniques=tuple(all_lead_techs[:8]),
                        priority_tools=("es_search", "es_aggregate", "run_record"),
                        acceptance="corroborated entities/chains with audit_ids or explicit none",
                        skill_refs=_retrieve_skill_refs(all_families, keywords, limit=8, techniques=all_lead_techs or None, family_groups=all_groups),
                        director_source="model",
                    ))
                if leads and "pattern" not in present_roles:
                    orders.append(WorkOrder(
                        order_id=WorkOrder.new_id(),
                        role="pattern",
                        task=f"Map the activity earlier orders established to ATT&CK techniques for: {question or '(no examiner question)'}",
                        why="Framework-grounded pattern check after correlation",
                        techniques=tuple(all_lead_techs[:8]),
                        priority_tools=("rag_search", "es_search", "es_aggregate"),
                        acceptance="patterns with required evidence rows, or explicit no-match",
                        skill_refs=_retrieve_skill_refs(all_families, keywords, limit=8, techniques=all_lead_techs or None, family_groups=all_groups),
                        director_source="model",
                    ))
                feedback = known_findings or {}
                if any(feedback.get(k) for k in ("approved", "draft", "rejected")):
                    orders.append(WorkOrder(
                        order_id=WorkOrder.new_id(),
                        role="correlation",
                        task=f"Apply examiner feedback constraints (approved/draft/rejected) for: {question or '(none)'}",
                        why="examiner findings feedback",
                        techniques=tuple(all_lead_techs[:8]),
                        priority_tools=("es_search", "es_aggregate", "run_record"),
                        acceptance="per-finding disposition: deepened, kept, or dropped",
                        skill_refs=_retrieve_skill_refs(all_families, keywords, limit=8, techniques=all_lead_techs or None, family_groups=all_groups),
                        director_source="model",
                    ))
                for order in orders:
                    sink.emit(new_event(
                        run_id, "plan.work_order", actor="director",
                        data={"order_id": order.order_id, "role": order.role,
                              "family": order.family, "task": order.task,
                              "director_source": "model",
                              "leads": list(order.lead_subjects), "crit_high": order.crit_high,
                              "skills": [
                                  {"skill": r.get("skill"), "version": r.get("version"),
                                   "why": r.get("why")}
                                  for r in order.skill_refs
                              ]},
                    ))
                sink.emit(new_event(
                    run_id, "director.planned", actor="director",
                    detail=f"Model director produced {len(orders)} work order(s)",
                    data={"source": "model", "orders": len(orders)},
                ))
                return orders
        except Exception as exc:  # noqa: BLE001
            log.debug("model director plan failed: %s; falling back to rule director", exc)

    try:
        lead_orders = orders_from_leads(
            case_dir, question, families=all_families, max_orders=max(1, max_orders - 2),
        )
    except Exception as exc:  # noqa: BLE001 - the director must still plan
        log.warning("director lead planning failed: %s", exc)
        lead_orders = []

    orders: list[WorkOrder] = []
    for item in lead_orders:
        lead_family = str(item.get("family") or "")
        skill_families = [lead_family] if lead_family else all_families
        orders.append(WorkOrder(
            order_id=WorkOrder.new_id(),
            role="evidence",
            task=str(item.get("task") or ""),
            family=str(item.get("family") or ""),
            why=(
                f"lead ({item.get('lead_kind')}): {item.get('hypothesis')}"
                if item.get("lead_kind") else "artifact-value coverage"
            ),
            lead_kind=str(item.get("lead_kind") or ""),
            lead_subjects=tuple(str(s) for s in (item.get("lead_subjects") or ()) if s),
            crit_high=bool(item.get("crit_high")),
            techniques=tuple(str(t) for t in (item.get("techniques") or ()) if t),
            software=tuple(str(s) for s in (item.get("software") or ()) if s),
            hypothesis=str(item.get("hypothesis") or ""),
            benign_alternative=str(item.get("benign_alternative") or ""),
            refutation=str(item.get("refutation") or ""),
            priority_tools=("es_mappings", "es_search", "es_aggregate", "run_record"),
            # One candidate per claim: the alternative and the refutation test are fields of it.
            # Asked for without a place to put them, they came back as candidates of their own
            # (Mode 2 run 5, 2026-10-14: 8 of 12 candidates were "Benign alternative ..." and
            # "What would refute ..." items).
            acceptance=(
                "for EACH lead listed, one candidate finding stating whether it held, with "
                "benign_alternative (the benign explanation that fits equally well) and "
                "refutation (what would refute it, with the audit_ids of the rows that test it); "
                "a lead you could not test is a candidate saying so and why"
                if item.get("crit_high") else
                "state whether the hypothesis held as one candidate finding; in that "
                "candidate, fill benign_alternative (the benign explanation that fits "
                "equally well) and refutation (what would refute it, with the audit_ids "
                "of the rows that test it)"
            ),
            skill_refs=_retrieve_skill_refs(
                skill_families, keywords, limit=8,
                techniques=list(item.get("techniques") or ()) or None,
                family_groups=groups_for(skill_families),
            ),
        ))
    rule_lead_techs = _collect_techs(list(lead_orders))
    # IC-3: the crit/high orders are kept whole; the plan's size limit applies to the rest.
    crit_orders = [o for o in orders if o.crit_high]
    lead_rest = [o for o in orders if not o.crit_high]
    orders = []
    orders.append(WorkOrder(
        order_id=WorkOrder.new_id(),
        role="correlation",
        task=(f"Correlate entities and times across all evidence families for: "
              f"{question or '(no examiner question)'}"),
        why="Cross-family corroboration before pattern matching",
        priority_tools=("es_search", "es_aggregate", "run_record"),
        acceptance="corroborated entities/chains with audit_ids or explicit none",
        skill_refs=_retrieve_skill_refs(all_families, keywords, limit=8, techniques=rule_lead_techs or None, family_groups=all_groups),
    ))
    from nexus.langgraph.case_intake import insider_intake
    from nexus.langgraph.query_pack import load_case_intake

    frameworks = ("ATT&CK techniques and the Insider Threat Matrix (the examiner names an insider case)"
                  if insider_intake(load_case_intake(case_dir)) else "ATT&CK techniques")
    orders.append(WorkOrder(
        order_id=WorkOrder.new_id(),
        role="pattern",
        task=(f"Map the activity the earlier orders established to {frameworks} for: "
              f"{question or '(no examiner question)'}"),
        why="Framework-grounded pattern check after correlation",
        priority_tools=("rag_search", "es_search", "es_aggregate"),
        acceptance="patterns with required evidence rows, or explicit no-match",
        skill_refs=_retrieve_skill_refs(all_families, keywords, limit=8, techniques=rule_lead_techs or None, family_groups=all_groups),
    ))

    # 4j.16 — examiner accept/reject feeds the next round: approved findings
    # seed a deepen order, rejected findings become exclusion constraints.
    feedback = known_findings or {}
    approved = list(feedback.get("approved") or [])
    draft = list(feedback.get("draft") or [])
    rejected = list(feedback.get("rejected") or [])
    feedback_order: WorkOrder | None = None
    if approved or draft or rejected:
        parts = [f"Examiner findings feedback for: {question or '(none)'}."]
        if approved:
            parts.append(
                "EXAMINER-APPROVED (deepen/extend with new independent "
                "evidence; do not merely restate): "
                + "; ".join(f"{f.get('id')} {f.get('title')}" for f in approved[:8])
                + ".")
        if draft:
            parts.append(
                "PENDING DRAFTS (already staged — only re-propose with new "
                "corroboration or a material correction): "
                + "; ".join(f"{f.get('id')} {f.get('title')}" for f in draft[:8])
                + ".")
        if rejected:
            parts.append(
                "EXAMINER-REJECTED (negative constraint — do not re-propose "
                "without new, independent, cited evidence; if the existing "
                "evidence supports the rejection, say so): "
                + "; ".join(f"{f.get('id')} {f.get('title')}" for f in rejected[:8])
                + ".")
        parts.append(
            "Use new queries and cite audit_ids; a restatement of already "
            "staged evidence is not new evidence.")
        feedback_order = WorkOrder(
            order_id=WorkOrder.new_id(),
            role="correlation",
            task=" ".join(parts),
            why=(
                f"examiner feedback: {len(approved)} approved / "
                f"{len(draft)} draft / {len(rejected)} rejected"),
            priority_tools=("es_search", "es_aggregate", "run_record"),
            acceptance=(
                "per-finding disposition: deepened with new evidence, kept "
                "as-is, or explicitly dropped"),
            skill_refs=_retrieve_skill_refs(all_families, keywords, limit=8, techniques=rule_lead_techs or None, family_groups=all_groups),
        )
        orders = orders + [feedback_order]

    # IC-3: every crit/high order, then the lesser lead and coverage orders as far as the plan's size
    # allows, then correlation, pattern and the examiner feedback. The size used to be cut from the end of
    # one list, which could drop the pattern order and kept only the first four leads.
    room = max(0, max_orders - len(crit_orders) - len(orders))
    orders = crit_orders + lead_rest[:room] + orders
    for order in orders:
        if not order.director_source:
            order.director_source = "rule_fallback"
        sink.emit(new_event(
            run_id, "plan.work_order", actor="director",
            data={"order_id": order.order_id, "role": order.role,
                  "family": order.family, "task": order.task,
                  "director_source": order.director_source,
                  "leads": list(order.lead_subjects), "crit_high": order.crit_high,
                  "skills": [
                      {"skill": r.get("skill"), "version": r.get("version"),
                       "why": r.get("why")}
                      for r in order.skill_refs
                  ]},
        ))
    return orders


# ---------------------------------------------------------------------------
# Supervisor (M1.2) — LangGraph StateGraph
# ---------------------------------------------------------------------------


def _layer_status() -> dict[str, Any]:
    """The ablation toggle state, for the run record (WO-K8). Best-effort."""
    try:
        from nexus.analysis.layers import layer_status

        return layer_status()
    except Exception:  # noqa: BLE001 - a run must not fail over a reporting nicety
        return {}


def _absence_record(case_dir: Path) -> dict[str, Any]:
    """The absence statement, for the run record (WO-K7). Best-effort."""
    try:
        from nexus.analysis.absence import record

        return record(case_dir)
    except Exception:  # noqa: BLE001
        return {}


def _settle_blockers(case_dir: Path, run_id: str) -> list[str]:
    """Why this run may not settle yet (WO-1C item 7 / KR4).

    An indexed family with rows that this run never queried successfully is an
    unexamined artifact. A run may not declare itself converged/complete while
    one exists, unless the run record states why (e.g. the family is out of
    scope for this case, or the query failed for a named reason).
    """
    try:
        from nexus.analysis.family_ledger import build_family_ledger, settle_blockers

        return list(settle_blockers(build_family_ledger(case_dir, run_id=run_id)))
    except Exception:  # noqa: BLE001
        return []


def _apply_settle_blockers(
    case_dir: Path,
    run_id: str,
    state: dict[str, Any],
    *,
    emit: Any,
) -> list[str]:
    """Record this run's settle blockers on the state. Best-effort.

    Called at every settle point (assess / synthesis / finalize). The blockers
    are reported on the run record and in the events so an examiner sees the
    run's own unexamined families instead of a bare "completed".
    """
    blockers = _settle_blockers(case_dir, run_id)
    state["settle_blockers"] = blockers
    state["family_ledger"] = _family_ledger_state(case_dir, run_id)
    if blockers:
        emit(new_event(
            run_id, "run.settle_blocked", actor="director",
            detail=f"{len(blockers)} unexamined artifact family(ies)",
            data={"blockers": blockers},
        ))
    return blockers


def _family_ledger_state(case_dir: Path, run_id: str) -> dict[str, Any]:
    """This run's family coverage ledger, or ``{}`` when it cannot be built."""
    if not run_id:
        return {}
    try:
        from nexus.analysis.family_ledger import build_family_ledger

        return build_family_ledger(case_dir, run_id=run_id)
    except Exception:  # noqa: BLE001
        return {}


class Mode3State(dict):
    """Typed-ish state; LangGraph accepts a plain dict subclass here."""


def _persist_state(case_dir: Path, run_id: str, state: dict[str, Any]) -> None:
    # TA-5.2: every save carries the knowledge chosen so far (`run_mode2` records it), so a stopped run says it too.
    from nexus.analysis.knowledge_record import current as _knowledge

    if _knowledge() is not None:
        state["knowledge"] = _knowledge().section()
    from nexus.analysis.model_calls import section as model_call_section

    if (measurement := model_call_section(case_dir, run_id)) is not None:
        state["model_measurement"] = measurement
    path = Path(case_dir) / _MODE2_DIR / f"{run_id}.json"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2, default=str), encoding="utf-8")
        atomic.replace(tmp, path)
    except OSError as exc:
        log.warning("run state persist failed: %s", exc)


#: Every nonterminal status in which a Mode 2/3 run is still writing to this
#: case. Mode 2 persists ``verified`` and ``assessed`` between follow-up work
#: orders too; those states are not completion.
MODE_LIVE_STATUSES = ("running", "planned", "verified", "assessed")


def busy_runs(case_dir: Path | str, own_run_id: str = "") -> list[dict[str, str]]:
    """Every Mode 2/3 run still writing to this case, as plain dicts.

    Transport-agnostic on purpose. The dashboard's 409 body and the CLI's
    refusal must answer from the same list, or the two surfaces disagree
    about whether a case is free — which is how a second ``nexus mode2 run``
    got to start while the first was still investigating (36f, reproduced on
    the real path: a live run in ``planned`` returned no busy runs at all).

    Read from the run records themselves rather than a lock file so a crashed
    process cannot wedge a case forever; a record left live is reaped on the
    next start.
    """
    case_dir = Path(case_dir)
    running: list[dict[str, str]] = []
    from nexus.langgraph.pipeline_runs import read_mode_run_recovery

    for sub, prefix in (("mode2_runs", "M2-"), ("mode3_runs", "M3-")):
        d = case_dir / "analysis" / sub
        if not d.is_dir():
            continue
        for rec in sorted(d.glob(f"{prefix}*.json")):
            try:
                loaded = json.loads(rec.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(loaded, dict):
                continue
            if str(loaded.get("status") or "") not in MODE_LIVE_STATUSES:
                continue
            rid = str(loaded.get("run_id") or rec.stem)
            if read_mode_run_recovery(case_dir, rid) is not None:
                continue
            if own_run_id and rid == own_run_id:
                continue
            running.append({"run_id": rid, "status": "running", "source": sub})
    # Mode 1 too (D133). This list is the CLIs' only busy check, and it read Modes 2 and 3
    # alone, so `nexus interpret` and a Mode 2 run could stage into one findings.json together.
    from nexus.langgraph.pipeline_runs import live_analysis_runs

    for entry in live_analysis_runs(case_dir):
        if not (own_run_id and entry["run_id"] == own_run_id):
            running.append(entry)
    return running


def busy_message(busy: list[dict[str, str]]) -> str:
    """The one refusal text both surfaces print."""
    ids = ", ".join(str(b.get("run_id") or "") for b in busy) or "unknown"
    return (
        "another analysis run is already running on this case "
        f"({ids}) — wait for it to finish, or stop it, before starting another."
    )


@egress_bound
def run_mode2(
    case_dir: Path,
    question: str,
    *,
    model: Any = None,
    run_id: str = "",
    on_event: Callable[[dict[str, Any]], None] | None = None,
    max_orders: int = 6,
    resume: bool = True,
    es_ok: bool | None = None,
    context_policy: str = "independent",
) -> dict[str, Any]:
    """Run Mode 2 with the knowledge it chooses recorded where it is chosen (TA-5.2); see :func:`_run_mode2`."""
    from nexus.analysis.knowledge_record import recording

    with recording():
        return _run_mode2(case_dir, question, model=model, run_id=run_id, on_event=on_event,
                          max_orders=max_orders, resume=resume, es_ok=es_ok, context_policy=context_policy)


def _run_mode2(
    case_dir: Path,
    question: str,
    *,
    model: Any = None,
    run_id: str = "",
    on_event: Callable[[dict[str, Any]], None] | None = None,
    max_orders: int = 6,
    resume: bool = True,
    es_ok: bool | None = None,
    context_policy: str = "independent",
) -> dict[str, Any]:
    """Run the Mode 2 (multi-role) supervisor graph and return the final run record.

    Steps: director -> worker(s) -> verifier -> synthesis -> finalize.
    Every state change is persisted so a reload can resume; every tool call is
    audited; DRAFT candidates are returned but never staged here.

    ``context_policy`` (WO-1C item 3) is recorded on the run record:
    ``independent`` (default) sees evidence only; ``informed`` may read the
    case's prior reports and DRAFT findings as labelled examiner context.
    """
    case_dir = Path(case_dir)
    run_id = run_id or f"M2-{datetime.now(UTC).strftime('%Y%m%dT%H%M%S')}-{uuid4().hex[:6]}"
    sink = EventSink(case_dir, run_id, callback=on_event)
    from nexus.langgraph.lane_gate import coverage_snapshot

    state: dict[str, Any] = {
        "run_id": run_id,
        "case_id": case_dir.name,
        "question": question,
        "created_at": _now(),
        "status": "running",
        "product_mode": "multi-role",
        "orders": [],
        "order_index": 0,
        "results": [],
        "verdicts": [],
        "narrative": "",
        "candidates": [],
        "dispositions": [],
        "gaps": [],
        "coverage": {},
        "evidence_coverage": coverage_snapshot(case_dir),
        # WO-K8/WO-K7: the Mode 2 record carries the same layer state and absence
        # statement the pipeline run record does (D30). Without them an ablation
        # number could not be read against what was active, and a zero-finding
        # Mode 2 run could not say what it observed.
        "layers": _layer_status(),
        "absence": _absence_record(case_dir),
        "steering": [],
        "stop_reason": "",
        "max_orders": max_orders,
        "followup_rounds": 0,
        "followups_limit": _env_int(
            "NEXUS_MODE2_FOLLOWUPS", 8, low=0, high=24),
        "evidence_signature": None,
        "stagnant_verdict_rounds": 0,
        "stagnant_conclusion_rounds": 0,
        "convergence_reason": "",
        "explicit_convergence_reason": False,
        "converged_no_new_evidence": False,
        "examiner_feedback": {},
    }
    from nexus.langgraph.pipeline_runs import configured_model

    state["model"] = configured_model()
    # WO-1C item 3: the context policy is decided before the run and recorded
    # on it, exactly as the Mode 1 pipeline run record does. A Mode 2 run
    # defaults to independent; the dashboard passes `informed` when the
    # examiner asks for prior context.
    from nexus.analysis.context_policy import normalize_policy

    state["context_policy"] = normalize_policy(context_policy)
    state_path = case_dir / _MODE2_DIR / f"{run_id}.json"
    from nexus.langgraph.pipeline_runs import (
        effective_mode_run_record,
        mode_run_recovery_exists,
    )

    if mode_run_recovery_exists(case_dir, run_id):
        try:
            loaded = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            loaded = None
        if isinstance(loaded, dict) and loaded.get("run_id") == run_id:
            recovered = effective_mode_run_record(case_dir, run_id, loaded)
            if recovered.get("status") == "interrupted":
                return recovered
        return {
            "run_id": run_id,
            "case_id": case_dir.name,
            "status": "failed",
            "stop_reason": "invalid_recovery_event",
            "error": "recovery marker exists but does not match this run record",
        }
    if resume and state_path.is_file():
        try:
            loaded = json.loads(state_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and loaded.get("run_id") == run_id:
                state.update(loaded)
                from nexus.analysis.knowledge_record import current as _knowledge

                if _knowledge() is not None:
                    _knowledge().merge(loaded.get("knowledge"))
                # Stopped, completed, and failed runs are terminal. Resuming
                # them used to re-enter verify/synthesis and append a second
                # pass onto a finished investigation.
                if str(state.get("status") or "") in (
                    "stopped", "completed", "failed", "interrupted",
                ):
                    return state
                state["status"] = "running"
                state.pop("completed_at", None)
                # A stale "paused" stop_reason otherwise shows on a running run.
                state["stop_reason"] = ""
                state.setdefault("followup_rounds", 0)
                state.setdefault("followups_limit", _env_int(
                    "NEXUS_MODE2_FOLLOWUPS", 8, low=0, high=24))
                state.setdefault("evidence_signature", None)
                state.setdefault("stagnant_verdict_rounds", 0)
                state.setdefault("stagnant_conclusion_rounds", 0)
                state.setdefault("convergence_reason", "")
                state.setdefault("explicit_convergence_reason", False)
                state.setdefault("converged_no_new_evidence", False)
                state.setdefault("examiner_feedback", {})
        except (OSError, ValueError):
            pass

    from nexus.analysis.model_calls import bind as bind_model_calls

    bind_model_calls(case_dir, run_id, model, resuming=resume and state_path.is_file(),
                     previous=state.get("model_measurement"))
    # Let the shared preflight distinguish a live dashboard worker thread from
    # a dead worker inside the still-running web-server process.
    state["process_pid"] = os.getpid()
    state["process_thread_id"] = threading.get_native_id()

    # Elasticsearch is required for a Mode 2 run (the workers query the N3
    # index). Refuse before any work starts instead of producing a hollow run.
    ready = elasticsearch_ready() if es_ok is None else bool(es_ok)
    if not ready:
        state["status"] = "failed"
        state["stop_reason"] = "elasticsearch_required"
        _persist_state(case_dir, run_id, state)
        return state
    # A Mode 2 run is an LLM run: with no model, refuse before any work starts. It used to
    # run every work order through the fallback and then report "model unavailable" (D132).
    if model is None:
        state["status"] = "failed"
        state["stop_reason"] = "no model configured"
        state["error"] = state["stop_reason"]
        _persist_state(case_dir, run_id, state)
        return state

    # WO-R1F item 7c, D467: the case digest is built once and its case facts and top leads reach every
    # worker (best-effort by design: a digest failure must not take the run down, and the event says so).
    try:
        from nexus.langgraph.briefing import case_briefing
        from nexus.langgraph.case_digest import build_case_digest

        brief = case_briefing(case_dir)
        state["digest_summary"] = _digest_summary(build_case_digest(case_dir, brief=brief))
        sink.emit(new_event(
            run_id, "briefing.ready", actor="system",
            detail=(f"{len(brief.get('alerts') or [])} alert(s), "
                    f"{(brief.get('lead_counts') or {}).get('total', 0)} lead(s)"),
            data={"alerts": len(brief.get("alerts") or []),
                  "leads": (brief.get("lead_counts") or {}).get("total", 0)},
        ))
    except Exception as exc:  # noqa: BLE001
        state["digest_summary"] = ""
        sink.emit(new_event(
            run_id, "briefing.failed", actor="system", detail=str(exc)[:200],
        ))

    sink.emit(new_event(run_id, "run.started", actor="system",
                        detail=question, data={"case_id": case_dir.name}))

    def _order_dicts() -> list[dict[str, Any]]:
        return [o if isinstance(o, dict) else o.to_dict() for o in state["orders"]]

    def _work_context(**work: Any) -> dict[str, Any]:
        # One source of the mandatory context for investigation, verification and synthesis.
        return {"digest_summary": state.get("digest_summary") or "",
                "steering": read_steering(case_dir, run_id),
                "examiner_feedback": state.get("examiner_feedback") or {}, **work}

    # ── Director node ──────────────────────────────────────────────────
    def director_node(_state: dict[str, Any]) -> dict[str, Any]:
        # 4j.16 — read examiner decisions fresh so a resumed run also picks up
        # findings approved/rejected since the last turn. Prior findings are context an
        # `informed` run asks for (WO-1C item 3); an `independent` run sees the evidence, the
        # leads and its own results only. It used to get every DRAFT of the case's other runs
        # as a work order (2026-10-14, CASE-C5B04D31).
        state["examiner_feedback"] = (
            examiner_feedback(case_dir) if state.get("context_policy") == "informed" else {})
        if not state["orders"]:
            orders = plan_work_orders(
                case_dir, question, run_id=run_id, sink=sink,
                model=model,
                max_orders=max_orders,
                known_findings=state["examiner_feedback"],
            )
            state["orders"] = [o.to_dict() for o in orders]
        state["status"] = "planned"
        _persist_state(case_dir, run_id, state)
        sink.emit(new_event(
            run_id, "plan.ready", actor="director",
            detail=f"{len(state['orders'])} work order(s)",
            data={
                "feedback": {
                    key: len(state["examiner_feedback"].get(key) or [])
                    for key in ("approved", "draft", "rejected")
                },
            },
        ))
        return state

    def _halt_if_requested() -> bool:
        """Apply the control sidecar at a work-order boundary.

        Checked before every worker, and again before verify/synthesis, so a
        stop or pause requested during the last evidence order still halts
        before the verifier starts. The pause node is the only emitter.
        """
        controls = read_controls(case_dir, run_id)
        if controls.get("stop_requested"):
            state["status"] = "stopped"
            state["stop_reason"] = "examiner_stop"
            _persist_state(case_dir, run_id, state)
            return True
        if controls.get("pause_requested"):
            state["status"] = "paused"
            state["stop_reason"] = "paused"
            _persist_state(case_dir, run_id, state)
            return True
        return False

    # ── Worker node ────────────────────────────────────────────────────
    def worker_node(_state: dict[str, Any]) -> dict[str, Any]:
        if _halt_if_requested():
            return state
        orders = _order_dicts()
        index = int(state.get("order_index") or 0)
        if index >= len(orders):
            return state
        raw = orders[index]
        order = WorkOrder.from_dict(raw)
        context = _work_context(
            previous_results=[
                {
                    "role": r.get("role"),
                    "order_id": r.get("order_id"),
                    "notes": (r.get("parsed") or {}).get("notes") or [],
                    "candidates": (r.get("parsed") or {}).get("candidate_findings") or [],
                    "coverage": (r.get("parsed") or {}).get("coverage") or {},
                    "verdicts": (r.get("parsed") or {}).get("verdicts") or [],
                    "status": r.get("status"),
                    "partial": bool(r.get("partial")),
                }
                for r in _previous_results_for_order(state, order)
            ],
        )
        result = run_work_order(
            order, case_dir=case_dir, model=model, run_id=run_id,
            sink=sink, context=context,
        )
        state.setdefault("results", []).append(result.to_dict())
        state["order_index"] = index + 1
        _persist_state(case_dir, run_id, state)
        return state

    # ── Verifier node ──────────────────────────────────────────────────
    def _candidate_pool() -> list[dict[str, Any]]:
        from nexus.analysis.integrity import benign_claim_reason

        rows: list[dict[str, Any]] = []
        for result in state.get("results", []):
            if str(result.get("role") or "") in ("verifier", "synthesis"):
                continue
            parsed = result.get("parsed") or {}
            rows.extend(parsed.get("candidate_findings") or [])
            rows.extend(parsed.get("findings") or [])
        # A benign/negative control conclusion is not a candidate to verify,
        # follow up on, or compose into a finding (GH-009 Mode 2 baseline).
        return [r for r in rows if isinstance(r, dict) and not benign_claim_reason(r)]

    def verify_node(_state: dict[str, Any]) -> dict[str, Any]:
        # Only what has not been verified yet: a claim already verified with the same citations
        # keeps its verdict (verdicts merge by claim, D189). The whole pool used to be re-verified
        # after every follow-up round, ~10 minutes each, on unchanged candidates (2026-10-14,
        # Mode 2 run 3). A candidate a follow-up re-cites is verified again.
        verified = set(state.get("verified_candidates") or [])
        fresh: dict[str, dict[str, Any]] = {}
        fresh_claims: dict[str, str] = {}
        pool = _candidate_pool()
        for candidate, claim in zip(pool, _claim_keys(case_dir, pool), strict=True):
            key = json.dumps([claim, sorted(_candidate_audit_ids(candidate))])
            if key not in verified and key not in fresh:
                fresh[key] = candidate
                fresh_claims[key] = claim
        candidates = list(fresh.values())
        if not candidates:
            if verified:
                sink.emit(new_event(
                    run_id, "verify.skipped", actor="verifier",
                    detail="no new or re-cited candidate since the last verification",
                ))
            state["status"] = "verified"
            _refresh_correlation_telemetry(case_dir, state)
            _persist_state(case_dir, run_id, state)
            return state
        order = WorkOrder(
            order_id=WorkOrder.new_id(),
            role="verifier",
            task="Verify or refute the candidate findings in the run context with tool calls.",
            why="Adversarial refutation before synthesis",
            acceptance="per-candidate class confirmed/inferred/refuted with basis",
        )
        result = run_work_order(
            order, case_dir=case_dir, model=model, run_id=run_id, sink=sink,
            context=_work_context(candidates=candidates),
        )
        state.setdefault("results", []).append(result.to_dict())
        if result.status == "ok":
            # Recorded only once the pass ran, so a failed pass is retried, not skipped.
            state["verified_candidates"] = sorted(verified | set(fresh))
        else:
            gaps = list(state.get("gaps") or [])
            msg = f"verifier pass returned {result.status}; {len(fresh)} candidate(s) not adversarially verified"
            if msg not in gaps:
                gaps.append(msg)
            state["gaps"] = gaps
        parsed = result.parsed or {}
        # A verdict is the verdict of the claim it answers (D189): the candidate of this pass whose
        # title it names, else the rows it cites, else its title. A later pass on the same claim,
        # however re-worded, replaces it.
        claim_of_title = {
            " ".join(str(fresh[key].get("title") or "").split()).lower(): fresh_claims[key]
            for key in fresh
        }
        merged = {
            str(v.get("claim_key") or _title_key(v)): v
            for v in (state.get("verdicts") or [])
            if str(v.get("title") or "").strip()
        }
        for verdict in parsed.get("verdicts") or []:
            if not isinstance(verdict, dict) or not str(verdict.get("title") or "").strip():
                continue
            title = " ".join(str(verdict.get("title") or "").split()).lower()
            verdict["claim_key"] = (claim_of_title.get(title)
                                    or _claim_keys(case_dir, [verdict])[0])
            merged[verdict["claim_key"]] = verdict
        state["verdicts"] = list(merged.values())
        # Carry provenance forward: a verdict the model returned without
        # audit_ids inherits them from the candidate it names, so a confirmed
        # claim cannot lose its evidence linkage before synthesis.
        _backfill_audit_ids(list(state.get("verdicts") or []), candidates)
        # WO-R2F item 3 (D42): a refutation needs a positive control. A verdict
        # that claims "refuted" while every call it cites returned 0 rows is not
        # a refutation - it is a lookup that found nothing, which on SC1 turned
        # two critical Hayabusa detections into "not supported by retrieved
        # evidence" while their rows were in the index. Downgrade it to
        # ``unverifiable`` and keep the basis, so the claim survives to
        # synthesis instead of being silently discarded as refuted.
        for verdict in state.get("verdicts") or []:
            if str(verdict.get("class") or "").strip().lower() != "refuted":
                continue
            ids = _candidate_audit_ids(verdict)
            if not ids or not _zero_hit_citation(case_dir, ids):
                continue
            verdict["class"] = "unverifiable"
            verdict["downgraded_from"] = "refuted"
            verdict["basis"] = (
                str(verdict.get("basis") or "").strip()
                + " [downgraded: the cited call(s) returned 0 rows, which is a "
                "failed lookup, not negative evidence]"
            ).strip()
            sink.emit(new_event(
                run_id, "verify.downgraded", actor="verifier",
                detail=str(verdict.get("title") or "")[:160],
                data={"audit_ids": ids},
            ))
        # D238: a confirmation needs its basis to be what its cited calls returned, as a refutation needs a
        # positive control (above).
        from nexus.langgraph.named_events import downgrade_ungrounded_confirmations

        for verdict in downgrade_ungrounded_confirmations(state.get("verdicts") or [], case_dir):
            sink.emit(new_event(
                run_id, "verify.downgraded", actor="verifier",
                detail=str(verdict.get("title") or "")[:160],
                data={"audit_ids": _candidate_audit_ids(verdict), "from": "confirmed"},
            ))
        _refresh_correlation_telemetry(case_dir, state)
        state["status"] = "verified"
        _persist_state(case_dir, run_id, state)
        sink.emit(new_event(
            run_id, "verify.completed", actor="verifier",
            detail=f"{len(state['verdicts'])} verdict(s)",
            data={"classes": sorted({
                str(v.get("class") or "").lower()
                for v in state["verdicts"] if v.get("class")
            })},
        ))
        return state

    # ── Corroboration assessor (M4) ────────────────────────────────────
    def assess_node(_state: dict[str, Any]) -> dict[str, Any]:
        verdicts = state.get("verdicts") or []
        classes = {str(v.get("class") or "").lower() for v in verdicts}
        # Conclusions, not activity: the claims and their verdicts, keyed by
        # claim identity (subject + cited rows) rather than the model's wording.
        # Titles were reworded by every follow-up, resetting
        # `stagnant_verdict_rounds` to 0 and running all 8 follow-up rounds on
        # the same confirmed claim (GH-003 baseline: 4/8 and still going;
        # GH-009: 6/8). Citations alone are not new evidence either: a re-cited
        # claim is re-verified, and if its class does not move the round is
        # stagnant.
        pool_for_sig = _candidate_pool()
        signature = [
            sorted({_convergence_key(case_dir, c) for c in pool_for_sig}),
            sorted(json.dumps([
                _convergence_key(case_dir, v),
                str(v.get("class") or "").strip().lower(),
            ]) for v in verdicts),
        ]
        previous = state.get("evidence_signature")
        next_questions, pivots = _replan_inputs(state)
        # Coverage is evaluated once per assess pass. Open questions and
        # unworked pivots are real remaining work regardless of index size.
        blockers = _apply_settle_blockers(case_dir, run_id, state, emit=sink.emit)
        used = int(state.get("followup_rounds") or 0)
        all_steer = read_steering(case_dir, run_id)
        seen_steer = int(state.get("steering_seen") or 0)
        fresh_steer = [str(s.get("text") or "").strip() for s in all_steer[seen_steer:] if str(s.get("text") or "").strip()]
        candidate_sig, verdict_sig = signature
        prev_candidate_sig = previous[0] if isinstance(previous, list) and len(previous) > 1 else None
        prev_verdict_sig = previous[1] if isinstance(previous, list) and len(previous) > 1 else None
        no_new_conclusions = (
            used > 0
            and prev_candidate_sig is not None
            and prev_verdict_sig is not None
            and candidate_sig == prev_candidate_sig
            and verdict_sig == prev_verdict_sig
            and not next_questions
            and not pivots
            and not fresh_steer
            and not blockers
        )
        state["stagnant_verdict_rounds"] = (
            int(state.get("stagnant_verdict_rounds") or 0) + 1 if no_new_conclusions else 0
        )
        state["stagnant_conclusion_rounds"] = (
            int(state.get("stagnant_conclusion_rounds") or 0) + 1 if no_new_conclusions else 0
        )
        stagnant_convergence = (
            used >= 2
            and int(state.get("stagnant_conclusion_rounds") or 0) >= 2
            and not blockers
            and not fresh_steer
        )
        legacy_convergence = (
            previous is not None and signature == previous
            and not next_questions and not pivots
        )
        if legacy_convergence or stagnant_convergence:
            state["converged_no_new_evidence"] = True
            if stagnant_convergence:
                state["convergence_reason"] = (
                    "no new findings or verdict changes across 2 consecutive follow-up rounds"
                )
                state["explicit_convergence_reason"] = True
            state["status"] = "assessed"
            state["settle_blocked"] = bool(blockers)
            _persist_state(case_dir, run_id, state)
            sink.emit(new_event(
                run_id, "run.converged", actor="director",
                detail=state.get("convergence_reason") or "no new evidence in the last follow-up round"))
            return state
        state["evidence_signature"] = signature
        limit = int(state.get("followups_limit") or 0)
        needs = classes & {"refuted", "inferred"}
        # WO-R1F item 7c: a worker's `next_questions` and any NEW PIVOT ENTITY it
        # surfaced must become new orders too. Before this, follow-ups came only
        # from refuted/inferred verdicts, so "I need X checked" reached no one and
        # the director could never re-plan from what a worker actually found.
        # WO-1C item 7 (KR4): a run with an indexed, populated artifact family
        # it never successfully queried has not examined the evidence, whatever
        # its verdict classes say. Block settlement and say so, rather than
        # reporting a converged run that skipped artifacts.
        if fresh_steer:
            state["steering_seen"] = len(all_steer)
        if (not needs and not next_questions and not pivots and not fresh_steer) or used >= limit:
            state["status"] = "assessed"
            state["settle_blocked"] = bool(blockers)
            _persist_state(case_dir, run_id, state)
            return state

        refuted = [str(v.get("title") or "(untitled)")
                   for v in verdicts
                   if str(v.get("class") or "").lower() == "refuted"]
        inferred = [str(v.get("title") or "(untitled)")
                    for v in verdicts
                    if str(v.get("class") or "").lower() == "inferred"]
        role = (
            "evidence"
            if (refuted or next_questions or pivots) and not inferred
            else ("correlation" if (inferred or not refuted) else "evidence")
        )
        priority = (
            ("es_search", "es_aggregate", "sample_rows", "run_record")
            if role == "evidence"
            else ("es_search", "es_aggregate", "run_record")
        )
        task_parts = [
            f"Follow-up corroboration round {used + 1}/{limit}.",
            f"Examiner question: {question or '(none)'}.",
        ]
        if refuted:
            task_parts.append(
                "REFUTED candidates — find independent counter-evidence or "
                "confirm the refutation with a second artifact family: "
                + "; ".join(refuted[:6]) + ".")
        if inferred:
            task_parts.append(
                "INFERRED candidates — corroborate with an independent "
                "family/audit run to escalate, or show the inference is not "
                "supported: " + "; ".join(inferred[:6]) + ".")
        if next_questions:
            task_parts.append(
                "OPEN QUESTIONS from earlier workers, by id — settle each in "
                "question_dispositions (answered with the calls that answer it, or "
                "unanswerable with why): " + "; ".join(next_questions[:6]) + ".")
        if pivots:
            task_parts.append(
                "NEW ENTITIES to pivot on — check their parentage, persistence, "
                "network and credential activity: " + "; ".join(pivots[:6]) + ".")
        if fresh_steer:
            task_parts.append("EXAMINER STEERING (prioritize): " + "; ".join(fresh_steer[-3:]) + ".")
        task_parts.append(
            "Use new queries, not a re-run of the same query. If nothing new "
            "exists, say so explicitly and cite run_record.")
        families = [str(o.get("family") or "") for o in _order_dicts()
                    if o.get("family")]
        followup_techs = [str(t) for o in _order_dicts() for t in (o.get("techniques") or ()) if t]
        order = WorkOrder(
            order_id=WorkOrder.new_id(),
            role=role,
            task=" ".join(task_parts),
            why=f"{len(refuted)} refuted / {len(inferred)} inferred candidate(s)",
            pivot_entities=tuple(pivots[:6]),
            source_orders=_followup_sources(state, next_questions[:6], pivots[:6], [*refuted[:6], *inferred[:6]]),
            priority_tools=priority,
            acceptance=(
                "per-candidate corroboration or honest exhaustion; no invented "
                "evidence"),
            skill_refs=_retrieve_skill_refs(
                families, _question_keywords(question), limit=3,
                techniques=followup_techs or None,
                family_groups=_case_family_groups(case_dir, families)),
        )
        state["orders"].append(order.to_dict())
        state["followup_rounds"] = used + 1
        state["status"] = "assessed"
        _persist_state(case_dir, run_id, state)
        # WO-A7: each refuted verdict is an audited negative-space event.
        with contextlib.suppress(Exception):
            from nexus.analysis.negative_space import record_refuted_verdicts

            record_refuted_verdicts(case_dir, run_id, list(refuted))
        sink.emit(new_event(
            run_id, "plan.work_order", actor="director",
            detail=order.task,
            data={"order_id": order.order_id, "role": order.role,
                  "followup": state["followup_rounds"],
                  "refuted": refuted, "inferred": inferred},
        ))
        sink.emit(new_event(
            run_id, "run.followup", actor="director",
            detail=f"round {state['followup_rounds']}/{limit} ({role})",
            data={"refuted": refuted, "inferred": inferred},
        ))
        return state

    # ── Synthesis node ─────────────────────────────────────────────────
    def synthesis_node(_state: dict[str, Any]) -> dict[str, Any]:
        # A refuted claim stays out however a worker worded it (D189: by claim, title as fallback).
        rejected = {
            str(v.get("claim_key") or _title_key(v))
            for v in (state.get("verdicts") or [])
            if str(v.get("class") or "").lower() == "refuted"
        }
        from nexus.analysis.integrity import benign_claim_reason

        pool = [candidate
                for result in state.get("results", [])
                for candidate in ((result.get("parsed") or {}).get("candidate_findings") or [])
                if isinstance(candidate, dict)]
        candidates: list[dict[str, Any]] = []
        ungrounded_dropped = 0
        benign_dropped: list[dict[str, Any]] = []
        for candidate, claim in zip(pool, _claim_keys(case_dir, pool), strict=True):
            if claim in rejected or _title_key(candidate) in rejected:
                continue
            if candidate.get("ungrounded"):
                ungrounded_dropped += 1
                continue
            benign = benign_claim_reason(candidate)
            if benign:
                benign_dropped.append({"title": str(candidate.get("title") or ""), "reason": benign})
                continue
            candidates.append(candidate)
        if benign_dropped:
            dispositions = list(state.get("dispositions") or [])
            dispositions.extend([{**item, "outcome": "non-finding"} for item in benign_dropped])
            state["dispositions"] = dispositions
            gaps = list(state.get("gaps") or [])
            gaps.extend(
                f"benign/non-finding candidate not composed: {item['title'][:160]} ({item['reason']})"
                for item in benign_dropped
            )
            state["gaps"] = gaps
        if ungrounded_dropped:
            gaps = list(state.get("gaps") or [])
            gaps.append(
                f"excluded {ungrounded_dropped} ungrounded candidate(s) before synthesis "
                "(credited checks or verdicts their cited calls did not return)"
            )
            state["gaps"] = gaps
        # Each candidate is named, so synthesis can say which it merges and their calls follow (D225).
        candidates = [{**candidate, "candidate_id": f"C{n}"} for n, candidate in enumerate(candidates, 1)]
        coverage = run_coverage(state.get("results") or [])
        if candidates:
            order = WorkOrder(
                order_id=WorkOrder.new_id(),
                role="synthesis",
                task=("Build the narrative and final DRAFT candidates from the verified evidence "
                      "and coverage in the run context; never approve findings."),
                why="Final narrative + DRAFT candidate findings",
                acceptance="narrative + findings with audit_ids; no approvals",
            )
            result = run_work_order(
                order, case_dir=case_dir, model=model, run_id=run_id,
                sink=sink, context=_work_context(
                    question=question, verdicts=state.get("verdicts") or [],
                    candidates=candidates, coverage=coverage,
                ),
            )
            state.setdefault("results", []).append(result.to_dict())
            parsed = result.parsed or {}
            state["narrative"] = str(parsed.get("narrative") or "")
            # IC-10: the case the synthesis composed (timeline, attack chain, entities, open questions).
            state["case"] = {part: parsed.get(part) or []
                             for part in ("timeline", "attack_chain", "entities", "open_questions")}
            if isinstance(parsed.get("findings"), list):
                state["candidates"] = parsed["findings"]
            else:
                state["candidates"] = candidates
            # Same carry-forward at the last hop: synthesis findings that came
            # back without audit_ids inherit them from the verifying verdict and
            # then from the original candidate pool (title-matched only).
            _backfill_audit_ids(
                state.get("candidates") or [],
                state.get("verdicts") or [],
                candidates,
            )
            # The alternative a worker weighed and its refutation test go with the claim into the
            # final candidate that absorbs it (D203: run 6's synthesis returned 0 of 5 with them).
            _carry_claim_tests(state.get("candidates") or [], candidates)
            # WO-R2F item 3 (D42): a final candidate whose only citations are
            # calls that returned 0 rows is not a finding. On SC1 synthesis
            # staged "Cobalt Strike ... not supported by retrieved evidence" as
            # a finding; the cited call had found nothing, so the claim was
            # evidence-free and its own wording was the finding. Move it to the
            # dispositions/gaps record so the run still reports the attempt
            # without certifying it as a result.
            findings: list[dict[str, Any]] = []
            zero_only: list[dict[str, Any]] = []
            ungrounded_finals: list[dict[str, Any]] = []
            benign_before = len(benign_dropped)
            for cand in state.get("candidates") or []:
                if not isinstance(cand, dict):
                    continue
                if cand.get("ungrounded"):
                    ungrounded_finals.append(cand)
                    continue
                benign = benign_claim_reason(cand)
                if benign:
                    benign_dropped.append({"title": str(cand.get("title") or ""), "reason": benign})
                    continue
                ids = _candidate_audit_ids(cand)
                if ids and _zero_hit_citation(case_dir, ids):
                    zero_only.append(cand)
                else:
                    findings.append(cand)
            # Keep only candidates that survived every structural gate.
            state["candidates"] = findings
            if len(benign_dropped) > benign_before:
                dropped_now = benign_dropped[benign_before:]
                dispositions = list(state.get("dispositions") or [])
                dispositions.extend([{**item, "outcome": "non-finding"} for item in dropped_now])
                state["dispositions"] = dispositions
                gaps = list(state.get("gaps") or [])
                gaps.extend(
                    f"benign/non-finding final candidate not composed: {item['title'][:160]} "
                    f"({item['reason']})"
                    for item in dropped_now
                )
                state["gaps"] = gaps
            if ungrounded_finals:
                gaps = list(state.get("gaps") or [])
                gaps.extend(
                    f"excluded ungrounded final candidate: {str(c.get('title') or '')[:160]} "
                    f"({'; '.join(map(str, c.get('ungrounded') or []))})"
                    for c in ungrounded_finals
                )
                state["gaps"] = gaps
            if zero_only:
                state["candidates"] = findings
                dispositions = list(state.get("dispositions") or [])
                dispositions.extend([{
                    "title": str(c.get("title") or ""),
                    "outcome": "unverifiable",
                    "reason": (
                        "every cited tool call returned 0 rows - a failed "
                        "lookup is not negative evidence, and no finding is "
                        "staged from it"
                    ),
                    "audit_ids": _candidate_audit_ids(c),
                } for c in zero_only])
                state["dispositions"] = dispositions
                gaps = list(state.get("gaps") or [])
                gaps.extend([
                    f"unverifiable candidate recorded, not staged as a finding: "
                    f"{str(c.get('title') or '')[:160]} (cited call returned 0 rows)"
                    for c in zero_only
                ])
                state["gaps"] = gaps
                sink.emit(new_event(
                    run_id, "synthesis.zero_hit_only", actor="synthesis",
                    detail=f"{len(zero_only)} candidate(s) citing only zero-hit "
                           "call(s) recorded as dispositions, not findings",
                    data={"titles": [str(c.get("title") or "")[:120]
                                     for c in zero_only]},
                ))

            # Record which procedures this run actually used. Skills are injected
            # into each work order's prompt, but nothing said which ones - so
            # whether an agent followed a documented method or improvised could
            # not be answered from the case afterwards, and skill usage could not
            # be measured. Refs carry skill id, content version and citations,
            # so a staged finding traces to the exact procedure text behind it.
            used: list[dict[str, Any]] = []
            seen_skills: set[tuple[str, str]] = set()
            for entry in state.get("orders", []):
                for ref in (entry.get("skill_refs") or []):
                    if not isinstance(ref, dict):
                        continue
                    key = (str(ref.get("skill") or ""), str(ref.get("version") or ""))
                    if not key[0] or key in seen_skills:
                        continue
                    seen_skills.add(key)
                    used.append({
                        "skill": key[0],
                        "version": ref.get("version"),
                        "role": ref.get("role"),
                        "order_id": entry.get("order_id"),
                        "citations": list(ref.get("citations") or [])[:6],
                    })
            state["skills_used"] = used
            for cand in state.get("candidates") or []:
                if isinstance(cand, dict) and used and not cand.get("skill_provenance"):
                    cand["skill_provenance"] = [
                        {"skill": u["skill"], "version": u["version"], "role": u["role"]}
                        for u in used
                    ]
        else:
            state["candidates"] = []
            state["narrative"] = ""
        # The run's coverage and its unchecked items are what the examining seats recorded (D463).
        state["coverage"] = coverage
        state["gaps"] = list(dict.fromkeys([*(state.get("gaps") or []),
                                            *(f"not checked: {item}" for item in coverage["not_checked"])]))
        # A run whose every work order failed to parse has not converged - it
        # never ran. Reporting "completed / converged" from a dead model is the
        # silent-degradation shape this project forbids: seen live, four orders
        # came back "**Partial result — model call failed.**", every one
        # `unparsed`, and the record said completed, error=None, gaps=0.
        results = list(state.get("results") or [])
        orders = list(state.get("orders") or [])
        unparsed = [r for r in results if str(r.get("status") or "") == "unparsed"]
        failed = [r for r in results
                  if str(r.get("status") or "") in ("failed", "error")
                  or str(r.get("error") or "").strip()]
        produced = [
            r for r in results
            if (r.get("parsed") or {}).get("candidate_findings")
            or (r.get("parsed") or {}).get("findings")
            or str(r.get("reply") or "").strip()
            and "model call failed" not in str(r.get("reply") or "")
        ]
        model_dead = bool(orders) and not produced and (unparsed or failed)
        blockers = _apply_settle_blockers(case_dir, run_id, state, emit=sink.emit)
        state["status"] = "failed" if model_dead else "completed"
        if model_dead:
            state["stop_reason"] = (
                f"model unavailable: {len(unparsed) + len(failed)}/{len(orders)} work "
                f"order(s) produced nothing parseable"
            )
            gaps = list(state.get("gaps") or [])
            note = (
                f"no work order produced a parseable result "
                f"({len(unparsed)} unparsed, {len(failed)} failed of {len(orders)}) - "
                f"the run did not investigate anything"
            )
            if note not in gaps:
                gaps.append(note)
            state["gaps"] = gaps
            state["error"] = state["stop_reason"]
        else:
            state["stop_reason"] = (
                (state.get("convergence_reason") or "converged_no_new_evidence")
                if state.get("explicit_convergence_reason")
                else "converged_no_new_evidence"
                if state.get("converged_no_new_evidence")
                else ("converged" if not state["candidates"] else "completed")
            )
        if blockers:
            # The run finished, but it left indexed artifact families
            # unexamined. That is a gap on the record, not a reason to relabel
            # the run as failed (the investigation itself did complete).
            state["settle_blocked"] = True
            gaps = list(state.get("gaps") or [])
            gaps.extend(
                f"unexamined artifact family (run-level): {b}" for b in blockers)
            state["gaps"] = gaps
        _persist_state(case_dir, run_id, state)
        sink.emit(new_event(
            run_id, "run.completed", actor="director",
            detail=f"{len(state['candidates'])} candidate finding(s)",
            data={"stop_reason": state["stop_reason"],
                  "settle_blockers": blockers},
        ))
        return state

    # ── Graph ──────────────────────────────────────────────────────────
    try:
        from langgraph.graph import END, START, StateGraph

        graph = StateGraph(dict)

        def pause_node(_state: dict[str, Any]) -> dict[str, Any]:
            # Cooperative halt: the worker stopped before the next order.
            status = str(state.get("status") or "")
            if status == "stopped":
                sink.emit(new_event(run_id, "run.stopped", actor="system",
                                    detail="halted by examiner"))
            else:
                sink.emit(new_event(run_id, "run.paused", actor="system",
                                    detail="awaiting resume"))
            return state

        graph.add_node("director", director_node)
        graph.add_node("worker", worker_node)
        graph.add_node("pause", pause_node)
        graph.add_node("verify", verify_node)
        graph.add_node("assess", assess_node)
        graph.add_node("synthesize", synthesis_node)

        graph.add_edge(START, "director")
        graph.add_edge("director", "worker")

        def _halted() -> bool:
            return str(state.get("status") or "") in ("paused", "stopped")

        def _more_orders(_state: dict[str, Any]) -> str:
            if _halted() or _halt_if_requested():
                return "pause"
            if int(state.get("order_index") or 0) < len(_order_dicts()):
                return "worker"
            return "verify"

        graph.add_conditional_edges("worker", _more_orders,
                                    {"worker": "worker", "verify": "verify",
                                     "pause": "pause"})
        graph.add_edge("pause", END)

        def _after_assess(_state: dict[str, Any]) -> str:
            if _halted() or _halt_if_requested():
                return "pause"
            if int(state.get("order_index") or 0) < len(_order_dicts()):
                return "worker"
            return "synthesize"

        graph.add_edge("verify", "assess")
        graph.add_conditional_edges("assess", _after_assess,
                                    {"worker": "worker",
                                     "synthesize": "synthesize",
                                     "pause": "pause"})
        graph.add_edge("synthesize", END)
        compiled = graph.compile()
        compiled.invoke(state)
    except Exception as exc:  # noqa: BLE001 — a supervisor failure is recorded
        log.exception("supervisor run failed")
        state["status"] = "failed"
        state["stop_reason"] = f"supervisor_error: {type(exc).__name__}: {exc}"
        _persist_state(case_dir, run_id, state)
        sink.emit(new_event(
            run_id, "run.failed", actor="system", status="error",
            detail=str(exc)[:300],
        ))

    final_status = str(state.get("status") or "")
    if final_status == "paused":
        state["stop_reason"] = "paused"
    elif final_status == "stopped":
        state["stop_reason"] = "examiner_stop"
    elif final_status != "failed":
        state["status"] = "completed"
        if not state.get("stop_reason"):
            state["stop_reason"] = "completed"
    if str(state.get("status") or "") != "paused":
        state["completed_at"] = _now()
    _persist_state(case_dir, run_id, state)
    return state


def run_record_path(case_dir: Path, run_id: str) -> Path:
    return Path(case_dir) / _MODE2_DIR / f"{run_id}.json"


def read_run_record(case_dir: Path, run_id: str) -> dict[str, Any] | None:
    import time as _time

    path = run_record_path(case_dir, run_id)
    if not path.is_file():
        return None
    loaded = None
    for attempt in range(3):
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            break
        except (OSError, ValueError):
            if attempt < 2:
                _time.sleep(0.02)
    if not isinstance(loaded, dict):
        return None
    from nexus.langgraph.pipeline_runs import effective_mode_run_record

    return effective_mode_run_record(case_dir, run_id, loaded)


def read_run_events(
    case_dir: Path, run_id: str, *, limit: int = 2000,
) -> list[dict[str, Any]]:
    path = Path(case_dir) / _MODE2_DIR / f"{run_id}.jsonl"
    if not path.is_file():
        return []
    out: list[dict[str, Any]] = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(entry, dict):
                out.append(entry)
    except OSError:
        return []
    return out[-limit:]


def latest_run_id(case_dir: Path) -> str:
    directory = Path(case_dir) / _MODE2_DIR
    if not directory.is_dir():
        return ""
    files = sorted(directory.glob("M2-*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    return files[0].stem if files else ""

