"""Examiner Portal composition + compatibility re-exports (T2-30).

The dashboard handlers now live in cohesive modules under
``nexus.dashboard.routers``.  This module keeps the one route composition
table and re-exports every historical ``nexus.dashboard.app`` symbol so
existing callers, tests and monkeypatch targets keep working unchanged.
"""

from __future__ import annotations

import logging

from starlette.routing import Route

from nexus.dashboard.case_status_api import api_case_status
from nexus.dashboard.exhibit_api import api_finding_exhibit
from nexus.dashboard.routers.recovery import recovery_routes
from nexus.dashboard.timeline_api import timeline_api_routes

logger = logging.getLogger(__name__)


# shared router symbols (re-exported for compatibility)
from nexus.dashboard.routers.cases import _active_case_id as _active_case_id
from nexus.dashboard.routers.cases import _cached_cross_mode as _cached_cross_mode
from nexus.dashboard.routers.cases import _case_artifact_flags as _case_artifact_flags
from nexus.dashboard.routers.cases import _case_summary as _case_summary

# cases router symbols (re-exported for compatibility)
from nexus.dashboard.routers.cases import _list_case_ids as _list_case_ids
from nexus.dashboard.routers.cases import api_activate_case as api_activate_case
from nexus.dashboard.routers.cases import api_case_absence as api_case_absence
from nexus.dashboard.routers.cases import api_case_briefing as api_case_briefing
from nexus.dashboard.routers.cases import (
    api_case_briefing_directions as api_case_briefing_directions,
)
from nexus.dashboard.routers.cases import api_case_create as api_case_create
from nexus.dashboard.routers.cases import api_case_deactivate as api_case_deactivate
from nexus.dashboard.routers.cases import api_case_details as api_case_details
from nexus.dashboard.routers.cases import api_case_digest as api_case_digest
from nexus.dashboard.routers.cases import api_case_export as api_case_export
from nexus.dashboard.routers.cases import api_case_mode as api_case_mode
from nexus.dashboard.routers.cases import api_case_reopen as api_case_reopen
from nexus.dashboard.routers.cases import api_case_rounds as api_case_rounds
from nexus.dashboard.routers.cases import api_case_seal as api_case_seal
from nexus.dashboard.routers.cases import api_case_seed_demo as api_case_seed_demo
from nexus.dashboard.routers.cases import api_cases as api_cases
from nexus.dashboard.routers.cases import api_cross_mode as api_cross_mode
from nexus.dashboard.routers.cases import api_get_case_mode as api_get_case_mode
from nexus.dashboard.routers.cases import api_intake as api_intake
from nexus.dashboard.routers.cases import api_query_rerun as api_query_rerun
from nexus.dashboard.routers.evidence import _list_dir as _list_dir

# evidence router symbols (re-exported for compatibility)
from nexus.dashboard.routers.evidence import api_evidence as api_evidence
from nexus.dashboard.routers.evidence import api_evidence_pair as api_evidence_pair
from nexus.dashboard.routers.evidence import api_evidence_verify as api_evidence_verify
from nexus.dashboard.routers.evidence import api_fs_list as api_fs_list
from nexus.dashboard.routers.evidence import api_ingest as api_ingest
from nexus.dashboard.routers.evidence import api_lane_skip as api_lane_skip
from nexus.dashboard.routers.evidence import api_register_evidence as api_register_evidence
from nexus.dashboard.routers.evidence import api_sift_ingest as api_sift_ingest
from nexus.dashboard.routers.evidence import api_sift_select as api_sift_select

# explore router symbols (re-exported for compatibility)
from nexus.dashboard.routers.explore import _available_families as _available_families
from nexus.dashboard.routers.explore import _bucket_times as _bucket_times
from nexus.dashboard.routers.explore import _case_default_needles as _case_default_needles
from nexus.dashboard.routers.explore import _explore_query_from_body as _explore_query_from_body
from nexus.dashboard.routers.explore import (
    _gate_suggestion_vocabulary as _gate_suggestion_vocabulary,
)
from nexus.dashboard.routers.explore import _needle_dsl as _needle_dsl
from nexus.dashboard.routers.explore import _post_filter_hits as _post_filter_hits
from nexus.dashboard.routers.explore import api_entities as api_entities
from nexus.dashboard.routers.explore import api_explore_aggregate as api_explore_aggregate
from nexus.dashboard.routers.explore import api_explore_histogram as api_explore_histogram
from nexus.dashboard.routers.explore import api_explore_search as api_explore_search
from nexus.dashboard.routers.explore import api_hit_interpret as api_hit_interpret
from nexus.dashboard.routers.explore import api_needle_feedback as api_needle_feedback
from nexus.dashboard.routers.explore import api_playbook_needles as api_playbook_needles
from nexus.dashboard.routers.explore import api_timeline_lanes as api_timeline_lanes
from nexus.dashboard.routers.explore import api_timeline_rebuild as api_timeline_rebuild
from nexus.dashboard.routers.explore import api_workbench as api_workbench
from nexus.dashboard.routers.explore import api_workbench_add as api_workbench_add
from nexus.dashboard.routers.explore import api_workbench_add_many as api_workbench_add_many
from nexus.dashboard.routers.explore import api_workbench_clear as api_workbench_clear
from nexus.dashboard.routers.explore import api_workbench_promote as api_workbench_promote
from nexus.dashboard.routers.explore import api_workbench_remove as api_workbench_remove
from nexus.dashboard.routers.explore import api_workbook as api_workbook
from nexus.dashboard.routers.findings import _approve_finding as _approve_finding
from nexus.dashboard.routers.findings import _slim_chat_hits as _slim_chat_hits
from nexus.dashboard.routers.findings import api_audit_for_finding as api_audit_for_finding
from nexus.dashboard.routers.findings import api_finding_peer_review as api_finding_peer_review
from nexus.dashboard.routers.findings import api_findings as api_findings
from nexus.dashboard.routers.findings import api_findings_reject as api_findings_reject
from nexus.dashboard.routers.findings import api_iocs as api_iocs
from nexus.dashboard.routers.findings import api_summary as api_summary
from nexus.dashboard.routers.findings import api_timeline as api_timeline
from nexus.dashboard.routers.findings import api_todos as api_todos
from nexus.dashboard.routers.findings import api_todos_add as api_todos_add
from nexus.dashboard.routers.findings import api_todos_update as api_todos_update
from nexus.dashboard.routers.findings import api_transparency as api_transparency

# findings router symbols (re-exported for compatibility)
from nexus.dashboard.routers.findings import get_commit_challenge as get_commit_challenge
from nexus.dashboard.routers.findings import get_commit_status as get_commit_status
from nexus.dashboard.routers.findings import post_commit as post_commit
from nexus.dashboard.routers.modes import _MODE1_SUGGEST_TTL as _MODE1_SUGGEST_TTL

# modes router symbols (re-exported for compatibility)
from nexus.dashboard.routers.modes import _capa_rule_names_from_case as _capa_rule_names_from_case
from nexus.dashboard.routers.modes import _hits_for_transcript as _hits_for_transcript
from nexus.dashboard.routers.modes import _iter_run_event_sse as _iter_run_event_sse
from nexus.dashboard.routers.modes import _latest_pipeline_run_id as _latest_pipeline_run_id
from nexus.dashboard.routers.modes import _mode1_ask_context as _mode1_ask_context
from nexus.dashboard.routers.modes import _mode1_chat_entries as _mode1_chat_entries
from nexus.dashboard.routers.modes import (
    _mode1_deterministic_suggestions as _mode1_deterministic_suggestions,
)
from nexus.dashboard.routers.modes import _mode1_suggest_cache as _mode1_suggest_cache
from nexus.dashboard.routers.modes import _mode1_suggest_context as _mode1_suggest_context
from nexus.dashboard.routers.modes import _mode1_suggest_lock as _mode1_suggest_lock
from nexus.dashboard.routers.modes import _mode1_turn_active as _mode1_turn_active
from nexus.dashboard.routers.modes import _mode1_turn_budget as _mode1_turn_budget
from nexus.dashboard.routers.modes import _mode1_turn_lock as _mode1_turn_lock
from nexus.dashboard.routers.modes import _mode2_thread_alive as _mode2_thread_alive
from nexus.dashboard.routers.modes import _mode2_thread_lock as _mode2_thread_lock
from nexus.dashboard.routers.modes import _mode2_threads as _mode2_threads
from nexus.dashboard.routers.modes import _mode2_worker_thread as _mode2_worker_thread
from nexus.dashboard.routers.modes import _mode3_thread_alive as _mode3_thread_alive
from nexus.dashboard.routers.modes import _mode3_thread_lock as _mode3_thread_lock
from nexus.dashboard.routers.modes import _mode3_threads as _mode3_threads
from nexus.dashboard.routers.modes import _mode3_worker_thread as _mode3_worker_thread
from nexus.dashboard.routers.modes import _no_model_response as _no_model_response
from nexus.dashboard.routers.modes import _parse_iso_ts as _parse_iso_ts
from nexus.dashboard.routers.modes import _pipeline_runs as _pipeline_runs
from nexus.dashboard.routers.modes import _pipeline_threads as _pipeline_threads
from nexus.dashboard.routers.modes import _resolve_run_model as _resolve_run_model
from nexus.dashboard.routers.modes import _slim_tool_calls as _slim_tool_calls
from nexus.dashboard.routers.modes import _start_mode2_thread as _start_mode2_thread
from nexus.dashboard.routers.modes import _start_mode3_thread as _start_mode3_thread
from nexus.dashboard.routers.modes import _validate_mode1_suggestions as _validate_mode1_suggestions
from nexus.dashboard.routers.modes import api_ask as api_ask
from nexus.dashboard.routers.modes import api_chat_clear as api_chat_clear
from nexus.dashboard.routers.modes import api_chat_get as api_chat_get
from nexus.dashboard.routers.modes import api_chat_post as api_chat_post
from nexus.dashboard.routers.modes import api_chat_stream as api_chat_stream
from nexus.dashboard.routers.modes import api_mode1_chat as api_mode1_chat
from nexus.dashboard.routers.modes import api_mode1_corroborate as api_mode1_corroborate
from nexus.dashboard.routers.modes import api_mode1_iterate as api_mode1_iterate
from nexus.dashboard.routers.modes import api_mode1_propose_draft as api_mode1_propose_draft
from nexus.dashboard.routers.modes import api_mode1_save_answer as api_mode1_save_answer
from nexus.dashboard.routers.modes import api_mode1_suggestions as api_mode1_suggestions
from nexus.dashboard.routers.modes import api_mode2_draft_finding as api_mode2_draft_finding
from nexus.dashboard.routers.modes import api_mode2_execute as api_mode2_execute
from nexus.dashboard.routers.modes import api_mode2_plan as api_mode2_plan
from nexus.dashboard.routers.modes import api_mode2_run as api_mode2_run
from nexus.dashboard.routers.modes import api_mode2_run_events as api_mode2_run_events
from nexus.dashboard.routers.modes import api_mode2_run_pause as api_mode2_run_pause
from nexus.dashboard.routers.modes import api_mode2_run_plan as api_mode2_run_plan
from nexus.dashboard.routers.modes import api_mode2_run_resume as api_mode2_run_resume
from nexus.dashboard.routers.modes import api_mode2_run_stage as api_mode2_run_stage
from nexus.dashboard.routers.modes import api_mode2_run_status as api_mode2_run_status
from nexus.dashboard.routers.modes import api_mode2_run_steer as api_mode2_run_steer
from nexus.dashboard.routers.modes import api_mode2_run_stop as api_mode2_run_stop
from nexus.dashboard.routers.modes import api_mode3_run as api_mode3_run
from nexus.dashboard.routers.modes import api_mode3_run_board as api_mode3_run_board
from nexus.dashboard.routers.modes import api_mode3_run_events as api_mode3_run_events
from nexus.dashboard.routers.modes import api_mode3_run_pause as api_mode3_run_pause
from nexus.dashboard.routers.modes import api_mode3_run_resume as api_mode3_run_resume
from nexus.dashboard.routers.modes import api_mode3_run_stage as api_mode3_run_stage
from nexus.dashboard.routers.modes import api_mode3_run_status as api_mode3_run_status
from nexus.dashboard.routers.modes import api_mode3_run_steer as api_mode3_run_steer
from nexus.dashboard.routers.modes import api_mode3_run_stop as api_mode3_run_stop
from nexus.dashboard.routers.modes import api_pipeline_ledger as api_pipeline_ledger
from nexus.dashboard.routers.modes import api_pipeline_run as api_pipeline_run
from nexus.dashboard.routers.modes import api_pipeline_status as api_pipeline_status
from nexus.dashboard.routers.modes import api_rag_status as api_rag_status
from nexus.dashboard.routers.modes import api_select as api_select
from nexus.dashboard.routers.modes import late_evidence as late_evidence
from nexus.dashboard.routers.report import _augment_report_with_grade as _augment_report_with_grade
from nexus.dashboard.routers.report import _case_audit_ids as _case_audit_ids
from nexus.dashboard.routers.report import _load_case_bundle as _load_case_bundle
from nexus.dashboard.routers.report import _load_report_rounds as _load_report_rounds
from nexus.dashboard.routers.report import _report_rounds_file as _report_rounds_file
from nexus.dashboard.routers.report import _report_steer_context as _report_steer_context

# report router symbols (re-exported for compatibility)
from nexus.dashboard.routers.report import _write_case_report as _write_case_report
from nexus.dashboard.routers.report import api_case_bundle as api_case_bundle
from nexus.dashboard.routers.report import api_report_claims as api_report_claims
from nexus.dashboard.routers.report import api_report_download as api_report_download
from nexus.dashboard.routers.report import api_report_generate as api_report_generate
from nexus.dashboard.routers.report import api_report_grade as api_report_grade
from nexus.dashboard.routers.report import api_report_rounds as api_report_rounds
from nexus.dashboard.routers.report import api_report_steer as api_report_steer
from nexus.dashboard.routers.report import api_report_view as api_report_view
from nexus.dashboard.routers.shared import _ANALYSIS_PIPELINE_MODES as _ANALYSIS_PIPELINE_MODES
from nexus.dashboard.routers.shared import _BRIEFING_TTL as _BRIEFING_TTL
from nexus.dashboard.routers.shared import _CHALLENGE_MAX as _CHALLENGE_MAX
from nexus.dashboard.routers.shared import _CHALLENGE_TTL as _CHALLENGE_TTL
from nexus.dashboard.routers.shared import _COMMIT_LOCKOUT_SECONDS as _COMMIT_LOCKOUT_SECONDS
from nexus.dashboard.routers.shared import _LOCKOUT_FILE as _LOCKOUT_FILE
from nexus.dashboard.routers.shared import _MAX_COMMIT_ATTEMPTS as _MAX_COMMIT_ATTEMPTS
from nexus.dashboard.routers.shared import _MODE_ROUTE_OWNERS as _MODE_ROUTE_OWNERS
from nexus.dashboard.routers.shared import _PIPELINE_RUN_ID_RE as _PIPELINE_RUN_ID_RE
from nexus.dashboard.routers.shared import _atomic_write_json as _atomic_write_json
from nexus.dashboard.routers.shared import _atomic_write_text as _atomic_write_text
from nexus.dashboard.routers.shared import _briefing_cache as _briefing_cache
from nexus.dashboard.routers.shared import _briefing_lock as _briefing_lock
from nexus.dashboard.routers.shared import _busy_run_error as _busy_run_error
from nexus.dashboard.routers.shared import _cached_briefing as _cached_briefing
from nexus.dashboard.routers.shared import _case_key as _case_key
from nexus.dashboard.routers.shared import _challenge_lock as _challenge_lock
from nexus.dashboard.routers.shared import _challenges as _challenges
from nexus.dashboard.routers.shared import _check_commit_lockout as _check_commit_lockout
from nexus.dashboard.routers.shared import _clear_commit_failures as _clear_commit_failures
from nexus.dashboard.routers.shared import _commit_failure_count as _commit_failure_count
from nexus.dashboard.routers.shared import _evidence_items as _evidence_items
from nexus.dashboard.routers.shared import _get_case_dir as _get_case_dir
from nexus.dashboard.routers.shared import _index_outcome as _index_outcome
from nexus.dashboard.routers.shared import _invalidate_briefing as _invalidate_briefing
from nexus.dashboard.routers.shared import (
    _invalidate_briefing_directions as _invalidate_briefing_directions,
)
from nexus.dashboard.routers.shared import _lane_gate_error as _lane_gate_error
from nexus.dashboard.routers.shared import _load_json as _load_json
from nexus.dashboard.routers.shared import _load_password_entry as _load_password_entry
from nexus.dashboard.routers.shared import _lockout_target as _lockout_target
from nexus.dashboard.routers.shared import _mark_timeline_stale as _mark_timeline_stale
from nexus.dashboard.routers.shared import _mode_route as _mode_route
from nexus.dashboard.routers.shared import _persist_pipeline_run as _persist_pipeline_run
from nexus.dashboard.routers.shared import _pipeline_run_status_path as _pipeline_run_status_path
from nexus.dashboard.routers.shared import _record_commit_failure as _record_commit_failure
from nexus.dashboard.routers.shared import _replace_with_retry as _replace_with_retry
from nexus.dashboard.routers.shared import _request_case_id as _request_case_id
from nexus.dashboard.routers.shared import _resolve_case_dir_for as _resolve_case_dir_for
from nexus.dashboard.routers.shared import _resolve_examiner as _resolve_examiner
from nexus.dashboard.routers.shared import _sealed_case_error as _sealed_case_error
from nexus.dashboard.routers.shared import _transition_case_status as _transition_case_status
from nexus.dashboard.routers.shared import _validate_pipeline_run_id as _validate_pipeline_run_id
from nexus.dashboard.routers.shared import _warm_briefing_async as _warm_briefing_async
from nexus.dashboard.routers.system import _CASE_DASHBOARD_HTML as _CASE_DASHBOARD_HTML
from nexus.dashboard.routers.system import _LANDING_HTML as _LANDING_HTML
from nexus.dashboard.routers.system import _LOGO_SVG as _LOGO_SVG
from nexus.dashboard.routers.system import _SETUP_TASKS as _SETUP_TASKS
from nexus.dashboard.routers.system import _SIFT_PROBE_CACHE as _SIFT_PROBE_CACHE
from nexus.dashboard.routers.system import _SIFT_PROBE_INFLIGHT as _SIFT_PROBE_INFLIGHT
from nexus.dashboard.routers.system import _SIFT_PROBE_LOCK as _SIFT_PROBE_LOCK
from nexus.dashboard.routers.system import _SPA_DIST as _SPA_DIST
from nexus.dashboard.routers.system import _SPA_INDEX as _SPA_INDEX
from nexus.dashboard.routers.system import _legacy_spa_redirect as _legacy_spa_redirect
from nexus.dashboard.routers.system import _refresh_sift_probe as _refresh_sift_probe
from nexus.dashboard.routers.system import api_mode_mapping as api_mode_mapping
from nexus.dashboard.routers.system import api_setup_env as api_setup_env
from nexus.dashboard.routers.system import api_setup_rag as api_setup_rag
from nexus.dashboard.routers.system import api_setup_status as api_setup_status
from nexus.dashboard.routers.system import api_system_health as api_system_health
from nexus.dashboard.routers.system import case_dashboard_page as case_dashboard_page
from nexus.dashboard.routers.system import favicon as favicon

# system router symbols (re-exported for compatibility)
from nexus.dashboard.routers.system import health as health
from nexus.dashboard.routers.system import landing_page as landing_page
from nexus.dashboard.routers.system import logo as logo
from nexus.dashboard.routers.system import spa_asset as spa_asset
from nexus.dashboard.routers.system import spa_index as spa_index


def create_dashboard():
    return [
        Route("/health", endpoint=health, methods=["GET"]),
        # Logo (works before and after SPA build)
        Route("/logo.svg", endpoint=logo),
        Route("/favicon.ico", endpoint=favicon),
        Route("/favicon.svg", endpoint=favicon),
        # Landing page + SPA
        Route("/", endpoint=landing_page),
        Route("/dashboard", endpoint=case_dashboard_page),
        Route("/portal", endpoint=landing_page),
        Route("/portal/", endpoint=landing_page),
        Route("/portal/ask", _legacy_spa_redirect("/steer")),
        Route("/portal/findings", _legacy_spa_redirect("/findings")),
        Route("/portal/approve", _legacy_spa_redirect("/approve")),
        Route("/portal/timeline", _legacy_spa_redirect("/timeline")),
        Route("/portal/evidence", _legacy_spa_redirect("/evidence")),
        Route("/portal/iocs", _legacy_spa_redirect("/iocs")),
        Route("/portal/todos", _legacy_spa_redirect("/todos")),
        Route("/portal/steer", _legacy_spa_redirect("/steer")),
        Route("/portal/query", _legacy_spa_redirect("/explore")),
        # API endpoints
        Route("/portal/api/commit/challenge", get_commit_challenge, methods=["GET"]),
        Route("/portal/api/commit/status", get_commit_status, methods=["GET"]),
        Route("/portal/api/commit", post_commit, methods=["POST"]),
        Route("/portal/api/lane/skip", api_lane_skip, methods=["POST"]),
        Route("/portal/api/findings", api_findings, methods=["GET"]),
        Route("/portal/api/timeline", api_timeline, methods=["GET"]),
        Route("/portal/api/evidence", api_evidence, methods=["GET"]),
        Route("/portal/api/evidence/pair", api_evidence_pair, methods=["POST"]),
        Route("/portal/api/evidence", api_register_evidence, methods=["POST"]),
        Route("/portal/api/iocs", api_iocs, methods=["GET"]),
        Route("/portal/api/todos", api_todos, methods=["GET"]),
        Route("/portal/api/todos", api_todos_add, methods=["POST"]),
        Route("/portal/api/todos/update", api_todos_update, methods=["POST"]),
        Route("/portal/api/audit/{finding_id}", api_audit_for_finding, methods=["GET"]),
        Route("/portal/api/summary", api_summary, methods=["GET"]),
        Route("/portal/api/transparency", api_transparency, methods=["GET"]),
        Route("/portal/api/cases", api_cases, methods=["GET"]),
        Route("/portal/api/case/activate", api_activate_case, methods=["POST"]),
        Route("/portal/api/intake", api_intake, methods=["POST"]),
        Route("/portal/api/query-rerun", api_query_rerun, methods=["POST"]),
        # Mode 1 API endpoints
        _mode_route("/portal/api/mode1/ask", api_ask, ["POST"]),
        _mode_route("/portal/api/mode1/select", api_select, ["POST"]),
        # Mode 1 Cockpit
        Route("/portal/explore", _legacy_spa_redirect("/explore")),
        Route("/portal/workbench", _legacy_spa_redirect("/workbench")),
        Route("/portal/api/explore/search", api_explore_search, methods=["POST"]),
        Route("/portal/api/explore/histogram", api_explore_histogram, methods=["POST"]),
        Route("/portal/api/explore/aggregate", api_explore_aggregate, methods=["POST"]),
        Route("/portal/api/workbench", api_workbench, methods=["GET"]),
        Route("/portal/api/workbench/add", api_workbench_add, methods=["POST"]),
        Route("/portal/api/workbench/add_many", api_workbench_add_many, methods=["POST"]),
        Route("/portal/api/workbench/remove", api_workbench_remove, methods=["POST"]),
        Route("/portal/api/workbench/clear", api_workbench_clear, methods=["POST"]),
        Route("/portal/api/workbench/promote", api_workbench_promote, methods=["POST"]),
        # Steer chat (persistent transcript)
        Route("/portal/api/chat", api_chat_get, methods=["GET"]),
        Route("/portal/api/chat", api_chat_post, methods=["POST"]),
        Route("/portal/api/chat/clear", api_chat_clear, methods=["POST"]),
        # Live steer-chat stream (WP 4d.3)
        Route("/portal/api/chat/stream", api_chat_stream, methods=["POST"]),
        # Timeline lanes
        Route("/portal/api/timeline/lanes", api_timeline_lanes, methods=["POST"]),
        Route("/portal/api/timeline/rebuild", api_timeline_rebuild, methods=["POST"]),
        # Entity pivot
        Route("/portal/api/entities", api_entities, methods=["POST"]),
        # Mode 1 — LLM
        _mode_route("/portal/api/mode1/chat", api_mode1_chat, ["POST"]),
        _mode_route("/portal/api/mode1/suggestions", api_mode1_suggestions, ["POST"]),
        _mode_route("/portal/api/mode1/save-answer", api_mode1_save_answer, ["POST"]),
        _mode_route("/portal/api/mode1/iterate", api_mode1_iterate, ["POST"]),
        _mode_route("/portal/api/mode1/corroborate", api_mode1_corroborate, ["POST"]),
        _mode_route("/portal/api/mode1/propose-draft", api_mode1_propose_draft, ["POST"]),
        _mode_route("/portal/api/mode2/plan", api_mode2_plan, ["POST"]),
        _mode_route("/portal/api/mode2/execute", api_mode2_execute, ["POST"]),
        # Mode 2 — Multi-role supervised agent runtime (M1/M5/M7)
        _mode_route("/portal/api/mode2/run/plan", api_mode2_run_plan, ["POST"]),
        _mode_route("/portal/api/mode2/run", api_mode2_run, ["POST"]),
        _mode_route("/portal/api/mode2/run/status", api_mode2_run_status, ["GET"]),
        _mode_route("/portal/api/mode2/run/events", api_mode2_run_events, ["GET"]),
        _mode_route("/portal/api/mode2/run/steer", api_mode2_run_steer, ["POST"]),
        _mode_route("/portal/api/mode2/run/pause", api_mode2_run_pause, ["POST"]),
        _mode_route("/portal/api/mode2/run/resume", api_mode2_run_resume, ["POST"]),
        _mode_route("/portal/api/mode2/run/stop", api_mode2_run_stop, ["POST"]),
        _mode_route("/portal/api/mode2/run/stage", api_mode2_run_stage, ["POST"]),
        _mode_route("/portal/api/mode3/run", api_mode3_run, ["POST"]),
        _mode_route("/portal/api/mode3/run/status", api_mode3_run_status, ["GET"]),
        _mode_route("/portal/api/mode3/run/events", api_mode3_run_events, ["GET"]),
        _mode_route("/portal/api/mode3/run/steer", api_mode3_run_steer, ["POST"]),
        _mode_route("/portal/api/mode3/run/pause", api_mode3_run_pause, ["POST"]),
        _mode_route("/portal/api/mode3/run/resume", api_mode3_run_resume, ["POST"]),
        _mode_route("/portal/api/mode3/run/stop", api_mode3_run_stop, ["POST"]),
        _mode_route("/portal/api/mode3/run/stage", api_mode3_run_stage, ["POST"]),
        _mode_route("/portal/api/mode3/run/board", api_mode3_run_board, ["GET"]),
        Route("/portal/api/case/seal", api_case_seal, methods=["POST"]),
        # RAG preflight (WP 3.13)
        Route("/portal/api/rag/status", api_rag_status, methods=["GET"]),
        # Retired legacy Phase-3 shims answer 410 Gone (see routers/modes.py).
        _mode_route("/portal/api/mode2/draft-finding", api_mode2_draft_finding, ["POST"]),
        # Product mode ↔ pipeline mode mapping (WP 3.8)
        Route("/portal/api/mode-mapping", api_mode_mapping, methods=["GET"]),
        # Phase 4b: Workflow-driven cockpit APIs
        Route("/portal/api/case/create", api_case_create, methods=["POST"]),
        Route("/portal/api/case/details", api_case_details, methods=["GET"]),
        Route("/portal/api/case/deactivate", api_case_deactivate, methods=["POST"]),
        Route("/portal/api/case/reopen", api_case_reopen, methods=["POST"]),
        Route("/portal/api/case/{case_id}/details", api_case_details, methods=["GET"]),
        Route("/portal/api/pipeline/run", api_pipeline_run, methods=["POST"]),
        Route("/portal/api/pipeline/status", api_pipeline_status, methods=["GET"]),
        Route("/portal/api/pipeline/ledger", api_pipeline_ledger, methods=["GET"]),
        Route("/portal/api/cross-mode", api_cross_mode, methods=["GET"]),
        Route("/portal/api/case/briefing", api_case_briefing, methods=["GET"]),
        # WO-K7: absence honesty - what ran, what is disabled, what was not examined.
        Route("/portal/api/case/absence", api_case_absence, methods=["GET"]),
        Route("/portal/api/case/{case_id}/absence", api_case_absence, methods=["GET"]),
        Route("/portal/api/case/digest", api_case_digest, methods=["GET"]),
        Route("/portal/api/case/export", api_case_export, methods=["GET"]),
        Route("/portal/api/case/rounds", api_case_rounds, methods=["GET"]),
        Route("/portal/api/case/briefing/directions", api_case_briefing_directions, methods=["GET"]),
        Route("/portal/api/hit/interpret", api_hit_interpret, methods=["POST"]),
        Route("/portal/api/needles/feedback", api_needle_feedback, methods=["POST"]),
        Route("/portal/api/fs/list", api_fs_list, methods=["GET"]),
        Route("/portal/api/playbook/needles", api_playbook_needles, methods=["GET"]),
        Route("/portal/api/case/mode", api_case_mode, methods=["POST"]),
        Route("/portal/api/case/mode", api_get_case_mode, methods=["GET"]),
        Route("/portal/api/system/health", api_system_health, methods=["GET"]),
        Route("/portal/api/sift/ingest", api_sift_ingest, methods=["POST"]),
        Route("/portal/api/sift/select", api_sift_select, methods=["POST"]),
        Route("/portal/api/ingest", api_ingest, methods=["POST"]),
        Route("/portal/api/setup/env", api_setup_env, methods=["POST"]),
        Route("/portal/api/setup/rag", api_setup_rag, methods=["POST"]),
        Route("/portal/api/setup/status", api_setup_status, methods=["GET"]),
        Route("/portal/api/case/seed-demo", api_case_seed_demo, methods=["POST"]),
        Route("/portal/api/findings/reject", api_findings_reject, methods=["POST"]),
        Route("/portal/api/finding/peer-review", api_finding_peer_review, methods=["POST"]),
        Route("/portal/api/report/generate", api_report_generate, methods=["POST"]),
        Route("/portal/api/report/view", api_report_view, methods=["GET"]),
        Route("/portal/api/report/steer", api_report_steer, methods=["POST"]),
        Route("/portal/api/report/rounds", api_report_rounds, methods=["GET"]),
        Route("/portal/api/report/grade", api_report_grade, methods=["GET"]),
        Route("/portal/api/report/claims", api_report_claims, methods=["GET"]),
        Route("/portal/api/report/download", api_report_download, methods=["GET"]),
        Route("/portal/api/case/bundle", api_case_bundle, methods=["GET"]),
        # WP 10.9: Artifact recovery surfaces
        *recovery_routes(),
        Route("/portal/api/evidence/verify", api_evidence_verify, methods=["POST"]),
        # WO-A4: the reproducibility bundle for an approved finding
        Route("/portal/api/finding/exhibit", api_finding_exhibit, methods=["GET"]),
        # WO-U3: the single status source for the stepper, the gate banner
        # and every page header - three readers, one answer.
        Route("/portal/api/case/status", api_case_status, methods=["GET"]),
        # WO-A10: the queryable timeline - paged events, facets, histogram,
        # +/-N-second context, findings link and a streamed CSV export.
        *timeline_api_routes(),
        # Phase 4: React SPA (served after API + legacy HTML routes)
        Route("/portal/app/assets/{path:path}", spa_asset),
        Route("/portal/app/logo.svg", logo),
        Route("/portal/app/{path:path}", spa_index),
        Route("/portal/app", spa_index),
    ]
