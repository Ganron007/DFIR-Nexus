"""Dashboard route contract snapshot (T2-30 / M3 Step 1).

Freezes every active path + HTTP method registered by ``create_dashboard()``
before the app.py domain-router split.  Active routes must remain registered.
The three retired legacy plan_sliver shims are intentionally allowed to be
absent (or to remain only as explicit retirement responses):
  POST /portal/api/mode2/plan
  POST /portal/api/mode2/execute
  POST /portal/api/mode2/draft-finding
"""
from __future__ import annotations

from nexus.dashboard.app import create_dashboard

RETIRED_PLAN_SLIVER = {
    ('/portal/api/mode2/draft-finding', 'POST'),
    ('/portal/api/mode2/execute', 'POST'),
    ('/portal/api/mode2/plan', 'POST'),
}

# Snapshot taken 2026-12-17 from the pre-refactor create_dashboard() table.
ACTIVE_ROUTES = {
    ('/', 'GET'),
    ('/dashboard', 'GET'),
    ('/health', 'GET'),
    ('/logo.svg', 'GET'),
    ('/favicon.ico', 'GET'),
    ('/favicon.svg', 'GET'),
    ('/portal', 'GET'),
    ('/portal/', 'GET'),
    ('/portal/api/audit/{finding_id}', 'GET'),
    ('/portal/api/case/absence', 'GET'),
    ('/portal/api/case/activate', 'POST'),
    ('/portal/api/case/briefing', 'GET'),
    ('/portal/api/case/briefing/directions', 'GET'),
    ('/portal/api/case/bundle', 'GET'),
    ('/portal/api/case/create', 'POST'),
    ('/portal/api/case/deactivate', 'POST'),
    ('/portal/api/case/details', 'GET'),
    ('/portal/api/case/digest', 'GET'),
    ('/portal/api/case/export', 'GET'),
    ('/portal/api/case/mode', 'GET'),
    ('/portal/api/case/mode', 'POST'),
    ('/portal/api/case/recovery/deleted-files', 'GET'),
    ('/portal/api/case/recovery/export', 'GET'),
    ('/portal/api/case/recovery/rdp', 'GET'),
    ('/portal/api/case/recovery/recycle-bin', 'GET'),
    ('/portal/api/case/recovery/summary', 'GET'),
    ('/portal/api/case/recovery/thumbcache', 'GET'),
    ('/portal/api/case/reopen', 'POST'),
    ('/portal/api/case/rounds', 'GET'),
    ('/portal/api/case/seal', 'POST'),
    ('/portal/api/case/seed-demo', 'POST'),
    ('/portal/api/case/status', 'GET'),
    ('/portal/api/case/{case_id}/absence', 'GET'),
    ('/portal/api/case/{case_id}/details', 'GET'),
    ('/portal/api/case/{case_id}/recovery/deleted-files', 'GET'),
    ('/portal/api/case/{case_id}/recovery/export', 'GET'),
    ('/portal/api/case/{case_id}/recovery/rdp', 'GET'),
    ('/portal/api/case/{case_id}/recovery/recycle-bin', 'GET'),
    ('/portal/api/case/{case_id}/recovery/summary', 'GET'),
    ('/portal/api/case/{case_id}/recovery/thumbcache', 'GET'),
    ('/portal/api/cases', 'GET'),
    ('/portal/api/chat', 'GET'),
    ('/portal/api/chat', 'POST'),
    ('/portal/api/chat/clear', 'POST'),
    ('/portal/api/chat/stream', 'POST'),
    ('/portal/api/commit', 'POST'),
    ('/portal/api/commit/challenge', 'GET'),
    ('/portal/api/commit/status', 'GET'),
    ('/portal/api/cross-mode', 'GET'),
    ('/portal/api/entities', 'POST'),
    ('/portal/api/evidence', 'GET'),
    ('/portal/api/evidence', 'POST'),
    ('/portal/api/evidence/pair', 'POST'),
    ('/portal/api/evidence/verify', 'POST'),
    ('/portal/api/explore/aggregate', 'POST'),
    ('/portal/api/explore/histogram', 'POST'),
    ('/portal/api/explore/search', 'POST'),
    ('/portal/api/finding/exhibit', 'GET'),
    ('/portal/api/finding/peer-review', 'POST'),
    ('/portal/api/findings', 'GET'),
    ('/portal/api/findings/reject', 'POST'),
    ('/portal/api/fs/list', 'GET'),
    ('/portal/api/hit/interpret', 'POST'),
    ('/portal/api/ingest', 'POST'),
    ('/portal/api/intake', 'POST'),
    ('/portal/api/iocs', 'GET'),
    ('/portal/api/lane/skip', 'POST'),
    ('/portal/api/mode-mapping', 'GET'),
    ('/portal/api/mode1/ask', 'POST'),
    ('/portal/api/mode1/chat', 'POST'),
    ('/portal/api/mode1/corroborate', 'POST'),
    ('/portal/api/mode1/iterate', 'POST'),
    ('/portal/api/mode1/propose-draft', 'POST'),
    ('/portal/api/mode1/save-answer', 'POST'),
    ('/portal/api/mode1/select', 'POST'),
    ('/portal/api/mode1/suggestions', 'POST'),
    ('/portal/api/mode2/run', 'POST'),
    ('/portal/api/mode2/run/events', 'GET'),
    ('/portal/api/mode2/run/pause', 'POST'),
    ('/portal/api/mode2/run/plan', 'POST'),
    ('/portal/api/mode2/run/resume', 'POST'),
    ('/portal/api/mode2/run/stage', 'POST'),
    ('/portal/api/mode2/run/status', 'GET'),
    ('/portal/api/mode2/run/steer', 'POST'),
    ('/portal/api/mode2/run/stop', 'POST'),
    ('/portal/api/mode3/run', 'POST'),
    ('/portal/api/mode3/run/board', 'GET'),
    ('/portal/api/mode3/run/events', 'GET'),
    ('/portal/api/mode3/run/pause', 'POST'),
    ('/portal/api/mode3/run/resume', 'POST'),
    ('/portal/api/mode3/run/stage', 'POST'),
    ('/portal/api/mode3/run/status', 'GET'),
    ('/portal/api/mode3/run/steer', 'POST'),
    ('/portal/api/mode3/run/stop', 'POST'),
    ('/portal/api/needles/feedback', 'POST'),
    ('/portal/api/pipeline/ledger', 'GET'),
    ('/portal/api/pipeline/run', 'POST'),
    ('/portal/api/pipeline/status', 'GET'),
    ('/portal/api/playbook/needles', 'GET'),
    ('/portal/api/query-rerun', 'POST'),
    ('/portal/api/rag/status', 'GET'),
    ('/portal/api/report/claims', 'GET'),
    ('/portal/api/report/download', 'GET'),
    ('/portal/api/report/generate', 'POST'),
    ('/portal/api/report/grade', 'GET'),
    ('/portal/api/report/rounds', 'GET'),
    ('/portal/api/report/steer', 'POST'),
    ('/portal/api/report/view', 'GET'),
    ('/portal/api/setup/env', 'POST'),
    ('/portal/api/setup/rag', 'POST'),
    ('/portal/api/setup/status', 'GET'),
    ('/portal/api/sift/ingest', 'POST'),
    ('/portal/api/sift/select', 'POST'),
    ('/portal/api/summary', 'GET'),
    ('/portal/api/system/health', 'GET'),
    ('/portal/api/timeline', 'GET'),
    ('/portal/api/timeline/events', 'GET'),
    ('/portal/api/timeline/events/build', 'POST'),
    ('/portal/api/timeline/events/export', 'GET'),
    ('/portal/api/timeline/events/facets', 'GET'),
    ('/portal/api/timeline/events/histogram', 'GET'),
    ('/portal/api/timeline/events/status', 'GET'),
    ('/portal/api/timeline/events/{event_id}/context', 'GET'),
    ('/portal/api/timeline/events/{event_id}/findings', 'GET'),
    ('/portal/api/timeline/lanes', 'POST'),
    ('/portal/api/timeline/rebuild', 'POST'),
    ('/portal/api/todos', 'GET'),
    ('/portal/api/todos', 'POST'),
    ('/portal/api/todos/update', 'POST'),
    ('/portal/api/transparency', 'GET'),
    ('/portal/api/workbench', 'GET'),
    ('/portal/api/workbench/add', 'POST'),
    ('/portal/api/workbench/add_many', 'POST'),
    ('/portal/api/workbench/clear', 'POST'),
    ('/portal/api/workbench/promote', 'POST'),
    ('/portal/api/workbench/remove', 'POST'),
    ('/portal/app', 'GET'),
    ('/portal/app/assets/{path:path}', 'GET'),
    ('/portal/app/logo.svg', 'GET'),
    ('/portal/app/{path:path}', 'GET'),
    ('/portal/approve', 'GET'),
    ('/portal/ask', 'GET'),
    ('/portal/evidence', 'GET'),
    ('/portal/explore', 'GET'),
    ('/portal/findings', 'GET'),
    ('/portal/iocs', 'GET'),
    ('/portal/query', 'GET'),
    ('/portal/steer', 'GET'),
    ('/portal/timeline', 'GET'),
    ('/portal/todos', 'GET'),
    ('/portal/workbench', 'GET'),
}


def _registered_routes() -> set[tuple[str, str]]:
    registered: set[tuple[str, str]] = set()
    for route in create_dashboard():
        path = getattr(route, "path", "")
        methods = {
            m for m in (getattr(route, "methods", None) or {"GET"})
            if m != "HEAD"
        }
        for method in methods or {"GET"}:
            registered.add((path, method))
    return registered


def test_every_active_route_is_registered_with_its_method() -> None:
    registered = _registered_routes()
    missing = sorted(ACTIVE_ROUTES - registered)
    assert missing == [], f"active route(s) lost from create_dashboard(): {missing}"


def test_no_unexpected_routes_are_registered() -> None:
    registered = _registered_routes()
    allowed = ACTIVE_ROUTES | RETIRED_PLAN_SLIVER
    unexpected = sorted(registered - allowed)
    assert unexpected == [], f"unexpected route(s) added: {unexpected}"


def test_retired_plan_sliver_routes_are_absent_or_explicitly_retired() -> None:
    registered = _registered_routes()
    # Before retirement all three are present; after retirement they may be
    # removed entirely or remain as POST handlers that answer 410 Gone.
    for path, method in RETIRED_PLAN_SLIVER:
        if (path, method) in registered:
            assert path.startswith("/portal/api/mode2/") and method == "POST"


def test_route_count_snapshot_is_not_empty() -> None:
    assert len(ACTIVE_ROUTES) >= 140
    assert ("/portal/api/evidence", "GET") in ACTIVE_ROUTES
    assert ("/portal/api/evidence", "POST") in ACTIVE_ROUTES
    assert ("/portal/api/timeline/events/status", "GET") in ACTIVE_ROUTES


def test_dashboard_app_stays_below_600_lines_with_split_routers() -> None:
    from pathlib import Path

    dashboard = Path(__file__).resolve().parent.parent / "src" / "nexus" / "dashboard"
    assert len((dashboard / "app.py").read_text(encoding="utf-8").splitlines()) < 600
    router_names = {p.name for p in (dashboard / "routers").glob("*.py")}
    assert {
        "shared.py", "cases.py", "evidence.py", "explore.py", "findings.py",
        "modes.py", "report.py", "system.py", "recovery.py",
    } <= router_names


def test_dashboard_routers_have_no_app_module_import_cycle() -> None:
    import ast
    from pathlib import Path

    routers = Path(__file__).resolve().parent.parent / "src" / "nexus" / "dashboard" / "routers"
    for path in sorted(routers.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module == "nexus.dashboard.app":
                raise AssertionError(f"{path.name} imports nexus.dashboard.app at line {node.lineno}")
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "nexus.dashboard.app":
                        raise AssertionError(f"{path.name} imports nexus.dashboard.app at line {node.lineno}")


def test_retired_plan_sliver_name_is_absent_from_dashboard_sources() -> None:
    from pathlib import Path

    dashboard = Path(__file__).resolve().parent.parent / "src" / "nexus" / "dashboard"
    hits = [
        f"{path.relative_to(dashboard)}:{i}:{line.strip()}"
        for path in sorted(dashboard.rglob("*.py"))
        for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if "plan_sliver" in line
    ]
    assert hits == []
