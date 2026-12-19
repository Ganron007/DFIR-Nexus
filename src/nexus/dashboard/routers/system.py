"""Dashboard domain router: system (T2-30)."""
from __future__ import annotations

import logging
import os
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from starlette.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    Response,
)

logger = logging.getLogger(__name__)

from nexus.dashboard.routers.shared import _get_case_dir


async def health(request):
    """Lightweight health endpoint for load balancers and Docker healthchecks."""
    return JSONResponse({"status": "ok", "service": "dfir-nexus"})


async def api_mode_mapping(request):
    """GET /portal/api/mode-mapping?product_mode=1 — map product mode to pipeline mode (WP 3.8).

    Query params: product_mode (1, 2, or 3)
    Returns: {pipeline_mode, pipeline_modes, description}
    """
    from urllib.parse import parse_qs

    qs = parse_qs(request.url.query)
    mode_str = qs.get("product_mode", [""])[0]
    try:
        mode = int(mode_str)
    except (TypeError, ValueError):
        return JSONResponse({"error": "product_mode must be 1, 2, or 3"}, status_code=400)

    from nexus.langgraph.mode_mapping import map_product_mode_to_pipeline

    result = map_product_mode_to_pipeline(mode)
    if "error" in result:
        return JSONResponse(result, status_code=400)
    return JSONResponse(result)


_PACKAGED_SPA_DIST = Path(__file__).resolve().parent.parent / "spa_dist"
_SOURCE_SPA_DIST = Path(__file__).resolve().parent.parent.parent.parent.parent / "frontend" / "dist"


def _resolve_spa_dist() -> Path:
    """Use the wheel-packaged SPA when installed, else the repo frontend build."""
    if (_PACKAGED_SPA_DIST / "index.html").is_file():
        return _PACKAGED_SPA_DIST
    return _SOURCE_SPA_DIST


_SPA_DIST = _resolve_spa_dist()


_SPA_INDEX = _SPA_DIST / "index.html"


_LANDING_HTML = Path(__file__).resolve().parent.parent / "landing.html"


_CASE_DASHBOARD_HTML = Path(__file__).resolve().parent.parent / "case_dashboard.html"


async def landing_page(request) -> Response:
    """Serve the DFIR-Nexus landing page at /."""
    if _LANDING_HTML.is_file():
        return HTMLResponse(_LANDING_HTML.read_text(encoding="utf-8"))
    # Fallback if landing.html is missing — redirect to the cockpit
    return RedirectResponse(url="/portal/app", status_code=302)


async def case_dashboard_page(request) -> Response:
    """Legacy /dashboard — retired; the SPA Overview is the one case home."""
    return RedirectResponse(url="/portal/app/", status_code=302)


def _legacy_spa_redirect(spa_path: str):
    """WO-U7: the server-rendered pages are retired — the SPA is the one portal.

    Each legacy URL 302-redirects to its SPA route so bookmarks keep working
    and no approval UI exists outside the SPA.
    """
    async def _redirect(request) -> Response:
        return RedirectResponse(url=f"/portal/app{spa_path}", status_code=302)
    return _redirect


async def spa_index(request) -> HTMLResponse:
    """Serve the React SPA index.html for client-side routing."""
    if _SPA_INDEX.is_file():
        return HTMLResponse(_SPA_INDEX.read_text(encoding="utf-8"))
    # Fallback: SPA not built yet — show a helpful message
    return HTMLResponse(
        "<html><body style='background:#0d1117;color:#e6edf3;font-family:sans-serif;padding:40px'>"
        "<h2>DFIR-Nexus UI not built</h2>"
        "<p>Run <code>cd frontend && npm run build</code> to build the React UI.</p>"
        "</body></html>",
        status_code=503,
    )


async def spa_asset(request) -> Response:
    """Serve a static asset (JS/CSS/images) from the SPA dist directory."""
    path = request.path_params.get("path", "")
    # Defense-in-depth: block obvious traversal attempts
    if ".." in path or path.startswith("/"):
        return Response(status_code=404)
    # The route is /portal/app/assets/{path} — files live in dist/assets/{path}
    try:
        spa_root = _SPA_DIST.resolve()
        file_path = (_SPA_DIST / "assets" / path).resolve()
        if not str(file_path).startswith(str(spa_root)):
            return Response(status_code=404)
    except (ValueError, RuntimeError):
        return Response(status_code=404)
    if file_path.is_file():
        return FileResponse(file_path)
    return Response(status_code=404)


_SOURCE_LOGO_SVG = Path(__file__).resolve().parent.parent.parent.parent.parent / "frontend" / "public" / "logo.svg"
_LOGO_SVG = (
    _PACKAGED_SPA_DIST / "logo.svg"
    if (_PACKAGED_SPA_DIST / "logo.svg").is_file()
    else _SOURCE_LOGO_SVG
)


async def logo(request) -> Response:
    """Serve the DFIR-Nexus logo SVG. Works before and after SPA build."""
    # Try built dist first, then public/ source
    for candidate in [_SPA_DIST / "logo.svg", _LOGO_SVG]:
        if candidate.is_file():
            return FileResponse(
                str(candidate),
                media_type="image/svg+xml",
                headers={"Cache-Control": "public, max-age=3600"},
            )
    return Response(status_code=404)


async def favicon(request) -> Response:
    """Serve the same vector mark for the browser's default favicon request."""
    return await logo(request)


_SIFT_PROBE_CACHE: dict[str, tuple[float, bool, str]] = {}


_SIFT_PROBE_LOCK = threading.Lock()


_SIFT_PROBE_INFLIGHT = False


def _sift_probe_cache() -> dict[str, tuple[float, bool, str]]:
    """Resolve the cache through app.py so monkeypatched state is honoured."""
    app = sys.modules.get("nexus.dashboard.app")
    candidate = getattr(app, "_SIFT_PROBE_CACHE", None) if app is not None else None
    return candidate if isinstance(candidate, dict) else _SIFT_PROBE_CACHE


def _sift_probe_inflight() -> bool:
    app = sys.modules.get("nexus.dashboard.app")
    candidate = getattr(app, "_SIFT_PROBE_INFLIGHT", None) if app is not None else None
    return candidate if isinstance(candidate, bool) else bool(_SIFT_PROBE_INFLIGHT)


def _set_sift_probe_inflight(value: bool) -> None:
    global _SIFT_PROBE_INFLIGHT
    _SIFT_PROBE_INFLIGHT = value
    app = sys.modules.get("nexus.dashboard.app")
    if app is not None and hasattr(app, "_SIFT_PROBE_INFLIGHT"):
        app._SIFT_PROBE_INFLIGHT = value


def _refresh_sift_probe() -> None:
    """One SIFT reachability probe, off the request path (daemon thread)."""
    cache = _sift_probe_cache()
    try:
        from nexus.case.sift_sync import sift_reachable

        ok, msg = sift_reachable()
        cache["result"] = (time.time(), bool(ok), str(msg)[:140])
    except Exception:  # noqa: BLE001 - a probe must never break health
        cache["result"] = (time.time(), False, "probe failed")
    finally:
        with _SIFT_PROBE_LOCK:
            _set_sift_probe_inflight(False)


async def api_system_health(request):
    """GET /portal/api/system/health — cheap backend/ES/RAG/LLM/parser status.

    Reports configured/reachable status without heavy preflight (no model
    loads). Deep verification stays in `nexus doctor` / `GET /rag/status`.
    """
    health: dict[str, Any] = {"backend": "ok"}

    # Elasticsearch (N3 backend) — same check as nexus doctor
    es_url = (os.environ.get("NEXUS_ES_URL") or "").strip()
    if not es_url:
        health["es"] = {"configured": False, "reachable": False, "note": "CSV pack backend"}
    else:
        try:
            import httpx
            r = httpx.get(es_url.rstrip("/") + "/", timeout=3)
            ok = r.status_code == 200 and "version" in r.json()
            health["es"] = {"configured": True, "reachable": ok, "url": es_url}
        except Exception:
            health["es"] = {"configured": True, "reachable": False, "url": es_url}

    # RAG index presence (cheap — no model load; deep check via /rag/status)
    rag_entry: dict[str, Any] = {"configured": False}
    try:
        from nexus.tools.rag import _get_index_dir
        chroma_dir = _get_index_dir() / "chroma"
        rag_entry = {"configured": chroma_dir.is_dir(), "path": str(_get_index_dir())}
    except Exception:
        pass
    health["rag"] = rag_entry

    # LLM configuration (not reachability — that needs a live call)
    llm_model = (os.environ.get("NEXUS_LLM_MODEL") or "").strip()
    llm_base = (os.environ.get("NEXUS_LLM_BASE_URL") or "").strip()
    health["llm"] = {"configured": bool(llm_model and llm_base), "model": llm_model}

    # Parser lane availability (tool-lane deps importable)
    try:
        from nexus.langgraph.tool_lane import run_tool_lane  # noqa: F401
        health["parser"] = "ok"
    except Exception as exc:
        health["parser"] = "missing"
        health["parser_error"] = str(exc)[:200]

    # SIFT: `selected` is the case's lane choice; `reachable` is the HOST's
    # state — a machine-level fact the badge shows even for unselected cases
    # (operator 2026-09-30: "SIFT off" read as "host down" while the host was
    # up). The probe is cached for a minute and runs in a daemon thread, so the
    # health poll never waits on an SSH attempt; `reachable` is null until the
    # first probe answers.
    sift_entry: dict[str, Any] = {"selected": False, "reachable": None}
    try:
        from nexus.case.sift_preflight import sift_required

        case_dir = _get_case_dir(request)
        selected = bool(case_dir is not None and sift_required(case_dir))
        now = time.time()
        cached = _sift_probe_cache().get("result")
        if cached is None or now - cached[0] > 60:
            with _SIFT_PROBE_LOCK:
                start = not _sift_probe_inflight()
                if start:
                    _set_sift_probe_inflight(True)
            if start:
                threading.Thread(
                    target=_refresh_sift_probe, daemon=True, name="sift-probe"
                ).start()
        sift_entry = {
            "selected": selected,
            "reachable": cached[1] if cached else None,
            "message": cached[2] if cached else "",
        }
    except Exception:  # noqa: BLE001 - health must never break on this
        pass
    health["sift"] = sift_entry

    # Actionable detail for the preflight panel — where to fix each item.
    health["fixes"] = {
        "es": "POST /portal/api/setup/env {NEXUS_ES_URL} or `nexus config env NEXUS_ES_URL=...`",
        "rag": "POST /portal/api/setup/rag or `nexus data download-rag`",
        "llm": "POST /portal/api/setup/env {NEXUS_LLM_*} or `nexus config env ...`",
        "parser": "fix the import error shown in parser_error (usually a missing extra)",
        "sift": "bring the SIFT host up; `nexus sift disable` to clear the selection; or the audited skip",
    }
    if llm_base:
        health["llm"] = {**health["llm"], "base_url": llm_base}
    return JSONResponse(health)


_SETUP_TASKS: dict[str, dict[str, Any]] = {}


async def api_setup_status(request):
    """GET /portal/api/setup/status — in-flight/finished setup task states."""
    return JSONResponse({"tasks": _SETUP_TASKS})


async def api_setup_env(request):
    """POST /portal/api/setup/env — write allowlisted NEXUS_* keys to .env.

    Body: {"NEXUS_ES_URL": "http://...", "NEXUS_LLM_MODEL": "...", ...}
    Empty value removes the key. Applied to os.environ immediately — no
    restart needed. Secret values are masked in the response.
    """
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)
    if not isinstance(body, dict):
        return JSONResponse({"error": "Body must be a JSON object of key=value"}, status_code=400)
    from nexus.envfile import apply_env, env_file_path
    try:
        applied = apply_env(body)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse({"ok": True, "applied": applied, "env_file": str(env_file_path())})


async def api_setup_rag(request):
    """POST /portal/api/setup/rag — download the RAG index in the background.

    202 while running; 409 if a download is already in flight. Poll
    GET /portal/api/setup/status for progress, then re-GET system/health.
    """
    task = _SETUP_TASKS.get("rag")
    if task and task.get("status") == "running":
        return JSONResponse({"error": "RAG download already running", "task": task},
                            status_code=409)
    _SETUP_TASKS["rag"] = {"status": "running", "detail": "downloading…",
                           "started_at": datetime.now(UTC).isoformat()}

    def _run() -> None:
        try:
            from mcp.server.fastmcp import FastMCP

            from nexus.audit import AuditWriter
            from nexus.tools.rag import register_tools

            server = FastMCP("setup")
            register_tools(server, AuditWriter("setup"))
            from nexus.app import in_process_tool

            result = in_process_tool(server, "forensic_rag_download")(tag="latest")
            _SETUP_TASKS["rag"] = {
                "status": (
                    "skipped"
                    if isinstance(result, dict) and result.get("status") == "skipped"
                    else "done"
                ),
                "detail": str(result)[:300],
                "finished_at": datetime.now(UTC).isoformat(),
            }
        except Exception as exc:
            _SETUP_TASKS["rag"] = {
                "status": "error", "detail": str(exc)[:300],
                "finished_at": datetime.now(UTC).isoformat(),
            }

    import threading
    threading.Thread(target=_run, daemon=True, name="setup-rag").start()
    return JSONResponse({"status": "started", "task": _SETUP_TASKS["rag"]},
                        status_code=202)

