"""M3 Step 4: P2 security hardening regressions.

Covers the five deferred P2 surfaces:
- SIFT input paths confined to the case evidence roots
- Windows ``run_windows_command`` argument sanitization (paths/flags preserved)
- Portal full Content-Security-Policy shared by the HTTP app
- Triage merged-verdict confidence tied to the winning severity
- Legacy Elasticsearch schema fallback is structured and loud, never silent
"""
from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest
import yaml
from mcp.server.fastmcp import FastMCP
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from nexus.audit import AuditWriter
from nexus.config import settings
from nexus.portal.security import (
    CONTENT_SECURITY_POLICY,
    DEFAULT_SECURITY_HEADERS,
    SecurityHeadersMiddleware,
)

# ---------------------------------------------------------------------------
# 1. SIFT path confinement
# ---------------------------------------------------------------------------


def test_sift_input_paths_are_confined_to_case_roots(tmp_path):
    from nexus.tools.sift import _validate_input_path

    case = tmp_path / "CASE-P2"
    evidence = case / "evidence"
    evidence.mkdir(parents=True)
    inside = evidence / "Security.evtx"
    inside.write_bytes(b"evtx")
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")

    _validate_input_path(str(inside), allowed_roots=[case])
    with pytest.raises(ValueError, match="outside the case evidence root"):
        _validate_input_path(str(outside), allowed_roots=[case])
    with pytest.raises(ValueError, match="outside the case evidence root"):
        _validate_input_path(str(inside), allowed_roots=[])


def test_sift_run_command_refuses_outside_input_and_allows_case_evidence(
    tmp_path, monkeypatch,
):
    from nexus.case import outputs
    from nexus.tools import sift

    cases = tmp_path / "cases"
    case = cases / "CASE-P2"
    (case / "evidence").mkdir(parents=True)
    (case / "CASE.yaml").write_text(
        yaml.safe_dump({"case_id": case.name, "status": "open"}),
        encoding="utf-8",
    )
    (case / "evidence.json").write_text("[]", encoding="utf-8")
    inside = case / "evidence" / "Security.evtx"
    inside.write_bytes(b"evtx")
    outside = tmp_path / "outside.evtx"
    outside.write_bytes(b"secret")

    monkeypatch.setattr(settings, "cases_root", cases)
    monkeypatch.setattr(outputs, "resolve_active_case_dir", lambda: None)
    monkeypatch.setattr(sift, "_IS_LINUX", True)
    monkeypatch.setattr(sift, "_find_binary", lambda _name: "evtxecmd")
    calls: list[list[str]] = []

    def execute(argv, **kwargs):
        calls.append(argv)
        return {
            "success": True, "exit_code": 0, "stdout": "ok", "stdout_full": "ok",
            "stderr": "", "elapsed_seconds": 0.01, "persist_truncated": False,
        }

    monkeypatch.setattr(sift, "_execute", execute)
    server = FastMCP("sift-p2")
    sift.register_tools(server, AuditWriter("nexus", audit_dir=tmp_path / "audit"))
    run = server._tool_manager._tools["run_command"].fn

    refused = run(
        command=f"evtxecmd -f {outside.as_posix()}",
        case_id=case.name,
        save_output=False,
    )
    assert refused["success"] is False
    assert "outside the case evidence root" in refused["error"]
    assert calls == []

    allowed = run(
        command=f"evtxecmd -f {inside.as_posix()}",
        case_id=case.name,
        save_output=False,
    )
    assert allowed["success"] is True, allowed
    assert calls and any(Path(arg).resolve() == inside.resolve() for arg in calls[-1])


# ---------------------------------------------------------------------------
# 2. Windows argument sanitization
# ---------------------------------------------------------------------------


def test_windows_arg_sanitization_preserves_paths_and_documented_flags():
    from nexus.tools.windows import _sanitize_extra_args

    evtx = r"C:\Evidence (x86)\$Recycle.Bin\Case & Notes\Security[1].evtx"
    assert _sanitize_extra_args(
        ["evtxecmd", "-f", evtx, "--csv", r"C:\Evidence\out", "--dedupe", "false"],
        "evtxecmd",
    ) == ["evtxecmd", "-f", evtx, "--csv", r"C:\Evidence\out", "--dedupe", "false"]

    # Documented tool flags that collide with the generic deny-list.
    zirc = ["-e", r"C:\Evidence\EVTX", "-r", r"C:\rules.json", "--template", r"C:\t.tmpl",
            "--template-output", r"C:\out\z.ndjson", "--nolog"]
    assert _sanitize_extra_args(zirc, "zircolite") == zirc
    thumb = ["-t", r"C:\Evidence\thumbcache_1.db", "-o", r"C:\out", "-c"]
    assert _sanitize_extra_args(thumb, "thumbcache_viewer") == thumb
    assert _sanitize_extra_args(["-o", r"C:\out\timeline.csv"], "hayabusa") == [
        "-o", r"C:\out\timeline.csv",
    ]
    assert _sanitize_extra_args(
        ["dfir-timeline", "-d", r"C:\Evidence\EVTX", "-o", r"C:\out\t.csv", "-w", "-C", "-Q"],
        "hayabusa",
    ) == ["dfir-timeline", "-d", r"C:\Evidence\EVTX", "-o", r"C:\out\t.csv", "-w", "-C", "-Q"]
    assert _sanitize_extra_args(["-i", r"C:\Evidence\profile", "-o", r"C:\out"], "hindsight") == [
        "-i", r"C:\Evidence\profile", "-o", r"C:\out",
    ]


@pytest.mark.parametrize(
    "args",
    [
        ["-EncodedCommand", "ZQBjAGgAbwA="],
        ["-Command", "whoami"],
        ["-Command:C:\\Windows\\System32\\cmd.exe"],
        ["--command=calc"],
        ["-e", "calc"],
        ["-c", "whoami"],
        ["-c:C:\\Windows\\System32\\cmd.exe"],
        ["/c", "dir"],
        ["/c:dir"],
        ["$(whoami)"],
        ["x;whoami"],
        ["x|whoami"],
        [r"C:\Evidence\bad;name.evtx"],
    ],
)
def test_windows_arg_sanitization_blocks_dangerous_args(args):
    from nexus.tools.windows import _sanitize_extra_args

    with pytest.raises(ValueError):
        _sanitize_extra_args(args, "mftecmd")


def test_run_windows_command_refuses_dangerous_args_before_subprocess(tmp_path, monkeypatch):
    from nexus.tools import windows as win

    monkeypatch.setattr(win, "_IS_WINDOWS", True)
    monkeypatch.setattr(win, "_find_binary", lambda name: Path(f"C:/Tools/{name}.exe"))
    called: list = []
    monkeypatch.setattr(win.subprocess, "run", lambda *a, **k: called.append((a, k)))
    server = FastMCP("win-p2")
    win.register_tools(server, AuditWriter("nexus", audit_dir=tmp_path / "audit"))
    run = server._tool_manager._tools["run_windows_command"].fn

    refused = run(
        command=["deepbluecli", "-EncodedCommand", "ZQBjAGgAbwA="],
        purpose="p2",
        save_output=False,
    )
    assert refused["success"] is False
    assert "Dangerous flag blocked" in refused["error"]
    assert called == []

    class _Result:
        returncode = 0
        stdout = "ok"
        stderr = ""

    monkeypatch.setattr(win.subprocess, "run", lambda *a, **k: _Result())
    allowed = run(
        command=["mftecmd", "-f", r"C:\Evidence\Evidence (x86)\$MFT"],
        purpose="p2",
        save_output=False,
    )
    assert allowed["success"] is True, allowed


# ---------------------------------------------------------------------------
# 3. Portal CSP
# ---------------------------------------------------------------------------


def test_default_security_headers_carry_the_full_csp():
    csp = DEFAULT_SECURITY_HEADERS["Content-Security-Policy"]
    assert csp == CONTENT_SECURITY_POLICY
    for directive in (
        "default-src 'none'",
        "script-src 'self'",
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data: blob:",
        "font-src 'self'",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ):
        assert directive in csp
    assert "script-src 'self' 'unsafe-inline'" not in csp


def test_security_headers_cover_portal_prefix_without_overmatching():
    app = Starlette(
        routes=[
            Route("/portal", lambda _r: PlainTextResponse("ok")),
            Route("/portal/api/x", lambda _r: PlainTextResponse("ok")),
            Route("/portalx", lambda _r: PlainTextResponse("ok")),
        ],
        middleware=[Middleware(SecurityHeadersMiddleware, path_prefix="/portal")],
    )
    client = TestClient(app)
    for path in ("/portal", "/portal/api/x"):
        response = client.get(path)
        assert response.headers["Content-Security-Policy"] == CONTENT_SECURITY_POLICY
        assert response.headers["X-Frame-Options"] == "DENY"
    assert "Content-Security-Policy" not in client.get("/portalx").headers


def test_built_http_app_uses_the_shared_full_csp_everywhere():
    from nexus.cli.main import build_http_app

    class _FakeMcp:
        def streamable_http_app(self):
            return Starlette()

    app = build_http_app(_FakeMcp(), host="127.0.0.1", port=4508)
    client = TestClient(app)
    for path in ("/", "/health", "/portal/"):
        response = client.get(path)
        assert response.headers["Content-Security-Policy"] == CONTENT_SECURITY_POLICY
        assert response.headers["X-Frame-Options"] == "DENY"
        assert response.headers["Referrer-Policy"] == "no-referrer"


# ---------------------------------------------------------------------------
# 4. Triage merged-verdict confidence precedence
# ---------------------------------------------------------------------------


def test_merged_verdict_confidence_follows_the_winning_severity():
    from nexus.triage.analysis import Verdict, VerdictResult, merge_verdicts

    merged = merge_verdicts(
        VerdictResult(Verdict.EXPECTED, ["known"], "high"),
        VerdictResult(Verdict.UNKNOWN, ["not in baseline"], "low"),
    )
    assert merged.verdict is Verdict.UNKNOWN
    assert merged.confidence == "low"

    malicious = merge_verdicts(
        VerdictResult(Verdict.MALICIOUS, ["confirmed"], "low"),
        VerdictResult(Verdict.SUSPICIOUS, ["weak"], "high"),
    )
    assert malicious.verdict is Verdict.MALICIOUS
    assert malicious.confidence == "low"

    tie = merge_verdicts(
        VerdictResult(Verdict.SUSPICIOUS, ["one"], "medium"),
        VerdictResult(Verdict.SUSPICIOUS, ["two"], "high"),
    )
    assert tie.verdict is Verdict.SUSPICIOUS
    assert tie.confidence == "high"

    empty = merge_verdicts()
    assert empty.verdict is Verdict.UNKNOWN
    assert empty.confidence == "low"


# ---------------------------------------------------------------------------
# 5. Legacy index fallback guard
# ---------------------------------------------------------------------------


def _legacy_client():
    class _Resp:
        def __init__(self, status_code: int, payload: dict):
            self.status_code = status_code
            self._payload = payload
            self.text = json.dumps(payload)

        def json(self):
            return self._payload

    class _Client:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def head(self, _path):
            return _Resp(200, {})

        def post(self, _path, json=None, **_kwargs):
            return _Resp(200, {"hits": {"hits": [
                {"_source": {"text": "rdp row", "family": "hayabusa",
                             "file": "f.csv", "line": 1}}
            ]}})

    return _Client()


def test_legacy_index_fallback_is_loud_and_recorded_in_stats(monkeypatch, tmp_path, caplog):
    from nexus.langgraph import case_index

    monkeypatch.setattr(case_index, "_client", lambda: _legacy_client())
    monkeypatch.setattr(case_index, "_schema_version_cached", lambda _cid: 4)
    stats: dict = {}
    with caplog.at_level(logging.WARNING, logger="nexus.langgraph.case_index"):
        hits = case_index.query_index(
            tmp_path / "CASE-LEGACY", ["rdp"], (None, None), stats=stats,
        )
    assert hits
    assert stats["schema_version"] == 4
    assert stats["required_schema_version"] == case_index.INDEX_SCHEMA_VERSION
    assert stats["schema_downgrade"] is True
    fallback = stats["legacy_fallback"]
    assert fallback["event"] == "legacy_index_fallback"
    assert fallback["case_id"] == "CASE-LEGACY"
    assert fallback["schema_version"] == 4
    assert fallback["required_schema_version"] == case_index.INDEX_SCHEMA_VERSION
    assert "older than required" in stats["legacy_fallback_reason"]
    assert "legacy index fallback" in caplog.text
    payload = json.loads(caplog.records[-1].getMessage().split("legacy index fallback: ", 1)[1])
    assert payload["event"] == "legacy_index_fallback"
    assert payload["schema_version"] == 4

    from nexus.langgraph.query_pack import _incomplete_reasons

    reasons = _incomplete_reasons(stats)
    assert any("older than required" in r and "legacy fallback" in r for r in reasons)


def test_current_schema_does_not_mark_legacy_fallback(monkeypatch, tmp_path):
    from nexus.langgraph import case_index

    monkeypatch.setattr(case_index, "_client", lambda: _legacy_client())
    monkeypatch.setattr(
        case_index, "_schema_version_cached", lambda _cid: case_index.INDEX_SCHEMA_VERSION
    )
    monkeypatch.setattr(case_index, "fields_property_names", lambda _cid: [])
    stats: dict = {}
    case_index.query_index(tmp_path / "CASE-CURRENT", ["rdp"], (None, None), stats=stats)
    assert "legacy_fallback" not in stats
    assert "schema_downgrade" not in stats
