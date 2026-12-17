"""D375: Mode 1 resume reads canonical SQLite approvals and cites them in the report."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

from nexus.langgraph import llm_pipeline


class _FakeGraph:
    def __init__(self, compiled):
        self.compiled = compiled

    def compile(self, checkpointer=None, interrupt_before=None):
        return self.compiled


class _FakeCompiled:
    """Minimal compiled-graph stand-in: serves the saved state and runs generate_report on resume."""

    def __init__(self, storage: dict, values: dict):
        self.storage = storage
        self.values = values
        self.resumed: dict | None = None
        self.cfg_used: dict | None = None

    async def aget_state(self, cfg):
        tid = cfg["configurable"]["thread_id"]
        if tid not in self.storage:
            return SimpleNamespace(values={})
        return SimpleNamespace(values=dict(self.values))

    async def ainvoke(self, command, config=None):
        self.cfg_used = config
        payload = getattr(command, "resume", None)
        if payload is None:
            payload = command
        self.resumed = payload
        state = {
            **self.values,
            "approved_finding_ids": list(payload.get("approved_ids") or []),
            "rejected_finding_ids": list(payload.get("rejected_ids") or []),
        }
        return await llm_pipeline.generate_report(state, {})


def _case_with_findings(monkeypatch) -> Path:
    from nexus.case import approval_service
    from nexus.case.records import save_findings
    from nexus.config import settings

    monkeypatch.setenv("NEXUS_REPO_EXPORT", "0")
    case_dir = settings.cases_root / "CASE-D375"
    case_dir.mkdir(parents=True, exist_ok=True)
    (case_dir / "CASE.yaml").write_text(
        "case_id: CASE-D375\nname: D375 Resume\nstatus: active\n", encoding="utf-8"
    )
    rows = [
        {
            "id": "F-APPROVED",
            "title": "Canonical approved finding title",
            "severity": "high",
            "status": "DRAFT",
            "observation": "Approved observation",
        },
        {
            "id": "F-REJECTED",
            "title": "Rejected finding title",
            "severity": "low",
            "status": "DRAFT",
            "observation": "Rejected observation",
        },
        {
            "id": "F-DRAFT",
            "title": "Still draft finding title",
            "severity": "medium",
            "status": "DRAFT",
            "observation": "Draft observation",
        },
    ]
    save_findings(case_dir, rows)
    approved = approval_service.commit_approval(
        case_dir,
        "F-APPROVED",
        "examiner",
        l1_verdict="PROVEN",
        signing_key=b"k" * 32,
    )
    assert approved["status"] == "APPROVED"
    rejected = approval_service.commit_rejection(
        case_dir, "F-REJECTED", "examiner", "benign test noise"
    )
    assert rejected["status"] == "REJECTED"
    return case_dir


def test_d375_resume_reads_canonical_sqlite_and_report_cites_approved(monkeypatch):
    from nexus.case.approval_service import approved_rejected_ids
    from nexus.langgraph.pipeline_runs import create_run

    case_dir = _case_with_findings(monkeypatch)
    # Canonical SQLite rows are authoritative even though approvals.jsonl does not exist.
    assert not (case_dir / "approvals.jsonl").exists()
    canon_approved, canon_rejected = approved_rejected_ids(case_dir)
    assert canon_approved == ["F-APPROVED"]
    assert canon_rejected == ["F-REJECTED"]

    run = create_run(case_dir, "interpret")
    values = {
        "case_id": case_dir.name,
        "run_id": run.run_id,
        "draft_finding_ids": ["F-APPROVED", "F-REJECTED", "F-DRAFT"],
        "approved_finding_ids": [],
        "rejected_finding_ids": [],
    }
    # Saved checkpoint is under the case-scoped thread, not "default".
    checkpointer = SimpleNamespace(storage={case_dir.name: {"": {}}})
    compiled = _FakeCompiled({case_dir.name: {}}, values)

    asyncio.run(
        llm_pipeline._run_compiled_pipeline(
            graph=_FakeGraph(compiled),
            checkpointer=checkpointer,
            interrupt_nodes=[],
            thread_id="",
            resume=True,
            from_case=case_dir.name,
            evidence_path="",
            evidence_paths=None,
            case_context=None,
            pipeline_mode="interpret",
            progress_path="",
            policy="independent",
        )
    )

    assert compiled.cfg_used == {"configurable": {"thread_id": case_dir.name}}
    assert compiled.resumed is not None
    assert compiled.resumed["approved_ids"] == ["F-APPROVED"]
    assert compiled.resumed["rejected_ids"] == ["F-REJECTED"]

    report = (run.path / "reports" / "REPORT.md").read_text(encoding="utf-8")
    assert "Canonical approved finding title" in report
    assert "Rejected finding title" not in report
    assert "Still draft finding title" not in report


def test_d375_legacy_approvals_jsonl_is_fallback_only(monkeypatch):
    from nexus.case import approval_service
    from nexus.config import settings

    monkeypatch.setenv("NEXUS_REPO_EXPORT", "0")
    case_dir = settings.cases_root / "CASE-D375-LEGACY"
    case_dir.mkdir(parents=True, exist_ok=True)
    (case_dir / "CASE.yaml").write_text(
        "case_id: CASE-D375-LEGACY\nname: Legacy\nstatus: active\n", encoding="utf-8"
    )
    (case_dir / "approvals.jsonl").write_text(
        json.dumps({"action": "APPROVED", "finding_id": "F-LEGACY"}) + "\n"
        + json.dumps({"action": "REJECTED", "finding_id": "F-LEGACY-R"}) + "\n"
        + json.dumps({"status": "APPROVED", "finding_id": "F-LEGACY-STATUS"}) + "\n",
        encoding="utf-8",
    )
    # No canonical findings exist for this case; the compatibility file supplies the ids.
    assert approval_service.approved_rejected_ids(case_dir) == ([], [])

    class _Recorder:
        def __init__(self):
            self.payload = None

        async def aget_state(self, cfg):
            return SimpleNamespace(
                values={
                    "case_id": case_dir.name,
                    "draft_finding_ids": ["F-LEGACY"],
                    "approved_finding_ids": [],
                    "rejected_finding_ids": [],
                }
            )

        async def ainvoke(self, command, config=None):
            self.payload = getattr(command, "resume", None)

    compiled = _Recorder()
    checkpointer = SimpleNamespace(storage={case_dir.name: {"": {}}})
    asyncio.run(
        llm_pipeline._run_compiled_pipeline(
            graph=_FakeGraph(compiled),
            checkpointer=checkpointer,
            interrupt_nodes=[],
            thread_id="",
            resume=True,
            from_case=case_dir.name,
            evidence_path="",
            evidence_paths=None,
            case_context=None,
            pipeline_mode="interpret",
            progress_path="",
            policy="independent",
        )
    )
    assert compiled.payload == {
        "approved_ids": ["F-LEGACY", "F-LEGACY-STATUS"],
        "rejected_ids": ["F-LEGACY-R"],
    }


def test_traced_node_supports_sync_interrupt_node_and_resume():
    """Regression: the progress wrapper must not `await` a sync interrupt node's dict."""
    from typing import TypedDict

    from langgraph.checkpoint.memory import MemorySaver
    from langgraph.graph import END, StateGraph
    from langgraph.types import Command, interrupt

    from nexus.langgraph.llm_pipeline import _traced_node

    class S(TypedDict):
        value: int

    def sync_gate(state):
        decision = interrupt({"prompt": "approve"})
        return {"value": int((decision or {}).get("value", 0))}

    graph = StateGraph(S)
    graph.add_node("gate", _traced_node("gate", sync_gate))
    graph.set_entry_point("gate")
    graph.add_edge("gate", END)
    compiled = graph.compile(checkpointer=MemorySaver(), interrupt_before=["gate"])
    cfg = {"configurable": {"thread_id": "d375-trace"}}

    asyncio.run(compiled.ainvoke({"value": 0}, config=cfg))
    result = asyncio.run(compiled.ainvoke(Command(resume={"value": 7}), config=cfg))
    assert result["value"] == 7


def test_d375_real_langgraph_resume_runs_await_approval_and_writes_report(monkeypatch):
    """Real-path regression: resume must not re-fire the await_approval breakpoint."""
    from typing import TypedDict

    from langgraph.checkpoint.memory import MemorySaver
    from langgraph.graph import END, StateGraph
    from langgraph.types import interrupt

    from nexus.langgraph import llm_pipeline

    case_dir = _case_with_findings(monkeypatch)

    class ResumeState(TypedDict, total=False):
        case_id: str
        run_id: str
        draft_finding_ids: list[str]
        approved_finding_ids: list[str]
        rejected_finding_ids: list[str]
        report_path: str | None
        step_log: list[str]

    def await_approval(state):
        decision = interrupt({"draft_finding_ids": state.get("draft_finding_ids", [])})
        return {
            "approved_finding_ids": list((decision or {}).get("approved_ids") or []),
            "rejected_finding_ids": list((decision or {}).get("rejected_ids") or []),
        }

    async def generate_report(state):
        return {
            "report_path": "reports/REPORT.md",
            "step_log": ["Wrote report"],
        }

    def build_resume_graph():
        graph = StateGraph(ResumeState)
        graph.add_node("await_approval", await_approval)
        graph.add_node("generate_report", generate_report)
        graph.set_entry_point("await_approval")
        graph.add_edge("await_approval", "generate_report")
        graph.add_edge("generate_report", END)
        return graph

    checkpointer = MemorySaver()
    cfg = {"configurable": {"thread_id": case_dir.name}}
    seeded = build_resume_graph().compile(
        checkpointer=checkpointer, interrupt_before=["await_approval"]
    )
    asyncio.run(
        seeded.ainvoke(
            {
                "case_id": case_dir.name,
                "run_id": "RUN-D375-REAL",
                "draft_finding_ids": ["F-APPROVED", "F-REJECTED", "F-DRAFT"],
                "approved_finding_ids": [],
                "rejected_finding_ids": [],
                "report_path": None,
                "step_log": [],
            },
            config=cfg,
        )
    )

    result = asyncio.run(
        llm_pipeline._run_compiled_pipeline(
            graph=build_resume_graph(),
            checkpointer=checkpointer,
            interrupt_nodes=["await_approval"],
            thread_id="",
            resume=True,
            from_case=case_dir.name,
            evidence_path="",
            evidence_paths=None,
            case_context=None,
            pipeline_mode="interpret",
            progress_path="",
            policy="independent",
        )
    )

    assert result["approved_finding_ids"] == ["F-APPROVED"]
    assert result["rejected_finding_ids"] == ["F-REJECTED"]
    assert result["report_path"] == "reports/REPORT.md"


def test_d375_resume_explicit_thread_id_is_respected(monkeypatch):
    from nexus.langgraph.pipeline_runs import create_run

    case_dir = _case_with_findings(monkeypatch)
    run = create_run(case_dir, "interpret")
    values = {
        "case_id": case_dir.name,
        "run_id": run.run_id,
        "draft_finding_ids": ["F-APPROVED"],
        "approved_finding_ids": [],
        "rejected_finding_ids": [],
    }
    checkpointer = SimpleNamespace(storage={"custom-thread": {"": {}}})
    compiled = _FakeCompiled({"custom-thread": {}}, values)
    asyncio.run(
        llm_pipeline._run_compiled_pipeline(
            graph=_FakeGraph(compiled),
            checkpointer=checkpointer,
            interrupt_nodes=[],
            thread_id="custom-thread",
            resume=True,
            from_case=case_dir.name,
            evidence_path="",
            evidence_paths=None,
            case_context=None,
            pipeline_mode="interpret",
            progress_path="",
            policy="independent",
        )
    )
    assert compiled.cfg_used == {"configurable": {"thread_id": "custom-thread"}}
    assert compiled.resumed["approved_ids"] == ["F-APPROVED"]
