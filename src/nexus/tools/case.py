"""Case lifecycle — init, activate, close, list, evidence registry, export/import.

All case data is stored as flat JSON/YAML files in ~/.nexus/cases/<case-id>/.
"""

import json
import logging
import os
import re
from datetime import UTC, datetime
from pathlib import Path

import yaml
from mcp.server.fastmcp import FastMCP

from nexus.audit import AuditWriter, resolve_examiner
from nexus.case_manager import CaseManager
from nexus.config import settings
from nexus.discipline import validate_case_id

logger = logging.getLogger(__name__)
manager = CaseManager()
_MAX_NAME = 200
_MAX_TEXT = 10_000


def _active_case_file() -> Path:
    """Active-case pointer path — read from env at CALL time.

    Binding this at import time causes pointer drift when a second instance
    (tests, portal+MCP in one process) starts with a different env: activate
    would write one path while CaseManager reads another. CaseManager reads
    env dynamically; this must match.
    """
    return Path(
        os.environ.get("NEXUS_ACTIVE_CASE_FILE", str(Path.home() / ".nexus" / "active_case"))
    )


def _detect_capabilities() -> dict:
    """Detect which optional / platform-gated tool surfaces are available.

    Two classes of capability:

    1. In-process — registered inside this nexus instance. Detected via
       package import (extras) and OS check (platform-gated modules).
    2. External MCP servers — REMnux is the canonical example. Upstream
       case-mcp ships no REMnux module either; it detects whether the
       analyst has wired up an external `remnux-mcp` (or
       `dfir-nexus-remnux`) entry in their LLM client config.

    The flags below match upstream's `_build_platform_capabilities`
    semantics with one adjustment: upstream looks under a gateway
    config file because they ship a fan-out gateway; we read the same
    `.mcp.json` / `~/.claude.json` that `nexus setup client` writes,
    since DFIR-Nexus uses direct multi-server connections.
    """
    import importlib.util
    import sys

    def _has(mod: str) -> bool:
        return importlib.util.find_spec(mod) is not None

    return {
        "sift_tools": sys.platform.startswith("linux"),
        "windows_tools": sys.platform.startswith("win"),
        "forensic_rag": _has("chromadb"),
        "opencti": _has("pycti"),
        "triage_baseline": _has("zstandard"),
        "remnux": _detect_external_mcp("remnux"),
    }


def _detect_external_mcp(prefix: str) -> bool:
    """Look for an MCP server entry whose name starts with `prefix`.

    Checks (in order): `./.mcp.json`, `~/.claude.json`, `~/.mcp.json`.
    Matches keys like `remnux-mcp`, `dfir-nexus-remnux`, `remnux-malware`
    so the user can name the server however they like.
    """
    candidates = [
        Path.cwd() / ".mcp.json",
        Path.home() / ".claude.json",
        Path.home() / ".mcp.json",
    ]
    for path in candidates:
        if not path.exists():
            continue
        try:
            data = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        servers = data.get("mcpServers") or data.get("mcp_servers") or {}
        if any(prefix in name.lower() for name in servers):
            return True
    return False


def _build_guidance(caps: dict) -> str:
    lines = ["Available investigation capabilities:", ""]
    if caps.get("sift_tools"):
        lines.append("- SIFT forensic tools via run_command (68 catalog entries, Linux)")
    if caps.get("windows_tools"):
        lines.append("- Windows forensic tools via run_windows_command (37 catalog entries)")
    if caps.get("forensic_rag"):
        lines.append('- Knowledge search: forensic_rag_search (Sigma, MITRE, KAPE; install the [rag] extra: pip install -e ".[rag]" or "<wheel>[rag]")')
    if caps.get("opencti"):
        lines.append('- Threat intel: lookup_indicator on OpenCTI (install the [opencti] extra: pip install -e ".[opencti]" or "<wheel>[opencti]")')
    if caps.get("triage_baseline"):
        lines.append('- Windows baseline validation: check_file / check_process_tree / ... (install the [triage] extra: pip install -e ".[triage]" or "<wheel>[triage]")')
    if caps.get("remnux"):
        lines.append("- Malware analysis: upload_from_host + analyze_file on REMnux (external MCP server; configure via `nexus setup client --remnux HOST:PORT`)")
    lines.append("")
    lines.append("Do not rely on a single source. Call suggest_tools(artifact_type='...') for corroboration recommendations.")
    return "\n".join(lines)


def register_case_lifecycle_tools(server: FastMCP, audit: AuditWriter):
    """Register only case lifecycle tools (case_init and case_activate) for executor-only profiles (D150)."""
    @server.tool()
    def case_init(
        name: str,
        description: str = "",
        case_id: str = "",
        cases_dir: str = "",
    ) -> dict:
        """Create a new investigation case.

        Case ID is auto-generated (INC-YYYYMMDDHHMMSS) unless provided.
        Confirm with the examiner before creating.
        """
        if not name or not name.strip():
            return {"error": "Case name is required"}
        if len(name) > _MAX_NAME:
            return {"error": f"Case name exceeds {_MAX_NAME} characters"}

        exam = resolve_examiner()
        cases_root = settings.cases_root
        if cases_dir and Path(cases_dir).resolve() != cases_root.resolve():
            return {"error": f"Custom cases_dir is not permitted; canonical root is {cases_root}"}

        if case_id:
            err = validate_case_id(case_id)
            if err:
                return {"error": err}
            if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{1,63}$", case_id):
                return {"error": "case_id must be alphanumeric with hyphens/underscores, 2-64 chars"}
            cid = case_id
        else:
            cid = f"INC-{datetime.now(UTC).strftime('%Y%m%d%H%M%S')}"

        # WO-IX1 (third-eye R02): enforce global uniqueness against the SQLite registry
        # before creating or activating anything. An alias directory cannot shadow a real case.
        from nexus.case import CaseManager as _SQLiteCaseManager
        _mgr = _SQLiteCaseManager(cases_root / "cases.db")
        try:
            if _mgr.get_case(cid) is not None:
                return {"error": f"Case already exists in registry: {cid}"}
        finally:
            _mgr.close()

        case_dir = cases_root / cid
        if case_dir.exists():
            return {"error": f"Case directory already exists: {cid}"}

        try:
            case_dir.mkdir(parents=True, exist_ok=True)
            for sub in ("evidence", "extractions", "reports", "audit"):
                (case_dir / sub).mkdir(exist_ok=True)
            for fname in ("findings.json", "timeline.json", "evidence.json", "iocs.json", "todos.json"):
                (case_dir / fname).write_text("[]", encoding="utf-8")
        except OSError as e:
            return {"error": f"Failed to create case directory: {e}"}

        meta = {
            "case_id": cid,
            "name": name.strip(),
            "description": description.strip(),
            "examiner": exam,
            "status": "open",
            "created_at": datetime.now(UTC).isoformat(),
            "modified_at": datetime.now(UTC).isoformat(),
        }
        try:
            (case_dir / "CASE.yaml").write_text(yaml.dump(meta, default_flow_style=False))
        except OSError as e:
            return {"error": f"Failed to write case metadata: {e}"}

        # Bridge: register the case in the SQLite stack too, so CLI
        # commands (case list / approve / review) see MCP-created cases.
        try:
            from nexus.case import CaseManager as _SQLiteCaseManager
            from nexus.case.schemas import (
                Case as _SQLiteCase,
            )
            from nexus.case.schemas import (
                CaseStatus as _SQLiteCaseStatus,
            )
            from nexus.case.schemas import (
                FindingSeverity as _SQLiteSeverity,
            )
            _mgr = _SQLiteCaseManager(settings.cases_root / "cases.db")
            try:
                if _mgr.get_case(cid) is None:
                    _mgr.store.save_case(_SQLiteCase(
                        id=cid,
                        name=name.strip(),
                        description=description.strip(),
                        status=_SQLiteCaseStatus.OPEN,
                        severity=_SQLiteSeverity.MEDIUM,
                        created_at=datetime.now(UTC),
                        created_by=exam,
                    ))
            finally:
                _mgr.close()
        except Exception:  # noqa: BLE001
            logger.debug("SQLite case registration skipped", exc_info=True)

        try:
            _active_case_file().parent.mkdir(parents=True, exist_ok=True)
            _active_case_file().write_text(str(case_dir))
        except OSError:
            pass

        created_ts = datetime.now(UTC).isoformat()
        result = {
            "status": "created",
            "case_id": cid,
            "case_dir": str(case_dir),
            "examiner": exam,
            "created": created_ts,
        }
        audit_id = audit.log(tool="case_init", params={"name": name, "description": description},
                  result_summary=result)
        if audit_id is None:
            result["warning"] = "Audit write failed -- action not recorded"

        caps = _detect_capabilities()
        result["platform_capabilities"] = caps
        result["investigation_guidance"] = _build_guidance(caps)
        result["next_steps"] = [
            "Ask the examiner what triggered this investigation",
            "Register evidence: evidence_register(path=...)",
            "List available tools: list_available_tools() or list_windows_tools()",
            "Record timeline context: record_timeline_event(...)",
            "Begin analysis: run_command() on registered evidence",
            "Stage findings: record_finding() with audit_ids from tool execution",
        ]
        return result

    @server.tool()
    def case_activate(case_id: str) -> dict:
        """Switch the active case. All subsequent operations apply to this case."""
        err = validate_case_id(case_id)
        if err:
            return {"error": err}

        case_dir = settings.cases_root / case_id
        if not case_dir.exists() or not (case_dir / "CASE.yaml").exists():
            return {"error": f"Case not found: {case_id}"}

        try:
            _active_case_file().parent.mkdir(parents=True, exist_ok=True)
            _active_case_file().write_text(str(case_dir))
        except OSError as e:
            return {"error": f"Failed to write active case: {e}"}

        result = {"status": "activated", "case_id": case_id, "case_dir": str(case_dir)}
        audit.log(tool="case_activate", params={"case_id": case_id}, result_summary=result)
        return result


def register_tools(server: FastMCP, audit: AuditWriter):
    register_case_lifecycle_tools(server, audit)

    @server.tool()
    def case_list() -> list:
        """List all cases with their status and examiner."""
        cases_root = settings.cases_root
        if not cases_root.is_dir():
            return []
        results = []
        for case_dir in sorted(cases_root.iterdir()):
            meta_file = case_dir / "CASE.yaml"
            if not meta_file.exists():
                continue
            try:
                meta = yaml.safe_load(meta_file.read_text()) or {}
            except Exception:
                meta = {}
            results.append({
                "case_id": case_dir.name,
                "name": meta.get("name", case_dir.name),
                "status": meta.get("status", "unknown"),
                "examiner": meta.get("examiner", ""),
                "created_at": meta.get("created_at", ""),
            })
        return results

    @server.tool()
    def case_status(case_id: str = "") -> dict:
        """Get detailed case status — finding counts, timeline, TODOs, evidence."""
        try:
            case_dir = manager.resolve_case_dir(case_id) if case_id else manager.require_active_case()
            status = manager.get_case_status(case_dir)
            caps = _detect_capabilities()
            status["platform_capabilities"] = caps
            status["investigation_guidance"] = _build_guidance(caps)
            return status
        except ValueError as e:
            return {"error": str(e)}

    @server.tool()
    def case_close(case_id: str = "") -> dict:
        """Close a case. No further findings can be staged."""
        try:
            case_dir = manager.resolve_case_dir(case_id) if case_id else manager.require_active_case()
        except ValueError as e:
            return {"error": str(e)}

        meta_file = case_dir / "CASE.yaml"
        try:
            meta = yaml.safe_load(meta_file.read_text()) or {}
            meta["status"] = "closed"
            meta["closed_at"] = datetime.now(UTC).isoformat()
            meta_file.write_text(yaml.dump(meta, default_flow_style=False))
        except OSError as e:
            return {"error": f"Failed to close case: {e}"}
        return {"status": "closed", "case_id": case_dir.name}

    @server.tool()
    def evidence_register(path: str, description: str = "", case_id: str = "") -> dict:
        """Register an evidence file — SHA-256 hash, chain of custody.

        Registers into the case's SQLite evidence registry (the single system
        of record shared with the Examiner Portal). Confirm with the examiner
        before registering. A pipeline run names its own case; an unnamed call
        registers into the active case.
        """
        try:
            case_dir = (manager.resolve_case_dir(case_id.strip()) if (case_id or "").strip()
                        else manager.require_active_case())
        except ValueError as e:
            return {"error": str(e)}

        from nexus.case import evidence_service

        try:
            result = evidence_service.register_evidence(
                case_dir, path, description, examiner=manager.examiner
            )
        except (ValueError, FileNotFoundError) as e:
            return {"error": str(e)}

        audit_id = audit.log(tool="evidence_register", params={"path": path, "description": description},
                             result_summary=result)
        if audit_id:
            result["audit_id"] = audit_id
        return result

    @server.tool()
    def evidence_list(case_id: str = "") -> list:
        """List all registered evidence with hashes and descriptions."""
        try:
            case_dir = manager.resolve_case_dir(case_id.strip()) if (case_id or "").strip() else manager.require_active_case()
            return manager.list_evidence(case_dir=case_dir)
        except Exception as e:
            return [{"error": str(e)}]

    @server.tool()
    def evidence_verify(case_id: str = "") -> dict:
        """Re-hash all evidence and compare against registry."""
        try:
            case_dir = manager.resolve_case_dir(case_id.strip()) if (case_id or "").strip() else manager.require_active_case()
            return manager.verify_evidence(case_dir=case_dir)
        except Exception as e:
            return {"error": str(e)}

    @server.tool()
    def get_case_actions(limit: int = 50, case_id: str = "") -> list:
        """Retrieve recent action records for the active or named case."""
        try:
            case_dir = manager.resolve_case_dir(case_id.strip()) if (case_id or "").strip() else manager.require_active_case()
        except ValueError:
            return []
        path = case_dir / "actions.jsonl"
        if not path.exists():
            return []
        actions = []
        try:
            with open(path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        actions.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        except OSError:
            pass
        return actions[-limit:]

    @server.tool()
    def record_action(description: str, tool: str = "", command: str = "",
                      analyst_override: str = "", case_id: str = "") -> dict:
        """Log a supplemental action note. Auto-committed, no approval needed."""
        try:
            case_dir = manager.resolve_case_dir(case_id.strip()) if (case_id or "").strip() else manager.require_active_case()
        except ValueError as e:
            return {"error": str(e)}

        exam = analyst_override.strip().lower() if analyst_override.strip() else resolve_examiner()
        now = datetime.now(UTC).isoformat()
        entry = {
            "ts": now,
            "description": description[:5000],
            "examiner": exam,
            "source": "mcp",
        }
        if tool:
            entry["tool"] = tool[:200]
        if command:
            entry["command"] = command[:2000]

        try:
            path = case_dir / "actions.jsonl"
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
                f.flush()
                os.fsync(f.fileno())
        except OSError as e:
            return {"status": "write_failed", "error": str(e)}

        audit.log(tool="record_action", params={"description": description[:200]},
                  result_summary={"status": "recorded"})
        return {"status": "recorded", "timestamp": now}

    @server.tool()
    def export_case(since: str = "", case_id: str = "") -> dict:
        """Export case data as a JSON bundle for collaboration."""
        try:
            case_dir = manager.resolve_case_dir(case_id.strip()) if (case_id or "").strip() else manager.require_active_case()
        except ValueError as e:
            return {"error": str(e)}

        from nexus.case_manager import CaseManager
        cm = CaseManager()
        bundle = {
            "case_id": case_dir.name,
            "exported_at": datetime.now(UTC).isoformat(),
            "findings": cm.get_findings(None, case_dir=case_dir),
            "timeline": cm.get_timeline(case_dir=case_dir),
            "iocs": cm.get_iocs(case_dir=case_dir),
        }
        audit.log(tool="export_case", params={"since": since},
                  result_summary={"findings": len(bundle["findings"])})
        return bundle

    @server.tool()
    def import_case(bundle_json: str, case_id: str = "") -> dict:
        """Import a case bundle (JSON string) into the named case.

        Every imported finding is staged again as a DRAFT through the validator any new
        finding passes (FD-001..FD-007), and every timeline event as a DRAFT event. Approval
        is never imported: only the examiner approves. The bundle used to be merged
        verbatim into the active case, so a record carrying ``status: APPROVED`` became an
        approved finding with no approval (third-eye R01, D139).
        """
        if not str(case_id or "").strip():
            return {"error": "case_id is required: name the case this bundle is imported into"}
        try:
            case_dir = manager.resolve_case_dir(case_id.strip())
        except ValueError as e:
            return {"error": str(e)}

        try:
            bundle = json.loads(bundle_json)
        except json.JSONDecodeError as e:
            return {"error": f"Invalid JSON bundle: {e}"}
        if not isinstance(bundle, dict):
            return {"error": "Invalid bundle: expected a JSON object"}

        from nexus.case_manager import CaseManager

        cm = CaseManager()
        # What the examiner's approval writes; an import never carries it in.
        approval_keys = {
            "id", "status", "approval_state", "approved_at", "approved_by", "rejected_at",
            "rejected_by", "rejection_reason", "verification", "seal", "content_hash",
            "examiner_notes", "examiner_modifications", "modified_at",
        }
        staged: list[str] = []
        rejected: list[dict] = []
        for item in bundle.get("findings", []) or []:
            if not isinstance(item, dict):
                continue
            draft = {k: v for k, v in item.items() if k not in approval_keys}
            # Where it came from, in the fields the stager keeps: the origin, and the id and
            # status it had in the bundle (an imported APPROVED is recorded, never applied).
            original = item.get("provenance") if isinstance(item.get("provenance"), dict) else {}
            draft["source"] = "import"
            draft["provenance"] = {
                **{k: v for k, v in original.items() if k in ("mode", "path", "run_id")},
                "origin": "import",
                "imported_id": item.get("id"),
                "imported_status": item.get("status"),
            }
            outcome = cm.record_finding(draft, audit=None, case_dir=case_dir)
            if outcome.get("status") == "STAGED" and outcome.get("finding_id"):
                staged.append(str(outcome["finding_id"]))
            else:
                rejected.append({
                    "id": item.get("id"),
                    "errors": outcome.get("errors") or [str(outcome.get("error") or outcome)],
                })
        events: list[str] = []
        for item in bundle.get("timeline", []) or []:
            if not isinstance(item, dict):
                continue
            event = {k: v for k, v in item.items() if k not in approval_keys}
            outcome = cm.record_timeline_event(event, case_dir=case_dir)
            if outcome.get("event_id"):
                events.append(str(outcome["event_id"]))

        result = {
            "status": "imported",
            "case_id": case_dir.name,
            "findings_imported": len(staged),
            "findings_staged_as_draft": staged,
            "findings_rejected": rejected,
            "timeline_imported": len(events),
            "note": "Imported records are DRAFT. Only the examiner approves (nexus approve).",
        }
        audit.log(tool="import_case", params={}, result_summary=result)
        return result

    @server.tool()
    def backup_case(destination: str, purpose: str = "", case_id: str = "") -> dict:
        """Back up case data to a destination directory.

        Creates a timestamped backup of metadata, findings, timeline,
        approvals, and reports. Does NOT include evidence files.
        """
        try:
            case_dir = manager.resolve_case_dir(case_id.strip()) if (case_id or "").strip() else manager.require_active_case()
        except ValueError as e:
            return {"error": str(e)}

        dest = Path(destination)
        if not dest.is_dir():
            try:
                dest.mkdir(parents=True)
            except OSError as e:
                return {"error": f"Cannot create backup destination: {e}"}

        ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
        backup_name = f"{case_dir.name}-{ts}"
        backup_dir = dest / backup_name
        try:
            backup_dir.mkdir()
        except OSError as e:
            return {"error": f"Cannot create backup directory: {e}"}

        import shutil
        for fname in ("CASE.yaml", "findings.json", "timeline.json",
                      "evidence.json", "iocs.json", "todos.json",
                      "approvals.jsonl", "actions.jsonl"):
            src = case_dir / fname
            if src.exists():
                shutil.copy2(src, backup_dir / fname)
        reports_src = case_dir / "reports"
        if reports_src.is_dir():
            shutil.copytree(reports_src, backup_dir / "reports")
        audit_src = case_dir / "audit"
        if audit_src.is_dir():
            shutil.copytree(audit_src, backup_dir / "audit")

        result = {
            "status": "backed_up",
            "backup_path": str(backup_dir),
            "case_id": case_dir.name,
        }
        audit.log(tool="backup_case", params={"destination": destination, "purpose": purpose},
                  result_summary=result)
        return result

    @server.tool()
    def query_case_hits(
        needles: str = "",
        persist: bool = False,
        limit: int = 40,
        case_id: str = "",
    ) -> dict:
        """Search THIS CASE's processed outputs (N4). Never invent rows.

        Needles are comma-separated terms (sdelete, .pst, USBSTOR). The search
        runs on parsed CSVs / the per-case index, not raw Evidence-files.
        Empty hits means INSUFFICIENT — do not fabricate findings from RAG.
        persist=true saves needles on intake for the next interpret pass.
        """
        from nexus.config import settings
        from nexus.langgraph.query_pack import _parse_needles, run_ad_hoc_query

        cid = (case_id or "").strip()
        if cid:
            case_dir = settings.cases_root / cid
        else:
            try:
                case_dir = manager.require_active_case()
            except ValueError as e:
                return {"error": str(e)}
        if not case_dir.is_dir():
            return {"error": f"Case directory missing: {case_dir}"}
        extras = _parse_needles(needles)
        result = run_ad_hoc_query(
            case_dir,
            extra_needles=extras,
            persist=persist and bool(extras),
            limit=limit,
        )
        result["case_id"] = case_dir.name
        if result.get("empty"):
            result["note"] = (
                "No rows matched. Return INSUFFICIENT. Do not invent hosts, "
                "times, or malware from RAG or playbook prose."
            )
        audit.log(
            tool="query_case_hits",
            params={"needles": needles, "persist": persist, "case_id": case_dir.name},
            result_summary={"count": result.get("count"), "empty": result.get("empty")},
        )
        return result
