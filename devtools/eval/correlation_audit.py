#!/usr/bin/env python3
"""Read-only correlation telemetry for finished Mode 2 and Mode 3 runs.

The inspector resolves every cited audit id back to the artifact families of
the rows that call actually returned. It never executes a tool, changes a run,
or treats a model's family label as evidence.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))


def _load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _load_required_run(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"required run record not found: {path}")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"required run record is unreadable: {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"required run record is not a JSON object: {path}")
    return value


def load_audit(case_dir: Path) -> dict[str, dict[str, Any]]:
    """``{audit_id: {"families": [...], "tool": ..., "params": ...}}``."""
    out: dict[str, dict[str, Any]] = {}
    for path in sorted((case_dir / "audit").glob("*.jsonl")):
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            aid = str(row.get("audit_id") or "")
            if not aid:
                continue
            summary = row.get("result_summary") if isinstance(row.get("result_summary"), dict) else {}
            rows = summary.get("evidence_rows") or summary.get("hits") or []
            families: set[str] = set()
            for item in rows if isinstance(rows, list) else []:
                if not isinstance(item, dict):
                    continue
                source = str(item.get("source") or "").strip()
                family = str(item.get("family") or "").strip()
                if not family and source:
                    family = source.split("/", 1)[0]
                if family:
                    families.add(family)
            out[aid] = {
                "families": sorted(families),
                "tool": str(row.get("tool") or ""),
                "params": row.get("params") if isinstance(row.get("params"), dict) else {},
            }
    return out


def _ids(item: dict[str, Any]) -> list[str]:
    values = item.get("audit_ids") or item.get("input_call_ids") or []
    if not isinstance(values, list):
        values = [values]
    if item.get("audit_id"):
        values = [*values, item["audit_id"]]
    return [str(value) for value in values if str(value or "").strip()]


def _families(audit: dict[str, dict[str, Any]], ids: list[str]) -> list[str]:
    return sorted({family for aid in ids for family in (audit.get(aid) or {}).get("families") or []})


def _cross_family(audit: dict[str, dict[str, Any]], ids: list[str]) -> tuple[list[str], list[str]]:
    """Families and distinct grounded audit ids for independent corroboration."""
    grounded: list[str] = []
    for aid in dict.fromkeys(str(value) for value in ids if str(value or "").strip()):
        if (audit.get(aid) or {}).get("families"):
            grounded.append(aid)
    for index, first in enumerate(grounded):
        for second in grounded[index + 1:]:
            left = set((audit.get(first) or {}).get("families") or [])
            right = set((audit.get(second) or {}).get("families") or [])
            if left - right and right - left:
                return sorted(left | right), [first, second]
    return [], []


def _result_families(audit: dict[str, dict[str, Any]], result: dict[str, Any]) -> tuple[set[str], list[str]]:
    """Families actually returned by a work order, never its declared target."""
    call_ids = [
        str(call.get("audit_id") or "") for call in result.get("tool_calls") or []
        if isinstance(call, dict)
    ]
    families = set(_families(audit, call_ids))
    families.update(
        str(hit.get("family") or "") for hit in result.get("hits") or []
        if isinstance(hit, dict) and str(hit.get("family") or "").strip()
    )
    return families, call_ids


def inspect_mode2(case_dir: Path, run_id: str, audit: dict[str, dict[str, Any]]) -> dict[str, Any]:
    record_path = case_dir / "analysis" / "mode2_runs" / f"{run_id}.json"
    record = _load_required_run(record_path)
    orders = [o for o in record.get("orders") or [] if isinstance(o, dict)]
    results = {str(r.get("order_id") or ""): r for r in record.get("results") or [] if isinstance(r, dict)}
    initial = int(record.get("max_orders") or 0)
    chains: list[dict[str, Any]] = []
    for index, order in enumerate(orders):
        source_ids = [str(value) for value in order.get("source_orders") or []]
        followup = bool(source_ids or order.get("pivot_entities") or index >= initial)
        if not followup:
            continue
        result = results.get(str(order.get("order_id") or ""), {})
        source_families: set[str] = set()
        source_call_ids: list[str] = []
        for source in source_ids:
            source_result = results.get(source) or {}
            families, call_ids = _result_families(audit, source_result)
            source_families.update(families)
            source_call_ids.extend(call_ids)
        queried, call_ids = _result_families(audit, result)
        target = str(order.get("family") or "").strip()
        pivots = [str(value) for value in order.get("pivot_entities") or []]
        all_call_ids = list(dict.fromkeys([*source_call_ids, *call_ids]))
        grounded_ids = [aid for aid in all_call_ids if (audit.get(aid) or {}).get("families")]
        distinct_call_ids = list(dict.fromkeys(grounded_ids))
        chains.append({
            "order_id": str(order.get("order_id") or ""),
            "source_orders": source_ids,
            "source_families": sorted(source_families),
            "pivot_entities": pivots,
            "target_family": target,
            "queried_families": sorted(queried),
            "different_family": bool(source_families and (set(queried) - source_families)),
            "distinct_audit_ids": len(distinct_call_ids),
            "new_rows": len(result.get("hits") or []),
            "audit_ids": sorted(set(all_call_ids)),
        })
    return {"run_id": run_id, "chains": chains}


def inspect_mode3(case_dir: Path, run_id: str, audit: dict[str, dict[str, Any]]) -> dict[str, Any]:
    record = _load_required_run(case_dir / "analysis" / "mode3_runs" / f"{run_id}.json")
    claims: list[dict[str, Any]] = []
    for entry in record.get("board") or []:
        if not isinstance(entry, dict) or str(entry.get("role") or "") not in {"correlation", "pattern"}:
            continue
        for claim in entry.get("claims") or []:
            if not isinstance(claim, dict):
                continue
            ids = _ids(claim)
            families, grounded_ids = _cross_family(audit, ids)
            if len(families) >= 2 and len(grounded_ids) >= 2:
                claims.append({
                    "agent_id": str(entry.get("agent_id") or ""),
                    "subject": str(claim.get("subject") or claim.get("entity_value") or claim.get("title") or ""),
                    "claim_kind": str(claim.get("claim_kind") or ""),
                    "families": families,
                    "audit_ids": grounded_ids,
                })
    findings: list[dict[str, Any]] = []
    findings_path = case_dir / "findings.json"
    if findings_path.is_file():
        try:
            rows = json.loads(findings_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            rows = []
        for finding in rows if isinstance(rows, list) else []:
            if not isinstance(finding, dict) or str(finding.get("run_id") or "") != run_id:
                continue
            ids = _ids(finding)
            families, grounded_ids = _cross_family(audit, ids)
            if len(families) >= 2 and len(grounded_ids) >= 2:
                findings.append({
                    "finding_id": str(finding.get("id") or ""),
                    "title": str(finding.get("title") or ""),
                    "families": families,
                    "audit_ids": grounded_ids,
                })
    return {"run_id": run_id, "cross_family_claims": claims, "cross_family_findings": findings}


def format_report(report: dict[str, Any]) -> str:
    lines = ["=== Mode 2 Multi-Hop Chains ==="]
    chains = report.get("mode2", {}).get("chains") or []
    if not chains:
        lines.append("(none)")
    for chain in chains:
        lines.append(
            f"{chain['order_id']}: {'|'.join(chain['source_families']) or '(none)'} "
            f"-> {'|'.join(chain['pivot_entities']) or '(no pivot)'} "
            f"-> {'|'.join(chain['queried_families']) or '(no queried family)'} "
            f"different_family={chain['different_family']} distinct_audit_ids={chain['distinct_audit_ids']} "
            f"new_rows={chain['new_rows']} "
            f"source_orders={chain['source_orders']} audit_ids={chain['audit_ids']}"
        )
    lines.extend(["", "=== Mode 3 Cross-Family Corroboration ==="])
    mode3 = report.get("mode3", {})
    claims = mode3.get("cross_family_claims") or []
    findings = mode3.get("cross_family_findings") or []
    lines.append(f"correlation/pattern claims with >=2 distinct families: {len(claims)}")
    for claim in claims:
        lines.append(
            f"CLAIM {claim['agent_id']} {claim['subject']} [{claim['claim_kind']}] "
            f"families={claim['families']} audit_ids={claim['audit_ids']}"
        )
    lines.append(f"staged findings with >=2 distinct families: {len(findings)}")
    for finding in findings:
        lines.append(
            f"FINDING {finding['finding_id']} {finding['title']} "
            f"families={finding['families']} audit_ids={finding['audit_ids']}"
        )
    return "\n".join(lines)


def build_report(case_dir: Path, mode2_run: str, mode3_run: str) -> dict[str, Any]:
    audit = load_audit(case_dir)
    return {
        "case": str(case_dir),
        "mode2": inspect_mode2(case_dir, mode2_run, audit),
        "mode3": inspect_mode3(case_dir, mode3_run, audit),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", type=Path, required=True)
    parser.add_argument("--mode2-run", required=True)
    parser.add_argument("--mode3-run", required=True)
    args = parser.parse_args(argv)
    try:
        report = build_report(args.case, args.mode2_run, args.mode3_run)
    except (OSError, ValueError) as exc:
        print(f"correlation audit failed: {exc}", file=sys.stderr)
        return 2
    print(format_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
