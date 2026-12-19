"""Citation + timestamp integrity at submission — WIRING-PLAN 10.4 (hardens FD-001).

Three checks, applied where a DRAFT is written so they cannot be bypassed:

**1. Citation existence (hard reject).** Every ``audit_id`` a finding cites must
exist in *this case's* audit log. FD-001 only demands at least one real
reference, so today a finding can cite three genuine calls plus two invented
ones and still stage as PARTIAL. This module closes that: unknown references are
rejected at submission, not downgraded. *Existent but unrelated* references stay
a downgrade (that is the EH-9 linkage rule, deliberately not a rejection).

**2. Timestamp validity (nullify + flag, never reject).** ``event_timestamp`` and
evidence-row timestamps are checked for ISO-8601 validity and for values that
parse but cannot be real — epoch zero, pre-1990, far future, placeholder text.
Suspicious values are **nullified and flagged** rather than rejected, because a
bad timestamp is a data-quality problem, not an attempt to fabricate provenance.
Rejecting there would teach callers to drop the whole finding instead of the
field.

**3. Seal verification (flag).** A staged finding carries a content digest
(:func:`seal_digest`). :func:`verify_seal` recomputes it; a mismatch means the
entry changed after staging. That is surfaced, never silently repaired — a
tamper signal must reach a human.

Kept separate from :mod:`nexus.discipline` on purpose: the FD rules describe what
a finding must *contain*; this module verifies the references and values it
contains are real.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any

SEAL_ALGO = "sha256"

#: Keys excluded from the seal — they legitimately change after staging
#: (approval fields, bookkeeping, the seal itself).
SEAL_EXCLUDE_KEYS = frozenset(
    {
        "content_hash",
        "seal",
        "status",
        "approved_by",
        "approved_at",
        "rejected_by",
        "rejected_at",
        "rejection_reason",
        "hmac_signature",
        "hmac_salt",
        "modified_at",
        "notes",
        # WO-2: approval-time annotations - written with the approval, after
        # staging, so they must not invalidate the submission seal.
        "l1_verdict_at_approval",
        "override_reason",
        # WO-23: recorded at approval (verified/absent), same class.
        "seal_state",
    }
)

_ISO_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}"
    r"([T ]\d{2}:\d{2}(:\d{2}(\.\d{1,9})?)?"
    r"(Z|[+-]\d{2}:?\d{2})?)?$"
)
_PLACEHOLDERS = {
    "",
    "-",
    "n/a",
    "na",
    "none",
    "null",
    "unknown",
    "tbd",
    "0",
    "epoch",
    "not available",
}
#: Windows FILETIME epoch (1601-01-01) as a Unix timestamp — a common parser bug.
_FILETIME_EPOCH = -11644473600
_MIN_YEAR = 1990
_MAX_FUTURE_DAYS = 366


def seal_digest(entry: dict[str, Any]) -> str:
    """Content digest of a staged finding (stable across key ordering)."""
    hashable = {k: v for k, v in entry.items() if k not in SEAL_EXCLUDE_KEYS}
    canonical = json.dumps(hashable, sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


def verify_seal(entry: dict[str, Any]) -> tuple[bool, str]:
    """Recompute the seal. Returns ``(ok, reason)``; never raises."""
    stored = str((entry.get("seal") or {}).get("digest") or entry.get("content_hash") or "")
    if not stored:
        return False, "no seal recorded"
    try:
        actual = seal_digest(entry)
    except Exception as exc:  # noqa: BLE001
        return False, f"seal recompute failed: {exc}"
    if actual != stored:
        return False, "content changed after staging (seal mismatch)"
    return True, "seal intact"


def _parse_iso(raw: str) -> datetime | None:
    text = raw.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


def validate_timestamp(raw: Any, *, now: datetime | None = None) -> tuple[str, str]:
    """Return ``(value, flag)``. ``value`` is "" when the input must not be used.

    ``flag`` is "" when the value is fine, otherwise a short machine reason.
    """
    if raw is None:
        return "", ""
    text = str(raw).strip()
    if text.lower() in _PLACEHOLDERS:
        return "", "placeholder"
    if not _ISO_RE.match(text):
        return "", "not_iso8601"
    parsed = _parse_iso(text)
    if parsed is None:
        return "", "unparseable"
    epoch = parsed.timestamp()
    if abs(epoch - _FILETIME_EPOCH) < 1:
        return "", "filetime_epoch"
    if epoch <= 0:
        return "", "nonpositive_epoch"
    if parsed.year < _MIN_YEAR:
        return "", "pre_1990"
    reference = now or datetime.now(UTC)
    if (parsed - reference).days > _MAX_FUTURE_DAYS:
        return "", "future_dated"
    return text, ""


_TIMESTAMP_FIELD_NAMES = ("event_timestamp", "timestamp", "ts", "first_seen", "last_seen")

# Fields whose *name* marks them as a time. The fixed list above cannot keep up
# with the corpus: parsers also write start_time / end_time / entry_ts /
# date_added / last_used_at / mactime / mtime, and an implausible value in any
# of those used to escape validation entirely - which is the exact hole L1.5
# exists to close. Matching on the name means a new field is covered the day it
# is written rather than the day somebody remembers to add it here.
_TIMESTAMP_NAME_RE = re.compile(
    r"(?:^|_)(?:time|timestamp|ts|date|seen|datetime|mactime|mtime|added|at)$"
    r"|(?:^|_)(?:start|end|entry|last|first|modified|created|registered|saved)"
    r"_(?:time|timestamp|ts|date|seen|at)$",
    re.I,
)
# Not times, despite the shape.
_TIMESTAMP_NAME_EXEMPT = frozenset({
    "date_histogram", "sse_read_timeout", "due_date", "deadline",
    "candidate_findings", "draft_timeline_ids", "disk_timeline",
    "newest_extraction_mtime", "file_mtimes", "ad_credential_attacks",
    "date_detection",
})
# Cap on the nested list walk, so a finding carrying thousands of artifact rows
# cannot turn timestamp validation into a full extra pass over the case.
_MAX_NESTED_ROWS = 200


def _is_timestamp_field(key: str) -> bool:
    if key in _TIMESTAMP_FIELD_NAMES:
        return True
    if key in _TIMESTAMP_NAME_EXEMPT:
        return False
    return bool(_TIMESTAMP_NAME_RE.search(key))


def _iter_timestamp_fields(finding: dict[str, Any], _depth: int = 0) -> list[tuple[str, Any]]:
    """Every timestamp-bearing field on a finding: ``(field_path, raw)``.

    Top-level fields matched by name, then dict values and short lists of dicts
    walked one level (artifacts and evidence rows carry their own times). The
    list walk is capped at ``_MAX_NESTED_ROWS`` so a large finding cannot make
    this unbounded.
    """
    out: list[tuple[str, Any]] = []
    for key, value in finding.items():
        if not isinstance(key, str):
            continue
        if _is_timestamp_field(key):
            if value is None or isinstance(value, (str, int, float, datetime)):
                out.append((key, value))
        elif _depth == 0 and isinstance(value, dict):
            for sub, subval in _iter_timestamp_fields(value, _depth + 1):
                out.append((f"{key}.{sub}", subval))
        elif _depth == 0 and isinstance(value, list):
            for i, row in enumerate(value[:_MAX_NESTED_ROWS]):
                if isinstance(row, dict):
                    for sub, subval in _iter_timestamp_fields(row, _depth + 1):
                        out.append((f"{key}[{i}].{sub}", subval))
    return out


def sanitize_timestamps(finding: dict[str, Any], *, now: datetime | None = None) -> dict[str, Any]:
    """Nullify + flag every implausible timestamp on a finding (in place).

    Returns ``{"nullified": [{field, original, reason}], "kept": n}``. The caller
    records ``nullified`` as an auditable note on the staged entry.
    """
    nullified: list[dict[str, str]] = []
    kept = 0
    for field, raw in _iter_timestamp_fields(finding):
        value, flag = validate_timestamp(raw, now=now)
        if flag:
            container = finding
            if field.startswith("evidence["):
                idx = int(field.split("[", 1)[1].split("]", 1)[0])
                key = field.split(".", 1)[1]
                try:
                    container = finding["evidence"][idx]
                except (KeyError, IndexError, TypeError):
                    continue
                container[key] = ""
            else:
                container[field] = ""
            nullified.append({"field": field, "original": str(raw)[:64], "reason": flag})
        else:
            kept += 1
    return {"nullified": nullified, "kept": kept}


_BENIGN_CONCLUSION_RE = re.compile(
    r"(?i)\b(?:benign|false positive|known[- ]vendor|commercial or free product|"
    r"software[- ]installation session|named[- ]software installation|"
    r"known[- ]software installation|continuous software|"
    r"software provisioning|bulk software|ordinary (?:products?|software|installs?|activity)|"
    r"vendor[- ]signed products?|carry no attack|no attack technique|"
    r"none (?:named|identified|observed|seen)[^.;]{0,60}malicious|"
    r"no (?:evidence of |indication of )?(?:compromise|malicious activity|malicious package|"
    r"malicious form|attack(?: technique)?|intrusion)|"
    r"content is not present|is not present in (?:this|the) evidence|"
    r"not established in this evidence|do not prove|does not prove|"
    r"do not show attacker|no attacker tradecraft|"
    r"not malicious|not suspicious|not compromise|not supported by (?:the )?(?:rows|evidence)|"
    r"not (?:shown|proven|established) to be malicious|not a malicious|"
    r"no support for [^.;\n]{0,80}malicious|does not identify [^.;\n]{0,80}(?:malicious|incident-related)|"
    r"(?:partial|unconfirmed),? not confirmed|scope-limited null|rather than proof of absence|"
    r"matches? (?:a |the )?(?:named[- ]software|benign|normal|expected|standard))\b"
)
_NON_FINDING_KINDS = frozenset({"absence", "caveat", "scope", "coverage_gap"})
_SOFT_BENIGN_RE = re.compile(
    r"(?i)\b(?:legitimate|routine|expected|commercial|commodity|vendor|all rows are info|info level|"
    r"standard software|normal software|ordinary host|background installer|installer noise|"
    r"vendor[- ]attributed|named vendor installers?)\b"
)
_AFFIRMATIVE_SECURITY_RE = re.compile(
    r"(?i)\b(?:credential dump(?:ing)?|lsass|pass[- ]the[- ]hash|malware|ransomware|"
    r"exfiltration|command[- ]and[- ]control|c2|beacon|process injection|exploit|"
    r"privilege escalation|lateral movement|defense evasion|persistence|sdelete|"
    r"attacker|malicious execution|suspicious execution)\b"
)
#: Lower-confidence candidates whose own conclusion/alternative is an ordinary
#: installer/provisioning session or an explicit "cannot distinguish" result.
#: These are non-findings (GH-009's benign MSI controls produced three LOW
#: target.msi candidates whose own refutations said neither reading could be
#: excluded). Only applied without ATT&CK attribution.
_LOW_AMBIGUOUS_BENIGN_RE = re.compile(
    r"(?i)(?:\b(?:neither reading can be excluded|cannot be excluded|equally consistent with|"
    r"cannot be called malicious|benign alternative is strong|"
    r"nothing in (?:the )?[^.;\n]{0,80}distinguishes|"
    r"nothing in (?:the )?evidence distinguishes|cannot distinguish between|"
    r"expected fingerprint|workstation provisioning|scripted provisioning|"
    r"bulk software provisioning|package[- ]manager|installer/bootstrap|"
    r"installer/updater|installer[- ]bootstrap|bootstrap pattern|bootstrappers?|"
    r"normal bundled install|Windows Installer service's normal|normal context|"
    r"ordinary developer|ordinary consumer|ordinary (?:products?|software|installs?)|"
    r"vendor[- ]named|named vendor products|known vendor products|"
    r"mostly (?:named )?vendor[- ](?:attributed|named|installers?|products?)|"
    r"background installer noise|commodity installer|"
    r"successful[- ]install record|no attack technique)\b)"
)


def benign_claim_reason(item: dict[str, Any]) -> str:
    """Why a candidate/claim is an explicit benign/negative non-finding, or "".

    Gate-H benign controls (GH-009/GH-010) staged DRAFT findings whose own text
    concluded a routine software-installation session was benign. Prompts ask
    agents not to emit negative/benign findings, but only a structural gate
    keeps them out of DRAFTs. A positive finding with ATT&CK labels or a real
    severity that merely mentions a benign alternative is kept.
    """
    if not isinstance(item, dict):
        return ""
    if str(item.get("polarity") or "").strip().lower() == "deny":
        return "deny polarity (negative/non-finding claim)"
    kind = str(item.get("claim_kind") or "").strip().lower()
    if kind in _NON_FINDING_KINDS:
        return f"non-finding ({kind})"
    # Only conclusion fields establish what the candidate claims. The
    # benign_alternative/refutation fields deliberately weigh other scenarios
    # and are not themselves a benign conclusion. A phrase like "benign
    # alternative weighed: ..." in the interpretation is likewise a test, not
    # the verdict, so remove those clauses before matching.
    text = " ".join(
        str(item.get(key) or "")
        for key in ("title", "interpretation", "value", "summary")
    )
    if not text.strip():
        return ""
    text = re.sub(r"(?i)benign[- ]alternative\b[^.;\n]*[.;]?", " ", text)
    # "rather than a benign configuration change" / "not benign" are
    # positive assertions that reject the benign reading, not a benign
    # conclusion (GH-003's true-positive finding uses the first phrasing).
    text = re.sub(r"(?i)\brather than\b[^.;\n]*\bbenign\b[^.;\n]*[.;]?", " ", text)
    text = re.sub(r"(?i)\b(?:not|never|unlikely(?: to be)?|cannot be|can't be)\s+(?:a\s+)?benign\b",
                  " ", text)
    severity = str(item.get("severity") or "").strip().upper()
    # A severe or affirmative security conclusion is not made into a non-finding
    # by a benign alternative, inventory phrase, or subordinate caveat. Explicit
    # deny/non-finding kinds above still apply.
    if severity in ("HIGH", "CRITICAL"):
        return ""
    if (
        severity == "MEDIUM"
        and _AFFIRMATIVE_SECURITY_RE.search(str(item.get("title") or ""))
        and not _BENIGN_CONCLUSION_RE.search(str(item.get("title") or ""))
    ):
        return ""
    has_attack = any(
        item.get(key)
        for key in ("attack_ids", "mitre_ids", "mitre_techniques", "techniques", "technique_ids")
    )
    if _BENIGN_CONCLUSION_RE.search(text):
        return "explicit benign/non-compromise conclusion"
    if severity == "INFO" and _SOFT_BENIGN_RE.search(text) and not has_attack:
        return "INFO-level benign/routine conclusion with no ATT&CK technique"
    decision_text = " ".join([
        text,
        str(item.get("benign_alternative") or ""),
        str(item.get("refutation") or ""),
    ])
    if severity in ("", "INFO", "LOW") and _LOW_AMBIGUOUS_BENIGN_RE.search(decision_text):
        # A LOW/INFO candidate that itself says the evidence cannot distinguish
        # benign from malicious is a non-finding even if synthesis attached
        # ATT&CK ids. MEDIUM requires no ATT&CK attribution to avoid dropping
        # a positively-worded medium claim that merely weighs an alternative.
        return "low/INFO ambiguous benign or installer-bootstrap conclusion"
    if not has_attack and severity == "MEDIUM" and _LOW_AMBIGUOUS_BENIGN_RE.search(decision_text):
        return "medium ambiguous benign or installer-bootstrap conclusion without ATT&CK attribution"
    return ""


def _audit_suffix_index(known_ids: set[str]) -> dict[str, set[str]]:
    """Map canonical audit-id suffixes (seq, date-seq) to the full IDs in this case.

    Models sometimes cite only the trailing part of a long canonical id
    (`"015"` or `"20261217-015"`) after prompt packing shortened the marker.
    Resolve only an unambiguous suffix to a real known ID; never invent one.
    """
    index: dict[str, set[str]] = {}
    for full in known_ids:
        parts = str(full).rsplit("-", 2)
        if len(parts) == 3:
            date_seq = f"{parts[1]}-{parts[2]}"
            seq = parts[2]
        else:
            seq = str(full).rsplit("-", 1)[-1]
            date_seq = seq
        for key in (seq, date_seq):
            if key:
                index.setdefault(key, set()).add(str(full))
        if seq.isdigit():
            index.setdefault(seq.zfill(3), set()).add(str(full))
    return index


def resolve_audit_ids(cited: Any, known_ids: set[str]) -> tuple[list[str], list[tuple[str, str]]]:
    """Canonicalize unique suffix-only audit IDs; return (ids, [(old, new)])."""
    index = _audit_suffix_index(known_ids)
    out: list[str] = []
    resolved: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw in cited or []:
        if raw is None:
            continue
        original = str(raw).strip()
        if not original:
            continue
        canonical = original if original in known_ids else ""
        if not canonical:
            candidates = set(index.get(original) or ())
            if not candidates and original.isdigit():
                candidates = set(index.get(original.zfill(3)) or ())
            if len(candidates) == 1:
                canonical = next(iter(candidates))
                resolved.append((original, canonical))
        if not canonical:
            canonical = original
        if canonical not in seen:
            seen.add(canonical)
            out.append(canonical)
    return out, resolved


def canonicalize_finding_audit_ids(
    finding: dict[str, Any], known_ids: set[str]
) -> list[tuple[str, str]]:
    """Canonicalize `audit_ids` and `artifacts[].audit_id` in place.

    Returns the [(old, new)] suffix resolutions applied (empty when all IDs were
    already canonical or unknown).
    """
    if not isinstance(finding, dict):
        return []
    resolutions: list[tuple[str, str]] = []
    raw_ids = finding.get("audit_ids")
    if isinstance(raw_ids, list):
        canonical, res = resolve_audit_ids(raw_ids, known_ids)
        finding["audit_ids"] = canonical
        resolutions.extend(res)
    arts = finding.get("artifacts")
    if isinstance(arts, list):
        for art in arts:
            if not isinstance(art, dict) or not art.get("audit_id"):
                continue
            canonical, res = resolve_audit_ids([art.get("audit_id")], known_ids)
            if canonical:
                art["audit_id"] = canonical[0]
            resolutions.extend(res)
    return list(dict.fromkeys(resolutions))


def verify_citations(finding: dict[str, Any], known_ids: set[str]) -> dict[str, Any]:
    """Split cited audit ids into verified / unknown / malformed.

    ``known_ids`` must come from this case's audit log. An id that is not in the
    store is *unknown* — the finding is claiming a tool call that never happened.
    """
    cited: list[str] = []
    for aid in finding.get("audit_ids") or []:
        if aid:
            cited.append(str(aid).strip())
    for art in finding.get("artifacts") or []:
        if isinstance(art, dict) and art.get("audit_id"):
            cited.append(str(art["audit_id"]).strip())
    seen: set[str] = set()
    unique = [a for a in cited if not (a in seen or seen.add(a))]

    unknown = sorted(a for a in unique if a not in known_ids)
    return {
        "cited": unique,
        "verified": sorted(a for a in unique if a in known_ids),
        "unknown": unknown,
        "count": len(unique),
    }


def load_known_audit_ids(case_dir) -> set[str]:
    """Every ``audit_id`` present in the case's audit logs (JSONL)."""
    from pathlib import Path

    case = Path(case_dir)
    audit_dir = case / "audit"
    ids: set[str] = set()
    if not audit_dir.is_dir():
        return ids
    for jsonl in audit_dir.glob("*.jsonl"):
        try:
            with jsonl.open(encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    aid = entry.get("audit_id")
                    if aid:
                        ids.add(str(aid))
        except OSError:
            continue
    return ids


#: Audit tools that record a command execution: the call a tool-lane ledger row's audit id names.
_EXECUTION_TOOL_PREFIXES = ("run_", "remote_")


def _ledger_audit_ids(case) -> set[str]:
    ids: set[str] = set()
    for pattern in ("extractions/_tool_lane_ledger.json", "runs/*/extractions/_tool_lane_ledger.json",
                    "runs/*/ledger/_tool_lane_ledger.json"):
        for path in case.glob(pattern):
            try:
                rows = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            for row in rows if isinstance(rows, list) else []:
                if isinstance(row, dict) and row.get("audit_id"):
                    ids.add(str(row["audit_id"]))
    return ids


def ambiguous_audit_ids(case_dir, cited: list[str]) -> dict[str, list[str]]:
    """Cited ids this case's records give to more than one call, with the calls each one names.

    Two writers once numbered ids each on their own (D155, D178): one id names an ``es_search`` and
    a ``record_finding`` in the case log, or a tool-lane run in a ledger and an ``ingest_auto`` in
    the log. Such a citation identifies no single call, and the rows staging reads for it may be the
    other call's. A ledger id agrees with a log entry only when that entry is a command execution.
    """
    from pathlib import Path

    wanted = {str(a) for a in cited if a}
    if not wanted or case_dir is None:
        return {}
    case = Path(case_dir)
    if not (case / "audit").is_dir():
        return {}
    tools: dict[str, set[str]] = {}
    for jsonl in (case / "audit").glob("*.jsonl"):
        try:
            with jsonl.open(encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if not any(a in line for a in wanted):
                        continue
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    aid = str(entry.get("audit_id") or "")
                    if aid in wanted:
                        tools.setdefault(aid, set()).add(str(entry.get("tool") or "?"))
        except OSError:
            continue
    ledger = _ledger_audit_ids(case)
    out: dict[str, list[str]] = {}
    for aid, names in tools.items():
        if aid in ledger and any(not n.startswith(_EXECUTION_TOOL_PREFIXES) for n in names):
            out[aid] = ["a tool-lane run (ledger)", *sorted(names)]
        elif len(names) > 1:
            out[aid] = sorted(names)
    return out


def empty_citations(case_dir, cited: list[str]) -> list[str]:
    """Cited ids whose calls returned no rows: a search recorded with ``total`` 0 or an error.

    A call that records no count (a tool run, a lead) is not empty: it is grounded otherwise.
    """
    from pathlib import Path

    wanted = {str(a) for a in cited if a}
    if not wanted or case_dir is None or not (Path(case_dir) / "audit").is_dir():
        return []
    empty: set[str] = set()
    grounded: set[str] = set()
    for jsonl in (Path(case_dir) / "audit").glob("*.jsonl"):
        try:
            with jsonl.open(encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if not any(a in line for a in wanted):
                        continue
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    aid = str(entry.get("audit_id") or "")
                    if aid not in wanted:
                        continue
                    summary = entry.get("result_summary") or {}
                    if not isinstance(summary, dict) or summary.get("evidence_rows"):
                        grounded.add(aid)
                    elif summary.get("error") or summary.get("degraded") or (
                            "total" in summary and not summary.get("total")):
                        empty.add(aid)
                    else:
                        grounded.add(aid)
        except OSError:
            continue
    return sorted(empty - grounded)


_NARRATIVE_FIELDS = ("title", "description", "interpretation", "rationale",
                     "claim", "impact", "observation")


def _evidence_blob(finding: dict[str, Any]) -> str:
    """Everything the finding's own rows actually say, as one searchable blob."""
    parts: list[str] = []
    for row in finding.get("evidence") or ():
        if not isinstance(row, dict):
            continue
        for key in ("detail", "source", "artifact", "loc"):
            parts.append(str(row.get(key) or ""))
        fields = row.get("fields")
        if isinstance(fields, dict):
            parts.extend(str(v) for v in fields.values())
    for key in ("sources", "families", "family"):
        v = finding.get(key)
        if isinstance(v, list):
            parts.extend(str(x) for x in v)
        elif v:
            parts.append(str(v))
    return " ".join(parts).lower()


def sanitize_entity_mentions(
    finding: dict[str, Any],
    *,
    case_dir=None,
    resolver=None,
) -> dict[str, Any]:
    """Flag every entity a finding names that its own rows do not.

    The asymmetry with Modes 2 and 3 is structural, not a prompt problem. Both
    agent runtimes put every candidate through ``accept_claim`` (FD-001..007)
    and a verifier node before anything is staged. Mode 1 goes needle -> scribe
    -> DRAFT with nothing in between, so an LLM-written interpretation can name a
    process the rows never mention. On the first real case one finding's
    interpretation named ``msmpeng.exe`` while all eleven of its evidence rows
    were ``PwSh Engine Started`` - PowerShell only.

    The remedy follows the rule 10.4 already sets for timestamps: **flag, never
    reject and never rewrite.** A mention that does not resolve might be a
    negative one ("this is not msmpeng.exe"), and rejecting a correct finding
    over a phrase would be worse than flagging it. WO-R2F item 7 (D47) closed
    the earlier version of this function: it used to *replace* the mention
    inside ``title`` / ``observation`` / ``interpretation`` in place
    (``integrity.py:366-374``), which rewrote the model's own words, and the
    replacement markers then nested when one pass replaced a substring of an
    earlier pass's marker. Both are gone. The finding's text is left exactly as
    staged, every unsupported entity is reported in ``unsupported`` with the
    field it came from, and ``enforce_submission_integrity`` writes them into
    the finding's ``integrity_notes`` for the examiner to judge.

    ``resolver`` is the optional live-index hook. Without it this returns
    ``unknown`` rather than guessing - a check with no input is not a pass.
    """
    rows_blob = _evidence_blob(finding)
    if not rows_blob.strip():
        return {"checked": False, "reason": "finding carries no evidence rows",
                "unsupported": [], "notes": []}

    from nexus.analysis.cross_mode import _entities, _entity_in_blob

    found: list[dict[str, Any]] = []
    for field in _NARRATIVE_FIELDS:
        value = finding.get(field)
        if not isinstance(value, str) or not value.strip():
            continue
        for etype, entity in _entities(value):
            if _entity_in_blob(entity, rows_blob):
                continue
            if resolver is not None and resolver(entity):
                continue
            found.append({"field": field, "entity_type": etype,
                          "entity": entity, "value": value})

    if not found:
        return {"checked": True, "reason": "", "unsupported": [], "notes": []}

    # WO-R2F item 7 (D47): record, never rewrite. The finding's narrative fields
    # are the model's words and stay byte-identical; each unsupported mention
    # becomes one `integrity_notes` line naming the field, the entity and the
    # fact that the cited rows do not contain it.
    notes = [
        f"entity mention unsupported by the cited rows: {item['field']} named "
        f"{item['entity']} ({item['entity_type']})"
        for item in found
    ]

    return {
        "checked": True,
        "reason": "",
        "unsupported": found,
        "notes": notes,
    }


def enforce_submission_integrity(
    finding: dict[str, Any],
    case_dir,
    *,
    known_ids: set[str] | None = None,
    now: datetime | None = None,
    resolver=None,
) -> dict[str, Any]:
    """Apply all three checks to a finding about to be staged.

    Returns ``{"ok": bool, "errors": [...], "warnings": [...],
    "citations": {...}, "timestamps": {...}}``. ``ok`` is False only for unknown
    citations — a bad timestamp is a warning with the value already nullified.
    """
    ids = load_known_audit_ids(case_dir) if known_ids is None else known_ids
    # Models occasionally emit only the trailing sequence of a canonical id
    # (`"015"`, `"20261217-015"`). Resolve a uniquely matching suffix before the
    # citation check; unknown/ambiguous ids still fail integrity unchanged.
    resolved_suffixes = canonicalize_finding_audit_ids(finding, ids)
    citations = verify_citations(finding, ids)
    timestamps = sanitize_timestamps(finding, now=now)
    entities = sanitize_entity_mentions(finding, case_dir=case_dir, resolver=resolver)

    errors: list[str] = []
    warnings: list[str] = [
        f"citation suffix resolved: {old!r} -> {new!r}" for old, new in resolved_suffixes
    ]

    if not citations["cited"]:
        errors.append("FD-001: no audit_id reference — a finding must cite a real tool call")
    elif citations["unknown"]:
        listed = ", ".join(citations["unknown"][:10])
        more = f" (+{len(citations['unknown']) - 10} more)" if len(citations["unknown"]) > 10 else ""
        errors.append(
            f"citation integrity: {len(citations['unknown'])} cited audit_id(s) do not exist in this "
            f"case's audit log: {listed}{more}. A finding may not reference a tool call that "
            f"never happened (WP 10.4)."
        )
    else:
        ambiguous = ambiguous_audit_ids(case_dir, citations["verified"])
        citations["ambiguous"] = sorted(ambiguous)
        if ambiguous:
            listed = "; ".join(f"{aid} ({', '.join(calls)})" for aid, calls in sorted(ambiguous.items())[:5])
            errors.append(
                f"citation integrity: {len(ambiguous)} cited audit_id(s) name more than one call in "
                f"this case's records: {listed}. A citation must identify one call; cite the query "
                f"that returned the rows (D155, D178)."
            )
        else:
            # A finding stands on rows. One whose every citation found nothing was staged on
            # 2026-10-14 (F-gate-bot-024: two refused queries, total 0), with the model's own
            # wording as its only evidence.
            empty = empty_citations(case_dir, citations["verified"])
            citations["empty"] = empty
            if citations["verified"] and len(empty) == len(citations["verified"]):
                errors.append(
                    "FD-001: every cited call returned no rows (" + ", ".join(empty[:5])
                    + "). A finding must cite the call that returned what it describes."
                )

    for item in timestamps["nullified"]:
        warnings.append(
            f"timestamp nullified: {item['field']}={item['original']!r} "
            f"({item['reason']}) - implausible value cleared, not used as evidence"
        )

    # WO-R2F item 7 (D47): the finding's narrative is never rewritten, so the
    # unsupported mentions live here as `integrity_notes` the examiner reads
    # next to the untouched text. A negative mention ("this is not X") is
    # legitimate, which is why these are notes rather than rejections.
    for note in entities.get("notes") or ():
        warnings.append(note + " - the mention was flagged rather than the "
                            "finding being rejected; the examiner decides.")

    return {
        "ok": not errors,
        "errors": errors,
        "warnings": warnings,
        "citations": citations,
        "timestamps": timestamps,
        "entities": entities,
        "integrity_notes": [
            *(entities.get("notes") or ()),
        ],
    }
