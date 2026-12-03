"""Case directory state management — findings, timeline, evidence, IOCs, TODOs.

All investigation data lives in flat JSON files within the case directory.
This module provides atomic read/write access with SHA-256 content hashing.
"""

import contextlib
import hashlib
import json
import logging
import os
import re
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from nexus.audit import resolve_examiner
from nexus.case.locks import lock_case_writes
from nexus.config import settings
from nexus.discipline import validate_finding
from nexus.utils import atomic

logger = logging.getLogger(__name__)

_AUDIT_ID_PATTERN = re.compile(r"^[a-z_]+-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?-[0-9]{8}-[0-9]{3,}\Z")

# IOC auto-extraction — domain candidates must end in a public-looking TLD;
# internal suffixes and pure file extensions are not indicators.
_IOC_DOMAIN_SKIP_TLDS = {
    "local", "localdomain", "internal", "lan", "home", "corp", "intra",
    "private", "test", "example", "invalid", "localhost",
}
_IOC_AMBIGUOUS_EXTS = {
    "zip", "mov", "rar", "7z", "gz", "tar", "exe", "dll", "sys", "ocx",
    "scr", "bat", "cmd", "ps1", "vbs", "jar", "dat", "evtx", "csv", "txt",
    "log", "ini", "lnk", "msi", "doc", "docx", "xls", "xlsx", "ppt",
    "pptx", "pdf", "png", "jpg", "jpeg", "gif", "bmp", "tmp", "bak", "js",
}
_IOC_KNOWN_TLDS = {
    "com", "net", "org", "io", "co", "biz", "info", "xyz", "top", "ru",
    "cn", "su", "cc", "me", "tv", "ws", "dev", "app", "cloud", "online",
    "site", "club", "live", "pro", "vip", "cam", "shop", "store", "icu",
    "buzz", "quest", "lol", "link", "click", "download", "email", "tech",
    "support", "win", "bid", "stream", "date", "men", "one", "space",
    "website", "today", "life", "world", "fyi", "run", "network", "systems",
    "solutions", "services", "group", "security", "update",
} | _IOC_AMBIGUOUS_EXTS
_HASH_EXCLUDE_KEYS = {
    "status", "approved_at", "approved_by", "rejected_at", "rejected_by",
    "rejection_reason", "examiner_notes", "examiner_modifications",
    "content_hash", "verification", "modified_at", "provenance",
    "provenance_detail", "provenance_chain", "provenance_grade",
    "provenance_warnings", "provenance_gaps", "timeline_event_id",
    # WP 10.4: the seal is derived from the entry, so it must not feed back
    # into the legacy content_hash.
    "seal",
}


def _atomic_write(path: Path, content: str) -> None:
    fd, tmp_path = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        atomic.replace(tmp_path, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise


def _compute_content_hash(item: dict) -> str:
    hashable = {k: v for k, v in item.items() if k not in _HASH_EXCLUDE_KEYS}
    canonical = json.dumps(hashable, sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _hash_evidence_path(path: Path) -> tuple[str, int, int]:
    """The evidence hash rule, shared with the registry (one rule; D-custody, 2026-10-10)."""
    from nexus.case.evidence_service import hash_evidence_path

    return hash_evidence_path(path)


def _evidence_row_identity(row) -> str:
    """What one evidence row is, for the duplicate rule (WO-1C item 4).

    A row cited by its location (``loc``, file:line) is one row, whatever wording describes it. A row
    without a location keeps the text rule: its normalised detail.
    """
    if not isinstance(row, dict):
        return " ".join(str(row).split()).lower()
    if row.get("loc"):
        return "loc:" + str(row["loc"]).strip().lower()
    return " ".join(str(row.get("detail") or row).split()).lower()


def _duplicate_key(finding: dict) -> tuple[str, str, tuple[str, ...]]:
    """The identity of a finding for duplicate detection (D70).

    A finding that names its entity is one finding per (entity, evidence lines):
    the same claim from two modes is one DRAFT even when each mode words its title
    differently. A finding with no entity keeps the title rule: the normalized
    title plus its evidence lines, so two such DRAFTs match only when both do.
    """
    from nexus.langgraph.subject import subject_key

    evidence = tuple(sorted(
        _evidence_row_identity(e)
        for e in (finding.get("evidence") or [])
        if e
    ))
    subject = subject_key(finding.get("entity"), finding.get("category"))
    if subject:
        return "entity", subject, evidence
    title = " ".join(str(finding.get("title") or "").split()).lower()
    return "title", title, evidence


def _find_duplicate_draft(findings: list[dict], finding: dict) -> dict | None:
    """An existing DRAFT with the same title and evidence, or None.

    Only DRAFTs are considered: an APPROVED finding is the examiner's decision,
    and a rejected one is a decision too — neither is a duplicate to link to.
    """
    key = _duplicate_key(finding)
    if key[0] == "title" and not key[1]:
        return None
    for existing in findings:
        if str(existing.get("status") or "").upper() != "DRAFT":
            continue
        if _duplicate_key(existing) == key:
            return existing
    return None


#: The examiner's decisions: a claim decided once is not staged again (D223).
_DECIDED = frozenset({"APPROVED", "REJECTED"})

_TITLE_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_TITLE_DOMAIN_RE = re.compile(r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:[a-z]{2,12}))\b", re.IGNORECASE)
_NON_TARGET_SUFFIXES = frozenset({
    "exe", "dll", "sys", "ps1", "bat", "cmd", "vbs", "js", "py", "sh",
    "csv", "json", "jsonl", "log", "evtx", "pcap", "pcapng", "lnk", "pf",
    "dat", "hve", "zip", "txt", "md", "yaml", "yml", "conf", "cf", "enc",
})
_PRIVATE_OR_RESOLVER_PREFIXES = ("127.", "10.", "192.168.", "0.", "255.")


def _title_targets(title: str) -> set[str]:
    """External IPv4s and domain targets named in a finding title."""
    targets: set[str] = set()
    for ip in _TITLE_IPV4_RE.findall(title or ""):
        parts = ip.split(".")
        if len(parts) != 4 or any(int(p) > 255 for p in parts):
            continue
        if ip.startswith(_PRIVATE_OR_RESOLVER_PREFIXES) or ip == "8.8.8.8" or ip == "1.1.1.1":
            continue
        if parts[0] == "172" and 16 <= int(parts[1]) <= 31:
            continue
        targets.add(ip)
    for dom in _TITLE_DOMAIN_RE.findall(title or ""):
        low = dom.lower()
        tld = low.rsplit(".", 1)[-1]
        if tld in _NON_TARGET_SUFFIXES or tld.isdigit():
            continue
        targets.add(low)
    return targets


_TITLE_STOPWORDS = frozenset({
    "the", "and", "for", "with", "from", "into", "that", "this", "are", "was",
    "has", "have", "via", "per", "not", "one", "two", "all", "over", "under",
    "email", "mail", "smtp", "inbound", "outbound", "host", "server", "address",
    "artifact", "artifacts", "suspicious", "detected", "found", "observed",
    "activity", "traffic", "connection", "connections", "tied", "associated",
    "relayed", "delivered", "delivery", "through", "using", "across", "only",
    "brand", "branding", "phishing", "lure", "scam", "impersonation",
    "spoof", "spoofs", "spoofed", "spoofing", "mismatched", "identity",
})


def _title_content_words(title: str) -> set[str]:
    """Distinctive content words (>= 3 chars) in a finding title."""
    return {
        w
        for w in re.findall(r"[a-z0-9]{3,}", (title or "").lower())
        if w not in _TITLE_STOPWORDS and not w.isdigit()
    }


def _same_claim(existing: dict, finding: dict) -> bool:
    """Whether an existing finding holds the claim being staged (D223).

    The same subject and category, and sufficient overlap in the cited rows. A re-run words a claim
    differently and cites a different subset of the same rows: the beacon was staged three times
    (034, 039, 046) because the duplicate rule asked for the exact same rows. The category keeps
    apart two claims about one file (its detection, its persistence). A subject that is only the
    host is the last resort and names no claim, so host-level claims also require the same normalized
    title and one evidence set contained in the other; distinct claims that cite one large call for
    context and their own rows besides remain separate (D194).
    """
    from nexus.langgraph.subject import subject_key

    entity = finding.get("entity") if isinstance(finding.get("entity"), dict) else {}
    existing_entity = (
        existing.get("entity") if isinstance(existing.get("entity"), dict) else {}
    )
    host_only = (
        str(entity.get("type") or "").lower() == "host"
        or str(existing_entity.get("type") or "").lower() == "host"
    )
    if host_only:
        title = " ".join(str(finding.get("title") or "").split()).lower()
        existing_title = " ".join(str(existing.get("title") or "").split()).lower()
        if (str(entity.get("type") or "").lower() != "host"
                or str(existing_entity.get("type") or "").lower() != "host"
                or not title or title != existing_title):
            return False
    else:
        t_new = _title_targets(str(finding.get("title") or ""))
        t_old = _title_targets(str(existing.get("title") or ""))
        if t_new and t_old and t_new.isdisjoint(t_old):
            return False
        cat = str(finding.get("category") or existing.get("category") or "").lower()
        if cat == "other" and (not t_new or not t_old):
            w_new = _title_content_words(str(finding.get("title") or ""))
            w_old = _title_content_words(str(existing.get("title") or ""))
            if len(w_new) >= 3 and len(w_old) >= 3 and w_new.isdisjoint(w_old):
                return False
    key = subject_key(finding.get("entity"), finding.get("category"))
    if not key or key != subject_key(existing.get("entity"), existing.get("category")):
        return False
    # Symmetric Dice overlap of at least 0.5 keeps identity independent of staging order (D335).
    # A claim may share context rows without being the same claim.
    rows = {_evidence_row_identity(e) for e in (finding.get("evidence") or []) if e}
    existing_rows = {
        _evidence_row_identity(e) for e in (existing.get("evidence") or []) if e
    }
    shared = rows & existing_rows
    if host_only:
        return bool(rows and existing_rows) and (
            rows.issubset(existing_rows) or existing_rows.issubset(rows)
        )
    return bool(shared) and 4 * len(shared) >= len(rows) + len(existing_rows)


def _find_same_claim(findings: list[dict], finding: dict) -> dict | None:
    """The finding already on the case that holds this claim: a DRAFT first (the re-proposal joins it),
    else one the examiner approved or rejected. None when the claim is new."""
    matches = [f for f in findings if _same_claim(f, finding)]
    drafts = [f for f in matches if str(f.get("status") or "").upper() == "DRAFT"]
    decided = [f for f in matches if str(f.get("status") or "").upper() in _DECIDED]
    return (drafts or decided or [None])[0]


def _run_mode(run_id: str, provenance: Any = None) -> int | None:
    """The mode a run belongs to (1, 2 or 3), or None when it cannot be told.

    WO-1C items 2 and 4: a run id names its mode (``M1-``/``M2-``/``M3-``), so
    the lineage can record which modes produced a claim even when the caller
    passed no ``provenance.mode``. An unparseable id yields None rather than a
    guess — the lineage must not invent agreement.
    """
    rid = str(run_id or "").strip().upper()
    if rid.startswith("M1-") or rid.startswith("MODE1"):
        return 1
    if rid.startswith("M2-") or rid.startswith("MODE2"):
        return 2
    if rid.startswith("M3-") or rid.startswith("MODE3"):
        return 3
    if isinstance(provenance, dict):
        raw = provenance.get("mode")
        try:
            mode = int(raw)
        except (TypeError, ValueError):
            return None
        if mode in (1, 2, 3):
            return mode
    return None


def _append_lineage(existing: dict, finding: dict) -> None:
    """Append a re-proposal's run id and mode to the existing DRAFT's lineage.

    WO-1C item 4: when a second mode proposes a claim a first mode already
    staged, that is one finding with two modes behind it — not two findings.
    ``modes`` is the sorted set of modes that produced it, so "two modes
    independently agree" is a recorded fact rather than an impression.
    """
    run_id = str(finding.get("run_id") or "").strip()
    if not run_id:
        return
    run_ids = [str(r) for r in (existing.get("run_ids") or []) if r]
    if str(existing.get("run_id") or "") and str(existing["run_id"]) not in run_ids:
        run_ids.insert(0, str(existing["run_id"]))
    if run_id not in run_ids:
        run_ids.append(run_id)
    existing["run_ids"] = run_ids
    # Keep the single-valued field as the FIRST run that raised it, so a report
    # says where the finding came from rather than where it was last seen.
    existing.setdefault("run_id", run_id)

    # ── cross-mode lineage (WO-1C item 4) ────────────────────────────────
    modes: list[int] = []
    for m in (existing.get("modes") or []):
        try:
            mi = int(m)
        except (TypeError, ValueError):
            continue
        if mi in (1, 2, 3) and mi not in modes:
            modes.append(mi)
    # The existing draft's own mode, from its stored provenance or its run id.
    own = _run_mode(str(existing.get("run_id") or ""), existing.get("provenance"))
    if own is not None and own not in modes:
        modes.append(own)
    new = _run_mode(run_id, finding.get("provenance"))
    if new is not None and new not in modes:
        modes.append(new)
    existing["modes"] = sorted(modes)
    # The single-valued mode stays the first that raised the claim.
    existing.setdefault("provenance", {})
    if isinstance(existing["provenance"], dict) and not existing["provenance"].get("mode"):
        if own is not None:
            existing["provenance"]["mode"] = own
        elif new is not None:
            existing["provenance"]["mode"] = new

    calls = list(existing.get("input_call_ids") or [])
    for call in (finding.get("input_call_ids") or []):
        if call not in calls:
            calls.append(call)
    if calls:
        existing["input_call_ids"] = calls


def _reseal_after_lineage(existing: dict, run_id: str, *, sealed: bool) -> None:
    """Seal the DRAFT again after this path appended a re-proposal to its lineage (D239).

    The lineage (``run_ids``, ``modes``, the re-proposal's ``input_call_ids``) is written into a DRAFT
    that was sealed when it was staged, so every merged DRAFT read "content changed after staging":
    20 findings of CASE-C5B04D31 on 2026-10-16, each restored to its seal by taking the lineage back
    out. The staging path made the change, so it seals the result as the next revision and keeps the
    digest it replaces. A seal that did not hold before the merge is left as it is: an edit made
    outside the pipeline must still reach the examiner.
    """
    if not sealed:
        return
    from nexus.analysis.integrity import SEAL_ALGO, seal_digest

    seal = dict(existing.get("seal") or {})
    history = list(seal.get("history") or [])
    history.append({key: seal.get(key) for key in ("digest", "revision", "sealed_at", "reason")
                    if seal.get(key) is not None})
    if existing.get("content_hash"):
        existing["content_hash"] = _compute_content_hash(existing)
    existing["seal"] = {
        "algo": SEAL_ALGO,
        "digest": seal_digest(existing),
        "sealed_at": datetime.now(UTC).isoformat(),
        "revision": int(seal.get("revision") or 1) + 1,
        "reason": f"lineage: {run_id or 'a run'} proposed the same claim",
        "history": history,
    }


def _next_seq(items: list[dict], id_field: str, prefix: str, examiner: str) -> int:
    pattern = f"{prefix}-{examiner}-"
    max_num = 0
    for item in items:
        item_id = item.get(id_field, "")
        if item_id.startswith(pattern):
            try:
                num = int(item_id[len(pattern):])
                max_num = max(max_num, num)
            except ValueError:
                pass
    return max_num + 1


def _global_unique_finding_id(candidate: str, case_id: str) -> str:
    """Bump the sequence while the id is owned by ANOTHER case in SQLite.

    SQLite finding ids are globally unique but generated per case
    (`F-{examiner}-{seq}`); without this, the second case handled by the same
    examiner collides and `INSERT OR REPLACE` would clobber the first (EH-4).
    """
    try:
        from nexus.case.compat import get_sqlite_manager

        with contextlib.closing(get_sqlite_manager()) as mgr:
            match = re.match(r"^(F-.+-)(\d{3,})$", candidate)
            if not match:
                return candidate
            base = match.group(1)
            seq = int(match.group(2))
            for _ in range(1000):
                existing = mgr.store.get_finding(candidate)
                if existing is None or existing.case_id == case_id:
                    return candidate
                seq += 1
                candidate = f"{base}{seq:03d}"
            return candidate
    except Exception:  # noqa: BLE001 — uniqueness best-effort; store guard backstops
        logger.debug("global finding-id check unavailable", exc_info=True)
        return candidate


def _load_json_file(path: Path, default: Any) -> Any:
    """Load JSON without silently overwriting corrupt case state."""
    if not path.exists():
        return default
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        logger.error("Failed to read JSON file %s: %s", path, e)
        raise ValueError(f"Cannot read {path.name}: {e}") from e
    if not text.strip():
        return default
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        logger.error("Corrupt JSON file: %s", path)
        raise ValueError(
            f"{path.name} is corrupt (invalid JSON). Refusing to overwrite; fix or restore it."
        ) from e


def _detect_ioc_type(value: str) -> tuple[str, str]:
    v = value.strip()
    if re.match(r"^https?://", v, re.IGNORECASE):
        return "url", "network"
    if re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", v):
        return "email-addr", "network"
    if re.match(r"^[a-fA-F0-9]{64}$", v):
        return "file:hash:sha256", "host"
    if re.match(r"^[a-fA-F0-9]{40}$", v):
        return "file:hash:sha1", "host"
    if re.match(r"^[a-fA-F0-9]{32}$", v):
        return "file:hash:md5", "host"
    stripped = re.sub(r"[:/]\d{1,5}$", "", v)
    if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", stripped):
        octets = stripped.split(".")
        if all(0 <= int(o) <= 255 for o in octets):
            return "ipv4-addr", "network"
    if re.match(r"^[0-9a-fA-F:]{6,}$", v) and v.count(":") >= 2:
        return "ipv6-addr", "network"
    if re.match(r"^HK(EY_|LM|CU|CR|U\\)", v, re.IGNORECASE):
        return "registry-key", "system"
    if re.match(r"^[a-zA-Z0-9._-]+\\[a-zA-Z0-9._-]+$", v):
        return "user-account", "identity"
    exe_exts = (".exe", ".sys", ".dll", ".bat", ".ps1", ".cmd", ".vbs", ".js", ".msi", ".scr")
    if "." in v and v.lower().endswith(exe_exts) and "/" not in v and "\\" not in v:
        return "file:name", "host"
    if re.match(r"^[a-zA-Z0-9]([a-zA-Z0-9-]*\.)+[a-zA-Z]{2,}$", v):
        return "domain-name", "network"
    return "unknown", "unknown"


class CaseManager:
    """Manages case directory state — findings, timeline, evidence, IOCs, TODOs."""

    def __init__(self) -> None:
        self._active_case_id: str | None = None
        self._active_case_path: Path | None = None

    @property
    def examiner(self) -> str:
        return resolve_examiner()

    def resolve_case_dir(self, case_id: str = "") -> Path:
        """Resolve case directory path without requiring active case."""
        if case_id:
            from nexus.discipline import validate_case_id
            err = validate_case_id(case_id)
            if err:
                raise ValueError(err)
            case_dir = settings.cases_root / case_id
            if not case_dir.exists():
                raise ValueError(f"Case not found: {case_id}")
            return case_dir

        active_file = Path(
            os.environ.get(
                "NEXUS_ACTIVE_CASE_FILE",
                str(Path.home() / ".nexus" / "active_case"),
            )
        )
        if active_file.exists():
            try:
                content = active_file.read_text().strip()
            except OSError:
                content = ""
            if content:
                case_dir = Path(content) if os.path.isabs(content) else settings.cases_root / content
                if case_dir.is_dir() and (case_dir / "CASE.yaml").exists():
                    return case_dir

        env_dir = os.environ.get("NEXUS_CASE_DIR")
        if env_dir:
            p = Path(env_dir)
            if p.is_dir():
                return p

        raise ValueError("No active case. Use case_init or case_activate first.")

    def require_active_case(self) -> Path:
        """Same as resolve_case_dir but also checks case is not closed."""
        case_dir = self.resolve_case_dir()
        meta_file = case_dir / "CASE.yaml"
        if meta_file.exists():
            try:
                meta = yaml.safe_load(meta_file.read_text()) or {}
                if meta.get("status") == "closed":
                    raise ValueError(
                        f"Case {case_dir.name} is closed. "
                        f"Run case_activate to work on a different case."
                    )
            except yaml.YAMLError:
                pass
        return case_dir

    def _target_case_dir(self, case_dir: Path | None) -> Path:
        """Explicit ``case_dir`` (portal X-Nexus-Case flow) else the global
        active-case pointer — same validation either way."""
        if case_dir is None:
            return self.require_active_case()
        case_dir = Path(case_dir)
        if not case_dir.is_dir() or not (case_dir / "CASE.yaml").is_file():
            raise ValueError(f"Case directory invalid: {case_dir}")
        try:
            meta = yaml.safe_load((case_dir / "CASE.yaml").read_text()) or {}
            if meta.get("status") == "closed":
                raise ValueError(
                    f"Case {case_dir.name} is closed. "
                    "Run case_activate to work on a different case."
                )
        except (OSError, yaml.YAMLError):
            pass
        return case_dir

    # ── Findings ──────────────────────────────────────────────────────

    def _load_findings(self, case_dir: Path) -> list[dict]:
        path = case_dir / "findings.json"
        data = _load_json_file(path, [])
        return data if isinstance(data, list) else data.get("findings", [])

    def _save_findings(self, case_dir: Path, findings: list[dict]) -> None:
        from nexus.case.records import save_findings

        save_findings(case_dir, findings)

    @lock_case_writes
    def record_finding(
        self,
        finding: dict,
        examiner_override: str = "",
        supporting_commands: list[dict] | None = None,
        artifacts: list[dict] | None = None,
        audit: Any = None,
        case_dir: Path | None = None,
    ) -> dict:
        if case_dir is not None:
            # Explicit target case (Mode 1 select flow) — validate directly
            # instead of relying on the global active-case pointer, which may
            # point at a different case.
            case_dir = Path(case_dir)
            if not case_dir.is_dir() or not (case_dir / "CASE.yaml").is_file():
                return {
                    "status": "ERROR",
                    "errors": [f"Case directory invalid: {case_dir}"],
                }
            try:
                meta = yaml.safe_load((case_dir / "CASE.yaml").read_text()) or {}
                if meta.get("status") == "closed":
                    return {
                        "status": "ERROR",
                        "errors": [
                            f"Case {case_dir.name} is closed. "
                            "Run case_activate to work on a different case."
                        ],
                    }
            except (OSError, yaml.YAMLError):
                pass
        else:
            case_dir = self.require_active_case()
        if supporting_commands is None and isinstance(finding.get("supporting_commands"), list):
            supporting_commands = finding.pop("supporting_commands")
        if artifacts is None and isinstance(finding.get("artifacts"), list):
            artifacts = finding.pop("artifacts")

        # FD-006/007 auto-cap: a DRAFT is a candidate, not a claim — an
        # over-claimed confidence is corrected to LOW with an auditable
        # note instead of rejecting the draft outright. To escalate, the
        # examiner adds corroborating evidence (another artifact family
        # or a second audit_id) and re-stages. validate_finding below
        # remains the backstop for direct/uncapped calls.
        cap_notes: list[str] = []
        _conf = str(finding.get("confidence") or "").upper()
        if _conf in ("MEDIUM", "HIGH"):
            _fams = {
                str(e.get("source", "")).split("/")[0]
                for e in (finding.get("evidence") or [])
                if isinstance(e, dict)
            } - {""}
            _n_aud = len(finding.get("audit_ids") or [])
            _why = []
            if len(_fams) <= 1:
                _why.append(f"single evidence family ({sorted(_fams) or ['none']})")
            if _n_aud < 2:
                _why.append(f"{_n_aud} audit_id(s)")
            if _why:
                note = (
                    f"Auto-capped {_conf}->LOW per FD-006/007: "
                    + " and ".join(_why)
                    + " — corroborate across independent artifact "
                    "families/audit runs to escalate."
                )
                finding["confidence"] = "LOW"
                just = str(finding.get("confidence_justification") or "").strip()
                finding["confidence_justification"] = f"{just} {note}".strip()
                cap_notes.append(note)

        validation = validate_finding(finding)
        if not validation.get("valid", False):
            return {"status": "VALIDATION_FAILED", "errors": validation.get("errors", [])}
        warnings = validation.get("warnings", []) + cap_notes

        exam = (examiner_override.strip().lower()
                if examiner_override and examiner_override.strip()
                else self.examiner)

        findings = self._load_findings(case_dir)
        # WO-R1F item 4: no duplicate staging. A finding identical in title and
        # evidence to an existing DRAFT is the SAME finding proposed again (a
        # re-run, a second mode, the same mode twice) — link to it and append the
        # run id to its lineage instead of minting a second copy. SC1 was staged
        # four times over this way, which makes every count and every report wrong.
        duplicate = _find_duplicate_draft(findings, finding)
        # D223: the same claim from any run or mode, worded differently and citing other rows of the
        # same set, is the finding already on the case.
        same = duplicate if duplicate is not None else _find_same_claim(findings, finding)
        if same is not None and str(same.get("status") or "").upper() in _DECIDED:
            # The examiner decided this claim. It is not staged again, and the decided finding is not
            # touched: its content is what the examiner signed.
            decision = str(same.get("status")).upper()
            return {
                "status": "DECIDED",
                "finding_id": str(same.get("id") or ""),
                "decision": decision,
                "run_id": str(finding.get("run_id") or ""),
                "note": (f"the examiner {decision.lower()} this claim as {same.get('id')} (same subject, "
                         "shared evidence); not staged again (D223)"),
            }
        if same is not None:
            from nexus.analysis.integrity import verify_seal

            sealed = bool(same.get("seal")) and verify_seal(same)[0]
            _append_lineage(same, finding)
            _reseal_after_lineage(same, str(finding.get("run_id") or ""), sealed=sealed)
            finding_id = str(same.get("id") or "")
            self._save_findings(case_dir, findings)
            return {
                "status": "DUPLICATE",
                "finding_id": finding_id,
                "duplicate": True,
                "linked_to": finding_id,
                "run_id": str(finding.get("run_id") or ""),
                "lineage": list(same.get("run_ids") or []),
                "note": (
                    "the same claim as an existing DRAFT (same subject, shared evidence) — linked "
                    "instead of staging a second copy (WO-R1F item 4, D223)"
                ),
            }
        seq = _next_seq(findings, "id", "F", exam)
        finding_id = _global_unique_finding_id(
            f"F-{exam}-{seq:03d}", case_dir.name
        )
        now = datetime.now(UTC).isoformat()

        sanitized = {k: v for k, v in finding.items()
                     if k in {"title", "observation", "interpretation", "confidence",
                              "confidence_justification", "type", "mitre_ids",
                              "mitre_techniques", "host", "event_timestamp",
                              "affected_account", "attack_ids", "audit_ids", "iocs",
                              "event_type", "artifact_ref", "related_findings",
                              "itm_stage", "itm_objects", "evidence", "severity",
                              "technique_ids", "scribe_source", "examiner_selected",
                              "provenance", "verifier",
                              "run_id", "run_ids", "modes", "input_call_ids", "source",
                              "entity", "category"}}
        if sanitized.get("host"):
            sanitized["host"] = str(sanitized["host"])[:200]
        if sanitized.get("affected_account"):
            sanitized["affected_account"] = str(sanitized["affected_account"])[:200]

        audit_ids = list(sanitized.get("audit_ids") or [])

        validated_artifacts: list[dict] = []
        raw_artifacts = artifacts
        if isinstance(raw_artifacts, str):
            try:
                raw_artifacts = json.loads(raw_artifacts)
            except (json.JSONDecodeError, TypeError):
                raw_artifacts = []
        if raw_artifacts and not isinstance(raw_artifacts, list):
            raw_artifacts = []
        if raw_artifacts:
            for art in raw_artifacts[:10]:
                if not isinstance(art, dict):
                    continue
                aid = art.get("audit_id", "")
                if not aid:
                    continue
                validated_artifacts.append({
                    "type": str(art.get("type", ""))[:100],
                    "value": str(art.get("value", ""))[:500],
                    "audit_id": aid,
                    "source": str(art.get("source", ""))[:500],
                })
                audit_ids.append(aid)
        if not validated_artifacts and audit_ids:
            for aid in audit_ids[:10]:
                validated_artifacts.append({
                    "type": "audit",
                    "value": str(aid)[:500],
                    "audit_id": str(aid)[:100],
                    "source": "",
                })

        validated_commands: list[dict] = []
        shell_audit_ids: list[str] = []
        if supporting_commands:
            for cmd in supporting_commands[:5]:
                if not isinstance(cmd, dict):
                    continue
                command = cmd.get("command", "")
                purpose = cmd.get("purpose", "")
                if command and purpose:
                    validated_commands.append({
                        "command": command[:1000],
                        "purpose": purpose[:500],
                        "output_excerpt": str(cmd.get("output_excerpt", ""))[:2000],
                    })
                    if audit:
                        logged_id = audit.log(tool="supporting_command",
                                              params={"command": command, "purpose": purpose},
                                              result_summary={
                                                  "output_excerpt": str(cmd.get("output_excerpt", ""))[:200]
                                              },
                                              source="shell_self_report")
                        if logged_id:
                            validated_commands[-1]["audit_id"] = logged_id
                            shell_audit_ids.append(logged_id)

        audit_ids.extend(shell_audit_ids)
        audit_ids = list(dict.fromkeys(str(aid) for aid in audit_ids if aid))

        entry = {
            "id": finding_id,
            "case_id": case_dir.name,
            "status": "DRAFT",
            "title": sanitized.get("title", ""),
            "observation": sanitized.get("observation", ""),
            "interpretation": sanitized.get("interpretation", ""),
            "confidence": (sanitized.get("confidence") or "LOW").upper(),
            "confidence_justification": sanitized.get("confidence_justification", ""),
            "evidence": sanitized.get("evidence") or [],
            # D70: the entity the finding is about; with the cited rows it is the identity
            # a second mode's DRAFT is matched on.
            "entity": sanitized.get("entity") if isinstance(sanitized.get("entity"), dict) else {},
            "category": str(sanitized.get("category") or "other"),
            "type": sanitized.get("type", ""),
            "host": sanitized.get("host", ""),
            "affected_account": sanitized.get("affected_account", ""),
            "event_timestamp": sanitized.get("event_timestamp", ""),
            "severity": str(sanitized.get("severity") or "").lower(),
            "attack_ids": (
                sanitized.get("attack_ids") or sanitized.get("mitre_ids")
                or sanitized.get("technique_ids") or []
            ),
            "audit_ids": audit_ids,
            "itm_stage": sanitized.get("itm_stage") or "",
            "itm_objects": sanitized.get("itm_objects") or [],
            "mitre_techniques": sanitized.get("mitre_techniques") or [],
            "iocs": sanitized.get("iocs") or [],
            # Provenance: how the draft was written + who selected the hits —
            # Mode 1 examiner-picked vs Mode 2 LLM-proposed, heuristic vs LLM.
            "scribe_source": sanitized.get("scribe_source") or "",
            "examiner_selected": sanitized.get("examiner_selected"),
            "provenance": sanitized.get("provenance") or {},
            "verifier": sanitized.get("verifier") or {},
            # Mode 3 lineage: which run produced the candidate and the exact
            # agent tool-call audit IDs behind it (M5.2).
            "run_id": str(sanitized.get("run_id") or "")[:80],
            # WO-1C item 4: the mode(s) behind this claim. A new finding starts
            # with its own mode; a duplicate merge appends the others, so a
            # case can always say how many modes independently reached a claim.
            "modes": (
                [m] if (m := _run_mode(
                    str(sanitized.get("run_id") or ""), sanitized.get("provenance")
                )) is not None else []
            ),
            "input_call_ids": [
                str(x)[:100] for x in (sanitized.get("input_call_ids") or [])
            ][:50],
            "source": str(sanitized.get("source") or "")[:40],
            "artifacts": validated_artifacts,
            "supporting_commands": validated_commands,
            "content_hash": "",
            "examiner": exam,
            "created_by": exam,
            "created_at": now,
            "modified_at": now,
            "staged": True,
        }
        entry["content_hash"] = _compute_content_hash(entry)
        # WP 10.4: citation existence + timestamp integrity at submission.
        # A finding may not cite an audit_id that is not in this case's audit
        # log (FD-001 needs one real ref; this closes the "three real + two
        # invented" hole). Implausible timestamps are nullified + flagged, not
        # rejected — a bad timestamp is data quality, not forged provenance.
        from nexus.analysis.integrity import enforce_submission_integrity

        integrity = enforce_submission_integrity(entry, case_dir)
        if not integrity["ok"]:
            # Keep the FD-001 rejection contract stable for callers that key on
            # `missing_audit_ids` / the "evidence trail" wording: this check is a
            # superset of that rejection, not a replacement.
            return {
                "status": "REJECTED",
                "error": "Finding rejected: citation integrity / evidence trail. "
                         + " ".join(integrity["errors"]),
                "errors": integrity["errors"],
                "missing_audit_ids": integrity["citations"]["unknown"],
                "unknown_audit_ids": integrity["citations"]["unknown"],
            }
        if integrity["timestamps"]["nullified"]:
            entry.setdefault("integrity_notes", []).extend(
                f"timestamp nullified: {n['field']} ({n['reason']})"
                for n in integrity["timestamps"]["nullified"]
            )
        # WO-R2F item 7 (D47): unsupported entity mentions are recorded here,
        # never written back into title/observation/interpretation.
        if integrity.get("integrity_notes"):
            entry.setdefault("integrity_notes", []).extend(
                integrity["integrity_notes"]
            )
            # integrity_notes feeds content_hash (it is not in
            # _HASH_EXCLUDE_KEYS), so the seal is recomputed after appending.
            entry["content_hash"] = _compute_content_hash(entry)
        # Check provenance BEFORE saving - reject findings with no audit trail
        provenance = self._score_provenance(entry, case_dir)
        if provenance.get("summary") == "NONE" or provenance.get("none"):
            missing = provenance.get("none") or audit_ids
            return {
                "status": "REJECTED",
                "error": "Finding rejected: invalid or missing evidence trail. "
                         "Every finding must reference audit_id values that exist "
                         "in the active case audit log.",
                "provenance_detail": provenance,
                "missing_audit_ids": missing,
            }

        timeline_event_id = self._auto_timeline_for_finding(case_dir, entry)
        if timeline_event_id:
            entry["timeline_event_id"] = timeline_event_id
            entry["content_hash"] = _compute_content_hash(entry)

        # WP 10.4: seal the finalized DRAFT so a later edit is detectable.
        from nexus.analysis.integrity import SEAL_ALGO, seal_digest

        entry["seal"] = {
            "algo": SEAL_ALGO,
            "digest": seal_digest(entry),
            "sealed_at": now,
            "revision": 1,
        }

        findings.append(entry)
        self._save_findings(case_dir, findings)

        merged_iocs = []
        for text_field in ("observation", "interpretation", "title"):
            text = sanitized.get(text_field, "")
            if not text:
                continue
            for pattern, (iotype, cat) in [
                (r"\b[a-fA-F0-9]{64}\b", ("file:hash:sha256", "host")),
                (r"\b[a-fA-F0-9]{40}\b", ("file:hash:sha1", "host")),
                (r"\b[a-fA-F0-9]{32}\b", ("file:hash:md5", "host")),
                (r"\b(?:\d{1,3}\.){3}\d{1,3}\b", ("ipv4-addr", "network")),
                (r"https?://[^\s\"'<>\)\]},;]+", ("url", "network")),
                (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b",
                 ("email-addr", "network")),
                (r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
                 r"[a-zA-Z]{2,24}\b", ("domain", "network")),
            ]:
                for match in re.finditer(pattern, text):
                    val = match.group(0)
                    if iotype == "ipv4-addr":
                        octets = val.split(".")
                        if not all(0 <= int(o) <= 255 for o in octets):
                            continue
                        if val.startswith("127.") or val.startswith("169.254."):
                            continue
                    elif iotype == "url":
                        val = val.rstrip(".,;:")
                        if val.startswith(("http://127.", "https://127.",
                                          "http://169.254.", "https://169.254.",
                                          "http://localhost", "https://localhost")):
                            continue
                    elif iotype == "domain":
                        # Skip filenames (payload.zip) and internal suffixes —
                        # a domain IOC must look public-routable.
                        labels = val.lower().split(".")
                        tld = labels[-1]
                        if tld in _IOC_DOMAIN_SKIP_TLDS:
                            continue
                        if len(labels) == 2 and tld in _IOC_AMBIGUOUS_EXTS:
                            continue
                        if tld not in _IOC_KNOWN_TLDS:
                            continue
                    merged_iocs.append({
                        "value": val, "type": iotype, "category": cat,
                        "source_finding": finding_id,
                    })

        explicit_iocs = self._normalize_explicit_iocs(entry)
        merged_iocs.extend(explicit_iocs)
        if merged_iocs:
            self._merge_iocs(case_dir, merged_iocs)

        # Provenance scoring (already checked above)
        result = {
            "status": "STAGED",
            "finding_id": finding_id,
            "finding_status": "DRAFT -- requires human approval via nexus approve",
            "warnings": warnings,
            "iocs_auto_extracted": len(merged_iocs) - len(explicit_iocs),
            "iocs_recorded": len(merged_iocs),
            "provenance_detail": dict(provenance),
            "provenance_grade": provenance.get("grade", "NONE"),
            "provenance": {"summary": provenance["summary"],
                           "detail": provenance["detail"]},
        }
        if cap_notes:
            result["confidence_adjusted"] = cap_notes
        if timeline_event_id:
            result["timeline_event_id"] = timeline_event_id

        from nexus.discipline import _build_finding_considerations
        considerations = _build_finding_considerations(finding)
        if considerations:
            result["considerations"] = considerations

        if provenance["grade"] == "FULL":
            pass
        else:
            result["provenance_gaps"] = []
            if provenance.get("none"):
                result["provenance_gaps"].append({
                    "type": "unverified_audit_ids",
                    "ids": provenance["none"],
                    "action": "Re-run the tool and update artifacts with valid audit_ids",
                })
            if provenance.get("unlinked"):
                result["provenance_gaps"].append({
                    "type": "unlinked_audit_ids",
                    "ids": provenance["unlinked"][:10],
                    "action": (
                        "These audit IDs exist but do not reference this "
                        "finding's evidence families/files — cite the parser/"
                        "ingest runs that produced the rows instead."
                    ),
                })
                warnings.append(
                    f"FD-001/9: {len(provenance['unlinked'])} audit ID(s) are not "
                    "linked to this finding's evidence"
                )
            if result["warnings"]:
                for w in result["warnings"]:
                    result["provenance_gaps"].append({
                        "type": "validation_warning",
                        "detail": w,
                    })

        if merged_iocs:
            result["iocs_extracted"] = len(merged_iocs)

        # Track first evidence source
        if raw_artifacts:
            for art in raw_artifacts:
                if art.get("source"):
                    result["source_evidence"] = art["source"]
                    break

        # Conflict detection — check against existing APPROVED findings
        conflicts = self._detect_conflicts(entry, findings)
        if conflicts:
            result["conflicts_with"] = conflicts

        # Corroboration suggestions when provenance is weak
        if provenance.get("summary") in ("NONE", "PARTIAL"):
            try:
                from nexus.knowledge import loader as fk
                finding_type = sanitized.get("type", "")
                if finding_type:
                    corr = fk.get_corroboration(finding_type)
                    if corr:
                        result["corroboration_suggestions"] = corr
            except ImportError:
                pass

        # SQLite dual-write (populates case stack for CLI and push server)
        try:
            from nexus.case.compat import dict_to_case, dict_to_finding, get_sqlite_manager
            with contextlib.closing(get_sqlite_manager()) as sql_mgr:
                if sql_mgr.get_case(case_dir.name) is None:
                    case_dict = {"id": case_dir.name, "case_id": case_dir.name,
                                 "name": case_dir.name, "status": "open"}
                    meta_path = case_dir / "CASE.yaml"
                    if meta_path.exists():
                        import yaml as _yaml
                        try:
                            meta = _yaml.safe_load(meta_path.read_text(encoding="utf-8")) or {}
                            case_dict.update(meta)
                        except Exception:
                            pass
                    case_obj = dict_to_case(case_dict)
                    sql_mgr.store.save_case(case_obj)
                finding_dict = dict(entry)
                finding_dict["case_id"] = case_dir.name
                finding_obj = dict_to_finding(finding_dict)
                sql_mgr.store.save_finding(finding_obj)
        except ValueError as exc:
            # EH-4: a cross-case id collision — the store refused to clobber
            # the other case's finding. The flat finding stays; log loudly.
            logger.warning("finding dual-write refused: %s", exc)
        except Exception:
            pass  # dual-write is best-effort; never break the flat-JSON path

        return result

    def _detect_conflicts(self, new_finding: dict, existing_findings: list) -> list[dict]:
        """Detect if a new finding contradicts an existing APPROVED one.

        Checks same host + overlapping time window + incompatible verdicts.
        Returns list of conflict descriptions, or empty list if none found.
        """
        conflicts = []
        new_host = (new_finding.get("host") or "").lower()
        new_ts = new_finding.get("event_timestamp", "")
        new_conf = (new_finding.get("confidence") or "MEDIUM").upper()
        new_type = (new_finding.get("type") or "").lower()

        if not new_host and not new_ts:
            return conflicts

        for existing in existing_findings:
            if existing.get("id") == new_finding.get("id"):
                continue
            if existing.get("status") != "APPROVED":
                continue
            e_host = (existing.get("host") or "").lower()
            if new_host and e_host and new_host != e_host:
                continue
            e_type = (existing.get("type") or "").lower()
            if new_type and e_type and new_type == e_type:
                continue
            e_ts = existing.get("event_timestamp", "")
            if new_ts and e_ts:
                try:
                    nt = datetime.fromisoformat(new_ts)
                    et = datetime.fromisoformat(e_ts)
                    diff = abs((nt - et).total_seconds())
                    if diff > 3600:
                        continue
                except (ValueError, TypeError):
                    pass
            e_conf = (existing.get("confidence") or "MEDIUM").upper()
            conf_ranks = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
            if (new_type in ("exclusion", "conclusion") or e_type in ("exclusion", "conclusion")) \
                    and abs(conf_ranks.get(new_conf, 1) - conf_ranks.get(e_conf, 1)) >= 1:
                conflicts.append({
                    "existing_finding": existing.get("id", ""),
                    "existing_title": existing.get("title", "")[:100],
                    "existing_confidence": e_conf,
                    "new_confidence": new_conf,
                    "basis": (
                        f"'{new_type}' finding on same host conflicts with "
                        f"APPROVED '{e_type}' finding ({existing.get('id', '')}). "
                        "Resolve before proceeding."
                    ),
                })
                break
            if new_type == "exclusion" and e_type in ("execution", "persistence", "attribution"):
                conflicts.append({
                    "existing_finding": existing.get("id", ""),
                    "existing_title": existing.get("title", "")[:100],
                    "basis": (
                        f"Exclusion finding conflicts with APPROVED "
                        f"'{e_type}' finding ({existing.get('id', '')}). "
                        f"An exclusion cannot coexist with evidence of "
                        f"{e_type} activity on the same host."
                    ),
                })
                break

        return conflicts

    def _score_provenance(self, finding: dict, case_dir: Path) -> dict:
        audit_ids = set()
        for aid in finding.get("audit_ids", []):
            if aid:
                audit_ids.add(str(aid))
        for art in finding.get("artifacts", []):
            if art.get("audit_id"):
                audit_ids.add(str(art["audit_id"]))
        if not audit_ids:
            return {"summary": "NONE", "detail": "No audit trail references"}
        audit_dir = case_dir / "audit"
        if not audit_dir.is_dir():
            return {"summary": "NONE", "detail": "No audit directory"}
        found_ids: set[str] = set()
        mcp_ids, hook_ids, shell_ids, none_ids = [], [], [], []
        source_by_id: dict[str, str] = {}
        for jsonl_file in audit_dir.glob("*.jsonl"):
            try:
                with open(jsonl_file, encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            entry = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        aid = entry.get("audit_id", "")
                        if aid in audit_ids:
                            src = entry.get("source", "mcp")
                            if src in ("orchestrator_hook", "orchestrator_verified"):
                                source_by_id[aid] = "hook"
                            elif src in ("orchestrator_voluntary", "shell_self_report"):
                                source_by_id[aid] = "shell"
                            else:
                                source_by_id[aid] = "mcp"
                            found_ids.add(aid)
            except OSError:
                continue
        for aid in sorted(audit_ids):
            if not _AUDIT_ID_PATTERN.match(aid):
                none_ids.append(aid)
                continue
            source = source_by_id.get(aid)
            if source == "mcp":
                mcp_ids.append(aid)
            elif source == "hook":
                hook_ids.append(aid)
            elif source == "shell":
                shell_ids.append(aid)
            else:
                none_ids.append(aid)

        # EH-9: linkage — existence is not enough. The cited calls must
        # reference this finding's evidence families/files, or the finding is
        # citing existent-but-unrelated provenance. Findings without any
        # structured evidence rows cannot be scoped (linkage unknown) and are
        # not downgraded here.
        families: set[str] = set()
        files: list[str] = []
        for row in finding.get("evidence") or []:
            if not isinstance(row, dict):
                continue
            src = str(row.get("source") or "").strip()
            if "/" in src:
                fam, _, fname = src.partition("/")
                if fam.strip():
                    families.add(fam.strip().lower())
                if fname.strip():
                    files.append(fname.strip())
            elif src:
                families.add(src.lower())
            for key in ("artifact", "file"):
                value = str(row.get(key) or "").strip()
                if value:
                    files.append(value)
            loc = str(row.get("loc") or "").strip()
            if ":" in loc:
                files.append(loc.rsplit(":", 1)[0])
        # record_finding's validated artifacts can also scope the finding
        # (direct MCP callers may pass artifacts without structured evidence).
        for art in finding.get("artifacts") or []:
            if not isinstance(art, dict):
                continue
            for key in ("source", "family", "path", "file"):
                value = str(art.get(key) or "").strip()
                if not value:
                    continue
                if "/" in value:
                    fam, _, fname = value.partition("/")
                    if fam.strip() and key in ("source", "family"):
                        families.add(fam.strip().lower())
                    if fname.strip():
                        files.append(fname.strip())
                else:
                    files.append(value)

        linked_ids: list[str] = []
        unlinked_ids: list[str] = []
        scope_known = bool(families or files)
        if scope_known and found_ids:
            try:
                from nexus.langgraph.audit_linkage import is_linked

                for aid in sorted(found_ids):
                    if is_linked(case_dir, aid, families, files):
                        linked_ids.append(aid)
                    else:
                        unlinked_ids.append(aid)
            except Exception:  # noqa: BLE001 — linkage best-effort
                linked_ids = sorted(found_ids)
        elif not scope_known:
            # No scope to verify against: existence is not linkage. Never
            # grant FULL on unverifiable provenance (EH-9 re-audit).
            unlinked_ids = sorted(found_ids)
        else:
            linked_ids = sorted(found_ids)

        found = len(found_ids)
        if len(none_ids) == 0 and found > 0 and len(linked_ids) == found:
            summary = "MIXED" if hook_ids or shell_ids else "MCP"
            grade = "FULL"
        elif found > 0:
            summary = "MIXED" if (hook_ids or shell_ids) else "PARTIAL"
            grade = "PARTIAL"
        else:
            summary = "NONE"
            grade = "NONE"

        detail = f"{found}/{len(audit_ids)} audit IDs verified"
        if not scope_known and found > 0:
            detail += (
                "; no structured evidence scope — linkage unverifiable, "
                "grade capped at PARTIAL"
            )
        elif unlinked_ids:
            detail += (
                f"; {len(unlinked_ids)} do not reference this finding's "
                "evidence families/files"
            )

        return {
            "summary": summary,
            "detail": detail,
            "mcp": mcp_ids, "hook": hook_ids, "shell": shell_ids, "none": none_ids,
            "linked": linked_ids,
            "unlinked": unlinked_ids,
            "grade": grade,
        }

    def get_findings(self, status: str | None = None, case_dir: Path | None = None) -> list[dict]:
        try:
            target = Path(case_dir) if case_dir is not None else self.resolve_case_dir()
        except ValueError:
            return []
        findings = self._load_findings(target)
        if status:
            findings = [f for f in findings if f.get("status", "").upper() == status.upper()]
        return findings

    # ── Timeline ──────────────────────────────────────────────────────

    def _load_timeline(self, case_dir: Path) -> list[dict]:
        path = case_dir / "timeline.json"
        data = _load_json_file(path, [])
        return data if isinstance(data, list) else data.get("events", [])

    def _save_timeline(self, case_dir: Path, events: list[dict]) -> None:
        from nexus.case.records import save_timeline

        save_timeline(case_dir, events)

    def record_timeline_event(
        self, event: dict, examiner_override: str = "", case_dir: Path | None = None,
    ) -> dict:
        case_dir = Path(case_dir) if case_dir is not None else self.require_active_case()
        exam = (examiner_override.strip().lower()
                if examiner_override and examiner_override.strip()
                else self.examiner)
        event_id = self._stage_timeline_event(case_dir, event, exam)
        return {"status": "STAGED", "event_id": event_id}

    @lock_case_writes
    def _stage_timeline_event(self, case_dir: Path, event: dict, exam: str) -> str:
        events = self._load_timeline(case_dir)
        seq = _next_seq(events, "id", "T", exam)
        event_id = f"T-{exam}-{seq:03d}"
        now = datetime.now(UTC).isoformat()
        entry = {
            "id": event_id,
            "status": "DRAFT",
            "timestamp": event.get("timestamp", now),
            "description": str(event.get("description", ""))[:5000],
            "event_type": event.get("event_type", "other") or "other",
            "source": event.get("source", ""),
            "artifact_ref": event.get("artifact_ref", ""),
            "related_findings": event.get("related_findings", []),
            "host": event.get("host", ""),
            "affected_account": event.get("affected_account", ""),
            "examiner": exam,
            "created_at": now,
            "modified_at": now,
            "staged": True,
        }
        events.append(entry)
        self._save_timeline(case_dir, events)
        return event_id

    def _auto_timeline_for_finding(self, case_dir: Path, finding: dict) -> str:
        timestamp = finding.get("event_timestamp", "")
        if not timestamp:
            return ""
        event = {
            "timestamp": timestamp,
            "description": finding.get("title") or finding.get("observation", ""),
            "event_type": finding.get("type") or finding.get("event_type") or "finding",
            "source": finding.get("artifact_ref", ""),
            "related_findings": [finding.get("id", "")],
            "host": finding.get("host", ""),
            "affected_account": finding.get("affected_account", ""),
        }
        return self._stage_timeline_event(case_dir, event, finding.get("examiner", self.examiner))

    def get_timeline(self, status: str | None = None, event_type: str | None = None,
                     start_date: str | None = None, end_date: str | None = None,
                     case_dir: Path | None = None) -> list[dict]:
        try:
            target = Path(case_dir) if case_dir is not None else self.resolve_case_dir()
        except ValueError:
            return []
        events = self._load_timeline(target)
        if status:
            events = [e for e in events if e.get("status", "").upper() == status.upper()]
        if event_type:
            events = [e for e in events if e.get("event_type", "") == event_type]
        if start_date:
            events = [e for e in events if e.get("timestamp", "") >= start_date]
        if end_date:
            events = [e for e in events if e.get("timestamp", "") <= end_date]
        return events

    # ── TODOs ─────────────────────────────────────────────────────────

    def _load_todos(self, case_dir: Path) -> list[dict]:
        path = case_dir / "todos.json"
        data = _load_json_file(path, [])
        return data if isinstance(data, list) else data.get("todos", [])

    def _save_todos(self, case_dir: Path, todos: list[dict]) -> None:
        from nexus.case.records import save_todos

        save_todos(case_dir, todos)

    @lock_case_writes
    def add_todo(self, description: str, assignee: str = "",
                 priority: str = "medium",
                 related_findings: list[str] | None = None,
                 examiner_override: str = "",
                 case_dir: Path | None = None) -> dict:
        case_dir = self._target_case_dir(case_dir)
        exam = (examiner_override.strip().lower()
                if examiner_override and examiner_override.strip()
                else self.examiner)
        todos = self._load_todos(case_dir)
        seq = _next_seq(todos, "id", "TODO", exam)
        todo_id = f"TODO-{exam}-{seq:03d}"
        now = datetime.now(UTC).isoformat()
        entry = {
            "id": todo_id,
            "todo_id": todo_id,
            "description": description[:2000],
            "assignee": assignee[:100],
            "priority": priority.lower() if priority in ("high", "medium", "low") else "medium",
            "status": "open",
            "related_findings": related_findings or [],
            "examiner": exam,
            "created_at": now,
            "modified_at": now,
        }
        todos.append(entry)
        self._save_todos(case_dir, todos)
        return {"status": "created", "todo_id": todo_id}

    def list_todos(self, status: str = "open", assignee: str = "") -> list[dict]:
        try:
            case_dir = self.resolve_case_dir()
        except ValueError:
            return []
        todos = self._load_todos(case_dir)
        if status and status != "all":
            todos = [t for t in todos if t.get("status", "") == status]
        if assignee:
            todos = [t for t in todos if t.get("assignee", "") == assignee]
        return todos

    @lock_case_writes
    def update_todo(self, todo_id: str, status: str = "", note: str = "",
                    assignee: str = "", priority: str = "",
                    examiner_override: str = "",
                    case_dir: Path | None = None) -> dict:
        case_dir = self._target_case_dir(case_dir)
        todos = self._load_todos(case_dir)
        for todo in todos:
            if todo.get("id") == todo_id or todo.get("todo_id") == todo_id:
                if status:
                    todo["status"] = status
                    if status == "completed":
                        todo["completed_at"] = datetime.now(UTC).isoformat()
                if note:
                    todo.setdefault("notes", []).append(note)
                if assignee:
                    todo["assignee"] = assignee
                if priority and priority in ("high", "medium", "low"):
                    todo["priority"] = priority
                todo["modified_at"] = datetime.now(UTC).isoformat()
                self._save_todos(case_dir, todos)
                return {"status": "updated", "todo_id": todo_id}
        return {"status": "not_found", "todo_id": todo_id}

    def complete_todo(self, todo_id: str, examiner_override: str = "",
                      case_dir: Path | None = None) -> dict:
        return self.update_todo(todo_id, status="completed",
                                examiner_override=examiner_override, case_dir=case_dir)

    # ── IOCs ──────────────────────────────────────────────────────────

    def _load_iocs(self, case_dir: Path) -> list[dict]:
        """Load the case IOC store as a list of records.

        Tolerates the legacy dict shape ``{"ip": [...], "host": [...],
        "hash": [...]}`` written by the SQLite→flat mirror — each entry is
        flattened into a record with a mapped ``type``.
        """
        path = case_dir / "iocs.json"
        data = _load_json_file(path, [])
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            recs: list[dict] = []
            for key, iotype, cat in (
                ("ip", "ipv4-addr", "network"),
                ("host", "hostname", "network"),
                ("hash", "file:hash", "host"),
            ):
                for item in data.get(key) or []:
                    if isinstance(item, dict):
                        rec = dict(item)
                        rec.setdefault("type", iotype)
                        if rec["type"] == "file:hash":
                            rec["type"] = {
                                64: "file:hash:sha256", 40: "file:hash:sha1",
                                32: "file:hash:md5",
                            }.get(len(str(rec.get("value") or "")), "file:hash")
                        rec.setdefault("category", cat)
                        recs.append(rec)
            extra = data.get("iocs")
            if isinstance(extra, list):
                recs.extend(i for i in extra if isinstance(i, dict))
            return recs
        return []

    def _save_iocs(self, case_dir: Path, iocs: list[dict]) -> None:
        from nexus.case.records import save_iocs

        save_iocs(case_dir, iocs)

    @lock_case_writes
    def _merge_iocs(self, case_dir: Path, new_iocs: list[dict]) -> None:
        existing = self._load_iocs(case_dir)
        existing_by_value = {}
        for ioc in existing:
            val = ioc.get("value", "").lower().strip()
            if val:
                existing_by_value[val] = ioc
        for ioc in new_iocs:
            val = ioc.get("value", "").lower().strip()
            if not val:
                continue
            if val in existing_by_value:
                sf = ioc.get("source_finding", "")
                if sf and sf not in existing_by_value[val].get("source_findings", []):
                    existing_by_value[val].setdefault("source_findings", []).append(sf)
                existing_by_value[val]["modified_at"] = datetime.now(UTC).isoformat()
            else:
                ioc["status"] = "DRAFT"
                ioc["source_findings"] = [ioc.get("source_finding", "")]
                now = datetime.now(UTC).isoformat()
                ioc["created_at"] = now
                existing.append(ioc)
        self._save_iocs(case_dir, existing)

    def _normalize_explicit_iocs(self, finding: dict) -> list[dict]:
        raw_iocs = finding.get("iocs", [])
        if isinstance(raw_iocs, dict):
            raw_iocs = [
                {"type": key, "value": value}
                for key, values in raw_iocs.items()
                for value in (values if isinstance(values, list) else [values])
            ]
        if not isinstance(raw_iocs, list):
            return []
        records = []
        for raw in raw_iocs[:100]:
            if isinstance(raw, dict):
                value = str(raw.get("value", raw.get("indicator", ""))).strip()
                ioc_type = str(raw.get("type", "")).strip()
                category = str(raw.get("category", "")).strip()
            else:
                value = str(raw).strip()
                ioc_type = ""
                category = ""
            if not value:
                continue
            if not ioc_type:
                ioc_type, category = _detect_ioc_type(value)
            elif not category:
                category = "identity" if "account" in ioc_type else "host"
            records.append({
                "value": value,
                "type": ioc_type,
                "category": category,
                "source_finding": finding.get("id", ""),
                "host": finding.get("host", ""),
                "confidence": finding.get("confidence", ""),
                "mitre_techniques": finding.get("attack_ids", []),
            })
        return records

    def get_iocs(self, case_dir: Path | None = None) -> list[dict]:
        try:
            target = Path(case_dir) if case_dir is not None else self.resolve_case_dir()
        except ValueError:
            return []
        return self._load_iocs(target)

    # ── Evidence ──────────────────────────────────────────────────────

    def _load_evidence_registry(self, case_dir: Path) -> list[dict]:
        path = case_dir / "evidence.json"
        data = _load_json_file(path, [])
        return data if isinstance(data, list) else data.get("files", [])

    def _save_evidence(self, case_dir: Path, evidence: list[dict]) -> None:
        path = case_dir / "evidence.json"
        content = json.dumps(evidence, indent=2, default=str)
        _atomic_write(path, content)

    def register_evidence(
        self,
        path_str: str,
        description: str = "",
        examiner_override: str = "",
        case_dir: Path | None = None,
    ) -> dict:
        target = Path(case_dir) if case_dir is not None else self.require_active_case()
        exam = (examiner_override.strip().lower()
                if examiner_override and examiner_override.strip()
                else self.examiner)
        evidence_path = Path(path_str).resolve()
        if not evidence_path.exists():
            raise FileNotFoundError(f"Evidence path not found: {path_str}")

        sha256_hash, file_count, total_bytes = _hash_evidence_path(evidence_path)
        evidence = self._load_evidence_registry(target)
        canonical_path = os.path.normcase(str(evidence_path))
        for existing in evidence:
            if os.path.normcase(str(existing.get("path") or "")) != canonical_path:
                continue
            if existing.get("sha256") == sha256_hash:
                return {
                    "status": "already_registered",
                    "path": str(evidence_path),
                    "sha256": sha256_hash,
                    "files": file_count,
                    "total_bytes": total_bytes,
                    "registered_at": existing.get("registered_at", ""),
                }
            raise ValueError(
                "Evidence path is already registered but its content changed; "
                "preserve it and register the changed copy from a new path"
            )

        now = datetime.now(UTC).isoformat()
        entry = {
            "path": str(evidence_path),
            "sha256": sha256_hash,
            "description": description[:500] if description else "",
            "examiner": exam,
            "registered_at": now,
            "status": "registered",
            "kind": "file" if evidence_path.is_file() else "directory",
            "origin": "examiner",
            "files": file_count,
            "total_bytes": total_bytes,
        }

        evidence.append(entry)
        self._save_evidence(target, evidence)
        return {
            "status": "registered",
            "path": str(evidence_path),
            "sha256": sha256_hash,
            "files": file_count,
            "total_bytes": total_bytes,
        }

    def list_evidence(self, case_dir: Path | None = None, origin: str | None = None) -> list[dict]:
        try:
            target = Path(case_dir) if case_dir is not None else self.resolve_case_dir()
        except ValueError:
            return []
        items = self._load_evidence_registry(target)
        for item in items:
            if "origin" not in item:
                item["origin"] = "derived" if str(item.get("kind") or "") == "tool_extraction" else "examiner"
        if origin is not None:
            wanted = str(origin).strip().lower()
            return [it for it in items if str(it.get("origin") or "").lower() == wanted]
        return items

    def verify_evidence(self, case_dir: Path | None = None) -> dict:
        try:
            target = Path(case_dir) if case_dir is not None else self.resolve_case_dir()
        except ValueError:
            return {"status": "no_active_case"}
        evidence = self._load_evidence_registry(target)
        results = []
        all_ok = True
        for entry in evidence:
            ep = Path(entry["path"])
            if not ep.exists():
                results.append({"path": entry["path"], "status": "MISSING"})
                all_ok = False
                continue
            try:
                current_hash, file_count, total_bytes = _hash_evidence_path(ep)
                if current_hash == entry["sha256"]:
                    results.append({
                        "path": entry["path"],
                        "status": "OK",
                        "files": file_count,
                        "total_bytes": total_bytes,
                    })
                else:
                    results.append({"path": entry["path"], "status": "MODIFIED"})
                    all_ok = False
            except OSError:
                results.append({"path": entry["path"], "status": "ERROR"})
                all_ok = False
        return {"status": "verified" if all_ok else "issues_found", "files": results}

    # ── Case Status ──────────────────────────────────────────────────

    def get_case_status(self, case_dir: Path | None = None) -> dict:
        if case_dir is None:
            try:
                case_dir = self.resolve_case_dir()
            except ValueError:
                return {"status": "no_active_case"}
        findings = self._load_findings(case_dir)
        timeline = self._load_timeline(case_dir)
        todos = self._load_todos(case_dir)
        evidence = self._load_evidence_registry(case_dir)
        iocs = self._load_iocs(case_dir)

        return {
            "case_id": case_dir.name,
            "findings": {
                "total": len(findings),
                "draft": sum(1 for f in findings if f.get("status") == "DRAFT"),
                "approved": sum(1 for f in findings if f.get("status") == "APPROVED"),
                "rejected": sum(1 for f in findings if f.get("status") == "REJECTED"),
            },
            "timeline_events": len(timeline),
            "todos": {
                "total": len(todos),
                "open": sum(1 for t in todos if t.get("status") == "open"),
                "completed": sum(1 for t in todos if t.get("status") == "completed"),
            },
            "evidence_files": len(evidence),
            "iocs": len(iocs),
        }
