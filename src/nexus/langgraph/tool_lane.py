"""Deterministic MCP tool lane — mandatory parser pass for all pipeline modes.

Every host-triage tool whose artifact is **present on this evidence** is
scheduled, executed via MCP (``run_windows_command`` / ``run_command``),
and recorded in a ledger (OK / FAIL / SKIP + reason). The operator-designated
optional ``deepbluecli`` job is recorded as SKIP by default; its evidence remains
available for examiner-run manual processing. NTFS ``$LogFile`` is parsed by
MFTECmd (TA-Z, 2026-10-24); LogFileParser is no longer planned.

Presence comes from knowledge YAML locations
(``src/nexus/data/knowledge/artifacts/windows/*.yaml``) plus well-known
paths. Argv stays here (YAML ``quick_start`` is not structured enough).

  tools     — this lane only; no RAG, no LLM. SKIP = artifact absent or a
              documented default-optional-tool exclusion.
  coverage  — this lane, then RAG+LLM interpret. FAIL does not abort interpret.
  design    — this lane first, then ReAct may **add** corroboration tools.

The LLM does **not** choose whether mandatory parsers run.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import shlex
import shutil
import subprocess
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from nexus.langgraph.tool_call import call_tool
from nexus.langgraph.tool_output_policy import is_tool_own_log_name

log = logging.getLogger(__name__)

#: Reliability classes (D153, WO-LR v2 item 7).
#: Required failures block the evidence gate; best-effort failures become warnings.
REQUIRED_TOOLS = frozenset({
    "evtxecmd", "hayabusa", "mftecmd", "recmd", "pecmd", "amcacheparser",
    "appcompatcacheparser", "lecmd", "jlecmd", "sbecmd", "vol", "memprocfs", "pff-ost",
})
BEST_EFFORT_TOOLS = frozenset({
    "srumecmd", "logfileparser", "deepbluecli", "bmc-tools", "sidr", "bitsparser",
    "wmi-parser", "maldump", "dhparser", "mplog", "wxtcmd", "sqlecmd", "plaso", "zeek",
})
DEFERRED_TOOL_CLASSES = frozenset({"plaso", "zeek_full", "memory_deep"})


def journal_path(extractions: Path | str) -> Path:
    """The path to the lane's per-job append journal (WO-LR v2 item 1)."""
    return Path(extractions) / "_tool_lane_journal.jsonl"


def append_journal_entry(extractions: Path | str, entry: dict[str, Any]) -> None:
    """Each job state change appends an fsynced line to _tool_lane_journal.jsonl."""
    path = journal_path(extractions)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(entry, default=str) + "\n"
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
    except OSError as exc:
        log.warning("Could not append to tool lane journal: %s", exc)


def build_ledger_from_journal(extractions: Path | str) -> list[dict[str, Any]]:
    """Build the lane ledger atomically from the journal."""
    path = journal_path(extractions)
    if not path.is_file():
        return []
    records_by_job: dict[tuple[str, str, str], dict[str, Any]] = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    if isinstance(entry, dict):
                        key = (
                            str(entry.get("host") or ""),
                            str(entry.get("tool") or ""),
                            str(entry.get("purpose") or ""),
                        )
                        records_by_job[key] = entry
                except json.JSONDecodeError:
                    continue
    except OSError as exc:
        log.warning("Could not read tool lane journal: %s", exc)
        return []
    return list(records_by_job.values())


def supersede_prior_output(target_dir: Path | str, attempt: int = 1) -> Path | None:
    """Move existing outputs in target_dir into _superseded/<attempt>/<name>.

    WO-LR v2 item 6: Idempotent outputs. A replaced attempt moves to _superseded/
    (kept for audit, never indexed). The index holds each job's current attempt only.
    """
    target = Path(target_dir)
    if not target.is_dir():
        return None
    files = [f for f in target.iterdir() if not f.name.startswith(".")]
    if not files:
        return None
    superseded_base = target.parent / "_superseded"
    if attempt == 1 and superseded_base.is_dir():
        existing_attempts = [
            d for d in superseded_base.iterdir()
            if d.is_dir() and d.name.startswith("attempt_")
        ]
        attempt = len(existing_attempts) + 1
    dest_dir = superseded_base / f"attempt_{attempt}" / target.name
    dest_dir.mkdir(parents=True, exist_ok=True)
    for f in files:
        dest = dest_dir / f.name
        if dest.exists():
            if dest.is_dir():
                shutil.rmtree(dest)
            else:
                dest.unlink()
        shutil.move(str(f), str(dest))
    return dest_dir


#: The rows the lane writes about the evidence rather than a tool's run, named in parentheses: no evidence shape it
#: recognises (or no SIFT evidence root), a file of zeros nothing is handed, and a capture or flow file the SIFT host
#: does not hold. Every reader of the ledger tells them from tools by this one list; two readers kept their own, and
#: the plan offered T06's `(empty)` row to the examiner as a parser gap (D493).
NOTE_DISCOVERY = "(discovery)"
NOTE_EMPTY = "(empty)"
NOTE_NETWORK = "(network)"
LANE_NOTES = frozenset({NOTE_DISCOVERY, NOTE_EMPTY, NOTE_NETWORK})


def is_lane_note(tool: str) -> bool:
    """True for a row the lane wrote about the evidence, not a tool's run."""
    return tool in LANE_NOTES


@dataclass
class ToolJob:
    host: str  # "windows" | "sift"
    tool: str
    argv: list[str]
    purpose: str
    timeout: int = 600
    status: str = "PENDING"  # PENDING | OK | FAIL | SKIP | BLOCKED
    reason: str = ""
    audit_id: str = ""
    output_saved_to: str = ""
    output_files: list[dict] = field(default_factory=list)
    # Some tools legitimately find nothing on some evidence (a BITS queue DB can
    # hold no recoverable jobs; BitsParser writes no JSON at all, even after
    # esentutl repair - same result as the W1 reference run). For those jobs an
    # empty output is a SKIP with a reason, not a failure. The silent-no-output
    # guard stays for every tool that has not opted in.
    optional_output: bool = False
    # Declared SIFT analysis (case_context.sift_required): the SIFT jobs are
    # the ONLY path to processing that evidence, so when the SIFT MCP is
    # unreachable they must FAIL (the gate blocks analysis), not SKIP. This is
    # the explicit, optional lane selector - a root path or environment
    # default alone never triggers a refusal.
    critical: bool = False
    # SIFT only: folders the job writes into, created with mkdir -p before the run. Suricata refuses a -l folder that
    # does not exist (2026-10-13). A prep step is not a job, so it has no output file for the empty-output guard.
    prep_dirs: list[str] = field(default_factory=list)
    # WO-A4: which build of which tool produced this row (binary sha256 +
    # version + version_source). Carried through so the ledger - the surface an
    # exhibit is built from - can say what ran, not just OK/FAIL.
    lineage: dict = field(default_factory=dict)
    # WO-V6: the execution result, kept on the job so the memory-pack
    # reconciliation can tell "zero rows" from "never ran". Needed because a
    # SIFT job's output file is on the SIFT host: the local read the first
    # version used returns 0 for every remote job, so the check never fired
    # where it was needed (found during the D12 lane re-run).
    result: dict = field(default_factory=dict)
    # WO-TA item 10: where a job's time goes. queued_s is the wait from the lane's start to this
    # job's start; duration_s is its wall time from start to ledger row; tool_elapsed_s is the
    # tool's own elapsed time when it reports one. duration_s - tool_elapsed_s is the lane's
    # overhead for the job (output persist, hashing, promotion, ledger).
    # WO-TA item 12: the sha256 of the registered evidence this job reads (the registry's hash of the
    # file or tree that holds its input). Reuse is keyed by it, so a row is reused only for the same bytes.
    evidence_sha: str = ""
    # The registered evidence a staged job was copied from (its source), for a job whose argv names the
    # staging copy instead of the evidence. Reuse is keyed on the sha of this source, so a staged job is
    # reused like any other (2026-10-11: sbecmd, sidr, bitsparser and bmc-tools never matched their OK rows).
    source: str = ""
    queued_s: float = 0.0
    duration_s: float = 0.0
    tool_elapsed_s: float = 0.0
    # Results from deterministic setup steps that prepare a parser's staged input (e.g. ESE log replay).
    # They are persisted with the job so a later parser failure can be tied to its exact preflight.
    preflight: dict[str, Any] = field(default_factory=dict)


# TA-Z (operator OD-T13, 2026-10-24): LogFileParser left this policy when MFTECmd 2026.10 took over `$LogFile`. It is
# no longer planned at all; an examiner's LogFileParser CSV is still recognised by the importer path.
_DEFAULT_OPTIONAL_TOOL_SKIP_REASONS = {
    "deepbluecli": (
        "examiner-only by operator policy; DeepBlueCLI is available for explicit examiner use "
        "and excluded from the automatic lane"
    ),
}


def _apply_default_optional_tool_skips(jobs: list[ToolJob]) -> int:
    """Mark the operator-approved optional parsers as visible lane skips.

    The execution policy is the actual skip cause even when an older planner
    already marked a row SKIP. Discard stale execution references; neither an
    eligibility guess nor prior-run reuse can turn this into automatic work.
    """
    skipped = 0
    for job in jobs:
        reason = _DEFAULT_OPTIONAL_TOOL_SKIP_REASONS.get(str(job.tool or "").strip().lower())
        if reason is None:
            continue
        if (job.status == "SKIP" and job.reason == reason
                and not (job.argv or job.audit_id or job.output_saved_to or job.output_files
                         or job.result or job.lineage or job.duration_s or job.tool_elapsed_s)):
            continue
        job.status = "SKIP"
        job.reason = reason
        job.argv = []
        job.audit_id = ""
        job.output_saved_to = ""
        job.output_files = []
        job.result = {}
        job.lineage = {}
        job.duration_s = 0.0
        job.tool_elapsed_s = 0.0
        skipped += 1
    return skipped


# TA-Z (2026-10-24): the 2026.10 builds of these tools copy each database (with its transaction logs) into `--temp`,
# open the copy, and delete that folder when done (each tool's --help). The default is one `Temp` folder beside the
# tool, so two lane jobs of one tool would share it and one would delete it under the other.
_TOOLS_WITH_TEMP = frozenset({"amcacheparser", "sqlecmd", "srumecmd", "sumecmd", "wxtcmd"})


def _guard_refusals(jobs: list[ToolJob], roots: list[Path] | None) -> list[tuple[ToolJob, str]]:
    """The planned Windows jobs the case-pipeline guard would refuse, with its reason (D383).

    The lane plans and the guard (``tools.windows.case_pipeline_refusal``) executes, and both read the case's
    evidence from ``case.evidence_roots``. A job the guard would refuse is a defect of the plan, so the lane reports
    it before running anything; ``tests/test_d383_plan_passes_guard.py`` asserts this list is empty for every staged
    tiny case.
    """
    from nexus.tools.windows import case_pipeline_refusal

    refused: list[tuple[ToolJob, str]] = []
    for job in jobs:
        if job.host != "windows" or job.status != "PENDING" or not job.argv:
            continue
        why = case_pipeline_refusal(job.argv[0], job.argv, roots)
        if why:
            refused.append((job, why))
    return refused


def _assign_private_temp(jobs: list[ToolJob], extractions: Path) -> None:
    """Give each planned job of a ``_TOOLS_WITH_TEMP`` tool its own ``--temp``, outside the folder the index reads.

    The folder is named from the job's own argv, so planning the same job again names the same folder.
    """
    base = Path(extractions).parent / "tool-temp"
    for job in jobs:
        if (job.host != "windows" or not job.argv or "--temp" in job.argv
                or str(job.tool or "").strip().lower() not in _TOOLS_WITH_TEMP):
            continue
        digest = hashlib.sha256("\0".join(job.argv).encode("utf-8")).hexdigest()[:12]
        job.argv = [*job.argv, "--temp", str(base / f"{job.tool}-{digest}")]


class CasePipelineTool:
    """Hunt wrapper: refuse a live or unbound command before the MCP call."""

    def __init__(self, inner: Any, roots: list[Path]) -> None:
        self._inner = inner
        self._roots = list(roots)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    async def ainvoke(self, payload: Any, config: Any = None, **kwargs: Any) -> Any:
        command = payload.get("command") if isinstance(payload, dict) else None
        if command is None and isinstance(payload, dict):
            args = payload.get("args")
            if isinstance(args, dict):
                command = args.get("command")
        from nexus.tools.windows import case_pipeline_refusal

        if isinstance(command, str):
            try:
                parts = shlex.split(command)
            except ValueError:
                parts = command.split()
        elif isinstance(command, list):
            parts = [str(part) for part in command]
        else:
            parts = []
        reason = case_pipeline_refusal(parts[0] if parts else "", parts, self._roots)
        if reason:
            return {"success": False, "error": reason, "refused": "case-pipeline"}
        if config is None:
            return await self._inner.ainvoke(payload, **kwargs)
        return await self._inner.ainvoke(payload, config, **kwargs)


def timeout_for_bytes(
    nbytes: int,
    *,
    base: int = 600,
    per_mb: int = 30,
    cap: int = 3600,
) -> int:
    """Scale a parser timeout from input size. Floor ``base``, ceiling ``cap``.

    Large RDP ``Cache0000.bin`` files and dirty ESE DBs must not share the
    default 600s with a 4 KB prefetch CSV.
    """
    try:
        n = max(0, int(nbytes))
    except (TypeError, ValueError):
        n = 0
    mb = n // (1024 * 1024)
    return min(cap, max(base, base + mb * per_mb))


def _mftecmd_timeout(nbytes: int) -> int:
    """MFTECmd's budget for the bytes it reads, the same on the drive-tree and the single-file paths (D288).

    D288 found two paths giving one parser different budgets, and a fixed one killing it on large inputs. A `$LogFile`
    or `$J` job reads its `-m` `$MFT` too, so the caller counts both. The short base is the `$I30` hang rule (one 4 KB
    `$I30` looped MFTECmd 2026.5.0 at 100% CPU, CASE-4EFD5EB2): a hang costs minutes. Measured on T06 (2026-10-24):
    a 43 MB `$LogFile` with its 491 MB `$MFT` took 22 s with MFTECmd 2026.10.2.
    """
    return timeout_for_bytes(nbytes, base=240, per_mb=30, cap=1800)


def _bytes_of(*paths: Path | None) -> int:
    total = 0
    for path in paths:
        if path is None:
            continue
        try:
            total += path.stat().st_size
        except OSError:
            continue
    return total


def _volume_mft(path: Path) -> Path | None:
    """The `$MFT` of the volume an NTFS metadata file came from, when it sits where NTFS keeps it.

    `$LogFile` and `$MFT` are in the volume root; `$J` is in `$Extend`. MFTECmd resolves a `$LogFile`'s or a `$J`'s
    paths from that `$MFT` with `-m` (pinned README at 2919ded: "Use the $MFT and $J of the same volume, collected at
    the same time"). A `$MFT` anywhere else belongs to another volume or collection and is not used.
    """
    parent = path.parent
    root = parent.parent if parent.name.lower() == "$extend" else parent
    try:
        for child in root.iterdir():
            if child.name.lower() == "$mft" and child.is_file() and child.stat().st_size > 0:
                return child
    except OSError:
        return None
    return None


def _mftecmd_metafile_job(metafile: Path, out: Path, csv_name: str) -> tuple[list[str], int]:
    """MFTECmd's argv and budget for a `$LogFile` or `$J`, with `-m` when its volume's `$MFT` is beside it."""
    argv = ["mftecmd", "-f", str(metafile)]
    mft = _volume_mft(metafile)
    if mft is not None:
        argv += ["-m", str(mft)]
    return argv + ["--csv", str(out), "--csvf", csv_name], _mftecmd_timeout(_bytes_of(metafile, mft))


def _evtxecmd_timeout_for_bytes(nbytes: int) -> int:
    """Budget an EvtxECmd directory pass by the bytes it must parse (D315).

    A 372-file S08 collection totals 3.29 GiB and exceeded the planner's flat
    1,800 s limit. At roughly 0.5 s/MiB on the completed S08 directory passes,
    one second per MiB leaves a 2x throughput margin without imposing the same
    hour-long timeout on small EVTX sets.
    """
    return timeout_for_bytes(nbytes, base=300, per_mb=1, cap=7200)


def _evtxecmd_timeout(evtx_dir: Path) -> int:
    """Use the aggregate size of every top-level EVTX file in a directory."""
    total_bytes = 0
    try:
        for evtx in evtx_dir.glob("*.evtx"):
            if not evtx.is_dir():
                total_bytes += evtx.stat().st_size
    except OSError:
        # An incomplete size scan must not under-budget a large folder.
        return 7200
    return _evtxecmd_timeout_for_bytes(total_bytes)




def _stem(evidence: Path) -> str:
    """A filesystem-safe output stem for a per-file parser invocation.

    Distinct sources must not share a ``--csvf`` name (Zimmerman tools write it
    verbatim, so a shared name means silent overwrite). The stem alone is not
    enough when two evidence roots hold the same filename — two staged machines
    both ship a ``NTUSER.DAT`` — so a short hash of the *absolute* path is
    appended whenever the bare stem would not already be unique.
    """
    raw = evidence.stem.strip() or "artifact"
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("._-") or "artifact"
    digest = hashlib.sha1(str(evidence.resolve()).encode("utf-8", "replace")).hexdigest()[:8]
    return f"{safe[:60]}-{digest}"


_SQLITE_COMPANIONS = ("-wal", "-shm", "-journal")


def _staged_sqlite(db: Path, extractions: Path) -> Path:
    """A copy of a SQLite database with its write-ahead log, shared memory and journal, for a tool to read (D291).

    WxTCmd deletes the ``-wal`` and ``-shm`` files of the ActivitiesCache.db it opens (measured 2026-10-18 on two
    real databases): with a log that holds pages it would first checkpoint them into the database, and either way the
    evidence is changed. Evidence is read only, so the tool reads this copy, beside the run's other staged inputs
    (``_staged``, never indexed); each run copies afresh, so a staged copy is never a previous run's.
    """
    digest = hashlib.sha1(str(db.resolve()).encode("utf-8", "replace")).hexdigest()[:10]
    work = extractions / "_staged" / "sqlite" / f"{db.stem}-{digest}"
    work.mkdir(parents=True, exist_ok=True)
    for f in (db, *(db.with_name(db.name + suffix) for suffix in _SQLITE_COMPANIONS)):
        target = work / f.name
        if f.is_file():
            shutil.copyfile(f, target)
        elif target.is_file():
            target.unlink()  # a companion the evidence no longer has is not this run's input
    return work / db.name


def _copy_ese_siblings(src_dir: Path, work: Path, prefixes: tuple[str, ...]) -> None:
    """Copy ESE database + log siblings onto a writable local workdir, starting from an empty one.

    A replay writes new log generations into the workdir. A second staging over the same folder (a lane
    retry in the same run) would replay over the first attempt's leftovers: on CASE-C5B04D31 the leftover
    SRU03FBB.log made the replay fail with JET_errInvalidLogSequence (-515), so srumecmd read a dirty
    database (2026-10-11). The workdir is the lane's own copy, never evidence, so it is emptied first.
    Any other folder is refused.
    """
    if work.exists():
        if not (work.name == "workdir" or work.name.endswith("-workdir")):
            raise OSError(f"refusing to empty {work}: it is not a lane workdir")
        shutil.rmtree(work)
    work.mkdir(parents=True)
    prefs = tuple(p.upper() for p in prefixes)
    for src in src_dir.iterdir():
        if not src.is_file():
            continue
        if not any(src.name.upper().startswith(p) for p in prefs):
            continue
        dst = work / src.name
        shutil.copy2(src, dst)
        with contextlib.suppress(OSError):
            os.chmod(dst, 0o666)


# Microsoft ESE file names: a three-character base, optional five/eight hex
# generation digits, and legacy .log or modern .jtx. Temporary/reserve files and
# database names do not identify another recovery family.
# https://learn.microsoft.com/en-us/windows/win32/extensible-storage-engine/extensible-storage-engine-files
_ESE_TRANSACTION_LOG = re.compile(r"([a-z0-9]{3})(?:[0-9a-f]{5}|[0-9a-f]{8})?\.(?:log|jtx)", re.I)


def _esentutl_replay(work: Path) -> list[dict[str, Any]]:
    """Replay the transaction logs in the work copy (esentutl /r), with no repair and no ignored logs.

    Operator decision 2026-10-11: the lane does not run ``/p`` (repair, which can discard data) or
    ``/i`` (a replay that ignores missing logs, the same kind of loss). A replay that cannot finish
    leaves the copy as it is, and the tool that reads it reports what it can and cannot read. Only the
    copy is touched, never the evidence. Missing esentutl is a warning, not SKIP.

    The log records the database's original location, which is not the work copy. Without the log,
    system and database folders, the replay stops with JET_errAttachedDatabaseMismatch (-1216) and the
    database stays dirty (srumecmd on CASE-C5B04D31). With them the replay completes: tested on copies
    of the SRUM and Windows Search databases (2026-10-11).
    """
    outcomes: list[dict[str, Any]] = []

    def bounded_text(value: Any) -> str:
        if isinstance(value, bytes):
            text = value.decode("utf-8", errors="replace")
        else:
            text = str(value or "")
        text = _ANSI_RE.sub("", text).strip()
        return text[-2000:]

    log_bases = sorted({
        match.group(1).lower()
        for path in work.iterdir()
        if path.is_file() and (match := _ESE_TRANSACTION_LOG.fullmatch(path.name))
    })
    for base in log_bases:
        try:
            result = subprocess.run(
                ["esentutl.exe", "/r", base, f"/l{work}", f"/s{work}", f"/d{work}"],
                cwd=str(work),
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            outcome = {
                "log_base": base,
                "returncode": getattr(result, "returncode", None),
                "stdout": bounded_text(getattr(result, "stdout", "")),
                "stderr": bounded_text(getattr(result, "stderr", "")),
            }
            outcomes.append(outcome)
            if outcome["returncode"]:
                detail = "\n".join(part for part in (outcome["stdout"], outcome["stderr"]) if part)
                log.warning(
                    "esentutl replay for log base %s exited %s: %s",
                    base,
                    outcome["returncode"],
                    detail or "no stdout/stderr",
                )
        except (OSError, subprocess.TimeoutExpired) as exc:
            outcomes.append({"log_base": base, "error": str(exc)[:2000]})
            log.warning("esentutl replay failed for %s: %s", base, exc)
    return outcomes


def _ese_preflight(work: Path, database: Path) -> dict[str, Any]:
    """Persist actual recovery attempts and the independently read database state."""
    return {
        "esentutl_replay": _esentutl_replay(work),
        "state_after_replay": _ese_state(database),
    }


def _ese_preparation_note(preflight: dict[str, Any]) -> str:
    replay = preflight["esentutl_replay"]
    if not replay:
        recovery = "no transaction logs available"
    elif any(item.get("error") or item.get("returncode") != 0 for item in replay):
        recovery = "replay incomplete"
    else:
        recovery = "replay completed"
    return f"{recovery}; database state {preflight['state_after_replay'] or 'unreadable'}"


def _ese_state(database: Path) -> str:
    """The state esentutl /mh reports for a database (read only): Clean Shutdown, Dirty Shutdown, or ""."""
    try:
        out = subprocess.run(
            ["esentutl.exe", "/mh", str(database)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""
    for line in out.splitlines():
        if line.strip().startswith("State:"):
            return line.split(":", 1)[1].strip()
    return ""


def find_windows_root(evidence: Path) -> Path | None:
    """Locate a Windows image root (directory containing Windows/System32)."""
    if not evidence.exists():
        return None
    if (evidence / "Windows" / "System32").is_dir():
        return evidence
    if evidence.is_file():
        return None
    try:
        for candidate in evidence.iterdir():
            if candidate.is_dir() and (candidate / "Windows" / "System32").is_dir():
                return candidate
    except OSError:
        return None
    # one more level
    try:
        for candidate in evidence.rglob("System32"):
            if candidate.is_dir() and candidate.parent.name == "Windows":
                return candidate.parent.parent
            if len(candidate.parts) > 8:
                break
    except OSError:
        return None
    return None


def _windows_roots_for_paths(paths: Iterable[str | Path]) -> list[Path]:
    """Find each Windows image root the lane planned, including expanded archives.

    I1 can receive registered files nested inside a Windows image. In that case
    its root is discovered from the case evidence directory, so the completeness
    table must use the same bounded lookup.
    """
    roots: list[Path] = []
    seen: set[str] = set()
    for raw_path in paths:
        path = Path(raw_path)
        root = find_windows_root(path)
        if root is None and path.is_file():
            evidence_dir = next(
                (parent for parent in path.parents if parent.name.lower() == "evidence"),
                None,
            )
            if evidence_dir is not None:
                root = find_windows_root(evidence_dir)
        if root is None:
            continue
        key = os.path.normcase(os.path.abspath(root))
        if key in seen:
            continue
        seen.add(key)
        roots.append(root)
    return roots


def _artifact_completeness_for_paths(
    paths: Iterable[str | Path],
    scheduled_tools: set[str],
    ledger: list[dict[str, Any]] | None = None,
) -> list[dict[str, str]] | None:
    """Build coverage for all Windows roots in the lane's filtered plan paths."""
    roots = _windows_roots_for_paths(paths)
    if not roots:
        return None
    from nexus.langgraph.artifact_map import completeness_table, discover_windows_artifacts

    hits = [hit for root in roots for hit in discover_windows_artifacts(root)]
    return completeness_table(hits, scheduled_tools, ledger=ledger)


def _fs_safe(name: str) -> str:
    keep = []
    for ch in (name or "host").strip() or "host":
        keep.append(ch if ch.isalnum() or ch in "-_." else "-")
    return "".join(keep)[:80] or "host"


def _evtx_label(d: Path) -> str:
    if d.name.lower() == "wevtutil":
        return _fs_safe(d.parent.name or "wevtutil")
    if d.name.lower() == "logs" and d.parent.name.lower() == "winevt":
        return "winevt"
    return _fs_safe(d.name)


def find_evtx_dirs(evidence: Path) -> list[Path]:
    """Directories that contain ``*.evtx``.

    Prefers Stage 0 ``wevtutil`` exports on a live IR pack. Falls back to
    ``Windows/System32/winevt/Logs`` on a Windows image. Never creates dirs.
    """
    found: list[Path] = []
    seen: set[Path] = set()

    def add(d: Path) -> None:
        if not d.is_dir():
            return
        try:
            key = d.resolve()
        except OSError:
            return
        if key in seen:
            return
        try:
            if next(d.glob("*.evtx"), None) is None:
                return
        except OSError:
            return
        seen.add(key)
        found.append(d)

    if not evidence.exists() or evidence.is_file():
        return found

    add(evidence / "wevtutil")
    hosts = evidence / "hosts"
    if hosts.is_dir():
        try:
            for host in hosts.iterdir():
                if host.is_dir():
                    add(host / "wevtutil")
        except OSError:
            pass
    if found:
        return found

    root = find_windows_root(evidence)
    if root is not None:
        add(root / "Windows" / "System32" / "winevt" / "Logs")
    if found:
        return found

    # Generic fallback (Phase 4h): any directory under the evidence that
    # directly contains *.evtx — handles a plain folder of EVTX files (e.g. an
    # EVTX-ATTACK-SAMPLES folder) with no Stage-0 pack or Windows root.
    added = 0
    try:
        for candidate in sorted(evidence.rglob("*.evtx")):
            add(candidate.parent)
            added += 1
            if added >= 24:
                break
    except OSError:
        pass
    return found


def _zircolite_root() -> Path | None:
    """The folder of the installed Zircolite binary, which holds its rules and templates."""
    try:
        from nexus.tools.windows import _find_binary

        exe = _find_binary("zircolite")
    except Exception:  # noqa: BLE001
        return None
    return Path(exe).parent if exe else None


def _zircolite_template() -> Path | None:
    """Zircolite's own NDJSON export template: one JSON object per matched event, its values as the event holds them
    (D496). Its CSV export prefixes `'` to a value that starts with `=`, `+`, `-` or `@` and turns newlines into
    spaces (Zircolite 4.5.0 `zircolite/utils.py:549-568`), so the index read `'-` for an absent value and a flattened
    script block; its default JSON export is one array the row indexer cannot read as rows."""
    root = _zircolite_root()
    template = root / "templates" / "exportNDJSON.tmpl" if root else None
    return template if template is not None and template.is_file() else None


def _zircolite_rules() -> Path | None:
    """Zircolite's bundled Windows ruleset, preferring the high-confidence set.

    Zircolite ships its own compiled rules, so nothing external is required -
    which is why it can be scheduled without a rule-path precondition the way
    Chainsaw needs one.
    """
    root = _zircolite_root()
    if root is None:
        return None
    for rel in ("rules/rules_windows_generic_high.json",
                "rules/rules_windows_generic_medium.json",
                "rules/rules_windows_generic.json"):
        cand = root / rel
        if cand.is_file():
            return cand
    return None


def _lane_opted_in(name: str) -> bool:
    """Examiner opt-in for tools the default dead-box lane no longer runs.

    ``NEXUS_LANE_OPT_IN=chainsaw,zircolite,regripper`` (USBDeview is retired, TA-6). Absent means
    those jobs are not planned. Suzaku's EVTX row stays a skip: 2.x is cloud-only.
    """
    raw = os.environ.get("NEXUS_LANE_OPT_IN", "")
    chosen = {part.strip().lower() for part in raw.replace(";", ",").split(",") if part.strip()}
    return name.strip().lower() in chosen


def schedule_evtx_parsers(
    jobs: list[ToolJob],
    evtx_dirs: list[Path],
    extractions: Path,
) -> None:
    """N2: Hayabusa / Chainsaw / EvtxECmd against collected EVTX.

    Suzaku is skipped: 2.x is cloud-log only (``aws-ct-*``, ``azure-timeline``)
    and no longer ships a local EVTX timeline (found by the Phase 4f flow test).
    """

    def add(tool: str, argv: list[str], purpose: str, timeout: int = 600,
            *, optional_output: bool = False) -> None:
        jobs.append(ToolJob(
            host="windows",
            tool=tool,
            argv=argv,
            purpose=purpose,
            timeout=timeout,
            optional_output=optional_output,
        ))

    def skip(tool: str, reason: str) -> None:
        jobs.append(ToolJob(
            host="windows",
            tool=tool,
            argv=[],
            purpose="",
            status="SKIP",
            reason=reason,
        ))

    if not evtx_dirs:
        reason = "no *.evtx (Stage 0 wevtutil or image winevt/Logs)"
        skip("hayabusa", reason)
        skip("suzaku", reason)
        skip("chainsaw", reason)
        skip("zircolite", reason)
        skip("evtxecmd", reason)
        return

    mapping = sigma = None
    try:
        from nexus.collect.paths import chainsaw_mapping, chainsaw_sigma

        mapping, sigma = chainsaw_mapping(), chainsaw_sigma()
    except Exception:
        mapping = sigma = None

    many = len(evtx_dirs) > 1
    for evtx_dir in evtx_dirs:
        label = _evtx_label(evtx_dir)
        # EvtxECmd recursively enumerates its -d directory. Count the same
        # tree here so the ledger's expected input count matches the tool.
        n = len(list(evtx_dir.rglob("*.evtx")))
        hay_dir = extractions / "hayabusa" / label if many else extractions / "hayabusa"
        hay_dir.mkdir(parents=True, exist_ok=True)
        add(
            "hayabusa",
            [
                "hayabusa", "dfir-timeline", "-d", str(evtx_dir),
                "-o", str(hay_dir / "evtx-timeline.csv"),
                "-w", "-C", "-Q",
            ],
            f"EVTX timeline {label} ({n} logs)",
            1800,
        )
        # Suzaku 2.x is cloud-log only (aws-ct-*, azure-timeline); it no longer
        # ships a local EVTX timeline. Skip honestly instead of scheduling a
        # command the binary rejects.
        skip(
            "suzaku",
            f"Suzaku 2.x is cloud-log only (no local EVTX timeline) — {label}",
        )
        if _lane_opted_in("chainsaw") and mapping and sigma:
            cs_dir = extractions / "chainsaw" / label if many else extractions / "chainsaw"
            cs_dir.mkdir(parents=True, exist_ok=True)
            add(
                "chainsaw",
                [
                    "chainsaw", "hunt", str(evtx_dir),
                    "-s", str(sigma),
                    "--mapping", str(mapping),
                    "--csv", "--output", str(cs_dir),
                    "--skip-errors",
                ],
                f"Chainsaw hunt {label} ({n} logs)",
                1800,
            )
        ev_dir = extractions / "evtxecmd" / label if many else extractions / "evtxecmd"
        ev_dir.mkdir(parents=True, exist_ok=True)
        add(
            "evtxecmd",
            ["evtxecmd", "-d", str(evtx_dir), "--csv", str(ev_dir),
             "--dedupe", "false"],
            f"Parse all EVTX {label} ({n} logs)",
            _evtxecmd_timeout(evtx_dir),
        )
        # DeepBlueCLI runs once per channel file after this loop (WO-TA item 2), not per directory.
        # Zircolite against its own bundled Windows ruleset - it ships
        # rules/rules_windows_generic_high.json, so no external rule path is
        # needed. The ES-Mapping table lists it as its own EVTX pair.
        z_rules = _zircolite_rules() if _lane_opted_in("zircolite") else None
        z_template = _zircolite_template() if _lane_opted_in("zircolite") else None
        if _lane_opted_in("zircolite") and z_rules and z_template:
            z_out = extractions / "zircolite" / label if many else extractions / "zircolite"
            z_out.mkdir(parents=True, exist_ok=True)
            # One JSON line per matched EVENT, with the event's own fields as written, through Zircolite's own NDJSON
            # template (D496). The default JSON export is one pretty-printed array at detection level, which the row
            # indexer split into ~28 fragment lines per detection (R1); the CSV export was lossy. `--nolog` writes no
            # default detections file beside it, so the index reads each detection once.
            add(
                "zircolite",
                ["zircolite", "-e", str(evtx_dir), "-r", str(z_rules),
                 "--template", str(z_template), "--template-output", str(z_out / "zircolite.ndjson"),
                 "--nolog"],
                f"Zircolite detections {label} ({n} logs)",
                1800,
            )
        elif _lane_opted_in("zircolite"):
            skip("zircolite", "bundled Windows ruleset or templates/exportNDJSON.tmpl not found under "
                              "Tools/windows/extra/zircolite")

    # Examiner-only support is retained outside this automatic lane. Do not
    # infer channel absence from filenames or probe an unused executable.
    skip("deepbluecli", _DEFAULT_OPTIONAL_TOOL_SKIP_REASONS["deepbluecli"])

    if not _lane_opted_in("chainsaw"):
        skip("chainsaw", "not in the default lane; set NEXUS_LANE_OPT_IN=chainsaw")
    elif not mapping or not sigma:
        skip(
            "chainsaw",
            "needs mappings/sigma-event-logs-all.yml and a sigma/ rules tree "
            "(Tools/windows/extra/chainsaw)",
        )
    if not _lane_opted_in("zircolite"):
        skip("zircolite", "not in the default lane; set NEXUS_LANE_OPT_IN=zircolite")


def _plan_single_artifact(
    evidence: Path, extractions: Path, *, out_name: str | None = None
) -> list[ToolJob]:
    """Schedule the matching parser for a single file / plain artifact folder.
    Phase 4h: examiners register whatever they have — a lone prefetch file, a
    hive, an MFT, or a folder of artifacts — and the lane must know which tool
    parses it. Commands mirror the host-plan argv.

    ``out_name`` overrides the per-file output stem for tools that write
    ``--csvf <name>.csv``; the folder dispatch passes a unique name when two
    files in one folder share a stem (two ``ActivitiesCache.db`` copies), so
    one file's rows cannot overwrite the other's.
    """
    jobs: list[ToolJob] = []

    def add(tool: str, argv: list[str], purpose: str, timeout: int = 600,
            *, optional_output: bool = False, source: str = "",
            preflight: dict[str, Any] | None = None) -> None:
        jobs.append(ToolJob(
            host="windows", tool=tool, argv=argv, purpose=purpose, timeout=timeout,
            optional_output=optional_output, source=source, preflight=preflight or {},
        ))

    def skip(tool: str, reason: str) -> None:
        jobs.append(ToolJob(
            host="windows", tool=tool, argv=[], purpose="",
            status="SKIP", reason=reason,
        ))

    def out_dir(name: str) -> Path:
        d = extractions / name
        d.mkdir(parents=True, exist_ok=True)
        return d

    if evidence.is_file() and _is_all_zero(evidence):
        # No evidence content exists; never hand it to a parser. MFTECmd loops
        # forever on an all-zero $I30 and rbcmd/recmd write empty shells whose
        # OK rows imply a parse happened. One honest row says what is true.
        jobs.append(ToolJob(
            host="windows", tool=NOTE_EMPTY, argv=[], status="SKIP",
            purpose="empty artifact",
            reason=(
                f"{evidence.name} is {evidence.stat().st_size} bytes of zeros "
                f"- nothing to parse"
            ),
        ))
        return jobs

    if evidence.is_dir():
        if _looks_like_browser_profile(evidence):
            # Hindsight takes a profile directory (`-i <dir> -o <name>`, verified
            # from its usage). It belongs in the directory branch: a profile is a
            # folder, and the file branch is never reached for one.
            d = out_dir("hindsight")
            add("hindsight", [_python_script("hindsight"), "-i", str(evidence),
                              "-o", str(d / _stem(evidence)), "-f", "jsonl"],
                f"Browser profile ({evidence.name})", 1800)
            return jobs
        try:
            top_files = sorted(
                (p for p in evidence.iterdir() if p.is_file() and not p.name.startswith(".")),
                key=lambda p: (p.name.casefold(), str(p)),
            )
        except OSError:
            top_files = []

        # Classify names before extensions. A Recycle Bin $I record can have
        # any original extension (including .lnk or .pf), so folder dispatch
        # must claim these records before PECmd/LECmd consider the suffix.
        recycle_files = [p for p in top_files if _artifact_class(p) == "recycle"]
        handled_files: set[Path] = set()
        if recycle_files:
            d = out_dir("rbcmd")
            add(
                "rbcmd",
                ["rbcmd", "-d", str(evidence), "--csv", str(d)],
                "Recycle Bin records (folder)",
                300,
            )
            handled_files.update(recycle_files)

        prefetch_files = [
            p for p in top_files
            if p.suffix.lower() == ".pf" and _artifact_class(p) != "recycle"
        ]
        # A directory-mode parser sees every matching suffix in the folder.
        # If a $I record shares that suffix, leave the real files for the
        # per-file planner so the $I record cannot leak into PECmd.
        if prefetch_files and not any(p.suffix.lower() == ".pf" for p in recycle_files):
            d = out_dir("pecmd")
            add(
                "pecmd",
                ["pecmd", "-d", str(evidence), "--csv", str(d), "--csvf", "prefetch.csv"],
                "Prefetch execution evidence (folder)",
            )
            handled_files.update(prefetch_files)

        lnk_files = [
            p for p in top_files
            if p.suffix.lower() == ".lnk" and _artifact_class(p) != "recycle"
        ]
        # LECmd's directory mode also sees $I*.lnk files. Use the folder batch
        # only when every .lnk in it is a real shortcut; otherwise the true
        # shortcuts go through the per-file planner and $I records stay with
        # the single RBCmd folder job above.
        if lnk_files and not any(p.suffix.lower() == ".lnk" for p in recycle_files):
            d = out_dir("lecmd")
            add(
                "lecmd",
                ["lecmd", "-d", str(evidence), "--csv", str(d), "--csvf", "lecmd.csv"],
                "LNK files (folder)",
                300,
            )
            handled_files.update(lnk_files)

        if evidence.name.lower() in ("automaticdestinations", "customdestinations"):
            jump_files = [p for p in top_files if _artifact_class(p) == "jumplist"]
            if jump_files:
                d = out_dir("jlecmd")
                add(
                    "jlecmd",
                    ["jlecmd", "-d", str(evidence), "--csv", str(d), "--csvf", "jlecmd.csv"],
                    "Jump Lists (folder)",
                    300,
                )
                handled_files.update(jump_files)

        # Registered browser roots commonly contain profiles one level down
        # (Chrome/Default, Edge/Profile 1, Firefox/Profiles/<name>). Dispatch
        # each profile as a directory before planning its files individually.
        profile_dirs: list[Path] = []
        try:
            candidates = sorted(
                (p for p in evidence.rglob("*") if p.is_dir()),
                key=lambda p: (len(p.parts), str(p).casefold()),
            )
        except OSError:
            candidates = []
        for candidate in candidates:
            if not _looks_like_browser_profile(candidate):
                continue
            if any(candidate.is_relative_to(parent) for parent in profile_dirs):
                continue
            profile_dirs.append(candidate)
        for profile in profile_dirs:
            d = out_dir("hindsight")
            profile_name = profile.relative_to(evidence).as_posix()
            add(
                "hindsight",
                [_python_script("hindsight"), "-i", str(profile),
                 "-o", str(d / _stem(profile)), "-f", "jsonl"],
                f"Browser profile ({profile_name})",
                1800,
            )

        # Sweep R7-R16 (2026-09-30): a folder of one format (jumplists/,
        # thumbcache/, srum/, rdp/, setupapi/, samples/, activitiescache/)
        # matched none of the handlers above and was SKIPped as "no recognized
        # evidence shape" although the per-file branches parse every one of
        # them. Dispatch the folder's files through the single-file planner and
        # dedupe **real jobs** by (tool, argv) - a per-folder invocation
        # (bmc-tools -s <dir>) is then scheduled once, not once per cache file.
        # SKIP rows are never deduped: each names its own file.
        files: list[Path] = []
        for p in evidence.rglob("*"):
            if not p.is_file() or p.name.startswith("."):
                continue
            if p in handled_files:
                continue
            if any(p.is_relative_to(profile) for profile in profile_dirs):
                continue
            files.append(p)
        if files:
            stems: dict[str, int] = {}
            for p in files:
                stems[p.stem.lower()] = stems.get(p.stem.lower(), 0) + 1
            used: dict[str, int] = {}
            dispatched: list[ToolJob] = []
            seen: set[tuple[str, tuple[str, ...]]] = set()
            for p in files:
                name_override = None
                if stems.get(p.stem.lower(), 0) > 1:
                    used[p.stem.lower()] = used.get(p.stem.lower(), 0) + 1
                    name_override = f"{p.stem}_{used[p.stem.lower()]}"
                for job in _plan_single_artifact(p, extractions, out_name=name_override):
                    if job.status != "SKIP":
                        key = (job.tool, tuple(job.argv))
                        if key in seen:
                            continue
                        seen.add(key)
                    dispatched.append(job)
            if dispatched:
                # Preserve any folder-batch jobs above while adding every
                # unhandled sibling's per-file plan.
                return [*jobs, *dispatched]
        return jobs

    if not evidence.is_file():
        return jobs

    name = evidence.name.lower()
    suffix = evidence.suffix.lower()

    # Classes that must be decided before the extension branches. A Recycle Bin
    # `$I0JIS5M.lnk` ends in `.lnk` and is not a shortcut: the `.lnk` branch
    # claimed it and LECmd reported target fields that do not exist.
    _cls = _artifact_class(evidence)
    if _cls == "recycle":
        d = out_dir("rbcmd")
        add("rbcmd", ["rbcmd", "-f", str(evidence), "--csv", str(d),
                      "--csvf", f"{(out_name or _stem(evidence))}.csv"],
            f"Recycle Bin record ({evidence.name})", 300)
        return jobs

    # Per-source CSV names. Several registered artifacts each get their own job
    # (one .pf, one .lnk, one hive), and Zimmerman tools write `--csvf <name>`
    # verbatim — so a fixed name means every job after the first OVERWRITES the
    # previous one and all but the last file's rows are silently lost. The
    # batch path is safe (one invocation covers a folder); these per-file jobs
    # must not share an output name.
    if suffix == ".pf":
        d = out_dir("pecmd")
        add("pecmd", ["pecmd", "-f", str(evidence), "--csv", str(d), "--csvf", f"{(out_name or _stem(evidence))}.csv"],
            "Prefetch execution evidence")
    elif suffix == ".lnk":
        d = out_dir("lecmd")
        add("lecmd", ["lecmd", "-f", str(evidence), "--csv", str(d), "--csvf", f"{(out_name or _stem(evidence))}.csv"],
            "LNK target/usage", 300)
    elif suffix in (".ost", ".pst"):
        # An Outlook store registered on its own (sample S09's Email folder) is
        # the store the drive-tree plan reads under Users: the same job (D280).
        if not _windows_tool_available("pff-ost"):
            jobs.append(ToolJob(
                host="windows", tool="pff-ost", argv=[], purpose=f"Outlook store {evidence.name} (libpff)",
                status="BLOCKED",
                reason="pff-ost not installed: the evidence is present and was not examined. "
                       "Run tools/fetch-windows-tools.ps1 then nexus doctor",
            ))
            return jobs
        d = out_dir("email")
        add("pff-ost", ["pff-ost", str(evidence), str(d / f"{_unique_name(evidence)}.csv")],
            f"Outlook store {evidence.name} (libpff)", 1800)
    elif name.startswith("$mft") or suffix == ".mft":
        d = out_dir("mftecmd")
        add("mftecmd", ["mftecmd", "-f", str(evidence), "--csv", str(d), "--csvf", f"{(out_name or _stem(evidence))}.csv"],
            "MFT file system timeline", 1800)
    elif name.startswith("amcache"):
        argv, preflight = _amcacheparser_job(evidence, out_dir("amcache"), f"{(out_name or _stem(evidence))}.csv")
        add("amcacheparser", argv, "Amcache application execution", 300, preflight=preflight)
    elif suffix == ".exe":
        # Malware samples / dropped binaries: hash + version + strings. The
        # VirusTotal probe (`-vt`) sends the sample hash to a third party and is
        # therefore opt-in (NEXUS_SIGCHECK_VT=1) - offline-first by default.
        d = out_dir("sigcheck")
        argv = ["sigcheck", "-nobanner", "-a", "-h", "-s"]
        if os.environ.get("NEXUS_SIGCHECK_VT", "").strip().lower() in {"1", "true", "yes"}:
            argv.append("-vt")
        argv.append(str(evidence))
        add("sigcheck", argv, f"File identity ({evidence.name})", 300)
    elif name.startswith(("thumbcache_", "iconcache_")) and suffix == ".db":
        # thumbcache_viewer_cmd is NOT a Zimmerman CSV tool — it writes a report
        # tree into -o, and -c adds the CSV. Without -c it prints its usage
        # banner and exits 0, which is how this format produced ten OK jobs and
        # zero evidence in the first sweep.
        #
        # `-t` is the single-file flag. `-d` means "load a DIRECTORY of
        # databases", so passing a db file with -d made the tool open nothing
        # and exit 0 with no output (found on iconcache_16.db, CASE-BC13CCC9,
        # 2026-09-29; `-t` produces report_*.csv plus extracted thumbnails).
        #
        # The index/pointer companion is not a thumbnail cache at all:
        # thumbcache_viewer answers "The file is not a thumbcache database."
        # and writes nothing (sweep R10 re-run, thumbcache_idx.db -> the only
        # remaining FAIL row). SKIP at plan time, keyed on the file NAME and
        # never on that tool message - a truncated real cache prints the same
        # line, and it must keep failing the gate as unparsed instead of being
        # masked as "nothing here".
        if name.endswith("_idx.db"):
            jobs.append(ToolJob(
                host="windows", tool="thumbcache_viewer", argv=[], status="SKIP",
                purpose=f"Thumbcache index ({evidence.name})",
                reason=(
                    f"{evidence.name} is the cache index/pointer companion "
                    f"- no thumbnail entries to extract (the sibling "
                    f"thumbcache_*.db / iconcache_*.db caches carry the entries)"
                ),
            ))
        else:
            d = out_dir("thumbcache")
            reports = d / _stem(evidence)
            add("thumbcache_viewer",
                ["thumbcache_viewer_cmd", "-t", str(evidence), "-o", str(reports), "-c"],
                f"Thumbcache entries ({evidence.name})", 300)
    elif name.startswith(("ntuser", "usrclass")) and suffix in (".dat", ""):
        # Shellbags occur in both NTUSER.DAT and UsrClass.dat. SBECmd scans a
        # *directory* of hives (`-d <dir> --csv <dir>`), so isolate this
        # registered hive in the run before passing its directory.
        stage_name = f"stage-{_stem(evidence)}"
        jobs.append(_sbecmd_hive_job(
            evidence,
            extractions,
            stage_name=stage_name,
            output_name=f"{(out_name or _stem(evidence))}.csv",
            purpose=f"Shellbags ({evidence.name})",
            timeout=900,
        ))
    elif _artifact_class(evidence) == "timeline":
        # WxTCmd does NOT accept --csvf (verified 2026-09-30: it exits 0 with
        # "Unrecognized command or argument '--csvf'" and writes nothing). Two
        # ActivitiesCache.db copies would collide inside one --csv dir, so each
        # file gets its own output directory instead.
        d = out_dir("wxtcmd") / (out_name or _stem(evidence))
        d.mkdir(parents=True, exist_ok=True)
        add("wxtcmd", ["wxtcmd", "-f", str(_staged_sqlite(evidence, extractions)), "--csv", str(d)],
            "Windows Timeline activities", 600, source=str(evidence))
    elif _artifact_class(evidence) == "browser_sqlite":
        d = out_dir("sqlecmd")
        # SQLECmd works once the current build is used. The bundle's 2022 copy
        # reports "Syntax error" on 7 of its 125 .smap maps and produced no output
        # at all for a Chrome `History` - with the net9 build the same run gives
        # 0 syntax errors and three CSVs (HistoryVisits 167 rows, KeywordSearches
        # 13, Downloads 4). The old binary could not read the newer map files.
        d = out_dir("sqlecmd")
        add("sqlecmd", ["sqlecmd", "-f", str(evidence), "--csv", str(d)],
            f"Browser SQLite ({evidence.name})", 900)
    elif _artifact_class(evidence) == "bits":
        # Stage and replay the ESE copy before parsing. BitsParser defaults to
        # active records only; --carvedb also searches the queue database for
        # deleted BITS records. An empty result is ambiguous, so it must remain
        # a visible failure rather than being reported as an empty queue.
        d = out_dir("bitsparser")
        work = d / f"{_stem(evidence)}-workdir"
        try:
            _copy_ese_siblings(evidence.parent, work, ("QMGR", "EDB"))
            staged = work / evidence.name
            preflight = _ese_preflight(work, staged)
            if staged.is_file():
                add("bitsparser", ["bitsparser", "-i", str(staged), "--carvedb",
                                   "-o", str(d / f"{_stem(evidence)}.json")],
                    f"BITS job queue ({evidence.name}, staged copy, {_ese_preparation_note(preflight)})",
                    timeout_for_bytes(staged.stat().st_size),
                    source=str(evidence), preflight=preflight)
            else:
                jobs.append(ToolJob(
                    host="windows", tool="bitsparser", argv=[], status="SKIP",
                    purpose=f"BITS job queue ({evidence.name})",
                    reason=f"staged {evidence.name} missing after copy",
                ))
        except OSError as exc:
            jobs.append(ToolJob(
                host="windows", tool="bitsparser", argv=[], status="SKIP",
                purpose=f"BITS job queue ({evidence.name})",
                reason=f"could not stage {evidence.name}: {exc}",
            ))
    elif _artifact_class(evidence) == "logfile":
        # TA-Z (operator OD-T13, 2026-10-24): MFTECmd 2026.10 parses `$LogFile`, one row per log record ordered by
        # LSN, and with `-m` names each operation's target path from the volume's `$MFT` (pinned README at 2919ded,
        # "$LogFile"). Its own folder keeps these rows apart from the `$MFT` table; the family is MFTECmd's.
        argv, budget = _mftecmd_metafile_job(evidence, out_dir("mftecmd-logfile"),
                                             f"{(out_name or _stem(evidence))}.csv")
        add("mftecmd", argv, f"NTFS $LogFile ({evidence.name})", budget)
    elif _artifact_class(evidence) == "ntfs_meta":
        d = out_dir("mftecmd")
        # Timeout scales with size but starts short: one specific 4 KB $I30
        # (Users\fredr\OneDrive\Screenshots\$I30) sends MFTECmd 2026.5.0 into
        # an infinite loop at 100% CPU while its identically-sized sibling
        # parses in under a second (CASE-4EFD5EB2, 2026-09-29). A hang must
        # cost minutes, not the 30-minute ceiling.
        if name == "$j":
            # A `$J` takes its volume's `$MFT` (`-m`): MFTECmd 2026.10 then names each record's parent as it was when
            # the record was written, where the `$MFT` alone gives today's location (pinned README, "$J paths"). Its
            # own folder, as on the drive-tree path, keeps the `-m` by-product apart (tool_output_policy).
            argv, budget = _mftecmd_metafile_job(evidence, out_dir("mftecmd-usn"), f"{_stem(evidence)}.csv")
            add("mftecmd", argv, f"NTFS metadata ({evidence.name})", budget)
        else:
            add("mftecmd", ["mftecmd", "-f", str(evidence), "--csv", str(d),
                            "--csvf", f"{_stem(evidence)}.csv"],
                f"NTFS metadata ({evidence.name})",
                _mftecmd_timeout(evidence.stat().st_size))
    elif (
        _artifact_class(evidence) == "registry_hive"
        # SYSTEM/SOFTWARE/SAM/SECURITY are handled by the branch above, which
        # also schedules the AppCompatCache parse for SYSTEM. Letting the generic
        # branch claim them dropped that job silently.
        and not _has_specific_hive_handler(_hive_kind(evidence))
    ):
        # Cut a RECmd batch for this hive by name; the batch path is how recmd
        # is meant to be driven and a bare -f fails with "One of the following
        # switches is required".
        batch = _recmd_batch_for(evidence)
        d = out_dir("recmd")
        if not batch:
            jobs.append(ToolJob(
                host="windows", tool="recmd", argv=[], status="SKIP",
                purpose=f"Registry hive ({evidence.name})",
                reason=f"RECmd .reb batch not found for {evidence.name}",
            ))
            return jobs
        add("recmd", ["recmd", "-f", str(evidence), "--bn", str(batch),
                      # --nl lets RECmd process a dirty hive whose transaction
                      # logs are absent; without it it aborts with 0 output
                      # (found on the DEFAULT hive, CASE-4BA41128, 2026-09-29).
                      "--nl", "true",
                      "--csv", str(d), "--csvf", f"{_stem(evidence)}.csv"],
            f"Registry hive ({evidence.name})")
        # RegRipper is examiner opt-in (NEXUS_LANE_OPT_IN=regripper). RECmd is
        # the default hive parse.
        if _lane_opted_in("regripper"):
            out_dir("regripper")
            add("regripper", ["rip", "-r", str(evidence), "-f", _regripper_profile(_hive_kind(evidence) or name)],
                f"RegRipper plugins ({evidence.name})", 600)
    elif _artifact_class(evidence) == "jumplist":
        d = out_dir("jlecmd")
        add("jlecmd", ["jlecmd", "-f", str(evidence), "--csv", str(d),
                       "--csvf", f"{(out_name or _stem(evidence))}.csv"],
            f"Jump list ({evidence.name})", 300)
    elif _is_wmi_repository(name):
        # Both encodings, because OBJECTS.DATA mixes them and neither pass is a
        # superset. Measured on the real 31 MB repository:
        #     plain  -> 14.36 MB, __EventFilter 4x, CommandLineEventConsumer 14x
        #     -u     ->  0.71 MB, __EventFilter 0x, CommandLineEventConsumer 0x
        # The class names that carry WMI persistence are ASCII. I first ran only
        # `-u`, reasoning from the task XML where UTF-16 is right, and it hid
        # every persistence class the routing was added to surface - while the
        # ledger said OK and the index held 22,883 rows. Two jobs cost one extra
        # pass over a local file and remove the guess.
        d = out_dir("wmi")
        add("strings", ["strings64", "-nobanner", str(evidence)],
            f"WMI repository strings, ascii ({evidence.name})", 900)
        add("strings", ["strings64", "-u", "-nobanner", str(evidence)],
            f"WMI repository strings, utf16 ({evidence.name})", 900)
    elif _task_xml_kind(evidence) == "task":
        # WO-8: a well-formed task definition goes to the I1 importer lane,
        # which parses the XML into typed fields (uri / author / registration
        # date / principal / actions / triggers). strings64 is only the
        # fallback for XML the importer cannot parse — the reason says so.
        if _task_xml_parses(evidence):
            skip("strings",
                 f"Scheduled task XML - parsed by the importer lane ({evidence.name[:40]})")
        else:
            d = out_dir("tasks")
            add("strings", ["strings64", "-u", "-nobanner", str(evidence)],
                f"Scheduled task XML unparsable - strings fallback ({evidence.name[:40]})",
                300)
    elif _is_history_text(name):
        # No parser exists, so stage the content verbatim. strings keeps the
        # lines intact and drops binary noise from a UTF-16 history file.
        d = out_dir("history")
        add("strings", ["strings64", "-nobanner", str(evidence)],
            f"Console/shell history ({evidence.name})", 300)
    elif name.startswith("setupapi"):
        # setupapi.dev.log is plain text; stage it verbatim so the indexer and
        # the analyst can read the driver install history directly.
        d = out_dir("setupapi")
        add("strings", ["strings64", "-nobanner", str(evidence)],
            f"Device install log ({evidence.name})", 300)
    elif _staged_support_dir(evidence):
        # No parser for these classes: BITS queue ESE companions, Defender
        # support logs (MPLog/MPDetection/robocopy), WPP trace binaries. The
        # alternative was what happened on CASE-BC13CCC9: the files were never
        # planned at all and the run still said complete.
        #
        # Two passes only for binary containers - a `-u` pass over pure ASCII
        # text extracts nothing, and recording that empty capture as a failure
        # would be wrong (measured 2026-09-29). Empty files get an honest SKIP.
        kind = _staged_support_dir(evidence)
        name_l = evidence.name.lower()
        if name_l == "edb.chk" or name_l.startswith("edbres"):
            jobs.append(ToolJob(
                host="windows", tool="strings", argv=[], status="SKIP",
                purpose=f"Staged {kind} artifact ({evidence.name[:40]})",
                reason=(
                    "ESE reserve/checkpoint companion - recovered into the BITS "
                    "queue by the staged-copy parse; holds no recoverable strings"
                ),
            ))
        elif evidence.stat().st_size < 8:
            jobs.append(ToolJob(
                host="windows", tool="strings", argv=[], status="SKIP",
                purpose=f"Staged {kind} artifact ({evidence.name[:40]})",
                reason=f"{evidence.name} is {evidence.stat().st_size} bytes - nothing to extract",
            ))
        else:
            d = out_dir("strings")
            add("strings", ["strings64", "-nobanner", str(evidence)],
                f"Staged {kind} strings, ascii ({evidence.name[:40]})", 600)
            if not _is_mostly_text(evidence) and _has_utf16_text(evidence):
                add("strings", ["strings64", "-u", "-nobanner", str(evidence)],
                    f"Staged {kind} strings, utf16 ({evidence.name[:40]})", 600)
    elif name.startswith("cache0") and name.endswith(".bin"):
        # bmc-tools (ANSSI) reconstructs the bitmap tiles. I first used strings
        # here on the assumption the catalogue had no RDP parser; it ships
        # bmc-tools, so the cache was being keyword-searched instead of
        # reconstructed and the recovered images were never recoverable.
        d = out_dir("rdp")
        add("bmc-tools", ["bmc-tools.py", "-s", str(evidence.parent), "-d", str(d)],
            f"RDP bitmap cache recovery ({evidence.name})", 1800)
    elif name.startswith("srudb.dat") or name == "sru.db":
        # SRUDB.dat is a live ESE database. SrumECmd refuses it in place
        # ("Cannot access file, the file is locked or in use"), so the single-file
        # path must stage it on a writable workdir with its log siblings, the
        # same way the batch path already does. The old `"sru" in name` also
        # matched the companions (SRU.log/chk/jrs) and scheduled SrumECmd on
        # non-databases - the folder dispatch (sweep R12) surfaced it.
        d = out_dir("srum")
        staged = evidence
        try:
            work = extractions / "_staged" / "sru"
            _copy_ese_siblings(evidence.parent, work, ("SRU",))
            candidate = work / evidence.name
            preflight = _ese_preflight(work, candidate)
            if candidate.is_file():
                staged = candidate
            else:
                jobs.append(ToolJob(
                    host="windows", tool="srumecmd", argv=[],
                    purpose=f"SRUM database ({evidence.name})", status="SKIP",
                    reason=f"could not stage {evidence.name} (ESE siblings not copied)",
                ))
                return jobs
        except Exception as exc:  # noqa: BLE001 - staging is best-effort, say so
            jobs.append(ToolJob(
                host="windows", tool="srumecmd", argv=[],
                purpose=f"SRUM database ({evidence.name})", status="SKIP",
                reason=f"ESE staging failed: {exc}"[:200],
            ))
            return jobs
        add("srumecmd", ["srumecmd", "-f", str(staged), "--csv", str(d)],
            f"SRUM database (staged copy, {_ese_preparation_note(preflight)})", 600,
            source=str(evidence), preflight=preflight)
    elif _hive_kind(evidence) in _NAMED_HIVE_KINDS:
        # The kind, not the name: NTUSER-fredr.DAT and S09's SYSTEM_clean are the
        # same hives as NTUSER.DAT and SYSTEM, and SYSTEM_clean needs the
        # AppCompatCache parse as much as SYSTEM does (D279).
        kind = _hive_kind(evidence)
        # RECmd needs a batch (--bn) or a search switch; single-hive runs without
        # it fail with "One of the following switches is required" (W2 finding).
        user_hive = kind in ("ntuser", "usrclass")
        batch = _find_recmd_user_batch() if user_hive else _find_recmd_batch()
        if not batch:
            jobs.append(ToolJob(
                host="windows", tool="recmd", argv=[],
                purpose=f"Registry hive ({evidence.name})",
                status="SKIP",
                reason=f"RECmd .reb batch not found for {evidence.name}",
            ))
        else:
            d = out_dir("recmd")
            add("recmd", ["recmd", "-f", str(evidence), "--bn", str(batch),
                         "--nl", "true",
                         "--csv", str(d), "--csvf", f"{_stem(evidence)}.csv"],
                f"Registry hive ({evidence.name})")
        # RegRipper applies to every hive, not only the ones the generic branch
        # handles. SYSTEM/SOFTWARE/SAM/SECURITY take the branch above, so without
        # this they got RECmd and no RegRipper - and the ES-Mapping table lists
        # RegRipper as its own tool/evidence pair.
        if _lane_opted_in("regripper"):
            out_dir("regripper")
            add("regripper", ["rip", "-r", str(evidence), "-f", _regripper_profile(kind)],
                f"RegRipper plugins ({evidence.name})", 600)
        if kind == "system":
            ad = out_dir("appcompat")
            add("appcompatcacheparser",
                ["appcompatcacheparser", "-f", str(evidence), "--csv", str(ad), "--csvf", f"{_stem(evidence)}.csv"],
                "Shimcache / AppCompat", 300)
    return jobs


# Artifact classes the pipeline can parse but was not routing. Each entry says
# what the file IS and which catalogue tool reads it; `_plan_single_artifact`
# below turns the class into a job.
#
# Found by running the recogniser over every class in the corpus rather than by
# reading the code: Chrome's `History`, a Recycle Bin `$I` record, the Windows
# Timeline database, a BITS queue and NTFS `$LogFile` were all arriving, none were
# recognised, and every one has a purpose-built parser already in the catalogue.
_CHROME_SQLITE = {
    "history", "history provider cache", "cookies", "login data", "web data",
    "top sites", "favicons", "network action predictor", "shortcuts",
    "visited links", "bookmarks",
}
_JUMPLIST_SUFFIXES = (".automaticdestinations-ms", ".customdestinations-ms")
_HIVE_NAMES = {"system", "software", "sam", "security", "default",
               "ntuser", "usrclass"}
# The hives with a branch of their own in `_plan_single_artifact` (SYSTEM also gets AppCompatCache).
_NAMED_HIVE_KINDS = ("system", "software", "sam", "security", "ntuser", "usrclass")


def _hive_kind_by_name(path: Path) -> str:
    """The hive kind a file's name gives (SYSTEM, NTUSER.DAT, NTUSER-fredr.DAT, UsrClass-srl-h.dat), or ""."""
    # `name.endswith(("", ...))` is ALWAYS true, which made the extension guard a
    # no-op and let the stem decide: `System.evtx` and `Security.evtx` were both
    # classified as registry hives, so an EVTX-only case scheduled RECmd and
    # RegRipper against Windows event logs and recorded `regripper OK` on a log
    # file - a false OK. Test the actual suffix.
    if path.suffix == "" or path.suffix.lower() in (".dat", ".hve", ".hive"):
        stem = path.name.lower().split(".")[0].split("-")[0]
        if stem in _HIVE_NAMES:
            return stem
    return ""


def _hive_kind_by_header(path: Path) -> str:
    """The hive kind a primary hive file records in its base block, "hive" when it names none, or "" for no hive.

    A primary hive starts with the base block: ``regf`` at 0, the file type at 0x1C (0 for the primary file; the
    transaction logs carry the same signature with type 1, 2 or 6) and, at 0x30, the last 32 characters of the hive's
    own path in UTF-16LE. An exported hive keeps that name whatever the file is called: sample S09's
    ``SOFTWARE_clean`` holds ``emRoot\\System32\\Config\\SOFTWARE`` and ``NTUSER.DAT_clean`` holds
    ``\\??\\C:\\Users\\fredr\\ntuser.dat`` (2026-10-18).
    """
    try:
        with path.open("rb") as fh:
            block = fh.read(0x70)
    except OSError:
        return ""
    if len(block) < 0x70 or block[:4] != b"regf" or int.from_bytes(block[0x1C:0x20], "little") != 0:
        return ""
    recorded = block[0x30:0x70].decode("utf-16-le", "replace").split("\x00")[0]
    leaf = recorded.replace("/", "\\").rsplit("\\", 1)[-1].lower().split(".")[0]
    return leaf if leaf in _HIVE_NAMES else "hive"


def _hive_kind(path: Path) -> str:
    """The registry hive kind of a file: by its name, else by its base block; "" when it is not a hive."""
    return _hive_kind_by_name(path) or (_hive_kind_by_header(path) if path.is_file() else "")


def _artifact_class(path: Path) -> str:
    """The artifact class of a file the extension/name rules do not cover.

    Returns "" when nothing recognises it. Kept as one function so the
    recogniser and the planner cannot disagree about what a file is - the
    previous arrangement (name rules in one place, planning in another) is how
    `$I30` came to be recognised but planned to nothing.
    """
    name = path.name.lower()
    suffix = path.suffix.lower()

    # `$I30` is an NTFS directory-index file, not a Recycle Bin `$I` record.
    # MFTECmd parses it (`-f` lists $MFT|$J|$Boot|$SDS|$I30). The recycle
    # earlier loose prefix test swallowed it, so seven directory-index files went to
    # rbcmd, produced header-only CSVs that were recorded OK, and contributed
    # zero indexed rows (CASE-4EFD5EB2, 2026-09-29).
    if name == "$i30":
        return "ntfs_meta"
    # Recycle Bin: $I followed by six characters carries original path and
    # deletion time. Its optional extension is the deleted item's extension.
    # $R files are the content and are not parsed as Recycle Bin metadata.
    recycle_stem = name.split(".", 1)[0]
    if recycle_stem.startswith("$i") and len(recycle_stem) == 8:
        return "recycle"
    if name.startswith("$r"):
        return "recycle_content"
    # Windows 10/11 Timeline.
    if name == "activitiescache.db":
        return "timeline"
    # Chrome/Edge/Brave History, Cookies, Login Data, Web Data, ...
    if name in _CHROME_SQLITE and suffix in ("", ".db", ".sqlite"):
        return "browser_sqlite"
    # BITS job queue.
    if name.startswith("qmgr") and suffix in (".db", ".dat"):
        return "bits"
    # NTFS metadata files, named without extensions.
    if name == "$logfile":
        return "logfile"
    if name in ("$boot", "$secure_$sds", "$j", "$extend"):
        return "ntfs_meta"
    # User and machine hives whose names carry a suffix (NTUSER-fredr.DAT).
    # Hives are exported with the user in the name: NTUSER-fredr.DAT,
    # UsrClass-srl-h.dat, or with no extension at all (the live hive names).
    if _hive_kind_by_name(path):
        return "registry_hive"
    if suffix in _JUMPLIST_SUFFIXES:
        return "jumplist"
    # RDP bitmap cache, named Cache0000.bin etc.
    if name.startswith("cache0") and suffix == ".bin":
        return "rdp"
    # A hive exported under a name of its own (SOFTWARE_clean, a case number) is
    # still a hive: its base block says so (D279).
    if path.is_file() and _hive_kind_by_header(path):
        return "registry_hive"
    return ""


# Recognised by name, not by extension: `random.txt` must stay unrecognised, or
# the lane invents a parser for every notes file on the host.
_HISTORY_TEXT_NAMES = (
    "consolehost_history.txt",       # PSReadLine
    "psreadline_history.txt",
    ".bash_history",
    "bash_history",
    ".sh_history",
    "sh_history",
    ".zsh_history",
    "zsh_history",
    ".python_history",
    "powershell_transcript",
    "wsmprovhost_history.txt",
    "history.txt",                   # PowerShell `Get-History | Out-File`
)


def _is_history_text(name: str) -> bool:
    """True for a named console/shell history artifact.

    Matched on the distinctive part of the name rather than by equality: an
    examiner exporting one user's history names the file after the user, so the
    real corpus holds `srl-h-ConsoleHost_history.txt` and not
    `ConsoleHost_history.txt`. A strict equality check recognised exactly the
    file nobody has, which is how the one artifact that records what a user
    typed ended up as a discovery SKIP.

    The names below are distinctive enough for containment to be safe:
    `consolehost_history`, `bash_history`, `zsh_history` and `psreadline` do not
    occur in the name of an unrelated file.
    """
    lowered = name.lower()
    return any(n in lowered for n in _HISTORY_TEXT_NAMES)


def _read_head(path: Path, n: int) -> bytes:
    """First ``n`` bytes of a file — never the whole file.

    Evidence can be a 20 GiB disk image; reading it into memory just to inspect
    its head is a memory bomb. Exposed live 2026-09-29 (G7): the planner sat at
    25 GB RSS and ~95% CPU while sniffing `dmz-www-disk.img` with
    ``read_bytes()[:limit]``.
    """
    with open(path, "rb") as fh:
        return fh.read(n)


def _decode_head(path: Path, limit: int = 4096) -> str:
    """First bytes of a file as text, handling the UTF-16LE BOM Windows uses.

    Scheduled-task definitions are UTF-16LE XML with no file extension, so a
    sniff for `<Task` in raw bytes finds nothing: every character is followed by
    a NUL. Decoding first is what makes the artefact recognisable at all.
    """
    try:
        raw = _read_head(Path(path), limit)
    except OSError:
        return ""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return raw.decode("utf-16", errors="replace")
        except (UnicodeDecodeError, LookupError):
            pass
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff") or b"\x00" in raw[:64]:
        try:
            return raw.decode("utf-16-le", errors="replace")
        except (UnicodeDecodeError, LookupError):
            pass
    return raw.decode("utf-8", errors="replace")


def _task_xml_kind(path: Path) -> str:
    """"task" for a Windows task definition, "" otherwise.

    Matched on content, not on the name: Windows stores task definitions with no
    file extension at all, so the only reliable signal is the document itself.
    Eight of these - the anchor artefacts of the whole case plan, carrying the
    Exec command and the Principal SID - were registered and skipped because a
    name-based recogniser had nothing to match on.
    """
    head = _decode_head(path)
    if not head:
        return ""
    # The wrapper and namespace appear within the first element of every
    # version of the schema.
    if "<Task" not in head:
        return ""
    if "schemas.microsoft.com/windows" not in head and "taskservice" not in head.lower():
        return ""
    return "task"


def _task_xml_parses(path: Path) -> bool:
    """True when the task definition is well-formed XML (WO-8).

    A parsable task is handled by the importer lane (typed fields +
    RegistrationInfo/Date); ``strings64`` is reserved for the unparsable
    fallback, and the ledger row says so.
    """
    from xml.etree import ElementTree as ET

    try:
        raw = path.read_bytes()
    except OSError:
        return False
    if len(raw) > 512 * 1024:  # far beyond any real task definition
        return False
    for encoding in ("utf-16", "utf-16-le", "utf-16-be", "utf-8-sig", "utf-8"):
        try:
            text = raw.decode(encoding)
        except (UnicodeDecodeError, UnicodeError, LookupError):
            continue
        try:
            ET.fromstring(text)
        except ET.ParseError:
            continue
        return True
    return False


# The WMI repository: OBJECTS.DATA plus its B-tree siblings. Recognised by name
# because they are raw ESE files with no self-describing header a sniff can use.
_WMI_REPOSITORY_NAMES = (
    "objects.data", "index.btr", "mapping1.map", "mapping2.map", "mapping3.map",
)


def _is_wmi_repository(name: str) -> bool:
    """True for a WMI repository file."""
    return name.lower() in _WMI_REPOSITORY_NAMES


_STAGED_SUPPORT_DIRS = (
    "bits", "defender", "support", "scans-history-service", "vss", "wer",
)


def _staged_support_dir(p: Path) -> str:
    """Name of a known staged-support parent directory, '' when not one.

    Files staged under bits/defender/vss/wer are the BITS ESE companions
    (edb*.log/.jrs/.chk, qmgr.jfm/.bak), Defender support logs (MPLog,
    MPDetection, robocopy) and WPP traces. None has a parser in the catalogue;
    the lane stages their strings so the content is reachable - and, above all,
    so they are PLANNED rather than silently dropped. On CASE-BC13CCC9
    (2026-09-29) 17 of 20 registered files were dropped this way: no job, no
    SKIP row, nothing read, while the run reported complete.
    """
    parent = p.parent.name.lower()
    return parent if parent in _STAGED_SUPPORT_DIRS else ""


def _is_all_zero(path: Path, sample: int = 65536) -> bool:
    """True when the head of the file is entirely zero bytes.

    An all-zero artifact holds no evidence, and running a parser on it is what
    sent MFTECmd 2026.5.0 into an infinite loop on a 4,096-byte $I30
    (CASE-4EFD5EB2, 2026-09-29 - verified 0 non-zero bytes; its 21.9%-non-zero
    twin parsed in under a second). Gate it at plan time with an honest SKIP.
    """
    try:
        head = _read_head(path, sample)
    except OSError:
        return False
    return bool(head) and not any(head)


def _has_utf16_text(path: Path, sample: int = 65536) -> bool:
    """True when the head of the file contains UTF-16-looking text spans.

    A `strings -u` pass is only scheduled when wide characters are actually
    present: over pure ASCII text or all-null ESE pages it extracts zero bytes,
    and the honest output check records that empty capture as a failure
    (measured 2026-09-29 on robocopy-scans.log and qmgr.jfm).
    """
    try:
        head = _read_head(path, sample)
    except OSError:
        return False
    pairs = 0
    for i in range(0, len(head) - 1, 2):
        lo, hi = head[i], head[i + 1]
        if (32 <= lo < 127 and hi == 0) or (lo == 0 and 32 <= hi < 127):
            pairs += 1
            if pairs >= 16:
                return True
    return False


def _is_mostly_text(path: Path, sample: int = 2048) -> bool:
    """True when the head of the file looks like plain text.

    Drives the staged-support routing: a `strings -u` pass over pure ASCII text
    yields zero bytes, and the lane's honest output check records that as a
    failure (measured on robocopy-scans.log: ascii 1403 B, utf16 0 B). Binary
    containers get both encodings; text gets one.
    """
    try:
        head = _read_head(path, sample)
    except OSError:
        return False
    if not head or b"\x00" in head:
        return False
    printable = sum(1 for b in head if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(head) >= 0.9


def _regripper_plugins_dir() -> Path | None:
    """The RegRipper plugins directory, which holds the extensionless profiles.

    Profiles are files named after the hive (`software`, `ntuser`, `all`, ...).
    There is no `default` profile, which is why `-f default` on a DEFAULT hive
    died with a Perl module error and produced 42 bytes (CASE-4BA41128).
    """
    base = _repo_root() / "tools" / "windows" / "extra" / "regripper"
    if not base.is_dir():
        return None
    for d in base.rglob("plugins"):
        if d.is_dir() and (d / "all").is_file():
            return d
    return None


def _regripper_profile(hive_name: str) -> str:
    """The RegRipper profile for a hive, by name.

    `rip -r <hive> -f <profile>`, verified from its usage. Profiles ship with
    RegRipper and are named after the hive; a hive whose profile is not shipped
    gets `all`, which runs every plugin rather than failing the job. The check
    is on the filesystem because a mapped-but-absent profile is exactly how the
    DEFAULT hive produced 42 bytes of output and a Perl module error.
    """
    lower = hive_name.lower()
    preferred = ""
    for prof in ("system", "software", "sam", "security", "ntuser", "usrclass"):
        if lower.startswith(prof):
            preferred = prof
            break
    plugins = _regripper_plugins_dir()
    if plugins is None:
        return preferred or "all"
    if preferred and (plugins / preferred).is_file():
        return preferred
    return "all" if (plugins / "all").is_file() else (preferred or "all")


_BROWSER_PROFILE_MARKERS = ("history", "cookies", "cookies.sqlite", "preferences", "login data",
                            "places.sqlite", "web data")


def _looks_like_browser_profile(d: Path) -> bool:
    """True for a directory that is a Chromium/Firefox profile.

    Matched on the files a profile contains rather than on its name, because
    examiners stage profiles under arbitrary folder names.
    """
    try:
        names = {p.name.lower() for p in d.iterdir()}
    except OSError:
        return False
    return bool(names & set(_BROWSER_PROFILE_MARKERS))


def _python_script(tool: str) -> str:
    """Resolve a Python entry point through the catalogue rather than guessing."""
    from nexus.tools.windows import _WIN_CATALOG, _find_binary

    name = (_WIN_CATALOG.get(tool) or {}).get("name") or tool
    return _find_binary(name) or tool


def _has_specific_hive_handler(kind: str) -> bool:
    """True for the hive kinds that already have a dedicated branch above.

    Kept as a function so the two places cannot drift: the generic hive branch
    exists for kinds nobody handled, and claiming a handled kind loses whatever
    extra that branch scheduled.
    """
    return kind in _NAMED_HIVE_KINDS


def is_host_evidence(path: str | Path) -> bool:
    """True when the Windows tool lane can parse this evidence path.

    Used to route non-host evidence (PCAP / Zeek / Suricata / cloud / syslog)
    to the importer lane instead of leaving it unprocessed.
    """
    p = Path(path)
    if find_windows_root(p) is not None or find_evtx_dirs(p):
        return True
    if p.is_file():
        name = p.name.lower()
        suffix = p.suffix.lower()
        return (
            suffix in (".pf", ".lnk", ".evtx", ".mft", ".ost", ".pst")
            or name.startswith("$mft")
            or name.startswith("amcache")
            or name == "srudb.dat"
            or name in ("system", "software", "sam", "security", "ntuser.dat", "usrclass.dat")
            # Formats the lane can actually parse but was not recognising, so the
            # evidence was routed nowhere and the run ended in a discovery SKIP
            # (debug-mode sweep: thumbcache, recycle, rdp, setupapi, samples).
            or name.startswith("thumbcache_") or name.startswith("iconcache_")
            or name in ("srum.dat", "sru.db")
            or name.startswith("cache0") and name.endswith(".bin")
            or name.startswith("setupapi")
            or name == "$i30"
            or (suffix == ".exe")
            # Console and shell history is the primary record of what a user
            # typed, and it has no parser in the catalogue. It must still be
            # staged so its content reaches the index and the needles - a
            # discovery SKIP means the one artifact that says what happened is
            # the one thing never read.
            or _is_history_text(name)
            # No extension to match on, so the content decides. A parsable task
            # definition belongs to the importer lane (WO-8); only XML the
            # importer cannot parse stays here for the strings fallback.
            or (_task_xml_kind(p) == "task" and not _task_xml_parses(p))
            # Artifacts whose parser we already ship but never invoked. Each was
            # found by running the recogniser against the real corpus: the tool
            # sits in the catalogue while the evidence routes nowhere, so the
            # format parses as nothing and the run still says complete.
            or _artifact_class(p) != ""
            # The WMI repository. No parser exists in the catalogue, and its
            # forensic value is the class instances it holds - __EventFilter,
            # CommandLineEventConsumer, ActiveScriptEventConsumer - which are the
            # canonical WMI persistence. Staged as strings so those names and any
            # command lines reach the index rather than being skipped as an
            # unrecognised blob.
            or _is_wmi_repository(name)
            # Staged support artifacts (BITS ESE companions, Defender support
            # logs, WPP traces) have no parser, but they are evidence the lane
            # must read rather than drop: see `_staged_support_dir`. Wrapped in
            # bool() so the `or` chain returns a real False, not "" - callers
            # and tests assert `is False` for unroutable paths.
            or bool(_staged_support_dir(p))
        )
    if p.is_dir():
        if _looks_like_browser_profile(p):
            return True
        if (
            next(p.glob("*.pf"), None) is not None
            or next(p.glob("*.lnk"), None) is not None
            or next(p.glob("*.evtx"), None) is not None
            or next(p.glob("thumbcache_*.db"), None) is not None
            or next(p.glob("iconcache_*.db"), None) is not None
            or next(p.glob("Cache*.bin"), None) is not None
            or next(p.glob("setupapi*.log"), None) is not None
            or next(p.glob("*.exe"), None) is not None
        ):
            return True
        return p.name.lower() in (
            "automaticdestinations",
            "customdestinations",
            # Examiners stage jump lists under short folder names. The corpus
            # holds `jumplists/automatic/` and `jumplists/custom/`, so the long
            # names matched nothing and the folder registered as unrecognised
            # even though every file inside it parses.
            "automatic",
            "custom",
            "jumplists",
            "srum",
            "rdp",
            "setupapi",
            "samples",
            "bits",
            "defender",
            "iconcache",
            "vss",
            "wer",
            "wmi",
            "browser",
            "profiles",
            "chrome-default",
            "edge-default",
            "cduserdata",
            "email",
            "drivefs",
            "activitiescache",
        )
    return False


def plan_windows_triage(
    evidence_path: str,
    extractions: Path,
    sample_files: list[str] | None = None,
    extras: list[str] | None = None,
) -> list[ToolJob]:
    """Build host-triage jobs from YAML discovery + all user profiles.

    Phase 4h accepts any registered shape: a Windows root, a KAPE/drive tree,
    a Stage-0 pack, an EVTX file or folder, or a known single artifact.
    """
    from nexus.langgraph.artifact_map import user_profile_dirs

    jobs: list[ToolJob] = []
    evidence = Path(evidence_path)
    root = find_windows_root(evidence)
    evtx_dirs = find_evtx_dirs(evidence)

    # Phase 4h: a single .evtx file is valid evidence — stage it into the run
    # so the EVTX parsers (Hayabusa/Chainsaw/EvtxECmd) can run on it.
    staged_source: str = ""
    if (
        root is None
        and not evtx_dirs
        and evidence.is_file()
        and evidence.suffix.lower() == ".evtx"
    ):
        staged = extractions / "evtx_input"
        try:
            staged.mkdir(parents=True, exist_ok=True)
            target = staged / evidence.name
            if not target.exists():
                shutil.copy2(evidence, target)
            evtx_dirs = [staged]
            staged_source = str(evidence)
        except OSError as exc:
            log.warning("Could not stage EVTX %s: %s", evidence, exc)

    if root is None and not evtx_dirs:
        # Single/folder non-EVTX artifacts: schedule the matching parser, else
        # skip with actionable guidance.
        jobs.extend(_plan_single_artifact(evidence, extractions))
        if not jobs:
            jobs.append(ToolJob(
                host="windows",
                tool=NOTE_DISCOVERY,
                argv=[],
                purpose="locate evidence",
                status="SKIP",
                # The list has to match what the recogniser actually accepts. It
                # had gone stale: task definitions, console/shell history and the
                # WMI repository are all handled now and none were named, so an
                # examiner reading this message would go looking for the wrong
                # thing - or conclude the evidence was unusable when it was not.
                reason=(
                    f"No recognized evidence shape under {evidence_path}. Accepted: "
                    "a Windows root (Windows/System32), a KAPE/drive tree "
                    "(*/C/Windows/System32), a Stage-0 pack (<pack>/wevtutil/*.evtx), "
                    "any folder of *.evtx, a scheduled-task definition (UTF-16 XML, "
                    "no extension, in a tasks/ folder), a WMI repository "
                    "(OBJECTS.DATA and its .BTR/.MAP siblings), console or shell "
                    "history (*ConsoleHost_history.txt, .bash_history, .zsh_history), "
                    "or a known artifact file (.evtx/.pf/$MFT/SRUDB.dat/Amcache.hve/"
                    "hive/.lnk/jumplist/thumbcache/iconcache/RDP Cache*.bin/"
                    "setupapi*.log/.exe/shellbags), or a staged support artifact "
                    "(BITS ESE companions, Defender support logs, WPP traces)."
                ),
            ))
        return jobs

    if root is None:
        schedule_evtx_parsers(jobs, evtx_dirs, extractions)
        if staged_source:
            for j in jobs:
                if not j.source:
                    j.source = staged_source
        # A folder can mix EVTX with prefetch/LNK; schedule those too.
        jobs.extend(_plan_single_artifact(evidence, extractions))
        return jobs

    # Plaso suggestion: surface the super-timeline option in TOOL-RUN.md
    # unless it is already enabled (NEXUS_SIFT_PLASO=1 adds real jobs).
    if os.environ.get("NEXUS_SIFT_PLASO", "").strip().lower() not in ("1", "true", "yes"):
        jobs.append(ToolJob(
            host="windows",
            tool="log2timeline",
            argv=[],
            purpose="Plaso super-timeline",
            status="SKIP",
            reason=("super-timeline: build with plaso on the SIFT host at your own pace "
                    "and ingest it (`nexus sift ingest`; WIRING-PLAN 5.15). "
                    "NEXUS_SIFT_PLASO=1 remains a lab-only in-lane shortcut that "
                    "blocks the lane for hours."),
        ))

    users = user_profile_dirs(root)
    prefetch = root / "Windows/Prefetch"
    amcache = root / "Windows/AppCompat/Programs/Amcache.hve"
    system_hive = root / "Windows/System32/config/SYSTEM"
    software_hive = root / "Windows/System32/config/SOFTWARE"
    srum = root / "Windows/System32/sru/SRUDB.dat"
    mft = root / "$MFT"
    recycle = root / "$Recycle.Bin"
    config_dir = root / "Windows/System32/config"

    def add(tool: str, argv: list[str], purpose: str, timeout: int = 600,
            *, optional_output: bool = False, source: str = "",
            preflight: dict[str, Any] | None = None) -> None:
        jobs.append(ToolJob(
            host="windows",
            tool=tool,
            argv=argv,
            purpose=purpose,
            timeout=timeout,
            optional_output=optional_output,
            source=source,
            preflight=preflight or {},
        ))

    def skip(tool: str, reason: str, *, preflight: dict[str, Any] | None = None) -> None:
        jobs.append(ToolJob(
            host="windows",
            tool=tool,
            argv=[],
            purpose="",
            status="SKIP",
            reason=reason, preflight=preflight or {},
        ))

    schedule_evtx_parsers(jobs, evtx_dirs, extractions)

    if prefetch.is_dir():
        d = extractions / "pecmd"
        d.mkdir(parents=True, exist_ok=True)
        add(
            "pecmd",
            ["pecmd", "-d", str(prefetch), "--csv", str(d), "--csvf", "prefetch.csv"],
            "Prefetch execution evidence",
            600,
        )
    else:
        skip("pecmd", f"missing {prefetch}")

    if amcache.is_file():
        d = extractions / "amcache"
        d.mkdir(parents=True, exist_ok=True)
        argv, preflight = _amcacheparser_job(amcache, d, "amcache.csv")
        add("amcacheparser", argv, "Amcache application execution", 300, preflight=preflight)
    else:
        skip("amcacheparser", f"missing {amcache}")

    if system_hive.is_file():
        d = extractions / "appcompat"
        d.mkdir(parents=True, exist_ok=True)
        add(
            "appcompatcacheparser",
            [
                "appcompatcacheparser", "-f", str(system_hive),
                "--csv", str(d), "--csvf", "appcompat.csv",
            ],
            "Shimcache / AppCompat",
            300,
        )
    else:
        skip("appcompatcacheparser", f"missing {system_hive}")

    if srum.is_file():
        d = extractions / "srum"
        d.mkdir(parents=True, exist_ok=True)
        work = d / "workdir"
        try:
            _copy_ese_siblings(srum.parent, work, ("SRU",))
            srum_target = work / "SRUDB.dat"
            preflight = _ese_preflight(work, srum_target)
            argv = ["srumecmd", "-f", str(srum_target), "--csv", str(d)]
            if software_hive.is_file():
                argv.extend(["-r", str(software_hive)])
            add("srumecmd", argv, f"SRUM database (staged copy, {_ese_preparation_note(preflight)})", 600,
                source=str(srum), preflight=preflight)
        except OSError as exc:
            skip("srumecmd", f"could not stage SRUDB copy: {exc}")
    else:
        skip("srumecmd", f"missing {srum}")

    quick = os.environ.get("NEXUS_TOOL_LANE_QUICK", "").strip() in ("1", "true", "yes")
    if mft.is_file() and not quick:
        d = extractions / "mftecmd"
        d.mkdir(parents=True, exist_ok=True)
        add(
            "mftecmd",
            ["mftecmd", "-f", str(mft), "--csv", str(d), "--csvf", "mft.csv"],
            "MFT parse (CSV)",
            1800,
        )
        # The MFT bodyfile is the input of the SIFT/Plaso super timeline. The Windows lane never creates it
        # (operator decision 2026-10-11): the parsed MFT table above is the MFT evidence.
        skip(
            "mftecmd-body",
            "the Windows lane never creates the MFT bodyfile: it is the SIFT/Plaso timeline input only",
        )
    elif mft.is_file() and quick:
        skip("mftecmd", "skipped (NEXUS_TOOL_LANE_QUICK=1)")
    else:
        skip("mftecmd", f"missing {mft}")

    usn = None
    for cand in (
        root / "$Extend" / "$J",
        root / "$J",
        root / "$Extend" / "$UsnJrnl:$J",
    ):
        try:
            if cand.is_file() and cand.stat().st_size >= 4096:
                usn = cand
                break
        except OSError:
            continue
    if usn is None:
        ext = root / "$Extend"
        if ext.is_dir():
            try:
                for p in ext.iterdir():
                    try:
                        if (
                            p.is_file()
                            and p.stat().st_size >= 4096
                            and (
                                p.name in ("$J", "$UsnJrnl")
                                or "usn" in p.name.lower()
                            )
                        ):
                            usn = p
                            break
                    except OSError:
                        continue
            except OSError:
                pass
    if usn is not None and usn.is_file() and not quick:
        d = extractions / "mftecmd-usn"
        d.mkdir(parents=True, exist_ok=True)
        # `-m` with the volume's `$MFT`, as on the single-file path (TA-Z): the parents as they were when written.
        argv, budget = _mftecmd_metafile_job(usn, d, "usn.csv")
        add("mftecmd", argv, "USN Journal ($J)", budget)
    elif quick:
        skip("mftecmd-usn", "skipped (NEXUS_TOOL_LANE_QUICK=1)")
    else:
        skip("mftecmd-usn", "no usable $J (Samba $UsnJrnl is often 0 bytes)")

    if recycle.is_dir():
        d = extractions / "rbcmd"
        d.mkdir(parents=True, exist_ok=True)
        add(
            "rbcmd",
            ["rbcmd", "-d", str(recycle), "--csv", str(d)],
            "Recycle Bin ($I)",
            300,
        )
    else:
        skip("rbcmd", "no $Recycle.Bin")

    lecmd_n = jlecmd_n = sbecmd_n = wxtcmd_n = sqlecmd_n = 0
    for user in users:
        uname = user.name
        recent = user / "AppData/Roaming/Microsoft/Windows/Recent"
        if recent.is_dir():
            d = extractions / "lecmd"
            d.mkdir(parents=True, exist_ok=True)
            add(
                "lecmd",
                [
                    "lecmd", "-d", str(recent),
                    "--csv", str(d), "--csvf", f"{uname}-recent-lnk.csv",
                ],
                f"Recent LNK files ({uname})",
                300,
            )
            lecmd_n += 1
        auto_jl = recent / "AutomaticDestinations"
        custom_jl = recent / "CustomDestinations"
        jl_dir = auto_jl if auto_jl.is_dir() else custom_jl
        if jl_dir.is_dir():
            d = extractions / "jlecmd"
            d.mkdir(parents=True, exist_ok=True)
            add(
                "jlecmd",
                [
                    "jlecmd", "-d", str(jl_dir),
                    "--csv", str(d), "--csvf", f"{uname}-jumplist.csv",
                ],
                f"Jump lists ({uname})",
                300,
            )
            jlecmd_n += 1
        shellbag_hives = (
            ("ntuser", user / "NTUSER.DAT"),
            ("usrclass", user / "AppData/Local/Microsoft/Windows/UsrClass.dat"),
        )
        for hive_kind, hive_path in shellbag_hives:
            if not hive_path.is_file():
                continue
            # SBECmd takes -d <directory> (no -f). Give each hive its own
            # staged directory so a profile with both hives is parsed once per
            # registered input, without either job consuming its sibling. The
            # shared builder also copies that hive's transaction logs and uses
            # the same dirty-hive handling as the loose-file route.
            stage_name = f"stage-{uname}" if hive_kind == "usrclass" else f"stage-{uname}-ntuser"
            output_name = (
                f"{uname}-shellbags.csv"
                if hive_kind == "usrclass"
                else f"{uname}-ntuser-shellbags.csv"
            )
            jobs.append(_sbecmd_hive_job(
                hive_path,
                extractions,
                stage_name=stage_name,
                output_name=output_name,
                purpose=f"Shellbags {hive_path.name} ({uname})",
                timeout=600,
            ))
            sbecmd_n += 1
        cdp = user / "AppData/Local/ConnectedDevicesPlatform"
        if cdp.is_dir():
            for act in cdp.rglob("ActivitiesCache.db"):
                if act.is_file():
                    d = extractions / "wxtcmd"
                    d.mkdir(parents=True, exist_ok=True)
                    add(
                        "wxtcmd",
                        ["wxtcmd", "-f", str(_staged_sqlite(act, extractions)), "--csv", str(d)],
                        f"ActivitiesCache ({uname})",
                        300,
                        source=str(act),
                    )
                    wxtcmd_n += 1
                    break
        sql_targets: list[tuple[Path, str]] = [
            (
                user / "AppData/Local/Google/Chrome/User Data/Default/History",
                f"{uname}-chrome-history",
            ),
            (
                user / "AppData/Local/Microsoft/Edge/User Data/Default/History",
                f"{uname}-edge-history",
            ),
        ]
        ff_root = user / "AppData/Roaming/Mozilla/Firefox/Profiles"
        if ff_root.is_dir():
            for places in ff_root.glob("*/places.sqlite"):
                sql_targets.append((places, f"{uname}-firefox-places"))
        d_sql = extractions / "sqlecmd"
        for db, label in sql_targets:
            if db.is_file():
                d_sql.mkdir(parents=True, exist_ok=True)
                add(
                    "sqlecmd",
                    ["sqlecmd", "-f", str(db), "--csv", str(d_sql)],
                    f"Browser SQLite ({label})",
                    300,
                )
                sqlecmd_n += 1

    if not users:
        skip("lecmd", "no user profile")
        skip("jlecmd", "no user profile")
        skip("sbecmd", "no user profile")
        skip("wxtcmd", "no user profile")
        skip("sqlecmd", "no user profile")
    else:
        if not lecmd_n:
            skip("lecmd", "no Users/*/Recent directory")
        if not jlecmd_n:
            skip("jlecmd", "no AutomaticDestinations/CustomDestinations")
        if not sbecmd_n:
            skip("sbecmd", "no NTUSER.DAT or UsrClass.dat")
        if not wxtcmd_n:
            skip("wxtcmd", "no ActivitiesCache.db")
        if not sqlecmd_n:
            skip("sqlecmd", "no Chrome/Edge/Firefox history databases")

    batch = _find_recmd_batch()
    if not batch:
        skip("recmd", "RECmd .reb batch not found under tools/windows")
    else:
        d = extractions / "recmd"
        machine_hives = [
            config_dir / name
            for name in ("SYSTEM", "SOFTWARE", "SAM", "SECURITY")
            if config_dir.is_dir() and (config_dir / name).is_file()
        ]
        scheduled = False
        if machine_hives:
            d.mkdir(parents=True, exist_ok=True)
            add(
                "recmd",
                ["recmd", "-d", str(config_dir), "--bn", str(batch), "--nl", "true",
                 "--csv", str(d)],
                f"Registry batch ({batch.name})",
                900,
            )
            scheduled = True

        # User hives are independent evidence. A missing SOFTWARE hive must not
        # suppress NTUSER.DAT or UsrClass.dat parsing.
        user_batch = _find_recmd_user_batch() or batch
        for user in users:
            # WO-TA item 3: each user's UsrClass.dat takes the same batch as NTUSER.DAT.
            for hive_name, hive in _user_hives(user):
                ud = d / "user" / user.name
                if hive_name == "UsrClass.dat":
                    ud = ud / "usrclass"
                ud.mkdir(parents=True, exist_ok=True)
                add(
                    "recmd",
                    [
                        "recmd", "-f", str(hive),
                        "--bn", str(user_batch), "--nl", "true", "--csv", str(ud),
                    ],
                    f"{hive_name} ({user.name}, {user_batch.name})",
                    600,
                )
                scheduled = True
        if not scheduled:
            skip("recmd", f"no supported machine or user hive under {root}")

    # RegRipper is examiner opt-in. RECmd/DFIRBatch is the default registry parse.
    regripper_ok = _lane_opted_in("regripper") and _windows_tool_available("regripper")
    if regripper_ok and _windows_tool_path("regripper").lower().endswith(".pl") and not _perl_available():
        regripper_ok = False
        skip("regripper", "only rip.pl found and perl is not on PATH (fetch rip.exe or install Strawberry Perl)")
    if regripper_ok:
        rr_hives: list[tuple[str, Path]] = []
        if config_dir.is_dir():
            for hive_name in ("SAM", "SECURITY", "SOFTWARE", "SYSTEM"):
                hp = config_dir / hive_name
                if hp.is_file():
                    rr_hives.append((hive_name, hp))
        # Every user hive RECmd reads (TA-6, 2026-10-30): NTUSER.DAT was never collected here, so T03's only
        # hive (Users\fredr\NTUSER.DAT) made RegRipper "find no hives". The profile comes from the one
        # `_regripper_profile`; a private table here labelled UsrClass hives so that they missed theirs.
        for user in users:
            rr_hives.extend((f"{hive_name}-{user.name}", hive) for hive_name, hive in _user_hives(user))
        if rr_hives:
            d = extractions / "regripper"
            d.mkdir(parents=True, exist_ok=True)
            for hive_name, hive in rr_hives:
                prof = _regripper_profile(hive_name)
                add(
                    "regripper",
                    ["regripper", "-r", str(hive), "-f", prof],
                    f"RegRipper {hive_name} ({prof}, text plugins)",
                    600,
                )
        else:
            skip("regripper", "no hives found for RegRipper")

    def blocked(tool: str, reason: str, *, preflight: dict[str, Any] | None = None) -> None:
        # A parser that cannot run on evidence that IS present. The gate counts it as
        # unprocessed; a SKIP would read as not applicable (D43, D53).
        jobs.append(ToolJob(
            host="windows", tool=tool, argv=[], purpose="",
            status="BLOCKED", reason=reason, preflight=preflight or {},
        ))

    _plan_gap_parsers(
        root, users, extractions, add, skip, quick,
        sample_files=sample_files, blocked=blocked,
    )
    _plan_n2_extras(root, users, extractions, add, skip, extras or [])
    return jobs


def _windows_tool_available(key: str) -> bool:
    """True when the catalog binary is on this analysis host (Tools/windows or PATH)."""
    return bool(_windows_tool_path(key))


def _perl_available() -> bool:
    """True when a Perl interpreter is on PATH (required for rip.pl/mactime.pl)."""
    return bool(shutil.which("perl") or shutil.which("perl.exe"))


def _windows_tool_path(key: str) -> str:
    """Resolved path for a catalog binary ('' when missing)."""
    try:
        from nexus.tools.windows import _WIN_CATALOG, _find_binary
    except Exception:
        return ""
    info = _WIN_CATALOG.get(key) or {}
    for cand in (key, str(info.get("name") or "")):
        if cand:
            hit = _find_binary(cand)
            if hit is not None:
                return str(hit)
    return ""


def _copy_text(extractions: Path, rel: str, src: Path) -> None:
    """Stage a plain-text artifact into extractions. Not a parser.

    Skip if already staged (leftover re-run). KAPE/VHDX sources are often
    ReadOnly; chmod the dest so later overwrite does not PermissionError.
    """
    dest = extractions / rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file():
        return
    try:
        shutil.copy2(src, dest)
        with contextlib.suppress(OSError):
            os.chmod(dest, 0o666)
    except OSError as exc:
        log.warning("stage %s failed: %s", dest, exc)


def _registry_hive_transaction_logs(hive: Path) -> list[Path]:
    """Return this hive's adjacent LOG/LOG1/LOG2 companions, case-insensitively."""
    expected = {
        f"{hive.name}.log".casefold(): 0,
        f"{hive.name}.log1".casefold(): 1,
        f"{hive.name}.log2".casefold(): 2,
    }
    try:
        matches = [
            path for path in hive.parent.iterdir()
            if path.name.casefold() in expected and path.is_file()
        ]
    except OSError:
        return []
    return sorted(matches, key=lambda path: expected[path.name.casefold()])


def _registry_hive_is_dirty(hive: Path) -> bool | None:
    """Read the REGF base-block sequence numbers; ``None`` means not a hive/readable."""
    try:
        with hive.open("rb") as stream:
            header = stream.read(12)
    except OSError:
        return None
    if len(header) < 12 or header[:4] != b"regf":
        return None
    return header[4:8] != header[8:12]


def _registry_hive_preflight(hive: Path, transaction_logs: list[Path] | None = None) -> dict[str, Any]:
    """The hive's dirty state and log companions, recorded on its job so a WARN can be tied to them."""
    logs = _registry_hive_transaction_logs(hive) if transaction_logs is None else transaction_logs
    dirty = _registry_hive_is_dirty(hive)
    return {
        "registry_hive": {
            "dirty": dirty,
            "transaction_logs": [path.name for path in logs],
            "dirty_without_logs": dirty is True and not logs,
        }
    }


def _amcacheparser_job(hive: Path, out: Path, csv_name: str) -> tuple[list[str], dict[str, Any]]:
    """AmcacheParser's argv and preflight; `--nl true` only for a dirty hive with no transaction logs beside it.

    AmcacheParser 2026.10 aborts on such a hive ("Registry hive is dirty and no transaction logs were found ...
    Aborting!!", T01 R1v); with `--nl true` it parses it and says data may be missing (T01, 2026-10-24: six CSVs).
    The operator accepted that parse as a WARN (OD-T14), as OD-T10 did for SBECmd. A hive whose logs are present
    gets no `--nl`, so the tool replays them.
    """
    preflight = _registry_hive_preflight(hive)
    argv = ["amcacheparser", "-f", str(hive), "--csv", str(out), "--csvf", csv_name]
    if preflight["registry_hive"]["dirty_without_logs"]:
        argv += ["--nl", "true"]
    return argv, preflight


def _sbecmd_hive_job(
    hive: Path,
    extractions: Path,
    *,
    stage_name: str,
    output_name: str,
    purpose: str,
    timeout: int,
) -> ToolJob:
    """Build one isolated SBECmd job, staging the hive and its own log companions."""
    output_dir = extractions / "sbecmd"
    stage = output_dir / stage_name
    output_dir.mkdir(parents=True, exist_ok=True)
    stage.mkdir(parents=True, exist_ok=True)
    transaction_logs = _registry_hive_transaction_logs(hive)
    staging_errors: list[str] = []
    for source in (hive, *transaction_logs):
        target = stage / source.name
        try:
            if not target.is_file():
                shutil.copy2(source, target)
            if not target.is_file() or target.stat().st_size != source.stat().st_size:
                staging_errors.append(f"staged copy missing or size differs: {source.name}")
            else:
                with contextlib.suppress(OSError):
                    os.chmod(target, 0o666)
        except OSError as exc:
            staging_errors.append(f"{source.name}: {exc}")

    preflight = _registry_hive_preflight(hive, transaction_logs)
    argv = [
        "sbecmd", "-d", str(stage), "--csv", str(output_dir),
        "--csvf", output_name, "--nl", "true",
    ]
    if staging_errors:
        return ToolJob(
            host="windows", tool="sbecmd", argv=argv, purpose=purpose,
            timeout=timeout, status="BLOCKED",
            reason="SBECmd input staging incomplete: " + "; ".join(staging_errors),
            source=str(hive), preflight=preflight,
        )
    return ToolJob(
        host="windows", tool="sbecmd", argv=argv, purpose=purpose,
        timeout=timeout, source=str(hive), preflight=preflight,
    )


#: The hive parsers that are given `--nl true` for a dirty hive with no transaction logs (OD-T10 for SBECmd, D370;
#: OD-T14 for AmcacheParser, D379), so their parse is a WARN that states what the logs held.
_DIRTY_HIVE_TOOLS = frozenset({"sbecmd", "amcacheparser"})


def _mark_dirty_hive_warnings(
    jobs: list[ToolJob], ledger: list[dict[str, Any]],
) -> list[ToolJob]:
    """Mark successfully parsed dirty hives without logs as WARN in the final ledger."""
    reason = "dirty hive parsed without its transaction logs: changes held only in the logs are absent"
    warned: list[ToolJob] = []
    for job in jobs:
        if job.tool not in _DIRTY_HIVE_TOOLS or job.status != "OK":
            continue
        details = (job.preflight or {}).get("registry_hive") or {}
        if details.get("dirty_without_logs") is not True:
            continue
        _restate(job, ledger, "WARN", reason)
        warned.append(job)
    return warned


def _restate(job: ToolJob, ledger: list[dict[str, Any]], status: str, reason: str) -> None:
    """Set a finished job's status and reason, and the same on its ledger row."""
    job.status = status
    job.reason = reason
    for row in reversed(ledger):
        if (row.get("host"), row.get("tool"), row.get("purpose")) == (job.host, job.tool, job.purpose):
            row["status"] = status
            row["reason"] = reason
            return
    ledger.append(asdict(job))


# TA-Z (2026-10-24): SrumECmd and SumECmd 2026.10 open a copy of the ESE database (`--temp`). When its transaction logs
# cannot bring the copy up to date, the tool repairs the copy with `esentutl /p` and says so on its output, then parses
# it: on T04, "'SRUDB.dat' was not shut down cleanly and its transaction logs could not bring it up to date, so a copy
# was repaired with esentutl /p (what only the missing logs had is lost)". The job then read OK while records that only
# the logs held were gone. D377 held such a parse as BLOCKED under the D347 no-repair policy; the operator then accepted
# it as a WARN (OD-T14, 2026-10-24): the evidence is not changed, and the reason is the tool's own sentence.
_ESE_REPAIR_TOOLS = frozenset({"srumecmd", "sumecmd"})
_ESE_REPAIR_MARKER = "repaired with esentutl /p"


def _tool_output_text(job: ToolJob) -> str:
    saved = str(job.output_saved_to or "")
    if saved:
        try:
            return Path(saved).read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
    return str((job.result or {}).get("data") or "")


def _warn_tool_reported_repairs(jobs: list[ToolJob], ledger: list[dict[str, Any]]) -> list[ToolJob]:
    """WARN a finished ESE parse whose tool reports it repaired its copy of the database, in the tool's words."""
    warned: list[ToolJob] = []
    for job in jobs:
        if str(job.tool or "").lower() not in _ESE_REPAIR_TOOLS or job.status not in ("OK", "WARN"):
            continue
        said = [line.strip() for line in _tool_output_text(job).splitlines() if _ESE_REPAIR_MARKER in line]
        if not said:
            continue
        _restate(job, ledger, "WARN",
                 f"the tool repaired its own copy of the database; the evidence is unchanged (operator OD-T14): "
                 f"{said[0]}")
        warned.append(job)
    return warned


def _plan_n2_extras(
    root: Path,
    users: list[Path],
    extractions: Path,
    add,
    skip,
    extras: list[str],
) -> None:
    """Examiner-gated parsers, including non-default Chrome history profiles."""
    wanted = {e.strip().lower() for e in extras if e.strip()}
    if not wanted:
        return

    if "chrome_profiles" in wanted:
        n = 0
        d_sql = extractions / "sqlecmd"
        for user in users:
            chrome_ud = user / "AppData/Local/Google/Chrome/User Data"
            if not chrome_ud.is_dir():
                continue
            for prof in chrome_ud.iterdir():
                if not prof.is_dir():
                    continue
                if prof.name.lower() in {"default", "system profile", "guest profile"}:
                    continue
                hist = prof / "History"
                if not hist.is_file():
                    continue
                d_sql.mkdir(parents=True, exist_ok=True)
                label = f"{user.name}-{prof.name}-chrome-history"
                add(
                    "sqlecmd",
                    ["sqlecmd", "-f", str(hist), "--csv", str(d_sql)],
                    f"Browser SQLite extra profile ({label})",
                    300,
                )
                n += 1
        if not n:
            skip("chrome_profiles", "no Chrome Profile*/History besides Default")

    if "drivefs" in wanted:
        n = 0
        for user in users:
            gdfs = user / "AppData/Local/Google/DriveFS"
            if not gdfs.is_dir():
                continue
            dest = extractions / "drivefs" / user.name
            dest.mkdir(parents=True, exist_ok=True)
            for logf in gdfs.rglob("*"):
                if logf.is_file() and logf.suffix.lower() in {".log", ".txt"}:
                    # Keep the source-relative path so same-named files in different
                    # DriveFS subfolders cannot overwrite or suppress one another.
                    _copy_text(dest, str(logf.relative_to(gdfs)), logf)
                    n += 1
        if not n:
            skip("drivefs", "no Google DriveFS logs under user profiles")

    # Outlook stores are parsed by _plan_defender_and_search (WO-TA item 5): default,
    # no size cap, not an examiner opt-in.

    if "usb_serial" in wanted:
        setupapi = extractions / "setupapi" / "setupapi.dev.log"
        src = setupapi if setupapi.is_file() else root / "Windows/INF/setupapi.dev.log"
        if src.is_file():
            serials = _usb_serials_from_setupapi(src)
            outp = extractions / "usb" / "setupapi-serials.txt"
            outp.parent.mkdir(parents=True, exist_ok=True)
            outp.write_text("\n".join(serials) + ("\n" if serials else ""), encoding="utf-8")
            if not serials:
                skip("usb_serial", "setupapi present but no USBSTOR serial lines")
        else:
            skip("usb_serial", "setupapi.dev.log not present")


def _usb_serials_from_setupapi(path: Path) -> list[str]:
    found: list[str] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return found
    for line in text.splitlines():
        low = line.lower()
        if "usbstor" in low or "serial number" in low or "usb\\vid_" in low:
            found.append(line.strip())
    return found


def _unique_name(src: Path) -> str:
    """A file name that cannot collide with another source file (R11).

    The parent folder name keeps it readable; a digest of the full path keeps two
    files with one name in different folders apart.
    """
    digest = hashlib.sha1(str(src).encode("utf-8", "replace")).hexdigest()[:8]
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", f"{src.parent.name}-{src.stem}")
    return f"{base}-{digest}{src.suffix}"


def _plan_defender_and_search(root: Path, extractions: Path, add_installed, skip, blocked) -> None:
    """Defender, WMI, Windows Search, PowerShell transcripts, WER and Outlook stores.

    WO-TA items 4-5. Parsers run on the registered evidence in place, or on a
    staged copy where the database is dirty (the SRUM and BITS pattern), with its logs replayed and
    never repaired. Copies
    of text artifacts get unique names, so files that share a name stay apart.
    """
    def present_tool(key: str, argv: list[str], purpose: str, timeout: int = 600,
                     *, source: str = "", preflight: dict[str, Any] | None = None) -> None:
        # The artifact is on the evidence. A missing parser is BLOCKED, not SKIPPED.
        if not _windows_tool_available(key):
            blocked(key, f"{key} not installed: the evidence is present and was not examined. "
                         "Run tools/fetch-windows-tools.ps1 then nexus doctor",
                    **({"preflight": preflight} if preflight is not None else {}))
            return
        add_installed(key, argv, purpose, timeout, source=source,
                      **({"preflight": preflight} if preflight is not None else {}))

    support = root / "ProgramData/Microsoft/Windows Defender/Support"
    if support.is_dir() and any(support.glob("MPLog-*.log")):
        out = extractions / "mplog"
        out.mkdir(parents=True, exist_ok=True)
        present_tool("mplog", ["mplog", "-d", str(support), "-o", str(out)],
                      "Defender MPLog (mplog_parser)", 900)
    else:
        skip("mplog", "no MPLog-*.log under the Defender Support folder")

    detection = root / "ProgramData/Microsoft/Windows Defender/Scans/History/Service/DetectionHistory"
    if detection.is_dir() and any(p.is_file() for p in detection.rglob("*")):
        out = extractions / "defender_detectionhistory"
        out.mkdir(parents=True, exist_ok=True)
        present_tool("dhparser", ["dhparser", "-f", str(detection), "-o", str(out), "-r"],
                      "Defender DetectionHistory (dhparser)", 900)
    else:
        skip("dhparser", "no Defender DetectionHistory folder")

    # The Defender quarantine store is not read: it holds the quarantined files themselves, and the lane does not
    # handle samples. What Defender detected, where, when and what it did is in its Operational log (1116/1117,
    # EvtxECmd and Hayabusa), DetectionHistory and MPLog above (operator 2026-10-17).

    wmi = root / "Windows/System32/wbem/Repository/OBJECTS.DATA"
    if wmi.is_file():
        out = extractions / "wmi_parser"
        out.mkdir(parents=True, exist_ok=True)
        present_tool("wmi-parser", ["wmi-parser", "-i", str(wmi), "-o", str(out)],
                      "WMI repository OBJECTS.DATA (WMI-Parser)", 900)
    else:
        skip("wmi-parser", "no WMI repository OBJECTS.DATA")

    search_db = root / "ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb"
    if search_db.is_file():
        # SIDR reads only a clean staged copy. Recovery attempts and the independently
        # read database state remain separate; missing generations can prevent recovery.
        # No repair or ignored logs. The index reads SIDR's own CSV reports.
        sidr_dir = extractions / "sidr"
        sidr_work = sidr_dir / "workdir"
        try:
            _copy_ese_siblings(search_db.parent, sidr_work, ("WINDOWS", "EDB"))
            preflight = _ese_preflight(sidr_work, sidr_work / "Windows.edb")
            state = preflight["state_after_replay"]
            if state == "Clean Shutdown":
                present_tool(
                    "sidr",
                    ["sidr", "-f", "csv", "-o", str(sidr_dir), str(sidr_work)],
                    f"Windows Search index (SIDR, staged copy, {_ese_preparation_note(preflight)})",
                    900,
                    source=str(search_db), preflight=preflight,
                )
            else:
                blocked(
                    "sidr",
                    "Windows.edb did not reach a clean shutdown after the replay "
                    f"({state or 'state unreadable'}): sidr is not run on it",
                    preflight=preflight,
                )
        except OSError as exc:
            skip("sidr", f"could not stage the Windows Search copy: {exc}")
    else:
        skip("sidr", "no Windows.edb search index")

    transcripts = sorted(p for p in root.rglob("PowerShell_transcript*.txt") if p.is_file())
    for txt in transcripts:
        _copy_text(extractions, f"pstranscript/{_unique_name(txt)}", txt)
    if not transcripts:
        skip("pstranscript", "no PowerShell_transcript files on this volume")

    wer_root = root / "ProgramData/Microsoft/Windows/WER"
    reports = sorted(p for p in wer_root.rglob("*.wer") if p.is_file()) if wer_root.is_dir() else []
    for rep in reports:
        _copy_text(extractions, f"wer/{_unique_name(rep)}.txt", rep)
    if not reports:
        skip("wer", "no Windows Error Reporting .wer files")

    users_dir = root / "Users"
    mail_files: list[Path] = []
    if users_dir.is_dir():
        mail_files = sorted(p for pat in ("*.ost", "*.pst") for p in users_dir.rglob(pat) if p.is_file())
    if not mail_files:
        skip("pff-ost", "no OST/PST under Users")
    for mail in mail_files:
        out = extractions / "email"
        out.mkdir(parents=True, exist_ok=True)
        present_tool("pff-ost", ["pff-ost", str(mail), str(out / f"{_unique_name(mail)}.csv")],
                      f"Outlook store {mail.name} (libpff)", 1800)


def _plan_gap_parsers(
    root: Path,
    users: list[Path],
    extractions: Path,
    add,
    skip,
    quick: bool,
    sample_files: list[str] | None = None,
    blocked=None,
) -> None:
    """Optional host artifacts — only when present AND the parser is installed.

    No strings-on-text. No guessed CLIs. No SKIP spam for live tools or
    absent rare artifacts. Unverified CLIs stay cataloged, not auto-run.
    """
    setupapi = root / "Windows/INF/setupapi.dev.log"
    if setupapi.is_file():
        _copy_text(extractions, "setupapi/setupapi.dev.log", setupapi)

    for user in users:
        hist = (
            user / "AppData/Roaming/Microsoft/Windows/PowerShell"
            / "PSReadLine/ConsoleHost_history.txt"
        )
        if hist.is_file():
            _copy_text(
                extractions,
                f"psreadline/{user.name}-ConsoleHost_history.txt",
                hist,
            )

    def add_installed(key: str, argv: list[str], purpose: str, timeout: int = 600,
                      *, source: str = "", preflight: dict[str, Any] | None = None) -> bool:
        if not _windows_tool_available(key):
            skip(key, f"{key} not installed — run tools/fetch-windows-tools.ps1 then nexus doctor")
            return False
        add(key, argv, purpose, timeout, source=source,
            **({"preflight": preflight} if preflight is not None else {}))
        return True

    _plan_defender_and_search(root, extractions, add_installed, skip, blocked or skip)

    # Known CLIs only. Thumbcache Viewer CMD stays cataloged until its argv is
    # verified on a real binary.
    bmc_jobs: list[tuple[Path, Path, list[Path]]] = []
    for user in users:
        cache = user / "AppData/Local/Microsoft/Terminal Server Client/Cache"
        if not cache.is_dir():
            continue
        try:
            tiles = [
                p for p in cache.iterdir()
                if p.is_file() and p.suffix.lower() in {".bmc", ".bin"}
            ]
        except OSError:
            continue
        if tiles:
            bmc_jobs.append((user, cache, tiles))
    if bmc_jobs:
        if not _windows_tool_available("bmc-tools"):
            skip("bmc-tools", "bmc-tools not installed — run tools/fetch-windows-tools.ps1 then nexus doctor")
        else:
            for user, cache, tiles in bmc_jobs:
                usable: list[Path] = []
                total = 0
                for p in tiles:
                    try:
                        sz = p.stat().st_size
                    except OSError:
                        continue
                    if sz > 0:
                        usable.append(p)
                        total += sz
                if not usable:
                    skip(
                        "bmc-tools",
                        f"RDP cache present for {user.name} but all tiles are 0 bytes",
                    )
                    continue
                src_dir = extractions / "bmc-tools" / user.name / "src"
                out = extractions / "bmc-tools" / user.name / "tiles"
                src_dir.mkdir(parents=True, exist_ok=True)
                out.mkdir(parents=True, exist_ok=True)
                try:
                    for p in usable:
                        dst = src_dir / p.name
                        shutil.copy2(p, dst)
                        with contextlib.suppress(OSError):
                            os.chmod(dst, 0o666)
                except OSError as exc:
                    skip("bmc-tools", f"could not stage RDP cache for {user.name}: {exc}")
                    continue
                add(
                    "bmc-tools",
                    ["bmc-tools", "-s", str(src_dir), "-d", str(out)],
                    (
                        f"RDP bitmap cache ({user.name}, {len(usable)} files, "
                        f"{total} bytes staged)"
                    ),
                    timeout_for_bytes(total),
                    source=str(cache),
                )

    downloader = root / "ProgramData/Microsoft/Network/Downloader"
    qmgr = None
    for name in ("qmgr.db", "qmgr0.dat", "qmgr1.dat"):
        cand = downloader / name
        if cand.is_file():
            qmgr = cand
            break
    if qmgr is not None:
        if not _windows_tool_available("bitsparser"):
            skip(
                "bitsparser",
                "bitsparser not installed — run tools/fetch-windows-tools.ps1 then nexus doctor",
            )
        else:
            work = extractions / "bitsparser" / "workdir"
            out = extractions / "bitsparser"
            out.mkdir(parents=True, exist_ok=True)
            try:
                _copy_ese_siblings(qmgr.parent, work, ("QMGR", "EDB"))
                staged = work / qmgr.name
                preflight = _ese_preflight(work, staged)
                if not staged.is_file():
                    skip("bitsparser", f"staged {qmgr.name} missing after copy")
                else:
                    sz = staged.stat().st_size
                    add(
                        "bitsparser",
                        ["bitsparser", "-i", str(staged), "--carvedb",
                         "-o", str(out / "bits.json")],
                        f"BITS job queue ({qmgr.name}, staged copy, {_ese_preparation_note(preflight)})",
                        timeout_for_bytes(sz),
                        source=str(qmgr), preflight=preflight,
                    )
            except OSError as exc:
                skip("bitsparser", f"could not stage qmgr: {exc}")

    sum_dir = root / "Windows/System32/LogFiles/SUM"
    mdbs = sorted(sum_dir.glob("*.mdb")) if sum_dir.is_dir() else []
    if mdbs:
        # KapeFiles EZTools/SumECmd.mkape: -d <SUM dir> --csv <destination>.
        if not _windows_tool_available("sumecmd"):
            skip("sumecmd", "SumECmd not installed — Zimmerman SumECmd (KapeFiles SumECmd.mkape)")
        else:
            d = extractions / "sumecmd"
            d.mkdir(parents=True, exist_ok=True)
            add(
                "sumecmd",
                ["SumECmd", "-d", str(sum_dir), "--csv", str(d)],
                "UAL SUM database (SumECmd)",
                600,
            )

    i30_files = [p for p in (root / "$I30", root / "FileSystem" / "$I30") if p.is_file()]
    if i30_files and not quick:
        out = extractions / "mftecmd-i30"
        out.mkdir(parents=True, exist_ok=True)
        for i30 in i30_files:
            add(
                "mftecmd",
                ["mftecmd", "-f", str(i30), "--csv", str(out), "--csvf", f"{i30.name}.csv"],
                f"NTFS $I30 ({i30.name})",
                timeout_for_bytes(i30.stat().st_size, base=240, per_mb=30, cap=1800),
            )

    # -----------------------------------------------------------------------
    # KAPE-better: additional parsers for coverage parity + correlation
    # -----------------------------------------------------------------------

    # $LogFile — the NTFS transaction log, parsed by MFTECmd 2026.10 with the volume's $MFT (TA-Z, operator OD-T13)
    logfile = root / "$LogFile"
    if logfile.is_file() and logfile.stat().st_size >= 4096 and not quick:
        d = extractions / "mftecmd-logfile"
        d.mkdir(parents=True, exist_ok=True)
        argv, budget = _mftecmd_metafile_job(logfile, d, "logfile.csv")
        add("mftecmd", argv, "NTFS $LogFile (transaction journal, MFTECmd)", budget)
    elif logfile.is_file() and quick:
        skip("mftecmd-logfile", "skipped (NEXUS_TOOL_LANE_QUICK=1)")
    else:
        skip("mftecmd-logfile", f"missing or too small {logfile}")

    # Scheduled tasks — offline XML only. A live `schtasks /query` reads the
    # examiner host, not the image (WO-TA item 1). Stage 0 collects live tasks
    # on a named target.
    #
    # WO-TA item 4 / D50: there is deliberately NO copy block here. This used to
    # copy the first 50 of 225 task files as raw text, so 175 tasks - exactly
    # the ones an intruder plants - never reached the index, while the gate
    # still reported the lane complete. The task XMLs are not host evidence
    # (is_host_evidence), so the ingest routing already routes every one of them
    # to ScheduledTasksImporter, which indexes them under the registry's own
    # family name (`tasks`) with registration date, principal, actions and
    # triggers as typed fields. The cap was removed there too; a second cap in
    # this planner would have reintroduced the same defect one layer down.

    # PowerShell history — parse the already-copied ConsoleHost_history.txt
    for user in users:
        hist = (
            user / "AppData/Roaming/Microsoft/Windows/PowerShell"
            / "PSReadLine/ConsoleHost_history.txt"
        )
        if hist.is_file():
            d = extractions / "powershell_history"
            d.mkdir(parents=True, exist_ok=True)
            _copy_text(extractions, f"powershell_history/{user.name}-history.txt", hist)

    # Browser profiles — Hindsight reads every profile directory of every browser.
    # A registered History or places database is enough to identify a profile;
    # requiring a second marker drops valid partial collections. Chrome's
    # profiles beyond Default were left out with no row, so a user's second
    # profile went unread while Edge's was read (TA-5.4 (iv)); the examiner's
    # `chrome_profiles` extra adds SQLECmd's History parse of them, as the
    # default lane does for Default.
    browser_roots = (
        ("Chrome", Path("AppData/Local/Google/Chrome/User Data")),
        ("Edge", Path("AppData/Local/Microsoft/Edge/User Data")),
        ("Firefox", Path("AppData/Roaming/Mozilla/Firefox/Profiles")),
    )
    for user in users:
        for browser, relative_root in browser_roots:
            profiles_root = user / relative_root
            if not profiles_root.is_dir():
                continue
            try:
                profiles = sorted(profiles_root.iterdir(), key=lambda p: p.name.casefold())
            except OSError:
                continue
            for prof in profiles:
                if not prof.is_dir():
                    continue
                if not _looks_like_browser_profile(prof):
                    continue
                d = extractions / "hindsight" / f"{user.name}-{browser}-{prof.name}"
                d.mkdir(parents=True, exist_ok=True)
                if _windows_tool_available("hindsight"):
                    add(
                        "hindsight",
                        ["hindsight", "-i", str(prof), "-o", str(d / "hindsight"), "-f", "jsonl"],
                        f"Hindsight {browser} ({user.name}-{prof.name})",
                        300,
                    )
                else:
                    skip("hindsight", "hindsight not installed — run tools/fetch-windows-tools.ps1 then nexus doctor")
                    break

    # USBDeview is retired from the lane (operator, TA-6, 2026-10-30). Its `/regfile` loads the SYSTEM hive through
    # the registry API, which needs an elevated process: on T01-OPT it wrote only its header row while RegRipper's
    # usbstor plugin listed the same hive's devices, and an unelevated `reg load` of the hive fails "a required
    # privilege is not held". RECmd's USBSTOR keys, RegRipper's usbstor/usb plugins and setupapi read USB history.

    # Zircolite runs once per EVTX source, in schedule_evtx_parsers, which a drive tree's winevt/Logs reaches too. A
    # second job here read the same root again with `rules_windows_merged_high.json`, a ruleset Zircolite 4.5.0 does
    # not ship, so an opted-in drive tree got a SKIP row beside the real run (TA-5.4 (v)).

    # DeepBlueCLI is planned with the other EVTX parsers (schedule_evtx_parsers), for every EVTX source.

    samples = list(sample_files or [])
    env_samples = os.environ.get("NEXUS_SAMPLE_FILES", "").strip()
    if env_samples:
        samples.extend(
            p.strip() for p in env_samples.replace(";", ",").split(",") if p.strip()
        )
    seen: set[str] = set()
    uniq: list[str] = []
    for s in samples:
        if s not in seen:
            seen.add(s)
            uniq.append(s)
    samples = uniq
    yara_rules = os.environ.get("NEXUS_YARA_RULES", "").strip()
    if samples:
        present = [Path(s) for s in samples if Path(s).is_file()]
        missing = [s for s in samples if not Path(s).is_file()]
        for s in missing:
            skip("capa", f"sample_files path missing: {s}")
        if present:
            capa_ok = _windows_tool_available("capa")
            dens_ok = _windows_tool_available("densityscout")
            yara_ok = bool(yara_rules) and _windows_tool_available("yara")
            if not capa_ok:
                skip("capa", "capa not installed — fetch with Tools/fetch-windows-tools.ps1")
            if not dens_ok:
                skip("densityscout", "densityscout not installed — fetch with Tools/fetch-windows-tools.ps1")
            if yara_rules and not yara_ok:
                skip("yara", "yara not installed — fetch with Tools/fetch-windows-tools.ps1")
            for p in present:
                if capa_ok:
                    add("capa", ["capa", str(p)], f"capa ({p.name})", 600)
                if dens_ok:
                    add("densityscout", ["densityscout", str(p)], f"densityscout ({p.name})", 120)
                if yara_ok:
                    add("yara", ["yara", yara_rules, str(p)], f"yara ({p.name})", 300)

    # Live autoruns, handles, injected threads and winpmem are Stage 0
    # (`nexus collect` against a named host). They are not planned here, even
    # if NEXUS_LIVE_RESPONSE or NEXUS_LIVE_ACQUIRE_MEMORY is set.


def _repo_root() -> Path:
    # .../src/nexus/langgraph/tool_lane.py → repo root
    return Path(__file__).resolve().parents[3]



def _job_reuse_key(host: str, tool: str, purpose: str, evidence_sha: str = "") -> tuple[str, str, str, str]:
    """What makes two jobs the same work: the host, the tool, the purpose, and the evidence bytes."""
    return (host, tool, purpose, evidence_sha)


def _is_local_path(text: str) -> bool:
    """A path on this machine (``C:\\...``), not one on the SIFT host (``/home/...``)."""
    return bool(re.match(r"^[A-Za-z]:[\\/]", text))


def _registered_evidence_hashes(case_dir: Path) -> list[tuple[str, str]]:
    """(path, sha256) of each registered evidence item that carries a hash (the lane's inputs)."""
    import json

    try:
        data = json.loads((Path(case_dir) / "evidence.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    items = data.get("evidence", []) if isinstance(data, dict) else data
    out: list[tuple[str, str]] = []
    for item in items if isinstance(items, list) else []:
        if isinstance(item, dict) and item.get("path") and item.get("sha256"):
            out.append((str(item["path"]), str(item["sha256"])))
    return out


def _norm_path(text: str) -> str:
    return str(text).replace("\\", "/").rstrip("/").lower()


def _argv_names_path(arg: str, target: str) -> bool:
    """True when an argument is the registered path, starts with it, or carries it after a flag's separator.

    logfileparser takes /LogFileFile:H:/C/$LogFile and tools take --image=H:/dump.raw: the path follows the
    flag's own ':' or '='. Without this the job never matched its registered volume, so its rows had no
    identity and a retry re-ran them (found on CASE-C5B04D31, run RUN-20261011T084105445874Z-tools-b4c9add7).
    """
    if arg == target or arg.startswith(target + "/"):
        return True
    for sep in (":", "="):
        _head, found, value = arg.partition(sep)
        if found and (value == target or value.startswith(target + "/")):
            return True
    return False


def _evidence_sha_for(job: ToolJob, hashes: list[tuple[str, str]]) -> str:
    """The sha256 of the registered item that holds this job's input (its longest matching path), or ''.

    A SIFT job names the staged copy on the SIFT host (``.../cases/<id>/evidence/<name>``). The staging
    script verifies that copy against the registered hash, so the file name under an ``evidence/`` folder
    identifies the same bytes.
    """
    args = [_norm_path(a) for a in (job.argv or []) if a]
    if job.source:
        args.insert(0, _norm_path(job.source))  # the registered source the staged copy was made from
    best_len, best_sha = -1, ""
    for path, sha in hashes:
        target = _norm_path(path)
        if not target:
            continue
        name = target.rsplit("/", 1)[-1]
        for arg in args:
            if _argv_names_path(arg, target):
                if len(target) > best_len:
                    best_len, best_sha = len(target), sha
                break
            if "/evidence/" in arg and arg.rsplit("/", 1)[-1] == name:
                if len(target) > best_len:
                    best_len, best_sha = len(target), sha
                break
    return best_sha


def _prior_ledger_rows(case_dir: Path, extractions: Path | None) -> list[dict[str, Any]]:
    """The rows of the run's own ledger, or of the flat case ledger for a case that predates runs."""
    import json

    # The run's own ledger first: the lane writes its ledger into its run folder. The flat
    # case-level ledgers are read last, for cases that predate runs.
    paths = [
        *([Path(extractions) / "_tool_lane_ledger.json"] if extractions is not None else []),
        Path(case_dir) / "extractions" / "_tool_lane_ledger.json",
        Path(case_dir) / "ledger" / "_tool_lane_ledger.json",
    ]
    for path in paths:
        if not path.is_file():
            continue
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, list) and loaded:
                return loaded
        except (OSError, json.JSONDecodeError):
            continue

    # Fallback to current run's journal if ledger is missing or corrupted
    if extractions is not None:
        from_journal = build_ledger_from_journal(extractions)
        if from_journal:
            return from_journal

    # WO-LR v2 Item 3: Reuse across runs on unchanged registered bytes
    runs_dir = Path(case_dir) / "runs"
    if runs_dir.is_dir():
        for r in sorted(runs_dir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
            if r.is_dir() and (extractions is None or r.resolve() != Path(extractions).parent.resolve()):
                prior_ledger = r / "extractions" / "_tool_lane_ledger.json"
                if prior_ledger.is_file():
                    try:
                        loaded = json.loads(prior_ledger.read_text(encoding="utf-8"))
                        if isinstance(loaded, list) and loaded:
                            return loaded
                    except (OSError, json.JSONDecodeError):
                        pass
                prior_journal = r / "extractions" / "_tool_lane_journal.jsonl"
                if prior_journal.is_file():
                    from_j = build_ledger_from_journal(prior_journal.parent)
                    if from_j:
                        return from_j
    return []


def _job_key_of_row(row: dict[str, Any]) -> tuple[str, str, str]:
    """What makes a ledger row the same work as a planned job: its host, tool and purpose."""
    return (str(row.get("host") or ""), str(row.get("tool") or ""), str(row.get("purpose") or ""))


def apply_prior_ok(
    jobs: list[ToolJob],
    case_dir: Path,
    extractions: Path | None = None,
    rerun_tools: frozenset[str] | None = None,
    carry: bool = False,
) -> int:
    """Reuse prior OK ledger rows so leftover re-runs do not re-parse Hayabusa/MFT.

    A row is reused only for the same evidence: the key is host + tool + purpose + the registered
    sha256 of the job's input (WO-TA item 12). A job with no registered input, and a row with no
    recorded hash, are run again. ``NEXUS_TOOL_LANE_RERUN=1`` disables reuse.

    ``carry`` is the retry's rule (2026-10-11): an OK row is reused for the job it recorded, whatever bytes
    the argv names. A staged copy names its staging folder, so the keyed rule never matched sbecmd, sidr,
    bitsparser or bmc-tools, and each retry re-ran them and wrote their outputs again.
    """
    if os.environ.get("NEXUS_TOOL_LANE_RERUN", "").strip().lower() in ("1", "true", "yes"):
        return 0
    index: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    by_job: dict[tuple[str, str, str], dict[str, Any]] = {}
    for row in _prior_ledger_rows(case_dir, extractions):
        if row.get("status") != "OK":
            continue
        key = _job_reuse_key(
            str(row.get("host") or ""),
            str(row.get("tool") or ""),
            str(row.get("purpose") or ""),
            str(row.get("evidence_sha") or ""),
        )
        index.setdefault(key, row)
        by_job.setdefault(_job_key_of_row(row), row)
    hashes = _registered_evidence_hashes(case_dir)
    reused = 0
    for job in jobs:
        if job.status != "PENDING":
            continue
        job.evidence_sha = _evidence_sha_for(job, hashes)
        if rerun_tools and job.tool in rerun_tools:
            continue  # the examiner asked for this tool to run again: its OK rows are not reused
        if carry:
            old = by_job.get((job.host, job.tool, job.purpose))
            if old and job.evidence_sha and str(old.get("evidence_sha") or "") not in ("", job.evidence_sha):
                continue  # the registered bytes differ from the ones this row was made from: run again
        else:
            if not job.evidence_sha:
                continue  # no registered input to key on: the job runs again
            old = index.get(_job_reuse_key(job.host, job.tool, job.purpose, job.evidence_sha))
        if not old:
            continue
        # An OK row whose local output has gone is not a result: the job runs again. A SIFT
        # row names its output on the SIFT host, which this machine cannot check, so the
        # lane's own OK record stands for it.
        saved = str(old.get("output_saved_to") or "")
        if saved and (str(old.get("host") or "").lower() != "sift" or _is_local_path(saved)) and not Path(saved).exists():
            continue
        # A reused row must carry what a fresh row carries: the tool's version (WO-TA
        # item 8). Rows written before lineage was recorded have none, so they run again
        # rather than reach the committed run without a version (the 2026-10-10 SC1 run
        # reused 420 rows with empty lineage, and most of the version failures came from them).
        lineage = dict(old.get("lineage") or {}) if isinstance(old.get("lineage"), dict) else {}
        if not lineage_version(lineage):
            continue
        job.status = "OK"
        job.evidence_sha = job.evidence_sha or str(old.get("evidence_sha") or "")
        job.lineage = lineage
        job.audit_id = str(old.get("audit_id") or "")
        job.output_saved_to = str(old.get("output_saved_to") or "")
        job.output_files = list(old.get("output_files") or [])
        job.reason = "reused prior OK (from this run's ledger)"
        if extractions is not None:
            extractions_path = Path(extractions)
            new_output_files = []
            for item in job.output_files:
                p_str = item.get("path") if isinstance(item, dict) else str(item)
                p = Path(p_str)
                if p.is_file():
                    try:
                        if not p.is_relative_to(extractions_path):
                            dest = extractions_path / job.tool / p.name
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            if not dest.is_file():
                                try:
                                    os.link(p, dest)
                                except (OSError, NotImplementedError):
                                    shutil.copy2(p, dest)
                            if isinstance(item, dict):
                                item_copy = dict(item)
                                item_copy["path"] = str(dest)
                                new_output_files.append(item_copy)
                            else:
                                new_output_files.append(str(dest))
                            continue
                    except Exception:
                        pass
                new_output_files.append(item)
            job.output_files = new_output_files
            if job.output_saved_to:
                saved_p = Path(job.output_saved_to)
                if saved_p.is_file():
                    try:
                        if not saved_p.is_relative_to(extractions_path):
                            saved_dest = extractions_path / job.tool / saved_p.name
                            saved_dest.parent.mkdir(parents=True, exist_ok=True)
                            if not saved_dest.is_file():
                                try:
                                    os.link(saved_p, saved_dest)
                                except (OSError, NotImplementedError):
                                    shutil.copy2(saved_p, saved_dest)
                            job.output_saved_to = str(saved_dest)
                    except Exception:
                        pass
        reused += 1
    return reused


def _settle_prior_rows(
    jobs: list[ToolJob],
    case_dir: Path,
    extractions: Path | None,
    *,
    carry_ok: bool,
    only_tools: frozenset[str] | None,
) -> list[dict[str, Any]]:
    """What a retry keeps of the run's ledger. ``jobs`` is changed in place.

    A retry never touches a passing job. Every OK row of the run is carried into the new ledger, whether or
    not the plan still names its job: the mftecmd body row was lost when its opt-in changed the plan
    (2026-10-11). A targeted retry (``--tool``) runs only the named tools. Every other planned job keeps the
    row the run already has for it, or is recorded SKIP when the run has none. A non-OK row of a job the plan
    no longer names is superseded, and is dropped. Returns the rows to carry; the lane writes them first.
    """
    if not carry_ok:
        return []
    prior_by_job: dict[tuple[str, str, str], dict[str, Any]] = {}
    for row in _prior_ledger_rows(case_dir, extractions):
        prior_by_job.setdefault(_job_key_of_row(row), row)
    planned = {(job.host, job.tool, job.purpose) for job in jobs}
    carried: list[dict[str, Any]] = []
    kept: list[ToolJob] = []
    for job in jobs:
        key = (job.host, job.tool, job.purpose)
        if str(job.tool or "").strip().lower() in _DEFAULT_OPTIONAL_TOOL_SKIP_REASONS:
            _apply_default_optional_tool_skips([job])
            kept.append(job)
            continue
        if only_tools and job.tool not in only_tools:
            if key in prior_by_job:
                carried.append(dict(prior_by_job[key]))  # the run's own row stands; the job is not run again
                continue
            if job.status == "PENDING":
                job.status = "SKIP"
                job.reason = "not part of this targeted re-run (--tool)"
        kept.append(job)
    jobs[:] = kept
    for key, row in prior_by_job.items():
        if (
            key not in planned
            and row.get("status") == "OK"
            and str(row.get("tool") or "").strip().lower() not in _DEFAULT_OPTIONAL_TOOL_SKIP_REASONS
        ):
            carried.append(dict(row))  # a passing job the plan no longer names keeps its record
    return carried


def _hold_examiner_skips(jobs: list[ToolJob], case_dir: Path) -> None:
    """A job the examiner skipped (``nexus lane skip``) stays skipped, on every pass (2026-10-11).

    The gate records each skip by its tool and purpose. Without this check a later pass planned the job again
    and ran it, which overrode the examiner's decision.
    """
    from nexus.langgraph.lane_gate import read_lane_gate

    held = {
        (str(item.get("tool") or ""), str(item.get("purpose") or ""))
        for item in (read_lane_gate(case_dir).get("examiner_skips") or [])
        if isinstance(item, dict)
    }
    for job in jobs:
        if job.status == "PENDING" and (job.tool, job.purpose) in held:
            job.status = "SKIP"
            job.reason = "examiner skip (recorded with nexus lane skip): not run again"


def _tool_elapsed(result: Any) -> float:
    """The tool's own elapsed seconds, when its response reports them (WO-TA item 10)."""
    try:
        return round(float((result or {}).get("elapsed_seconds") or 0.0), 1)
    except (AttributeError, TypeError, ValueError):
        return 0.0


def lineage_version(lineage: dict) -> str:
    """The version a lineage record declares, or "" when it declares none."""
    for key in ("version", "file_version", "product_version"):
        text = str((lineage or {}).get(key) or "").strip()
        if text:
            return text
    return ""




def _remote_cases_root() -> str:
    """The SIFT host's cases folder, as the pull names it."""
    from nexus.case.sift_sync import _ssh_opts

    return _ssh_opts()["remote_cases"]


def _pull_sift_run_outputs(
    case_dir: Path, run_id: str, jobs: list[ToolJob], ledger: list[dict[str, Any]],
) -> str:
    """Collect this run before ledger/gate finalization; missing output is a failure."""
    if not _sift_jobs_ran(jobs):
        return ""
    from nexus.case.run_paths import run_extractions_dir
    from nexus.case.sift_sync import pull_sift_extractions

    try:
        dest = run_extractions_dir(case_dir, run_id).parent / "sift" / "extractions"
        pulled = pull_sift_extractions(case_dir.name, case_dir, dest, run_id=run_id)
        if pulled is None:
            raise RuntimeError("named run output pull produced no local destination")
        promoted = _promote_sift_pull(Path(pulled))
        return f"; sift_pull={pulled} promoted={len(promoted)}"
    except Exception as exc:  # the failed transfer must be visible to the gate
        reason = f"SIFT named-run output pull failed: {exc}"
        log.error("%s", reason)
        # The command ran remotely; delivery is an operator-host operation.
        # Keep its actual result. A failed transfer is not deferred SIFT work.
        ledger.append({
            "tool": "sift_pull", "host": "operator", "status": "FAIL",
            "purpose": f"collect SIFT outputs for {case_dir.name}/{run_id}",
            "reason": reason,
        })
        return f"; sift_pull_error={exc}"


def _sift_jobs_ran(jobs: list[ToolJob]) -> bool:
    """Whether this run sent any job to the SIFT host (a skipped, blocked or unsent one is not sent)."""
    return any(j.host == "sift" and str(j.status).upper() not in ("SKIP", "BLOCKED", "PENDING") for j in jobs)




async def _align_remote_active_case(activate_tool, case_id: str) -> str:
    """Point the SIFT host's active case at this case before its jobs run.

    ``run_command`` persists into the remote host's **active** case, and
    ``pull_sift_extractions`` reads ``<remote_cases_root>/<case_id>/extractions``.
    When the two disagree — the host's active case drifts whenever anyone runs a
    command for another case — every SIFT output is written where the pull never
    looks, and the lane still reports OK. That is a silent loss of the whole pack.

    ``activate_tool`` must be the MCP's **``case_activate``** tool. Passing
    ``run_command`` here (the first version did) calls
    ``run_command(case_id=…)`` — a request with no ``command`` — so nothing is
    activated and the helper merely warns. Found 2026-10-03 by clearing the
    remote active case and re-running the lane: the alignment did not restore it.
    """
    if activate_tool is None:
        log.warning(
            "tool_lane: no case_activate tool on the SIFT MCP — cannot align the "
            "remote active case; the pull reads %s/extractions, so check the host",
            case_id,
        )
        return ""
    try:
        raw = await call_tool(
            activate_tool, {"case_id": case_id}, label="case_activate"
        )
        # MCP returns a content list; the payload is JSON in its text part.
        payload = raw
        if isinstance(payload, list):
            first = payload[0] if payload else {}
            payload = first.get("text") if isinstance(first, dict) else first
        if isinstance(payload, str):
            import json as _json

            try:
                payload = _json.loads(payload)
            except ValueError:
                payload = {}
        status = str((payload or {}).get("status") or "")
        if status == "activated":
            log.info("tool_lane: SIFT active case set to %s", case_id)
            return "activated"
        log.warning(
            "tool_lane: could not confirm the SIFT active case (%s) — the pull "
            "reads %s/extractions, so check the host before trusting sift_pull",
            status or "no status", case_id,
        )
        return status
    except Exception as exc:  # noqa: BLE001 — never fail the lane on this
        log.warning("tool_lane: SIFT active-case alignment skipped: %s", exc)
        return ""


def persist_truncation_reason(result: dict[str, Any]) -> str:
    """Why a capture reported incomplete is not OK, or "" when it is whole.

    A tool whose output was cut mid-stream produced an incomplete artifact; the
    lane must not record that as processed, or the evidence gate clears on a
    half-parsed file and the index carries partial rows as if they were all.
    """
    if result.get("persist_truncated"):
        return (
            "captured output is incomplete — treat this evidence as "
            "unparsed, not clean"
        )
    return ""


#: Plugins that walk the process list. A zero-row result from one of these is
#: not "the system had nothing to show": with a populated psscan it means the
#: walk produced nothing, which is a coverage gap (WO-V6). ``malfind`` and
#: ``ldrmodules`` iterate the same list, so they inherit the same blind spot.
PROCESS_LIST_PLUGINS = frozenset({
    "windows.pslist", "windows.pstree", "windows.dlllist", "windows.handles",
    "windows.envars", "windows.cmdline", "windows.malfind", "windows.ldrmodules",
    "linux.pslist",
})

PSScan_PLUGINS = ("windows.psscan", "linux.psscan")

#: Plugins that read the registry through the kernel's module/hive list, so a
#: broken list walk empties them too (register D18). An empty key is legitimate
#: on its own, so these are only reported when this run proved the list is
#: unreadable.
REGISTRY_PLUGINS = frozenset({
    "windows.registry.printkey",
})


#: The reason `_empty_output_status` writes when a tool exited cleanly and
#: produced nothing. Shared, so the memory-pack reconciliation recognises that
#: specific failure instead of matching on prose.
EMPTY_OUTPUT_FAIL_MARKER = "exited cleanly but produced no output file"


#: Tools that can legitimately parse an artifact and find ZERO entries. Each
#: value is the set of phrases the tool prints when it examined the artifact and
#: it held nothing; any one of them, with no output file written, is a zero
#: result rather than an unparsed one.
#:
#: A tool absent from this table that writes nothing stays **FAIL** — an OK row
#: with no output is a silent coverage gap, and that default does not move. The
#: entries here are the tools whose own capture proves the artifact is empty.
_EMPTY_OUTPUT_MARKERS: dict[str, tuple[str, ...]] = {
    "thumbcache_viewer": ("there are no more entries",),
    # RECmd reports this after processing a hive and finding no key/value pairs
    # for the batch. On S08 it wrote no CSV for 13 such hives; the captured
    # stdout is the tool's proof that the evidence was read, not a silent miss.
    "recmd": ("found 0 key/value pairs across",),
    # "Found 0 files" (a directory of a supported type with nothing in it) and
    # "Processed 0 out of 0 files" (the summary line). Both appear together; the
    # pair means no .lnk was present, not that LECmd failed. Measured on the
    # SC1 run: the Administrator profile's Recent folder holds only the
    # Auto/CustomDestinations subdirectories and desktop.ini.
    "lecmd": ("found 0 files", "processed 0 out of 0 files"),
    # Every map whose IdentityQuery matched found nothing, so SQLECmd writes no
    # CSV. A map that *had* rows writes its file and never reaches this branch,
    # so the phrase can only appear here when the result set is genuinely empty.
    "sqlecmd": ("did not return any results",),
    # Hayabusa parses every event and writes only the events with a rule hit. Its summary
    # "Events with hits / Total events: 0 / N" (N > 0) is the tool's own testimony that the
    # logs held events and none matched: an empty timeline, not an unparsed one. Measured on
    # the 2026-10-10 design-flow run: 64 events, 0 hits, a 0-byte evtx-timeline.csv.
    "hayabusa": ("events with hits / total events: 0 /",),
}

#: Colour codes some tools print into stdout. They break plain-text markers, so they are
#: removed before a marker is matched.
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def _job_row_count(job: ToolJob) -> int:
    """Rows in a completed job's output. 0 when nothing is readable.

    Two sources, in order, because a SIFT job's output file lives on the SIFT
    host: the local file (Windows jobs, and pulled SIFT outputs), then the
    execution result the MCP returned. For a ``vol -r jsonl`` job the reply
    body carries the rows, so an empty body means zero rows — which is the
    signal WO-V6 needs.
    """
    candidates = [job.output_saved_to, *list(job.output_files or [])]
    for candidate in candidates:
        value = candidate.get("path") if isinstance(candidate, dict) else candidate
        if not value:
            continue
        path = Path(str(value))
        try:
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        counted = _count_rows(text)
        if counted is not None:
            return counted
    candidate = job.result.get("stdout_lines")
    if candidate is not None:
        try:
            return int(candidate)
        except (TypeError, ValueError):
            pass
    # Remote (or unreadable) output: use what the job returned.
    body = str(job.result.get("data") or job.result.get("output") or "")
    counted = _count_rows(body)
    return counted if counted is not None else 0


def _count_rows(text: str) -> int | None:
    """Rows in a capture: a JSON array's length, else non-empty lines."""
    import json

    stripped = (text or "").strip()
    if not stripped:
        return 0
    if stripped.startswith("["):
        try:
            loaded = json.loads(stripped)
        except ValueError:
            loaded = None
        if isinstance(loaded, list):
            return len(loaded)
    return sum(1 for line in stripped.splitlines() if line.strip())


def reconcile_process_list_coverage(
    jobs: list[ToolJob],
    case_dir: Path | str,
    ledger: list[dict[str, Any]] | None = None,
    run_id: str = "",
) -> list[ToolJob]:
    """WO-V6: a plugin that needs the kernel module list, with no rows.

    The job becomes **WARN** (not FAIL — the pack is still usable, it is the
    *absence claim* that would be wrong), a ``coverage_gap`` negative-space
    event is recorded, and the ledger row is updated so it no longer reads
    "no findings".

    Two families depend on that list, and they are treated differently because
    the evidence differs (WO-V6, then register D18):

    * **Process-list walk** (`pslist`/`pstree`/`dlllist`/`handles`/`envars`/
      `cmdline`/`malfind`/`ldrmodules`). If ``psscan`` saw processes and one of
      these returned nothing, the walk failed — always a coverage gap. The row
      may arrive as OK (something saved, zero rows) or as the empty-output FAIL
      ("exited cleanly but produced no output file"); both are the same fact. A
      FAIL for any *other* reason (truncated capture, non-zero exit, tool error)
      is left alone.
    * **Registry keys** (`windows.registry.printkey`). An empty key is a
      legitimate result, so emptiness alone proves nothing. It is a gap only
      when the same run has *already* shown the module list is unreadable — a
      broken list walk in this run — which is the shared prerequisite. On the
      A9 image the three printkey jobs were empty with no "key not found"
      message and ``psxview``'s pslist column was False for all 130 processes,
      so the keys could not be read rather than being absent.
    """
    vol_jobs = [job for job in jobs if job.tool == "vol" and job.argv]
    # Count per JOB, not per plugin. The pack schedules three
    # `windows.registry.printkey` jobs (Run, RunOnce, Services), so a
    # plugin-keyed map collapses them to whichever ran last: an empty key could
    # stay OK because a sibling key had rows, and a key that *did* have rows
    # could be marked WARN "returned nothing" (register D24/V8). `id(job)` is
    # the identity here — the jobs live for the whole call, and the same holds
    # for any future plugin scheduled more than once (e.g. `handles --pid`).
    counts = {id(job): _job_row_count(job) for job in vol_jobs if job.status == "OK"}

    def _count(job: ToolJob) -> int:
        return counts.get(id(job), 0)

    scan = max(
        (
            _count(job)
            for job in vol_jobs
            if vol_plugin_name(job.argv) in PSScan_PLUGINS
        ),
        default=0,
    )
    warned: list[ToolJob] = []
    if scan <= 0:
        return warned

    def _empty(job: ToolJob) -> bool:
        if job.status == "OK":
            return _count(job) == 0
        return job.status == "FAIL" and EMPTY_OUTPUT_FAIL_MARKER in job.reason

    # Is the module list reachable in this run? Any process-list walk that
    # produced nothing while psscan saw processes says no.
    list_walk_broken = any(
        vol_plugin_name(job.argv) in PROCESS_LIST_PLUGINS and _empty(job)
        for job in vol_jobs
    )

    for job in vol_jobs:
        plugin = vol_plugin_name(job.argv)
        if plugin in PROCESS_LIST_PLUGINS:
            what = "process-list walk"
        elif plugin in REGISTRY_PLUGINS:
            # Only a gap when this run proved the list is unreadable.
            if not list_walk_broken:
                continue
            what = "registry read"
        else:
            continue
        if not _empty(job):
            continue
        job.status = "WARN"
        job.reason = (
            f"{what} returned nothing while psscan saw {scan} process(es) "
            "— a coverage gap, not evidence of absence"
        )
        warned.append(job)
        if ledger is not None:
            for row in ledger:
                if (row.get("tool"), row.get("purpose")) == (job.tool, job.purpose):
                    row["status"] = "WARN"
                    row["reason"] = job.reason
                    break
        try:
            from nexus.analysis.negative_space import record

            # The run id travels with the event: without it two runs on one
            # case are indistinguishable and the report can repeat a gap from
            # an earlier run (register D19).
            refs = [f"psscan:{scan}"]
            if run_id:
                refs.append(f"run:{run_id}")
            record(
                case_dir,
                "coverage_gap",
                plugin,
                job.reason,
                refs=refs,
            )
        except Exception:  # noqa: BLE001 — the lane must not die on an audit
            log.debug("coverage_gap event failed", exc_info=True)
    return warned


def vol_plugin_name(argv: list[str]) -> str:
    """The plugin token in a vol argv, which is not always the last argument."""
    for arg in argv:
        if arg.startswith(("windows.", "linux.", "mac.")):
            return arg
    return argv[-1] if argv else ""


def parse_vol_plugin_names(text: str) -> set[str]:
    """Plugin names from ``vol -h``. An empty parse means the probe failed."""
    return {
        match.group(1).lower()
        for match in re.finditer(
            r"\b((?:windows|linux|mac)\.[A-Za-z0-9_.]+)\b",
            text or "",
        )
    }


def _local_file_bytes(path: str) -> int | None:
    """Size when the memory image is on this machine. A remote path stays unknown."""
    try:
        size = Path(path).stat().st_size
    except OSError:
        return None
    return size if size > 0 else None


def scale_memory_timeout(floor: int, image_bytes: int | None) -> int:
    """WO-A9: one times the floor per GiB, never below the floor, never above 8x."""
    if not image_bytes or image_bytes <= 0:
        return floor
    gib = image_bytes / float(1 << 30)
    scale = min(8.0, max(1.0, gib))
    return int(floor * scale)


#: Memory-image signatures, read from the file rather than from its name.
#: A name tells you what the acquirer decided to call the file; the format
#: header tells you what Volatility 3 can actually open, and those two have
#: disagreed in every case where it mattered (a renamed raw dump, a crash dump
#: saved as `.bin`, a hibernation file). Source: the Volatility 3 symbol /
#: layer writers that accept these formats - `ELF64` for Linux LIME/AVML,
#: `MDMP`/`PAGEDUMP`/`PAGEDU64` for Windows crash/hibernation, `VmSS`/`VmCore`
#: for VMware saved state, `EWF` for E01, `QFI\xfb` for QEMU qcow2, `KDMV` for
#: VMWare sparse, and `conectix`/`vhdx` for virtual disks.
_MEMORY_MAGICS: tuple[bytes, ...] = (
    b"MDMP",           # Windows minidump / crash dump (windows.crashdump)
    b"PAGEDUMP",       # Windows 32-bit hibernation file (hibernation file)
    b"PAGEDU64",       # Windows 64-bit hibernation file
    b"VmSS",           # VMware saved-state (.vmss)
    b"VmCore",         # VMware checkpoint (.vmem)
    b"EWF",            # Expert Witness Format (E01)
    b"QFI\xfb",        # QEMU qcow2
    b"KDMV",           # VMware sparse (vmdk monolithic sparse)
    b"conectix",       # Microsoft VHD
    b"vhdx",           # Microsoft VHDX
    b"\x7fELF",        # Linux LIME / AVML (elf64 core)
    b"LiME",           # LIME marker after the ELF header
)

#: Extensions that name a memory image. Used ONLY as a tie-breaker when the
#: header is unreadable (a path that does not exist yet, a remote path): the
#: format header always wins when it can be read, because a name is a claim
#: and a header is a fact.
_MEMORY_SUFFIXES = {
    ".img", ".raw", ".mem", ".vmem", ".vmss", ".vmsn", ".dmp", ".dump",
    ".lime", ".avml", ".hiberfil", ".core", ".bin",
}

#: Below this size a "memory image" is a fragment or a text export, and
#: Volatility 3 will reject it with a symbol-table error that reads like a
#: tooling fault. The reviewer's coverage filter uses the same 512 MiB floor.
_MEMORY_MIN_BYTES = 512 * 1024 * 1024


def memory_image_kind(path: Path | str) -> str:
    """Classify a file as a memory image, from the file, never from its name.

    Returns one of:

    * ``""`` — not a memory image.
    * ``"header"`` — a recognised format header, so Volatility 3 can open it.
    * ``"suffix"`` — a memory-looking name with no readable header (remote
      path, missing file, or a header this list does not carry). The jobs are
      still scheduled, because refusing them would silently drop evidence.

    The size floor applies to the ``suffix`` verdict only: an unreadable name
    alone is not evidence of an image, and a 4 KB ``.mem`` is usually a
    leftover. A recognised header is accepted at any size.
    """
    p = Path(str(path))
    suffix = p.suffix.lower()
    try:
        size = p.stat().st_size
    except OSError:
        size = 0
    try:
        with open(p, "rb") as fh:
            head = fh.read(16)
    except OSError:
        head = b""
    if head:
        # A LIME image is ELF with the marker at a fixed offset past the
        # header; the ELF magic alone is enough to route it.
        for magic in _MEMORY_MAGICS:
            if head.startswith(magic):
                return "header"
    if suffix in _MEMORY_SUFFIXES and (size >= _MEMORY_MIN_BYTES or size == 0):
        # size == 0 means the path is not readable here (remote host), so the
        # name is the only signal available and it is not a reason to drop it.
        return "suffix"
    return ""


def registered_memory_images(case_dir: Path) -> list[dict[str, Any]]:
    """The examiner's registered memory images, from the evidence registry.

    Only **original** registered items are returned: a derived tool output
    (``kind == "tool_extraction"``) is the lane's own stdout and is never
    evidence the examiner registered (D57). SC1's registry held 1,127 items
    and most were exactly that, which is why a reconciliation over the raw
    list cannot tell the examiner's evidence from the lane's own output.
    """
    from nexus.case.evidence_service import list_evidence

    out: list[dict[str, Any]] = []
    try:
        rows = list_evidence(Path(case_dir))
    except Exception as exc:  # noqa: BLE001 — planning must not die on a registry
        log.debug("registered evidence unreadable (%s): %s", case_dir, exc)
        return out
    for row in rows:
        if not isinstance(row, dict):
            continue
        if str(row.get("kind") or "") == "tool_extraction":
            continue
        raw = str(row.get("path") or "").strip()
        if not raw:
            continue
        kind = memory_image_kind(raw)
        if not kind:
            continue
        out.append({
            "path": raw,
            "kind": kind,
            "name": Path(raw).name,
            "registered_at": str(row.get("registered_at") or ""),
            "host": str(row.get("host") or ""),
        })
    return out


def mark_missing_vol_plugins(jobs: list[ToolJob], available: set[str]) -> list[ToolJob]:
    """WO-A9: a plugin the host does not have is SKIP, not FAIL.

    ``available`` is the set of names the host listed. ``vol -h`` prints the
    fully-qualified module path (``windows.pslist.PsList``) while a job asks for
    the module (``windows.pslist``), so the match is by prefix, not equality:
    exact matching marked every plugin "not installed on this SIFT host" and
    skipped the entire pack (found on the D12 lane re-run once the probe could
    actually see the list). An empty set is a failed probe and changes nothing.
    """
    if not available:
        return jobs
    known = {name.lower() for name in available}

    def _present(plugin: str) -> bool:
        plugin = plugin.lower()
        return plugin in known or any(k.startswith(plugin + ".") for k in known)

    for job in jobs:
        if job.tool != "vol" or job.status != "PENDING" or not job.argv:
            continue
        plugin = vol_plugin_name(job.argv)
        if not _present(plugin):
            job.status = "SKIP"
            job.reason = f"plugin {plugin} is not installed on this SIFT host"
    return jobs


def plan_sift_triage(
    sift_evidence_root: str,
    triage_root: str | None = None,
    memory_file: str | None = None,
    sift_os: str | None = None,
    disk_image: str | None = None,
    disk_offset: str | int | None = None,
    remote_extractions: str = "",
) -> list[ToolJob]:
    """Build SIFT jobs when a Linux-visible evidence root is configured.

    ``run_command`` denies shells (bash/sh) and shell metacharacters — only
    direct binaries with simple argv are scheduled.

    Memory: Volatility 3 plugins follow the target OS — ``sift_os`` (or
    ``NEXUS_SIFT_OS``) set to ``linux`` selects ``linux.*`` plugins; the
    default keeps the Windows profile for backward compatibility.

    Disk: a raw image via ``disk_image`` / ``NEXUS_SIFT_DISK`` schedules the
    SleuthKit pair the Windows lane cannot do (it only sees extracted files,
    never a raw image) — ``mmls`` (partition layout) + ``fls -r`` (recursive
    listing). ``NEXUS_SIFT_BULK=1`` adds bulk_extractor record carving
    (hours). ``blkls``/``icat`` stay manual: blkls streams GBs to stdout
    (same pipe-deadlock class as mactime) and icat needs an inode per call.

    Default pack for KAPE triage testing: **Volatility against memory only**.
    Full E01 / ``fls`` is opt-in via explicit ``NEXUS_SIFT_E01`` (not assumed).
    Super-timelines (plaso) are lab-only in-lane (``NEXUS_SIFT_PLASO=1``); the
    product design builds them outside the lane and ingests the output
    (WIRING-PLAN 5.15) — they are hours-to-days jobs that must never block the
    bounded pass.
    """
    jobs: list[ToolJob] = []
    root = (sift_evidence_root or "").strip().rstrip("/")
    if not root:
        jobs.append(ToolJob(
            host="sift",
            tool=NOTE_DISCOVERY,
            argv=[],
            purpose="SIFT evidence root",
            status="SKIP",
            reason=(
                "No SIFT evidence root — set NEXUS_SIFT_EVIDENCE_ROOT or "
                "case_context.sift_evidence_root for memory/disk tools"
            ),
        ))
        return jobs

    # Native lanes supply the same run root as capture persistence and pull.
    output_root = (remote_extractions or "").strip().rstrip("/") or root

    # Memory: the examiner's declared file, or the SIFT root's own env. There is
    # deliberately NO default file name: a hard-coded "the memory is at
    # <root>/memory/<name>" both invented a path that may not exist and hid the
    # cases where no image is there at all (WO-R2F item 4 / D46). When neither
    # is given, the caller's registered-evidence reconciliation supplies the
    # image; with nothing to schedule the job is an honest SKIP below.
    mem = (memory_file or "").strip() or os.environ.get("NEXUS_SIFT_MEMORY_FILE", "").strip()
    if mem and not memory_image_kind(mem):
        # A declared path that is not a memory image is a declaration error, not
        # a reason to run Volatility 3 against a text file.
        jobs.append(ToolJob(
            host="sift",
            tool="vol",
            argv=[],
            purpose=f"Volatility3 {Path(mem).name}",
            status="SKIP",
            reason=(
                f"declared memory file {mem} is not a recognised memory image "
                "(no memory format header and no memory file extension)"
            ),
        ))
        mem = ""
    profile = (sift_os or os.environ.get("NEXUS_SIFT_OS", "")).strip().lower()
    if profile == "linux":
        plugins = (
            ("banners", 1800),
            ("linux.pslist", 3600),
            ("linux.bash", 3600),
            ("linux.sockstat", 3600),
        )
    else:
        # WO-A9 triage pack, shared with the Windows memory planner (_VOL_WINDOWS_PLUGINS).
        plugins = _VOL_WINDOWS_PLUGINS
    if not mem:
        # No image was declared and none is named in the environment. That is a
        # fact about this case, not a hole to paper over with a guessed path:
        # emit the SKIP so the gate and the completeness table show it, and keep
        # planning the rest (disk / plaso / E01) — one missing input must not
        # silently drop the other jobs on the same lane.
        jobs.append(ToolJob(
            host="sift",
            tool="vol",
            argv=[],
            purpose="Volatility3 memory",
            status="SKIP",
            reason=(
                "No memory image declared — set NEXUS_SIFT_MEMORY_FILE or "
                "case_context.sift_memory_file, or register the image as "
                "evidence so the lane reconciles it"
            ),
        ))
    else:
        image_bytes = _local_file_bytes(mem)
        for plugin, floor in plugins:
            jobs.append(ToolJob(
                host="sift",
                tool="vol",
                argv=["vol", "-f", mem, "-r", "jsonl", plugin],
                purpose=f"Volatility3 {plugin}",
                timeout=scale_memory_timeout(floor, image_bytes),
            ))
        if profile != "linux":
            for key, label in _VOL_WINDOWS_REGISTRY_KEYS:
                jobs.append(ToolJob(
                    host="sift",
                    tool="vol",
                    argv=[
                        "vol", "-f", mem, "-r", "jsonl",
                        "windows.registry.printkey", "--key", key,
                    ],
                    purpose=f"Volatility3 registry.printkey {label}",
                    timeout=scale_memory_timeout(3600, image_bytes),
                ))

    # Filesystem timeline: MFTECmd --body (Windows) → TSK mactime (SIFT),
    # injected in run_tool_lane after the bodyfile is pushed. Full-tree
    # log2timeline is opt-in (SIFT disk often cannot hold a multi-GB store).
    plaso = os.environ.get("NEXUS_SIFT_PLASO", "").strip().lower() in ("1", "true", "yes")
    if plaso:
        store = f"{output_root}/plaso.plaso"
        jobs.append(ToolJob(
            host="sift",
            tool="log2timeline",
            argv=["log2timeline.py", "--storage-file", store, root],
            purpose="Plaso super-timeline (NEXUS_SIFT_PLASO=1 — large disk required)",
            timeout=7200, prep_dirs=[output_root],
        ))
        jobs.append(ToolJob(
            host="sift",
            tool="psort",
            argv=["psort.py", "-o", "l2tcsv", "-w", f"{output_root}/plaso.csv", store],
            purpose="psort Plaso store to CSV",
            timeout=3600, prep_dirs=[output_root],
        ))

    # Raw disk image: SleuthKit is the unique solver on SIFT (the Windows lane
    # only ever sees extracted files, never a raw image).
    disk = (disk_image or os.environ.get("NEXUS_SIFT_DISK", "")).strip()
    offset = str(disk_offset if disk_offset is not None
                 else os.environ.get("NEXUS_SIFT_DISK_OFFSET", "")).strip()
    if disk:
        jobs.append(ToolJob(
            host="sift",
            tool="mmls",
            argv=["mmls", disk],
            purpose=f"TSK partition layout (mmls: {disk})",
            timeout=300,
        ))
        fls_argv = ["fls", "-r", "-p", disk]
        if offset:
            # A whole-disk image needs the partition offset: fls on sector 0
            # answers "Cannot determine file system type" (G7, dmz-www disk:
            # Linux partition at sector 2048).
            fls_argv = ["fls", "-o", offset, "-r", "-p", disk]
        jobs.append(ToolJob(
            host="sift",
            tool="fls",
            argv=fls_argv,
            purpose=f"TSK recursive file listing (fls -r{' -o ' + offset if offset else ''}: {disk})",
            timeout=3600,
        ))
        if os.environ.get("NEXUS_SIFT_BULK", "").strip().lower() in ("1", "true", "yes"):
            jobs.append(ToolJob(
                host="sift",
                tool="bulk_extractor",
                argv=["bulk_extractor", "-o", f"{output_root}/bulk_extractor", disk],
                purpose="bulk_extractor record carving (NEXUS_SIFT_BULK=1)",
                timeout=7200, prep_dirs=[output_root],
            ))

    # E01 / fls only when the operator explicitly points at an image.
    # KAPE triage on Windows (H:\) already covers filesystem artifacts.
    e01 = os.environ.get("NEXUS_SIFT_E01", "").strip()
    if e01:
        jobs.append(ToolJob(
            host="sift",
            tool="fls",
            argv=["fls", "-p", e01],
            purpose=f"fls root listing on E01 ({e01})",
            timeout=300,
        ))
    return jobs


async def _create_sift_output_dirs(
    job: ToolJob, sift_tool: Any, parse_result: Callable[[Any], dict], *,
    case_id: str = "", run_id: str = "",
) -> str:
    """Create the folders a SIFT job writes into, before the job runs. "" when all exist, else why not.

    A tool that writes into a folder (Suricata's -l) refuses one that is missing, and the lane created nothing on
    SIFT itself (2026-10-13). The step is not a job: it has no output for the empty-output guard to check.
    """
    for folder in job.prep_dirs:
        try:
            made = parse_result(await call_tool(
                sift_tool,
                {"command": f"mkdir -p {shlex.quote(folder)}",
                 "purpose": f"create the output folder for {job.tool}", "timeout": 60,
                 "save_output": False, "case_id": case_id, "run_id": run_id},
                timeout=60,
                label=f"run_command(mkdir {job.tool})",
            ))
        except Exception as exc:  # noqa: BLE001
            return f"could not create {folder} on SIFT: {exc}"
        if made.get("success") is False:
            return f"could not create {folder} on SIFT: {made.get('error') or 'no reply'}"
    return ""


def sift_unavailable_outcome(job: ToolJob) -> tuple[str, str]:
    """(status, reason) when the SIFT MCP is not available at planning time."""
    if job.critical:
        return (
            "FAIL",
            "SIFT MCP unreachable (sift_required); bring SIFT host up and retry or record examiner skip",
        )
    return "SKIP", "run_command not available on MCP"


def sift_jobs_for_lane(
    sift_root: str,
    *,
    has_sift_mcp: bool,
    triage_root: str | None = None,
    memory_file: str | None = None,
    sift_os: str | None = None,
    disk_image: str | None = None,
    disk_offset: str | int | None = None,
    declared: bool = False,
    network_inputs: dict[str, list[str]] | None = None,
    remote_extractions: str = "",
) -> list[ToolJob]:
    """Schedule SIFT jobs only when a root is named or a SIFT MCP exists.

    Windows-only stdio (no ``run_command``, no root) must not emit a SKIP
    row — that looked like a coverage hole on a KAPE host-image run.
    If SIFT MCP is connected but the root is unset, keep the honest SKIP.
    """
    root = (sift_root or "").strip()
    if not root and not has_sift_mcp:
        return []
    jobs = plan_sift_triage(
        root,
        triage_root=triage_root,
        memory_file=memory_file,
        sift_os=sift_os,
        disk_image=disk_image,
        disk_offset=disk_offset,
        remote_extractions=remote_extractions,
    )
    # EH-14b: Zeek/Suricata/nfdump for captures visible under the SIFT root.
    # Captures registered on Windows are planned with an honest SKIP row —
    # the local flow projection (execute_tool_lane) still guarantees sessions.
    if network_inputs and (network_inputs.get("pcap") or network_inputs.get("nfcapd")):
        from nexus.langgraph.network_lane import plan_network_triage

        jobs.extend(plan_network_triage(
            network_inputs.get("pcap") or [],
            network_inputs.get("nfcapd") or [],
            root,
            has_sift_mcp=has_sift_mcp,
            remote_extractions=remote_extractions,
        ))
    if declared:
        # Scoping rule (operator 2026-09-29): when SIFT is down, ONLY evidence
        # pointed at SIFT is refused - Windows artifacts on the same case keep
        # processing normally. Every PENDING SIFT-host job in this list (vol /
        # TSK / plaso and the SIFT-root network jobs appended above) is the
        # processing path for evidence the case explicitly hosts on SIFT; when
        # SIFT cannot run them, that is unprocessed evidence -> FAIL, and the
        # gate blocks. `declared` comes from case context only, so a stale
        # environment root can never trigger a refusal.
        for job in jobs:
            if job.status == "PENDING" and job.host == "sift":
                job.critical = True
    return jobs


def _hold_sift_jobs_on_stale_code(jobs: list[ToolJob], case_id: str, *, has_sift_mcp: bool) -> None:
    """A SIFT job waits, with the reason, when the host does not run this tree's code (D148).

    `nexus sift setup` refuses to start the host's server on stale code, but the host's systemd unit restarts it with
    no check. The lane compares the code once before it hands the host anything; on a difference each planned SIFT job
    keeps its command and waits (the gate's waiting state, D270) for the examiner to sync and re-run. A host whose
    code cannot be read is left to the dispatch, which reports an unreachable host as it always has.
    """
    pending = [j for j in jobs if j.host == "sift" and j.status == "PENDING" and j.argv]
    if not pending or not has_sift_mcp:
        return
    from nexus.case.sift_parity import drift_reason, host_code_drift

    drift, why = host_code_drift()
    if drift is None:
        log.warning("SIFT code parity not checked: %s", why)
        return
    if not any(drift.values()):
        return
    reason = drift_reason(drift, case_id)
    log.warning("SIFT jobs held: %s", reason)
    for job in pending:
        job.status = "SKIP"
        job.reason = reason


def _lane_concurrency() -> int:
    """Tool-lane parallelism from NEXUS_TOOL_LANE_CONCURRENCY (1..4, default 1).

    Sequential is the forensic default: deterministic ordering, no CPU
    contention on busy examiner hosts. 2-4 lets a capable host overlap
    independent parsers; each job writes its own outputs and the ledger
    appends are atomic, so results stay attributable either way.
    """
    try:
        return max(1, min(int(os.environ.get("NEXUS_TOOL_LANE_CONCURRENCY") or 1), 4))
    except (TypeError, ValueError):
        return 1


#: The Volatility 3 framework the Windows memory run records. It is the version of the pinned venv
#: (Tools/windows/memory/vol3-<version>-venv) that the wrapper runs.
_VOL3_WINDOWS_VERSION = "2.28.2"

#: WO-A9 triage pack for Volatility 3 on Windows memory. The SIFT host runs the same plugins
#: (``plan_sift_triage``). Timeouts are the small-image floor; ``scale_memory_timeout`` scales them to the image.
_VOL_WINDOWS_PLUGINS: tuple[tuple[str, int], ...] = (
    ("windows.info", 1800),
    ("windows.pslist", 3600),
    ("windows.pstree", 3600),
    ("windows.psscan", 3600),
    ("windows.cmdline", 3600),
    ("windows.dlllist", 7200),
    ("windows.handles", 7200),
    ("windows.envars", 3600),
    ("windows.netscan", 7200),
    ("windows.malfind", 7200),
    ("windows.ldrmodules", 7200),
    ("windows.psxview", 7200),
)
_VOL_WINDOWS_REGISTRY_KEYS: tuple[tuple[str, str], ...] = (
    (r"Software\Microsoft\Windows\CurrentVersion\Run", "Run"),
    (r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "RunOnce"),
    (r"System\CurrentControlSet\Services", "Services"),
)


def _vol_token(purpose: str) -> str:
    """The plugin a Volatility 3 job runs, read from its purpose. Windows and SIFT jobs name it the same way."""
    text = str(purpose or "")
    if not text.startswith("Volatility3 "):
        return ""
    return text[len("Volatility3 "):].split(" (Windows", 1)[0].strip()


def _one_engine_per_plugin(jobs: list[ToolJob]) -> None:
    """Keep one engine per plugin per image (operator decision 2026-10-11).

    The Windows Volatility 3 run is the lane's memory product. A SIFT plugin that the Windows run plans or
    already holds is not run again on SIFT: the same plugin on the same image would be indexed twice (88,965
    documents each on CASE-C5B04D31). A SIFT job that already has an OK row is kept as it is; only a pending
    SIFT job is skipped, and the row says why.
    """
    windows_plugins = {
        _vol_token(job.purpose) for job in jobs
        if job.host == "windows" and job.tool == "vol" and job.status in ("PENDING", "OK")
    }
    for job in jobs:
        if (job.host == "sift" and job.tool == "vol" and job.status == "PENDING"
                and _vol_token(job.purpose) in windows_plugins):
            job.status = "SKIP"
            job.reason = "same plugin runs on Windows (one engine per plugin per image): not run again on SIFT"


def _is_lane_memory_image(path: Path) -> bool:
    """The lane's one rule for planning memory jobs: a memory suffix and at least 512 MiB.

    Not ``memory_image_kind``: its header list also names disk formats (EWF, qcow2, VMDK, VHD/VHDX), which must not
    be given Volatility jobs.
    """
    try:
        return (path.is_file() and path.suffix.lower() in _MEMORY_SUFFIXES
                and path.stat().st_size >= _MEMORY_MIN_BYTES)
    except OSError:
        return False


def _memory_images(evidence_paths: list[str]) -> list[Path]:
    """Every memory image in the lane's paths: a registered image file, or one inside a registered folder or an
    archive's expansion (D381).

    The lane's paths are folders as often as files: a registered folder (tiny case T22 registers ``memory/``) and
    each archive expansion root (``llm_pipeline.py`` passes ``evidence/_expanded/<name>-<digest>/``). Planning only
    the paths that were themselves image files left T22's 3 GB ``mem.raw``, inside ``memory/mem.zip``, with no memory
    job. A file reached twice (registered and inside a registered folder) is planned once.
    """
    found: list[Path] = []
    seen: set[str] = set()

    def take(candidate: Path, resolved_root: Path | None = None) -> None:
        try:
            if candidate.is_symlink():
                return
            if not _is_lane_memory_image(candidate):
                return
            resolved = candidate.resolve()
            if resolved_root is not None and not resolved.is_relative_to(resolved_root):
                return
        except OSError:
            return
        key = os.path.normcase(str(resolved))
        if key not in seen:
            seen.add(key)
            found.append(candidate)

    for raw in evidence_paths:
        path = Path(str(raw))
        if path.is_dir():
            try:
                resolved_root = path.resolve()
            except OSError:
                continue
            for root, dirs, files in os.walk(path, followlinks=False):
                dirs.sort()
                for name in sorted(files):
                    take(Path(root) / name, resolved_root)
        else:
            take(path)
    return found


def _memory_vol3_jobs(evidence_paths: list[str], extractions: Path) -> list[ToolJob]:
    """Volatility 3 2.28.2 on each registered Windows memory image, run on the Windows host.

    Operator decision 2026-10-11: Volatility 3 runs on Windows, through the pinned ``vol3`` wrapper
    (Tools/windows/extra/vol3/run-vol3.py and its venv). Each job is tool ``vol``, so the output is the
    ``vol`` family the index reads. The image is read in place, never copied.
    """
    jobs: list[ToolJob] = []
    for img in _memory_images(evidence_paths):
        if not _windows_tool_available("vol3"):
            jobs.append(ToolJob(
                host="windows", tool="vol", argv=[], purpose="", status="SKIP",
                reason="vol3 not installed - run Tools/windows/extra/vol3/run-vol3.py's venv setup "
                       f"(Tools/windows/memory/vol3-{_VOL3_WINDOWS_VERSION}-requirements.txt)",
            ))
            continue
        image_bytes = img.stat().st_size
        for plugin, floor in _VOL_WINDOWS_PLUGINS:
            jobs.append(ToolJob(
                host="windows", tool="vol",
                argv=["vol3", "-f", str(img), "-r", "jsonl", plugin],
                purpose=f"Volatility3 {plugin} (Windows, {_VOL3_WINDOWS_VERSION})",
                timeout=scale_memory_timeout(floor, image_bytes),
            ))
        for key, label in _VOL_WINDOWS_REGISTRY_KEYS:
            jobs.append(ToolJob(
                host="windows", tool="vol",
                argv=["vol3", "-f", str(img), "-r", "jsonl",
                      "windows.registry.printkey", "--key", key],
                purpose=f"Volatility3 registry.printkey {label} (Windows, {_VOL3_WINDOWS_VERSION})",
                timeout=scale_memory_timeout(3600, image_bytes),
            ))
    return jobs


def _memory_image_jobs(evidence_paths: list[str], extractions: Path) -> list[ToolJob]:
    """One MemProcFS job per registered memory image (WO-TA item 6).

    The image is read in place, never copied. Uses the lane's memory detector
    (`_MEMORY_SUFFIXES`, `_MEMORY_MIN_BYTES`), so a file is memory in one place only.
    """
    jobs: list[ToolJob] = []
    for img in _memory_images(evidence_paths):
        out = extractions / "memprocfs" / _unique_name(img)
        if _windows_tool_available("memprocfs"):
            jobs.append(ToolJob(
                host="windows", tool="memprocfs",
                # --elastic-licence: the operator accepted the Elastic licence for the FindEvil rules on
                # 2026-10-11 (WO-TA item 6). The wrapper passes -license-accept-elastic-license-2-0 to MemProcFS.
                argv=["memprocfs", "--image", str(img), "--out", str(out), "--elastic-licence"],
                purpose=f"MemProcFS forensic + FindEvil, Elastic licence accepted ({img.name})", timeout=7200,
            ))
        else:
            jobs.append(ToolJob(
                host="windows", tool="memprocfs", argv=[], purpose="",
                status="SKIP",
                reason="memprocfs not installed — run tools/fetch-windows-tools.ps1 then nexus doctor",
            ))
    return jobs


async def run_tool_lane(
    *,
    tools: dict[str, Any],
    evidence_path: str,
    case_id: str,
    run_id: str,
    case_context: dict[str, str] | None = None,
    parse_result: Callable[[Any], dict],
    skip_rag: bool = True,
    pipeline_mode: str = "",
    strict: bool | None = None,
    evidence_paths: list[str] | None = None,
    on_event: Callable[[str, str, dict[str, Any]], None] | None = None,
    rerun_tools: frozenset[str] | None = None,
    carry_ok: bool = False,
    only_tools: frozenset[str] | None = None,
    defer_analysis: bool = False,
) -> dict[str, Any]:
    """Execute the planned triage lane via MCP tools. Returns ledger + audit_ids.

    ``carry_ok`` and ``only_tools`` are the retry's rules (see ``_settle_prior_rows``).

    RAG does not belong in this lane (``skip_rag=True``). Coverage/design load
    RAG in ``ensure_rag`` / interpret. Strict FAIL→error is **tools mode only**.
    Pipeline callers defer N4 output until after I1; standalone lane retries
    keep the default immediate query-pack/timeline write.
    """
    from nexus.case.run_paths import run_extractions_dir
    from nexus.config import settings

    ctx = dict(case_context or {})
    case_dir = settings.cases_root / case_id
    if not run_id:
        raise ValueError("run_id is required; refusing to write mutable case-level extractions")
    from nexus.langgraph.pipeline_runs import resolve_run

    pipeline_run = resolve_run(case_dir, run_id=run_id)
    # WO-A5: snapshot evidence freshness at lane start — the lane-end capture
    # diffs against this, so a modification DURING the lane names its item.
    try:
        from nexus.analysis.freshness import capture_freshness

        freshness_start = capture_freshness(case_dir, "lane_start")
    except Exception as exc:  # noqa: BLE001 - never die on a reporting hook
        freshness_start = {"items": [], "result": "unknown"}
        log.warning("lane-start freshness capture failed: %s", exc)
    try:
        from nexus.langgraph.query_pack import load_case_intake

        for key, val in load_case_intake(case_dir).items():
            if val and not str(ctx.get(key) or "").strip():
                ctx[key] = val
    except Exception as exc:  # noqa: BLE001
        log.warning("case intake merge skipped: %s", exc)
    extractions = pipeline_run.extractions

    win_tool = tools.get("run_windows_command")
    sift_tool = tools.get("run_command")
    rag_tool = None if skip_rag else tools.get("forensic_rag_search")

    rag_notes: list[str] = []
    if rag_tool:
        try:
            rag = parse_result(await call_tool(
                rag_tool,
                {
                    "query": (
                        "Windows host forensic triage methodology: event logs, "
                        "prefetch, amcache, shimcache, SRUM, MFT, browser history, "
                        "memory volatility process list cmdline"
                    ),
                },
                label="forensic_rag_search",
            ))
            snippet = str(rag.get("answer") or rag.get("results") or rag)[:800]
            if snippet:
                rag_notes.append(snippet)
        except Exception as exc:  # noqa: BLE001
            rag_notes.append(f"RAG error: {exc}")

    sample_list = [
        p.strip()
        for p in str(ctx.get("sample_files") or "").replace(";", ",").split(",")
        if p.strip()
    ]
    extras_list = [
        p.strip()
        for p in str(ctx.get("extras") or "").replace(";", ",").split(",")
        if p.strip()
    ]
    # Phase 4h: plan across EVERY registered evidence path (single file,
    # multiple files, folder, or drive root), deduping identical jobs.
    plan_paths = [p for p in (evidence_paths or [evidence_path]) if str(p).strip()]
    # A tool's output is not evidence, even when an inherited list names it (2026-10-11: 184 stdout files).
    from nexus.langgraph.pipeline_runs import drop_tool_outputs, is_tool_output

    _dropped = [p for p in plan_paths if is_tool_output(Path(p), case_dir)]
    if _dropped:
        log.warning("tool lane: %d tool-output path(s) dropped from the evidence list", len(_dropped))
    plan_paths = drop_tool_outputs(plan_paths, case_dir)
    jobs: list[ToolJob] = []
    _planned: set[tuple] = set()
    for _p in plan_paths:
        for _job in plan_windows_triage(
            _p, extractions, sample_files=sample_list, extras=extras_list,
        ):
            _key = (_job.tool, tuple(_job.argv), _job.status)
            if _key in _planned:
                continue
            _planned.add(_key)
            jobs.append(_job)
    jobs.extend(_memory_image_jobs(plan_paths, extractions))
    jobs.extend(_memory_vol3_jobs(plan_paths, extractions))
    _assign_private_temp(jobs, extractions)
    hashes = _registered_evidence_hashes(case_dir)
    for _job in jobs:
        if not _job.evidence_sha:
            _job.evidence_sha = _evidence_sha_for(_job, hashes)
        _job.reliability_class = "best_effort" if _job.tool in BEST_EFFORT_TOOLS else "required"
        if _job.tool in DEFERRED_TOOL_CLASSES:
            _job.deferred = True
    # These parsers are examiner-run optional work. Apply the policy before
    # prior-result reuse so a previous OK cannot bypass the default skip.
    _apply_default_optional_tool_skips(jobs)
    # WO-TA item 12: a job that finished OK in this run's ledger is reused, not run again.
    # apply_prior_ok had no caller before this, so a retry re-ran every job.
    reused = apply_prior_ok(
        jobs, case_dir, extractions=extractions, rerun_tools=rerun_tools, carry=carry_ok,
    )
    if reused:
        log.info("tool lane reused %d OK job(s) from this run's ledger", reused)
    try:
        import json as _json

        scheduled = {j.tool for j in jobs if j.status == "PENDING"}
        table = _artifact_completeness_for_paths(plan_paths, scheduled)
        if table is not None:
            (extractions / "_artifact_completeness.json").write_text(
                _json.dumps(table, indent=2), encoding="utf-8",
            )
    except Exception as exc:  # noqa: BLE001
        log.warning("artifact completeness table failed: %s", exc)
    sift_root = (
        str(ctx.get("sift_evidence_root") or "").strip()
        or os.environ.get("NEXUS_SIFT_EVIDENCE_ROOT", "").strip()
    )
    try:
        from nexus.langgraph.network_lane import discover_network_inputs

        _net_inputs = discover_network_inputs([str(p) for p in plan_paths])
        if not (_net_inputs.get("pcap") or _net_inputs.get("nfcapd")):
            _net_inputs = None
    except Exception as exc:  # noqa: BLE001 — planning must not block the lane
        log.warning("network input discovery skipped: %s", exc)
        _net_inputs = None
    jobs.extend(sift_jobs_for_lane(
        sift_root,
        has_sift_mcp=sift_tool is not None,
        triage_root=str(ctx.get("sift_triage_root") or "").strip() or None,
        memory_file=str(ctx.get("sift_memory_file") or "").strip() or None,
        sift_os=str(ctx.get("sift_os") or "").strip() or None,
        disk_image=str(ctx.get("sift_disk_image") or "").strip() or None,
        disk_offset=str(ctx.get("sift_disk_offset") or "").strip() or None,
        declared=str(ctx.get("sift_required") or "").strip().lower() in ("1", "true", "yes"),
        network_inputs=_net_inputs,
        # Executor, explicit-output tools and pull share this named run's root.
        remote_extractions=str(run_extractions_dir(
            PurePosixPath(_remote_cases_root()) / Path(case_dir).name, run_id,
        )),
    ))
    for _job in jobs:
        if not _job.evidence_sha:
            _job.evidence_sha = _evidence_sha_for(_job, hashes)
        _job.reliability_class = "best_effort" if _job.tool in BEST_EFFORT_TOOLS else "required"
        if _job.tool in DEFERRED_TOOL_CLASSES:
            _job.deferred = True
    # The SIFT jobs, planned just above, take the same reuse; the retry's rules apply to every job.
    apply_prior_ok(
        [j for j in jobs if j.host != "windows"], case_dir, extractions=extractions,
        rerun_tools=rerun_tools, carry=carry_ok,
    )
    _one_engine_per_plugin(jobs)
    _hold_sift_jobs_on_stale_code(jobs, case_id, has_sift_mcp=sift_tool is not None)
    carried_rows = _settle_prior_rows(
        jobs, case_dir, extractions, carry_ok=carry_ok, only_tools=only_tools,
    )
    _hold_examiner_skips(jobs, case_dir)
    _apply_default_optional_tool_skips(jobs)
    # D383: a job the case-pipeline guard would refuse is a plan defect, reported before anything runs.
    from nexus.tools.windows import _case_pipeline_roots

    # The one definition of where a case-pipeline command may read: the same roots run_windows_command checks.
    guard_roots = _case_pipeline_roots(case_id, run_id)
    for _job, _why in _guard_refusals(jobs, guard_roots):
        _job.status = "BLOCKED"
        _job.reason = (f"plan defect (D383): the case-pipeline guard would refuse this command ({_why}); "
                       "the planner and the guard disagree about the case's evidence")
        log.error("tool lane plan defect: %s %s - %s", _job.tool, _job.purpose, _why)
    audit_ids: list[str] = []
    ledger: list[dict[str, Any]] = list(carried_rows)

    # WP 4j.5d: incremental progress — every completed job updates
    # _tool_lane_progress.json so /pipeline/status can show per-tool
    # progress mid-run instead of a bare "running" for minutes. Clear any
    # stale file first so a new run never reports the previous run's tools.
    win_total = [0]  # set after job lists are built (mactime can grow sift)
    for stale_dir in (extractions, Path(case_dir) / "ledger"):
        with contextlib.suppress(OSError):
            (stale_dir / "_tool_lane_progress.json").unlink(missing_ok=True)

    import time as _lane_time

    lane_t0 = _lane_time.time()  # WO-TA item 10: the origin for each job's queued_s
    durations: dict[tuple[str, str, str], float] = {}

    def _command_text(argv: list[str] | None) -> str:
        try:
            return " ".join(str(a) for a in (argv or []))[:400]
        except Exception:  # noqa: BLE001 — display only
            return ""

    def _emit(status: str, job: ToolJob | None, detail: str = "", **extra: Any) -> None:
        """Live job/phase event for the UI feed (best-effort, never raises)."""
        if on_event is None:
            return
        payload: dict[str, Any] = {"tool": job.tool, "host": job.host} if job is not None else {}
        payload.update(extra)
        try:
            on_event(status, str(detail)[:300], payload)
        except Exception:  # noqa: BLE001 — the feed must never break the lane
            log.debug("tool lane event emit failed", exc_info=True)

    def _write_progress() -> None:
        try:
            import json as _json

            total = win_total[0] or len(jobs)
            done = len(ledger)
            entries = [
                {
                    "tool": e.get("tool"),
                    "host": e.get("host"),
                    "status": e.get("status"),
                    "purpose": str(e.get("purpose") or "")[:200],
                    "command": _command_text(e.get("argv") or []),
                    "reason": str(e.get("reason") or "")[:300],
                    "output": str(e.get("output_saved_to") or ""),
                    # The ledger row is the job's identity. Tool/host/purpose
                    # are not unique: a host plan schedules the same tool and
                    # purpose once per evidence source, so a shared duration
                    # map made every earlier row show the latest job's time.
                    "duration_s": e.get("duration_s"),
                }
                for e in ledger
            ]
            # "current" is the next job still pending — the completed job is
            # already in entries, so naming it here would lie to the UI.
            # Iterate win_jobs+sift_jobs (not jobs): mactime appends to
            # sift_jobs only, and both lists exist before any progress write.
            current = next(
                (j.tool for j in [*win_jobs, *sift_jobs] if j.status == "PENDING"),
                "",
            )
            running_job = next(
                (j for j in [*win_jobs, *sift_jobs] if j.status == "RUNNING"),
                None,
            )
            running = None
            if running_job is not None:
                running = {
                    "tool": running_job.tool,
                    "host": running_job.host,
                    "purpose": str(running_job.purpose or "")[:200],
                    "command": _command_text(running_job.argv),
                }
            (extractions / "_tool_lane_progress.json").write_text(
                _json.dumps({
                    "done": done,
                    "total": total,
                    "current": current,
                    "running": running,
                    "entries": entries,
                }, indent=2),
                encoding="utf-8",
            )
        except OSError:
            pass

    def _mark(job: ToolJob) -> None:
        row = asdict(job)
        ledger.append(row)
        append_journal_entry(extractions, row)
        _write_progress()

    async def _run_one(job: ToolJob) -> None:
        # A BLOCKED job is present evidence the lane will not process (an operator decision, or a parser
        # that cannot read it). It is never run: it keeps its status, and the gate counts it as unprocessed
        # (D43/D53). Before this, it reached the executor with an empty command and was recorded as a FAIL.
        if job.status in ("SKIP", "OK", "BLOCKED"):
            _mark(job)
            _emit(job.status, job, str(job.reason or "planned"), reason=job.reason)
            return

        if job.host == "windows":
            # The executor used to run argv with no check that it named
            # registered evidence. That is how schtasks /query saved the
            # examiner host's tasks into the case. Refuse before RUNNING, with the
            # same roots run_windows_command uses (D383: this check had its own list).
            from nexus.tools.windows import case_pipeline_refusal

            refusal = case_pipeline_refusal(job.tool, list(job.argv), guard_roots)
            if refusal:
                job.reason = refusal
                job.status = "FAIL"
                _mark(job)
                _emit("FAIL", job, refusal, reason=refusal)
                return

        import time as _time

        job.status = "RUNNING"
        job.queued_s = round(_time.time() - lane_t0, 1)
        command_text = _command_text(job.argv)
        _emit(
            "RUNNING", job, command_text or job.purpose,
            command=command_text, purpose=job.purpose,
        )
        append_journal_entry(extractions, asdict(job))
        _write_progress()
        t0 = _time.time()

        def _finish(status: str, detail: str, **extra: Any) -> None:
            durations[(job.tool, job.host, job.purpose)] = round(_time.time() - t0, 1)
            job.duration_s = durations[(job.tool, job.host, job.purpose)]
            job.status = status
            _mark(job)
            _emit(
                status, job, detail,
                command=command_text,
                duration_s=durations[(job.tool, job.host, job.purpose)],
                **extra,
            )

        # Snapshot the output dirs before the tool runs, so "did this job write
        # anything" can be answered by diff rather than by guessing the naming.
        _out_dirs = _output_dirs_of(job, extractions)
        for od in _out_dirs:
            if extractions:
                try:
                    if Path(od).resolve().is_relative_to(Path(extractions).resolve()):
                        supersede_prior_output(od)
                except (ValueError, OSError):
                    pass
        _before = _snapshot(_out_dirs)

        if job.host == "windows":
            if not win_tool:
                job.reason = "Windows MCP executor unavailable / interrupted (not tool failure)"
                _finish("NOT_RUN", job.reason, reason=job.reason)
                return
            try:
                # The declared timeout is the tool's own subprocess budget. The
                # round-trip budget bounds the transport as well, so a dead MCP
                # server fails this job instead of hanging the lane forever.
                raw = await call_tool(
                    win_tool,
                    {
                        "command": job.argv,
                        "purpose": job.purpose,
                        "timeout": job.timeout,
                        "save_output": True,
                        # D41 on the lane path: bind the command to this run's case and its
                        # own extractions (where the lane stages the copies it names).
                        "case_id": case_id,
                        "run_id": run_id,
                    },
                    timeout=job.timeout,
                    label=f"run_windows_command({job.tool})",
                )
                result = parse_result(raw)
            except Exception as exc:  # noqa: BLE001
                job.reason = f"executor exception: {exc}"
                _finish("FAIL", job.reason[:300], reason=job.reason)
                return
        else:
            if not sift_tool:
                if job.critical:
                    job.reason = (
                        "SIFT MCP executor unavailable / interrupted (sift_required); "
                        "bring SIFT host up and resume lane"
                    )
                    _finish("NOT_RUN", job.reason, reason=job.reason)
                else:
                    status, reason = sift_unavailable_outcome(job)
                    job.reason = reason
                    _finish(status, job.reason, reason=job.reason)
                return
            cmd = " ".join(shlex.quote(a) for a in job.argv)
            prep_failure = await _create_sift_output_dirs(
                job, sift_tool, parse_result, case_id=case_id, run_id=run_id,
            )
            if prep_failure:
                job.reason = prep_failure
                _finish("FAIL", job.reason[:300], reason=job.reason)
                return
            try:
                raw = await call_tool(
                    sift_tool,
                    {
                        "command": cmd,
                        "purpose": job.purpose,
                        "timeout": job.timeout,
                        "case_id": case_id,
                        "run_id": run_id,
                    },
                    timeout=job.timeout,
                    label=f"run_command({job.tool})",
                )
                result = parse_result(raw)
            except Exception as exc:  # noqa: BLE001
                job.reason = str(exc)
                _finish("FAIL", job.reason[:300], reason=job.reason)
                return

        aid = str(result.get("audit_id") or "")
        job.audit_id = aid
        job.output_saved_to = str(result.get("output_saved_to") or "")
        job.output_files = list(result.get("output_files") or [])
        job.result = dict(result or {})
        job.tool_elapsed_s = _tool_elapsed(result)
        # WO-A4: copy the tool's own lineage onto the ledger row. A remote tool
        # that declares no version says "undeclared" - we never guess a build.
        if isinstance(result.get("tool_lineage"), dict):
            job.lineage = dict(result["tool_lineage"])
        # A tool whose only product is stdout - strings, sigcheck - writes
        # `<tool>_stdout.txt`, and the indexer skips `*_stdout.txt` as scratch.
        # That is correct when a structured CSV sits beside it and wrong when it
        # does not: the extraction is then silently unreachable, and the format
        # parses, records OK, and contributes zero rows to the index. Promote the
        # saved stdout to a named artifact so the content is reachable.
        # Whether the job wrote anything else is read from the files it created in the folders it
        # was told to write into (the before/after snapshot), whatever its flag spelling. The argv
        # check alone misses `/OutputPath:` and `-d`, so LogFileParser's progress log (5,138 rows),
        # maldump's and bmc-tools' banners were promoted and indexed beside their CSVs (D229).
        _created = [f for f in _new_output_files(_out_dirs, _before, tool=job.tool)
                    if not Path(f).name.lower().endswith(_CAPTURE_SUFFIXES)]
        if _should_promote_stdout(job, _created):
            # Promote into the RUN's extraction dir, which is what the indexer
            # walks. Beside the source is the case-level dir the MCP tool chose,
            # and nothing reads that.
            _dest = _promotion_dir(job, _owned_extraction_dir(case_id, run_id))
            promoted = _promote_stdout(job, str(result.get("output_saved_to") or ""),
                                       dest=_dest)
            if promoted:
                job.output_files = [*job.output_files, promoted]
        persist_reason = persist_truncation_reason(result)
        if persist_reason:
            # The executor or transport reported an incomplete capture.
            # Marking it OK would let a half-parsed artifact pass the evidence
            # gate and index as if it were whole (WO-V5).
            job.reason = persist_reason
            _finish("FAIL", job.reason[:300], reason=job.reason,
                    output=job.output_saved_to, audit_id=aid)
        elif result.get("success") is False or result.get("error"):
            job.reason = str(result.get("error") or result.get("stderr") or "tool failed")[:500]
            _finish("FAIL", job.reason[:300], reason=job.reason,
                    output=job.output_saved_to, audit_id=aid)
        elif result.get("exit_code") not in (None, 0, "0") and result.get("success") is not True:
            code = result.get("exit_code")
            job.reason = f"exit_code={code}: {(result.get('stderr') or '')[:300]}"
            _finish("FAIL", job.reason[:300], reason=job.reason,
                    output=job.output_saved_to, audit_id=aid)
        else:
            job.reason = _soft_fail_reason(result) or ""
            status = "FAIL" if job.reason else "OK"
            out_name = Path(job.output_saved_to).name if job.output_saved_to else ""
            detail = f"{round(_time.time() - t0, 1)}s"
            if out_name:
                detail += f" -> {out_name}"
            # A parser that names an output but writes nothing is not a success.
            # Output on disk is the only trustworthy signal: the bundled
            # Zimmerman 1.5 tools print "Administrator privileges not found"
            # whether or not they then write a valid CSV, so a stdout marker
            # would fail a job that actually succeeded.
            _fresh = _new_output_files(_out_dirs, _before, tool=job.tool)
            if status == "OK" and _fresh:
                job.output_files = [*job.output_files, *_fresh]
            if status == "OK" and job.host == "sift":
                # SIFT outputs live on the SIFT host; the local snapshot can
                # never see them, so the execution result itself is the
                # evidence (captured bytes / a saved remote capture / listed
                # files / captured text). Judging remote jobs by local files
                # marked a working `mmls` FAIL ("no output produced") on the
                # first G7 run while its 502-byte stdout sat on the host.
                if not _sift_result_has_output(result):
                    status, job.reason = _empty_output_status(job, result)
                    detail += " (no output produced)" if status == "FAIL" else " (no findings)"
            elif status == "OK" and not (_fresh or _produced_expected_output(job)):
                status, job.reason = _empty_output_status(job, result)
                detail += " (no output produced)" if status == "FAIL" else " (no findings)"
            if status == "OK" and job.tool == "evtxecmd":
                quality_failure, limitation = _evtxecmd_review(job, result)
                if quality_failure:
                    status, job.reason = "FAIL", quality_failure
                elif limitation:
                    status, job.reason = "WARN", limitation
            if status == "OK" and job.host == "windows":
                from nexus.langgraph.tool_assets import write_catalog

                try:
                    catalog = write_catalog(job.tool, _fresh, extractions, aid,
                                            job_key=_job_reuse_key(job.host, job.tool, job.purpose, job.evidence_sha))
                    if catalog is not None:
                        job.output_files.append(str(catalog))
                except (OSError, ValueError) as exc:
                    status, job.reason = "FAIL", f"extracted-file catalog failed: {exc}"
            _finish(status, detail, reason=job.reason[:300],
                    output=job.output_saved_to, audit_id=aid)
        if aid:
            audit_ids.append(aid)
        log.info(
            "tool_lane %s/%s -> %s audit_id=%s saved=%s",
            job.host, job.tool, job.status, aid, job.output_saved_to or "-",
        )

    win_jobs = [j for j in jobs if j.host == "windows"]
    sift_jobs = [j for j in jobs if j.host != "windows"]
    win_total[0] = len(win_jobs) + len(sift_jobs)
    _write_progress()

    # B7: parser jobs are sequential by DEFAULT (deterministic, no CPU
    # contention). Operators on capable hosts can opt in to bounded
    # parallelism with NEXUS_TOOL_LANE_CONCURRENCY=2..4; outputs are per-tool
    # and the ledger appends are atomic, so results stay attributable.
    import asyncio as _asyncio

    async def _run_bounded(job_list: list[ToolJob]) -> None:
        conc = _lane_concurrency()
        if conc <= 1 or len(job_list) <= 1:
            for job in job_list:
                await _run_one(job)
            return
        sem = _asyncio.Semaphore(conc)

        async def _one(job: ToolJob) -> None:
            async with sem:
                await _run_one(job)

        await _asyncio.gather(*(_one(j) for j in job_list))

    def _index_after_batch(batch: list[ToolJob]) -> None:
        """WO-B4: index what a batch just produced, so exploration can open
        before the lane ends. Batched, not per job: one incremental pass per
        host batch keeps the lane deterministic and the bulk traffic bounded.
        ES is optional here - a CSV-pack case has nothing to index into."""
        if not any(job.status == "OK" for job in batch):
            return
        if not (os.environ.get("NEXUS_ES_URL") or "").strip():
            return
        try:
            from nexus.langgraph.case_index import es_available, index_case

            if not es_available():
                return
            # Named: the run is committed only at the report step, so an unnamed index reads the previous run.
            meta = index_case(Path(case_dir), incremental=True, run_id=run_id)
            _emit(
                "INDEXED", batch[-1],
                f"N3 incremental after batch: {int((meta or {}).get('docs') or 0)} docs",
            )
        except Exception as exc:  # noqa: BLE001 - indexing must not fail the lane
            log.warning("incremental index after batch failed: %s", exc)

    await _run_bounded(win_jobs)
    _index_after_batch(win_jobs)

    bodyfiles = sorted(extractions.rglob("*.body"))
    if bodyfiles and sift_tool:
        remote_body = f"/tmp/nexus-{case_id}.body"
        try:
            from nexus.case.sift_sync import push_file

            pushed = push_file(bodyfiles[0], remote_body)
        except Exception as exc:  # noqa: BLE001
            pushed = False
            log.warning("bodyfile push failed: %s", exc)
        # Default: do not run mactime. A full-MFT bodyfile is hundreds of MB;
        # mactime -d writes a multi-GB CSV to stdout, fills the MCP pipe, and
        # deadlocks until timeout. The bodyfile itself is the examiner artifact.
        mactime_on = os.environ.get("NEXUS_SIFT_MACTIME", "").strip().lower() in (
            "1", "true", "yes",
        )
        if mactime_on and pushed:
            sift_jobs.append(ToolJob(
                host="sift",
                tool="mactime",
                argv=["mactime", "-b", remote_body, "-d", "-z", "UTC"],
                purpose="TSK mactime from MFTECmd bodyfile (NEXUS_SIFT_MACTIME=1)",
                timeout=1800,
            ))
        elif mactime_on and not pushed:
            log.warning("NEXUS_SIFT_MACTIME=1 but bodyfile push failed; not FAIL")

    win_total[0] = len(win_jobs) + len(sift_jobs)
    pending_vol = [j for j in sift_jobs if j.tool == "vol" and j.status == "PENDING"]
    if pending_vol and sift_tool:
        try:
            raw = await call_tool(
                sift_tool,
                {
                    "command": "vol -h",
                    "purpose": "Volatility plugin list",
                    "timeout": 120,
                    # A usage banner is not case evidence: persisting it put a
                    # 522-row `vol -h` capture in the case on the D12 lane run.
                    "save_output": False,
                    # The plugin list starts at ~21 KB, past the 10 KB reply slice,
                    # so a slice-only probe reads the banner and never the list
                    # (measured on the D12 lane run).
                    "full_output": True,
                },
                timeout=120,
                label="run_command(vol -h)",
            )
            parsed = parse_result(raw)
            # ``data`` is the reply body run_command returns; the other keys are
            # accepted for other tools' shapes. Reading only ("stdout",
            # "output", ...) meant this probe never saw the list, so a missing
            # plugin was never marked SKIP.
            text = " ".join(
                str(parsed.get(key) or "")
                for key in ("data", "stdout", "output", "text", "result")
            )
            listed = parse_vol_plugin_names(text or str(parsed))
            if listed:
                mark_missing_vol_plugins(sift_jobs, listed)
        except Exception as exc:  # noqa: BLE001 — a failed probe must not skip the pack
            log.warning("volatility plugin probe skipped: %s", exc)
    if sift_jobs:
        # The SIFT host's case_activate, never the examiner host's. The merged tool map keeps the
        # Windows server's copy under the plain name (llm_pipeline._load_mcp_tools, Windows wins), and
        # that copy writes this machine's global active-case pointer (tools/case.py). Without the SIFT
        # tool these jobs cannot be bound to the case, so they are refused, not run and reported OK.
        activate_tool = tools.get("_sift_case_activate")
        if activate_tool is None:
            # No SIFT binding: the same rule as an unreachable SIFT host. A case that selects SIFT (critical)
            # FAILs; otherwise the job SKIPs with its reason. Refusing every SIFT job as FAIL blocked a case
            # that had cleared its SIFT selection (CASE-C5B04D31, 2026-10-11).
            for job in sift_jobs:
                job.status, job.reason = sift_unavailable_outcome(job)
                _mark(job)
            sift_jobs = []
        else:
            await _align_remote_active_case(activate_tool, case_id)
    await _run_bounded(sift_jobs)
    _index_after_batch(sift_jobs)
    # D384: every memory job of the run, on either host. This was given the SIFT jobs only, written when Volatility
    # ran there; since memory runs on Windows (D85) a Windows vol list-walk that returned nothing read OK (T22: 11 of
    # 15 plugins empty while psscan saw 134 processes).
    coverage_warned = reconcile_process_list_coverage(
        jobs, case_dir, ledger, run_id=run_id
    )
    warned_hives = _mark_dirty_hive_warnings(jobs, ledger)
    warned_repairs = _warn_tool_reported_repairs(jobs, ledger)
    for job in (*warned_hives, *warned_repairs):
        _emit("WARN", job, job.reason, reason=job.reason)
    if warned_hives or warned_repairs:
        _write_progress()

    pull_note = _pull_sift_run_outputs(case_dir, run_id, jobs, ledger)
    _write_progress()

    ok = sum(1 for j in ledger if j.get("status") == "OK")
    warn = sum(1 for j in ledger if j.get("status") == "WARN")
    fail = sum(1 for j in ledger if j.get("status") == "FAIL")
    skip = sum(1 for j in ledger if j.get("status") == "SKIP")
    summary = f"Tool lane complete: OK={ok} WARN={warn} FAIL={fail} SKIP={skip} (case={case_id}){pull_note}"
    if coverage_warned:
        summary = (
            f"{summary} - {len(coverage_warned)} process-list plugin(s) WARN: "
            "zero rows while psscan saw processes (coverage gap)"
        )
    log.info(summary)

    # Dual-MCP: SIFT audit_ids live on the SIFT host. Bridge them into the
    # examiner case audit log so FD-001 provenance validates on Windows.
    bridged = _bridge_remote_audits(case_dir, ledger)
    if bridged:
        summary = f"{summary}; bridged {bridged} remote audit_ids"

    # Persist ledger into case for examiners / report
    try:
        import json
        out = extractions / "_tool_lane_ledger.json"
        out.write_text(json.dumps(ledger, indent=2), encoding="utf-8")
    except OSError as exc:
        log.warning("Could not write tool lane ledger: %s", exc)

    # Evidence gate (operator rule 2026-09-29): N2 finishes every registered
    # artifact before anything downstream. Unprocessed = FAIL rows; the gate is
    # written here, surfaced on the portal/CLI, and only a successful re-run or
    # an audited examiner skip clears it. No analysis stage starts meanwhile.
    # WO-A5: an input modified DURING the lane is a FAIL row naming the item.
    try:
        from nexus.analysis.freshness import capture_freshness, freshness_regressions

        freshness_end = capture_freshness(case_dir, "lane_end")
        for reg in freshness_regressions(freshness_start, freshness_end):
            ledger.append({
                "tool": "evidence_freshness",
                "purpose": f"evidence integrity: {reg['name']}",
                "status": "FAIL",
                "reason": (
                    f"registered evidence modified or missing after the lane "
                    f"started (was {reg['was']} at lane start, now {reg['now']})"
                ),
            })
            summary = (
                f"{summary} - EVIDENCE MODIFIED DURING LANE: {reg['name']}"
            )
            log.warning("evidence freshness regression: %s", reg)
    except Exception as exc:  # noqa: BLE001 - never die on a reporting hook
        log.warning("lane-end freshness capture failed: %s", exc)
    completeness = None
    try:
        import json as _json

        from nexus.langgraph.artifact_map import apply_ledger_to_completeness

        dest = extractions / "_artifact_completeness.json"
        table = _artifact_completeness_for_paths(
            plan_paths,
            {j.tool for j in jobs if j.status == "PENDING"},
            ledger=ledger,
        )
        if table is not None:
            completeness = table
            dest.write_text(_json.dumps(table, indent=2), encoding="utf-8")
        elif dest.is_file():
            rows = _json.loads(dest.read_text(encoding="utf-8"))
            if isinstance(rows, list):
                completeness = apply_ledger_to_completeness(rows, ledger)
                dest.write_text(_json.dumps(completeness, indent=2), encoding="utf-8")
    except Exception as exc:  # noqa: BLE001
        log.warning("artifact completeness refresh failed: %s", exc)

    try:
        from nexus.langgraph.lane_gate import write_lane_gate

        # WO-R2F item 4 (D43/D46/D57): the gate reconciles what the EXAMINER
        # registered (original items only - the lane's own derived outputs are
        # filtered out) against the jobs that actually ran. A registered memory
        # image with no memory job is unprocessed evidence and blocks the gate,
        # instead of reporting `clear` under the "never skip evidence" rule.
        registered = registered_memory_images(case_dir)
        # Reconcile the final table from this run's ledger before checking it.
        # The initial table is written before jobs run; reading it here would
        # make policy SKIPs appear as PRESENT_NO_PARSER (D323).
        gate = write_lane_gate(
            case_dir, run_id, ledger,
            registered_evidence=registered, completeness=completeness,
        )
        if gate.get("status") == "blocked":
            unfinished = gate.get("unprocessed") or []
            awaiting_completeness = bool(unfinished) and all(
                item.get("kind") == "completeness"
                and item.get("status") in {"STAGED", "PRESENT_NO_PARSER"}
                for item in unfinished
            )
            if defer_analysis and not gate.get("waiting_count") and (
                (gate.get("no_evidence_processed") and not gate.get("blocked_count"))
                or awaiting_completeness
            ):
                # N2 has not run I1 or its final completeness reconciliation.
                # Keep the canonical gate blocked; defer the examiner-action
                # conclusion for these unfinished rows, never for failed work.
                pending = (
                    "awaiting evidence import and completeness reconciliation; "
                    f"{gate.get('blocked_count')} unprocessed completeness item(s)"
                    if awaiting_completeness
                    else "awaiting evidence import; no evidence processed yet"
                )
                summary = f"{summary} - EVIDENCE GATE PENDING: {pending}"
                _emit("PENDING", None, pending)
                log.info(summary)
            else:
                cause = (f"{gate.get('blocked_count')} unprocessed item(s)" if gate.get("blocked_count")
                         else "no evidence processed")
                summary = (
                    f"{summary} - EVIDENCE GATE BLOCKED: {cause}; analysis stages "
                    f"will not start until the examiner re-runs or skips them (audited)"
                )
                log.warning(summary)
    except Exception as exc:  # noqa: BLE001 - never die writing the gate
        log.warning("lane gate write failed: %s", exc)

    analysis_error = ""
    if defer_analysis:
        summary = f"{summary}; N4 query-pack/timeline deferred until I1 completes"
    else:
        try:
            from nexus.langgraph.snippets import write_snippets

            snip = write_snippets(
                case_dir, ledger, run_dir=pipeline_run.path, run_id=run_id
            )
            summary = f"{summary}; snippets={snip}"
        except Exception as exc:  # noqa: BLE001
            analysis_error = f"N4 query-pack/timeline generation failed: {exc}"
            log.error("%s", analysis_error)
            summary = f"{summary}; {analysis_error}"

    step_log = [summary]
    # Strict abort is tools-mode only. Coverage/design record FAILs in the
    # ledger and continue to interpret OK families.
    if strict is None:
        env_strict = os.environ.get("NEXUS_TOOL_LANE_STRICT", "1").strip().lower() in (
            "1", "true", "yes",
        )
        strict = bool(pipeline_mode == "tools" and env_strict)
    out: dict[str, Any] = {
        "tool_run_ledger": ledger,
        "evidence_audit_ids": audit_ids,
        "rag_notes": rag_notes,
        "step_log": step_log,
    }
    lane_errors = [analysis_error] if analysis_error else []
    if strict and fail:
        fails = [
            f"{r.get('host')}/{r.get('tool')}: {r.get('reason', '')[:120]}"
            for r in ledger if r.get("status") == "FAIL"
        ]
        lane_errors.append(
            f"Tool lane FAIL={fail} (strict mode). "
            + "; ".join(fails[:6])
        )
    if lane_errors:
        out["error"] = "; ".join(lane_errors)
        step_log.extend(lane_errors)
    return out


def _soft_fail_reason(result: dict[str, Any]) -> str:
    """Detect tools that exit 0 but print a hard failure into stdout/stderr."""
    blob = "\n".join(
        str(result.get(k) or "")
        for k in ("stdout", "stderr", "preview", "message", "error")
    )
    saved = str(result.get("output_saved_to") or "")
    if saved and Path(saved).is_file():
        with contextlib.suppress(OSError):
            blob += "\n" + Path(saved).read_text(encoding="utf-8", errors="replace")[:8000]
    markers = (
        "Error processing file!",
        "Error reading image file",
        "Cannot access file, the file is locked",
        "EsentFileAccessDenied",
        "Traceback (most recent call last)",
    )
    for m in markers:
        if m in blob:
            # Partial EvtxECmd record errors still often produce a usable CSV -
            # if output_files or a sibling .csv exists, do not soft-fail.
            outs = result.get("output_files") or []
            if outs and "Error processing record" in blob and "Error processing file!" not in blob:
                continue
            idx = blob.find(m)
            return blob[idx:idx + 240].replace("\n", " ")
    return ""


def _evtxecmd_incomplete_reason(job: ToolJob, result: dict[str, Any]) -> str:
    """Fail an EvtxECmd directory pass that silently omits inputs or records.

    EvtxECmd's upstream default deduplicates files by SHA-1 and only processes
    the first copy. The lane opts out so every evidence path is represented in
    the output. Reconcile the tool's own start/final counts and record-error
    footer before calling the aggregate CSV complete.
    """
    if job.tool != "evtxecmd":
        return ""

    saved = str(result.get("output_saved_to") or "")
    if saved and Path(saved).is_file():
        # EvtxECmd's file and record errors occur well after its first 8 KB,
        # so the generic soft-failure preview is insufficient here.
        with contextlib.suppress(OSError), Path(saved).open(
            "r", encoding="utf-8", errors="replace"
        ) as stream:
            return _evtxecmd_incomplete_reason_from_lines(job, stream)
    fallback = (
        line
        for key in ("stdout", "stderr", "preview", "message", "error")
        for line in str(result.get(key) or "").splitlines()
    )
    return _evtxecmd_incomplete_reason_from_lines(job, fallback)


def _evtxecmd_incomplete_reason_from_lines(job: ToolJob, lines: Iterable[str]) -> str:
    """Reconcile the aggregate EVTX run while streaming its saved output: the failure only."""
    return _evtxecmd_review_lines(job, lines)[0]


def _evtxecmd_review(job: ToolJob, result: dict[str, Any]) -> tuple[str, str]:
    """``(failure, limitation)`` of a finished EvtxECmd pass; see ``_evtxecmd_review_lines``."""
    if job.tool != "evtxecmd":
        return "", ""
    saved = str(result.get("output_saved_to") or "")
    if saved and Path(saved).is_file():
        with contextlib.suppress(OSError), Path(saved).open("r", encoding="utf-8", errors="replace") as stream:
            return _evtxecmd_review_lines(job, stream)
    return _evtxecmd_review_lines(job, (
        line
        for key in ("stdout", "stderr", "preview", "message", "error")
        for line in str(result.get(key) or "").splitlines()
    ))


def _evtxecmd_review_lines(job: ToolJob, lines: Iterable[str]) -> tuple[str, str]:
    """``(failure, limitation)``: what makes the pass FAIL, and what it leaves out that a WARN must state.

    A missed input, a missing final count or a dropped event FAILs the pass. Record errors alone, with every input
    processed and no event dropped, are a stated limitation (operator OD-T15, 2026-10-24): T05's Security.evtx had
    31,091 records included and 0 dropped, and 3 errors at damaged offsets (record #0, #1227675 and #8552997 of a log
    that holds 31,091). The errors stay listed in the tool's output and in the reason.
    """
    issues: list[str] = []
    expected_match = re.search(r"\((\d[\d,]*)\s+logs?\)", job.purpose, re.IGNORECASE)
    expected = int(expected_match.group(1).replace(",", "")) if expected_match else None
    starts = 0
    processed: int | None = None
    error_files: list[tuple[str, int]] = []
    record_error_lines = 0
    dropped_total = 0
    included_total = 0
    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        if line.startswith("Processing ") and line.endswith("..."):
            starts += 1
        processed_match = re.match(
            r"(?i)^Processed\s+(\d[\d,]*)\s+files?\s+in\s+", line
        )
        if processed_match:
            processed = int(processed_match.group(1).replace(",", ""))
        error_match = re.search(r"(?i)^(.*?)\s*\berror count:\s*(\d[\d,]*)\s*$", line)
        if error_match:
            error_files.append((Path(error_match.group(1).strip()).name,
                                int(error_match.group(2).replace(",", ""))))
        if re.match(r"(?i)^Record\s+#\d+:\s*Error:", line):
            record_error_lines += 1
        dropped_match = re.search(r"(?i)Events dropped:\s*(\d[\d,]*)", line)
        if dropped_match:
            dropped_total += int(dropped_match.group(1).replace(",", ""))
        included_match = re.search(r"(?i)Records included:\s*(\d[\d,]*)", line)
        if included_match:
            included_total += int(included_match.group(1).replace(",", ""))

    if expected is not None and starts != expected:
        issues.append(f"started {starts} of {expected} planned EVTX inputs")
    if processed is None:
        issues.append("did not report a final processed-file count")
    else:
        if expected is not None and processed != expected:
            issues.append(f"processed {processed} of {expected} planned EVTX inputs")
    if dropped_total:
        issues.append(f"reported {dropped_total} dropped event(s)")

    record_errors = ""
    if error_files:
        named = ", ".join(f"{name} {count}" for name, count in error_files)
        record_errors = (f"reported record errors in {len(error_files)} EVTX file(s) "
                         f"({sum(c for _, c in error_files)} record error(s)) in {named}")
    elif record_error_lines:
        record_errors = f"emitted {record_error_lines} record parse error(s)"

    if issues:
        return "; ".join([*issues, *([record_errors] if record_errors else [])]), ""
    if record_errors:
        return "", (f"{record_errors}; {included_total:,} records included, 0 dropped "
                    f"(damaged records the tool could not decode; operator OD-T15)")
    return "", ""


# Output-target flags, matched case-insensitively: DeepBlueCLI names its target
# `-Out`, zircolite `--template-output` (its `-T`, which case-insensitive matching
# would confuse with `-t`, the template it reads), chainsaw `--output`, the
# Zimmerman tools `--csvf`. A case-sensitive list missed `-Out` entirely, so the
# named target was never checked and the stdout capture was accepted as the product.
_OUTPUT_FLAGS = frozenset(
    {"--csv", "--json", "--jsonl", "--out", "-out", "-o", "--output", "-output", "--template-output", "--body"}
)
_NAMED_OUTPUT_FLAGS = frozenset({"--csvf", "--jsonf"})
# AmcacheParser uses --csvf as a basename for a family of CSVs, e.g.
# `amcache.csv` produces `amcache_DevicePnps.csv`, not one exact file.
_PREFIXED_NAMED_OUTPUT_TOOLS = frozenset({"amcacheparser"})

#: Windows-style `<tool>.exe /flag:<path>` switches that name an output file or
#: directory. NirSoft tools use these (`usbdeview /scomma:<file>`,
#: `/stext:<file>`), and they are not matched by the `--flag value` form above —
#: so a job that wrote its file was judged by "did the directory gain a file"
#: instead of "did the file this job named appear". Measured on the SC1 run:
#: USBDeview wrote a 540-byte header row to `usb.csv` and the lane recorded FAIL.
#: The header did NOT prove the hive was read: USBDeview writes it with no device
#: rows when it cannot load the hive (unelevated, TA-6 T01-OPT), so the tool is
#: retired from the lane. The switch parsing stays for any `/flag:<path>` tool.
_WINDOWS_SWITCH_OUTPUT = frozenset({
    "scomma", "stab", "shtml", "sxml", "sjson", "stext", "scsv",
    "save", "out", "output",
})
_WINDOWS_SWITCH_OUTPUT_DIRS = frozenset({"outputpath"})


def _flag(value: object) -> str:
    """Lower-cased argv entry for flag comparisons."""
    return str(value).lower()


def _windows_switch_output_paths(argv: list[str]) -> list[Path]:
    """Paths named by Windows-style ``/flag:<path>`` output switches.

    Both spellings occur, sometimes in the same argv: ``/scomma:<path>`` (colon,
    what the USB job was built with) and ``/scomma <path>`` (the same tool when
    the planner separates flag and value). NirSoft switches use ``/``, so they
    are outside the ``--flag value`` form and were never matched.
    """
    out: list[Path] = []
    for index, raw in enumerate(argv):
        text = str(raw)
        if not text.startswith("/"):
            continue
        name, sep, value = text[1:].partition(":")
        if name.lower() not in _WINDOWS_SWITCH_OUTPUT:
            continue
        if sep and value:
            out.append(Path(value))
        elif not sep and index + 1 < len(argv):
            nxt = str(argv[index + 1])
            if nxt and (Path(nxt).is_absolute() or not nxt.startswith("/")):
                out.append(Path(nxt))
    return out


def _windows_switch_output_dirs(argv: list[str]) -> list[Path]:
    """Paths named by Windows-style output-directory switches."""
    out: list[Path] = []
    for raw in argv:
        match = re.match(r"^/([A-Za-z]+):(.+)$", str(raw))
        if match and match.group(1).lower() in _WINDOWS_SWITCH_OUTPUT_DIRS:
            out.append(Path(match.group(2)))
    return out


def _has_declared_output_target(job: ToolJob) -> bool:
    """Whether argv names an output target, so stdout cannot mask its absence."""
    argv = [str(arg) for arg in (job.argv or ())]
    return (
        any(_flag(arg) in _OUTPUT_FLAGS or _flag(arg) in _NAMED_OUTPUT_FLAGS for arg in argv)
        or bool(_windows_switch_output_paths(argv))
        or bool(_windows_switch_output_dirs(argv))
    )


def _should_promote_stdout(job: ToolJob, created_outputs: list[str]) -> bool:
    """Promote stdout only when it is the job's declared product."""
    return bool(job.output_saved_to) and not _has_declared_output_target(job) and not (
        created_outputs
        or _structured_output_present(job)
        or _tool_wrote_structured_output(job)
    )


#: The executor's own capture of a job: its console output and the call's metadata.
_CAPTURE_SUFFIXES = ("_stdout.txt", "_stderr.txt", "_meta.json")


def _structured_output_present(job: ToolJob) -> bool:
    """True when a job produced something other than its own stdout capture."""
    for path in (job.output_files or []):
        raw_path = path.get("path") if isinstance(path, dict) else path
        if not raw_path:
            continue
        candidate = Path(str(raw_path))
        if _is_tool_capture_file(candidate):
            continue
        if is_tool_own_log_name(job.tool, candidate):
            continue
        if candidate.is_file():
            return True
    return False


def _is_tool_capture_file(path: str | Path) -> bool:
    """Whether a path is the executor's stdout, stderr or metadata capture."""
    return Path(path).name.lower().endswith(_CAPTURE_SUFFIXES)


def _has_nonempty_tool_product(target: Path, tool: str) -> bool:
    """True when a named output target holds a product, excluding run logs."""
    try:
        if target.is_file():
            return (
                target.stat().st_size > 0
                and not _is_tool_capture_file(target)
                and not is_tool_own_log_name(tool, target)
            )
        if target.is_dir():
            for path in target.rglob("*"):
                try:
                    if (path.is_file() and path.stat().st_size > 0
                            and not _is_tool_capture_file(path)
                            and not is_tool_own_log_name(tool, path)):
                        return True
                except OSError:
                    continue
    except OSError:
        return False
    return False


def _find_recmd_batch() -> Path | None:
    """The registry batch file. DFIRBatch.reb is the default.

    WO-TA item 3: this used to prefer Kroll_Batch.reb on the strength of a
    comment claiming "DFIRBatch.reb fails this RECmd build (HiveType 'User' not
    in enum)". That claim is **false**, and it was measured rather than argued:

    * RECmd 2026.5.0, DFIRBatch.reb on SC1's real SYSTEM hive -> 6,173
      key/value pairs, no error;
    * the same on a real user hive (rsydow-a\\NTUSER.DAT) -> 49 pairs, no error;
    * against Kroll_Batch.reb on the same SYSTEM hive, DFIRBatch produces
      **498 distinct key paths to Kroll's 495, with zero paths lost and zero
      added** - so the switch costs no coverage.

    Kroll_Batch is v1.22 (654 entries, last updated 2023-06); DFIRBatch is v2.22
    (1,032 entries). The older batch was winning only because a stale comment
    put it first in this list, which is exactly the kind of unverified claim the
    hard rule forbids acting on.
    """
    root = _repo_root()
    for rel in (
        "tools/windows/zimmerman/net10/RECmd/BatchExamples/DFIRBatch.reb",
        "tools/windows/zimmerman/net10/RECmd/BatchExamples/Kroll_Batch.reb",
        "tools/windows/zimmerman/net10/RECmd/BatchExamples/RECmd_Batch_MC.reb",
        "tools/windows/zimmerman/net10/RECmd/BatchExamples/BasicSystemInfo.reb",
    ):
        p = root / rel
        if p.is_file():
            return p
    return None


def _user_hives(user: Path) -> list[tuple[str, Path]]:
    """A user profile's registry hives, as `(hive name, path)`: the one list the RECmd and RegRipper steps read."""
    candidates = (("NTUSER.DAT", user / "NTUSER.DAT"),
                  ("UsrClass.dat", user / "AppData/Local/Microsoft/Windows/UsrClass.dat"))
    return [(name, path) for name, path in candidates if path.is_file()]


def _find_recmd_user_batch() -> Path | None:
    """The batch for each user's NTUSER.DAT / UsrClass.dat: DFIRBatch.reb (WO-TA item 3).

    Measured on 2026-10-11 against the real tdungan NTUSER.DAT: DFIRBatch yields 224
    distinct key paths and UserActivity 45. Fourteen UserActivity key paths are not
    produced by DFIRBatch (the OpenSaveMRU per-extension keys, StreamMRU, Group Policy
    history, network). They are recorded with this reason in
    Docs/internal/TIER1-WORK-ORDERS.md §6; UserActivity is not run as a second job.
    """
    return _find_recmd_dfir_batch()


def _find_recmd_dfir_batch() -> Path | None:
    """DFIRBatch by name: the one batch that parses the DEFAULT hive.

    The machine and user batches all return zero rows on DEFAULT (verified
    2026-09-29: Kroll, RECmd_Batch_MC, BasicSystemInfo and UserActivity each
    produced no output). DFIRBatch yields rows, and the 'User' hive-type failure
    that keeps it out of `_find_recmd_batch()` does not apply to this hive.
    """
    root = _repo_root()
    for rel in (
        "tools/windows/zimmerman/net10/RECmd/BatchExamples/DFIRBatch.reb",
    ):
        p = root / rel
        if p.is_file():
            return p
    return None


def _recmd_batch_for(hive: Path) -> Path | None:
    """The batch for a hive, using the machine and user helpers as written.

    Kept as a selector rather than folded into either helper: both carry a
    deliberate path order with the reason recorded (`DFIRBatch.reb` fails this
    RECmd build - HiveType 'User' not in enum), and rewriting that logic to add a
    hive argument is how working behaviour gets lost.
    """
    name = _hive_kind(hive) or hive.name.lower()
    if name.startswith("default"):
        return (_find_recmd_dfir_batch() or _find_recmd_batch()
                or _find_recmd_user_batch())
    if name.startswith("ntuser") or name.startswith("usrclass"):
        return _find_recmd_user_batch() or _find_recmd_batch()
    return _find_recmd_batch() or _find_recmd_user_batch()



def _owned_extraction_dir(case_id: str, run_id: str = "") -> Path | None:
    """The extraction root of the run that is executing, which is what the
    indexer walks.

    Resolved from the run record, not from `resolve_tools_extractions`. That
    helper answers "the newest run that already has parsed data", and mid-run it
    legitimately falls back to `<case>/extractions` because the run's own CSVs do
    not exist yet - `strings` runs before any EVTX parser. Promoting there put 62
    task-XML and WMI artifacts in a directory the indexer never walks, so they
    were parsed, recorded OK, and invisible: `CommandLineEventConsumer` count=0
    from a 31 MB WMI repository that had just been read.

    None when it cannot be resolved, in which case the caller promotes beside the
    source - visible in the wrong place beats lost, and the ledger records it.
    """
    if not case_id:
        return None
    try:
        from nexus.config import settings
        from nexus.langgraph.pipeline_runs import resolve_run

        case_dir = Path(settings.cases_root) / case_id
        if not case_dir.is_dir():
            return None
        if run_id:
            run = resolve_run(case_dir, "tools", run_id)
            if run.extractions.is_dir():
                return run.extractions
        if (case_dir / "extractions").is_dir():
            return case_dir / "extractions"
        return None
    except Exception:  # noqa: BLE001 - a resolution failure must not break a run
        return None


def _promotion_dir(job: ToolJob, extractions_root: Path | None) -> Path | None:
    """The family folder a stdout-only capture is promoted into, under the run's extractions.

    The indexer reads each top-level folder as one family, and a file sitting at the
    extractions root is read as a family of its own, named after the file (the
    2026-10-10 SC1 index held ``lecmd-...-<hash>.txt`` and similar as families). The family
    is the folder the job writes into, so the capture sits beside its own tool's output.
    None means no run root is known, and the caller keeps the source's own folder.
    """
    if extractions_root is None:
        return None
    root = Path(extractions_root)
    for out in _output_dirs_of(job):
        try:
            rel = out.resolve().relative_to(root.resolve())
        except (ValueError, OSError):
            continue
        if rel.parts:
            return root / rel.parts[0]
    safe = re.sub(r"[^a-z0-9_-]+", "_", (job.tool or "tool").lower()).strip("_") or "tool"
    return root / safe


def _promote_stdout(job: ToolJob, saved: str, dest: Path | None = None) -> str:
    """Copy a stdout-only capture under an indexed name, into ``dest``.

    Returns the new path, or "" when there is nothing to promote. The copy keeps
    the tool and source in the name so the row's provenance is still readable in
    the index, and the original scratch file is left alone - it is what the audit
    trail points at.

    ``dest`` matters. The MCP command tool saves stdout under the *case* dir
    (`<case>/extractions/<tool>/`), while the indexer walks the *run* dir
    (`<case>/runs/RUN-.../extractions/`). Promoting beside the source therefore
    produced 60 correctly-named task-XML artifacts that nothing ever read: the
    files existed, the ledger said OK, and the index stayed at 3 files. When the
    caller knows the run's extraction root it must be used.
    """
    if not saved:
        return ""
    src = Path(saved)
    if not src.is_file() or src.stat().st_size <= 0:
        return ""
    # Named from the whole argv, not just the source path. Two jobs over one file
    # are legitimate - the WMI repository is staged in both ASCII and UTF-16
    # because neither pass is a superset - and a source-derived name made them
    # collide: the ASCII pass (587,443 lines) was written over by the UTF-16 pass
    # (22,883 lines) and only the smaller one reached the index. Same defect as
    # the shared `--csvf` name, one layer down.
    argv = [str(a) for a in (job.argv or [])]
    stem = _stem(Path(argv[-1] if argv else "artifact"))
    digest = hashlib.sha1("\x1f".join(argv).encode("utf-8", "replace")).hexdigest()[:8]
    name = f"{job.tool}-{stem}-{digest}.txt"
    target = (Path(dest) / name) if dest else src.with_name(name)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() and target.stat().st_size == src.stat().st_size:
            return str(target)
        shutil.copy2(src, target)
    except OSError:
        return ""
    return str(target)


def _tool_wrote_structured_output(job: ToolJob) -> bool:
    """True when the tool's own output target holds a real artifact on disk.

    Checked on the filesystem rather than on `job.output_files`, because the
    ledger's file list is assembled from the tool result and can lag the write.
    Without this the promotion misfired for jobs that DID produce a CSV: the
    560 stdout-capture documents in the index - tool version banners and summary
    lines - were indexed as evidence, 5.3% of a 10,613-doc index.
    """
    argv = [str(a) for a in (job.argv or ())]
    for i, arg in enumerate(argv):
        if _flag(arg) in _OUTPUT_FLAGS and i + 1 < len(argv):
            target = Path(argv[i + 1])
            if _has_nonempty_tool_product(target, job.tool):
                return True
    return any(_has_nonempty_tool_product(target, job.tool)
               for target in _windows_switch_output_dirs(argv))


def _output_dirs_of(job: ToolJob, root: Path | None = None) -> list[Path]:
    """Directories this job was told to write into.

    Used to diff before/after, because tools disagree about naming: `recmd` and
    `mftecmd` honour `--csvf` verbatim, while `wxtcmd` writes
    `<timestamp>_Activity.csv` and `jlecmd` appends `_AutomaticDestinations`.
    Requiring the name we passed marks those FAIL even though they wrote the
    evidence, so the only tool-agnostic question is "did this job create a file".
    """
    out: list[Path] = []
    argv = [str(a) for a in (job.argv or ())]
    root_resolved: Path | None = None
    if root is not None:
        with contextlib.suppress(OSError):
            root_resolved = Path(root).resolve()

    def _under_root(target: Path) -> bool:
        # D77: a path outside the run's extractions is never watched. When the
        # caller has no run root (small unit callers, family naming), keep the
        # declared target verbatim.
        if root_resolved is None:
            return True
        try:
            target.resolve().relative_to(root_resolved)
            return True
        except (ValueError, OSError):
            return False

    for i, arg in enumerate(argv):
        flag = _flag(arg)
        # `-d` is an input directory for Hayabusa/EvtxECmd and the Zimmerman
        # parsers. Treating it as an output made the lane supersede the staged
        # `evtx_input` directory (moving the .evtx into _superseded) before the
        # tool ran, so every single-EVTX case parsed 0 files. bmc-tools uses
        # `-d` as its destination directory; keep that one tool-specific case.
        is_output_flag = (
            flag in _OUTPUT_FLAGS
            or flag in _NAMED_OUTPUT_FLAGS
            or (flag == "-d" and job.tool.lower() == "bmc-tools")
        )
        if is_output_flag and i + 1 < len(argv):
            target = Path(argv[i + 1])
            if _under_root(target):
                # A file target under the run root (Hayabusa `-o <dir>/file.csv`)
                # is watched through its directory so the before/after snapshot
                # and supersede cover the whole product folder. Never watch the
                # run root itself. Without a root (family naming / unit callers)
                # keep the declared target verbatim, as callers assert it.
                if target.suffix and root_resolved is not None:
                    parent = target.parent
                    try:
                        if parent.resolve() == root_resolved:
                            out.append(target)
                        else:
                            out.append(parent)
                    except OSError:
                        out.append(target)
                else:
                    out.append(target)
        elif re.match(r"^/[A-Za-z]+:(.+)$", arg):
            # Windows-style switch paths, e.g. LogFileParser's
            # `/OutputPath:<dir>`. The tool writes a timestamped subdirectory
            # there, which the before/after diff must see.
            cand = Path(arg.split(":", 1)[1])
            if cand.is_dir():
                out.append(cand)
    # `<tool>.exe /scomma:<file>` and friends: the file is the job's own
    # product, not a directory, so the snapshot must watch its parent.
    for target in _windows_switch_output_paths(argv):
        parent = target.parent if target.suffix else target
        out.append(parent)
    # Do not infer output directories from every argv path under `root`:
    # inputs staged inside the run (`evtx_input`, staged hives/SQLite copies,
    # archive expansions) are also under the extraction root. Those must never
    # be superseded; only flags that name a product are outputs.
    return out


def _snapshot(dirs: list[Path]) -> set[str]:
    """Every file currently under these dirs, by path and size."""
    seen: set[str] = set()
    for d in dirs:
        try:
            if d.is_dir():
                for f in d.rglob("*"):
                    if f.is_file():
                        seen.add(f"{f}|{f.stat().st_size}")
            elif d.is_file():
                seen.add(f"{d}|{d.stat().st_size}")
        except OSError:
            continue
    return seen


def _new_output_files(
    dirs: list[Path], before: set[str], *, tool: str = ""
) -> list[str]:
    """New non-empty product files, excluding a tool's own run logs."""
    fresh: list[str] = []
    for d in dirs:
        try:
            files = [f for f in d.rglob("*") if f.is_file()] if d.is_dir() else ([d] if d.is_file() else [])
        except OSError:
            continue
        for f in files:
            if (_is_tool_capture_file(f)
                    or (tool and is_tool_own_log_name(tool, f))):
                continue
            try:
                size = f.stat().st_size
            except OSError:
                continue
            if size > 0 and f"{f}|{size}" not in before:
                fresh.append(str(f))
    return fresh


def _produced_expected_output(job: ToolJob) -> bool:
    """True when a job that named an output path actually wrote one.

    A parser can exit 0, print a warning, and write nothing. The lane must not
    record that as OK: an OK row with no output is a silent coverage gap, which
    is the exact failure class the ledger exists to prevent.
    """
    argv = list(job.argv or ())

    if job.tool.lower() == "hindsight":
        output_prefix = next(
            (
                str(argv[i + 1])
                for i, arg in enumerate(argv[:-1])
                if _flag(arg) == "-o"
            ),
            "",
        )
        output_format = next(
            (
                str(argv[i + 1]).strip().lower()
                for i, arg in enumerate(argv[:-1])
                if _flag(arg) == "-f"
            ),
            "",
        )
        if output_prefix and output_format == "jsonl":
            target = Path(output_prefix)
            if target.suffix.lower() != ".jsonl":
                target = Path(f"{target}.jsonl")
            return _has_nonempty_tool_product(target, job.tool)

    # Honour `--csvf`/`--jsonf` first: it normally names the one file this job
    # owns. Per-file jobs share an output directory, so "the directory has
    # files" is true for whichever job wrote last and false for the one that ran
    # first. AmcacheParser treats --csvf as a basename for several files, while
    # RECmd batch mode (--bn) writes its own timestamped CSV name; handle those
    # tool contracts below rather than accepting unrelated files in the folder.
    named = ""
    for i, arg in enumerate(argv):
        if _flag(arg) in _NAMED_OUTPUT_FLAGS and i + 1 < len(argv):
            named = str(argv[i + 1])
            break
    if named:
        for i, arg in enumerate(argv):
            if _flag(arg) in ("--csv", "--json") and i + 1 < len(argv):
                target = Path(argv[i + 1])
                cand = target / named
                if cand.is_file():
                    return _has_nonempty_tool_product(cand, job.tool)
                if job.tool in _PREFIXED_NAMED_OUTPUT_TOOLS:
                    prefix = f"{Path(named).stem}_".lower()
                    with contextlib.suppress(OSError):
                        if any(
                            f.is_file()
                            and f.suffix.lower() == ".csv"
                            and f.name.lower().startswith(prefix)
                            and f.stat().st_size > 0
                            for f in target.iterdir()
                        ):
                            return True
                if job.tool == "jlecmd":
                    # JLECmd appends the source folder type to the supplied
                    # --csvf basename, e.g. `dfargo-jumplist.csv` becomes
                    # `dfargo-jumplist_AutomaticDestinations.csv`. Derive the
                    # suffix from the -d folder, and only accept the two
                    # destination folders JLECmd parses, so unrelated files
                    # in this shared extraction directory cannot satisfy the
                    # job's output contract.
                    named_stem = Path(named).stem.lower()
                    destination_type = next(
                        (
                            Path(argv[i + 1]).name.lower()
                            for i, arg in enumerate(argv[:-1])
                            if _flag(arg) == "-d"
                        ),
                        "",
                    )
                    if destination_type in {
                        "automaticdestinations",
                        "customdestinations",
                    }:
                        expected_lower = f"{named_stem}_{destination_type}.csv"
                        with contextlib.suppress(OSError):
                            if any(
                                f.is_file()
                                and f.name.lower() == expected_lower
                                and f.stat().st_size > 0
                                for f in target.iterdir()
                            ):
                                return True
                if job.tool == "recmd" and any(
                    _flag(a) == "--bn" for a in argv
                ):
                    # RECmd's batch mode ignores --csvf and writes a timestamped
                    # `<timestamp>_RECmd_Batch_<batch>_Output.csv` in --csv.
                    # Each hive job has its own output directory, so a non-empty
                    # CSV there belongs to this job even though its name differs.
                    with contextlib.suppress(OSError):
                        if any(
                            f.is_file()
                            and f.suffix.lower() == ".csv"
                            and f.stat().st_size > 0
                            for f in target.rglob("*")
                        ):
                            return True
        return False

    produced = False
    for i, arg in enumerate(argv):
        if _flag(arg) in _OUTPUT_FLAGS and i + 1 < len(argv):
            target = Path(argv[i + 1])
            if target.is_file():
                return _has_nonempty_tool_product(target, job.tool)
            if _has_nonempty_tool_product(target, job.tool):
                produced = True
    if produced:
        return True
    # Windows-style `/scomma:<file>` switches name this job's own output file.
    # A file that exists and holds more than a header row is real output; a
    # header-only file (the header line, then nothing) is a zero-result, which
    # the caller reports through the empty-output path, not as success.
    for target in _windows_switch_output_paths(argv):
        if target.is_file():
            return _has_nonempty_tool_product(target, job.tool)
    if any(_has_nonempty_tool_product(target, job.tool)
           for target in _windows_switch_output_dirs(argv)):
        return True
    # Tools that write into a directory given positionally in the argv.
    for arg in argv:
        if arg.startswith("-"):
            continue
        p = Path(arg)
        if p.is_dir():
            with contextlib.suppress(OSError):
                if any(f.is_file() and f.stat().st_size > 0 for f in p.rglob("*.csv")):
                    return True
    # A saved stdout capture is NOT the product when the job named an output
    # target. Counting it made `sqlecmd` and `logfileparser` report OK while
    # producing no files at all - the ledger said OK, nothing was written, and
    # the index showed zero docs for those families. The capture is the audit
    # trail, not the extraction.
    named_target = _has_declared_output_target(job)
    if named_target:
        return False
    if job.output_saved_to:
        p = Path(job.output_saved_to)
        if p.is_file() and p.stat().st_size > 0 and not is_tool_own_log_name(job.tool, p):
            return True
    return False


def _sift_result_has_output(result: dict) -> bool:
    """True when a SIFT job's execution result carries output.

    SIFT extraction dirs live on the SIFT host, so the lane's local
    ``_new_output_files`` snapshot can never see them. The execution result is
    the evidence: a saved capture path, captured byte count, listed output
    files, or captured text all count.
    """
    if str(result.get("output_saved_to") or "").strip():
        return True
    try:
        if int(result.get("stdout_bytes") or 0) > 0:
            return True
    except (TypeError, ValueError):
        pass
    if result.get("output_files"):
        return True
    return bool(str(result.get("stdout") or result.get("message") or "").strip())


def _promote_sift_pull(sift_dir: Path) -> list[str]:
    """Give pulled SIFT stdout captures indexable names.

    The SIFT side saves every tool capture as ``<ts>_<tool>_stdout.txt`` and
    the indexer skips ``*_stdout.txt`` as scratch — pulled SIFT outputs
    therefore reached the case but never the index (0 docs, G7 2026-09-29).
    Copy each non-empty capture to a sibling with a content-appropriate
    extension (``.json`` for JSON payloads, ``.csv`` when the head looks
    columnar, else ``.txt``). Copies, not moves: the capture stays as the
    audit trail.
    """
    promoted: list[str] = []
    root = Path(sift_dir)
    if not root.is_dir():
        return promoted
    for cap in sorted(root.rglob("*_stdout.txt")):
        try:
            if cap.stat().st_size <= 0:
                continue
            with open(cap, "rb") as fh:
                head = fh.read(4096)
        except OSError:
            continue
        text = head.lstrip(b"\xef\xbb\xbf").lstrip()
        if text[:1] in (b"{", b"["):
            ext = ".json"
        elif b"\t" in head[:2048] or (head.count(b",") > 20 and b"\n" in head[:2048]):
            ext = ".csv"
        else:
            ext = ".txt"
        stem = cap.name[: -len("_stdout.txt")]
        dest = cap.with_name(stem + "_out" + ext)
        try:
            shutil.copy2(cap, dest)
            promoted.append(str(dest))
        except OSError:
            continue
    return promoted


def _empty_output_status(
    job: ToolJob, result: dict | None = None
) -> tuple[str, str]:
    """Decision for a job that ran cleanly but wrote nothing.

    Failure is the default: an OK row with no output is a silent coverage gap.
    Explained empty results are explicit: a format-validated empty Windows 10
    thumbcache is WARN, a tool marker that proves zero entries is SKIP, and a
    job that opted into `optional_output` may also SKIP.
    """
    if (
        job.tool == "thumbcache_viewer"
        and len(job.argv) > 2
        and _is_header_only_windows10_thumbcache(Path(job.argv[2]))
    ):
        return (
            "WARN",
            "valid header-only Windows 10 thumbcache database: first and available "
            "entry offsets equal EOF, so there are no entries to extract",
        )
    markers = _EMPTY_OUTPUT_MARKERS.get(job.tool)
    if markers and result is not None:
        # Two sources, because the capture reaches us two ways: the tool result
        # carries a saved *path* (Windows jobs) or the text itself. A marker
        # that is only in the file the tool wrote would be missed by reading
        # the result alone - and that file is the tool's own testimony about
        # what it examined.
        text = " ".join(
            str(result.get(key) or "")
            for key in ("stdout", "stderr", "captured_text", "output", "text")
        )
        saved = str(result.get("output_saved_to") or job.output_saved_to or "").strip()
        if saved:
            with contextlib.suppress(OSError):
                text += " " + Path(saved).read_text(encoding="utf-8", errors="replace")
        lowered = _ANSI_RE.sub("", text).lower()
        if any(marker in lowered for marker in markers):
            return (
                "SKIP",
                f"{job.tool} parsed the artifact and found zero entries "
                "(empty artifact, not unparsed)",
            )
    if job.optional_output:
        return (
            "SKIP",
            f"{job.tool} ran cleanly and found nothing to extract in this evidence",
        )
    return (
        "FAIL",
        (
            f"{job.tool} {EMPTY_OUTPUT_FAIL_MARKER} "
            f"(expected a file under the declared output target). Treat this evidence as "
            f"unparsed, not clean."
        ),
    )


def _is_header_only_windows10_thumbcache(path: Path) -> bool:
    """Recognize a complete Windows 10 cache header whose entry range is empty.

    The 12-byte database header is followed by the Windows 10 v3 entry-info
    fields. When both entry offsets equal the 24-byte file length, the cache
    has no entry region to extract.
    """
    try:
        if path.stat().st_size != 24:
            return False
        with path.open("rb") as stream:
            header = stream.read(25)
    except OSError:
        return False
    if len(header) != 24 or header[:4] != b"CMMM":
        return False
    version = int.from_bytes(header[4:8], "little")
    cache_type = int.from_bytes(header[8:12], "little")
    first_entry = int.from_bytes(header[16:20], "little")
    available_entry = int.from_bytes(header[20:24], "little")
    return (
        version == 0x20
        and 0 <= cache_type <= 0x0D
        and first_entry == len(header)
        and available_entry == len(header)
    )

def _bridge_remote_audits(case_dir: Path, ledger: list[dict[str, Any]]) -> int:
    """Write remote (SIFT) audit_id rows into the examiner case audit jsonl."""
    import json
    from datetime import UTC, datetime

    audit_path = case_dir / "audit" / "nexus.jsonl"
    try:
        audit_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError:
        return 0

    existing: set[str] = set()
    if audit_path.is_file():
        try:
            for line in audit_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                try:
                    existing.add(str(json.loads(line).get("audit_id") or ""))
                except json.JSONDecodeError:
                    continue
        except OSError:
            pass

    written = 0
    try:
        with audit_path.open("a", encoding="utf-8") as fh:
            for row in ledger:
                # OK and WARN both executed on the host and returned an output;
                # only WARN says the *result* needs reading. Bridging OK alone
                # meant the moment WO-V6 reclassified a zero-row list walk from
                # OK to WARN, its audit_id stopped existing in the case log
                # while the ledger still advertised it - the flow e2e then cited
                # it and citation integrity refused the finding.
                if row.get("host") != "sift" or row.get("status") not in ("OK", "WARN"):
                    continue
                aid = str(row.get("audit_id") or "")
                if not aid or aid in existing:
                    continue
                entry = {
                    "ts": datetime.now(UTC).isoformat(),
                    "mcp": "nexus",
                    "tool": f"remote_{row.get('tool') or 'run_command'}",
                    "audit_id": aid,
                    "examiner": "system",
                    "case_id": case_dir.name,
                    "source": "mcp",
                    "params": {
                        "remote_host": "sift",
                        "purpose": row.get("purpose", ""),
                        "output_saved_to": row.get("output_saved_to", ""),
                    },
                    "result_summary": {
                        "status": "OK",
                        "bridged": True,
                        "output_files": row.get("output_files") or [],
                    },
                }
                fh.write(json.dumps(entry, default=str) + "\n")
                existing.add(aid)
                written += 1
    except OSError as exc:
        log.warning("Remote audit bridge failed: %s", exc)
        return written
    return written
