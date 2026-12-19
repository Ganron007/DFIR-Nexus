"""Windows forensic tool execution — catalog-gated, platform-gated.

Catalog-driven execution of Windows forensic tools across 7
categories, with result caching and structured output parsing.
"""

import hashlib
import json
import logging
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from nexus.audit import AuditWriter
from nexus.config import settings

logger = logging.getLogger(__name__)
_IS_WINDOWS = sys.platform == "win32"

_WIN_CATALOG = {
    "amcacheparser": {"name": "AmcacheParser", "category": "zimmerman",
                      "description": "Parse Amcache.hve for application execution history"},
    "appcompatcacheparser": {"name": "AppCompatCacheParser", "category": "zimmerman",
                              "description": "Parse Shimcache for application compatibility"},
    "evtxecmd": {"name": "EvtxECmd", "category": "zimmerman",
                 "description": "Parse Windows Event Logs (EVTX)"},
    "jlecmd": {"name": "JLECmd", "category": "zimmerman",
               "description": "Parse Windows Jump Lists"},
    "lecmd": {"name": "LECmd", "category": "zimmerman",
              "description": "Parse Windows LNK files"},
    "mftecmd": {"name": "MFTECmd", "category": "zimmerman",
                "description": "Parse NTFS MFT files"},
    "pecmd": {"name": "PECmd", "category": "zimmerman",
              "description": "Parse Windows Prefetch files"},
    "rbcmd": {"name": "RBCmd", "category": "zimmerman",
              "description": "Parse Windows Recycle Bin artifacts"},
    "recmd": {"name": "RECmd", "category": "zimmerman",
              "description": "Parse Windows Registry hives"},
    "sbecmd": {"name": "SBECmd", "category": "zimmerman",
               "description": "Parse ShellBags"},
    "sqlecmd": {"name": "SQLECmd", "category": "zimmerman",
                "description": "Parse SQLite databases"},
    "srumecmd": {"name": "SrumECmd", "category": "zimmerman",
                 "description": "Parse SRUM data"},
    "wxtcmd": {"name": "WxTCmd", "category": "zimmerman",
               "description": "Parse Windows Timeline"},
    "bstrings": {"name": "bstrings", "category": "zimmerman",
                  "description": "Extract strings with binary awareness"},
    "autorunsc": {"name": "autorunsc", "category": "sysinternals",
                   "description": "List autostart entry points"},
    "sigcheck": {"name": "sigcheck", "category": "sysinternals",
                  "description": "Verify file signatures"},
    "strings": {"name": "strings64", "category": "sysinternals",
                 "description": "Extract ASCII/Unicode strings"},
    "handle": {"name": "handle64", "category": "sysinternals",
               "description": "Display open file handles"},
    "procdump": {"name": "procdump64", "category": "sysinternals",
                  "description": "Capture process memory dumps"},
    "winpmem": {"name": "winpmem", "category": "memory",
                "description": "Capture physical memory acquisition"},
    "dumpit": {"name": "dumpit", "category": "memory",
               "description": "Dump physical memory (DumpIt)"},
    "moneta": {"name": "moneta64", "category": "memory",
               "description": "Detect process memory anomalies"},
    "hollows_hunter": {"name": "hollows_hunter", "category": "memory",
                        "description": "Scan for hollowed/injected processes"},
    "hayabusa": {"name": "Hayabusa", "category": "timeline",
                  "description": "EVTX timeline analysis with Sigma rules"},
    "suzaku": {"name": "suzaku", "category": "timeline",
               "description": "Yamato Suzaku — fast EVTX / JSONL timeline + Sigma hunt"},
    "chainsaw": {"name": "chainsaw", "category": "timeline",
                  "description": "EVTX hunting with Sigma rules"},
    "mactime": {"name": "mactime.pl", "category": "timeline",
                 "description": "Create timeline from bodyfile (SLEUTHKIT)"},
    "kape": {"name": "KAPE", "category": "collection",
             "description": "Kroll Artifact Parser and Extractor"},
    "capa": {"name": "capa", "category": "analysis",
             "description": "Detect capabilities in executable files"},
    "yara": {"name": "yara64", "category": "analysis",
             "description": "Pattern matching for malware identification"},
    "densityscout": {"name": "densityscout", "category": "analysis",
                      "description": "Measure entropy/compression to find packed/encrypted data"},
    "get_injectedthreadex": {"name": "Get-InjectedThreadEx", "category": "scripts",
                              "description": "Detect injected threads (Get-InjectedThreadEx.exe / .ps1)"},
    "thumbcache_viewer": {"name": "thumbcache_viewer_cmd", "category": "analysis",
                           "description": "Extract Explorer thumbcache_*.db thumbnails (CLI)"},
    "bmc-tools": {"name": "bmc-tools.py", "category": "analysis",
                  "description": "Reconstruct RDP bitmap cache tiles (ANSSI bmc-tools)"},
    "bitsparser": {"name": "BitsParser.py", "category": "analysis",
                   "description": "Parse BITS qmgr.db / qmgr*.dat job queues from an image"},
    "kstrike": {"name": "KStrike.py", "category": "analysis",
                "description": "Parse Windows Server User Access Logging (UAL) ESE databases"},
    "sumecmd": {"name": "SumECmd", "category": "zimmerman",
                "description": "Parse User Access Logging SUM databases (KapeFiles SumECmd.mkape)"},
    "logfileparser": {"name": "LogFileParser64", "category": "analysis",
                      "description": "Parse NTFS $LogFile transaction journal"},
    "regripper": {"name": "rip.exe", "category": "registry",
                  "description": "RegRipper per-hive registry parser (compiled rip.exe, 257 plugins; text output)"},
    "hindsight": {"name": "Hindsight", "category": "analysis",
                  "description": "Parse Chrome/Chromium browser artifacts"},
    "usbdeview": {"name": "USBDeview", "category": "analysis",
                  "description": "Parse USB device history from registry"},
    "zircolite": {"name": "Zircolite", "category": "analysis",
                  "description": "Fast Sigma-based EVTX analysis"},
    "deepbluecli": {"name": "run-deepblue.ps1", "category": "analysis",
                    "description": "EVTX analysis for RDP brute force, password spraying, PS attacks"},
    # WO-TA item 5/6 parsers. Each name is the file the lane resolves; the
    # .py wrappers are tracked source (see Tools/windows/extra/*/run-*.py).
    "mplog": {"name": "mplog_parser", "category": "analysis",
              "description": "Windows Defender MPLog files to CSV (mplog-parser v1.0)"},
    "dhparser": {"name": "dhparser", "category": "analysis",
                 "description": "Windows Defender DetectionHistory to JSON (v1.0.1)"},
    "wmi-parser": {"name": "run-wmi-parser.py", "category": "analysis",
                   "description": "WMI repository OBJECTS.DATA persistence (WMI-Parser v0.0.3)"},
    "sidr": {"name": "sidr", "category": "analysis",
             "description": "Windows Search index Windows.edb / Windows.db (SIDR v0.9.2)"},
    "pff-ost": {"name": "run-pff-ost.py", "category": "analysis",
                "description": "Outlook OST/PST messages to CSV (libpff-python 20260926)"},
    "memprocfs": {"name": "run-memprocfs.py", "category": "analysis",
                  "description": "Memory image through the MemProcFS 5.19 Python API, forensic mode, no mount"},
    "vol3": {"name": "run-vol3.py", "category": "analysis",
             "description": "Volatility 3 2.28.2 (VSL) on Windows memory, from its pinned venv "
                            "(Tools/windows/memory/vol3-2.28.2-venv)"},
    "schtasks": {"name": "schtasks", "category": "system", "builtin": True,
                 "description": "Parse Windows scheduled tasks"},
    "certutil": {"name": "certutil", "category": "system", "builtin": True,
                 "description": "Parse certificate store"},
    "netstat": {"name": "netstat", "category": "system", "builtin": True,
                "description": "Parse network connections"},
    "ipconfig": {"name": "ipconfig", "category": "system", "builtin": True,
                 "description": "Parse network adapter configuration"},
    "route": {"name": "route", "category": "system", "builtin": True,
              "description": "Parse routing table"},
    "arp": {"name": "arp", "category": "system", "builtin": True,
            "description": "Parse ARP cache"},
    "dns": {"name": "ipconfig", "category": "system", "builtin": True,
            "description": "Parse DNS cache (ipconfig /displaydns)"},
    "whoami": {"name": "whoami", "category": "system", "builtin": True,
               "description": "Parse current user context"},
    "systeminfo": {"name": "systeminfo", "category": "system", "builtin": True,
                   "description": "Parse system information"},
    "tasklist": {"name": "tasklist", "category": "system", "builtin": True,
                 "description": "Parse running processes"},
    "sc": {"name": "sc", "category": "system", "builtin": True,
           "description": "Parse services"},
    "net": {"name": "net", "category": "system", "builtin": True,
            "description": "Parse users, groups, shares, sessions"},
}

# MAPPING.md section 7. These read the examiner host. Stage 0 collects them
# on a named target. strings64 and sigcheck stay available: they take a file
# under registered evidence and are not in that excluded list.
_CASE_PIPELINE_EXCLUDED = frozenset({
    "winpmem", "dumpit", "procdump", "handle", "moneta", "hollows_hunter",
    "get_injectedthreadex", "autorunsc", "schtasks",
    "arp", "route", "ipconfig", "netstat", "dns", "whoami", "systeminfo",
    "tasklist", "sc", "net", "certutil",
})
_PATH_IN_TOKEN = re.compile(r"[A-Za-z]:[\\/][^\"']+")
_WIN_SHELL_METACHARS = re.compile(r"[;&|`$(){}\[\]]")
_WIN_PATH_TOKEN = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\|/|[^\s]*[\\/])")
_WIN_PATH_UNSAFE = re.compile(r"[\x00-\x1f|;`]|\$\(")
#: Arguments that turn a catalog tool into an interpreter or arbitrary
#: command runner. Tool-scoped exceptions keep documented flags such as
#: Zircolite's ``-e <evidence>`` and thumbcache_viewer's ``-c`` CSV switch.
_WIN_DANGEROUS_FLAGS = frozenset({
    "-c", "-command", "-encodedcommand", "-enc", "-ec", "-e",
    "--command", "--exec", "--eval", "--script", "--invoke",
    "--in-place", "-inplace", "exec", "execdir", "delete", "/c",
})
_WIN_FLAG_EXCEPTIONS_BY_TOOL: dict[str, set[str]] = {
    "hayabusa": {"-c"},  # hayabusa's documented -C switch
    "zircolite": {"-e"},
    "thumbcache_viewer": {"-c"},
}

_CACHE_TTL = 86400
_CACHE_MAX = 256
_result_cache: OrderedDict[str, tuple[float, dict]] = OrderedDict()


def _cache_get(key: str) -> dict | None:
    if key not in _result_cache:
        return None
    ts, result = _result_cache[key]
    if time.monotonic() - ts > _CACHE_TTL:
        del _result_cache[key]
        return None
    _result_cache.move_to_end(key)
    return result


def _cache_put(key: str, result: dict) -> None:
    if len(_result_cache) >= _CACHE_MAX:
        _result_cache.popitem(last=False)
    _result_cache[key] = (time.monotonic(), result)


def _catalog_key(token: str) -> str | None:
    """Map EvtxECmd.exe / hayabusa-4.1.0-win-x64 → catalog key."""
    stem = Path(token).stem.lower()
    stem_norm = stem.replace("-", "_")
    if stem in _WIN_CATALOG:
        return stem
    if stem_norm in _WIN_CATALOG:
        return stem_norm
    for key in _WIN_CATALOG:
        if stem == key or stem_norm == key or stem.startswith(f"{key}-") or stem.startswith(f"{key}_"):
            return key
        pretty = _WIN_CATALOG[key]["name"].lower()
        pretty_stem = Path(pretty).stem
        if stem in (pretty, pretty_stem) or stem.startswith(f"{pretty}-") or stem.startswith(f"{pretty_stem}-"):
            return key
    return None


def _name_matches(filename: str, wanted: str) -> bool:
    f = filename.lower()
    w = Path(wanted).name.lower()
    wstem = Path(w).stem.lower()
    if f == w or f == f"{wstem}.exe" or f == f"{wstem}.ps1" or f == f"{wstem}.pl" or f == f"{wstem}.py":
        return True
    # hayabusa-4.1.0-win-x64.exe / suzaku-2.0.1-win-x64.exe
    if f.startswith(f"{wstem}-") and f.endswith(".exe"):
        return True
    return bool(f.startswith(f"{wstem}_") and f.endswith(".exe"))


_KAPE_LAUNCHERS = frozenset({"kape.exe", "gkape.exe"})


def _is_kape_bundle_copy(p: Path) -> bool:
    """True for a parser copy shipped inside KAPE's folder. Operator decision 2026-10-13 (D104): never run.

    KAPE's bundled EZ tools are 2022-2023 builds. A tool the current toolset lacks is a SKIP, not a silent run
    of an old parser. The KAPE launchers are the collector (Stage 0 acquisition), not parsers, and stay resolvable.
    """
    parts = [s.lower() for s in Path(p).parts]
    return "kape" in parts and Path(p).name.lower() not in _KAPE_LAUNCHERS


def _prefer_binary(paths: list[Path]) -> Path | None:
    paths = [p for p in paths if not _is_kape_bundle_copy(p)]
    if not paths:
        return None
    rank = {".exe": 0, ".cmd": 1, ".bat": 1, ".ps1": 3, ".pl": 4, ".py": 4}

    # Which copy of a tool to run when the tree ships several. This used to be
    # extension then alphabetical order, which meant `Tools/windows/kape/...`
    # always won over `Tools/windows/zimmerman/...` purely on the letter "k":
    # the KAPE bundle is from 2022-10 and the Zimmerman net9/net10 releases are
    # the current vendor builds, so
    # every Zimmerman parser we ran was four years old.
    #
    # Measured consequences: MFTECmd 1.2.2.1 does not accept `$LogFile` (the
    # current release does, per the vendor's own changelog in our KB), and the
    # old SQLECmd cannot load the newer `.smap` map files - it reports "Syntax
    # error" on 7 of 125 and produces no output at all, which is why browser
    # SQLite was the largest unparsed class in the corpus.
    #
    # Preferring by toolset is deliberate rather than by mtime: copy operations
    # rewrite mtimes, so "newest file" is not a reliable version signal.
    _TOOLSET_RANK = (
        "zimmerman\\net10", "zimmerman/net10",   # current .NET 10 Zimmerman release
        "zimmerman\\net9", "zimmerman/net9",     # prior current Zimmerman release
        "zimmerman",                              # other Zimmerman copies
        "extra",                                  # curated extras (bmc-tools, hindsight, ...)
        "sysinternals",
    )

    def _toolset_rank(p: Path) -> int:
        low = str(p).lower().replace("/", "\\")
        for i, prefix in enumerate(_TOOLSET_RANK):
            if f"\\{prefix.replace('/', chr(92))}" in low:
                return i
        return len(_TOOLSET_RANK)

    def _key(p: Path) -> tuple[int, int, str]:
        return (_toolset_rank(p),
                rank.get(p.suffix.lower(), 2 if not p.suffix else 5),
                str(p).lower())

    return sorted(paths, key=_key)[0]


def _find_binary(name: str) -> str | None:
    """Resolve a catalog binary from NEXUS_TOOL_PATHS, then repo Tools/windows.

    Does not search PATH. Walks a few levels so Zimmerman runtime-specific tool folders
    and versioned Hayabusa/Suzaku names resolve. Skips rule/sigma trees.
    """
    if not name:
        return None
    candidates = [name]
    key = _catalog_key(name)
    if os.name == "nt" and not name.lower().endswith(".exe"):
        candidates.append(f"{name}.exe")
    if key:
        pretty = _WIN_CATALOG[key]["name"]
        candidates.extend([pretty, f"{pretty}.exe", key, f"{key}.exe"])

    seen: set[str] = set()
    for cand in candidates:
        low = cand.lower()
        if low in seen:
            continue
        seen.add(low)

    from nexus.collect.paths import dir_identity, repo_tools_dirs

    extra_dirs = [Path(p) for p in settings.tool_paths if p]
    seen_dirs = {dir_identity(d) for d in extra_dirs if d.exists()}
    for repo_win in repo_tools_dirs("windows", Path(__file__).resolve().parents[3]):
        ident = dir_identity(repo_win)
        if ident not in seen_dirs:
            seen_dirs.add(ident)
            extra_dirs.append(repo_win)

    skip_dirs = {"rules", "sigma", ".git", "html_report", "__pycache__"}
    hits: list[Path] = []
    for root in extra_dirs:
        if not root.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            rel = Path(dirpath).relative_to(root)
            if len(rel.parts) > 5:
                dirnames.clear()
                continue
            dirnames[:] = [d for d in dirnames if d.lower() not in skip_dirs]
            for fn in filenames:
                if any(_name_matches(fn, cand) for cand in seen):
                    hits.append(Path(dirpath) / fn)
    if key:
        # Prefer the catalog's declared binary name (e.g. LogFileParser64 over
        # a same-family 32-bit LogFileParser that also matches the key).
        pretty_stem = Path(_WIN_CATALOG[key]["name"]).stem.lower()
        preferred = [h for h in hits if h.stem.lower() == pretty_stem]
        chosen = _prefer_binary(preferred) or _prefer_binary(hits)
    else:
        chosen = _prefer_binary(hits)
    if chosen:
        return str(chosen)
    # Windows built-ins (catalog-marked) resolve from System32 / PATH. This is
    # a deterministic allowlist — never a broad PATH scan for third-party tools.
    if key and _WIN_CATALOG.get(key, {}).get("builtin"):
        names = [str(_WIN_CATALOG[key]["name"])]
        if os.name == "nt" and not names[0].lower().endswith(".exe"):
            names.append(f"{names[0]}.exe")
        sys32 = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32"
        for cand in names:
            builtin_path = sys32 / cand
            if builtin_path.is_file():
                return str(builtin_path)
        found = shutil.which(names[0]) or shutil.which(f"{names[0]}.exe")
        if found:
            return str(found)
    return None


def _parse_output(stdout: str | None, stderr: str | None) -> dict:
    stdout = "" if stdout is None else stdout
    stderr = "" if stderr is None else stderr
    result: dict[str, Any] = {"stdout": stdout, "stderr": stderr}
    if not stdout.strip():
        return result
    try:
        result["parsed_json"] = json.loads(stdout)
        result["format"] = "json"
        return result
    except (json.JSONDecodeError, ValueError):
        pass
    if "," in stdout[:500] and "\n" in stdout[:2000]:
        import csv
        import io
        try:
            reader = csv.DictReader(io.StringIO(stdout))
            rows = []
            for i, row in enumerate(reader):
                if i >= 100:
                    break
                rows.append(row)
            if rows:
                result["parsed_csv"] = rows
                result["format"] = "csv"
                return result
        except Exception:
            pass
    result["format"] = "text"
    return result


def _hash_file(path: str) -> str:
    p = Path(path)
    if not p.is_file():
        return ""
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _active_case_dir() -> Path | None:
    from nexus.case.outputs import resolve_active_case_dir

    return resolve_active_case_dir()


def _case_dir_for_id(case_id: str) -> Path | None:
    """The directory of a named case, with no active-case fallback."""
    from nexus.case.outputs import resolve_output_case_dir

    return resolve_output_case_dir(case_id) if case_id else None


def _output_case_dir(case_id: str = "") -> Path | None:
    from nexus.case.outputs import resolve_output_case_dir

    return resolve_output_case_dir(case_id, active_resolver=_active_case_dir)


def _run_extractions_dir(case_dir: Path, run_id: str) -> Path | None:
    from nexus.case.run_paths import run_extractions_dir

    if not run_id:
        return None
    try:
        return run_extractions_dir(case_dir, run_id)
    except ValueError:
        return None


def _case_pipeline_roots(case_id: str = "", run_id: str = "") -> list[Path] | None:
    """Registered evidence, the lane's expansion of its archives, and this case's extractions; None with no case.

    ``case_id`` names the run's case: its roots are used, never the active case's
    (D41 on the lane path). A case_id that does not resolve gives an empty list, so
    every path is refused. Without a case_id the active case applies (external MCP).
    Reads the flat evidence mirror and does not change the active case.
    """
    if case_id:
        case_dir = _case_dir_for_id(case_id)
        if case_dir is None:
            return []
    else:
        case_dir = _active_case_dir()
        if case_dir is None:
            return None
    # D383: the case's evidence has one definition, which the lane's planning uses too (D382 was the guard missing
    # the lane's archive expansion).
    from nexus.case.evidence_roots import case_evidence_roots

    roots: list[Path] = case_evidence_roots(case_dir)
    roots.append(case_dir / "extractions")
    run_extractions = _run_extractions_dir(case_dir, run_id)
    if run_extractions is not None:
        roots.append(run_extractions)
    return roots


def _sanitize_extra_args(extra_args: list[str], tool_name: str) -> list[str]:
    """Validate Windows tool arguments without breaking paths or documented flags.

    Arguments are list-form argv (never a shell string), but an allowed flag
    such as PowerShell's ``-EncodedCommand`` or a shell metacharacter must not
    reach an interpreter wrapper. Windows paths legitimately contain ``$``,
    ``&`` and parentheses (``$MFT``, ``Program Files (x86)``), so path-looking
    tokens are checked with the filesystem-safe character rule while ordinary
    tokens get the full metacharacter block.
    """
    tool = str(tool_name or "").strip().lower()
    excepted = _WIN_FLAG_EXCEPTIONS_BY_TOOL.get(tool, set())
    safe: list[str] = []
    for arg in extra_args:
        text = str(arg)
        stripped = text.strip("\"'")
        path_like = bool(_WIN_PATH_TOKEN.match(stripped))
        if path_like:
            if _WIN_PATH_UNSAFE.search(text):
                raise ValueError(f"Argument contains unsafe shell characters: {text}")
        elif _WIN_SHELL_METACHARS.search(text) or any(ord(ch) < 32 for ch in text):
            raise ValueError(f"Argument contains shell metacharacters: {text}")
        lower = text.lower()
        is_flag = lower.startswith("-") or (
            lower.startswith("/") and (len(lower) == 2 or ":" in lower)
        )
        flag = lower.split("=", 1)[0]
        if is_flag and ":" in flag:
            flag = flag.split(":", 1)[0]
        if is_flag and flag in _WIN_DANGEROUS_FLAGS and flag not in excepted:
            raise ValueError(f"Dangerous flag blocked: {text}")
        safe.append(text)
    return safe


def case_pipeline_refusal(
    binary_key: str,
    argv: list[str],
    roots: list[Path] | None,
) -> str | None:
    """Why this command must not run inside a case pipeline, or None.

    ``roots is None`` means there is no active case: live host tools are
    still refused, and a dead-box parser is left to the caller. A list of
    roots (even empty) is a case pipeline, and the command must name a path
    inside one of them.
    """
    key = _catalog_key(binary_key) or Path(str(binary_key)).stem.lower()
    if key in _CASE_PIPELINE_EXCLUDED:
        return (
            f"{key} reads the examiner host. Live collection is Stage 0 "
            "on a named target, not a case-pipeline job."
        )
    if roots is None:
        return None
    bound: list[Path] = []
    for root in roots:
        try:
            bound.append(Path(root).resolve())
        except OSError:
            continue
    for token in argv[1:]:
        cleaned = token.strip("\"'")
        candidates = list(_PATH_IN_TOKEN.findall(cleaned))
        if cleaned.startswith("/") and not candidates:
            candidates.append(cleaned)
        for sep in ("=", ":"):
            if sep in cleaned:
                rhs = cleaned.split(sep, 1)[1].strip("\"'")
                if rhs.startswith("/"):
                    candidates.append(rhs)
        for match in candidates:
            try:
                path = Path(match).resolve()
            except OSError:
                continue
            for root in bound:
                if path == root or root in path.parents:
                    return None
    return (
        "command names no path inside registered evidence or this run's extractions"
    )


def _batch_scan_files(tool: str, scan_dir: Path, filter_pattern: str, timeout: int, runner) -> dict:
    """Run one catalog tool on every file selected by the caller's directory/pattern."""
    files = scan_dir.glob(filter_pattern) if filter_pattern else scan_dir.iterdir()
    results = []
    for path in files:
        if path.is_file():
            safe_path = str(path).replace('"', '\\"')
            command = f'{tool} -f "{safe_path}"'
            result = runner(command, "", timeout)
            results.append({"file": path.name, "success": result.get("success", False)})

    return {
        "tool": tool,
        "directory": str(scan_dir),
        "files_processed": len(results),
        "successful": sum(1 for result in results if result["success"]),
        "failed": sum(1 for result in results if not result["success"]),
    }


def register_tools(server: FastMCP, audit: AuditWriter):
    if not _IS_WINDOWS:
        logger.debug("Windows tools skipped: not on Windows")
        return
    @server.tool()
    def scan_tools() -> dict:
        """Scan for all cataloged Windows forensic tools. Reports availability and install guidance."""
        if not _IS_WINDOWS:
            return {"platform": sys.platform, "tools": [],
                    "message": "Windows tools unavailable on this platform"}

        tools = []
        available = 0
        for key, info in sorted(_WIN_CATALOG.items()):
            binary = info["name"]
            found = _find_binary(binary) is not None
            if found:
                available += 1
            tools.append({
                "key": key, "name": info["name"], "category": info["category"],
                "description": info["description"], "installed": found,
            })
        return {"platform": sys.platform, "total": len(tools), "available": available,
                "missing": len(tools) - available, "tools": tools,
                "categories": list(dict.fromkeys(t["category"] for t in tools))}

    @server.tool()
    def get_share_info() -> dict:
        """Get case/share paths for cross-machine Windows and SIFT analysis."""
        case_dir = _active_case_dir()
        result = {"share_root": settings.share_root or ""}
        if case_dir:
            result.update({
                "case_dir": str(case_dir),
                "evidence_dir": str(case_dir / "evidence"),
                "extractions_dir": str(case_dir / "extractions"),
                "audit_dir": str(case_dir / "audit"),
            })
        else:
            result["note"] = "No active case. Run case_init or case_activate first."
        return result

    @server.tool()
    def list_windows_tools(category: str = "") -> dict:
        """List forensic tools available on this Windows system, optionally by category.

        Args:
            category: Optional filter by category (zimmerman, sysinternals, memory, timeline, collection, analysis, scripts)
        """
        if not _IS_WINDOWS:
            return {"tools": [], "count": 0, "error": "Windows tools unavailable"}
        result = []
        for key, info in sorted(_WIN_CATALOG.items()):
            if key in _CASE_PIPELINE_EXCLUDED:
                continue
            if category and info["category"] != category:
                continue
            binary = info["name"]
            found = _find_binary(binary) is not None
            result.append({
                "name": info["name"], "key": key, "category": info["category"],
                "description": info["description"], "installed": found,
            })
        return {"tools": result, "count": len(result)}

    @server.tool()
    def list_missing_windows_tools() -> list:
        """List Windows tools not installed, with installation guidance."""
        if not _IS_WINDOWS:
            return [{"error": "Windows tools unavailable"}]
        missing = []
        install_hints = {
            "amcacheparser": "choco install amcacheparser",
            "evtxecmd": "choco install ericzimmerman",
            "hayabusa": "pwsh -File Tools/fetch-windows-tools.ps1  (GitHub Yamato-Security/hayabusa latest)",
            "suzaku": "pwsh -File Tools/fetch-windows-tools.ps1  (GitHub Yamato-Security/suzaku latest)",
            "chainsaw": "pwsh -File Tools/fetch-windows-tools.ps1  (GitHub WithSecureLabs/chainsaw latest)",
            "kape": "Download current KAPE from Kroll (not redistributable). Unpack to Tools/windows/kape/",
            "capa": "pip install flare-capa",
            "yara": "choco install yara",
            "winpmem": "https://github.com/Velocidex/WinPmem/releases",
            "thumbcache_viewer": "pwsh -File Tools/fetch-windows-tools.ps1  (GitHub thumbcacheviewer/thumbcacheviewer)",
            "bmc-tools": "pwsh -File tools/fetch-windows-tools.ps1  (GitHub ANSSI-FR/bmc-tools)",
            "bitsparser": "pwsh -File tools/fetch-windows-tools.ps1  (GitHub fireeye/BitsParser; bits vendored in-tree)",
            "kstrike": "pwsh -File tools/fetch-windows-tools.ps1  (GitHub brimorlabs/KStrike + pip libesedb-python)",
            "logfileparser": "pwsh -File Tools/fetch-windows-tools.ps1  (GitHub jschicht/LogFileParser)",
            "regripper": "pwsh -File Tools/fetch-windows-tools.ps1  (GitHub keydet89/RegRipper3.0; needs perl on PATH)",
            "deepbluecli": "pwsh -File Tools/fetch-windows-tools.ps1  (GitHub sans-blue-team/DeepBlueCLI + run-deepblue.ps1 wrapper)",
            "ntfslogtracker": "pwsh -File Tools/fetch-windows-tools.ps1  (GitHub jschicht NTFS Log Tracker)",
            "hindsight": "pwsh -File Tools/fetch-windows-tools.ps1  (pip pyhindsight + copied launcher)",
            "usbdeview": "pwsh -File Tools/fetch-windows-tools.ps1  (NirSoft USBDeview x64 zip)",
            "zircolite": "pwsh -File Tools/fetch-windows-tools.ps1  (GitHub wagga40/Zircolite release)",
            "mplog": "pwsh -File Tools/fetch-windows-tools.ps1  (GitHub Qazeer/mplog_parser-compiled v1.0)",
            "dhparser": "pwsh -File Tools/fetch-windows-tools.ps1  (GitHub jklepsercyber DetectionHistory parser v1.0.1)",
            "wmi-parser": "pwsh -File Tools/fetch-windows-tools.ps1  (GitHub AndrewRathbun/WMI-Parser v0.0.3; needs .NET 6 or roll-forward)",
            "sidr": "pwsh -File Tools/fetch-windows-tools.ps1  (GitHub strozfriedberg/sidr v0.9.2)",
            "pff-ost": "python -m pip install libpff-python==20260926  (then Tools/windows/extra/pff/run-pff-ost.py)",
            "memprocfs": "pwsh -File Tools/fetch-windows-tools.ps1  (GitHub ufrisk/MemProcFS v5.19 + pip memprocfs==5.19.0)",
            "vol3": "volatility3==2.28.2 wheel (PyPI, VSL) into Tools/windows/memory/vol3-2.28.2-venv "
                    "(freeze: Tools/windows/memory/vol3-2.28.2-requirements.txt)",
        }
        for key, info in sorted(_WIN_CATALOG.items()):
            if _find_binary(info["name"]) is None:
                entry = {"name": info["name"], "category": info["category"],
                         "description": info["description"]}
                hint = install_hints.get(key)
                if hint:
                    entry["install"] = hint
                missing.append(entry)
        return missing

    @server.tool()
    def check_windows_tools(tool_names: list[str]) -> dict:
        """Check which Windows tools are installed and available.

        Args:
            tool_names: List of tool names to check
        """
        result = {}
        for name in tool_names:
            found = _find_binary(name) is not None
            entry = {"name": name, "installed": found}
            for _key, info in _WIN_CATALOG.items():
                if info["name"].lower() == name.lower():
                    entry["category"] = info["category"]
                    entry["description"] = info["description"]
                    break
            result[name] = entry
        return result

    @server.tool()
    def get_windows_tool_help(tool_name: str) -> dict:
        """Get usage information for a specific tool.

        Args:
            tool_name: Tool name (e.g. 'MFTECmd', 'Hayabusa')
        """
        tool_key = tool_name.lower().replace(".exe", "").replace(".pl", "")
        info = _WIN_CATALOG.get(tool_key)
        if not info:
            return {"tool": tool_name, "found": False,
                    "error": f"Tool '{tool_name}' not in catalog"}
        return {
            "tool": tool_name, "found": True,
            "name": info["name"], "category": info["category"],
            "description": info["description"],
            "installed": _find_binary(info["name"]) is not None,
        }

    @server.tool()
    def suggest_windows_tools(artifact_type: str, question: str = "") -> list:
        """Suggest Windows tools for analyzing a specific artifact type.

        Args:
            artifact_type: Type of artifact (evtx, registry, mft, prefetch, memory, timeline, malware, etc.)
            question: Optional context for better suggestions
        """
        suggestions = {
            "mft": ["MFTECmd"],
            "prefetch": ["PECmd"],
            "evtx": ["EvtxECmd", "Hayabusa", "suzaku", "chainsaw"],
            "registry": ["RECmd"],
            "shellbags": ["SBECmd"],
            "jumplist": ["JLECmd"],
            "lnk": ["LECmd"],
            "amcache": ["AmcacheParser"],
            "shimcache": ["AppCompatCacheParser"],
            "timeline": ["Hayabusa", "suzaku", "chainsaw", "mactime"],
            "malware": ["capa", "yara", "sigcheck"],
            "autoruns": ["autorunsc"],
            "strings": ["bstrings", "strings"],
            "memory": ["winpmem", "dumpit", "moneta", "hollows_hunter"],
            "collection": ["kape"],
            "recycle": ["RBCmd"],
            "srum": ["SrumECmd"],
            "thumbcache": ["thumbcache_viewer_cmd"],
            "bits": ["BitsParser.py"],
            "ual": ["KStrike.py"],
            "rdp": ["bmc-tools.py", "EvtxECmd", "Hayabusa"],
            "logfile": ["MFTECmd", "LogFileParser64"],  # MFTECmd 2026.10 parses $LogFile (TA-Z)
        }
        at = artifact_type.lower().strip()
        tool_names = suggestions.get(at, [])
        try:
            from nexus import knowledge as fk
            art = fk.get_artifact(at)
            if art and art.get("related_tools"):
                tool_names = list(dict.fromkeys(
                    list(art["related_tools"]) + tool_names
                ))
            else:
                for cand in fk.list_artifacts(platform="windows"):
                    name = (cand.get("name") or "").lower()
                    slug = name.replace(" ", "_")
                    if at in name or at == slug:
                        tool_names = list(dict.fromkeys(
                            list(cand.get("related_tools") or []) + tool_names
                        ))
                        break
        except Exception:
            pass
        offered = []
        for tn in tool_names:
            key = _catalog_key(tn) or Path(tn).stem.lower()
            if key in _CASE_PIPELINE_EXCLUDED:
                continue
            offered.append(tn)
        return [
            {"name": tn, "installed": _find_binary(tn) is not None}
            for tn in offered
        ]

    @server.tool()
    def list_kape_targets(list_type: str = "targets") -> list:
        """List available KAPE targets or modules in structured categories.

        Args:
            list_type: 'targets' or 'modules' (default: targets)
        """
        if not _IS_WINDOWS:
            return [{"error": "Windows tools unavailable"}]
        kape_bin = _find_binary("kape.exe") or _find_binary("KAPE") or _find_binary("kape")
        if not kape_bin:
            return [{"error": "KAPE not found. Install via: choco install kape"}]
        kape_home = Path(kape_bin).parent
        kind = "Targets" if str(list_type).lower().startswith("target") else (
            "Modules" if str(list_type).lower().startswith("module") else "Targets"
        )
        candidates = [kape_home / kind, kape_home.parent / kind]
        list_dir = next((p for p in candidates if p.is_dir()), None)
        if list_dir is None:
            return [{"error": f"KAPE {kind} directory not found at {kape_home / kind}"}]
        result = []
        for f in sorted(list_dir.rglob("*.tkape")) + sorted(list_dir.rglob("*.mkape")):
            try:
                text = f.read_text(encoding="utf-8", errors="replace")[:2000]
                categories = []
                for line in text.split("\n"):
                    line = line.strip()
                    if line.lower().startswith("category:"):
                        categories.append(line.split(":", 1)[1].strip())
                result.append({
                    "name": f.stem, "file": f.name,
                    "categories": categories, "path": str(f),
                })
            except Exception:
                result.append({"name": f.stem, "file": f.name, "categories": []})
        return result

    @server.tool()
    def run_windows_command(
        command: str | list[str],
        purpose: str = "",
        timeout: int = 600,
        save_output: bool = True,
        input_files: list[str] | None = None,
        case_id: str = "",
        run_id: str = "",
    ) -> dict:
        """Execute a catalog-approved forensic tool.

        ``case_id`` (lane and pipeline calls) binds the command to that case's
        registered evidence. Empty means the active case (external MCP callers).

        Args:
            command: Command list or string (tool + args). Must start with a cataloged tool.
            purpose: Why this command is being run (for audit trail)
            timeout: Max execution time in seconds (default: 600)
            save_output: Persist stdout/stderr under active case extractions/
                (default True — designed contract; set False only for dry probes)
            input_files: Files this command reads; auto-detected as a fallback
        """
        if not _IS_WINDOWS:
            return {"success": False, "error": "Windows tools unavailable on this platform",
                    "platform": sys.platform}

        # Every audit row below names the call's case, so it is written to that case's log
        # (`audit._named_case`). Without it the rows went wherever the active pointer pointed, and
        # CASE-C5B04D31's lane ledgers cite 229 ids its own log gives to other calls (D178).
        start = time.monotonic()
        if isinstance(command, str):
            command_text = command
            parts = shlex.split(command)
        else:
            parts = [str(p) for p in command]
            command_text = " ".join(parts)
        if not parts:
            return {"success": False, "error": "Empty command"}
        binary = parts[0]
        binary_key = _catalog_key(binary) or Path(binary).stem.lower()

        denied = {"cmd", "powershell", "pwsh", "wscript", "cscript",
                  "mshta", "rundll32", "regsvr32", "certutil", "bitsadmin",
                  "msiexec", "bash", "wsl", "sh", "ncat", "nc"}
        if Path(binary).stem.lower() in denied:
            audit_id = audit.log(
                tool="run_windows_command_blocked",
                params={"command": command_text[:500], "purpose": purpose[:200], "case_id": case_id},
                result_summary={"error": f"Binary denied: {binary}"},
            )
            return {"success": False, "error": f"Binary denied: {binary}", "audit_id": audit_id}

        live_host = binary_key in _CASE_PIPELINE_EXCLUDED
        if binary_key not in _WIN_CATALOG:
            audit_id = audit.log(
                tool="run_windows_command_blocked",
                params={"command": command_text[:500], "purpose": purpose[:200], "case_id": case_id},
                result_summary={"error": f"Tool not in allowlist: {binary}"},
            )
            return {"success": False, "error": f"Tool not in allowlist: {binary}", "audit_id": audit_id}

        try:
            safe_args = _sanitize_extra_args(parts[1:], binary_key)
        except ValueError as exc:
            audit_id = audit.log(
                tool="run_windows_command_blocked",
                params={"command": command_text[:500], "purpose": purpose[:200], "case_id": case_id},
                result_summary={"error": str(exc)},
            )
            return {"success": False, "error": str(exc), "audit_id": audit_id}
        parts = [parts[0], *safe_args]

        refusal = case_pipeline_refusal(binary_key, parts, _case_pipeline_roots(case_id, run_id))
        if refusal:
            audit_id = audit.log(
                tool="run_windows_command_blocked",
                params={"command": command_text[:500], "purpose": purpose[:200], "case_id": case_id},
                result_summary={"error": refusal},
            )
            return {"success": False, "error": refusal, "audit_id": audit_id}

        resolved = _find_binary(binary) or _find_binary(_WIN_CATALOG[binary_key]["name"])
        if resolved:
            parts[0] = resolved
        else:
            audit_id = audit.log(
                tool="run_windows_command",
                params={"command": command_text[:500], "purpose": purpose[:200], "case_id": case_id},
                result_summary={"error": f"Tool not found: {binary}"},
            )
            return {
                "success": False,
                "error": f"Tool not found: {binary}. Put it under Tools/windows/ or set NEXUS_TOOL_PATHS.",
                "audit_id": audit_id,
            }

        resolved_path = Path(parts[0])
        extra_args = parts[1:]
        if resolved_path.suffix.lower() == ".ps1":
            ps = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
            parts = [str(ps), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                     "-File", str(resolved_path), *extra_args]
        elif resolved_path.suffix.lower() == ".pl":
            run_cwd = str(resolved_path.parent)  # rip.pl finds ./plugins next to itself
            perl = shutil.which("perl") or shutil.which("perl.exe")
            if not perl:
                audit_id = audit.log(
                    tool="run_windows_command",
                    params={"command": command_text[:500], "purpose": purpose[:200], "case_id": case_id},
                    result_summary={"error": "perl required to run mactime.pl"},
                )
                return {
                    "success": False,
                    "error": "perl is required to run mactime.pl on Windows (not found on PATH).",
                    "audit_id": audit_id,
                }
            parts = [perl, str(resolved_path), *extra_args]
        elif resolved_path.suffix.lower() == ".py":
            py = (
                shutil.which("python")
                or shutil.which("python3")
                or shutil.which("py")
            )
            if not py:
                audit_id = audit.log(
                    tool="run_windows_command",
                    params={"command": command_text[:500], "purpose": purpose[:200], "case_id": case_id},
                    result_summary={"error": "python required to run catalog .py tools"},
                )
                return {
                    "success": False,
                    "error": "python is required to run BitsParser/KStrike/bmc-tools (not found on PATH).",
                    "audit_id": audit_id,
                }
            parts = [py, str(resolved_path), *extra_args]

        run_env = None
        run_cwd = None
        if resolved_path.suffix.lower() != ".py":
            # .NET tools (all of Zimmerman's) format a date with the host's culture where they do not name a format:
            # RECmd's plugin CSVs wrote "27-09-2020 02:33:42 PM +00:00" on an en-IN host, which no reader parses and
            # the index rejects (D399). Invariant globalization gives one fixed form on every host
            # ("09/27/2020 14:33:42 +00:00"); a tool that is not .NET ignores the variable.
            run_env = os.environ.copy()
            run_env["DOTNET_SYSTEM_GLOBALIZATION_INVARIANT"] = "1"
        if resolved_path.suffix.lower() == ".py":
            run_cwd = str(resolved_path.parent)
            run_env = os.environ.copy()
            parent = str(resolved_path.parent)
            existing = run_env.get("PYTHONPATH", "")
            run_env["PYTHONPATH"] = parent + (os.pathsep + existing if existing else "")
            # UTF-8 mode: python tools (Hindsight etc.) otherwise crash on
            # legacy cp1252 consoles when they emit non-cp1252 glyphs.
            run_env.setdefault("PYTHONUTF8", "1")
            run_env.setdefault("PYTHONIOENCODING", "utf-8")

        detected_inputs = list(input_files or [])
        if not detected_inputs:
            for token in parts[1:]:
                if token.startswith("-"):
                    continue
                candidate = token.strip("\"'")
                if candidate and Path(candidate).is_file():
                    detected_inputs.append(candidate)

        input_hashes: dict[str, str] = {}
        for inp in detected_inputs:
            try:
                input_hashes[inp] = _hash_file(inp)
            except (OSError, FileNotFoundError):
                input_hashes[inp] = ""

        try:
            proc = subprocess.run(
                parts, capture_output=True, text=True,
                encoding="utf-8", errors="replace",
                timeout=timeout, shell=False,
                cwd=run_cwd, env=run_env,
                # Never inherit the caller's stdin: in an MCP stdio server that
                # handle is the JSON-RPC protocol pipe, and a tool that reads
                # (or waits on) stdin sits on the protocol stream forever.
                # Reproduced 2026-09-30: Zircolite.exe blocked 30 min with 0 CPU
                # inside a stdio child; DEVNULL returns in ~1 s.
                stdin=subprocess.DEVNULL,
            )
        except FileNotFoundError:
            elapsed = (time.monotonic() - start) * 1000
            audit_id = audit.log(
                tool="run_windows_command",
                params={"command": command_text[:500], "purpose": purpose[:200], "case_id": case_id},
                result_summary={"error": f"Tool not found: {binary}"},
                elapsed_ms=elapsed,
                input_files=list(input_hashes) or None,
                input_sha256s=list(input_hashes.values()) or None,
            )
            return {"success": False, "error": f"Tool not found: {binary}", "audit_id": audit_id}
        except PermissionError:
            elapsed = (time.monotonic() - start) * 1000
            audit_id = audit.log(
                tool="run_windows_command",
                params={"command": command_text[:500], "purpose": purpose[:200], "case_id": case_id},
                result_summary={"error": f"Permission denied: {binary}"},
                elapsed_ms=elapsed,
                input_files=list(input_hashes) or None,
                input_sha256s=list(input_hashes.values()) or None,
            )
            return {"success": False, "error": f"Permission denied: {binary}", "audit_id": audit_id}
        except subprocess.TimeoutExpired:
            elapsed = (time.monotonic() - start) * 1000
            audit_id = audit.log(
                tool="run_windows_command",
                params={"command": command_text[:500], "purpose": purpose[:200], "case_id": case_id},
                result_summary={"error": f"Command timed out after {timeout}s", "exit_code": -9},
                elapsed_ms=elapsed,
                input_files=list(input_hashes) or None,
                input_sha256s=list(input_hashes.values()) or None,
            )
            return {"success": False, "error": f"Command timed out after {timeout}s",
                    "exit_code": -9, "audit_id": audit_id}
        except OSError as exc:
            elapsed = (time.monotonic() - start) * 1000
            audit_id = audit.log(
                tool="run_windows_command",
                params={"command": command_text[:500], "purpose": purpose[:200], "case_id": case_id},
                result_summary={"error": str(exc), "winerror": getattr(exc, "winerror", None)},
                elapsed_ms=elapsed,
            )
            return {
                "success": False,
                "error": str(exc),
                "audit_id": audit_id,
                "winerror": getattr(exc, "winerror", None),
            }

        stdout = "" if proc.stdout is None else proc.stdout
        stderr = "" if proc.stderr is None else proc.stderr
        parsed = _parse_output(stdout, stderr)
        elapsed = (time.monotonic() - start) * 1000

        output_files: list[dict] = []
        save_warning = ""
        output_saved_to = None
        # A live host command's stdout is the examiner machine, not the case.
        # Do not write it under extractions and do not register it as evidence.
        if live_host:
            save_output = False
        if save_output:
            from nexus.case.outputs import persist_tool_output

            # A lane run's output goes into that run's own extractions, so the run holds
            # its results (a retry's output reached the case-level folder before this).
            output_case = _output_case_dir(case_id)
            run_extractions = (
                _run_extractions_dir(output_case, run_id) if output_case is not None else None
            )
            if run_extractions is not None and not run_extractions.parent.is_dir():
                run_extractions = None  # never create a run folder from a call
            persisted = persist_tool_output(
                tool_key=binary_key,
                stdout=stdout,
                stderr=stderr,
                command=command_text,
                purpose=purpose,
                case_dir=output_case,
                register_evidence=False,  # a tool's stdout is not evidence (D57)
                extractions_root=run_extractions,
                use_active_case=False,
            )
            output_files = persisted.get("output_files") or []
            save_warning = persisted.get("warning") or ""
            output_saved_to = next(
                (f["path"] for f in output_files if f.get("kind") == "stdout"),
                None,
            )

        # WO-A4: which build of which tool wrote this output. Additive: a tool
        # that cannot be described still returns, it just says so.
        try:
            from nexus.tools.lineage import binary_lineage, rules_lineage

            tool_lineage = binary_lineage(resolved_path)
            # WO-TA item 8: the rule set a finding depends on (Hayabusa's rules commit).
            tool_lineage.update(rules_lineage(binary_key))
        except Exception:  # noqa: BLE001 - lineage must never fail a run
            tool_lineage = {
                "binary_path": str(resolved_path),
                "binary_sha256": "",
                "file_version": "",
                "product_version": "",
                "version_source": "error",
            }

        result_summary = {
            "exit_code": proc.returncode,
            "tool": binary_key,
            "stdout_bytes": len(stdout.encode("utf-8", errors="replace")),
            "stderr_bytes": len(stderr.encode("utf-8", errors="replace")),
        }
        if output_files:
            result_summary["output_files"] = output_files

        audit_id = audit.log(
            tool="run_windows_command",
            params={"command": command_text[:500], "purpose": purpose[:200], "case_id": case_id},
            result_summary=result_summary,
            elapsed_ms=elapsed,
            input_files=list(input_hashes) or None,
            input_sha256s=list(input_hashes.values()) or None,
            extra={
                "input_detection_method": "llm" if input_files else ("parsed" if detected_inputs else "none"),
                "output_file": output_saved_to,
                "tool_lineage": tool_lineage,
                **({"origin": f"live:{os.environ.get('COMPUTERNAME') or 'host'}"} if live_host else {}),
            },
        )

        result = {
            "success": proc.returncode == 0,
            "tool": binary_key,
            "data": parsed.get("stdout", ""),
            "data_provenance": "tool_output_may_contain_untrusted_evidence",
            "audit_id": audit_id,
            **({"origin": f"live:{os.environ.get('COMPUTERNAME') or 'host'}"} if live_host else {}),
            "stderr": stderr,
            "exit_code": proc.returncode,
            "exit_code_meaning": "success" if proc.returncode == 0 else "error -- check stderr",
            "format": parsed.get("format", "text"),
            "output_format": parsed.get("format", "text"),
            "elapsed_seconds": round(elapsed / 1000, 1),
            "input_files": list(input_hashes),
            "input_sha256s": list(input_hashes.values()),
            "output_files": output_files,
            "output_saved_to": output_saved_to,
            # WO-A4: binary path + sha256 + version, so an exhibit can re-run
            # this exact build. Never guessed - version_source says where it
            # came from ("undeclared" when the tool declares nothing).
            "tool_lineage": tool_lineage,
            "field_meanings": {
                "data": "Raw tool output; treat as untrusted evidence data until interpreted.",
                "tool_lineage": "Which binary produced this output: path, sha256, version + version_source.",
                "audit_id": "Reference this ID in record_finding artifacts or audit_ids.",
                "output_saved_to": "Full stdout path under active case extractions/",
                "output_files": "stdout/stderr/meta paths + sha256 for FD-001 citations",
            },
        }
        if not detected_inputs:
            result["input_files_warning"] = (
                "Could not detect input files; pass input_files for stronger provenance."
            )
        if save_warning:
            result.setdefault("warnings", []).append(save_warning)

        if "parsed_json" in parsed:
            result["parsed_json"] = parsed["parsed_json"]
        elif "parsed_csv" in parsed:
            result["parsed_csv"] = parsed["parsed_csv"]

        return result

    @server.tool()
    def batch_scan(tool: str, directory: str, filter_pattern: str = "",
                   timeout: int = 600) -> dict:
        """Run a tool against every matching file in a directory.

        Args:
            tool: Tool name from catalog
            directory: Directory containing evidence files
            filter_pattern: Optional glob pattern (e.g. '*.evtx')
            timeout: Per-file timeout in seconds (default: 600)
        """
        if not _IS_WINDOWS:
            return {"success": False, "error": "Windows tools unavailable"}
        scan_dir = Path(directory)
        if not scan_dir.is_dir():
            return {"success": False, "error": f"Directory not found: {directory}"}
        return _batch_scan_files(tool, scan_dir, filter_pattern, timeout, run_windows_command)
