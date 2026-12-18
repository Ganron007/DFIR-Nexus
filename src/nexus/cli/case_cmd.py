"""Case lifecycle commands — backed by the SQLite case stack."""

import os
from pathlib import Path

import typer

app = typer.Typer(help="Manage investigation cases")

_ACTIVE_CASE_FILE = Path(
    os.environ.get("NEXUS_ACTIVE_CASE_FILE", str(Path.home() / ".nexus" / "active_case"))
)


def _get_sqlite_mgr():
    from nexus.case import CaseManager
    from nexus.config import settings
    db_path = settings.cases_root / "cases.db"
    return CaseManager(db_path)


def _get_active_case_id() -> str | None:
    if _ACTIVE_CASE_FILE.exists():
        content = _ACTIVE_CASE_FILE.read_text().strip()
        if content:
            # Some writers stored an absolute path; normalize to the case ID
            # (the directory name) so ID-based consumers work consistently.
            p = Path(content)
            if p.is_absolute():
                return p.name
            return content
    return None


def _set_active_case(case_id: str) -> None:
    _ACTIVE_CASE_FILE.parent.mkdir(parents=True, exist_ok=True)
    # Always store the case ID — resolve_case_dir() handles ID -> directory,
    # and every consumer of this file expects an ID, not a path.
    _ACTIVE_CASE_FILE.write_text(case_id)


@app.command()
def init(
    name: str = typer.Argument(..., help="Case name"),
    case_id: str = typer.Option("", "--case-id", help="Custom case ID"),
):
    """Create a new investigation case."""
    mgr = _get_sqlite_mgr()
    try:
        case = mgr.create_case(name=name, description=f"Case: {name}", case_id=case_id)
    except ValueError as e:
        typer.echo(str(e), err=True)
        raise typer.Exit(1) from None
    _set_active_case(case.id)
    # CLI-created cases default to Mode 1 (LLM). Without this UI default the
    # portal's Steer Chat sees an unresolved mode and disables the composer;
    # the portal/CLI wizard can still set Modes 2/3 before processing starts.
    try:
        import yaml

        from nexus.case.locks import case_lock
        from nexus.config import settings
        from nexus.langgraph.mode_mapping import MODE_SCHEME

        case_dir = settings.cases_root / case.id
        case_yaml = case_dir / "CASE.yaml"
        if case_yaml.is_file():
            with case_lock(case_dir):
                meta = yaml.safe_load(case_yaml.read_text(encoding="utf-8")) or {}
                if isinstance(meta, dict):
                    meta["investigation_mode"] = "1"
                    meta["mode_scheme"] = MODE_SCHEME
                    case_yaml.write_text(
                        yaml.safe_dump(meta, sort_keys=False), encoding="utf-8"
                    )
    except Exception:
        pass
    typer.echo(f"Case '{name}' created (ID: {case.id})")
    typer.echo(f"Active case set to: {case.id}")


@app.command()
def seed(
    name: str = typer.Option("Demo Investigation", "--name", "-n", help="Demo case name"),
    examiner: str = typer.Option("analyst_purple", "--examiner", "-e", help="Lead examiner identity"),
    case_id: str = typer.Option("CASE-DEMO-001", "--case-id", help="Case ID for the demo case"),
):
    """Seed a fully populated demo investigation with realistic forensic artifacts."""
    from nexus.case.seed import seed_demo_case

    typer.echo(f"Seeding demo investigation '{name}'...")
    res = seed_demo_case(case_name=name, examiner=examiner, case_id=case_id)
    _set_active_case(res["case_id"])
    typer.echo(f"✓ Created case {res['case_id']}")
    typer.echo(f"  - Registered {res['evidence_count']} evidence files")
    typer.echo(f"  - Populated {res['timeline_count']} timeline extractions (EVTX, Prefetch, Zeek, Browser)")
    typer.echo(f"  - Staged {res['findings_count']} findings (DRAFT, APPROVED, REJECTED)")
    typer.echo("  - Generated official report preview at reports/REPORT.md")
    typer.echo(f"Active case set to: {res['case_id']}")


@app.command("clean")
def clean_cases(
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation"),
    keep: str = typer.Option("", "--keep", help="Comma-separated case IDs to keep"),
):
    """Delete ALL cases (folders + case DB) and reset the active-case pointer.

    Intended for post-testing cleanup so test cases never accumulate.
    Keeps the RAG index, model caches and config — only case data is removed.
    """
    from nexus.config import settings

    cases_root = settings.cases_root
    keep = {k.strip() for k in (keep or "").split(",") if k.strip()}
    case_dirs = sorted(p for p in cases_root.glob("CASE-*") if p.is_dir()) if cases_root.is_dir() else []
    db_path = cases_root / "cases.db"

    if not case_dirs and not db_path.exists():
        typer.echo("No cases to clean.")
        return

    typer.echo(f"cases_root: {cases_root}")
    typer.echo(f"  case folders: {len(case_dirs)}")
    if keep:
        typer.echo(f"  keeping: {', '.join(keep)}")
    if not yes:
        confirm = typer.confirm(f"Delete {len(case_dirs)} case folder(s) and the case DB?")
        if not confirm:
            typer.echo("Aborted.")
            raise typer.Exit(1)

    import contextlib
    import os
    import shutil
    import stat

    def _clear_readonly(target) -> None:
        """Make a case tree deletable.

        The tool lane stages evidence with ``shutil.copy2``, which carries the
        source file's ReadOnly attribute across - and the corpus' .evtx files
        are read-only. A read-only file cannot be unlinked on Windows, so
        ``rmtree`` raises; under the ``ignore_errors=True`` this used to pass,
        the failure was swallowed and the command still reported
        "Cleaned N case folder(s)". Those are exactly the orphans that kept
        reappearing after every earlier clean.
        """
        with contextlib.suppress(OSError):
            for path in Path(target).rglob("*"):
                if path.is_file():
                    with contextlib.suppress(OSError):
                        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)

    removed: list[str] = []
    failed: list[tuple[str, str]] = []
    for d in case_dirs:
        if d.name in keep:
            typer.echo(f"  kept: {d.name}")
            continue
        _clear_readonly(d)
        try:
            shutil.rmtree(d)
        except OSError as exc:
            failed.append((d.name, str(exc)))
            continue
        if d.exists():
            failed.append((d.name, "directory still present after rmtree"))
        else:
            removed.append(d.name)
    if db_path.exists() and not keep:
        with contextlib.suppress(OSError):
            db_path.unlink()
    # Reset the active-case pointer
    with contextlib.suppress(OSError):
        _ACTIVE_CASE_FILE.write_text("")
    # Best-effort: drop the ES indexes of the removed cases too, so test
    # indexes never outlive their case (see SETUP.md -> Elasticsearch).
    idx_note = _delete_case_indexes(sorted(removed))

    if failed:
        # A cleanup that cannot finish must say so and exit non-zero. Reporting
        # success here is how a store fills with orphans nobody notices.
        for name, why in failed:
            typer.echo(f"  FAILED: {name}: {why}", err=True)
        typer.echo(
            f"Cleaned {len(removed)} of {len(case_dirs) - len(keep)} case folder(s); "
            f"{len(failed)} FAILED; active case cleared; {idx_note}.",
            err=True,
        )
        raise typer.Exit(1)

    typer.echo(
        f"Cleaned {len(removed)} case folder(s); cases.db removed; "
        f"active case cleared; {idx_note}."
    )


def _delete_case_indexes(case_ids: list[str]) -> str:
    """Best-effort ES index removal for cleaned cases (never blocks cleanup)."""
    if not case_ids:
        return "no ES indexes to remove"
    try:
        from nexus.langgraph.case_index import delete_index, es_url

        if not es_url():
            return "ES indexes skipped (NEXUS_ES_URL unset)"
        deleted = 0
        for cid in case_ids:
            # Both indexes belong to the case: the document index and the
            # timeline events index (A10). Removing only the document index
            # left the events index behind on every cleaned case.
            if delete_index(cid).get("deleted"):
                deleted += 1
            try:
                from nexus.langgraph.timeline_events import delete_events_index

                delete_events_index(cid)
            except Exception:  # noqa: BLE001 — never block cleanup on events
                pass
        return f"{deleted}/{len(case_ids)} ES index(es) removed"
    except Exception as exc:  # noqa: BLE001 — cleanup must never block
        return f"ES index cleanup skipped ({type(exc).__name__})"


@app.command("delete")
def delete_case(
    case_id: str = typer.Argument(..., help="Case ID to delete"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation"),
):
    """Delete ONE case: folder (clearing read-only), DB rows and ES indexes.

    `case clean` wipes every ``CASE-*`` folder and the whole DB; it ignores
    ``INC-*``, leaves the ES indexes behind, and cannot remove read-only
    evidence copies. This removes one case, reports each part separately, and
    exits non-zero if any part did not go — so an orphan is never reported as
    cleaned (WO-R1F step 0b).
    """
    import contextlib

    from nexus.case.cleanup import delete_case_data
    from nexus.config import settings

    case_id = (case_id or "").strip()
    if not case_id:
        typer.echo("A case ID is required.", err=True)
        raise typer.Exit(2)
    if not yes and not typer.confirm(
        f"Delete {case_id}: its folder, its DB rows and its ES indexes?"
    ):
        typer.echo("Aborted.")
        raise typer.Exit(1)

    # One implementation, shared with scripts/prune_cases.py — the two had
    # drifted and that is how orphans accumulated (WO-R1F step 0b).
    res = delete_case_data(case_id, cases_root=settings.cases_root)

    if _get_active_case_id() == case_id:
        with contextlib.suppress(OSError):
            _ACTIVE_CASE_FILE.write_text("")
        res.add("active pointer", True, "cleared")

    for part, good, detail in res.parts:
        mark = "OK  " if good else "FAIL"
        typer.echo(f"  {mark} {part}: {detail}", err=not good)
    if not res.ok:
        typer.echo(f"{case_id}: NOT fully deleted — see FAIL above.", err=True)
        raise typer.Exit(1)
    typer.echo(f"{case_id}: deleted (folder, DB rows, ES indexes).")


@app.command()
def activate(case_id: str = typer.Argument(..., help="Case ID to activate")):
    """Activate an existing case."""
    mgr = _get_sqlite_mgr()
    case = mgr.get_case(case_id)
    if case is None:
        typer.echo(f"Case not found: {case_id}", err=True)
        raise typer.Exit(1)
    _set_active_case(case_id)
    typer.echo(f"Case {case_id} activated ({case.name})")


@app.command()
def close(case_id: str = typer.Argument("", help="Case ID to close (required)")):
    """Close a case."""
    if not case_id:
        typer.echo("--case is required: name the case this command acts on.", err=True)
        raise typer.Exit(1)
    mgr = _get_sqlite_mgr()
    from nexus.audit import resolve_examiner
    analyst = resolve_examiner()
    closed = mgr.close_case(case_id, closed_by=analyst)
    if closed is None:
        typer.echo(f"Case not found: {case_id}", err=True)
        raise typer.Exit(1)
    typer.echo(f"Case {case_id} closed")


@app.command()
def reopen(case_id: str = typer.Argument("", help="Case ID to reopen (required)")):
    """Reopen a sealed (completed) or closed case."""
    if not case_id:
        typer.echo("--case is required: name the case this command acts on.", err=True)
        raise typer.Exit(1)
    mgr = _get_sqlite_mgr()
    from nexus.case import CaseStatus
    updated = mgr.update_status(case_id, CaseStatus.ACTIVE)
    if updated is None:
        typer.echo(f"Case not found: {case_id}", err=True)
        raise typer.Exit(1)
    typer.echo(f"Case {case_id} reopened")


@app.command(name="list")
def list_cases():
    """List all cases."""
    mgr = _get_sqlite_mgr()
    cases = mgr.list_cases()
    if not cases:
        typer.echo("No cases found.")
        return
    for c in cases:
        ts = c.created_at.strftime("%Y-%m-%d") if c.created_at else ""
        findings = len(mgr.list_findings(c.id))
        typer.echo(f"  {c.id:20s} {c.status.value:12s} {findings:3d} findings  {ts}  {c.name}")


@app.command()
def migrate(
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview without importing"),
):
    """Migrate legacy flat-JSON cases into the SQLite case stack."""
    from nexus.case import LegacyJsonImporter
    from nexus.config import settings

    cases_root = settings.cases_root
    importer = LegacyJsonImporter()
    mgr = _get_sqlite_mgr()

    existing_ids = {c.id for c in mgr.list_cases()}
    typer.echo(f"Scanning {cases_root} for legacy cases...")

    found = 0
    for case_dir in sorted(cases_root.iterdir()):
        if not case_dir.is_dir():
            continue
        cid = case_dir.name
        # only consider directories that have findings.json or CASE.yaml and are not already imported
        has_data = (case_dir / "findings.json").exists() or (case_dir / "CASE.yaml").exists()
        if not has_data:
            continue
        found += 1
        if cid in existing_ids:
            typer.echo(f"  {cid}: already in SQLite — skipping")
            continue
        if dry_run:
            typer.echo(f"  {cid}: would import")
            continue

        imported = importer.import_case(case_dir)
        if imported:
            fc = len(mgr.list_findings(cid))
            typer.echo(f"  {cid}: imported ({fc} findings)")
        else:
            typer.echo(f"  {cid}: import failed", err=True)

    if found == 0:
        typer.echo("No legacy cases found.")
    elif dry_run:
        pending = sum(1 for c in sorted(cases_root.iterdir()) if c.is_dir() and c.name not in existing_ids)
        typer.echo(f"\n{pending} cases would be imported (remove --dry-run to execute)")
    else:
        typer.echo("\nMigration complete.")


def _case_dir(case_id: str = "") -> Path:
    from nexus.config import settings

    cid = (case_id or "").strip()
    if not cid:
        typer.echo("--case is required: name the case this command acts on.", err=True)
        raise typer.Exit(1)
    # Tolerate a legacy absolute-path pointer: use the directory name.
    p = Path(cid)
    if p.is_absolute():
        cid = p.name
    path = settings.cases_root / cid
    if not path.is_dir():
        typer.echo(f"Case directory missing: {path}", err=True)
        raise typer.Exit(1)
    return path


@app.command("index")
def index_case(
    case_id: str = typer.Argument("", help="Case ID (required)"),
):
    """N3: index this case's processed outputs into Elasticsearch (NEXUS_ES_URL)."""
    from nexus.langgraph.case_index import es_available, es_url
    from nexus.langgraph.case_index import index_case as _index
    from nexus.langgraph.query_pack import collect_query_terms, load_case_intake

    if not es_url():
        typer.echo("NEXUS_ES_URL is empty — CSV pack remains the N4 backend.", err=True)
        raise typer.Exit(2)
    if not es_available():
        typer.echo(f"Elasticsearch not reachable at {es_url()}", err=True)
        raise typer.Exit(2)
    case_dir = _case_dir(case_id)
    terms = collect_query_terms(load_case_intake(case_dir))
    meta = _index(case_dir, extra_needles=terms)
    typer.echo(f"Indexed {meta.get('docs')} docs into {meta.get('index')}")


@app.command("query")
def query_case(
    case_id: str = typer.Argument("", help="Case ID (required)"),
    needles: str = typer.Option(
        "",
        "--needles",
        help="Extra search terms (comma-separated). Searches processed output, not raw evidence.",
    ),
    persist: bool = typer.Option(
        True,
        "--persist/--no-persist",
        help="Save needles on CASE.yaml intake.query_extra and rebuild query_pack.md",
    ),
    limit: int = typer.Option(50, "--limit", help="Max hits to print"),
    backend: str = typer.Option("auto", "--backend", help="auto | csv | es"),
):
    """N4: search this case's processed outputs (CSV pack or Elasticsearch)."""
    from nexus.langgraph.query_pack import _parse_needles, run_ad_hoc_query

    case_dir = _case_dir(case_id)
    extras = _parse_needles(needles)
    result = run_ad_hoc_query(
        case_dir,
        extra_needles=extras,
        persist=persist,
        backend=backend,
        limit=limit,
    )
    typer.echo(
        f"backend={result.get('backend')} hits={result.get('count')} "
        f"terms={len(result.get('terms') or [])} persist={result.get('persisted')}"
    )
    if result.get("empty"):
        typer.echo("No rows matched. INSUFFICIENT — do not invent findings.")
        return
    for hit in result.get("hits") or []:
        loc = f"{hit.get('file')}:{hit.get('line')}"
        typer.echo(f"{hit.get('family')}\t{loc}\t{hit.get('terms')}\t{hit.get('text')}")


@app.command("detections")
def detections_case(
    case_id: str = typer.Argument("", help="Case ID (required)"),
    finding_ids: str = typer.Option(
        "",
        "--finding-ids",
        help="Comma-separated this-run finding IDs (skip leftover APPROVED rows)",
    ),
):
    """D1: draft Sigma/KQL/Suricata from APPROVED findings (file for SIEM, not N5)."""
    from nexus.detection.draft_from_findings import draft_from_approved

    case_dir = _case_dir(case_id)
    ids = [x.strip() for x in finding_ids.split(",") if x.strip()] or None
    meta = draft_from_approved(case_dir, finding_ids=ids)
    typer.echo(f"Drafted {meta.get('dir')} from {meta.get('approved')} APPROVED findings")
    if meta.get("needles"):
        typer.echo("Needles: " + ", ".join(meta["needles"]))


@app.command("intake")
def intake_case(
    case_id: str = typer.Option("", "--case", help="Case ID (required)"),
    question: str = typer.Option("", "--question"),
    window: str = typer.Option("", "--window"),
    extras: str = typer.Option("", "--extras", help="chrome_profiles,drivefs,email,usb_serial"),
    playbooks: str = typer.Option("", "--playbooks"),
    query_extra: str = typer.Option("", "--query-extra", help="Persistent N4 needles"),
    interpret_rounds: int = typer.Option(
        0, "--interpret-rounds",
        help="Mode 1 interpretation rounds (0 = default; WO-R1F item 7d)",
    ),
    set_by: str = typer.Option(
        "operator", "--set-by",
        help="Who set this intake: operator (default) or agent",
    ),
    responder_tools: str = typer.Option(
        "", "--responder-tools",
        help="The responders' own tools on this case, e.g. 'F-Response (C:\\Windows\\subject_srv.exe)'",
    ),
    acquisition_window: str = typer.Option(
        "", "--acquisition-window", help="When the responders acquired, e.g. '2023-01-25 14:00-16:00 UTC'",
    ),
):
    """Update N1 intake on CASE.yaml (does not re-parse).

    Records **who set it** (WO-R1F item 6): an intake the agent inferred is not
    the same evidence as one the examiner wrote, and the run record must say
    which. `--set-by agent` is for the agent's own inference path; the CLI
    defaults to `operator` because a human typed the command.
    """
    from nexus.langgraph.case_intake import persist_case_intake

    case_dir = _case_dir(case_id)
    ctx = {}
    if question:
        ctx["question"] = question
    if window:
        ctx["window"] = window
    if extras:
        ctx["extras"] = extras
    if playbooks:
        ctx["playbooks"] = playbooks
    if query_extra:
        from nexus.langgraph.query_pack import _parse_needles, persistable_needles

        cleaned = persistable_needles(_parse_needles(query_extra))
        if cleaned:
            ctx["query_extra"] = "\n".join(cleaned)
        elif query_extra.strip():
            typer.echo(
                "query_extra ignored: path-like / schema-label values are not "
                "needles (they match every row and pollute the scan)."
            )
    if responder_tools:
        ctx["responder_tools"] = responder_tools
    if acquisition_window:
        ctx["acquisition_window"] = acquisition_window
    if interpret_rounds:
        # WO-R1F item 7d: "allow the examiner to raise [the rounds] in intake."
        # Clamped to the loop's own range so an odd value cannot break a run.
        ctx["interpret_rounds"] = str(max(1, min(int(interpret_rounds), 5)))
    if ctx:
        ctx["set_by"] = "agent" if str(set_by).strip().lower() == "agent" else "operator"
    written = persist_case_intake(case_dir, ctx)
    typer.echo(f"Intake fields: {', '.join(written) or '(none)'}")


# ---------------------------------------------------------------------------
# Mode 1 — LLM examiner desk
# ---------------------------------------------------------------------------


@app.command("ask")
def ask_case(
    case_id: str = typer.Argument("", help="Case ID (required)"),
    question: str = typer.Option(
        "",
        "--question",
        "-q",
        help="English question (e.g. 'Was sdelete used to wipe files?')",
    ),
    persist: bool = typer.Option(
        True,
        "--persist/--no-persist",
        help="Save extracted needles on CASE.yaml intake.query_extra",
    ),
    limit: int = typer.Option(50, "--limit", help="Max hits to print"),
    backend: str = typer.Option("auto", "--backend", help="auto | csv | es"),
    no_llm: bool = typer.Option(False, "--no-llm", help="Use heuristic extraction (no LLM)"),
):
    """Mode 1 — NL to needles: translate English question into search terms, run N4 query."""
    from nexus.langgraph.query_pack import run_ad_hoc_query
    from nexus.modes.llm_desk import nl_to_needles

    case_dir = _case_dir(case_id)
    if not question:
        typer.echo("Provide --question (e.g. 'Was sdelete used to wipe files?')", err=True)
        raise typer.Exit(1)

    model = None
    if not no_llm:
        try:
            from nexus.langgraph.llm_pipeline import get_model
            model = get_model()
        except Exception:
            pass  # fall back to heuristic

    result = nl_to_needles(question, model=model)
    needles = result.get("needles", [])
    window = result.get("window", "")
    source = result.get("source", "heuristic")

    typer.echo(f"Source: {source}")
    typer.echo(f"Needles: {', '.join(needles) or '(none)'}")
    if window:
        typer.echo(f"Window: {window}")

    if not needles:
        typer.echo("No needles extracted. INSUFFICIENT — refine your question.")
        return

    # Persist needles + window to intake
    if persist:
        from nexus.langgraph.case_intake import persist_case_intake
        ctx: dict[str, str] = {
            "query_extra": "\n".join(needles) + ("\n" if needles else "")
        }
        if window:
            ctx["window"] = window
        persist_case_intake(case_dir, ctx)

    # Run N4 query
    n4_result = run_ad_hoc_query(
        case_dir,
        extra_needles=needles,
        persist=False,
        backend=backend,
        limit=limit,
    )
    typer.echo(
        f"\nbackend={n4_result.get('backend')} hits={n4_result.get('count')} "
        f"terms={len(n4_result.get('terms') or [])}"
    )
    if n4_result.get("empty"):
        typer.echo("No rows matched. INSUFFICIENT — do not invent findings.")
        return

    for i, hit in enumerate(n4_result.get("hits") or [], 1):
        loc = f"{hit.get('file')}:{hit.get('line')}"
        typer.echo(f"  [{i}] {hit.get('family')}\t{loc}\t{hit.get('terms')}\t{hit.get('text')}")
    typer.echo("\nTo promote hits to DRAFT: nexus case select --hits 1,3,5 --title '...'")


@app.command("select")
def select_case(
    case_id: str = typer.Argument("", help="Case ID (required)"),
    hits: str = typer.Option(
        "",
        "--hits",
        help="Comma-separated hit indices from the last query (1,3,5)",
    ),
    title: str = typer.Option(
        "",
        "--title",
        help="Finding title (e.g. 'sdelete file wipe on WS01')",
    ),
    interpretation: str = typer.Option(
        "",
        "--interpretation",
        help="Optional interpretation hint for the scribe",
    ),
    scribe: bool = typer.Option(
        True,
        "--scribe/--no-scribe",
        help="Run LLM scribe to format the DRAFT (use --no-scribe for raw skeleton)",
    ),
):
    """Mode 1 — examiner selects hits and promotes them to a DRAFT finding."""
    from nexus.modes.llm_desk import promote_hits_to_draft, save_draft_finding, scribe_finding

    case_dir = _case_dir(case_id)
    if not hits:
        typer.echo("Provide --hits (comma-separated indices from the last query)", err=True)
        raise typer.Exit(1)
    if not title:
        typer.echo("Provide --title (e.g. 'sdelete file wipe on WS01')", err=True)
        raise typer.Exit(1)

    # Load the last query results from the query pack
    from nexus.langgraph.query_pack import (
        collect_playbook_query_terms,
        collect_query_terms,
        load_case_intake,
        n4_hits,
        parse_intake_window,
    )
    intake = load_case_intake(case_dir)
    terms = collect_query_terms(intake)
    window = parse_intake_window(intake)
    # priority_terms must match the ask/query flow so hit indices are stable
    all_hits, _ = n4_hits(
        case_dir, terms, window, priority_terms=collect_playbook_query_terms(intake)
    )

    if not all_hits:
        typer.echo("No hits available. Run 'nexus case ask' first.", err=True)
        raise typer.Exit(1)

    # Parse hit indices (1-based from the ask output)
    indices = []
    for part in hits.replace(";", ",").split(","):
        part = part.strip()
        if part.isdigit():
            idx = int(part)
            if 1 <= idx <= len(all_hits):
                indices.append(idx - 1)
            else:
                typer.echo(f"Hit index {idx} out of range (1-{len(all_hits)})", err=True)
                raise typer.Exit(1)

    if not indices:
        typer.echo("No valid hit indices provided.", err=True)
        raise typer.Exit(1)

    selected = [all_hits[i] for i in indices]
    typer.echo(f"Selected {len(selected)} hit(s):")
    for i, h in enumerate(indices, 1):
        loc = f"{all_hits[h].get('file')}:{all_hits[h].get('line')}"
        typer.echo(f"  [{i+1 if i > 1 else i}] {all_hits[h].get('family')}\t{loc}\t{all_hits[h].get('text', '')[:80]}")

    # Promote to DRAFT skeleton
    from nexus.audit import resolve_examiner
    examiner = resolve_examiner()
    draft = promote_hits_to_draft(
        case_dir,
        hits=selected,
        title=title,
        examiner=examiner,
        interpretation_hint=interpretation,
    )

    # Run scribe if requested
    if scribe:
        model = None
        try:
            from nexus.langgraph.llm_pipeline import get_model
            model = get_model()
        except Exception:
            pass

        rag_context = ""
        if model:
            try:
                # RAG search for methodology on the hit families
                families = sorted({h.get("family", "") for h in selected if h.get("family")})
                rag_context = f"Artifact families: {', '.join(families)}"
            except Exception:
                pass

        draft = scribe_finding(draft, hits=selected, rag_context=rag_context, model=model)
        typer.echo(f"\nScribe: {draft.get('scribe_source', 'none')}")
        typer.echo(f"  Observation: {draft.get('observation', '')[:200]}")
        typer.echo(f"  Confidence: {draft.get('confidence', '?')}")
    else:
        typer.echo("\nDRAFT skeleton (no scribe):")
        typer.echo(f"  Evidence rows: {len(draft.get('evidence', []))}")
        typer.echo(f"  Audit IDs: {draft.get('audit_ids', [])}")

    # Save the DRAFT
    result = save_draft_finding(case_dir, draft)
    if result.get("status") == "STAGED":
        fid = result.get("finding_id", "?")
        typer.echo(f"\nDRAFT staged: {fid}")
        typer.echo("  Review: nexus case findings")
        typer.echo(f"  Approve: nexus approve --examiner {examiner} {fid}")
    elif result.get("status") == "VALIDATION_FAILED":
        typer.echo(f"\nValidation failed: {result.get('errors', [])}", err=True)
    else:
        typer.echo(f"\nResult: {result}", err=True)


@app.command("findings")
def findings_case(
    case_id: str = typer.Argument("", help="Case ID (required)"),
    status: str = typer.Option("", "--status", help="Filter by status: DRAFT|APPROVED|REJECTED"),
):
    """List findings for a case."""
    import json

    case_dir = _case_dir(case_id)
    fpath = case_dir / "findings.json"
    if not fpath.is_file():
        typer.echo("No findings yet.")
        return
    findings = json.loads(fpath.read_text())
    if status:
        findings = [f for f in findings if (f.get("status") or "DRAFT") == status.upper()]
    if not findings:
        typer.echo(f"No findings{' with status ' + status if status else ''}.")
        return
    for f in findings:
        fid = f.get("id") or f.get("finding_id", "?")
        st = f.get("status", "?")
        conf = f.get("confidence", "?")
        title = f.get("title", "?")[:60]
        sel = " [examiner-selected]" if f.get("examiner_selected") else ""
        typer.echo(f"  {fid:25s} {st:10s} {conf:10s} {title}{sel}")
