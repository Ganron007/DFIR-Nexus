"""nexus data — download RAG / triage / fixtures without MCP."""

from __future__ import annotations

from pathlib import Path

import typer

app = typer.Typer(help="Download RAG index, triage baselines, or fixtures")


@app.command("download-rag")
def download_rag(
    tag: str = typer.Option("latest", "--tag"),
    force: bool = typer.Option(
        False,
        "--force",
        help="Replace an installed index (the local delta is rebuilt after the swap)",
    ),
    skip_delta: bool = typer.Option(
        False,
        "--skip-delta",
        help="Skip building the local framework delta collection (ir_knowledge_extra)",
    ),
) -> None:
    """Download the RAG index into <data_root>/rag and build the local framework delta."""
    from nexus.config import settings

    dest = Path(settings.data_root) / "rag" / "chroma"
    if dest.is_dir() and any(dest.iterdir()) and not force:
        typer.echo(f"already present: {dest}")
        return
    from mcp.server.fastmcp import FastMCP

    from nexus.audit import AuditWriter
    from nexus.tools.rag import _HAS_RAG, register_tools

    server = FastMCP("tmp")
    register_tools(server, AuditWriter("nexus"))
    from nexus.app import in_process_tool

    result = in_process_tool(server, "forensic_rag_download")(tag=tag, force=force)
    typer.echo(result)
    if isinstance(result, dict) and result.get("status") == "failed":
        raise typer.Exit(1)

    if not skip_delta and _HAS_RAG and isinstance(result, dict) and result.get("status") == "success":
        delta_count = int((result.get("delta") or {}).get("count") or 0)
        if delta_count == 0:
            from nexus.rag.delta import build_rag_delta

            try:
                delta_result = build_rag_delta(Path(settings.data_root) / "rag")
                typer.echo({"delta_build": delta_result})
            except Exception as exc:  # noqa: BLE001 — keep downloaded upstream bundle
                typer.echo(
                    f"warning: upstream RAG installed, but local delta build failed: {exc}\n"
                    "Retry with: nexus data build-rag-delta",
                    err=True,
                )


@app.command("build-rag-delta")
def build_rag_delta_cmd(
    only: str = typer.Option(
        "",
        "--only",
        help="Comma-separated builders: itm,attack_detections,atlas,mbc_capa (default: all)",
    ),
    no_embed: bool = typer.Option(
        False,
        "--no-embed",
        help="Only generate JSONL sources and _manifest.json without embedding into ChromaDB",
    ),
    prune: bool = typer.Option(
        True,
        "--prune/--no-prune",
        help="Remove stale delta docs no longer present in the compiled registries",
    ),
    allow_model_mismatch: bool = typer.Option(
        False,
        "--allow-model-mismatch",
        help="Bypass the embedding-model compatibility check",
    ),
) -> None:
    """Build or refresh the local framework delta (ITM, ATT&CK detections, ATLAS, MBC)."""
    from nexus.config import settings
    from nexus.rag.delta import build_rag_delta
    from nexus.tools.rag import _HAS_RAG

    if not no_embed and not _HAS_RAG:
        typer.echo(
            "RAG dependencies not installed. Install the [rag] extra or pass --no-embed.",
            err=True,
        )
        raise typer.Exit(1)

    selected = {s.strip() for s in only.split(",") if s.strip()} or None
    try:
        result = build_rag_delta(
            Path(settings.data_root) / "rag",
            only=selected,
            embed=not no_embed,
            prune=prune,
            allow_model_mismatch=allow_model_mismatch,
        )
    except ValueError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from None
    typer.echo(result)
    if result.get("status") not in ("ok",):
        raise typer.Exit(1)


@app.command("download-triage")
def download_triage() -> None:
    """Download triage baselines into <data_root>/triage (no-op if present)."""
    from nexus.config import settings

    dest = Path(settings.data_root) / "triage"
    if dest.is_dir() and any(dest.iterdir()):
        typer.echo(f"already present: {dest}")
        return
    from nexus.triage.download import download_databases

    ok = download_databases(dest)
    typer.echo({"ok": ok, "dest": str(dest)})
    if not ok:
        raise typer.Exit(1)


@app.command("download-fixtures")
def download_fixtures() -> None:
    """Point at the in-repo Evidence-files / fixtures tree (no network)."""
    repo = Path(__file__).resolve().parents[3]
    ev = repo / "Evidence-files"
    fx = repo / "fixtures"
    typer.echo(f"Evidence-files: {'present' if ev.is_dir() else 'missing'}  {ev}")
    typer.echo(f"fixtures/: {'present' if fx.is_dir() else 'missing (Phase D still open)'}  {fx}")
