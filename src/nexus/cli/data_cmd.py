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
) -> None:
    """Download the RAG index into <data_root>/rag (no-op if present; --force replaces)."""
    from nexus.config import settings

    dest = Path(settings.data_root) / "rag" / "chroma"
    if dest.is_dir() and any(dest.iterdir()) and not force:
        typer.echo(f"already present: {dest}")
        return
    from mcp.server.fastmcp import FastMCP

    from nexus.audit import AuditWriter
    from nexus.tools.rag import register_tools

    server = FastMCP("tmp")
    register_tools(server, AuditWriter("nexus"))
    from nexus.app import in_process_tool

    result = in_process_tool(server, "forensic_rag_download")(tag=tag, force=force)
    typer.echo(result)
    if isinstance(result, dict) and result.get("status") == "failed":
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
