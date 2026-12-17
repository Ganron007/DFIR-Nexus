"""Stage SIFT-produced outputs into a case (Option B - ingest-only).

The examiner runs SIFT tools themselves (plaso, vol3, TSK, bulk_extractor)
and hands us the outputs; this stages them under
``<case>/sift/extractions/<family>/`` - an index root - where the existing
field mappings (``es_mappings/<family>.yaml``) type the rows. Name the family
after the tool (``plaso``, ``vol``, ``fls``, ``bulk_extractor``) so the right
mapping applies.
"""

from __future__ import annotations

import re
import shutil
import zipfile
from pathlib import Path

_SAFE_SEGMENT = re.compile(r"^[A-Za-z0-9._-]+$")


def _safe_segment(name: str) -> str:
    """Return one safe directory segment (``[A-Za-z0-9._-]+``, no traversal)."""
    value = str(name or "").strip()
    if (
        not value
        or value in (".", "..")
        or ".." in value
        or "/" in value
        or "\\" in value
        or ":" in value
        or not _SAFE_SEGMENT.fullmatch(value)
    ):
        raise ValueError(f"invalid family/output name: {name!r}")
    return value


def _extract_zip_safely(zf: zipfile.ZipFile, dest: Path) -> None:
    """Extract archive members after validating every entry (no partial writes)."""
    root = dest.resolve()
    members: list[tuple[zipfile.ZipInfo, Path]] = []
    for info in zf.infolist():
        if info.is_dir():
            continue
        if (info.external_attr >> 16) & 0o170000 == 0o120000:
            raise ValueError(f"symlink entry rejected in archive: {info.filename}")
        rel = Path(info.filename)
        if (
            rel.is_absolute()
            or rel.drive
            or re.match(r"^[A-Za-z]:", info.filename)
            or info.filename.startswith(("/", "\\"))
            or ".." in rel.parts
        ):
            raise ValueError(f"unsafe path in archive: {info.filename}")
        member_dest = (root / rel).resolve()
        if not member_dest.is_relative_to(root):
            raise ValueError(f"archive entry escapes destination: {info.filename}")
        members.append((info, member_dest))
    for info, member_dest in members:
        member_dest.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(info) as src, open(member_dest, "wb") as out:
            shutil.copyfileobj(src, out)


def stage_sift_outputs(
    case_dir: Path,
    paths: list[Path],
    *,
    family: str = "",
) -> list[Path]:
    """Copy directories / extract zips / copy files into ``sift/extractions``.

    Returns the staged destination directories, newest last. Existing content
    is merged, never deleted - staging is additive.
    """
    dest_root = (Path(case_dir) / "sift" / "extractions").resolve()
    staged: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"SIFT output not found: {p}")
        name = _safe_segment(family or p.stem or "sift")
        dest = (dest_root / name).resolve()
        if not dest.is_relative_to(dest_root):
            raise ValueError(f"family destination escapes staging root: {name!r}")
        if p.is_dir():
            dest.mkdir(parents=True, exist_ok=True)
            shutil.copytree(p, dest, dirs_exist_ok=True)
        elif p.suffix.lower() == ".zip":
            with zipfile.ZipFile(p) as zf:
                _extract_zip_safely(zf, dest)
        else:
            dest.mkdir(parents=True, exist_ok=True)
            target = (dest / p.name).resolve()
            if not target.is_relative_to(dest):
                raise ValueError(f"output file escapes destination: {p.name!r}")
            shutil.copy2(p, target)
        staged.append(dest)
    return staged
