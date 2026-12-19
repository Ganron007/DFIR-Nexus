"""CLI wrapper for ``nexus.rag.delta.generate_local_sources``.

Wheel-only installs should use ``nexus data build-rag-delta`` directly.
This script stays as a thin compatibility entrypoint for source checkouts.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from nexus.rag.delta import (  # noqa: E402,F401
    BUILDERS,
    MAX_TEXT,
    MODEL_EXPECTED,
    build_atlas,
    build_attack_detections,
    build_itm,
    build_mbc_capa,
    default_local_sources_dir,
    generate_local_sources,
)

DEFAULT_OUT = default_local_sources_dir()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--only", default="", help="comma list of builders")
    args = parser.parse_args()

    only = {s.strip() for s in args.only.split(",") if s.strip()} or None
    result = generate_local_sources(args.out, only=only)
    out_dir = Path(result["out_dir"])
    for name, info in result["sources"].items():
        print(f"{name:18} {info['count']:6} docs -> {out_dir / info['file']}")
    print(f"total: {result['total']} docs | manifest: {result['manifest_path']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
