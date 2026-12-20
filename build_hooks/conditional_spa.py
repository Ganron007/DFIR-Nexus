"""Bundle the Examiner Portal only after a source checkout has built it.

A fresh git clone intentionally ignores ``frontend/dist``. Hatchling's static
``force-include`` makes metadata generation fail before the frontend job in CI
(or before a contributor can run npm), so the inclusion is decided at build
time instead. Release wheels built after ``npm run build`` still contain
``nexus/dashboard/spa_dist`` exactly as before.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class ConditionalSpaHook(BuildHookInterface):
    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        if self.target_name != "wheel":
            return
        index = Path(self.root) / "frontend" / "dist" / "index.html"
        if index.is_file():
            build_data.setdefault("force_include", {})["frontend/dist"] = "nexus/dashboard/spa_dist"
