"""Small, independently testable acceptance predicates for knowledge audits."""
from __future__ import annotations

from typing import Any


def procedure_step_ok(step: dict[str, Any]) -> bool:
    """A procedure step carries method, not an executable ES query.

    The compiled schema retired ``es_dropped``. The equivalent live invariant
    is structural: no authored ``search``, no compiled ``es``/``es_source``,
    and an explicit reason. Missing any part fails acceptance.
    """
    return bool(
        isinstance(step, dict)
        and step.get("kind") == "procedure"
        and "search" not in step
        and "es" not in step
        and "es_source" not in step
        and bool(step.get("procedure_reason"))
    )
