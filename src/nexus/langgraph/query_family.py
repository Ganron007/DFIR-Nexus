"""Positive-clause family detection for stored and live Elasticsearch queries.

A family name is evidence scope only when a row must match it.  In particular,
``must_not`` and optional ``should`` clauses do not identify the family a read
examined, and ``event.code`` is an event predicate, not a family.  Keeping this
rule shared prevents the context loop and the coverage ledger from disagreeing
about what a query actually read.
"""
from __future__ import annotations

from typing import Any

FAMILY_FIELDS = frozenset({
    "family",
    "family.keyword",
    "event.dataset",
    "event.dataset.keyword",
})
_VALUE_CLAUSES = frozenset({"term", "terms", "match", "match_phrase"})
_BOOL_KEYS = frozenset({"must", "filter", "must_not", "should", "minimum_should_match"})


def _values(spec: Any) -> list[str]:
    if isinstance(spec, dict):
        spec = spec.get("value", spec.get("query"))
    raw = spec if isinstance(spec, (list, tuple)) else [spec]
    out: list[str] = []
    for value in raw:
        if isinstance(value, bool) or value is None:
            continue
        text = str(value).strip()
        if text:
            out.append(text.lower())
    return out


def _analyze(query: Any) -> tuple[str, bool]:
    """Return ``(single_positive_family, only_family_predicates)``.

    The boolean is conservative: any non-family predicate, negation, optional
    disjunction, malformed clause, or ambiguous family disjunction makes it
    false.  A false value can never justify suppressing a later evidence read.
    """
    families: set[str] = set()
    only_family = True
    ambiguous = False

    def walk(node: Any, depth: int = 0) -> None:
        nonlocal only_family, ambiguous
        if depth > 12:
            only_family = False
            return
        if isinstance(node, list):
            for item in node:
                walk(item, depth + 1)
            return
        if not isinstance(node, dict) or len(node) != 1:
            only_family = False
            return
        kind, body = next(iter(node.items()))
        if kind == "match_all":
            return
        if kind == "bool" and isinstance(body, dict):
            has_required = bool(body.get("must") or body.get("filter"))
            for key in ("must", "filter"):
                if key in body:
                    walk(body[key], depth + 1)
            # A negation always narrows the result. A should clause is either a
            # required disjunction (no must/filter) or an optional scoring
            # clause; neither is proof that the whole family was read.
            if body.get("must_not") or body.get("should"):
                only_family = False
            if not has_required and body.get("should"):
                ambiguous = True
            if any(key not in _BOOL_KEYS for key in body):
                only_family = False
            return
        if kind in FAMILY_FIELDS and isinstance(body, (str, int)) and not isinstance(body, bool):
            # Already-extracted filter form used by stored ledger records.
            values = _values(body)
            if len(values) == 1:
                families.update(values)
            else:
                ambiguous = True
            return
        if kind in _VALUE_CLAUSES and isinstance(body, dict) and len(body) == 1:
            field, spec = next(iter(body.items()))
            if field in FAMILY_FIELDS:
                values = _values(spec)
                if len(values) == 1:
                    families.update(values)
                else:
                    ambiguous = True
                return
        only_family = False

    walk(query)
    family = next(iter(families)) if len(families) == 1 and not ambiguous else ""
    return family, only_family and not ambiguous


def query_family(query: Any) -> str:
    """The one family every matching row must belong to, or ``""``."""
    return _analyze(query)[0]


def is_broad_family_query(query: Any, family: str) -> bool:
    """Whether ``query`` reads all rows of ``family`` and nothing else."""
    found, only_family = _analyze(query)
    return bool(family) and found == str(family).strip().lower() and only_family
