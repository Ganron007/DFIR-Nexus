"""M1 Step 3 regressions: Mode 3 supervisor budget math and overflow retry (D380)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from nexus.langgraph import prompt_budget as pb
from nexus.modes.multi_agent import _fan_board_budget, _supervisor_with_model

REFUSED = (
    "Error code: 400 - {'error': {'message': \"The input ({tokens} tokens) is longer "
    "than the model's context length (524288 tokens).\"}}"
)


@pytest.fixture(autouse=True)
def _fresh_measurements():
    pb.reset_token_measurements()
    yield
    pb.reset_token_measurements()


class _OverflowModel:
    """Refuses the first N prompts with a provider token-count message, then answers."""

    def __init__(self, refusals: int = 1) -> None:
        self.refusals = refusals
        self.prompts: list[list[dict[str, str]]] = []

    def invoke(self, messages):
        self.prompts.append(messages)
        if len(self.prompts) <= self.refusals:
            chars = sum(len(str(m.get("content") or "")) for m in messages)
            tokens = max(1000, chars // 2)
            raise RuntimeError(REFUSED.replace("{tokens}", str(tokens)))

        class _R:
            content = json.dumps(
                {"spawns": [{"role": "evidence", "family": "vol", "why": "test"}]}
            )

        return _R()


def _case(tmp_path: Path) -> Path:
    case = tmp_path / "CASE-M3-BUDGET"
    (case / "analysis").mkdir(parents=True)
    (case / "audit").mkdir()
    (case / "CASE.yaml").write_text("name: budget\nstatus: active\n", encoding="utf-8")
    return case


def _user_content(messages: list[dict[str, str]]) -> str:
    return messages[-1]["content"]


def test_supervisor_overflow_retry_repacks_with_measured_ratio_and_succeeds(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("NEXUS_LLM_CONTEXT_WINDOW", "1000000")
    case = _case(tmp_path)
    huge_board = "board-line\n" * 400_000
    model = _OverflowModel(refusals=1)
    spawns = _supervisor_with_model(
        model,
        case_dir=case,
        question="Compromise suspected.",
        families=[("vol", 12)],
        board_digest=huge_board,
        steering="",
        max_agents=2,
    )
    assert len(model.prompts) == 2, "attempt 1 refuses, attempt 2 is the one re-pack retry"
    assert [s["family"] for s in spawns] == ["vol"], "attempt 2 must succeed, not silently fall back"
    assert pb.chars_per_token() < 4.0, "the refusal's own token count must calibrate packing"

    first = _user_content(model.prompts[0])
    second = _user_content(model.prompts[1])
    first_board = first.split("Board so far:\n", 1)[1]
    second_board = second.split("Board so far:\n", 1)[1]
    assert len(second_board) < len(first_board), "re-pack must shrink the board digest"
    # Fixed sections are subtracted before slicing: the whole prompt stays within
    # the budget that was in force at attempt 1 (window x fill x the 4 chars/token start).
    initial_limit = int(pb.case_window(case) * 0.7 * 4)
    assert len(_user_content(model.prompts[0])) + len(model.prompts[0][0]["content"]) <= initial_limit
    # Re-pack after the refusal uses the measured ratio (roughly half the chars).
    assert len(_user_content(model.prompts[1])) < len(_user_content(model.prompts[0])) * 0.75


def test_supervisor_second_refusal_falls_back_after_one_retry(tmp_path: Path):
    case = _case(tmp_path)
    model = _OverflowModel(refusals=2)
    spawns = _supervisor_with_model(
        model,
        case_dir=case,
        question="Compromise suspected.",
        families=[("vol", 12)],
        board_digest="board\n" * 100_000,
        steering="",
        max_agents=2,
    )
    assert spawns == []
    assert len(model.prompts) == 2


def test_supervisor_non_overflow_error_falls_back_without_retry(tmp_path: Path):
    case = _case(tmp_path)

    class _Boom:
        def __init__(self) -> None:
            self.calls = 0

        def invoke(self, _messages):
            self.calls += 1
            raise RuntimeError("connection reset by peer")

    model = _Boom()
    spawns = _supervisor_with_model(
        model,
        case_dir=case,
        question="q",
        families=[("vol", 1)],
        board_digest="board",
        steering="",
        max_agents=1,
    )
    assert spawns == []
    assert model.calls == 1


def test_fan_board_budget_caps_digest_at_45_percent_with_steering_headroom():
    assert _fan_board_budget(10_000) == 4_500
    assert _fan_board_budget(10_000, "steer") == 4_500 - len("steer")
    assert _fan_board_budget(100, "x" * 500) == 0
