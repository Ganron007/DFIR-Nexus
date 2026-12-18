"""Mode 3 verifier matching: a verdict judges its subject AND its claim_kind.

Live baseline GH-003 had 32 board claims reduced to 5 verdicts because one
verdict on ``registry=<Run key>`` marked every claim about that key verified,
including presence, absence and time_order claims.
"""
from __future__ import annotations

from nexus.modes import multi_agent as mode3


def _claim_entry(claims: list[dict]) -> dict:
    return {
        "agent_id": "evidence:test:1",
        "role": "evidence",
        "family": "hayabusa",
        "superstep": 1,
        "finish_reason": "answer_terminal",
        "evidence_attempted": True,
        "evidence_read": True,
        "claims": claims,
    }


def _claim(kind: str, value: str) -> dict:
    return {
        "entity_type": "registry",
        "entity_value": "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\",
        "claim_kind": kind,
        "polarity": "affirm" if kind != "absence" else "deny",
        "value": value,
        "subject": {
            "type": "registry",
            "value": "hklm\\software\\microsoft\\windows\\currentversion\\run\\",
            "category": "registry_event",
        },
        "audit_ids": ["a-1"],
        "confidence": "MEDIUM",
        "confidence_justification": "observed in the cited rows",
    }


def _verdict(claim_kind: str, cls: str = "refuted") -> dict:
    return {
        "agent_id": "verifier:board:2",
        "role": "verifier",
        "family": "",
        "superstep": 2,
        "finish_reason": "answer_terminal",
        "evidence_attempted": True,
        "evidence_read": True,
        "verdicts": [{
            "subject": "registry=HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\",
            "claim_kind": claim_kind,
            "class": cls,
            "basis": "counter-evidence in the cited rows",
            "audit_ids": ["a-2"],
        }],
    }


def test_refuted_absence_verdict_does_not_verify_a_presence_claim_on_same_entity():
    entry = _claim_entry([
        _claim("presence", "A Run value launches taskhost.exe"),
        _claim("absence", "No event logons exist"),
    ])
    verdict = _verdict("absence", "refuted")
    pending = mode3._unverified_claims([entry, verdict])
    assert len(pending) == 1
    assert pending[0]["claim_kind"] == "presence"


def test_presence_verdict_leaves_absence_claim_unverified():
    entry = _claim_entry([
        _claim("presence", "A Run value launches taskhost.exe"),
        _claim("absence", "No event logons exist"),
    ])
    verdict = _verdict("presence", "confirmed")
    pending = mode3._unverified_claims([entry, verdict])
    assert len(pending) == 1
    assert pending[0]["claim_kind"] == "absence"


def test_settled_candidates_does_not_drop_presence_claim_for_refuted_absence():
    entry = _claim_entry([
        _claim("presence", "A Run value launches taskhost.exe"),
        _claim("absence", "No event logons exist"),
    ])
    verdict = _verdict("absence", "refuted")
    candidates, _ = mode3.settled_candidates([entry, verdict], [], case_dir=None)
    assert len(candidates) == 1
    assert candidates[0]["claim_kind"] == "presence"


def test_verifier_spawn_carries_claim_kind_and_each_claim_value():
    claims = [
        _claim("presence", "A Run value launches taskhost.exe"),
        _claim("absence", "No event logons exist"),
    ]
    spawn = mode3._verifier_spawn(claims, question="Compromise suspected.", superstep=2)
    assert spawn is not None
    assert [t["claim_kind"] for t in spawn["verification_targets"]] == ["presence", "absence"]
    assert "[presence]" in spawn["question"]
    assert "[absence]" in spawn["question"]
    assert "No event logons exist" in spawn["question"]


def test_verifier_spawn_collapses_duplicate_subject_and_kind_targets():
    claims = [
        _claim("presence", "A Run value launches taskhost.exe"),
        _claim("presence", "A second Run value launches other.exe"),
    ]
    spawn = mode3._verifier_spawn(claims, question="Compromise suspected.", superstep=2)
    assert spawn is not None
    assert len(spawn["verification_targets"]) == 1
    assert spawn["verification_targets"][0]["claim_kind"] == "presence"
