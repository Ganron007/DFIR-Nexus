"""Benign-control gate: routine/benign conclusions must not stage as DRAFT findings."""
from __future__ import annotations

import asyncio
import json

import yaml


def test_gh009_like_benign_info_candidate_is_rejected():
    from nexus.analysis.integrity import benign_claim_reason

    candidate = {
        "title": "MSI Install burst on DESKTOP-A8CALR3 matches a named-software installation session",
        "observation": "37 Hayabusa MSI Install detections naming Google Chrome, PuTTY, Zoom; all rows info level.",
        "interpretation": "This is a continuous software-installation session of known vendor products; no returned row identifies a malicious package.",
        "severity": "INFO",
        "confidence": "MEDIUM",
    }
    assert "benign" in benign_claim_reason(candidate)


def test_gh009_mode2_low_benign_msi_candidate_is_rejected():
    from nexus.analysis.integrity import benign_claim_reason

    candidate = {
        "title": "Burst of 37 MSI installs on one host by one local user",
        "observation": "37 MsiInstaller 11707 records cover ordinary products "
                       "(Chrome, Python, PuTTY, Zoom, Evernote, Dropbox, Office).",
        "interpretation": "Bulk software provisioning of a single workstation; the hayabusa "
                          "'MSI Install' info detections are the Application-channel mirror of "
                          "these same installs and carry no attack technique.",
        "benign_alternative": "A user setting up a new machine installs many products in one sitting.",
        "refutation": "All 37 installs are named, vendor-signed products; no C2 is present.",
        "severity": "LOW",
    }
    assert "benign" in benign_claim_reason(candidate)


def test_t09_negative_and_benign_caveat_candidates_are_rejected():
    from nexus.analysis.integrity import benign_claim_reason

    recycle = {
        "title": "Recycle Bin $I metadata records deleted files; $R content is not present",
        "observation": "19 rbcmd $I rows name original paths and deletion times. The $R content query returned 0 rows.",
        "interpretation": "Files were deleted and $I metadata survives, but recoverable $R content is not "
                          "established in this evidence. Most named items look like installer or user cleanup, "
                          "so these rows alone do not prove evidence-removal intent.",
        "severity": "MEDIUM",
    }
    custom = {
        "title": "Custom destination jump lists record SDelete documentation and SharePoint/OneDrive document access",
        "observation": "jlecmd CustomDestinations rows show Chrome with the SDelete docs URL and Office documents.",
        "interpretation": "These are application-maintained recent items consistent with interactive browsing "
                          "and document access. They corroborate SDelete-related user activity but do not show "
                          "attacker tradecraft.",
        "severity": "INFO",
    }
    assert benign_claim_reason(recycle)
    assert benign_claim_reason(custom)
    recycle_with_attack_id = {**recycle, "attack_ids": ["T1070.004"]}
    assert benign_claim_reason(recycle_with_attack_id)


def test_true_positive_saying_rather_than_benign_is_kept():
    from nexus.analysis.integrity import benign_claim_reason

    candidate = {
        "title": "Hidden Run-key persistence under HKLM CurrentVersion Run",
        "observation": "Sysmon EID 13 SetValue wrote Run key to taskhost.exe under c:\\windows\\tasks.",
        "interpretation": "The Run key is an autostart location, and a hidden Run value is consistent with "
                          "persistence rather than a benign configuration change.",
        "severity": "HIGH",
        "attack_ids": ["T1547.001"],
    }
    assert benign_claim_reason(candidate) == ""


def test_fixed_gh009_msi_target_candidates_are_seen_as_ambiguous_non_findings():
    from nexus.analysis.integrity import benign_claim_reason

    target = {
        "title": "Bulk MSI installation burst on DESKTOP-A8CALR3: 37 successful installs in 28 minutes, including three generic target.msi staged in Temp",
        "observation": "37 11707 install-success events for Chrome, Temurin, Python, PuTTY, Zoom, LibreOffice and Office C2R under one user SID.",
        "interpretation": "A scripted provisioning/package-manager session executed many MSIs back-to-back; target.msi names indicate a wrapper/bootstrapper.",
        "benign_alternative": "This is the expected fingerprint of a new-workstation image/setup bootstrap: ordinary developer/consumer software, normal success records.",
        "refutation": "Would be refuted as suspicious if the staged MSIs are vendor-signed installers.",
        "severity": "LOW",
        "attack_ids": ["T1218.007", "T1204.002"],
    }
    target_explicit = {
        "title": "target.msi executed seven times from seven distinct user-Temp paths",
        "observation": "Seven 1040/1042 session pairs name target.msi from Temp; WER target.tmp crash.",
        "interpretation": "Could be a dropper loop or installer loop. The benign alternative is strong: "
                          "the sessions interleave with legitimate installers and a Python bundle. "
                          "Nothing in the MSI-only telemetry distinguishes the two; neither reading can be excluded.",
        "confidence": "LOW", "severity": "LOW", "attack_ids": ["T1218.007"],
    }
    wer = {
        "title": "Generically named temporary executable 'target.tmp' faulted during the MSI burst window",
        "observation": "WER 1001 RADAR_PRE_LEAK_WOW64 reports a faulting image target.tmp inside the MSI install window.",
        "interpretation": "Consistent with an installer/bootstrap payload rather than a vendor-named binary; if attacker-supplied it would be an execution artifact.",
        "benign_alternative": "Windows Installer/Burn bootstrappers frequently unpack a random-named temp executable and it commonly crashes.",
        "refutation": "Would be refuted as malicious if it is a signed installer component.",
        "severity": "LOW",
    }
    assert benign_claim_reason(target)
    assert benign_claim_reason(target_explicit)
    assert benign_claim_reason(wer)


def test_positive_attack_finding_mentioning_benign_alternative_is_kept():
    from nexus.analysis.integrity import benign_claim_reason

    candidate = {
        "title": "Hidden Run-key persistence under HKLM CurrentVersion Run",
        "observation": "Sysmon EID 13 wrote taskhost.exe from C:\\Users\\Public\\tools\\evasion\\a.exe",
        "interpretation": "Benign alternative weighed: legitimate admin task; refutation: path is user-writable and hidden.",
        "severity": "HIGH",
        "attack_ids": ["T1547.001"],
    }
    assert benign_claim_reason(candidate) == ""


def test_deny_polarity_and_non_finding_kinds_are_rejected():
    from nexus.analysis.integrity import benign_claim_reason

    assert benign_claim_reason({"polarity": "deny", "claim_kind": "presence", "value": "none"})
    assert benign_claim_reason({"claim_kind": "absence", "value": "no DNS tunneling"})


def test_mode1_stage_findings_rejects_benign_candidate(tmp_path):
    from nexus.config import settings
    from nexus.langgraph.llm_pipeline import stage_findings
    from nexus.langgraph.pipeline_runs import create_run

    old_root = settings.cases_root
    settings.cases_root = tmp_path
    try:
        case_dir = tmp_path / "CASE-BENIGN1"
        (case_dir / "analysis").mkdir(parents=True)
        (case_dir / "audit").mkdir()
        (case_dir / "CASE.yaml").write_text(
            yaml.safe_dump({"case_id": case_dir.name, "status": "created"}),
            encoding="utf-8",
        )
        run = create_run(case_dir, "interpret")
        candidate = {
            "title": "MSI Install burst matches a named-software installation session",
            "observation": "All rows are info level and name commercial or free products.",
            "interpretation": "Continuous software-installation session of known vendor products.",
            "severity": "INFO",
            "confidence": "MEDIUM",
            "confidence_justification": "rows",
            "audit_ids": ["nexus-test-20261218-001"],
        }

        class _Tool:
            name = "record_finding"

            def __init__(self):
                self.payloads = []

            async def ainvoke(self, payload):
                self.payloads.append(payload)
                return {"finding_id": "F-1"}

        tool = _Tool()
        state = {"case_id": case_dir.name, "run_id": run.run_id,
                 "messages": [{"role": "assistant",
                               "content": "```json\n" + json.dumps([candidate]) + "\n```"}],
                 "tool_run_ledger": [], "case_context": {}, "evidence_audit_ids": []}
        out = asyncio.run(stage_findings(state, {"record_finding": tool}))
        assert tool.payloads == []
        assert any("benign/non-finding conclusion" in line for line in out["step_log"])
    finally:
        settings.cases_root = old_root
