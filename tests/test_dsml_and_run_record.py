"""Regressions for DSML/malformed terminal JSON recovery, tshark job ledger, and Mode 2 run_record."""
from __future__ import annotations

import json

from nexus.audit import AuditWriter


def test_context_loop_rejects_dsml_markup_and_recovers(tmp_path, monkeypatch):
    import nexus.langgraph.backbone as bb
    from nexus.langgraph.context_loop import LoopBudget, run_context_loop

    case = tmp_path / "CASE-DSML"
    (case / "analysis").mkdir(parents=True)
    monkeypatch.setattr(bb, "backbone_call", lambda *_a, **_k: {"summary": {"total": 1}})

    replies = iter([
        '<｜DSML｜ calls>\n<｜DSML｜ invoke name="es_search">\n{"query":{"match_all":{}}}</｜DSML｜ invoke>',
        '{"answer": "Recovered cleanly after DSML rejection."}',
    ])

    class _Model:
        def invoke(self, _messages):
            class _R:
                content = next(replies)
            return _R()

    res = run_context_loop(
        case_dir=case,
        case_id=case.name,
        question="Check pcap",
        model=_Model(),
        budget=LoopBudget(rounds=4, seconds=60.0, calls=8),
        audit=AuditWriter("nexus", audit_dir=case / "audit"),
    )
    assert res["finish_reason"] == "answer"
    assert "<｜DSML｜" not in res["reply"]
    assert "Recovered cleanly" in res["reply"]


def test_context_loop_rejects_malformed_terminal_json(tmp_path, monkeypatch):
    import nexus.langgraph.backbone as bb
    from nexus.langgraph.context_loop import LoopBudget, run_context_loop

    case = tmp_path / "CASE-TERM-JSON"
    (case / "analysis").mkdir(parents=True)
    monkeypatch.setattr(bb, "backbone_call", lambda *_a, **_k: {"summary": {"total": 1}})

    replies = iter([
        '{"tool_calls":[{"tool":"es_search","args":{"query":{"match_all":{}},"size":1},"why":"check"}]}',
        '{"notes":[{"statement":"ok"}],"next_questions":["q"]},"question_dispositions":[]}',
        '{"notes":[{"statement":"ok"}],"next_questions":["q"],"question_dispositions":[]}',
    ])

    class _Model:
        def invoke(self, _messages):
            class _R:
                content = next(replies)
            return _R()

    res = run_context_loop(
        case_dir=case,
        case_id=case.name,
        question="Investigate",
        model=_Model(),
        budget=LoopBudget(rounds=4, seconds=60.0, calls=8),
        audit=AuditWriter("nexus", audit_dir=case / "audit"),
        terminal_keys=("notes", "candidate_findings"),
    )
    assert res["finish_reason"] == "answer_terminal"
    parsed = json.loads(res["reply"])
    assert parsed["question_dispositions"] == []


def test_format_final_answer_refuses_raw_dsml_and_forwards_syntax_hint():
    from nexus.modes.multi_role import _format_final_answer

    class _FailModel:
        def invoke(self, _messages):
            raise AssertionError("must not format unexecuted DSML tool markup")

    assert _format_final_answer(_FailModel(), "verifier", '<｜DSML｜ calls><｜DSML｜ invoke name="es_search">') == {}

    seen_prompts: list[str] = []

    class _FixingModel:
        def invoke(self, messages):
            seen_prompts.append(str(messages[-1]["content"]))

            class _R:
                content = '{"notes":[{"statement":"fixed"}],"entities":[],"candidate_findings":[],"coverage":{"checked":[],"not_checked":[]},"next_questions":[],"question_dispositions":[]}'
            return _R()

    out = _format_final_answer(
        _FixingModel(),
        "evidence",
        '{"notes":[{"statement":"fixed"}]},"question_dispositions":[]}',
    )
    assert out.get("notes") == [{"statement": "fixed"}]
    assert "Extra data" in seen_prompts[0]


def test_run_record_includes_processed_lane_gate_jobs(tmp_path, monkeypatch):
    from nexus.tools import evidence_index

    case = tmp_path / "CASE-GATE-LEDGER"
    ext = case / "runs" / "RUN-1" / "extractions"
    ext.mkdir(parents=True)
    (ext / "_tool_lane_ledger.json").write_text(json.dumps([
        {"tool": "(discovery)", "status": "SKIP", "reason": "No Windows root", "purpose": "locate evidence", "audit_id": ""},
    ]), encoding="utf-8")
    (case / "analysis").mkdir(parents=True)
    (case / "analysis" / "lane_gate.json").write_text(json.dumps({
        "status": "clear",
        "jobs": [
            {"tool": "(discovery)", "purpose": "locate evidence", "state": "skipped"},
            {"tool": "suricata", "family": "suricata", "pass": "importer", "purpose": "suricata on sample.pcap (local)", "reason": "41662 rules loaded, 0 failed", "state": "processed"},
            {"tool": "tshark", "family": "tshark", "pass": "importer", "purpose": "tshark on sample.pcap (local)", "reason": "682 flow row(s)", "state": "processed"},
        ],
    }), encoding="utf-8")
    monkeypatch.setattr(evidence_index, "_resolve_active_case", lambda _cid, _cdir=None: (case, None))
    rec = evidence_index.do_run_record(case.name)
    assert rec["counts"]["OK"] == 2
    assert rec["counts"]["SKIP"] == 1
    assert {e["tool"] for e in rec["entries"]} >= {"suricata", "tshark", "(discovery)"}


def test_enrich_local_network_records_tshark_job(tmp_path, monkeypatch):
    from nexus.langgraph import network_lane

    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    case_dir = tmp_path / "CASE-NET"
    case_dir.mkdir()
    monkeypatch.setattr(network_lane, "resolve_local_tool", lambda _name: None)
    monkeypatch.setattr(
        network_lane,
        "project_flows",
        lambda _pcap, out_csv, **_k: {"rows": 42, "path": str(out_csv), "error": ""},
    )
    res = network_lane.enrich_local_network(pcap, case_dir)
    assert any(j["tool"] == "tshark" and j["status"] == "OK" and "42 flow row(s)" in j["reason"] for j in res["jobs"])


def test_stage_run_candidates_skips_non_finding_caveats(tmp_path):
    from nexus.modes import multi_role

    case_dir = tmp_path / "CASE-STAGE-CAVEAT"
    (case_dir / "audit").mkdir(parents=True)
    audit = AuditWriter("nexus", audit_dir=case_dir / "audit")
    aid = audit.log(tool="es_search", params={}, result_summary={"total": 1})
    run_id = "M2-caveat-1"
    record = {
        "run_id": run_id,
        "case_id": case_dir.name,
        "question": "q",
        "status": "completed",
        "verdicts": [],
        "candidates": [
            {
                "title": "Suricata ts offset caveat",
                "claim_kind": "caveat",
                "observation": "row 1",
                "interpretation": "offset",
                "audit_ids": [aid],
            },
        ],
    }
    res = multi_role.stage_run_candidates(case_dir, run_id, record=record)
    assert len(res["staged"]) == 0
    assert res["skipped"][0]["reason"] == "non-finding (caveat) stays in narrative/gaps"


def test_context_db_lots_and_loobin_fallback_when_tables_missing(tmp_path):
    import sqlite3

    from nexus.triage.db import ContextDB

    legacy_db = tmp_path / "legacy_context.db"
    con = sqlite3.connect(legacy_db)
    con.execute("CREATE TABLE sources (name TEXT PRIMARY KEY, source_type TEXT NOT NULL, url TEXT, last_sync_time TEXT, last_sync_commit TEXT, record_count INTEGER DEFAULT 0, notes TEXT)")
    con.commit()
    con.close()

    db = ContextDB(legacy_db, read_only=True)
    # Must not raise OperationalError: no such table: lots_domains / loobins
    assert db.check_lots_domain("example.invalid") is None
    assert db.check_loobin("nonexistent-loobin") is None
    assert db.check_lots_domain("pastebin.com") is not None
    db.close()


def test_derive_subject_prefers_majority_over_earliest_minority_dns():
    from nexus.langgraph.subject import derive_subject

    dns_row = {
        "loc": "ev:1",
        "provider": "Microsoft-Windows-Sysmon",
        "event_id": "3",
        "source_ip": "192.168.56.101",
        "destination_ip": "8.8.8.8",
    }
    c2_rows = [
        {
            "loc": f"ev:{idx + 2}",
            "provider": "Microsoft-Windows-Sysmon",
            "event_id": "3",
            "source_ip": "192.168.56.101",
            "destination_ip": "93.170.152.201",
        }
        for idx in range(3)
    ]
    sub = derive_subject([dns_row, *c2_rows])
    assert sub["category"] == "network_connection"
    assert sub["entity"] == {"type": "address", "value": "93.170.152.201"}


def test_same_claim_keeps_disjoint_external_targets_separate():
    from nexus.case_manager import _same_claim

    shared_ev = [{"id": "row-1", "index": "idx"}, {"id": "row-2", "index": "idx"}]
    c2 = {
        "title": "Suspected C2 traffic to 93.170.152.201",
        "entity": {"type": "address", "value": "192.168.56.101"},
        "category": "network",
        "evidence": shared_ev,
    }
    payload_dl = {
        "title": "Binary payload download from 62.50.190.101",
        "entity": {"type": "address", "value": "192.168.56.101"},
        "category": "network",
        "evidence": shared_ev,
    }
    same_c2_rephrase = {
        "title": "HTTP check-ins to 93.170.152.201 over port 80",
        "entity": {"type": "address", "value": "192.168.56.101"},
        "category": "network",
        "evidence": shared_ev,
    }
    assert _same_claim(c2, payload_dl) is False
    assert _same_claim(c2, same_c2_rephrase) is True


def test_detect_format_ignores_config_suffixes_with_commas(tmp_path):
    from nexus.ingest.detect import detect_format

    yaml_cfg = tmp_path / "artifact_01.yaml"
    yaml_cfg.write_text(
        "%YAML 1.1\n---\nvars:\n  address-groups:\n    HOME_NET: \"[192.168.0.0/16,10.0.0.0/8]\"\n",
        encoding="utf-8",
    )
    cf_cfg = tmp_path / "artifact_03.cf"
    cf_cfg.write_text(
        "# Postfix config\nmyhostname = mail.example.org\nsmtpd_banner = $myhostname ESMTP, test, host\n",
        encoding="utf-8",
    )
    assert detect_format(yaml_cfg) is None
    assert detect_format(cf_cfg) is None


def test_execute_tool_lane_config_text_fallback_keeps_gate_clear(tmp_path, monkeypatch):
    import asyncio
    import json

    from nexus.config import settings
    from nexus.langgraph import llm_pipeline, tool_lane
    from nexus.langgraph.lane_gate import read_lane_gate, write_lane_gate
    from nexus.langgraph.pipeline_runs import create_run, finalize_run

    cases_root = tmp_path / "cases"
    case_id = "CASE-CFG-TEST"
    case_dir = cases_root / case_id
    (case_dir / "audit").mkdir(parents=True)
    ev_dir = tmp_path / "ev"
    ev_dir.mkdir()
    yaml_cfg = ev_dir / "artifact_01.yaml"
    yaml_cfg.write_text("%YAML 1.1\n---\nhome_net: [10.0.0.0/8, 192.168.0.0/16]\n", encoding="utf-8")

    monkeypatch.setattr(settings, "cases_root", cases_root)
    run = create_run(case_dir, "tools", [str(yaml_cfg)])
    finalize_run(run, "completed")

    async def _fake_run_tool_lane(**kwargs):
        write_lane_gate(
            case_dir,
            run.run_id,
            [{"tool": "(discovery)", "purpose": "locate evidence", "status": "SKIP", "reason": "No host evidence"}],
        )
        return {
            "steps": [],
            "import_rows": [],
            "processed": [],
            "blocked": [],
        }

    monkeypatch.setattr(tool_lane, "run_tool_lane", _fake_run_tool_lane)

    state = {
        "case_id": case_id,
        "run_id": run.run_id,
        "evidence_path": str(yaml_cfg),
        "evidence_paths": [str(yaml_cfg)],
        "case_context": {},
        "pipeline_mode": "coverage",
    }
    res = asyncio.run(llm_pipeline.execute_tool_lane(state, {}))
    assert not res.get("error")
    gate = read_lane_gate(case_dir)
    assert gate["status"] == "clear", gate
    ingest_file = case_dir / "ingest" / "artifacts.jsonl"
    assert ingest_file.exists()
    rows = [json.loads(line) for line in ingest_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(rows) == 1
    assert rows[0]["raw"]["filename"] == "artifact_01.yaml"
    assert rows[0]["source"] == "generic_jsonl"


def test_email_importer_preserves_auth_headers_html_body_and_searchable_text(tmp_path):
    from nexus.ingest.generic.email_import import EmailImporter
    from nexus.langgraph.query_pack import render_ingest_row

    eml = tmp_path / "spoof.eml"
    eml.write_text(
        "\n".join(
            [
                "Return-Path: <bounce@evil-sender.example>",
                "Received: from badhost.example ([198.51.100.44]) by mx.example.com with ESMTP; Wed, 13 Feb 2019 15:44:33 +0000",
                "Received-SPF: fail (mx.example.com: domain of evil-sender.example does not designate 198.51.100.44)",
                "Authentication-Results: mx.example.com; dkim=neutral (body hash did not verify) header.i=@trusted.example",
                "DKIM-Signature: v=1; a=rsa-sha1; d=trusted.example; s=s1; bh=abc=; b=def=",
                "From: Trusted Brand <noreply@lookalike-trusted.example>",
                "To: victim@example.org",
                "Subject: Urgent Verify Account",
                "Date: Wed, 13 Feb 2019 15:44:32 +0000",
                "MIME-Version: 1.0",
                "Content-Type: text/html; charset=\"utf-8\"",
                "",
                "<html><body><p>Click <a href=\"https://phish.example/login\">here</a> now.</p></body></html>",
            ]
        ),
        encoding="utf-8",
    )

    arts = list(EmailImporter().parse(eml))
    assert len(arts) == 1
    art = arts[0]
    assert art.source_ip == "198.51.100.44"
    assert art.raw["return_path"] == "<bounce@evil-sender.example>"
    assert art.raw["received_spf"]
    assert art.raw["authentication_results"]
    assert art.raw["dkim_signatures"]
    assert "Authentication-Results:" in art.raw["headers_text"]
    assert "Click here now." in art.raw["body"]
    assert "https://phish.example/login" in art.raw["urls"]
    assert "198.51.100.44" in art.iocs
    assert "https://phish.example/login" in art.iocs

    rendered = render_ingest_row(
        {
            "timestamp": art.timestamp.isoformat(),
            "source": art.source.value,
            "artifact_type": art.artifact_type.value,
            "severity": art.severity.value,
            "user": art.user,
            "source_ip": art.source_ip,
            "description": art.description,
            "iocs": art.iocs,
            "raw": art.raw,
        }
    )
    assert "Authentication-Results:" in rendered
    assert "Received-SPF:" in rendered
    assert "dkim=neutral" in rendered
    assert "Click here now." in rendered


def test_enrich_local_network_unlinks_stale_suricata_outputs(tmp_path, monkeypatch):
    from nexus.langgraph import network_lane

    pcap = tmp_path / "sample.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    case_dir = tmp_path / "case"
    ext_dir = tmp_path / "ext"
    suricata_dir = ext_dir / "network" / "sample" / "suricata"
    suricata_dir.mkdir(parents=True)
    stale_eve = suricata_dir / "eve.json"
    stale_eve.write_text('{"stale": true}\n', encoding="utf-8")

    rules_file = tmp_path / "empty.rules"
    rules_file.write_text("", encoding="utf-8")

    monkeypatch.setattr(network_lane, "resolve_local_tool", lambda name: "suricata" if name == "suricata" else None)
    monkeypatch.setattr(
        network_lane,
        "suricata_effective_rules",
        lambda _: {"path": str(rules_file), "disabled": [], "not_in_rules": []},
    )
    monkeypatch.setattr(network_lane, "project_flows", lambda p, out: {"rows": 0, "path": str(out), "error": ""})

    class _Proc:
        returncode = 0
        stderr = ""

    def _fake_run(cmd, **kwargs):
        assert not stale_eve.exists()
        stale_eve.write_text('{"fresh": true}\n', encoding="utf-8")
        (suricata_dir / "suricata.log").write_text("100 rules loaded, 0 failed\n", encoding="utf-8")
        return _Proc()

    monkeypatch.setattr(network_lane.subprocess, "run", _fake_run)
    res = network_lane.enrich_local_network(pcap, case_dir, ext_dir)
    assert not res["errors"]
    assert stale_eve.read_text(encoding="utf-8") == '{"fresh": true}\n'


def test_same_claim_keeps_unrelated_generic_other_titles_separate():
    from nexus.case_manager import _same_claim

    shared_ev = [{"loc": "ingest/artifacts.jsonl:30"}, {"loc": "ingest/artifacts.jsonl:31"}]
    keto = {
        "title": "Suspicious mismatched-branding email tied to ketoslim with DKIM body-hash failure",
        "entity": {"type": "account", "value": "mr frank <frank@usa.com>"},
        "category": "other",
        "evidence": shared_ev,
    }
    mercedes = {
        "title": "Mercedes-Benz/Daimler lottery lure solicits victim identity data by reply",
        "entity": {"type": "account", "value": "mr frank <frank@usa.com>"},
        "category": "other",
        "evidence": shared_ev,
    }
    keto_restated = {
        "title": "KetoSlim bulk lure delivers tokenised PSN link",
        "entity": {"type": "account", "value": "mr frank <frank@usa.com>"},
        "category": "other",
        "evidence": shared_ev,
    }
    assert _same_claim(keto, mercedes) is False
    assert _same_claim(keto, keto_restated) is True


def test_skill_step_leads_expands_knowledge_evidence_groups(tmp_path, monkeypatch):
    from nexus.analysis import leads, skill_steps
    from nexus.langgraph import es_native

    case_dir = tmp_path / "CASE-EMAIL-LEAD"
    case_dir.mkdir(parents=True)

    monkeypatch.setattr(es_native, "family_doc_counts", lambda _cid: {"generic_jsonl": 2})
    monkeypatch.setattr(
        es_native,
        "knowledge_evidence_groups",
        lambda _cid: [{"families": ["email", "generic_jsonl"], "docs": 2}],
    )
    monkeypatch.setattr(skill_steps, "step_source_present", lambda step, cid: True)

    class _Probe:
        def analytic_hits(self, clause):
            # Only email_phishing:sender_authentication matches a synthetic hit
            if "Received-SPF" in str(clause):
                return [{"text": "Received-SPF: pass", "file": "ingest/artifacts.jsonl", "line": "1"}]
            return []

    out = leads.skill_step_leads(case_dir, probe=_Probe())
    subjects = [lead.subject for lead in out]
    assert any(s.startswith("email_phishing:") for s in subjects), subjects


def test_syslog_importer_parses_ufw_netfilter_fields(tmp_path):
    from nexus.ingest.linux.syslog import SyslogImporter
    from nexus.ingest.schemas import ArtifactType, NetworkProtocol

    ufw = tmp_path / "feed_11.log"
    ufw.write_text(
        "Feb 12 22:07:43 honeypot kernel: [  532.791805] [UFW BLOCK] IN=eth0 OUT= "
        "MAC=ea:60:f1:13:70:b1 SRC=198.51.100.10 DST=203.0.113.50 LEN=44 TOS=0x00 "
        "PREC=0x00 TTL=240 ID=54321 PROTO=TCP SPT=51234 DPT=3389 WINDOW=1024 SYN URGP=0\n",
        encoding="utf-8",
    )
    arts = list(SyslogImporter().parse(ufw))
    assert len(arts) == 1
    art = arts[0]
    assert art.artifact_type == ArtifactType.NETWORK
    assert art.source_ip == "198.51.100.10"
    assert art.dest_ip == "203.0.113.50"
    assert art.source_port == 51234
    assert art.dest_port == 3389
    assert art.protocol == NetworkProtocol.TCP
    assert art.action == "ufw_block"
    assert "ufw" in art.tags and "ufw_block" in art.tags


def test_same_claim_keeps_one_generic_word_overlap_other_titles_separate():
    from nexus.case_manager import _same_claim

    shared_ev = [{"loc": "ingest/artifacts.jsonl:30"}, {"loc": "ingest/artifacts.jsonl:31"}]
    keto_ip = {
        "title": "Inbound mismatched-brand 'Keto'/PSN credential-bait mail delivered from 52.42.193.106",
        "entity": {"type": "account", "value": "mr frank <frank@usa.com>"},
        "category": "other",
        "evidence": shared_ev,
    }
    mercedes = {
        "title": "Mercedes-Benz/Daimler lottery lure solicits victim identity data by reply (brand-impersonation scam)",
        "entity": {"type": "account", "value": "mr frank <frank@usa.com>"},
        "category": "other",
        "evidence": shared_ev,
    }
    assert _same_claim(keto_ip, mercedes) is False


def test_synthesis_allowlist_filters_prompt_contracts_and_protocol():
    from nexus.langgraph.backbone import tool_contracts_block
    from nexus.langgraph.query_normalize import query_protocol_block
    from nexus.modes.multi_role import ROLES

    synth_tools = ROLES["synthesis"].tools
    contracts = tool_contracts_block(include_external=False, allowed_tools=synth_tools)
    assert "es_aggregate(" in contracts
    assert "run_record(" in contracts
    assert "es_search" not in contracts
    assert "check_file(" not in contracts

    proto = query_protocol_block(allowed_tools=synth_tools)
    assert '"tool":"es_aggregate"' in proto
    assert '"tool":"es_search"' not in proto
    assert query_protocol_block(allowed_tools=("run_record",)) == ""


def test_context_loop_omits_disallowed_es_search_from_protocol(tmp_path):
    from types import SimpleNamespace

    from nexus.langgraph.context_loop import LoopBudget, run_context_loop
    from nexus.modes.multi_role import ROLES

    captured: list[str] = []

    class _FakeModel:
        def invoke(self, messages):
            for m in messages:
                captured.append(str(m.get("content") or ""))
            return SimpleNamespace(content='{"narrative":"done","findings":[]}')

    case_dir = tmp_path / "CASE-SYNTH"
    case_dir.mkdir()
    run_context_loop(
        case_dir=case_dir,
        case_id="CASE-SYNTH",
        question="Synthesize verified claims.",
        model=_FakeModel(),
        system_prompt="You are synthesis.",
        budget=LoopBudget(rounds=2, seconds=30.0, calls=4),
        allowed_tools=ROLES["synthesis"].tools,
    )
    combined = "\n".join(captured)
    assert '"tool":"es_aggregate"' in combined
    assert '"es_search"' not in combined
    assert "es_search" not in combined


def test_interpret_reconcile_retries_when_candidates_omit_audit_ids(tmp_path):
    import asyncio
    import json
    from types import SimpleNamespace

    from nexus.langgraph.interpret_loop import run_interpret_loop

    sent: list[str] = []
    replies = [
        json.dumps({"hypotheses": [{"id": "H1", "statement": "probe", "why": "suricata"}],
                    "queries": [{"dsl": "probe", "why": "check"}]}) ,
        json.dumps({"notes": [{"hypothesis": "H1", "status": "confirmed",
                               "evidence": "suricata alert", "family": "suricata"}], "next": []}),
        json.dumps({"findings": [{
            "title": "Inbound scan alert",
            "severity": "low",
            "entity": {"type": "host", "value": "honeypot"},
            "observation": "External SYN probe to port 3306.",
            "interpretation": "Background scanner.",
            "confidence": "HIGH",
            "confidence_justification": "matched alert row",
        }], "dispositions": []}),
        json.dumps({"findings": [{
            "title": "Inbound scan alert",
            "severity": "low",
            "entity": {"type": "host", "value": "honeypot"},
            "observation": "External SYN probe to port 3306.",
            "interpretation": "Background scanner.",
            "confidence": "HIGH",
            "confidence_justification": "matched alert row",
            "audit_ids": ["n4_query-test-20261203-001"],
        }], "dispositions": []}),
    ]

    class _Model:
        async def ainvoke(self, messages):
            sent.append(str(messages[-1].get("content") or ""))
            return SimpleNamespace(content=replies.pop(0))

    async def _execute(name: str, payload: dict) -> dict:
        return {"count": 1, "provenance": {"audit_id": "n4_query-test-20261203-001"},
                "hits": [{"family": "suricata", "ts": "2019-02-22T20:03:01Z", "text": "ET SCAN"}]}

    result = asyncio.run(run_interpret_loop(
        case_dir=tmp_path,
        case_id="CASE-TEST",
        model=_Model(),
        state={"case_context": {"interpret_rounds": "1"}},
        digest={"alerts": []},
        digest_md="# Digest",
        sections=[],
        execute=_execute,
    ))
    from nexus.langgraph.hunt_parser import parse_hunt_candidates

    assert any('omitted required non-empty "audit_ids"' in s for s in sent)
    assert result.get("findings_emitted") == 1
    candidates = parse_hunt_candidates(result.get("messages") or [])
    assert len(candidates) == 1
    assert candidates[0]["audit_ids"] == ["n4_query-test-20261203-001"]
    final_meta = json.loads((tmp_path / "analysis" / "interpret_rounds" / "findings-final.json").read_text(encoding="utf-8"))
    assert final_meta["corrective_retry_used"] is True
