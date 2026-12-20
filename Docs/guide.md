# DFIR-Nexus — Complete User Guide

> **What:** DFIR-Nexus is a unified DFIR investigation platform. It ingests forensic data from any source, correlates findings across tools, enforces a human-in-the-loop approval workflow with cryptographic audit, and exports reports in multiple formats. Every action is recorded in an HMAC audit chain so you can prove exactly what happened.

> **Who:** Built for DFIR examiners — incident responders, forensic analysts, SOC leads, and threat hunters. You run commands (via MCP tools, CLI, or the Examiner Portal), the platform records every action, and findings are staged as DRAFT until a human approves them.

> **How:** Live IR is CLI-only (`nexus collect`). After Register, you investigate with the `nexus` CLI, the Examiner Portal, or (optional) an LLM client that calls MCP tools. Behind the scenes: parsers at N2, MCP wrappers for SIFT/Windows/Velociraptor, RAG, triage baselines, and a SQLite case stack with cryptographic audit. The LLM cannot approve findings.

---

## 1. What DFIR-Nexus Accomplishes

DFIR-Nexus replaces the ad-hoc "tool A → tool B → spreadsheet → report" workflow with a single audit-backed pipeline:

```
Run forensic tools → Evidence ingested → Findings recorded (DRAFT)
→ Human reviews & approves → Report generated → Audit chain verifiable
```

**Stage 0 (live IR):** `nexus collect run` authenticates over SSH/WinRM/local and
runs the **disk** spine (Windows: KAPE + Sysinternals + PersistenceSniper + wevtutil
+ Velociraptor IRTriage; Linux: POSIX volatile + journalctl + UAC `ir_triage` +
LinuxIRTriage). `--profile full` opts into extra collectors (Kansa/ORC/memory/UAC full;
skip with a reason if a tool is unmaintained). Hayabusa/Suzaku/Chainsaw parse EVTX
at N2 after register. Then `nexus case init` + `nexus evidence register`.
Existing dumps: `nexus collect import`. See [CLI.md](CLI.md) and [NEXUS-MODE.md](NEXUS-MODE.md).

**What you get:**
- **Findings** — structured observations with MITRE ATT&CK technique mapping, severity, confidence, and provenance links back to the raw evidence
- **Reports** — Markdown, HTML, JSON, STIX 2.0/2.1, CSV, ZIP, DOCX
- **Audit Trail** — every action (tool run, finding record, approval) is HMAC-chained. Tamper-evident and independently verifiable
- **Evidence Registry** — every file registered has its SHA-256 recorded and can be verified at any time
- **Timeline** — all events in chronological order, filterable by type and date range
- **IOC Database** — auto-extracted IOCs (IPs, hashes, URLs, domains, registry keys) from findings and evidence
- **MITRE ATT&CK Coverage** — see which techniques you have detection rules for, where the gaps are, and which threat actors match observed techniques
- **RAG Knowledge Search** — semantic search over 22,268 upstream records (67 sources from `AppliedIR/sift-mcp`, ~600 MB) plus the local DFIR-Nexus framework delta (ITM v2.13, ATT&CK v20.0 detection strategies, ATLAS v5.6, MBC v3 — `nexus data build-rag-delta`).
- **Triage Validation** — validate processes/files/services against Windows baselines (legitimate vs suspicious vs LOLBin)

---

## 2. Installation

See **[SETUP.md](SETUP.md)** for the full installation guide. Quickstart:

**Windows (PowerShell 7+ as Admin):**
```powershell
.\setup-windows.ps1
```

**Linux / macOS:**
```bash
./setup-linux.sh        # or ./setup-macos.sh
```

**Pre-built wheel (GitHub Releases, no Node.js required — not on PyPI):**
```bash
python -m pip install "dfir_nexus-1.0.0-py3-none-any.whl[all]"
```

**Manual from source checkout:**
```bash
pip install -e ".[all]"
```

After install, configure your identity and credentials:
```bash
nexus config --examiner "your-name"
nexus config --setup-password
```

---

## 3. Architecture Overview

```
┌─────────────────────────────────────────────────────┐
│                  LLM Client                         │
│          (Claude Code / Cursor / Cline)             │
└────────────┬────────────────────┬───────────────────┘
             │ MCP (stdio/HTTP)   │
             ▼                    ▼
┌──────────────────────┐  ┌──────────────────────┐
│  DFIR-Nexus (core)   │  │  Gateway              │
│  - Case stack        │  │  - Multi-backend MCP  │
│  - Audit chain       │  │  - Tool aggregation   │
│  - Approval workflow │  │  - Rate limiting       │
│  - SQLite persistence│  └──────────────────────┘
└──────────────────────┘
             │
    ┌────────┼────────┐
    ▼        ▼        ▼
┌───────┐ ┌──────┐ ┌──────────┐
│ SIFT  │ │ Win  │ │Velocirap │
│ linux │ │ Win  │ │  tor VR  │
└───────┘ └──────┘ └──────────┘
```

See **[ARCHITECTURE.md](ARCHITECTURE.md)** for the trust model, security boundaries, and MCP tool inventory.

---

### Examiner Cockpit (Web UI Desks)

Served locally via `nexus serve --http` at `http://127.0.0.1:4508/portal`:

| Workspace Desk | Role & Capabilities |
| :--- | :--- |
| **Overview & Case Setup** | Multi-case dashboard, Mode 1/2/3 execution & outcome pills, and guided intake wizard (`/portal/app/case-setup`). |
| **Evidence & Briefing** | Registered evidence & `N2` tool-lane gate status (`/evidence`), preflight health/ES/LLM check, case digest, and top leads (`/briefing`). |
| **Explore & Entities** | Faceted search, type-aware columns, histograms, hit bookmarking (`/explore`), and cross-hit entity pivots (`/entities`). |
| **Analysis & Steer Chat** | Launch Mode 1 / 2 / 3 with independent or informed context (`/analysis`) and interactive Mode 1 chat with live query pushdown (`/steer`). |
| **Agent Run** | Real-time streaming view for Mode 2 work orders and the Mode 3 concurrent Investigation Board (`/agent-run`). |
| **Workbench & Findings** | Promote bookmarked hits (`/workbench`) and inspect all findings, confidence/verdict lineage, and cited raw rows (`/findings`). |
| **Approval Desk** | Cryptographic PBKDF2-HMAC challenge-response sign-off desk with 3-strike brute-force lockout protection (`/approve`). |
| **Timeline, Ingest & IOCs** | Per-family multi-lane timeline with brush-zoom (`/timeline`), post-`N8` log/SIEM ingest (`/ingest`), extracted IOCs (`/iocs`), and `TODO` tracking (`/todos`). |
| **Report & Transparency** | Compile court-ready reports from APPROVED findings (`/report`) and verify SHA-256 / HMAC ledger integrity (`/transparency`). |

---

## 4. Step-by-Step Investigation Workflow

### Step 1: Create a Case

Every investigation starts with a case:

```bash
nexus case init "Ransomware Incident XYZ"
```

Or via MCP tool:
```
case_init("Ransomware Incident XYZ")
```

This creates a case with a unique ID (`CASE-XXXXXXXX`) and sets it as active. The case stores all findings, evidence, timeline events, TODOs, and audit entries.

### Step 2: Register Evidence

Register the files you'll analyze — disk images, memory dumps, PCAPs, logs, malware samples:

```bash
nexus evidence register /path/to/memory.dmp --case CASE-XXXXXXXX
nexus evidence register /path/to/capture.pcap --case CASE-XXXXXXXX --description "Network capture from DC01"
```

DFIR-Nexus computes SHA-256 for every file and stores it in `evidence.json` (`cases.db`). You can verify integrity at any time:

```bash
nexus evidence list --case CASE-XXXXXXXX    # show all registered files
nexus evidence verify --case CASE-XXXXXXXX  # re-hash and check for tampering
```

### Step 3: Run Forensic Tools

DFIR-Nexus wraps your existing forensic tools as MCP tools. Every tool run is audited and returns an `audit_id`. **This is the key concept — every action gets a unique audit_id that findings must reference:**

**Tools available (128 on Windows / 125 on Linux):**

| Category | Tools | When to use |
|----------|-------|-------------|
| **Triage** | `check_file`, `check_process_tree`, `check_service`, `check_scheduled_task`, `check_autorun`, `check_registry`, `check_hash`, `check_lolbin`, `check_hijackable_dll`, `check_pipe`, `analyze_filename_triage`, `triage_status`, `triage_download` | Quick triage - validate a file/process/hash against Windows baselines. Use early in investigation to separate legitimate from suspicious. |
| **SIFT (Linux only)** | `run_command`, `list_available_tools`, `get_tool_help`, `check_tools`, `suggest_tools`, `get_environment`, `reset_counters` | Deep-dive analysis on a Linux/SIFT VM. 71 cataloged forensic tools (Volatility, Plaso, Zeek, Sleuth Kit, YARA, etc.) |
| **Windows** | `run_windows_command`, `scan_tools`, `list_windows_tools`, `list_missing_windows_tools`, `check_windows_tools`, `get_windows_tool_help`, `suggest_windows_tools`, `get_share_info`, `list_kape_targets`, `batch_scan` | Run Zimmerman tools, KAPE, Sysinternals directly. 62 cataloged tools across 7 categories. |
| **Case** | `case_init`, `case_activate`, `case_close`, `case_list`, `case_status`, `evidence_register`, `evidence_list`, `evidence_verify`, `backup_case`, `export_case`, `import_case`, `get_case_actions`, `audit_summary`, `record_action`, `log_reasoning`, `log_external_action` | Case lifecycle management. |
| **Forensic** | `record_finding`, `record_timeline_event`, `get_findings`, `get_timeline`, `add_todo`, `list_todos`, `update_todo`, `complete_todo` + 14 discipline tools | Investigation records and forensic discipline enforcement. |
| **Report** | `generate_report`, `set_case_metadata`, `get_case_metadata`, `list_profiles`, `save_report`, `list_reports` | Report generation in 6 profiles (full, executive, timeline, ioc, findings, status). |
| **Analysis & correlation** | `ingest_auto`, `convert_pcap`, `analyze_gaps`, `deobfuscate_command`, `check_kev`, `check_nsrl`, `predict_techniques`, `create_playbook`, `build_asset_graph`, `anonymize_text`, `deanonymize_text`, `export_stix_bundle`, `export_navigator_layer`, `export_blocklist`, `translate_query`, `suggest_fleet_hunts`, `get_knowledge_graph_stats`, `get_dynamic_tables`, `list_query_templates`, `generate_sigma_rule` | Advanced analysis - auto-format detection, PCAP conversion (tshark), gap analysis, deobfuscation, KEV/NSRL, adversary emulation, playbooks, correlation, evidence graph, STIX/Navigator export, NL query. |
| **OpenCTI** | `search_threat_intel`, `search_entity`, `lookup_indicator`, `get_entity`, `get_relationships`, `get_recent_indicators`, `search_reports`, `search_threat_actor`, `search_malware`, `search_mitre_technique`, `opencti_status` | Threat intelligence via OpenCTI (optional). |
| **RAG** | `forensic_rag_search`, `forensic_rag_list_sources`, `forensic_rag_status`, `forensic_rag_download`, `forensic_rag_rebuild` | Semantic search over ~22K forensic records (index downloaded or self-built; embedding model configurable via `NEXUS_RAG_MODEL`). |
| **TI** | `ti_lookup`, `ti_fanout`, `ti_list_providers` | Threat intelligence enrichment across 10 providers: ThreatFox, MalwareBazaar, URLhaus, Yaraify, MISP, OTX, Shodan, VirusTotal, AbuseIPDB, and CrowdStrike. |

Velociraptor live-response tooling ships on the **main server** as
`vr_health`, `vr_list_hunts`, `vr_list_clients`, `vr_run_hunt`, and
`vr_vql_query` (ad-hoc VQL, policy-gated). Mock mode works offline via
`NEXUS_VR_USE_MOCK=1`. Live hunts need examiner `.env` `NEXUS_VR_MCP_URL`
(HTTP `:8002`) + `NEXUS_VR_MCP_API_KEY`. Do not point `NEXUS_VR_ENDPOINT`
at gRPC `:8001`. Setup steps: [SETUP.md §8](SETUP.md#8-optional-live-velociraptor-hunts-stage-0).
`nexus collect run` harvests — wait for operator freeze.

**Example workflow:**
```
Tool: check_file           → confirms the binary is not in Windows baseline
Tool: run_windows_command  → runs yara64, finds Cobalt Strike signature
Tool: vr_run_hunt          → collects process tree from compromised host
Tool: ingest_auto          → parses Suricata/Zeek logs into artifacts
Tool: ti_lookup            → enriches IOCs via ThreatFox
```

### Step 3b: Mode 2 — Multi-role run (optional)

On a Mode 2 case, let the supervised multi-role pipeline drive the next pass
instead of running tools by hand. Roles run one work order at a time. Open
**Agent Run** in the cockpit (`/portal/app/agent-run`) or use the CLI:

```bash
nexus mode2 plan --case CASE-XXXXXXXX -q "Trace RDP activity and USB device use"   # review work orders + KB skills first
nexus mode2 run  --case CASE-XXXXXXXX -q "Trace RDP activity and USB device use"   # approve the plan and run, streaming events
```

What you see and control:

- **Plan preview** — one work order per high-value evidence family, plus
  correlation and pattern checks, each carrying the KB skill steps and content
  versions the agent will follow.
- **Live board + stream** — agent lanes (rounds, tool calls, rows, partial
  flags), every tool call with its `why` and `audit_id`, and the verifier
  verdicts (`confirmed` / `inferred` / `refuted`) with their basis.
- **Controls** — steer the next work order, pause/resume, **stop** (terminal),
  re-attach by run id (`?run=…`), and export the run record + full event stream.
- **Stage DRAFTs** — the examiner action that turns verified candidates into
  DRAFT findings with `run_id` / `input_call_ids` lineage. Agents never stage or
  approve; approve in the Approval Desk as usual.

Staged findings feed the next run: approved findings seed a deepen work order,
rejected findings become exclusion constraints, and pending DRAFTs are de-dup
context. Run artifacts live in `cases/<CASE>/analysis/mode2_runs/`.

### Step 3c: Mode 3 — Multi-agent run (optional)

Mode 3 runs the concurrent team on the **Investigation Board**
(`/portal/app/agent-run` on a Mode 3 case) or via the CLI:

```bash
nexus mode3 run   --case CASE-XXXXXXXX -q "Trace RDP activity and USB device use"   # concurrent seats + board
nexus mode3 board --case CASE-XXXXXXXX --run-id M3-...                              # claims, audit IDs, disputes
nexus mode3 steer --case CASE-XXXXXXXX "chase WS01" --run-id M3-...
nexus mode3 stage --case CASE-XXXXXXXX --run-id M3-...                              # examiner: stage settled candidates
```

The board shows simultaneous seats, audit-backed claims, disputes and join
decisions; unresolved disputes stay gaps, never findings. Steer, pause/resume
and stop work at superstep boundaries. Staging and approval stay examiner-only.

### Step 4: Record Findings

Every observation becomes a **finding** — a structured record with title, description, severity, MITRE technique IDs, and **audit_id provenance links** back to the tool runs that produced the evidence:

```
finding = record_finding(
    title="Cobalt Strike Beacon on DC01",
    severity="CRITICAL",
    attack_ids=["T1003.001", "T1059.001", "T1053.005"],
    observation="Cobalt Strike beaconed to 45.33.32.156 every 60s",
    interpretation="Attacker established persistence via scheduled task executing beacon DLL",
    audit_ids=["audit-abc123", "audit-def456"],  # MUST reference real audit_ids
    host="dc01.lab.example",
    artifacts=[
        {"type": "memory_dump", "value": "lsass.dmp", "audit_id": "audit-abc123"},
        {"type": "network_capture", "value": "dc01_traffic.pcap", "audit_id": "audit-def456"},
    ]
)
```

**Critical rule:** You CANNOT invent audit_ids. `record_finding` verifies every audit_id exists in the case's audit log. If you fabricate one, the finding is REJECTED with a provenance error. This is by design — it enforces evidence-backed findings.

### Step 5: Review & Approve

All findings start as **DRAFT**. A human must review and approve them (this is the HITL — Human-In-The-Loop boundary). The LLM cannot approve findings:

**Via CLI (interactive):**
```bash
nexus approve --interactive --case CASE-XXXXXXXX
```
Walks you through every DRAFT finding. You see title, severity, observation, interpretation, linked artifacts. Choose [a]pprove, [r]eject, or [s]kip.

**Via CLI (batch):**
```bash
nexus approve F-analyst-001 F-analyst-002 --case CASE-XXXXXXXX --note "Confirmed via memory analysis"
nexus reject F-analyst-003 --case CASE-XXXXXXXX --reason "False positive — legitimate admin tool"
```

**Via Examiner Portal:**
Open `http://127.0.0.1:4508/portal` in your browser. Review and approve/reject findings with a GUI.

**What happens on approve:**
- The finding is PBKDF2-HMAC signed using your case approval password.
- An audit entry is recorded (`finding_approved`).
- The finding moves from DRAFT → APPROVED.
- The HMAC signature is independently verifiable later.

**What happens on reject:**
- The finding moves from DRAFT → REJECTED.
- A rejection reason is recorded.
- The finding is excluded from reports.

**Password lockout:** 3 failed attempts lock the finding for 15 minutes. This prevents brute-forcing the approval password.

### Step 6: Generate Reports

Once findings are approved, generate a report:

**Via CLI:**
```bash
nexus report generate --case CASE-XXXXXXXX --profile full --save report.md
```
CLI profiles: `dfir` (default), `full`, `executive`. MCP `generate_report()` supports all 6 profiles below:

**Via MCP:**
```
generate_report(profile="full")
```

**Available profiles:**
| Profile | Content |
|---------|---------|
| `full` | Case summary + all approved findings + evidence table + audit summary |
| `status` | Counts only (total, approved, rejected) |
| `ioc` | IOC list extracted from findings with MITRE mapping |
| `executive` | Management briefing — top 5 findings, non-technical |
| `timeline` | Chronological event narrative |
| `findings` | All approved findings in detail |

---

## 5. Understanding the Audit Chain

Every write operation in DFIR-Nexus goes through an **HMAC-SHA256 audit chain**:

```
Genesis (0x000...000) → case_created → evidence_registered → finding_recorded → finding_approved → case_closed
```

Each entry contains:
- **prev_hash** — the hash of the previous entry (forms the chain)
- **hash** — HMAC-SHA256 of (prev_hash + payload + entry_id + timestamp)
- **signature** — same as hash (provides authentication via the secret key)

**Why this matters:**
- If an attacker modifies a finding's title → the hash won't match → verification fails.
- If an entry is deleted → the chain breaks (prev_hash mismatch) → verification fails.
- Every approved finding is individually HMAC-signed with a per-finding salt derived from the case password.
- The audit chain is stored both in SQLite (via the case stack) and JSONL files in the case directory.

---

## 6. SQLite Case Stack

Cases, findings, evidence, and audit entries are stored in a SQLite database (`cases.db`) with full referential integrity:

- **Cascade delete** — deleting a case removes all findings, evidence, and audit entries.
- **Foreign keys** — findings and evidence reference their parent case.
- **Enum columns** — statuses and severities are stored as text (portable, queryable).
- **JSON metadata** — tags, technique_ids, and arbitrary metadata stored as JSON.

You can also **migrate legacy flat-JSON cases** into SQLite:
```bash
nexus case migrate --dry-run    # preview
nexus case migrate              # execute
```
All new cases created via CLI use SQLite. Existing MCP tools dual-write to both flat-JSON and SQLite for backward compatibility.

---

## 7. MITRE ATT&CK Integration

DFIR-Nexus has full MITRE ATT&CK v20.0 support (Enterprise, ICS, Mobile):

| Feature | Command |
|---------|---------|
| Match observed techniques to threat actors | `mitre_match_actors(["T1486", "T1490", "T1070.001"])` |
| List built-in actor profiles | `mitre_list_actors()` |
| Risk-Based Alerting score | `mitre_rba_score(technique_ids=["T1003.001", "T1558.003"])` |
| Export Navigator layer | `mitre_navigator_layer(technique_ids=[...])` |
| Actor-specific layer | `mitre_navigator_actor_layer("apt29")` |
| Detection coverage per technique | `mitre_coverage(technique_id="T1003.001")` |
| Coverage gap analysis | `mitre_gap_analysis(["T1003.001", "T1059.001", "T9999.999"])` |

---

## 8. RAG Knowledge Search

DFIR-Nexus combines the upstream [`AppliedIR/sift-mcp`](https://github.com/AppliedIR/sift-mcp) prebuilt index (**22,268 records / 67 sources**, ~600 MB, `BAAI/bge-base-en-v1.5`) with a local DFIR-Nexus framework delta (**ITM v2.13**, **ATT&CK v20.0** detection strategies, **ATLAS v5.6**, **MBC v3** capa/YARA mappings; +1,832 docs in baseline delta). **The upstream bundle is downloaded on first use** — it does not ship inside the wheel. Install `[rag]` from your source checkout (`pip install -e ".[rag]"`) or release wheel (`python -m pip install "dfir_nexus-1.0.0-py3-none-any.whl[rag]"`), then run `nexus data download-rag` (which also builds the delta automatically) or `nexus data build-rag-delta`.

**How to use (MCP):**
```
forensic_rag_search("LSASS credential dumping detection")
forensic_rag_list_sources()
forensic_rag_status()
```

---

## 9. Triage Validation

The triage subsystem validates processes, files, services, tasks, autoruns, and hashes against Windows baselines:

**Databases (downloaded separately, ~2 GB):**
- `known_good.db` — Windows baseline files/services/tasks/autoruns
- `context.db` — LOLBins, vulnerable drivers, process rules, named pipes
- `registry.db` — Registry key baselines

**How to use (MCP):**
```
check_lolbin(filename="rundll32.exe")
check_file(path="C:\\Windows\\System32\\svchost.exe")
```

---

## 10. Ingest Pipeline

DFIR-Nexus can import forensic data from 50 registered importer classes across 41 sources:

**Import from a file:**
```
ingest_auto("/case/evidence/zeek_conn.log")          # auto-detect format
ingest_auto("/case/evidence/alerts.json")            # Elastic/SIEM export
```

---

## 11. Velociraptor Integration

DFIR-Nexus can orchestrate Velociraptor hunts and artifact collections across your lab:

**How to use:**
```
vr_list_clients()                                    → show enrolled hosts
vr_list_hunts()                                      → show available hunts
vr_run_hunt("nexus-process-tree", "C.mbr01")         → collect from C.mbr01
```
Mock mode works without a Velociraptor server. For live hunts, set examiner
`.env` as in [SETUP.md §8](SETUP.md#8-optional-live-velociraptor-hunts-stage-0)
(`NEXUS_VR_MCP_URL` + `NEXUS_VR_MCP_API_KEY`, MCP HTTP `:8002`, not gRPC
`:8001`). Confirm with `nexus collect tools` before any `collect run`.

---

## 12. Case Lifecycle

```
                    ┌──────────┐
                    │  init    │  Create case with name + description
                    └────┬─────┘
                         ▼
                    ┌──────────┐
                    │  OPEN    │  Default state — add evidence + findings
                    └────┬─────┘
                         ▼
                    ┌──────────┐
                    │ IN_PROGRESS│  (optional — via update_status)
                    └────┬─────┘
                         ▼
                    ┌──────────┐
                    │  CLOSED  │  case closed, closed_at + closed_by recorded
                    └────┬─────┘
                         ▼
                    ┌──────────┐
                    │ ARCHIVED │  (optional — for long-term storage)
                    └──────────┘
```

---

## 13. CLI Command Reference

See **[CLI.md](CLI.md)** for the full command reference.

---

## 14. Security Model

DFIR-Nexus enforces strict boundaries to preserve chain-of-custody. See **[ARCHITECTURE.md](ARCHITECTURE.md)** for details.

---

## 15. FAQ

See **[FAQ.md](FAQ.md)** for common questions.

---

## 16. Hands-On Practice Lab & Tutorial

This section provides a complete, step-by-step practical guide to learning, testing, and verifying DFIR-Nexus features from scratch on a clean machine.

### 16.1 Setting up a Practice Workspace

To practice without affecting production folders, create a test workspace directory and register mock/sample evidence:

```powershell
# Windows
mkdir C:\ForensicsTest
cd C:\ForensicsTest
# Create a dummy evidence file
"Fake log artifact content" | Out-File -FilePath .\security_log.txt -Encoding utf8
```

```bash
# Linux
mkdir -p ~/forensics_test
cd ~/forensics_test
echo "Fake log artifact content" > security_log.txt
```

#### Where to get Real Forensics Sample Datasets
To test real tool parsers, download these open-source forensic datasets:
1. **Windows Event Logs (EVTX)**: Download malicious event log files from [sbousseaden/EVTX-Attack-Samples GitHub](https://github.com/sbousseaden/EVTX-Attack-Samples).
2. **Network PCAPs**: Download packet captures from [Malware-Traffic-Analysis.net](https://www.malware-traffic-analysis.net/).
3. **Memory Dumps**: Download memory practice challenges from [MemLabs](https://github.com/stuxnet999/MemLabs).

---

### 16.2 Bypassing Forensic Tool Requirements (Mocking Executions)

If you are a developer testing the system, or you do not have external forensic tools (like Zimmerman tools or Plaso) installed yet, **you can mock tool executions using the `log_external_action` command**. This creates a valid record in the cryptographic audit trail and outputs an `audit_id` that is accepted by `record_finding`.

#### Method A: Via CLI (`nexus exec run`)
Runs and audit-logs a real command execution for the named case:
```bash
nexus exec run --case CASE-XXXXXXXX --purpose "YARA MFT scan" yara rules.yar C:\evidence\
```
*Output:*
```text
Executing: yara rules.yar C:\evidence\
Exit code: 0
  Audit: stdout SHA-256=...
```

#### Method B: Via MCP Tool Call
```json
// Tool: log_external_action
{
  "command": "vol.py -f memory.dmp windows.info",
  "output_summary": "Volatility 3 run: Found OS version Windows 10 x64",
  "purpose": "Analyze memory image profile"
}
```
*Returns:*
```json
{
  "status": "logged",
  "audit_id": "audit-alicesmith-20260718-120530-efgh"
}
```

---

### 16.3 Step-by-Step Hands-on Triage & Approval Walkthrough

This walkthrough guides you through creating a case, using a triage baseline, recording a finding, signing it with a password, and generating a report.

#### Step 1: Initialize Identity & Config
Configure your environment to run tests:
```bash
nexus config --examiner "practice_user"
nexus config --setup-password # Set password to: "PracticePassword123"
nexus case init "Practice-Case-001"
```

#### Step 2: Register a Practice Evidence File
Let's register our practice log file (pass the `CASE-...` ID printed by `nexus case init`):
```bash
# Windows
nexus evidence register C:\ForensicsTest\security_log.txt --case CASE-XXXXXXXX --description "Initial triage log"
# Linux
nexus evidence register ~/forensics_test/security_log.txt --case CASE-XXXXXXXX --description "Initial triage log"
```
This hashes the file (`SHA-256`) and records it in `evidence.json` and `cases.db`.

#### Step 3: Run Triage Baseline Verification (No External Tools Needed!)
If you have downloaded the triage databases, run a triage query. This will hit the SQLite database and return a verdict, logging the action in the audit trail:

*Via MCP:*
```json
// Tool: check_lolbin
{
  "filename": "rundll32.exe"
}
```
*Returns:*
```json
{
  "binary": "rundll32.exe",
  "verdict": "EXPECTED_LOLBIN",
  "audit_id": "audit-practice_user-20260718-121000-xyz"
}
```
*Note the returned `audit_id`. We must use this ID to associate our finding with this action.*

#### Step 4: Record a Triage Finding
Use the `audit_id` from the previous step to stage a finding. If you invent a random ID that is not in the audit log, the case manager will reject the finding:

*Via MCP:*
```json
// Tool: record_finding
{
  "title": "Abuse of rundll32.exe LOLBin",
  "observation": "rundll32.exe execution identified in logs",
  "interpretation": "Attacker utilized rundll32.exe to bypass application control",
  "severity": "HIGH",
  "confidence": "HIGH",
  "confidence_justification": "Verified binary path matches expected LOLBin signature",
  "attack_ids": ["T1218.011"],
  "artifacts": [
    {
      "type": "file",
      "value": "rundll32.exe",
      "audit_id": "audit-practice_user-20260718-121000-xyz"
    }
  ]
}
```
*Returns:*
```json
{
  "status": "STAGED",
  "finding_id": "F-practice_user-1",
  "provenance_grade": "FULL"
}
```

#### Step 5: Review and Approve the Finding (Human-in-the-Loop)
The finding has been successfully staged as a `DRAFT`. It will not show up in reports until it is approved. Approve it from the terminal:
```bash
nexus approve --interactive --case CASE-XXXXXXXX
```
The terminal displays:
```text
==================================================
Staged Finding [1/1]: F-practice_user-1
Title: Abuse of rundll32.exe LOLBin
Severity: HIGH
Observation: rundll32.exe execution identified in logs
--------------------------------------------------
[a]pprove, [r]eject, [s]kip: a
Enter approval password: PracticePassword123

[PASS] Finding F-practice_user-1 approved. Cryptographic signature written.
```

#### Step 6: Generate and Verify the Report
Export the final report in Markdown format:
```bash
nexus report generate --case CASE-XXXXXXXX --profile full --save practice_report.md
```
Open `practice_report.md` in any editor. You will see the approved finding, evidence tables, and the audit trail summary.

Verify that the case database has not been tampered with:
```bash
nexus review verify --case CASE-XXXXXXXX
```
*Output:*
```text
[PASS] Audit chain verification successful.
Total entries verified: 5
Gaps or hash mismatches: 0
```

---

### 16.4 Automated Test Suite Execution

You can run the entire automated testing suite to verify Python code paths are fully operational:

```bash
# 1. Install with all optional extras
pip install -e ".[all]"

# 2. Run unit tests (4,897 passed, 53 skipped)
pytest -q

# 3. Run functional audits (115 checks)
python tests/functional_audit.py

# 4. Run module-specific script tests (209 checks)
python tests/test_knowledge.py
python tests/test_detection.py
python tests/test_ti.py
python tests/test_ingest.py
python tests/test_integration.py
python tests/test_portal.py
python tests/test_hunt_parser.py
```
**Total:** 4,897 pytest checks plus 8 CI script suites (324 checks total: 209 across 7 module suites + 115 functional audit), and 260 Vitest checks across 46 frontend files via `cd frontend && npm test`. All suites must report `PASS` / Exit Code `0`.

---

### 16.5 Troubleshooting

| Problem | Cause | Solution |
|---------|-------|----------|
| `Tool not found` errors | Executable missing or not in path | Install the binary (see §3) or update the `NEXUS_TOOL_PATHS` environment variable to include its directory. |
| `REJECTED` findings | Invalid `audit_id` | You must run a triage check or external tool first to get a valid `audit_id`, or use `log_external_action()` (MCP) / `nexus exec run` (CLI). |
| `Connection refused` on Portal | HTTP server is not running | Run `nexus serve --http --port 4508` in the background before executing `nexus portal` or connecting your browser. |
| `sqlite3.OperationalError` | Stale database | Run `nexus case migrate` to reconcile existing cases, or delete corrupted debug databases. |
| Password authentication fails | Incorrect password or lockout | 3 consecutive failures lock the case manager for 15 minutes. Wait for the lockout period to expire, or delete the `.approval_lockout` file. |
