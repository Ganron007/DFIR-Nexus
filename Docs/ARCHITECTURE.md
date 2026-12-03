# DFIR-Nexus Architecture

> **Related:** [NEXUS-MODE.md](NEXUS-MODE.md) — operator loop · [CLI.md](CLI.md) —
> command surface · [guide.md](guide.md) — examiner workflow · [FAQ.md](FAQ.md) ·
> [../SECURITY.md](../SECURITY.md)

## Product spine (current)

This is the architecture the CLI and docs describe **now**. MCP tool counts and
the FastMCP process remain; they are the workstation behind the spine, not the
first door. Operator detail: [NEXUS-MODE.md](NEXUS-MODE.md).

Stage 0 is the only live collector. It runs against a named host and writes a
pack the examiner then registers. The case pipeline (tool lane and design-mode
hunt) parses registered evidence. It refuses the live host commands in
MAPPING.md section 7, and it refuses any other Windows job whose arguments
name no path under that evidence or the run's extractions. A live
`run_windows_command` outside a case is labeled `origin: live:<host>` and is
not written into the case.

```
Stage 0  Collect     nexus collect run     CLI only (portable; freeze-gated)
Register             case init + evidence register     custody; not N1–N8
N1–N8                intake → parsers → query → interpret → HMAC → report
Ingest               other logs onto the same case_id
Nexus again          N4→N8 on merged evidence (not re-collect / re-register)
Detection            optional drafts after APPROVED
```

```mermaid
flowchart TB
  subgraph ENTRY["Entry (pick one or both)"]
    S0["Stage 0 — Collect<br/>nexus collect run<br/>CLI only · freeze-gated · no LLM · no parsers"]
    IMP["Import-only<br/>existing dump / pack already on disk"]
  end

  REG["Register<br/>case init + evidence register<br/>SHA-256 custody · not part of N1–N8"]

  S0 --> REG
  IMP --> REG

  subgraph NEXUS["Nexus N1–N8 — one spine, three drivers"]
    direction TB
    N1["N1 Intake"]
    N2["N2 Process — all direct host logs (Win/Linux/Mac) → extractions/"]
    N3["N3 Index — SQLite default · ES optional · this-case only"]
    N4["N4 Query — code · hits only"]
    N5["N5 Interpret — LLM on hits"]
    N6["N6 Approve — human HMAC"]
    N7["N7 Timeline"]
    N8["N8 Export — APPROVED only"]

    N1 --> N2 --> N3 --> N4 --> N5 --> N6 --> N7 --> N8
  end

  REG --> N1

  MODE["Mode 1 LLM · Mode 2 multi-role · Mode 3 multi-agent"]
  MODE -.-> NEXUS

  ING["Ingest — Zeek / Suricata / PCAP(tshark) / EDR / SIEM / cloud / TI<br/>non-direct-host only · same case_id"]
  N8 -->|"host story honest"| ING
  ING -->|"merge"| N4

  DET["Detection optional — Sigma / KQL / Suricata drafts"]
  N8 -->|"APPROVED ready"| DET

  UI["Portal / MCP — Register · N1–N8 · Ingest · Detection · HMAC"]
  UI -.-> REG
  UI -.-> NEXUS
  UI -.-> ING
  UI -.-> DET
```

| Surface | Role |
|---------|------|
| **`nexus collect`** | Live IR. Stays **CLI** — handy, headless, no browser. No parsers. No empty parser dirs on the target. |
| **Register** | SHA-256 pack into a case. Import-only cases skip collect. |
| **N2** | All direct host logs (Win/Linux/Mac): binary parsers (Hayabusa/Suzaku/Chainsaw/Zimmerman) + pre-collected host output (VR hunts, KAPE, Kansa, UAC, journalctl) → CSVs under the case with audit_id. Given a directory (pack or mounted VMDK) and recursively parses all host evidence. |
| **N3** | SQLite (default; deterministic CSV fallback) or Elasticsearch (required for the agentic depths and LLM interpretation). Per-case index, versioned mapping: `family/file/line/ts` + timestamp authority (`ts_raw/ts_src/ts_precision` + assumed flags) + structured `host/user/event_id` + parsed columns under `fields.*`. Query model by mode: **Mode 1 (LLM) = typed DSL** (every catalog column: `= != > >= < <=`, ranges, `exists:`, `in:(…)`, `ts` ranges; unknown fields are rejected) which pushes down to ES or evaluates on CSV, plus the ES-native tools in the steer chat; **Modes 2/3 agents = ES-native tools** (`es_fields`/`es_search`/`es_aggregate`/`es_sample`, allowlisted query JSON, exact totals, `search_after` paging, composite aggregations) — the DSL is not an agent surface there. Not the lab SIEM. |
| **3 modes** | How you drive the same N1–N8 spine (examiner / thick / agents) — not extra stages. |
| **Ingest** | Network/SIEM/cloud/EDR/PCAP onto that case (after N8). PCAP parsed via tshark. Direct host logs stay in N2. |
| **Detection** | Optional drafts after an APPROVED story. Not N5. |
| **Examiner Portal + MCP** | Investigation UI for Register, N1–N8, ingest, detection, HMAC. Collect does not move into the Portal. |
| **HTTP audit (4k.3)** | Every `/portal/api/*` (mutating always; reads at `NEXUS_HTTP_AUDIT=all`) and every `/mcp` call is recorded twice: rotating `logs/nexus-http-YYYYMMDD.log` and a hash-chained case entry in `audit/http.jsonl` (method/path/redacted query/status/duration/case). Failed ES tool calls are audited with their error. |
| **LLM** | Optional. Narrates **N4 hits** only. Cannot approve. Mode 2 adds a supervised multi-role pipeline (scoped read-only tools, one work order at a time — see below); Mode 3 adds the concurrent multi-agent board. Neither stages or approves; DRAFT staging is an examiner action. **Egress:** when the endpoint is not loopback, victim identifiers are tokenized before the request and restored in the reply — on **all four** model entry points (sync/async × generate/stream), and including the tool-call arguments of earlier turns. `NEXUS_LLM_EGRESS=raw` disables it. |

Imported records distinguish substituted ingest times (`ts_synthesized`), assumed source years (`ts_year_assumed`) and timezone assumptions (`ts_tz_assumed`). OSSEC local clocks, BIND/RFC3164 logs and ZIP-directory times retain their timezone assumption through storage and indexing. Mail Date headers use their source format before the shared origin policy. Normalizing a local clock using the UTC policy does not establish the source's actual timezone or infer an offset. Case-facts timestamp coverage counts the complete current index after every index pass, including unchanged families and a retained index after a refused purge. Changed-file scan statistics remain separate diagnostics; failed or partial coverage aggregation is an indexing/report error.

Primary event time uses an exact integer nanosecond instant and UTC ISO serialization, retaining supported source fractions, raw text, precision and origin flags. The index maps `ts` as `date_nanos`; a schema change requires the normal evidence lane to rebuild affected indexes. DSL bounds and CSV comparisons use the same exact instant, including strict bounds and the final fraction of a whole-day filter. Native nanosecond-date sorts default to ISO cursor strings for lossless paging. Product first/last summaries select sorted source timestamps because Elasticsearch date aggregations have millisecond resolution; direct native aggregations retain Elasticsearch's documented resolution. A deferred N2-to-I1 pass reports pending importer work without declaring the evidence gate clear or asking for an examiner skip prematurely.

Artifacts retain a compatibility datetime for existing Python callers and an optional exact nanosecond instant for finer source clocks. Their canonical JSON carries one timestamp string; storage round-trips restore the exact instant. Timeline, correlation, case metadata and beacon consumers use that shared clock contract for serialization and ordering. Source-format adapters retain their existing timezone, year and synthesized-time policies.

## Design Principle

**Single FastMCP process. Platform-aware. Multi-server capable.**

All tool modules import directly into one FastMCP server. Platform-specific
modules (SIFT tools for Linux, Windows tools for Windows) register only on
their native OS. For cross-platform deployments, run an instance on each
machine and configure the LLM client to connect to all of them.

## Topology

```mermaid
flowchart TD
    %% DFIR-Nexus Architecture Diagram - Logo Matched (#1e3a8a, #2563eb, #60a5fa, #0f172a)
    classDef clientStyle fill:#0f172a,stroke:#3b82f6,stroke-width:2px,color:#f8fafc;
    classDef serverStyle fill:#1e3a8a,stroke:#60a5fa,stroke-width:2.5px,color:#ffffff;
    classDef toolStyle fill:#1d4ed8,stroke:#93c5fd,stroke-width:1.5px,color:#ffffff;
    classDef disciplineStyle fill:#1e293b,stroke:#38bdf8,stroke-width:1.5px,color:#f0f9ff;
    classDef draftStyle fill:#78350f,stroke:#f59e0b,stroke-width:2px,color:#fef3c7;
    classDef gateStyle fill:#065f46,stroke:#34d399,stroke-width:2.5px,color:#ecfdf5;
    classDef storageStyle fill:#0f172a,stroke:#64748b,stroke-width:1.5px,color:#f1f5f9;

    subgraph CLIENTS [" Client & Interface Layer "]
        LLM["🤖 LLM Clients<br/><i>(Claude Code, LibreChat, Cursor, Cline)</i>"]:::clientStyle
        CLI["💻 Nexus CLI<br/><i>(nexus typer — 129 commands/groups)</i>"]:::clientStyle
        WEB["🌐 Examiner Portal<br/><i>(Browser UI :4508/portal)</i>"]:::clientStyle
    end

    subgraph CORE [" FastMCP Single-Process Engine (app.py) "]
        MCP["⚡ FastMCP Server Process<br/><i>(Stdio & Uvicorn HTTP :4508)</i>"]:::serverStyle
        
        subgraph MODULES [" Integrated Tool Engine (128 Win / 125 Linux Endpoints) "]
            direction LR
            CORE_TOOLS["<b>Forensics & Case Ops</b><br/>• forensic.py (23 tools)<br/>• case.py (13 tools)<br/>• report.py (6 tools)"]:::toolStyle
            INTEL_TOOLS["<b>RAG & Threat Intel</b><br/>• rag.py (ChromaDB 22k records)<br/>• triage/ (2.6M baselines)<br/>• ti/ (10 TI Providers)"]:::toolStyle
            EXEC_TOOLS["<b>Executors & Hunters</b><br/>• sift.py (Linux Subprocess)<br/>• windows.py (Win Catalog)<br/>• vr/ (Velociraptor Hunts)"]:::toolStyle
        end
    end

    subgraph DISCIPLINE [" Cryptographic Integrity & Discipline Engine "]
        AUDIT["📜 SHA-256 Audit Logger<br/><i>(audit.py — Tool Call Ledger)</i>"]:::disciplineStyle
        RULES["🛡️ Discipline Rules (FD-001..007)<br/><i>(discipline.py — Provenance Scoring)</i>"]:::disciplineStyle
        DRAFT["⏳ Staged Findings (DRAFT)<br/><i>(AI Cannot Self-Approve)</i>"]:::draftStyle
    end

    subgraph HITL [" Human-in-the-Loop Approval Gate "]
        GATE["🔐 Human Approval Gate<br/><i>(nexus approve / Web Crypto HMAC)</i><br/>• PBKDF2-SHA256 (600k iterations)<br/>• 3-Strike 15-min Lockout"]:::gateStyle
    end

    subgraph LEDGER [" Case Storage & Verification Ledger "]
        INGEST["📥 Ingest Engine<br/><i>(50 registered importers across 41 sources)</i>"]:::storageStyle
        DB[("💾 Case Store<br/><i>(SQLite cases.db & Dual-Write)</i>")]:::storageStyle
        TRANSPARENCY["🔗 Transparency Log<br/><i>(transparency.jsonl HMAC chain)</i>"]:::storageStyle
        REPORTS["📄 Verified Reports<br/><i>(MD, HTML, STIX 2.0/2.1, DOCX, ZIP)</i>"]:::storageStyle
    end

    %% Flow Connections
    LLM -->|Stdio / MCP HTTP| MCP
    CLI -->|Python Direct / REST| MCP
    WEB -->|REST / Web Crypto| MCP

    MCP --> MODULES
    MODULES --> INGEST
    INGEST --> DB

    MODULES -->|Every Tool Exec| AUDIT
    AUDIT --> RULES
    RULES -->|Enforce Evidence & Justification| DRAFT

    DRAFT -.->|Blocked from Report Export| GATE
    GATE -->|Password Verified Signature| TRANSPARENCY
    TRANSPARENCY -->|Promote DRAFT → APPROVED| DB
    DB --> REPORTS

    %% Apply Styles
    class LLM,CLI,WEB clientStyle;
    class MCP serverStyle;
    class CORE_TOOLS,INTEL_TOOLS,EXEC_TOOLS toolStyle;
    class AUDIT,RULES disciplineStyle;
    class DRAFT draftStyle;
    class GATE gateStyle;
    class INGEST,DB,TRANSPARENCY,REPORTS storageStyle;
```

```
┌────────────────────────────────────────────────────────────────────────────┐
│                         DFIR-Nexus (single process)                        │
│                                                                             │
│  FastMCP("dfir-nexus")                                                      │
│                                                                             │
│  Universal modules (everywhere):                                            │
│   forensic.py — 23 tools  (findings, timeline, TODOs + 14 discipline)       │
│   case.py     — 13 tools  (case lifecycle, evidence, export, backup)        │
│   report.py   — 6 tools   (report generation, 6 profiles)                  │
│   rag.py      — 5 tools   (ChromaDB semantic search + download)             │
│   opencti.py  — 11 tools  (IOC/threat actor/malware/report lookup)          │
│   triage/     — 15 tools  (offline baseline validation + download)           │
│   analysis.py — 19 tools  (correlation, graphs, exports, detection helpers) │
│                                                                             │
│  Platform-gated (register only on matching OS):                             │
│   sift.py    — 7 tools  (Linux only — security-gated subprocess executor)   │
│   windows.py — 10 tools (Windows only — catalog-gated executor)             │
│                                                                             │
│  Infrastructure:                                                            │
│   audit.py         — SHA-256 audit logging (last_audit_id tracking)         │
│   auth.py          — Bearer token + password auth (PBKDF2 + HMAC ledger)    │
│   case_manager.py  — On-disk state: findings, timeline, evidence, IOCs      │
│   discipline.py    — Finding validation rules                               │
│   transparency.py  — Hash-chained transparency log (every commit appended)  │
│   dashboard/       — In-process Starlette Examiner Portal + REST API        │
│   config.py        — Pydantic settings (NEXUS_ env vars)                    │
│                                                                             │
└────────────────────────────────────────────────────────────────────────────┘

### Ledger & approval architecture (4 ledgers, 1 approval path)

DFIR-Nexus maintains **4 separate ledgers** and **one approval path**. The
ledgers are intentionally distinct — each serves a different audit purpose. They
are **not** one unified chain.

**Ledgers:**

| Ledger | File | Format | Purpose |
|--------|------|--------|---------|
| **Audit JSONL** | `{case_dir}/audit/{mcp_name}.jsonl` | JSONL + `audit_id` | Per-tool-call audit trail. Every MCP tool execution gets a unique `audit_id`. Findings must reference real `audit_id`s (fabricated IDs are rejected by discipline rules). |
| **Transparency chain** | `{case_dir}/transparency.jsonl` | HMAC-chained JSONL | Hash-chained log of every approval commit. Each entry links to the previous entry's hash — tampering breaks the chain. |
| **Verification ledger** | `{case_dir}/verification.jsonl` | HMAC entries | PBKDF2/HMAC password verification records. `auth.py:reset_password` re-HMACs all entries when the password changes. Used by the challenge-response approval flow. |
| **Case records store** | `{cases_root}/cases.db` | SQLite `case_records` | **Canonical** for findings, timeline events, todos and IOCs, holding the whole record document. The flat JSON files are generated mirrors; the typed `findings` table is a projection. |

**Approval — one path:**

| Piece | Location | Used by |
|-------|----------|---------|
| **Challenge-response** | `auth.py` + `dashboard/app.py` | Portal `/portal/api/commit/challenge` + `/commit` + `/case/seal`. The server issues a nonce; the examiner computes `HMAC-SHA256(PBKDF2(password, salt, 600000), nonce)`; the server verifies. The password never leaves the browser. |
| **Approval service** | `case/approval_service.py` | CLI `nexus approve`, the Portal `/commit`, and the programmatic `CaseManager.approve_finding`. **The only approval implementation:** seal check → record write → verification-ledger entry → transparency entry, plus `require_examiner()` for the shared password + lockout. |

**Design note:** There is **one** approval model and **one** credential — the
examiner's HMAC password, checked with the same PBKDF2-HMAC-SHA256 primitives
and the same 3-strike lockout on every surface. Whether the caller is the CLI,
the Portal or `CaseManager`, it calls `approval_service`; the old class-based
`case/approval.py` workflow (and its per-case approval password) was deleted
2026-10-02. The verification ledger is the proof of an approval: it holds the
finding's HMAC entry, and `verify_approval_signatures()` reads that ledger
rather than a signature stored on the record.

**The service also owns two refusals**, so no surface can skip them:

- **The L1 rule.** An approved claim is either verified or explicitly
  overridden: a finding whose L1 verdict is not `PROVEN` is refused unless an
  `override_reason` is supplied. The programmatic path computes the verdict with
  the same `verify_drafts` the CLI reads, so it cannot pass "no verdict" and
  have the approval stamped `UNVERIFIABLE` (the WO-23 bypass, closed on the
  third surface).
- **Mirror drift.** `findings.json` is a generated mirror of the record store,
  so a mirror that does not match `case_records` exactly is refused rather than
  approved or quietly overwritten — an edit outside the store is a tamper
  signal. Refusal order is mirror → seal → L1, so a tampered finding is refused
  for its integrity, not for its verdict.
                           │
           ┌───────────────┴───────────────┐
           │ Stdio transport               │ HTTP transport
           │ (LLM spawns nexus)            │ (nexus serve --http)
           │                               │
    ┌──────▼──────┐                ┌───────▼────────┐
    │ LLM Client  │                │ uvicorn :4508  │
    │ (Claude,    │                │                │
    │  LibreChat) │                │ /mcp  — MCP    │
    └─────────────┘                │ /portal — Web  │
                                   └────────────────┘
```

## Multi-Server Deployment

For environments with multiple forensic machines:

```
┌──────────────────────────────────┐
│  LLM Client (Claude Code)        │
│  .mcp.json has both servers      │
└────────┬──────────────┬─────────┘
         │              │
         ▼              ▼
┌──────────────┐  ┌──────────────┐
│ SIFT (Linux) │  │ Windows      │
│ nexus serve  │  │ nexus serve  │
│ --http :4508 │  │ --http :4508 │
│              │  │              │
│ sift tools   │  │ windows tools│
│ case tools   │  │ case tools   │
│ rag, triage  │  │ rag, triage  │
│ opencti      │  │ opencti      │
└──────────────┘  └──────────────┘
```

Generated by: `nexus setup client --sift 10.0.0.2:4508 --windows 10.0.0.5:4508`

## Data Flow

### Standard investigation

```
nexus collect run …                    → pack on disk (no parsers)
    │
nexus case init + evidence register    → SHA-256 custody
    │
nexus pipeline --mode tools            → N2 all direct host logs (Win/Linux/Mac)
                                         parsers + pre-collected host output
                                         → extractions/ + audit_id
                                         (given a directory: pack or mounted VMDK)
    │
nexus pipeline --mode interpret        → N4 hits → N5 DRAFT (optional LLM)
    │
nexus approve                          → HMAC; DRAFT → APPROVED
    │
nexus report generate                  → template from APPROVED only
    │
ingest (after N8)                      → Zeek/Suricata/PCAP(tshark)/EDR/SIEM/cloud/TI
                                         onto same case_id (non-direct-host only)
    │
N4→N8 again                            → re-query merged host + network evidence
```

MCP `run_command` / Portal Query remain for examiner extras on the same case.
The provenance chain below still applies to every tool call.

### Provenance chain

```
Tool execution → audit_id → record_finding(artifacts=[{audit_id}])
     │                                           │
     └──── SHA-256 hash ── audit/*.jsonl ─────────┘
                          verify audit_id exists
                          classify source (mcp/hook/shell/none)
                          grade provenance (FULL/PARTIAL/NONE)
```

## Security Model

| Layer | Control |
|-------|---------|
| Findings | DRAFT by default. Only `nexus approve` (CLI, password via getpass) or `/portal/api/commit` (browser, Web Crypto HMAC challenge-response) can change status. The LLM cannot approve. |
| Approvals | PBKDF2-SHA256 hashed passwords, HMAC verification ledger, 15-min lockout after 3 failed attempts |
| Transparency | Every commit (approval) is also appended to a hash-chained transparency log (`transparency.jsonl`). `transparency_verify()` walks the chain; a tampered case directory is detectable without trusting `~/.nexus/verification/` |
| Audit | Every tool call logged with SHA-256 hash. Findings must reference valid audit IDs from their named/resolved case |
| SIFT execution | Hardcoded denylist (25 binaries), argument sanitization, shell metacharacter blocking, input path validation |
| Windows execution | Hardcoded denylist + catalog allowlist, script auto-expansion, 24h result caching |
| HTTP mode | Bearer token authentication; expose publicly only behind a reverse proxy enforcing TLS |
| Bundle export | `nexus export --encrypt` uses PBKDF2 (600K iterations) + Fernet for encrypted at-rest case bundles |
| Provenance | `record_finding` rejects findings without valid `audit_id` in audit trail |
| Telemetry | OpenTelemetry tracing opt-in only (`NEXUS_OTEL_ENABLED=true`); off by default — no data leaves the host |

## Directory Layout

```
~/.nexus/
├── config.yaml              # Examiner config
├── active_case              # Pointer to active case (case_id or absolute path)
├── services.json            # Custom service registry for `nexus service`
├── passwords/               # PBKDF2-SHA256 password hashes (0o600)
├── verification/            # HMAC verification ledger (one file per approval)
├── cases/
│   ├── cases.db             # SQLite case stack (canonical persistence)
│   └── CASE-001/            # Legacy JSON compatibility case directory
│       ├── CASE.yaml
│       ├── findings.json
│       ├── timeline.json
│       ├── evidence_registry.json
│       ├── iocs.json
│       ├── approvals.jsonl
│       ├── transparency.jsonl  # Hash-chained log; every approval appended
│       ├── todos.json
│       ├── extractions/        # Tool output staging (allowed write target)
│       ├── reports/            # Generated reports
│       ├── .outputs/           # LLM scratch space (allowed write target)
│       └── audit/
│           ├── nexus.jsonl     # Tool-call audit (SHA-256 + provenance)
│           └── claude-code.jsonl  # Bash invocations from the skill bundle hook
└── data/
    ├── rag/                 # RAG index (ChromaDB)
    └── triage/              # Baseline databases (known_good.db, context.db)
```

`nexus-config.json` is written to the current working directory by
`nexus init` (LLM client config snippet - copy into `.mcp.json`).

### Framework knowledge registries (2026-09)

`src/nexus/data/knowledge/{itm,attack,atlas,mbc}/` hold compiled registries
(vendored upstreams; attribution in each folder's `NOTICE.txt`):

- **Insider Threat Matrix** — 183 sections / 776 detections / 610 preventions /
  168 ATT&CK crosswalk maps (plus `attack_patterns_itm.yaml` chains and
  `needles/itm_needles.yaml` packs);
- **MITRE ATT&CK deep** — 1,140 techniques / 918 detection strategies /
  1,390 analytics / 1,744 mitigations / 3,499 procedure examples;
- **MITRE ATLAS** — 170 AI/ML techniques / 35 mitigations / 57 case studies;
- **MITRE MBC v3** — 150 behaviors / 482 methods / 50 families / 1,160
  capa-YARA rule references (mapped from capa output in Mode 1 context).

They feed Mode 1 (scribe context + signal-map needles behind a vocabulary
gate, steer/proposal prompts, interpretation), Modes 2/3 (work-order planning,
pattern seats, `_registry_context_block`), the report (per-stage ITM
coverage + registry facts) and `nexus doctor` (manifest). Rebuild with
`scripts/build_*_registry.py`; raw dumps are gitignored and excluded from
wheels.

### Mode 2 supervised multi-role runtime (runtime `mode2`, 2026-09)

`src/nexus/modes/multi_role.py` is the Mode 2 supervised execution layer
(M1–M7). It is a LangGraph `StateGraph` supervisor over the shared bounded
tool loop — there is no second bespoke agent loop. It is **multi-role, not
concurrent multi-agent**: one work order runs at a time.

- **Roles** (`AgentRole`): evidence, correlation, pattern, verifier and
  synthesis — each with a scoped **read-only** tool allowlist, system prompt,
  budget (rounds/calls/seconds) and deterministic honest fallback. The
  allowlist is enforced by `context_loop.allowed_tools`. The director is the
  graph's planning node (`plan_work_orders`), not a role.
- **Work orders** (`WorkOrder`): task, family, priority tools, expected
  artifact/event IDs, acceptance signal, negative-evidence rule, and
  `skill_refs` (shipped skill id + content version + citations) rendered into the
  prompt as step queries. Restoring an order preserves its lead hypothesis,
  alternative, refutation, technique, source orders and assigned pivot entities.
- **Graph**: `director → worker(s) → verify → assess → synthesis`, with a
  `pause`/halt node. `assess` appends follow-up orders for inferred or
  refuted candidates (`NEXUS_MODE2_FOLLOWUPS`, default 8, up to 24) and stops
  early on `converged_no_new_evidence`. Each worker receives the attached KB
  skill procedures and the prior agents' notes, packed to the case context
  window. Mandatory case facts render once for each role; prior results follow
  structured assignments and dependencies. Only completed evidence-reading work
  consumes assigned pivots. Pending questions/pivots prevent early convergence;
  failed, partial or blind work remains open. Examiner findings-feedback (approved → deepen, rejected →
  exclusion, draft → de-dup) is read at plan time.
- **Events** (`AgentEvent`): one envelope (`run_id/turn_id/agent_id/call_id`,
  tool/why/audit_id/status/detail) persisted to
  `analysis/mode2_runs/<run_id>.jsonl` and streamed over SSE
  (`GET /portal/api/mode2/run/events`). Examiner controls (pause/stop) live in
  a `.control.json` sidecar the graph never writes, so a state persist can
  never clobber a fresh request.
- **Run record**: `analysis/mode2_runs/<run_id>.json` (orders, results,
  verdicts, candidates, coverage, follow-up count) is the resumable
  checkpoint; `nexus mode2` and the Agent Run page are two surfaces over the
  same runtime. Elasticsearch is required: the runtime refuses before any work
  when the cluster is unavailable (`status=failed`,
  `stop_reason=elasticsearch_required`), same as Mode 3 and the pipeline gate.
- **Boundary**: agents never stage or approve. Candidates stage as DRAFT only
  through the examiner action `nexus mode2 stage` / `POST /mode2/run/stage`,
  which requires real audit IDs (FD-001) and persists `run_id` /
  `input_call_ids` lineage. Approval stays password-gated in the Approval Desk.

### Mode 3 concurrent multi-agent runtime (2026-09)

`src/nexus/modes/multi_agent.py` is the concurrent layer: a
`StateGraph` with channel reducers (`board: Annotated[list, add_board]`), a
supervisor node (model-chosen seats, deterministic fallback) that uses
LangGraph `Send` to fan out evidence / correlation / pattern seats **in one
superstep**, a join that groups audit-backed claims by
`(subject type, subject value, claim_kind)`, where the subject is the one
the claim's cited rows give (see Finding subject and category), opens
disputes and re-dispatches bounded, and synthesis that turns settled claims
into DRAFT candidates. Each seat's claims get their subject where they enter
the board, so the join never compares the seats' labels. A dispute is a
polarity conflict on one subject and kind: differing wording is not one, and
a claim whose rows name no subject is not compared. The convergence
fingerprint is the same key and polarity, so wording alone does not move it.
The pivot seats follow the subject types (process, address, account, file,
registry). Known gap, pending the operator's decision: a `time_order` claim
keeps its ordering in its value, so two contradictory orderings with the same
polarity are not reported as a dispute. Staging and the cross-mode comparison
use the same subject.
Unresolved disputes are gaps, never findings. One `AuditWriter`/`EventSink`
per run (shared across seats); a run governor caps agents / supersteps / calls
/ seconds; pause / stop / steer apply at superstep boundaries with a
file-based `resume_state`. Surfaces: `nexus mode3`,
`/portal/api/mode3/run*`, and the **Investigation Board** on Agent Run.

Mode 3 convergence uses the full board's questions, every lead, pivots and pending verifier work. Seat context is selected through structured assignments while shared settlements remain visible. Only eligible evidence-backed dispositions settle work or add verifier corroboration to reports. Mandatory facts are built once and passed through final composition as well as the seats. Existing budgets can terminate a run with explicit gaps; they do not convert open work into a verdict.

### Native model effort measurement

`analysis/model_calls.py` binds the existing `TokenMeter` callback and knowledge-record lifecycle to an explicit case and run. All three native run writers persist `model_measurement`; append-only `.trace/model_calls-<run-id>.jsonl` records starts, finishes, failures, input snapshots and resume state with flush/fsync. The initial snapshot records exact indexed family counts and the uncapped lead total. Missing callback support, interrupted calls and resumed unavailable measurement stay explicit. Concurrent seats share the run's synchronized recorder.

The effort trace records invocation counts, prompt-content character counts and elapsed model time, not prompt bodies or provider error bodies. Counts describe client invocations, not billed tokens or provider HTTP attempts. Existing context audits remain separate. Measurement requires no runner wrapper, alternate model or second run lifecycle.

Command capture identity is independent of clock resolution: `case/outputs.py` atomically reserves a stem per invocation and uses it for stdout, stderr and metadata. `case/run_paths.py` owns the shared run-ID/path contract without orchestration dependencies, so the SIFT executor can use it without LangGraph. Explicit case/run identity reaches execution, audit, output-directory preparation and the run-only pull. Retrieval completes before the ledger and gate are finalized. Failed delivery records the actual operator-host transfer failure while preserving the remote command result; the ordinary failure gate applies.

Audit records carry the identity of their resolved case directory. The importer pass names its case in both copied-export and registry-import audit parameters. A named case that contradicts a bound case audit directory is refused before a record is written. Audit entries remain append-only.

Named-run report metadata uses the same explicit run resolution as evidence readers, including while a tools run is uncommitted. Extracted-image catalogs expose citable file metadata; index freshness and source checks include the backing files. Metadata does not establish visual content.

### Finding subject and category

A draft's subject (`entity`) and `category` come from the rows its cited audit calls stored, by one rule for every mode (`src/nexus/langgraph/subject.py`). The Mode 3 join and the cross-mode check read the same subject. The event decides the category. `src/nexus/data/schema/event_categories.yaml` maps each (provider, event id) to a category of the pinned pySigma pipelines; `devtools/knowledge/import_event_categories.py` generates it from the two wheels in `devtools/knowledge/pinned/`, checked by SHA-256. The category chooses the subject field. For process events that is the process, then the account and the host. For network events it is the destination, then the process and the host. For file and registry events it is the path or key, then the process and the host. Other events take the account, then the source address, the process, the file, the registry key and the host, in that order. Subject values are normalized, and placeholder values the logs write for "nothing here" are never a subject.

The duplicate check and the cross-mode comparison both key on (subject type, subject value, category). A claim's identity is never its wording: titles and observations are display text, and they name the subject the rows give when there is one.

Families without ECS subject leaves take their subject from their own columns (`FAMILY_SUBJECT_COLUMNS`): PECmd from `ExecutableName`, prefetch from `Process`, SRUM from `ExeInfo` and then the account. Those rows take the program before the account. Known gaps, stated so nobody reads them as coverage. Logons have no pinned category yet, so they resolve through the account rule. Hayabusa rows carry no provider, so they fall back to their host. Prefetch `Process` is populated on a few rows only, and the memory timeline's free text is not parsed. SRUM `AppId` and `UserId` are numeric table ids, so they are never a subject. Amcache (a GUID key), WER, JSON and CSV rows name no subject, so they have none. PECmd's subject is an NT volume path, which does not equal the EVTX process path for the same file.

## LLM Client Setup

```bash
# Single machine (stdio)
nexus serve

# Single machine (HTTP)
nexus serve --http --port 4508

# Multi-machine
nexus setup client --sift 10.0.0.2:4508 --windows 10.0.0.5:4508
# Generates .mcp.json + settings.json with deny rules protecting case files
```

For agent integrations, agent-only guidance lives at the repo root
(`AGENTS.md`, `FORENSIC-DISCIPLINE.md` — gitignored, local only).
`AGENTS.md` is the canonical agent reference; `FORENSIC-DISCIPLINE.md`
is the human-readable mirror of the FD-001..007 rules whose
authoritative source is `src/nexus/data/knowledge/discipline/rules.yaml`
(queryable via the `get_rules()` MCP tool).
