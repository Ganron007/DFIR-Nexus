# DFIR-Nexus

<p align="center">
  <img src="assets/dfir-nexus-logo.svg" alt="DFIR-Nexus Logo" width="620">
</p>

<p align="center">
  <strong>One audit chain. One unified process. AI-assisted. Examiner-approved.</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-green.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/Release-v1.0.0-success.svg" alt="Release: v1.0.0">
  <img src="https://img.shields.io/badge/Python%20Tests-4892%20passed-blue.svg" alt="Python Tests: 4892 passed / 53 skipped">
  <img src="https://img.shields.io/badge/UI%20Tests-260%20Vitest%20passed-blue.svg" alt="UI Tests: 260 passed">
  <img src="https://img.shields.io/badge/MCP%20Tools-128%20Win%20%7C%20125%20Linux-purple.svg" alt="MCP Tools: 128 Win | 125 Linux">
  <img src="https://img.shields.io/badge/Architecture-Offline--First-orange.svg" alt="Architecture: Offline-First">
</p>

---

## Executive Overview

**DFIR-Nexus** is an enterprise-grade digital forensics and incident response (DFIR) integration layer and investigation cockpit. Developed as part of the [CADRE](https://github.com/Ganron007/CADRE) platform programme, DFIR-Nexus consolidates disparate forensic tools—including Eric Zimmerman's tools, SIFT, Volatility 3, Hayabusa, KAPE, and Velociraptor—into a single, cryptographically verifiable investigation lifecycle.

By unifying evidence acquisition, deterministic parsing, high-throughput search, and AI-assisted hypothesis generation, DFIR-Nexus eliminates manual correlation bottlenecks while enforcing an unbreakable **human-in-the-loop (HITL) chain of custody**.

> [!IMPORTANT]
> **Forensic Integrity & Audit Guarantee**
> - **Tamper-Evident Ledger:** Every tool execution, query, and finding is appended to an immutable **HMAC-SHA256 audit chain**.
> - **Cryptographic Approval:** Findings remain **DRAFT** until signed by an examiner using **PBKDF2-HMAC (600,000 iterations)**.
> - **Hardened AI Boundary:** AI models and automated agents can query, cite, and draft; they **cannot** approve, alter, or delete findings.
> - **Air-Gapped & Offline-First:** Zero external telemetry. All forensic state, indices, and models operate within your local perimeter.

---

## Why DFIR-Nexus?

Modern forensic investigations suffer from extreme tooling fragmentation:
- Analysts juggle dozens of CLI utilities (MFTECmd, Hayabusa, Chainsaw, Volatility, PECmd, Plaso), producing disjointed CSVs and logs.
- Correlating millions of events under incident response pressure leads to cognitive fatigue, missed leads, and audit vulnerabilities.
- Traditional "AI for DFIR" solutions attempt to replace core parsers with hallucinations or bypass chain-of-custody requirements.

**DFIR-Nexus solves this through structured orchestration:**

```text
 ┌─────────────────┐     ┌──────────────────┐     ┌────────────────────────┐     ┌──────────────────┐
 │  Stage 0 Collect│ ──▶ │ Custody Register │ ──▶ │  N1–N8 Unified Spine   │ ──▶ │ Cryptographic    │
 │  (Host-native)  │     │ (SHA-256 Hashed) │     │ (Parse, Index, Invest) │     │ Sign-off & Report│
 └─────────────────┘     └──────────────────┘     └────────────────────────┘     └──────────────────┘
```

1. **Host-Native IR Collection (CLI):** Lightweight, zero-model collection across current Windows and modern Linux targets.
2. **Cryptographic Registration:** Pre-analysis SHA-256 hashing locks evidence immutability.
3. **Deterministic Tool Lane:** Proven forensic binaries parse raw evidence into structured schemas before any AI touches it.
4. **Examiner Cockpit & Dual Storage:** A high-speed React workspace backed by SQLite (single source of truth) and Elasticsearch (log search acceleration).
5. **Flexible Investigation Depths:** Three purpose-built modes tailored to operator preference, from interactive steer chat to autonomous multi-agent teams.

---

## The Three Investigation Modes

DFIR-Nexus supports three distinct analytical control depths over the same underlying evidence. Selected at case initialization, each mode provides strict audit isolation and tailored automation depth:

| Dimension | Mode 1: LLM Guided Desk | Mode 2: Multi-Role Supervisor | Mode 3: Concurrent Multi-Agent Swarm |
| :--- | :--- | :--- | :--- |
| **Operator Model** | **Interactive Steering** — Examiner directly directs hypotheses and questions in real time. | **Supervised Work Orders** — Examiner reviews and assigns structured analytical objectives. | **Autonomous Collaboration** — Examiner oversees a concurrent multi-agent team collaborating on a shared board. |
| **How It Works** | Natural-language conversation where the LLM translates examiner questions into typed queries against Elasticsearch (or deterministic CSV fallback offline), retrieves exact hits, and proposes cited answers. | LangGraph supervisor plans sequential work orders mapped to forensic skills; specialized read-only roles execute bounded ES queries and verify claims against raw rows before staging. | Concurrent agent team fans out across evidence families in synchronized supersteps; seats publish audit-backed claims onto a shared board, open formal disputes, and run bounded settle cycles. |
| **Runtime Architecture** | Examiner + LLM Scribe (direct tool-calling agent loop) | LangGraph Supervisor orchestrating sequential role workers | Concurrent Multi-Seat Swarm (Evidence, Correlation, Pattern, Memory, Verifier) |
| **Execution Flow** | Conversational chat stream with live ES query pushdown (or CSV fallback) and cited rows | Sequential pipeline: Director → Evidence / Correlation / Pattern Workers → Verifier → Synthesis | Synchronized parallel supersteps with claims, disputes, and settle cycles on the shared board |
| **Dispute Resolution** | Handled directly in interactive examiner chat dialog | Dedicated Verifier role confirms, infers, or refutes candidate findings against evidence rows | Shared Investigation Board opens formal disputes, conducts targeted verification passes, and preserves unresolvable gaps honestly |
| **Candidate Staging** | Staged as DRAFT findings directly or from bookmarked hits in Workbench / Analysis | Examiner reviews and stages verified candidate work orders into DRAFT findings | Examiner inspects settled board claims and stages them into DRAFT findings |
| **Best Suited For** | Rapid incident triage, targeted hypothesis testing, and offline-capable exploration | Structured methodology compliance, deep single-host forensics, and repeatable casework | Complex multi-source campaigns, large host acquisitions, and lateral movement correlation |
| **Primary UI Surface** | **Steer Chat** & **Analysis** (`/portal/app/case/<id>/steer`) | **Agent Run** & **Analysis** (`/portal/app/case/<id>/agent-run`) | **Investigation Board** & **Analysis** (`/portal/app/case/<id>/agent-run`) |

---

## Architecture & The N1–N8 Investigation Spine

DFIR-Nexus organizes the entire investigative lifecycle into the deterministic **N1–N8 Investigation Spine**:

<p align="center">
  <a href="assets/dfir-nexus-architecture.svg">
    <img src="assets/dfir-nexus-architecture.svg" alt="DFIR-Nexus Architecture & Investigation Spine" width="1000">
  </a>
</p>

### The N1–N8 Investigation Stages

| Phase | Stage | Description | Technology |
| :---: | :--- | :--- | :--- |
| **N1** | **Intake & Scope** | Ingest investigation scope, incident time windows, key entities, and hypotheses. | SQLite / `CASE.yaml` |
| **N2** | **Deterministic Parse** | Execute mandatory parser lane against all registered host & log artifacts (EVTX, Prefetch, MFT, SRUM, Registry, Memory, PCAP, Email, Syslog/UFW, Cloud). | Zimmerman, Hayabusa, Chainsaw, Volatility 3, tshark, 50 Importers |
| **N3** | **Index & Map** | Bulk-index normalized records into per-case schemas with timestamp authority (`ts_raw`, `ts_precision`). | Elasticsearch (`nexus-es`) / SQLite |
| **N4** | **Attack Needle Query** | Scan for MITRE ATT&CK techniques, LOLBAS patterns, and keyword pivots. | DSL Query Pushdown / Aggregations |
| **N5** | **AI Interpretation** | Analyze retrieved hits, correlate cross-artifact signals, and synthesize DRAFT findings with row citations. | Mode 1 (LLM) / Mode 2 / Mode 3 |
| **N6** | **Examiner Sign-Off** | Cryptographic review and HMAC password sign-off (DRAFT → APPROVED). | PBKDF2-HMAC (3-strike lockout) |
| **N7** | **Timeline Synthesis** | Construct unified per-family multi-lane timelines with brush-zoom filtering. | Elastic / Canvas Timeline |
| **N8** | **Forensic Export** | Compile court-ready reports and structured bundles strictly from APPROVED findings. | Markdown, HTML, DOCX, STIX 2.1, ZIP |

---

## Storage & Search Architecture

DFIR-Nexus implements a dual-layer storage model separating forensic provenance from high-throughput query acceleration:

```
┌────────────────────────────────────────┐     ┌────────────────────────────────────────┐
│     SQLite Case Ledger (SSoT)          │     │    Elasticsearch Cluster (N3 Engine)   │
├────────────────────────────────────────┤     ├────────────────────────────────────────┤
│ • Case Metadata & Scope                │     │ • Normalized Event Indexing (N3)       │
│ • Registered Evidence SHA-256 Hashes   │     │ • DSL & Field Filter Query Pushdown    │
│ • DRAFT & APPROVED Finding States      │     │ • Native Aggregations & Histogram Paging│
│ • HMAC-SHA256 Verification Audit Chain │     │ • Authenticated (Basic / API Key / TLS)│
│ • Timeline Events & Investigator TODOs │     │ • Paged search_after (Zero Record Caps)│
└────────────────────────────────────────┘     └────────────────────────────────────────┘
```

- **Forensic State & Ledger (SQLite):** Permanent single source of truth. Offline-first, zero external dependencies. Survives index rebuilds.
- **Search Backend (Elasticsearch):** High-scale query acceleration. Indexes millions of rows without row caps or truncation. If Elasticsearch is offline, Mode 1 falls back to deterministic CSV processing; agentic modes cleanly enforce availability.

---

## Examiner Cockpit (Web UI)

DFIR-Nexus features a modern, responsive **Examiner Cockpit** built with React, Vite, Radix UI, and modular CSS design tokens, served locally via `nexus serve --http` at `http://127.0.0.1:4508`:

<p align="center">
  <img src="assets/dfir-nexus-ui.png" alt="DFIR-Nexus Examiner Cockpit & Investigation Spine UI" width="950">
</p>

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

## Quickstart

### 4-Layer Setup Map

| Layer | Purpose | Start here |
|---|---|---|
| **Layer 0 — Host prerequisites** | Python 3.12+, Node 22 for source UI builds, Docker/Compose only if used, plus platform tools such as .NET 10 for Zimmerman or SIFT/Volatility for Linux lanes. | Confirm `python --version`, `node --version`, and `docker compose version`; install only the tool families you need. |
| **Layer 1 — Core platform + ES 9.6.0** | Install the CLI/MCP/Portal, create `.env`, build the SPA when needed, and connect or auto-provision Elasticsearch 9.6.0. | `.\setup-windows.ps1`, `./setup-linux.sh`, `./setup-macos.sh`, a pre-built wheel, or `docker compose up --build -d`. |
| **Layer 2 — Forensic & IR tool packs (opt-in)** | Add Windows Zimmerman/.NET 10 + Hayabusa/Sysinternals, Stage 0 IR collectors, or the Linux/SIFT parser pack. KAPE remains manual-only under `tools/windows/kape/`. | Windows: `setup-windows.ps1 -WithTools -WithCollect`; standalone `pwsh -File devtools/runbook/zimmerman_net10.ps1 -Install`, `pwsh -File tools/fetch-windows-tools.ps1`, `pwsh -File tools/fetch-ir-collect.ps1`. Linux/SIFT: `./setup-linux.sh --with-tools` or `bash tools/fetch-linux-tools.sh`. |
| **Layer 3 — Multi-machine SIFT / Velociraptor / MCP client wiring** | Connect a remote SIFT executor and generate the examiner MCP client configuration. | `nexus sift setup`, `nexus setup client`; remote executor: `./setup-linux.sh --with-tools --skip-es --skip-frontend` then `nexus serve --http --host 0.0.0.0 --port 4508 --executor-only`. |

### Hard prerequisites

- **Python 3.12+** with pip/venv.
- **Elasticsearch 9.6.0** for Mode 2/3, N3 indexing, and the ES timeline. The setup scripts or Compose can start a local single-node instance; Mode 1 retains a CSV fallback without ES.
- **Node.js 22 LTS + npm** only when building the portal from a source clone. Pre-built wheels already contain the SPA and do not need Node.
- **Docker Engine/Desktop + Compose v2** only if you want automatic local Elasticsearch or the containerized stack. An external ES cluster is equally valid.

Optional add-ons: an OpenAI-compatible LLM endpoint/key for AI investigation, ChromaDB RAG and triage baseline downloads, Windows Zimmerman/.NET 10 + Hayabusa, or Linux/SIFT/Volatility 3 tools for the lanes you use.

### 1. Installation

```bash
# Windows (PowerShell 7+)
.\setup-windows.ps1

# Linux / SIFT (Bash)
./setup-linux.sh

# macOS (Bash)
./setup-macos.sh

# Manual editable install from a fresh clone (frontend/dist is not required):
pip install -e ".[all]"

# Pre-built wheel (no Node.js required):
python -m pip install "dfir_nexus-1.0.0-py3-none-any.whl[all]"
```

The setup scripts copy `.env.example` to `.env` only when absent, build the SPA
when needed, probe/auto-start `nexus-es`, check RAG/triage data, run `nexus init`,
and finish with a READY/OPTIONAL summary. Existing flags remain supported:
`-NoVenv`/`--no-venv`, `-SkipInit`/`--skip-init`,
`-SkipPassword`/`--skip-password`; new controls are
`-SkipFrontend`/`--skip-frontend`, `-SkipEs`/`--skip-es`,
`-SkipData`/`--skip-data`, `-NonInteractive`/`--non-interactive`,
`-WithTools`/`--with-tools`, and Windows `-WithCollect`. Tool packs are opt-in;
setup never launches a monolithic forensic-suite download by default.

### 2. Containerized stack (optional)

```bash
cp .env.example .env
# Set independent NEXUS_AUDIT_SECRET, NEXUS_PORTAL_PASSWORD, and
# NEXUS_BEARER_TOKEN values in .env before starting a non-loopback server.
docker compose up --build -d
```

Compose starts Elasticsearch `9.6.0` with a persistent `nexus-es-data` volume,
waits for its healthcheck, then starts Nexus with `NEXUS_ES_URL=http://elasticsearch:9200`.
An existing `nexus-es` container is started as-is by the setup scripts, never
silently re-imaged. Do not reuse an Elasticsearch 8.17.4 data volume with 9.6.0;
see the upgrade note in [Docs/SETUP.md](Docs/SETUP.md#4b-elasticsearch-n3-index-mode-23-timeline).

### 3. Configuration & preflight

```bash
nexus config --examiner "Jane Doe"
nexus config --setup-password
nexus config env NEXUS_ES_URL=http://127.0.0.1:9200   # wheel/manual installs
nexus data download-rag                              # optional
nexus data download-triage                           # optional
nexus doctor                                        # READY vs OPTIONAL inventory
```

For AI modes, set `NEXUS_LLM_MODEL`, `NEXUS_LLM_BASE_URL`, and
`NEXUS_LLM_API_KEY` in `.env`. See [Docs/SETUP.md](Docs/SETUP.md) for the full
prerequisite matrix, authenticated ES, external tools, and multi-machine wiring.

### 4. Investigation Walkthrough

```bash
# Step 1: Collect live forensic pack (CLI, freeze first; optional for import-only cases)
nexus collect run --os windows --host 192.168.1.50 --user analyst --identity ~/.ssh/id_rsa

# Step 2: Initialize Case and Register Evidence (Custody Gate)
nexus case init "Incident-2026-Alpha"        # Prints and activates CASE-XXXXXXXX
nexus evidence register /path/to/evidence.raw --case CASE-XXXXXXXX -d "Target Host Disk"

# Step 3: Run Deterministic Parsers (N2) & Index (N3, when Elasticsearch is configured)
nexus pipeline --mode tools --from-case CASE-XXXXXXXX

# Step 4: Launch Web Cockpit or Investigate via CLI (Modes 1 / 2 / 3)
nexus serve --http                           # Starts Cockpit (:4508/portal) & MCP (:4508/mcp)
nexus portal                                 # Opens browser to http://127.0.0.1:4508

# Or run Modes 1 / 2 / 3 and compare results via CLI:
nexus case ask CASE-XXXXXXXX -q "Did PowerShell execute encoded commands?"
nexus interpret --case CASE-XXXXXXXX         # Mode 1 full interpretation
nexus mode2 run --case CASE-XXXXXXXX -q "Investigate suspected compromise"
nexus mode3 run --case CASE-XXXXXXXX -q "Investigate suspected compromise"
nexus cross-mode --case CASE-XXXXXXXX        # Compare stored Mode 1/2/3 findings

# Step 5: Cryptographic Examiner Sign-Off & Report Export
nexus approve --case CASE-XXXXXXXX --examiner "Jane Doe" F-001
nexus report generate --case CASE-XXXXXXXX --profile dfir -s report.md
```

---

## Forensic Tools & Integrations

DFIR-Nexus bundles and orchestrates **128 Windows and 125 Linux MCP tools**, **129 CLI commands/groups**, and **50 registered importers across 41 sources**:

- **Windows Forensic Spine:** MFTECmd, EvtxECmd, PECmd, LECmd, JLECmd, SBECmd, RBCmd, SrumECmd, RECmd, AmcacheParser, AppCompatCacheParser, WxTCmd, SQLECmd (`62` catalog entries).
- **Triage & Detection:** Hayabusa, Chainsaw, Suzaku, Zircolite, DeepBlueCLI, PersistenceSniper, Sysinternals (`autorunsc`, `sigcheck`).
- **Memory Analysis:** Volatility 3, MemProcFS integration.
- **Network & Log Ingestion:** `tshark` PCAP extraction, Zeek logs, Suricata EVE alerts, `nfdump` NetFlow, Linux Syslog / UFW netfilter / Auditd, Email (`.eml` + routing/auth headers), CloudTrail, AWS S3 server access logs, Azure, and M365.
- **Live Host Collection (Stage 0):** KAPE, Velociraptor (`CADRE.Hunts.IRTriage` / `LinuxIRTriage`), UAC, POSIX volatile, DFIR-ORC, Kansa.
- **Threat Intelligence:** Direct integrations with 10 TI providers (ThreatFox, MalwareBazaar, URLhaus, Yaraify, MISP, OTX, Shodan, VirusTotal, AbuseIPDB, CrowdStrike).
- **Forensic RAG:** Two-layer ChromaDB repository (`BAAI/bge-base-en-v1.5`) combining **22,268 upstream records / 67 sources** ([`AppliedIR/sift-mcp`](https://github.com/AppliedIR/sift-mcp)) with a local DFIR-Nexus framework delta (**ITM v2.13**, **ATT&CK v20.0** detection strategies, **ATLAS v5.6**, **MBC v3** capa/YARA mappings — +1,832 docs in baseline delta, built via `nexus data build-rag-delta`).

---

## Engineering Rigor & Verification

The DFIR-Nexus platform adheres to strict software and forensic engineering disciplines:

```
[✓] Hermetic Test Suite:    4,892 Python tests passed (0 failed, 53 skipped)
[✓] Script & Audit Suites:  8 CI script suites (324 checks total: 209 across 7 module suites + 115 functional audit)
[✓] Frontend Test Suite:    260 Vitest unit & journey tests passed (46 files)
[✓] E2E & Accessibility:    7/7 Playwright journey steps & 11/11 WCAG 2.1 AA a11y checks
[✓] Style Budget & Lint:    Ruff clean, TypeScript clean, zero CSS token/color violations
```

Run tests locally:
```bash
# Run backend pytest suite
pytest

# Run frontend Vitest suite
cd frontend && npm test

# Run full functional audit
python tests/functional_audit.py
```

---

## Documentation Map

Detailed operational guides and architectural specifications are located in [`Docs/`](Docs/):

* 🧭 **[Docs/NEXUS-MODE.md](Docs/NEXUS-MODE.md):** Complete operator loop, mental model, and investigation modes.
* 📚 **[Docs/guide.md](Docs/guide.md):** Step-by-step forensic investigation manual.
* ⚙️ **[Docs/SETUP.md](Docs/SETUP.md):** Environment variables, Elasticsearch authentication, and VM topology.
* 🔬 **[Docs/ARCHITECTURE.md](Docs/ARCHITECTURE.md):** Deep architectural blueprints, trust boundaries, and tool index.
* 💻 **[Docs/CLI.md](Docs/CLI.md):** Exhaustive command-line interface reference.
* ⚖️ **[rules.yaml](src/nexus/data/knowledge/discipline/rules.yaml):** Authoritative forensic discipline rules (`FD-001` to `FD-007`) and provenance scoring.
* 🔌 **[Docs/API-CONTRACT.md](Docs/API-CONTRACT.md):** Examiner Portal REST API & auth contract.
* ❔ **[Docs/FAQ.md](Docs/FAQ.md):** Frequently asked questions and troubleshooting.

---

## License & Attribution

Distributed under the **MIT License**. See [LICENSE](LICENSE) for full terms.

* The upstream **RAG index** (`ir_knowledge`: 22,268 records / 67 sources) and Windows triage baselines are developed by [Applied Incident Response](https://github.com/AppliedIR/sift-mcp) under the MIT License; DFIR-Nexus layers a local compiled framework delta (`ir_knowledge_extra`) via `nexus data build-rag-delta`.
* Core forensic utilities (Zimmerman tools, Hayabusa, Volatility, Velociraptor) remain the intellectual property of their respective authors.

> Copyright (c) 2026 DFIR-Nexus contributors.
