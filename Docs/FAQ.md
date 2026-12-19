# DFIR-Nexus — FAQ

## General

**Q: What is DFIR-Nexus?**
A: A unified DFIR investigation platform that wraps your existing forensic tools behind MCP servers, enforces a cryptographic audit chain, and requires human approval before findings become final.

**Q: Do I need an LLM?**
A: No. Live IR (`nexus collect`), Register, N2 parsers (`nexus pipeline --mode tools`), the CLI, and the Examiner Portal work without any LLM. An LLM is optional at interpret: it narrates retrieved hits. It cannot approve findings. The agentic modes (Mode 2 — multi-role, Mode 3 — multi-agent) need a configured model and Elasticsearch, but every action is a read-only audited tool call, findings stage as DRAFT only when the examiner clicks **Stage DRAFTs**, and approval stays password-gated.

**Q: What are the three modes now?**
A: Final modes (stored 1/2/3): **Mode 1 — LLM** (examiner desk, steer chat with live Elasticsearch retrieval, coverage/interpretation — `/mode1/chat`); **Mode 2 — Multi-role** (one work order at a time — `nexus mode2`, `/mode2/run`, Agent Run); **Mode 3 — Multi-agent** (concurrent seats on a shared claim board — `nexus mode3`, `/mode3/run`, Investigation Board). Pre-rename cases alias on read (old 1/2 → LLM, old 3 → multi-role, old 4 → multi-agent).

**Q: What is Mode 2 (multi-role) and how is it controlled?**
A: A LangGraph supervisor plans work orders from your question and the indexed evidence families (with KB-cited skill steps attached), runs them one at a time through scoped read-only roles, verifies findings against the cited rows (confirmed / inferred / refuted), appends bounded follow-up rounds, and synthesizes DRAFT candidates. You can pause, steer, stop, re-attach and stage from the **Agent Run** page (`/portal/app/agent-run`) or `nexus mode2`; agents cannot stage or approve. See [NEXUS-MODE.md](NEXUS-MODE.md) and [guide.md](guide.md).

**Q: What is Mode 3 (multi-agent)?**
A: The concurrent runtime (`nexus mode3` / Investigation Board). A model supervisor chooses seats; evidence (one per family), correlation and pattern run in the same superstep, each publishing audit-backed claims on a shared board. A join opens disputes on conflicts and can re-dispatch bounded; unresolved disputes stay gaps, never findings. Same rules: read-only tools, every call audited, DRAFT-only, examiner stages and approves.

**Q: How does Mode 1 query my evidence?**
A: The LLM plans an **N4 query**; the server executes it against the case's Elasticsearch index — field filters push down to structured keyword fields (`host`/`user`/`event_id` + parsed columns under `fields.*`) and counting questions use **ES-native aggregations** (the deterministic CSV backend returns identical results). The LLM then answers from the actual rows with citations. Simple list/IOC questions take a deterministic fast path (~2 ms planning). Every query is audit-logged, runs against the active case only, and the steering loop never writes or approves findings.

**Q: What OS does it run on?**
A: Windows, Linux, macOS. The `nexus serve` server runs on any. MCP tools (SIFT, Windows, Velociraptor) are available based on what you have installed on each host.

**Q: Is it open source?**
A: Yes. MIT license.

---

## Installation

**Q: What do I need before installing?**
A: Python 3.12+, Git, and optionally PowerShell 7+ (Windows). See [SETUP.md](SETUP.md) for per-OS prerequisites.

**Q: How do I install?**
A: From a source checkout or release tarball: `.\setup-windows.ps1` (Windows), `./setup-linux.sh` (Linux), or `./setup-macos.sh` (macOS). From a GitHub Release wheel (no Node.js needed): `python -m pip install "dfir_nexus-1.0.0-py3-none-any.whl[all]"`. DFIR-Nexus is not on PyPI. See [SETUP.md](SETUP.md).

**Q: What's the difference between `[all]`, `[rag]`, `[triage]`, etc.?**
A: `[all]` installs everything. Subsets let you skip what you don't need:
- `[http]` — web server for Portal
- `[rag]` — ChromaDB + sentence-transformers (~600 MB)
- `[triage]` - zstandard (~2 GB baseline DBs)
- `[pipeline]` - LangGraph + LangChain for the LLM investigation pipeline
- `[opencti]` — OpenCTI client
- `[encrypt]` — encryption for export bundles

**Q: Where is my data stored?**
A: `~/.nexus/` — cases, config, passwords, audit log, data (RAG/triage indices). Nothing phones home.

---

## Cases & Findings

**Q: What's a case?**
A: A container for one investigation. Holds findings, evidence, timeline events, TODOs, IOCs, and audit entries.

**Q: Can I work on multiple cases simultaneously?**
A: Yes. CLI commands require an explicit `--case CASE-XXXXXXXX` flag so nothing ever mutates an unintended case (`nexus case activate` updates the active pointer used as fallback for single-case MCP/Portal workflows, and the SPA also passes `X-Nexus-Case`).

**Q: What's a finding?**
A: A structured observation — title, description, severity (INFORMATIONAL/LOW/MEDIUM/HIGH/CRITICAL), MITRE technique IDs, linked audit trail entries. Always starts as DRAFT.

**Q: Why are findings created as DRAFT?**
A: To enforce HITL. An LLM or automated tool can propose findings but cannot approve them. A human examiner must review and approve.

**Q: What happens if I approve a finding?**
A: The finding is PBKDF2-HMAC signed using your case password. It moves to APPROVED and appears in reports. The signature is independently verifiable.

**Q: Can the LLM approve findings?**
A: No. Approval requires the case password (PBKDF2-SHA256 hashed). The LLM never sees the password. CLI and Portal approval is human-only.

**Q: What if I enter the wrong approval password?**
A: 3 wrong attempts lock the finding for 15 minutes. A correct attempt resets the counter.

---

## Evidence & Audit

**Q: How does evidence registration work?**
A: `nexus evidence register /path/to/file`. Computes SHA-256, stores metadata. `nexus evidence verify` re-computes and compares. `nexus evidence lock` makes files read-only.

**Q: What's the audit chain?**
A: Every action (tool run, finding record, approval) is appended to an HMAC-SHA256 chain. Each entry links to the previous one via its hash. Tampering with any entry breaks the chain — detected on `nexus review verify`.

**Q: Can I prove my findings haven't been tampered with?**
A: Yes. The audit chain plus the per-finding HMAC entry in the verification ledger provide cryptographic proof. Run `nexus review verify` and `verify_approval_signatures()`.

---

## Tools & Data

**Q: What forensic tools does DFIR-Nexus support?**
A: It wraps your existing tools — NOT replaces them. Supported: SIFT workstation tools, Zimmerman tools, Sysinternals, KAPE, YARA, Volatility 3, Plaso, Hayabusa (N2 parser, not live collect), Velociraptor, Suricata, Zeek, Elastic, and more. 128 MCP tools (Windows) / 125 (Linux).

**Q: Does live collect run Hayabusa / Suzaku / Chainsaw?**
A: No. `nexus collect` is acquire-only (KAPE, wevtutil, Sysinternals, PersistenceSniper, optional Kansa/ORC/memory). Parsers run at **N2** after you register the pack: `nexus pipeline --mode tools`. Collect must not create empty `hayabusa` / `suzaku` / `chainsaw` directories on the target.

**Q: Will there be a UI for collection?**
A: Not for live harvest. Collect stays a portable CLI so you can freeze, SSH/WinRM, and pull a pack without a browser. Examiner Portal covers register, query, interpret, approve, timeline, and report. Ingest and detection share that investigation desk.

**Q: Is Register part of N1–N8?**
A: No. Register is SHA-256 custody (`nexus case init` + `nexus evidence register`). Import-only cases register without collect. Re-running N2 must not re-register. All analysis modes need an existing `case_id`.

**Q: Do I need to install the forensic tools separately?**
A: Yes. DFIR-Nexus discovers tools on your PATH or at configured paths. If SIFT tools are on a VM, point `nexus setup client --sift <ip>:4508`.

**Q: The SIFT lane says the host is unreachable / `:4508` is not listening. Do I restart the VM?**
A: No. `nexus sift setup --case <case>` verifies the host, lays out the case folders **and starts the SIFT-side MCP when `:4508` is not listening** — that is the one command for a stopped server. Restarting the VM is not needed. Check the current state with `nexus sift status --case <case>`; it reports the selection, the evidence paths and reachability.

**Q: Why did a SIFT job come back `WARN` instead of `OK` or `FAIL`?**
A: `WARN` means the job ran and produced output, but a prerequisite was empty — for example a process-list plugin (`malfind`, `dlllist`) when `psscan` saw processes, or a registry key read when the kernel module list is unreadable. That is a **coverage gap, not a finding of absence**: the reason names the population it was compared against, and a `coverage_gap` note is added to the report's coverage section. `FAIL` is still used for a job that exited non-zero or whose saved output was capped — missing evidence is kept separate from evidence you must not trust.

**Q: What's RAG knowledge search?**
A: Semantic search (`BAAI/bge-base-en-v1.5`) over 22,268 upstream records across 67 sources from [`AppliedIR/sift-mcp`](https://github.com/AppliedIR/sift-mcp) (`ir_knowledge`, ~600 MB unpacked) plus the local DFIR-Nexus framework delta (`ir_knowledge_extra`: ITM v2.13, ATT&CK v20.0 detection strategies, ATLAS v5.6, and MBC v3 capa/YARA mappings — +1,832 docs in the baseline delta).

**Q: Do I need to download the RAG index?**
A: It is optional; cases, parsing, and reports work without it. One-time install: `nexus data download-rag` (fetches the upstream bundle and auto-builds the local delta when `[rag]` is installed). To refresh only the local framework delta later: `nexus data build-rag-delta`. Solo Linux/macOS/Windows hosts can all run RAG locally; only remote SIFT executor VMs skip it.

**Q: What's triage validation?**
A: Checks files/processes/services against Windows baselines (KnownGoodDB + ContextDB + RegistryDB). Tells you if something is legitimate, a LOLBin, or suspicious. One-time download: `triage_download()` (~2 GB).

**Q: What data formats can I ingest?**
A: 50 registered importer classes across 41 sources — Suricata, Zeek, Elastic, Splunk, Wazuh, EVTX, Amcache, Shimcache, Shellbags, LNK, Registry, WMI, Volatility 3, Plaso, Hayabusa, KAPE, MISP, OTX, VirusTotal, ThreatFox, AbuseIPDB, CloudTrail, AWS S3 Access Logs, Azure, M365, Auditd, Authlog, Syslog (incl. UFW netfilter), Journald, Bash History, TheHive, IRIS, CyberTriage, sandbox reports, email (.eml + routing/auth headers/HTML), archives, and generic JSONL/CSV/XLSX/config text. Prefetch is parsed via PECmd through run_windows_command.

**Q: Can I search my detection rules?**
A: Yes. Index your Sigma/Hayabusa rules with `detection_sigma_install()`, then search by technique, severity, or keyword. Get MITRE coverage heatmaps and gap analysis.

**Q: Can I use Velociraptor?**
A: Yes. Mock mode works offline (no VR server). Live Stage 0 hunts need examiner `.env` `NEXUS_VR_MCP_URL` (HTTP `:8002`) + `NEXUS_VR_MCP_API_KEY` from the VR server MCP env. Do not point `NEXUS_VR_ENDPOINT` at gRPC `:8001`. Check with `nexus collect tools` (`velociraptor_live: True`). Do not `nexus collect run` until freeze. Steps: [SETUP.md §8](SETUP.md#8-optional-live-velociraptor-hunts-stage-0).

---

## Reports & Export

**Q: What report formats are available?**
A: Markdown, HTML, JSON, STIX 2.0/2.1, CSV, DOCX, ZIP (bundle), SVG (swimlane + asset graph).

**Q: Can I share cases with other analysts?**
A: Yes. Export to JSON/STIX and merge on another DFIR-Nexus instance with `nexus merge bundle.json`.

**Q: Can I send findings to external platforms?**
A: Yes. Built-in exporters for Timesketch (timeline), MISP (attributes), and DFIR-IRIS (case notes). Slack/Teams/Discord/Telegram/SMTP notifications also available.

---

## Troubleshooting

**Q: `record_finding` returns REJECTED with "invalid or missing evidence trail".**
A: You're using fabricated audit_ids. Every finding must reference real audit trail entries from tool runs. Run a tool first, get its audit_id, then reference it in the finding.

**Q: "No active case" error.**
A: Run `nexus case init "Name"` or `nexus case activate CASE-XXX` first.

**Q: MCP tools not showing in my LLM client.**
A: Verify `nexus serve --http` is running and your client config points to the right URL. Use `nexus setup test` to diagnose.

**Q: The audit chain verification fails.**
A: Audit files may have been manually edited or corrupted. Check `~/.nexus/cases/<case-id>/audit/*.jsonl`. Re-import from backup if available.
