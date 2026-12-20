# DFIR-Nexus

<p align="center">
  <img src="assets/dfir-nexus-logo.svg" alt="DFIR-Nexus Logo" width="600">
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

## Overview

**DFIR-Nexus** is an open-source digital forensics and incident response (DFIR) orchestration platform and investigation cockpit developed within the [CADRE](https://github.com/Ganron007/CADRE) programme. It unifies host IR collection, deterministic forensic parsers (Zimmerman `.NET 10`, Hayabusa, Chainsaw, Volatility 3, KAPE, SIFT, Velociraptor), Elasticsearch `9.6.0` search, AI-assisted analysis, and cryptographically signed human sign-off.

> [!IMPORTANT]
> **Forensic Integrity Guarantee**
> - **Tamper-Evident Ledger:** Every tool run, query, and finding appends to an **HMAC-SHA256 audit chain**.
> - **Cryptographic Approval:** Findings remain **DRAFT** until signed by an examiner (**PBKDF2-HMAC, 600,000 iterations**).
> - **Read-Only AI Boundary:** Models and agents can query, cite, and draft; they **cannot** approve, alter, or delete findings.
> - **Offline-First:** Zero telemetry — case state, indices, and models stay inside your local perimeter.

---

## How It Works & Investigation Modes

<p align="center">
  <img src="assets/dfir-nexus-architecture.svg" alt="DFIR-Nexus v1.0.0 Architecture and Investigation Spine" width="960">
</p>

Every investigation follows one deterministic spine — **`Stage 0 Collect → SHA-256 Register → N1–N8 Spine → Cryptographic Sign-Off & Report`** — backed by dual storage (**SQLite `cases.db`** as canonical single source of truth, **Elasticsearch `9.6.0`** for uncapped `search_after` acceleration; Mode 1 retains a CSV fallback offline).

- **Mode 1 — LLM Guided Desk:** Interactive steering where the examiner directs questions, live ES queries return cited rows, and drafts stage from chat or bookmarked hits (`/steer`).
- **Mode 2 — Multi-Role Supervisor:** LangGraph supervisor plans sequential work orders mapped to 37 forensic skills; scoped read-only workers execute and verify claims against raw rows before examiner staging (`/agent-run`).
- **Mode 3 — Concurrent Multi-Agent Swarm:** Synchronized seats fan out across evidence families, publish audit-backed claims and formal disputes on a shared Investigation Board, and run bounded settle cycles (`/agent-run`).

See [Docs/NEXUS-MODE.md](Docs/NEXUS-MODE.md) for the full comparison table and N1–N8 stage breakdown.

---

## Examiner Cockpit (Web UI)

<p align="center">
  <img src="assets/dfir-nexus-ui.png" alt="DFIR-Nexus Examiner Cockpit Web UI" width="920">
</p>

Served locally at `http://127.0.0.1:4508/portal`, the React SPA walks examiners through one cohesive loop: **Case Setup → Evidence & Briefing → Explore / Entities / Timeline → Steer Chat / Agent Run → Workbench & Findings → Approval Desk → Report & Transparency**. Full 9-desk breakdown in [Docs/guide.md](Docs/guide.md).

---

## Quickstart

### 4-Layer Setup Map

| Layer | Purpose | Entry point |
|---|---|---|
| **Layer 0** | Host prerequisites: Python 3.12+, Node 22 (source UI build only), Docker/Compose (optional), `.NET 10` (Zimmerman) | Check `python --version`, `node --version`, `docker compose version` |
| **Layer 1** | Core CLI/MCP/Portal install, `.env`, SPA build when needed, loopback-bound Elasticsearch `9.6.0` | Setup script, GitHub Release `.whl`, or `docker compose up --build -d` |
| **Layer 2** | Opt-in forensic & IR tool packs (Zimmerman `.NET 10`, Hayabusa, Sysinternals, Stage 0 collectors, Linux pack) | Windows: `-WithTools -WithCollect` · Linux/SIFT: `--with-tools` |
| **Layer 3** | Optional multi-machine SIFT executor, Velociraptor (`:8002`), and external MCP client wiring | `nexus sift setup` · `nexus setup client` |

```bash
# Path A — Source checkout / release tarball (recommended)
.\setup-windows.ps1                                              # Windows (PowerShell 7+)
./setup-linux.sh                                                 # Linux / SIFT (or ./setup-macos.sh)

# Path B — Pre-built GitHub Release wheel (no Node.js required; not on PyPI)
python -m pip install "dfir_nexus-1.0.0-py3-none-any.whl[all]"

# Path C — Docker Compose (zero host Python, Node, or ES; set 3 secrets in .env first)
docker compose up --build -d

# Launch Examiner Portal (:4508/portal) & MCP server (:4508/mcp)
nexus serve --http
nexus portal
```

Full prerequisites, install options, Elasticsearch `9.6.0` auth/upgrade safety, two-layer RAG, and forensic tool packs: **[Docs/SETUP.md](Docs/SETUP.md)**. Step-by-step case walkthrough: **[Docs/guide.md](Docs/guide.md)**.

---

## Capabilities Snapshot

- **Scale:** **128 Windows / 125 Linux MCP tools**, **129 CLI commands/groups**, and **50 registered importers across 41 sources** (EVTX, MFT, Prefetch, Registry, SRUM, Memory, PCAP/Zeek/Suricata/NetFlow, Syslog/UFW/Auditd, Email, CloudTrail/S3/Azure/M365).
- **Tool Orchestration:** Zimmerman `.NET 10` (SHA-256 pinned), Hayabusa, Chainsaw, Suzaku, Zircolite, Volatility 3, Sysinternals, KAPE (manual), Velociraptor, and Stage 0 live collectors — see [tools/README.md](tools/README.md).
- **Threat Intelligence:** **10 integrated providers** (ThreatFox, MalwareBazaar, URLhaus, Yaraify, MISP, OTX, Shodan, VirusTotal, AbuseIPDB, CrowdStrike).
- **Two-Layer RAG:** ChromaDB (`BAAI/bge-base-en-v1.5`) combining **22,268 upstream records / 67 sources** ([`AppliedIR/sift-mcp`](https://github.com/AppliedIR/sift-mcp)) with a local DFIR-Nexus framework delta (**ITM v2.13**, **ATT&CK v20.0** detection strategies, **ATLAS v5.6**, **MBC v3** — **+1,832 docs** via `nexus data build-rag-delta`).

---

## Verification

- **4,892 Python tests passed (0 failed, 53 skipped)** — hermetic pytest suite (`tests/conftest.py`).
- **8/8 CI script suites passed (324 checks total: 209 across 7 module suites + 115 functional audit)**.
- **260 Vitest unit & journey tests passed (46 files)** — plus Playwright E2E and WCAG 2.1 AA checks.
- **Clean static & supply-chain audits:** Ruff, TypeScript/ESLint, CSS style budget, `pip_audit_check.py` (0 unignored), `npm audit` (0 vulnerabilities).

---

## Documentation Map

- **[Docs/SETUP.md](Docs/SETUP.md)** — Prerequisites, Path A/B/C install, ES `9.6.0`, RAG delta, tool packs, and VM wiring.
- **[Docs/NEXUS-MODE.md](Docs/NEXUS-MODE.md)** — Mode 1/2/3 comparison, N1–N8 investigation spine, and operator mental model.
- **[Docs/guide.md](Docs/guide.md)** — Examiner Cockpit desks and step-by-step investigation walkthrough.
- **[Docs/ARCHITECTURE.md](Docs/ARCHITECTURE.md)** — Trust boundaries, modular routers, audit chain, and tool architecture.
- **[Docs/CLI.md](Docs/CLI.md)** — Exhaustive `nexus` CLI command reference.
- **[Docs/API-CONTRACT.md](Docs/API-CONTRACT.md)** — Examiner Portal REST API & auth contract.
- **[Docs/FAQ.md](Docs/FAQ.md)** — Common questions and troubleshooting.
- **[tools/README.md](tools/README.md)** — External forensic binary layout and fetch scripts.
- **[CONTRIBUTING.md](CONTRIBUTING.md)** & **[SECURITY.md](SECURITY.md)** — Local test commands, PR checklist, and vulnerability reporting.
- **[rules.yaml](src/nexus/data/knowledge/discipline/rules.yaml)** — Authoritative forensic discipline rules (`FD-001`–`FD-007`).

---

## License & Attribution

MIT License — see [LICENSE](LICENSE). The upstream RAG index (`ir_knowledge`) and Windows triage baselines are provided by [Applied Incident Response](https://github.com/AppliedIR/sift-mcp); external forensic tools remain the property of their respective authors. Copyright (c) 2026 DFIR-Nexus contributors.
