# DFIR-Nexus Setup Guide

> **Companion to** [guide.md](guide.md) (examiner workflow) · [CLI.md](CLI.md) (command reference) · [ARCHITECTURE.md](ARCHITECTURE.md) (trust model) · [NEXUS-MODE.md](NEXUS-MODE.md) (operator loop)

This guide takes you sequentially from a clean machine to a running DFIR-Nexus investigation and Examiner Portal.

---

## 0. Which Reader Are You?

| Reader | Goal | Sections needed |
|--------|------|-----------------|
| **Solo Windows examiner** | Local workstation, native Zimmerman / Hayabusa / KAPE lanes | 1 → 2 → 3 → 4 → 5 → 6 → 7a → 10 |
| **Solo Linux / SIFT examiner** | Ubuntu, SIFT VM, or REMnux — all local | 1 → 2 → 3 → 4 → 5 → 6 → 7b → 10 |
| **Solo macOS examiner** | Apple Silicon or Intel, portable parsers + Homebrew tools | 1 → 2 → 3 → 4 → 5 → 6 → 7c → 10 |
| **Dual Windows + SIFT lab** | Windows Examiner host + remote Linux/SIFT executor VM | 1 → 2 → 3 → 4 → 5 → 6 → 7 → 9 → 10 |
| **Headless / CI install** | Automated, no prompts | 1 → 2 → 3a (`--skip-init --skip-password --skip-frontend --skip-es --skip-data --non-interactive`) → 10 |
| **MCP integrator** | Connect an external agent client | 1 → 2 → 3 → 4 → 9c → 10 |

If you are a solo examiner — most readers — skip §8 (live Velociraptor) and §9 (multi-machine SIFT / client fleet wiring). You can reach your first case in about 15 minutes.

---

## 1. Choose Your Install Path

DFIR-Nexus is distributed via **GitHub Releases** (source tarball, pre-built `.whl`) and `git clone`. **It is not published on PyPI** — install from a GitHub Release wheel or source checkout.

| Path | Best for | Requires Node.js? | External forensic tools | Start at |
|------|----------|-------------------|-------------------------|----------|
| **Path A — Source tarball / `git clone` + Setup Script** *(recommended)* | Full workstation with opt-in pinned tool fetchers | Yes (Node 22 LTS to build Portal SPA) | Opt-in `-WithTools` / `-WithCollect` / `--with-tools` | [§3a](#3a-path-a-source-checkout--setup-script-recommended) |
| **Path B — Pre-Built Wheel (`.whl`)** | Fastest local Python install; SPA already bundled | **No** | Manual install + `NEXUS_TOOL_PATHS` | [§3b](#3b-path-b-pre-built-wheel-no-nodejs) |
| **Path C — Docker Compose** | Zero host Python, Node, or Elasticsearch install | **No** | Mount/configure inside container or run remotely | [§3c](#3c-path-c-docker-compose-nexus--elasticsearch) |

### 4-Layer Setup Map

| Layer | Purpose | Commands / action |
|---|---|---|
| **Layer 0 — Host prerequisites** | Python 3.12+, Node 22 for source UI builds, Docker/Compose if used, `.NET 10` for Zimmerman, and platform forensic tools for the lanes you enable. | Verify Python, Node, and Docker first; install only the tool families you need. |
| **Layer 1 — Core platform + ES 9.6.0** | Install the CLI/MCP/Portal, create `.env`, build the SPA when needed, and connect or auto-provision Elasticsearch 9.6.0 bound to loopback. | `.\setup-windows.ps1`, `./setup-linux.sh`, `./setup-macos.sh`, release wheel, or `docker compose up --build -d`. |
| **Layer 2 — Forensic & IR tool packs (opt-in)** | Add pinned Windows Zimmerman `.NET 10` + Hayabusa/Sysinternals, Stage 0 collectors, or the Linux/SIFT portable parser pack. KAPE stays manual under `tools/windows/kape/`. | Windows: `-WithTools -WithCollect`; Linux/SIFT: `--with-tools` or `bash tools/fetch-linux-tools.sh`; macOS: portable parsers + Homebrew tools. |
| **Layer 3 — Multi-machine SIFT / Velociraptor / MCP client wiring** | Connect a remote SIFT executor and generate MCP client configuration. | `nexus sift setup`; `nexus setup client`; remote executor: `./setup-linux.sh --with-tools --skip-es --skip-frontend` then `nexus serve --http --host 0.0.0.0 --port 4508 --executor-only`. |

---

## 2. System Prerequisites

The base CLI and SQLite case ledger are intentionally small. Indexing, agent modes, UI source builds, and individual forensic lanes add the requirements below.

| Component | Hard or optional | Minimum / pinned version | Auto-configured? | Behavior if missing |
|-----------|------------------|---------------------------|------------------|---------------------|
| **Python** | **Hard** | **3.12+** (3.12 / 3.13 / 3.14) | No — install first | CLI/package cannot run |
| **pip + venv** | **Hard** | Bundled with Python | Setup scripts create `.venv/` | Manual install still works |
| **PowerShell 7+** | Hard for `setup-windows.ps1` only | 7.x (`pwsh`) | No | Use Path B (wheel) or Path C (Compose) |
| **Node.js + npm** | Hard for **source UI build only** | **Node 22 LTS** + npm | Setup scripts run `npm ci && npm run build` | CLI/MCP still work; wheel already bundles SPA |
| **Docker Engine / Desktop + Compose v2** | Optional unless using local `nexus-es` or Compose | Current Engine/Desktop + Compose v2 (4–8 GB RAM allocated) | Setup scripts start `nexus-es`; Compose starts full stack | Supply an external Elasticsearch 9.6.0 URL |
| **Linux `vm.max_map_count`** | Hard for ES 9.6.0 on Linux | `>= 262144` | `setup-linux.sh` checks and warns | ES may fail startup; run `sudo sysctl -w vm.max_map_count=262144` |
| **Elasticsearch** | **Hard for Mode 2/3, N3 indexing, ES timeline** | **9.6.0** (8.19+ compatible; 8.17.4 is EOL) | Yes — loopback `nexus-es` or Compose service | Mode 1 retains CSV fallback; Mode 2/3 refuse |
| **.NET 10 Runtime** | Hard for Windows Zimmerman tools | `Microsoft.NETCore.App 10.x` | `setup-windows.ps1 -WithTools` checks and warns | Zimmerman `.NET 10` parsers cannot run |
| **LLM endpoint + key** | Optional (required for AI investigation) | Any OpenAI-compatible API | No — examiner sets `NEXUS_LLM_*` | Non-AI / heuristic workflows still work |
| **ChromaDB RAG index** | Optional add-on | Matching `BAAI/bge-base-en-v1.5` | Setup scripts run `nexus data download-rag` | Knowledge search unavailable; core casework works |
| **Windows triage baselines** | Optional add-on | Prebuilt baseline release (~2 GB) | Setup scripts run `nexus data download-triage` | Baseline triage unavailable; parsing still works |
| **Linux / SIFT tools** | Optional until Linux/memory/disk lane is used | Volatility 3, SleuthKit, Plaso/Zeek, etc. | No | Affected lane reports an honest missing-tool error |

**Linux kernel setting (persist across reboots before running local ES):**

```bash
sudo sysctl -w vm.max_map_count=262144
echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-elasticsearch.conf
```

**Exit condition:** `python --version` (or `python3 --version`) is 3.12+. For building the UI from source, `node --version` is 22+.

---

## 3. Install DFIR-Nexus

Download the release assets from [GitHub Releases](https://github.com/Ganron007/DFIR-Nexus/releases), or clone the repository.

### 3a. Path A: Source checkout + setup script (recommended)

```bash
git clone https://github.com/Ganron007/DFIR-Nexus.git
cd DFIR-Nexus

# Windows (PowerShell 7+)
.\setup-windows.ps1

# Linux / SIFT / REMnux (Bash)
./setup-linux.sh

# macOS (Bash)
./setup-macos.sh
```

(Alternatively, extract the `v1.0.0` source tarball from GitHub Releases and run the same script from the extracted folder.)

**What each setup script does:**
1. Copies `.env.example` to `.env` **only if absent** (existing `.env` files are never overwritten).
2. Verifies Python 3.12+ and creates/reuses `.venv/` unless `--no-venv` / `-NoVenv` is passed.
3. Builds `frontend/dist` when `index.html` is absent and Node 22+ / npm are available.
4. Installs DFIR-Nexus with all extras via `pip install -e ".[all]"`.
5. Optionally installs forensic tool packs when `-WithTools` / `-WithCollect` (Windows) or `--with-tools` (Linux/macOS) is passed.
6. Prompts for examiner identity and approval password unless skipped/non-interactive.
7. Checks `NEXUS_ES_URL` (default `http://127.0.0.1:9200`). For a loopback endpoint, starts an existing `nexus-es` container or creates Elasticsearch `9.6.0` with `--restart unless-stopped`, bound strictly to `127.0.0.1:<port>:9200`, using persistent volume `nexus-es-data`. On Linux it checks `/proc/sys/vm/max_map_count` first. Unrelated containers are never touched.
8. Downloads the optional RAG index (plus builds the local framework delta when `[rag]` is installed) and triage baselines unless skipped or offline.
9. Runs `nexus init` and `nexus doctor --health-url skip`, then prints a **READY / OPTIONAL / SKIPPED** summary.

**Flags** (Windows uses `-PascalCase`, Linux/macOS use `--kebab-case`):
- `--skip-init` / `-SkipInit`: install-only compatibility mode; skips ES, data, init, and doctor.
- `--skip-password` / `-SkipPassword`: skip examiner/approval-password prompts.
- `--no-venv` / `-NoVenv`: install into the active Python environment.
- `--skip-frontend` / `-SkipFrontend`: do not build `frontend/dist`.
- `--skip-es` / `-SkipEs`: do not probe or auto-start `nexus-es`.
- `--skip-data` / `-SkipData`: do not download RAG or triage baselines.
- `--non-interactive` / `-NonInteractive`: never prompt.
- `--with-tools` / `-WithTools`: opt in to the platform forensic tool pack.
- `-WithCollect` (Windows only): opt in to Stage 0 IR collectors (`tools/fetch-ir-collect.ps1`).

### 3b. Path B: Pre-built wheel (no Node.js)

Download `dfir_nexus-1.0.0-py3-none-any.whl` from GitHub Releases and install into a virtual environment:

```bash
python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate

python -m pip install "dfir_nexus-1.0.0-py3-none-any.whl[all]"
nexus --version        # prints: dfir-nexus 1.0.0
```

Available extras (replace `[all]` with a subset if desired):
- `[http]` — Starlette + Uvicorn (Examiner Portal + HTTP MCP server).
- `[rag]` — ChromaDB + sentence-transformers (semantic knowledge search).
- `[triage]` — zstandard (Windows baseline validation).
- `[pipeline]` — LangGraph + LangChain (Mode 1/2/3 LLM investigation runtimes).
- `[detection]` — pySigma (Sigma rule translation).
- `[opencti]` — OpenCTI threat intelligence client (optional).
- `[encrypt]` — Cryptography (encrypted export bundles).
- `[collect]` — paramiko + pywinrm (remote live collection).

The release wheel already bundles the Examiner Portal SPA at `nexus/dashboard/spa_dist` — **Node.js is not required**. It does **not** bundle Docker, Elasticsearch, external forensic binaries, RAG vectors, or triage baselines.

Run these from your chosen working directory (where your `.env` lives):

```bash
# Start a local loopback-only Elasticsearch 9.6.0 container (if Docker is installed)
docker run -d --name nexus-es --restart unless-stopped \
  -p 127.0.0.1:9200:9200 \
  -e discovery.type=single-node -e xpack.security.enabled=false \
  -e ES_JAVA_OPTS="-Xms1g -Xmx1g" \
  -v nexus-es-data:/usr/share/elasticsearch/data \
  docker.elastic.co/elasticsearch/elasticsearch:9.6.0

nexus config --examiner "alice"
nexus config --setup-password
nexus config env NEXUS_ES_URL=http://127.0.0.1:9200
nexus data download-rag       # optional; fetches upstream bundle + builds local delta
nexus data download-triage    # optional
nexus init
nexus doctor
```

Because wheel installs do not include the repository `tools/` directory, point `NEXUS_TOOL_PATHS` (in `.env` or `~/.nexus/config.yaml`) to wherever you stage external forensic binaries. See [§7d](#7d-how-dfir-nexus-resolves-executables).

### 3c. Path C: Docker Compose (Nexus + Elasticsearch)

From a source checkout or extracted release tarball:

```bash
cp .env.example .env
# Edit .env:
#   1. Set THREE independent random values for:
#      NEXUS_AUDIT_SECRET, NEXUS_PORTAL_PASSWORD, NEXUS_BEARER_TOKEN
#   2. Optionally set NEXUS_LLM_MODEL, NEXUS_LLM_BASE_URL, NEXUS_LLM_API_KEY
#      for AI investigation modes (forwarded automatically via env_file).
docker compose up --build -d
docker compose ps
```

Key Compose defaults:
- `elasticsearch` (`9.6.0`, `restart: unless-stopped`, single-node, security off for local lab) binds to `${NEXUS_ES_BIND:-127.0.0.1}:${NEXUS_ES_PORT:-9200}:9200` so unauthenticated ES is **never exposed on LAN interfaces by default**. Persistent volume: `nexus-es-data`.
- `dfir-nexus` waits for Elasticsearch's healthcheck, loads `.env` via `env_file` (`required: false`), connects internally at `http://elasticsearch:9200`, and exposes the Examiner Portal + MCP server on `${NEXUS_PORT:-4508}:4508`. Persistent volume: `nexus-data` mounted at `/root/.nexus`.
- `.env` and local MCP/client config files are excluded from the Docker build context (`.dockerignore`).

### 3d. Manual editable install (contributors)

```bash
git clone https://github.com/Ganron007/DFIR-Nexus.git
cd DFIR-Nexus
python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate

pip install -e ".[all]"
```

A fresh clone has no `frontend/dist`. Editable installs succeed before building the UI; the Hatchling hook (`build_hooks/conditional_spa.py`) embeds the SPA into a wheel only when `frontend/dist/index.html` exists. To build the Portal manually:

```bash
npm --prefix frontend ci
npm --prefix frontend run build
```

---

## 4. Configure Identity, Secrets & Environment

### 4a. Examiner identity and approval password

Both steps are terminal-only (no Web UI or LLM client can set your password):

```bash
nexus config --examiner "alicesmith"
nexus config --setup-password
```

- The examiner name becomes a sanitized lowercase slug embedded in finding IDs (`F-alicesmith-001`), audit records, and HMAC signatures.
- The approval password must be **at least 8 characters**, is hashed with **PBKDF2-SHA256** (600,000 iterations, 32-byte random salt), and is stored at `~/.nexus/passwords/<examiner>.json` (`0o600`).
- **3 wrong attempts lock approvals for 15 minutes.**
- Confirm with `nexus config --show` (`password_set: true`).

### 4b. Elasticsearch (N3 index, Mode 2/3, timeline)

Mode 1 retains a deterministic CSV fallback when `NEXUS_ES_URL` is unset. **Mode 2, Mode 3, N3 indexing, and the ES timeline require a reachable Elasticsearch cluster** (`9.6.0` pinned; `8.19+` compatible; `8.17.4` is EOL).

```bash
nexus config env NEXUS_ES_URL=http://127.0.0.1:9200
```

For authenticated or TLS clusters, set these directly in `.env`:

```bash
# Basic auth:
# NEXUS_ES_USER=elastic
# NEXUS_ES_PASSWORD=your-password
# API key auth:
# NEXUS_ES_API_KEY=your-api-key
# Bearer token auth:
# NEXUS_ES_BEARER_TOKEN=your-token
# For HTTPS clusters, use https://... in NEXUS_ES_URL
```

**Upgrading an existing `nexus-es` volume:** setup scripts start an existing `nexus-es` container as-is and never silently replace its image or data volume. **Do not point Elasticsearch 9.6.0 at an 8.17.4 data directory.** Snapshot/back up the old volume and follow Elastic's supported upgrade path (`8.17.x -> 8.19.x -> 9.6.0`), or rebuild per-case indexes into a fresh `9.6.0` volume with `nexus index rebuild`. Keep the old volume until all indexes verify green.

**Sizing & schema:** budget roughly `1 KB x docs` (heap + disk); give ES `>= 4 GB` heap (`ES_JAVA_OPTS=-Xms4g -Xmx4g`) for multi-million-row cases. The per-case index is schema-versioned (**v30**: structured `host`/`user`/`event_id`, typed `fields.*`, timestamp authority `ts_raw/ts_src/ts_precision/ts_tz_assumed/ts_year_assumed`). Force a rebuild with `nexus index rebuild --case CASE-XXXXXXXX`.

**Index lifecycle:** indexes are created lazily on first pipeline run or `nexus index rebuild`, stay alive until `nexus case clean` removes them, and persist across container restarts in the `nexus-es-data` volume. A purge guard refuses to delete documents if file resolution returns empty.

### 4c. Optional LLM pipeline configuration

Set all three variables in `.env` (working directory / repo root) to enable AI modes (Mode 1 guided, Mode 2, Mode 3):

```bash
NEXUS_LLM_MODEL=your-model-name
NEXUS_LLM_BASE_URL=https://your-endpoint/v1   # any OpenAI-compatible API
NEXUS_LLM_API_KEY=***                         # optional for local endpoints
NEXUS_LLM_PROVIDER=openai-compatible          # or: openai | anthropic | ollama
NEXUS_LLM_CONTEXT_WINDOW=512000               # model context window in tokens
# NEXUS_LLM_EXTRA_BODY='{"chat_template_kwargs": {"enable_thinking": true}}'
# NEXUS_LLM_REASONING=high                    # OpenAI hosts only (reasoning_effort)
```

`NEXUS_LLM_REASONING` is sent only to OpenAI hosts. Provider-specific request options go in `NEXUS_LLM_EXTRA_BODY` as a JSON object.

### 4d. Optional runtime, ingestion & audit tuning

| Variable | Default | Purpose |
|----------|---------|---------|
| `NEXUS_RAG_DEVICE` | `auto` | Embedding device: `cpu` \| `cuda` \| `cuda:0` \| `mps`. |
| `NEXUS_LLM_TIMEOUT` | `180` | Per-request timeout (seconds). Raise (e.g. `600`) for slow long-context providers. |
| `NEXUS_LLM_MAX_RETRIES` | `10` | Retries on transient errors (408/409/429/5xx, connection errors) with exponential backoff (0.5 s to 8 s cap). |
| `NEXUS_LLM_EGRESS` | unset | Default anonymizes victim hostnames/private IPs on non-loopback endpoints (`analysis/egress_tokens.json`). Set `raw` to disable. |
| `NEXUS_MODE1_TURN_TIMEOUT` | `900` | Outer steering-turn budget (seconds); stays above `NEXUS_CONTEXT_LOOP_SECONDS`. |
| `NEXUS_MODE2_FOLLOWUPS` | `8` | Max follow-up corroboration rounds in Mode 2 (`0..24`). |
| `NEXUS_MODE2_{ROUNDS,CALLS,SECONDS}` | `24`/`48`/`1800` | Per-agent tool budget inside one Mode 2 work order. |
| `NEXUS_MODE3_{MAX_AGENTS,MAX_SUPERSTEPS,MAX_CALLS}` | `6`/`10`/`120` | Mode 3 concurrency/superstep/call governor. |
| `NEXUS_MODE3_{SETTLE_SUPERSTEPS,MAX_REDISPATCH}` | `2`/`2` | Quiet supersteps to settle; bounded dispute re-dispatches. |
| `NEXUS_MODE3_{ROUNDS,CALLS,SECONDS}` | `24`/`48`/`1800` | Per-seat tool budget inside one Mode 3 superstep. |
| `NEXUS_CONTEXT_LOOP_{ROUNDS,CALLS,SECONDS}` | `8`/`16`/`360` | Shared bounded-loop budget for LLM turns. |
| `NEXUS_CONTEXT_FILL_RATIO` | `0.7` | Fraction of `NEXUS_LLM_CONTEXT_WINDOW` packed into prompts (audited in `analysis/llm_context/`). |
| `NEXUS_CONTEXT_RETRY_RATIO` | `0.5` | Fallback ratio if a provider rejects an over-long prompt. |
| `NEXUS_INTERPRET_ROUNDS` | `3` | Default Mode 1 interpretation rounds (`1..5`). |
| `NEXUS_WEB_ALLOW` | unset (off) | Set `1` to enable opt-in `web_search` / `web_fetch` (loopback/private blocked). |
| `NEXUS_INDEX_BATCH` | `4000` | Documents per ES bulk request. Indexing applies no application-defined row caps; search pages with `search_after`. |
| `NEXUS_TOOL_LANE_CONCURRENCY` | `1` | Tool-lane job parallelism (`1..4`). `1` keeps deterministic ordering. |
| `NEXUS_PCAP_TIMEOUT` | command timeout | `tshark` conversion timeout for raw PCAP ingestion. |
| `NEXUS_HTTP_LOG` | on | `0` disables rotating HTTP/app access logs (`logs/nexus-http-YYYYMMDD.log`). |
| `NEXUS_HTTP_LOG_DIR` / `MAX_MB` / `BACKUPS` | `logs/` / `50` / `7` | HTTP log directory and rotation settings. |
| `NEXUS_HTTP_AUDIT` | unset | `all` also records GET portal requests; mutating requests are always hash-chained in `case/audit/http.jsonl`. |
| `NEXUS_HTTP_AUDIT_GLOBAL` | unset | `1` writes a global chain when no case resolves (off by default). |

**Network evidence tools:**

| Tool | Role | Notes |
|------|------|-------|
| `tshark` | PCAP ingest + flow projection | Wireshark CLI; required on analysis host for raw captures. |
| `zeek` | `conn`/`dns`/`http`/`ssl`/`files` logs | Runs locally if installed, or on SIFT when capture is under the SIFT evidence root. |
| `suricata` | EVE alerts/flows (`eve.json`) | Same local/SIFT rule as Zeek. |
| `nfdump` | Binary `nfcapd` NetFlow import | CSV exports parse without it. |
| `tcpflow` | Optional HTTP/FTP object reconstruction | Opt-in. |

---

## 5. Where Everything Lives

Every persistent DFIR-Nexus path is documented in one place below:

| Location | Contents | Relocatable / override |
|----------|----------|------------------------|
| **`~/.nexus/cases/`** | Per-case folders (`evidence/`, `extractions/`, `analysis/`, `audit/`, `runs/`, `findings.json`, `timeline.json`) and canonical SQLite **`cases.db`** | `NEXUS_CASES_ROOT` |
| **`~/.nexus/active_case`** | Active-case pointer (single line: case ID) | `NEXUS_ACTIVE_CASE_FILE` |
| **`~/.nexus/config.yaml`** | Examiner identity, `tool_paths`, defaults | — |
| **`~/.nexus/passwords/`** | PBKDF2-SHA256 examiner password hashes (`0o600`) | — |
| **`~/.nexus/audit_secret`** | Per-install HMAC audit-chain secret | — |
| **`~/.nexus/transparency/`** | Hash-chained approval log | — |
| **`~/.nexus/audit/`** | Global audit output when no case resolves | `NEXUS_AUDIT_DIR` |
| **`~/.nexus/data/rag/`** | ChromaDB store (`chroma/`), upstream `metadata.json`, and local delta sources (`sources/local/*.jsonl`) | `NEXUS_DATA_ROOT` |
| **`~/.nexus/data/triage/`** | Windows baseline SQLite DBs (`known_good.db`, `context.db`, `registry.db`, ~2 GB) | `NEXUS_DATA_ROOT` |
| **`tools/windows/`** *(gitignored)* | Zimmerman `.NET 10` (`zimmerman/net10/`), Hayabusa, Suzaku, Chainsaw (+ Sigma), Sysinternals, Volatility 3 (`memory/vol3-2.28.2-venv`), manual KAPE (`kape/`), Stage 0 collectors (`kansa/`, `orc/`, `memory/winpmem.exe`) | `NEXUS_TOOL_PATHS` |
| **`tools/linux/`** *(gitignored)* | Portable Python parsers (`extra/`), staged Stage 0 collectors (`uac/`, `avml/avml`); SIFT OS binaries remain on system `PATH` | `NEXUS_TOOL_PATHS` |
| **`.env`** *(gitignored)* | Repo root for source checkouts, or current working directory for wheel installs | Process env vars win over `.env` |
| **Docker `nexus-es-data`** | Persistent Elasticsearch `9.6.0` indices (shared by Compose and setup scripts' `nexus-es`) | Docker volume |
| **Docker `nexus-data`** | Containerized `/root/.nexus` state for Compose `dfir-nexus` | Docker volume |

Native mode effort metrics are stored with each case under `.trace/model_calls-<run-id>.jsonl` and in the run record's `model_measurement` field (client invocation counts, prompt characters, elapsed time, and initial row/lead counts — not billed token totals).

The pytest and script test suites relocate `~/.nexus` paths to a temporary directory and refuse to mutate your real store; see [`../tests/README.md`](../tests/README.md).

---

## 6. RAG Index, Triage Baselines & Framework Registries

### 6a. Two-layer RAG architecture

DFIR-Nexus combines an **upstream prebuilt bundle** with a **local DFIR-Nexus framework delta** inside `~/.nexus/data/rag/chroma/`:

| Collection | Origin | Contents | Size / count |
|------------|--------|----------|--------------|
| **`ir_knowledge`** | Upstream [`AppliedIR/sift-mcp`](https://github.com/AppliedIR/sift-mcp) GitHub release (`rag-index.tar.zst`) | Sigma rules, MITRE ATT&CK, Atomic Red Team, Splunk, KAPE, Velociraptor, LOLBAS, GTFOBins, SANS reference cards | **22,268 records / 67 sources** (~600 MB unpacked) |
| **`ir_knowledge_extra`** | Compiled DFIR-Nexus registries shipped inside the package (`src/nexus/data/knowledge/`) | **ITM v2.13** sections/subsections (615), **ATT&CK v20.0** detection strategies/analytics (931 in current registry; 918 in earlier prebuilt delta), **ATLAS v5.6** techniques/mitigations (205), **MBC v3** capa/YARA rule mappings (94) | **+1,832 docs** in baseline delta (5 source tags); cosine space matching vendor index |

Both collections use **`BAAI/bge-base-en-v1.5`** embeddings in `cosine` distance space. Searches merge and deduplicate hits across both collections and tag each result with `collection: "vendor"` or `"local"`.

### 6b. One-command setup & refresh

```bash
# Download upstream bundle (no-op if present) AND auto-build the local delta when [rag] is installed:
nexus data download-rag

# Build or refresh ONLY the local framework delta (works in wheel-only installs, no scripts/ needed):
nexus data build-rag-delta

# Generate JSONL sources + _manifest.json without embedding yet:
nexus data build-rag-delta --no-embed

# Replace an installed upstream bundle safely (local delta is automatically rebuilt afterwards):
nexus data download-rag --force

# Download Windows triage baselines (~2 GB, optional):
nexus data download-triage
```

**Where RAG runs:** solo **Windows, Linux, and macOS** hosts can all run RAG locally when `[rag]` is installed. Only **remote SIFT executor VMs** in a multi-machine topology skip loading `torch`/Chroma (`--executor-only` / skip RAG on the executor); the examiner host serves `forensic_rag_search` for the investigation.

**RAG environment variables:**
- `NEXUS_RAG_MODEL` (alias `NEXUS_RAG_EMBED_MODEL`): HuggingFace model ID or local snapshot dir (default `BAAI/bge-base-en-v1.5`; must match `metadata.json` → `"model"`). Automatically uses local cache (`~/.cache/huggingface/hub/...`) with `local_files_only=True` when cached.
- `NEXUS_RAG_MODEL_REVISION`: hub ref (default `main`).
- `NEXUS_RAG_RELEASE_REPO` / `NEXUS_TRIAGE_RELEASE_REPO`: override GitHub release repo (`owner/repo`).

### 6c. Compiled framework registries

Four framework registries ship **compiled** inside `src/nexus/data/knowledge/` (nothing is fetched at runtime):

| Registry | Version | File | Rebuild script (contributors) |
|----------|---------|------|-------------------------------|
| Insider Threat Matrix (Forscie, Apache-2.0) | `2.13.0` | `itm/itm_registry.yaml` | `python scripts/build_itm_registry.py` |
| MITRE ATT&CK Enterprise/ICS/Mobile (CC BY 4.0) | `v20.0` | `attack/attack_registry.yaml` | `python scripts/build_attack_registry.py` |
| MITRE ATLAS AI/ML (Apache-2.0) | `5.6.0` | `atlas/atlas_registry.yaml` | `python scripts/build_atlas_registry.py` |
| MITRE MBC Malware Behaviors (Apache-2.0) | `v3` | `mbc/mbc_registry.yaml` | `python scripts/build_mbc_registry.py` |

Attribution notices live in each folder's `NOTICE.txt`. `nexus doctor` lists them under `knowledge sources`.

---

## 7. Install External Forensic Tools

DFIR-Nexus wraps external forensic binaries; it never silently treats a missing binary as a successful run. Binary layout reference: [`../tools/README.md`](../tools/README.md).

### 7a. Windows forensic tools

#### Option A: Pinned automated fetch (recommended)

On Windows, DFIR-Nexus **does not search system `PATH`**. Tools installed via Chocolatey or arbitrary global folders are ignored unless added to `NEXUS_TOOL_PATHS`. Use the SHA-256-pinned scripts instead:

```powershell
# All-in-one via setup script:
.\setup-windows.ps1 -WithTools -WithCollect

# Or standalone from the repo root:
pwsh -NoProfile -File devtools/runbook/zimmerman_net10.ps1 -Install   # pinned Zimmerman .NET 10 (2026.10)
pwsh -NoProfile -File tools/fetch-windows-tools.ps1                    # Hayabusa, Suzaku, Chainsaw, Sysinternals, YARA, etc.
pwsh -NoProfile -File tools/fetch-ir-collect.ps1                       # optional Stage 0 collectors (Kansa, DFIR-ORC, WinPmem, UAC, AVML)
```

Verify pinned Zimmerman checksums anytime with:

```powershell
pwsh -NoProfile -File devtools/runbook/zimmerman_net10.ps1 -Verify
```

Prerequisites & vendored deps:
- **.NET 10 Runtime** (`dotnet --list-runtimes` must show `Microsoft.NETCore.App 10.x`) for Zimmerman `.NET 10` tools.
- `fetch-windows-tools.ps1` vendors ANSSI `bits` + `construct` inside `tools/.../BitsParser/` — **do not** `pip install bits_parser` into the Nexus venv (it pins `construct==2.8.12` and conflicts).
- KStrike requires `pip install libesedb-python` inside the Nexus interpreter if used.
- NTFS `$LogFile` is parsed by `MFTECmd`.

#### Manual / operator-staged tools on Windows

- **KAPE (Kroll — not redistributable):** download from [Kroll's official site](https://www.kroll.com/en/services/cyber-risk/incident-response-litigation-support/kroll-artifact-parser-extractor) and extract directly to **`tools/windows/kape/`** (so `kape.exe` sits at `tools/windows/kape/kape.exe`).
- **Volatility 3 (Windows memory lane):** create a dedicated venv at **`tools/windows/memory/vol3-2.28.2-venv`** installed from `tools/windows/memory/vol3-2.28.2-requirements.txt` (keeps Volatility dependencies isolated from the Nexus interpreter).

#### Option B: Custom folder via `NEXUS_TOOL_PATHS` (wheel users or existing tool trees)

If you prefer not to place binaries under `tools/windows/`, point `NEXUS_TOOL_PATHS` at your directory (e.g., if you already installed tools via Chocolatey or manually):

```powershell
$env:NEXUS_TOOL_PATHS = "C:\ForensicTools;C:\Program Files\KAPE"
```

### 7b. Linux / SIFT workstation tools

#### Option A: SANS SIFT Workstation VM (recommended)

Import the SIFT OVA from the [SANS Portal](https://www.sans.org/tools/sift-workstation/) (Python 3.12+ included), or install SIFT packages onto Ubuntu:

```bash
wget https://github.com/sans-dfir/sift-cli/releases/download/v1.14.0/sift-cli-linux
chmod +x sift-cli-linux && sudo mv sift-cli-linux /usr/local/bin/sift
sudo sift install
```

Then run `./setup-linux.sh --with-tools` (or `bash tools/fetch-linux-tools.sh`) to add the portable Python parsers (`bmc-tools.py`, `BitsParser/`, `KStrike.py`) under `tools/linux/extra/`.

#### Option B: Individual packages on Ubuntu 22.04 / 24.04

```bash
sudo apt update && sudo apt install -y sleuthkit yara tshark bulk-extractor nfdump
sudo add-apt-repository ppa:gift/stable -y
sudo apt update && sudo apt install -y plaso-tools

# Volatility 3
git clone https://github.com/volatilityfoundation/volatility3.git /opt/volatility3
cd /opt/volatility3 && pip install -r requirements.txt
sudo ln -s /opt/volatility3/vol.py /usr/local/bin/vol

# Hayabusa (Linux N2 EVTX parser)
# Download current release from https://github.com/Yamato-Security/hayabusa/releases
# and extract into /opt/hayabusa (or set NEXUS_HAYABUSA_DIR)
```

### 7c. macOS tools

Portable Python parsers run inside the DFIR-Nexus environment. Install platform utilities with Homebrew as needed (`brew install wireshark yara sleuthkit`, Volatility 3 in its own venv, etc.). `./setup-macos.sh --with-tools` prints macOS guidance without trying to download Linux/Windows binaries.

### 7d. How DFIR-Nexus resolves executables

- **Windows:** `NEXUS_TOOL_PATHS` (or `tool_paths` in `~/.nexus/config.yaml`), then repo `tools/windows/` (or legacy `Tools/windows/`). **System `PATH` is not searched.**
- **Linux / SIFT / macOS:** system `PATH` (`shutil.which`), then `NEXUS_TOOL_PATHS` / `tool_paths`, then repo `tools/linux/` (or legacy `Tools/linux/`). Both lowercase `tools/` and capitalized `Tools/` are checked and deduplicated, so case-sensitive Linux filesystems match Windows seamlessly.
- **Hayabusa on Linux:** also checks `NEXUS_HAYABUSA_DIR` (default `/opt/hayabusa`).
- **Multiple paths in `NEXUS_TOOL_PATHS`:** separate with `;` on Windows and `:` on Linux/macOS. In `~/.nexus/config.yaml`, use a YAML list.

---

## 8. Optional: Live Velociraptor Hunts (Stage 0)

Stage 0 `nexus collect run` skips Velociraptor unless your examiner host points at the **HTTP MCP** front (`:8002`) — not the gRPC API (`:8001`) and not DFIR-Nexus's own `:4508`. Skip this section if you only analyze existing images/logs.

Do **not** run `nexus collect run` until the incident scene is frozen.

| Step | Action | Verification |
|------|--------|--------------|
| 1 | Ensure `.env` exists in your repo root / CWD | `.env` exists and is gitignored |
| 2 | On the Velociraptor server, read `VR_MCP_API_KEY` (typically `/etc/velociraptor/mcp.env`) and check `GET http://<vr-host>:8002/health` | Returns `"ok": true` |
| 3 | Set `NEXUS_VR_MCP_URL=http://<vr-host>:8002` and `NEXUS_VR_MCP_API_KEY=<key>` in examiner `.env` | Both set and non-empty |
| 4 | Leave `NEXUS_VR_USE_MOCK` unset. Do **not** point `NEXUS_VR_ENDPOINT` at `:8001` | Offline mock mode stays off |
| 5 | Run `nexus collect tools` (or `nexus doctor`) | `velociraptor_live: True` |

---

## 9. Optional: Multi-Machine SIFT & MCP Client Wiring

### 9a. Topology comparison

| Topology | What runs where | Command summary |
|----------|-----------------|-----------------|
| **Solo Windows** | Everything (Portal, ES, RAG, Windows tools) on one Windows host | `.\setup-windows.ps1 -WithTools` → `nexus serve --http` |
| **Solo SIFT / Linux** | Everything (Portal, ES, RAG, Linux/SIFT tools) on one Linux host | `./setup-linux.sh --with-tools` → `nexus serve --http` |
| **Dual Windows + SIFT VM** | Windows owns Portal, ES, RAG, and Windows lanes; SIFT VM runs `--executor-only` with Linux/SIFT tools over HTTP + Bearer auth | SIFT: `./setup-linux.sh --with-tools --skip-es --skip-frontend` → `nexus serve --http --host 0.0.0.0 --port 4508 --executor-only`; Windows: `nexus sift setup --case CASE-XXXX` |

### 9b. Dual-machine security, evidence share & SIFT lane

Non-loopback binds (`--host 0.0.0.0` or any LAN IP) **fail closed** without three independent secrets: `NEXUS_AUDIT_SECRET`, `NEXUS_PORTAL_PASSWORD`, and `NEXUS_BEARER_TOKEN`.
- `NEXUS_BEARER_TOKEN` gates **`/mcp`** only (`Authorization: Bearer <token>`; missing/wrong token returns `401`).
- The Examiner Portal keeps its own password login, rate limit, and CSP/security headers.
- Loopback binds (`127.0.0.1`) require no bearer token.

Configure the remote SIFT lane in order:

```bash
# 1. On the SIFT VM: install tool lane without ES/SPA and start executor
./setup-linux.sh --with-tools --skip-es --skip-frontend
export NEXUS_AUDIT_SECRET="<random-secret>"
export NEXUS_PORTAL_PASSWORD="<random-password>"
export NEXUS_BEARER_TOKEN="<random-bearer-token>"
nexus serve --http --host 0.0.0.0 --port 4508 --executor-only

# 2. Allow port 4508 on host firewall
sudo ufw allow 4508/tcp

# 3. On the examiner host: add to .env (replace placeholders with your values)
NEXUS_SIFT_SSH_HOST=<sift-ip>
NEXUS_SIFT_SSH_USER=<sift-user>
NEXUS_SIFT_SSH_KEY=~/.ssh/<your-sift-key>
NEXUS_SIFT_MCP_URL=http://<sift-ip>:4508/mcp
NEXUS_BEARER_TOKEN=<matching-bearer-token>

# 4. Verify SSH + tools, lay out remote case folders, and enable per case
nexus sift setup --case CASE-XXXX
nexus sift enable --case CASE-XXXX
nexus sift status --case CASE-XXXX
# Recover/disable anytime:
nexus sift disable --case CASE-XXXX
```

**Evidence staging & shared mount:**
- Windows owns any mounted KAPE/triage volume (e.g., `H:\C`, `NEXUS_SHARE_ROOT`) and SMB-shares it read-only to SIFT at `/mnt/windows_mount` (`NEXUS_SIFT_TRIAGE_ROOT`). Never place the Chroma RAG index on an SMB share.
- `scripts/stage-sift-evidence.ps1` transfers compact archives to the SIFT host, extracts remotely, and verifies hashes. Evidence already on SIFT can be registered without copying locally: `nexus evidence register /remote/path --case CASE-XXXX --sift-hosted --sha256 <hex>`.
- **Super-timelines (Plaso) are ingestion-only by design:** build them at your own pace on SIFT (`log2timeline.py` → `psort.py -o l2tcsv`) and ingest with `nexus sift ingest x.csv --as plaso` (or the Portal **Ingest** page).
- **Reading SIFT ledger rows:** `WARN` indicates a job ran with an empty prerequisite (a coverage gap, not proof of absence); `FAIL` indicates a non-zero exit, timeout, or unreachable selected SIFT host.

### 9c. Wire an external MCP client (Claude Code / Cursor / Cline)

**Single host — stdio (zero open ports):**

```json
{
  "mcpServers": {
    "dfir-nexus": {
      "command": "nexus",
      "args": ["serve"]
    }
  }
}
```

**Single host — HTTP (with Examiner Portal):**

```bash
nexus serve --http --port 4508
```

```json
{
  "mcpServers": {
    "dfir-nexus": {
      "type": "streamable-http",
      "url": "http://127.0.0.1:4508/mcp"
    }
  }
}
```

**Multi-machine fleet (auto-generated):**

```bash
nexus setup client --sift 192.0.2.41:4508 --windows 192.0.2.42:4508
```

If `NEXUS_BEARER_TOKEN` is set in your environment, the generated config includes `Authorization: Bearer <token>`. Also add deny rules in `~/.claude/settings.json` so LLM clients cannot bypass case guardrails (`Edit(**/CASE.yaml)`, `Write(**/findings.json)`, `Bash(nexus approve*)`, `Edit(**/.nexus/**)`).

---

## 10. First Investigation & Verification Checklist

```bash
nexus case init "First-Case"
nexus evidence register /path/to/artifact --case CASE-XXXXXXXX -d "Sample artifact"
nexus pipeline --mode tools --from-case CASE-XXXXXXXX
nexus serve --http --port 4508   # serves Portal at http://127.0.0.1:4508/portal
nexus portal                     # opens browser
```

**Server lifecycle:** `nexus serve` is a long-lived OS process. Closing the browser tab does **not** stop it, and code edits require a restart. Stop background servers explicitly (`Ctrl+C`, or on Windows stop the PID listening on port `4508`).

**Checklist:**
- [ ] `python --version` / `python3 --version` is 3.12+.
- [ ] `nexus --version` prints `dfir-nexus 1.0.0`.
- [ ] `nexus doctor` runs and separates `READY` core items from `OPTIONAL` add-ons.
- [ ] `nexus config --show` confirms examiner name and `password_set: true`.
- [ ] Mode 2/3 & ES timeline: `NEXUS_ES_URL` points to Elasticsearch `9.6.0` (bound to `127.0.0.1` if unauthenticated).
- [ ] `nexus serve --http` serves `/health` and `/portal`.
- [ ] Optional RAG: `nexus data download-rag` / `nexus data build-rag-delta` completed (22,268 upstream + local delta).
- [ ] Audit verification works: `nexus review verify --case CASE-XXXXXXXX`.

**Security regression checks (contributors):**

```bash
python -m pip install pip-audit
python devtools/security/pip_audit_check.py
cd frontend
npm audit --omit=dev --audit-level=high
npm audit --audit-level=high
```

Proceed to **[guide.md](guide.md)** for hands-on investigation workflows and **[CLI.md](CLI.md)** for the full command reference.
