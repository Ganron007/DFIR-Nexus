# DFIR-Nexus Setup Guide

> **Companion to** [guide.md](guide.md) (examiner workflow) · [CLI.md](CLI.md) (command reference) · [ARCHITECTURE.md](ARCHITECTURE.md) (trust model)

This guide walks you from a bare system to a running DFIR-Nexus investigation. It covers every install path, external forensic tool requirements, multi-machine virtual machine (VM) wiring options, and environment configuration.

---

## 0. Which reader are you?

| Reader | Goal | Sections needed |
|--------|------|-----------------|
| **Solo Linux examiner** (SIFT VM, Ubuntu desktop, REMnux) | Local stdio install, one analyst | 1 → 2 → 3 → 5 → 8 → 9 |
| **Solo Windows examiner** (analyst workstation) | Run on Windows, native Zimmerman / KAPE tools | 1 → 2 → 3 → 4 → 8 → 9 |
| **Multi-machine lab** (SIFT + Windows VMs, one LLM client) | One LLM, two `nexus serve --http` instances | 1 → 2 → 3 → 4 → 6 → 7 → 8 → 9 |
| **Headless / CI install** | Automated, no interactive prompts | 1 → 2 (`--skip-init --skip-password --skip-frontend --skip-es --skip-data --non-interactive`) → 9 (verification) |
| **MCP integrator** (writing another agent) | Just the API surface | 1 → 2 → 3 (skip 5) → API exploration |

If you are a solo Linux or Windows examiner — ~80% of readers — skip §6 (multi-machine wiring) and §7b (multi-nexus client). You can be at "first case" in about 15 minutes.

---

## 1. System Prerequisites

DFIR-Nexus orchestrates external forensic utilities. The base CLI/case ledger is deliberately small; indexing, agent modes, UI builds, and individual forensic lanes add the requirements below.

| Component | Hard or optional | Minimum / pinned version | Auto-configured by setup/Compose? | Behavior if missing |
|-----------|------------------|---------------------------|----------------------------------|--------------------|
| **Python** | **Hard** | **3.12+** (3.12/3.13/3.14 supported) | No — install first | CLI/package cannot run |
| **pip + venv** | **Hard** | bundled with Python | Venv created by setup scripts | Manual install still works with pip |
| **Node.js + npm** | **Hard for source UI build only** | **Node 22 LTS** + npm | Setup scripts run `npm ci` / `npm run build` when needed | CLI/MCP works; pre-built wheel already contains the SPA |
| **Docker Engine / Desktop + Compose v2** | Optional unless using auto-provisioned ES or Compose | Current Engine/Desktop with Compose v2 | Setup scripts can create/start only `nexus-es`; Compose starts the full stack | Provide external Elasticsearch 9.6.0 instead |
| **Elasticsearch** | **Hard for Mode 2/3, N3 indexing, ES timeline** | **9.6.0** | Yes — local `nexus-es` or Compose service | Mode 1 retains deterministic CSV fallback; agent modes refuse to run |
| **LLM endpoint + key** | Optional for heuristic/offline use; required for AI investigation | Any supported OpenAI-compatible endpoint | No — examiner supplies `NEXUS_LLM_*` | Heuristic scribe / non-AI workflows remain available |
| **Windows forensic tools** | Optional until a Windows artifact lane is used | Zimmerman **.NET 10 (2026.10)** + **.NET 10 runtime**; Hayabusa; KAPE/Sysinternals as needed | No | Affected parser/lane reports an honest missing-tool failure |
| **Linux/SIFT tools** | Optional until a Linux/memory/disk lane is used | SIFT or Volatility 3 + SleuthKit + Plaso/Zeek/etc. as needed | No | Affected parser/lane reports an honest missing-tool failure |
| **ChromaDB RAG index** | Optional add-on | Matching `BAAI/bge-base-en-v1.5` embeddings | Setup scripts can run `nexus data download-rag` | Knowledge search unavailable; core casework still works |
| **Windows triage baselines** | Optional add-on | Prebuilt baseline release | Setup scripts can run `nexus data download-triage` | Baseline triage unavailable; evidence processing still works |
| **PowerShell 7+** | Hard for `setup-windows.ps1` only | 7.x | No | Use manual pip/Docker path on Windows |

**Exit condition:** `python --version` (or `python3 --version`) is ≥ 3.12. For the portal from source, also confirm `node --version` is 22+ before building.

---

## 2. Install the DFIR-Nexus Package

### 4-Layer Setup Map

| Layer | Purpose | Commands / action |
|---|---|---|
| **Layer 0 — Host prerequisites** | Python 3.12+, Node 22 for source UI builds, Docker/Compose if used, .NET 10 for Zimmerman, and platform forensic tools for the lanes you enable. | Verify Python/Node/Docker first; install only the external tool families you need. |
| **Layer 1 — Core platform + ES 9.6.0** | CLI/MCP/Portal install, `.env`, SPA build when needed, and Elasticsearch 9.6.0 connectivity or auto-provisioning. | `.\setup-windows.ps1`, `./setup-linux.sh`, `./setup-macos.sh`, wheel install, or `docker compose up --build -d`. |
| **Layer 2 — Forensic & IR tool packs** | Opt-in Windows Zimmerman/.NET 10 + Hayabusa/Sysinternals, Stage 0 collectors, or Linux/SIFT parsers. KAPE is manual-only in `tools/windows/kape/`. | Windows: `-WithTools -WithCollect`; standalone `pwsh -File devtools/runbook/zimmerman_net10.ps1 -Install`, `pwsh -File tools/fetch-windows-tools.ps1`, `pwsh -File tools/fetch-ir-collect.ps1`. Linux/SIFT: `--with-tools` or `bash tools/fetch-linux-tools.sh`. macOS keeps portable Python parsers and leaves external suites to Homebrew/manual install. |
| **Layer 3 — Multi-machine SIFT / Velociraptor / MCP client wiring** | Remote executor setup and examiner client configuration. | `nexus sift setup`; `nexus setup client`; remote executor: `./setup-linux.sh --with-tools --skip-es --skip-frontend` then `nexus serve --http --host 0.0.0.0 --port 4508 --executor-only`. |

### 2a. Setup script (recommended)
Execute the appropriate script from the repository root:

```bash
# Linux (SIFT, Ubuntu, REMnux, Debian — any Bash-capable host)
./setup-linux.sh

# macOS (Apple Silicon + Intel)
./setup-macos.sh

# Windows (PowerShell 7+, run from repo root)
.\setup-windows.ps1
```

**What each script does:**
1. Creates `.env` from `.env.example` only when `.env` is absent; an existing file is never overwritten.
2. Verifies Python 3.12+ and creates `.venv/` unless `--no-venv` is passed.
3. Builds `frontend/dist` on a source checkout when `index.html` is absent and Node 22+/npm are available.
4. Installs DFIR-Nexus and all extras via `pip install -e ".[all]"`.
5. Prompts for examiner identity and approval password unless skipped/non-interactive.
6. Checks `NEXUS_ES_URL` (default `http://127.0.0.1:9200`) and, for a loopback endpoint, starts an existing `nexus-es` or creates Elasticsearch 9.6.0 with the persistent `nexus-es-data` volume. It never touches unrelated containers.
7. Checks/downloads RAG and triage baselines unless skipped or offline.
8. Installs forensic/IR tool packs only when explicitly requested with `-WithTools` / `-WithCollect` (Windows) or `--with-tools` (Linux/macOS).
9. Runs `nexus init` and `nexus doctor`, then prints an explicit **READY / OPTIONAL** summary.

**Flags** (can be passed in any order; Windows uses the same names with `-`):
- `--skip-init` / `-SkipInit`: install-only compatibility mode; skip ES/data/init/doctor onboarding.
- `--skip-password` / `-SkipPassword`: skip approval-password setup.
- `--no-venv` / `-NoVenv`: install into the active Python environment.
- `--skip-frontend` / `-SkipFrontend`: do not build the SPA.
- `--skip-es` / `-SkipEs`: do not probe or auto-start Elasticsearch.
- `--skip-data` / `-SkipData`: do not download RAG/triage baselines.
- `--non-interactive` / `-NonInteractive`: never prompt; use environment/default identity and skip password setup.
- `--with-tools` / `-WithTools`: opt in to the platform forensic tool pack (Linux fetch, macOS portable-parser guidance, Windows Zimmerman + Windows tools).
- `-WithCollect` (Windows only): opt in to Stage 0 IR collectors.

### 2b. Pip install (manual control)
If you prefer not to use setup scripts, run:
```bash
pip install dfir-nexus[all]
```
The `[all]` extras bundle contains:
- `[http]`: Starlette + Uvicorn (needed for the Examiner Portal web dashboard).
- `[rag]`: ChromaDB + sentence-transformers (needed for forensic knowledge semantic search).
- `[triage]`: zstandard (needed for matching Windows baselines).
- `[opencti]`: OpenCTI threat intelligence client.
- `[encrypt]`: Cryptography (for encrypted case exports).
- `[detection]`: PySigma (for translating Sigma rules to KQL/Splunk/etc.).
- `[pipeline]`: LangGraph + LangChain providers (for the LLM-driven investigation pipeline).

Configure identity and approval password manually:
```bash
nexus config --examiner "alice"
nexus config --setup-password    # Prompts for approval password
nexus init
```

### 2b-1. Pre-built wheel (no Node.js required)

```bash
python -m pip install "dfir_nexus-1.0.0-py3-none-any.whl[all]"
nexus --version
nexus config --examiner "alice"
nexus config --setup-password
nexus init
nexus doctor
```

A release wheel built after `npm run build` contains the Examiner Portal at
`nexus/dashboard/spa_dist`; wheel-only users do **not** need Node.js. The wheel
does not contain Docker, Elasticsearch, forensic binaries, RAG, or triage data.
Configure ES in the directory where you run Nexus:

```bash
nexus config env NEXUS_ES_URL=http://127.0.0.1:9200
nexus data download-rag          # optional, network required
nexus data download-triage       # optional, network required
```

If Docker is available, start only the pinned local index:

```bash
docker run -d --name nexus-es -p 9200:9200 \
  -e discovery.type=single-node -e xpack.security.enabled=false \
  -e ES_JAVA_OPTS="-Xms1g -Xmx1g" \
  -v nexus-es-data:/usr/share/elasticsearch/data \
  docker.elastic.co/elasticsearch/elasticsearch:9.6.0
```

### 2b-2. Docker Compose (Nexus + Elasticsearch)

From a source checkout:

```bash
cp .env.example .env
# Set NEXUS_AUDIT_SECRET, NEXUS_PORTAL_PASSWORD, and NEXUS_BEARER_TOKEN to
# three independent random values before the first non-loopback server start.
docker compose up --build -d
docker compose ps
```

Compose starts `elasticsearch` (`9.6.0`, single-node, security disabled for the
local lab, persistent `nexus-es-data`) and waits for its healthcheck before
starting `dfir-nexus`. Nexus reaches it at `http://elasticsearch:9200`; the host
ports default to `9200` and `4508` and are configurable with `NEXUS_ES_PORT` and
`NEXUS_PORT`. `.env` and local MCP/client config files are excluded from the
Docker build context.

### 2d. LLM pipeline configuration (optional, agentic mode)

The `nexus pipeline` command drives an LLM investigation graph (evidence →
hunt → DRAFT findings → your approval). Create a `.env` in the working
directory (gitignored — never commit it):

```bash
NEXUS_LLM_MODEL=your-model-name          # e.g. gpt-4o, step-3.7-flash
NEXUS_LLM_BASE_URL=https://your-endpoint/v1   # any OpenAI-compatible API
NEXUS_LLM_API_KEY=***                    # optional for local endpoints
NEXUS_LLM_PROVIDER=openai-compatible     # or: openai | anthropic | ollama
NEXUS_LLM_CONTEXT_WINDOW=512000          # the model's context window, in tokens
NEXUS_LLM_EXTRA_BODY='{"chat_template_kwargs": {"enable_thinking": true}}'  # host's own fields
# NEXUS_LLM_REASONING=high               # OpenAI hosts only (reasoning_effort)
```

`NEXUS_LLM_REASONING` is OpenAI's `reasoning_effort` and is sent only to OpenAI hosts; set on any
other host it is not sent, and the run logs a warning saying so. A compatible host's own request
fields go in `NEXUS_LLM_EXTRA_BODY` as a JSON object, merged into every request: agnes-3.0-flash has
no reasoning levels and turns thinking on with `chat_template_kwargs.enable_thinking`.

`NEXUS_LLM_PROVIDER` is optional — it defaults to `openai-compatible` whenever
`NEXUS_LLM_BASE_URL` is set, which works with any OpenAI-compatible service
(OpenAI, StepFun, LiteLLM, vLLM, Ollama `/v1`, ...). Legacy
`NEXUS_MODEL="provider/model"` routing still works.

**Retrieval, latency and ingestion tuning (all optional):**

| Variable | Default | Purpose |
|----------|---------|---------|
| `NEXUS_RAG_DEVICE` | `auto` | Embedding device: `cpu` \| `cuda` \| `cuda:0` — `auto` picks CUDA when the installed torch build has it (the log line reports the device). |
| `NEXUS_LLM_TIMEOUT` | `180` | Seconds per LLM request; raise it (e.g. `600`) for slow long-context providers — a stalled provider can never hang a turn. |
| `NEXUS_LLM_MAX_RETRIES` | `10` | Retries of one LLM call on a transient provider error (408/409/429/5xx, connection errors), with exponential backoff (0.5 s doubling to an 8 s cap, about 55 s over 10) and the provider's `Retry-After`; any other 4xx fails at once. One retry policy for every client (D385). |
| `NEXUS_LLM_EGRESS` | unset | `raw` disables the egress anonymizer. By default, when the endpoint is **not** loopback, victim identifiers (hostnames, private IPs) are replaced with stable per-case tokens (`{{HOST_1}}`) before the request and restored in the reply — including on the async and streaming paths. Tokens persist in `analysis/egress_tokens.json` so the same host keeps the same token across turns. Adversary IOCs are meant to be preserved; the anonymizer's current allowlist gaps are tracked in the register (the token file is the audit trail of what was masked). |
| `NEXUS_MODE1_TURN_TIMEOUT` | `900` | Outer steering-turn budget (seconds); must stay above `NEXUS_CONTEXT_LOOP_SECONDS` (default 360). The bounded tool loop returns a partial result before this ceiling. Legacy alias `NEXUS_MODE2_TURN_TIMEOUT` is still read. |
| `NEXUS_MODE2_FOLLOWUPS` | `8` | Max follow-up corroboration rounds the Mode 2 (multi-role) supervisor may add (0–24). Each round is a new work order for inferred or refuted candidates. The run stops early on `converged_no_new_evidence`, and immediately on examiner stop. |
| `NEXUS_MODE2_{ROUNDS,CALLS,SECONDS}` | `24`/`48`/`1800` | Per-agent tool budget inside one Mode 2 (multi-role) work order (highs 80 / 200 / 7200). The character ceiling is the context window, not a fixed slice. |
| `NEXUS_MODE3_{MAX_AGENTS,MAX_SUPERSTEPS,MAX_CALLS}` | `6`/`10`/`120` | Mode 3 (multi-agent) run governor (highs 10 / 20 / 400). A hit cap ends the superstep with an honest partial. |
| `NEXUS_MODE3_{SETTLE_SUPERSTEPS,MAX_REDISPATCH}` | `2`/`2` | Quiet supersteps before the join settles; bounded re-dispatch passes per dispute. |
| `NEXUS_MODE3_{ROUNDS,CALLS,SECONDS}` | `24`/`48`/`1800` | Per-seat tool budget inside one superstep (same shape as Mode 2). |
| `NEXUS_CONTEXT_LOOP_{ROUNDS,CALLS,SECONDS}` | `8`/`16`/`360` | Shared bounded-loop budget for LLM turns. The multi-role runtime uses `NEXUS_MODE2_{ROUNDS,CALLS,SECONDS}` and the multi-agent runtime `NEXUS_MODE3_{ROUNDS,CALLS,SECONDS}`. `0` here is not unlimited — the loop needs at least one round. |
| `NEXUS_LLM_CONTEXT_WINDOW` | `1000000` | Your model's max context window (tokens). The LLM and agent runtimes pack `window × fill` and do not apply a smaller character cap. Also settable per run in the Briefing run panel (stored in `analysis/mode1_run_options.json`; the legacy `mode2_run_options.json` is still read). |
| `NEXUS_CONTEXT_FILL_RATIO` | `0.7` | Share of the window packed into prompts. Every packed context is persisted to `analysis/llm_context/` for audit; usage is logged, never capped. |
| `NEXUS_CONTEXT_RETRY_RATIO` | `0.5` | Downgrade ratio for the one retry when a provider rejects an over-long prompt. |
| `NEXUS_INTERPRET_ROUNDS` | `3` | Default interpretation rounds for the LLM interpretation loop (1–5). Also settable per run before processing. |
| `NEXUS_WEB_ALLOW` | unset (off) | `1` enables the opt-in `web_search`/`web_fetch` tools (loopback/private blocked). |
| `NEXUS_PCAP_TIMEOUT` | command timeout | tshark conversion timeout for raw PCAP ingestion. |

**Complete-data-stream behavior (Phase 4k.2):**

| Variable | Default | Purpose |
|----------|---------|---------|
| `NEXUS_INDEX_BATCH` | `4000` | Documents per Elasticsearch bulk request. This is a transfer batch; indexing continues until every eligible row is submitted. |
| `NEXUS_TOOL_LANE_CONCURRENCY` | `1` | Tool-lane job parallelism (`1..4`). `1` keeps execution order deterministic for reproducibility; `2..4` cuts wall time on multi-core hosts (outputs are order-independent). |

Evidence import and N4 indexing retain every parsed artifact, eligible file,
and matching row; no application-configured record caps are applied. There are no
application-defined per-file, per-family, total-row, row-text, or field-value
caps. Search responses use `limit`/`offset` paging and return `next_offset`;
continue until `complete=true`. Elasticsearch is paged with `search_after`.
Legacy `NEXUS_INDEX_*CAP`, `NEXUS_INDEX_MAX_DOCS`, `NEXUS_N4_*`,
`NEXUS_SCAN_MAX_FILE_MB`, and `NEXUS_CSV_MAX_RECORD_*` settings are ignored.

**Network evidence (Phase 4k.2):**

| Tool | Role | Notes |
|------|------|-------|
| `tshark` | PCAP ingest + flow projection (session guarantee) | Wireshark installs it; required on the analysis host for raw captures. |
| `zeek` | conn/dns/http/ssl/files logs | Runs on the SIFT host when the capture lives under `NEXUS_SIFT_EVIDENCE_ROOT` / `case_context.sift_evidence_root`; also runs locally when installed. |
| `suricata` | EVE alerts/flows (`eve.json`) | Same SIFT/local rule as zeek; imported by the existing Suricata importer. |
| `nfdump` | nfcapd NetFlow import (`-o csv`) | Required for binary nfcapd files; CSV exports parse without it. `apt install nfdump` on SIFT. |
| `tcpflow` | Optional HTTP/FTP object reconstruction | Opt-in; objects land as file evidence. |

Paths outside the SIFT evidence root get an honest SKIP row for the remote
lanes (the local flow projection still runs), so "no session data" is never
mistaken for "no traffic".

**HTTP audit trail (Phase 4k.3):**

| Variable | Default | Purpose |
|----------|---------|---------|
| `NEXUS_HTTP_LOG` | on | `0` disables the rotating HTTP/app access log. |
| `NEXUS_HTTP_LOG_DIR` | `logs/` | Where `nexus-http-YYYYMMDD.log` is written. |
| `NEXUS_HTTP_LOG_MAX_MB` / `NEXUS_HTTP_LOG_BACKUPS` | `50` / `7` | Rotation size and kept files. |
| `NEXUS_HTTP_AUDIT` | unset | `all` also records read (GET) portal requests; mutating requests are always recorded. |
| `NEXUS_HTTP_AUDIT_GLOBAL` | unset | `1` writes a global chain when no case resolves (off by default so tests/dev never pollute `~/.nexus`). |

Entries land in the hash-chained `case/audit/http.jsonl` (method, path with
query redacted, status, duration, remote) and in the rotating log file.

**Elasticsearch sizing for complete indexing:** budget ≈ `1 KB × docs`
(heap + disk) for this schema; a 5M-row case is ~5 GB. Give ES ≥ 4 GB heap
(`ES_JAVA_OPTS=-Xms4g -Xmx4g`) before large imports; the indexer streams in
`NEXUS_INDEX_BATCH` chunks so client memory stays flat regardless of size.


The per-case Elasticsearch index is **schema-versioned** (**v30**: structured
`host`/`user`/`event_id` + parsed `fields.*` + timestamp authority
`ts_raw/ts_src/ts_precision/ts_tz_assumed/ts_year_assumed`, with per-family
coverage in the digest and Evidence page). Old indexes rebuild automatically on
the next processing run; force it with `nexus index rebuild`.

**Query model by mode:** Mode 1 (LLM) uses the **typed DSL** (any catalog column:
`=` exact, `!=`, `> >= < <=` on numeric/date, `a..b` ranges, `exists:`,
`in:(…)`, `ts:>=…`/`after:`/`before:`; `field:value` = contains; unknown fields
are rejected with suggestions) through the editor/steer chat, and the
ES-native tools in the guided chat. Modes 2/3 agents use **ES-native tools**
(`es_fields`/`es_search`/`es_aggregate`/`es_sample`) — Elasticsearch is
required, there is no CSV fallback for agent analysis.

### 2d-3. Where the data lives

Everything persistent lives under `~/.nexus` (override the root by pointing the
individual variables below):

```
~/.nexus/
  active_case          the active-case pointer (one line: the case id)
  config.yaml          examiner config, tool paths
  cases/<case-id>/     the case: evidence/, extractions/, analysis/, audit/,
                       findings.json, timeline.json, transparency.jsonl, ...
  cases/cases.db       the canonical record store (SQLite)
  data/rag/            RAG index + its Chroma database
  data/triage/         triage baselines
  passwords/           examiner password hashes (PBKDF2-SHA256)
  audit_secret         the per-install audit-chain secret
  transparency/        the hash-chained approval log
```

Every path is relocatable, and the test suite relocates all of them:

| Variable | Default | Purpose |
|----------|---------|---------|
| `NEXUS_CASES_ROOT` | `~/.nexus/cases` | The case store: case folders and `cases.db` |
| `NEXUS_DATA_ROOT` | `~/.nexus/data` | RAG index and triage baselines (including the Chroma database) |
| `NEXUS_ACTIVE_CASE_FILE` | `~/.nexus/active_case` | The active-case pointer |
| `NEXUS_AUDIT_DIR` | `~/.nexus/audit` | Audit output when no case resolves |

The pytest suite and the script suites redirect the paths they touch to a temp
directory and refuse to write your real store, so a test run never needs
`USERPROFILE` redirected. See [`../tests/README.md`](../tests/README.md).

Native mode effort is stored with the case: `.trace/model_calls-<run-id>.jsonl` and the run record's `model_measurement` section. It reports model invocation counts, prompt-content characters, elapsed model time, pending calls and initial indexed-row/lead counts. Missing callback support or interrupted/resumed measurement is reported explicitly. These are client invocation measurements, not billed-token totals or provider HTTP-request counts. The trace contains measurement metadata; existing context audits are separate.

Use the normal native mode commands; no monitoring wrapper, model/environment change or extra service is needed. See [NEXUS-MODE.md](NEXUS-MODE.md#what-stays-constant-across-all-modes) and [ARCHITECTURE.md](ARCHITECTURE.md#native-model-effort-measurement).

### 2e. RAG index and triage baselines

Both knowledge stores are looked for locally first (`~/.nexus/data/rag`,
`~/.nexus/data/triage`). The setup scripts check them and can download the
prebuilt releases; wheel/manual users run the same CLI commands directly:

```bash
nexus data download-rag
nexus data download-triage
```

Both commands are no-ops when the dataset is already present. They require
network access to the configured release repository and can be skipped with
`--skip-data` / `-SkipData` or retried later.

RAG is served **only on the Windows examiner MCP** (`nexus serve --http`).
SIFT does not load torch/Chroma. The pipeline (and any other client) calls
`forensic_rag_search` over HTTP on the Windows host.

- `NEXUS_RAG_MODEL` (alias `NEXUS_RAG_EMBED_MODEL`) — HuggingFace id **or**
  a local snapshot directory. Default: `BAAI/bge-base-en-v1.5`.
  This **must** match the embeddings in the Chroma index (`metadata.json`
  → `"model"`). On first load, DFIR-Nexus resolves the id against the local
  HuggingFace hub cache (`~/.cache/huggingface/hub/models--BAAI--bge-base-en-v1.5`)
  and sets `local_files_only=True` so it does not hit the network.
- `NEXUS_RAG_MODEL_REVISION` — hub ref (default `main`).
- `NEXUS_RAG_RELEASE_REPO` / `NEXUS_TRIAGE_RELEASE_REPO` — point at your own
  GitHub release assets (`owner/repo`) instead of the default source.

`forensic_rag_status()` reports `model`, `model_load_path`, `model_source`
(`hf_hub_cache` | `explicit_dir` | `huggingface_id`), and `local_files_only`.

### 2e-2. Framework knowledge registries (ITM / ATT&CK / ATLAS / MBC)

Four framework registries ship **compiled** inside the package
(`src/nexus/data/knowledge/`); nothing is fetched at runtime:

| Registry | File | Rebuild |
|---|---|---|
| Insider Threat Matrix (Forscie, Apache-2.0) | `itm/itm_registry.yaml` | `python scripts/build_itm_registry.py` |
| MITRE ATT&CK deep — enterprise/ICS/mobile (CC BY 4.0) | `attack/attack_registry.yaml` | `python scripts/build_attack_registry.py` |
| MITRE ATLAS — AI/ML (Apache-2.0) | `atlas/atlas_registry.yaml` | `python scripts/build_atlas_registry.py` |
| MITRE MBC v3 — malware behaviors (Apache-2.0) | `mbc/mbc_registry.yaml` | `python scripts/build_mbc_registry.py` |

The rebuild scripts download the raw upstream JSON/STIX/YAML (gitignored and
excluded from wheels) and recompile the registry; attribution is retained in
each folder's `NOTICE.txt`. Registries ground the Mode 1 (LLM) scribe,
query proposals + interpretation, and the multi-role / multi-agent work-order
planning and tool-selection prompts;
`nexus doctor` lists them under "knowledge sources", and the report shows
per-stage Insider Threat Matrix coverage. Needle packs
(`needles/itm_needles.yaml`, `needles/external_needles.yaml`) are the examiner's
keyword pivots — a vocabulary gate keeps bare event IDs and evidence file names
out of them (they belong to typed field checks); no mode counts them as signal.

### 2f. Elasticsearch (N3 index — agent modes and timeline)

Mode 1 can use the deterministic CSV backend when `NEXUS_ES_URL` is empty.
Mode 2, Mode 3, N3 indexing, and the ES timeline require a reachable cluster.
The setup scripts and Compose stack pin **Elasticsearch 9.6.0** and configure
the URL automatically; wheel-only users can set it explicitly. Existing
Elasticsearch **8.19+** clusters remain compatible; 8.17.4 is EOL and must not
be used for new deployments:

```bash
nexus config env NEXUS_ES_URL=http://127.0.0.1:9200
```

Authenticated clusters use the same URL plus:

```bash
# Basic Authentication:
# NEXUS_ES_USER=elastic
# NEXUS_ES_PASSWORD=your-password
# API Key Authentication:
# NEXUS_ES_API_KEY=your-api-key
# Bearer Token:
# NEXUS_ES_BEARER_TOKEN=your-token
# For HTTPS clusters, use https://... in NEXUS_ES_URL
```

Run it with Docker (single node, security off for the lab):

```bash
docker run -d --name nexus-es -p 9200:9200 \
  -e discovery.type=single-node -e xpack.security.enabled=false \
  -e ES_JAVA_OPTS="-Xms1g -Xmx1g" \
  -v nexus-es-data:/usr/share/elasticsearch/data \
  docker.elastic.co/elasticsearch/elasticsearch:9.6.0
```

**Upgrading an existing volume:** setup scripts start an existing `nexus-es`
as-is; they never replace its image or data volume. Elasticsearch 9.6.0 must not
be pointed at an 8.17.4 data directory. Snapshot the old volume and follow
Elastic's supported upgrade path (8.19 before 9.x), or rebuild the case indexes
into a fresh 9.6.0 volume with `nexus index rebuild`. Keep the old volume until
the new cluster and its indexes are verified. The 9.6.0 acceptance probe used a
disposable container and did not modify `nexus-es` or `nexus-es-data`.

**Index lifecycle (what is managed today):**

- **Create** — lazily: `nexus index rebuild [--case CASE-…]`, or automatically
  during a pipeline run. The mapping comes from the shipped field registry
  (`src/nexus/data/schema/field_registry.yaml`, schema v30): explicit typed
  `fields.*`, `ignore_malformed`, date/numeric detection off; unmapped columns
  still land as `text+kw`.
- **Rebuild** — bumping `INDEX_SCHEMA_VERSION` drops and re-creates the index on
  the next ensure; incremental runs re-index changed files and purge files that
  disappeared. A guard **refuses a purge when the file resolution comes back
  empty** (a resolver bug must never look like deleted evidence).
- **Delete** — `nexus case clean` removes each cleaned case's index together
  with its folder/db. There is **no TTL/ILM policy**: an index lives as long as
  its case.
- **Persistence** — the `nexus-es-data` volume keeps ES data across container
  restarts/removals. Without the volume (plain `docker run`), indexes vanish
  when the container is removed — they are rebuildable from the case's
  extraction outputs, and case data itself is never touched.

### 2c. From source (contributors)
```bash
git clone https://github.com/Ganron007/DFIR-Nexus.git
cd DFIR-Nexus
python -m venv .venv
source .venv/bin/activate      # Linux / macOS
.venv\Scripts\Activate.ps1     # Windows (PowerShell)

pip install -e ".[all]"
```

A fresh clone intentionally has no `frontend/dist`. Editable installation now
succeeds before the UI build; the Hatchling hook adds the SPA to a release wheel
only when `frontend/dist/index.html` exists. To build the portal manually:

```bash
npm --prefix frontend ci
npm --prefix frontend run build
```

**Exit condition:** `nexus doctor` prints the `nexus doctor v<version>` header (`python -c "import nexus; print(nexus.__version__)"` prints `1.0.0`).

---

## 2.5 Environment before any investigation (required)

Do this **once per analysis host** before enabling the corresponding lane. A
missing parser is a setup failure for that lane, not an acceptable SKIP in its
tool ledger; it does not make the base CLI/case ledger unusable.

| Order | What | How you know it worked |
|------|------|------------------------|
| 1 | Package + extras | `pip install -e ".[all]"` — includes LangGraph / LangChain (`[pipeline]`) |
| 2 | Portable forensic binaries | Windows: `pwsh -File tools/fetch-windows-tools.ps1`. SIFT: `bash tools/fetch-linux-tools.sh`. Layout: [tools/README.md](../tools/README.md) |
| 3 | Python deps for those parsers | Fetch vendors ANSSI `bits`+`construct` **inside** `Tools/.../BitsParser/` (do not `pip install bits_parser` into the Nexus interpreter - it pins `construct==2.8.12` and conflicts with the vendored parser deps). KStrike needs `pip install libesedb-python` in the `nexus serve` interpreter |
| 4 | Core SIFT packages | `vol`, `fls`, `mactime` on PATH for memory/disk jobs |
| 5 | Doctor | `nexus doctor` → core READY; lane-specific missing binaries are OPTIONAL until that lane is enabled |
| 6 | MCP | `nexus serve --http` on each analysis host (`127.0.0.1:4508` Windows, SIFT on its lab IP) |
| 7 | RAG (coverage/design only) | Windows MCP `forensic_rag_status` = ready. Tools mode does not load RAG |
| 8 | Live Velociraptor (Stage 0 hunts) | §2.6 — `nexus collect tools` shows `velociraptor_live: True`. Collect runs **IR triage only** (`CADRE.Hunts.IRTriage` / `LinuxIRTriage`). Skip if you are not hunting live |

KAPE stays operator-downloaded (Kroll). Thumbcache Viewer CMD and LogFileParser stay cataloged until their CLI is verified — they are not silent SKIPs for missing bits/RDP parsers.

---

## 2.6 Live Velociraptor hunts (every examiner host)

Stage 0 `nexus collect run` will **skip** Velociraptor unless the examiner host is pointed at the **HTTP MCP** front (`:8002`). This is a required user step on each analysis PC — it is not set by install scripts, and it is not the DFIR-Nexus MCP on `:4508`.

Do **not** run `nexus collect run` until the operator freezes the scene. Setting env and running `nexus collect tools` is setup only.

| Step | What you do | How you know it worked |
|------|-------------|------------------------|
| 1 | Copy `.env.example` to `.env` in the repo root if you do not already have one | `.env` exists and is gitignored (never commit it) |
| 2 | On the Velociraptor **server**, open the MCP env file and copy `VR_MCP_API_KEY`. Confirm `GET http://<vr-host>:8002/health` returns ok | Health JSON has `"ok": true`. Typical path: `/etc/velociraptor/mcp.env` |
| 3 | In examiner `.env` set `NEXUS_VR_MCP_URL=http://<vr-host>:8002` and `NEXUS_VR_MCP_API_KEY=<that key>` | Both lines are present and non-empty |
| 4 | Leave `NEXUS_VR_USE_MOCK` unset. Do **not** set `NEXUS_VR_ENDPOINT` to gRPC `:8001` | `:8001` is Velociraptor gRPC. Nexus hunts over MCP HTTP `:8002` |
| 5 | From the repo root, run `nexus collect tools` (or `nexus doctor`) | `velociraptor_live: True` and `RemoteVRMCPClient` / `endpoint=http://<vr-host>:8002` |

`nexus` loads repo-root `.env` on import (existing process env wins). Open a new terminal after you edit `.env`.

`nexus collect plan` only SSH-probes the target. `nexus collect run` starts harvest. Wait for freeze before `run`.

---

## 3. Install Forensic Tools

DFIR-Nexus wraps external forensic command-line tools. Put portable copies under `Tools/windows/` or `Tools/linux/` (gitignored) using the fetch scripts in §2.5. **Do not treat "tool not installed" as a successful run.**

### 3a. Windows Forensic Tools Installation

To run Zimmerman tools, KAPE, Hayabusa, Chainsaw, Capa, and Yara natively on Windows, follow these installation procedures. Hayabusa / Chainsaw / Suzaku are **N2 parsers** (after `nexus evidence register`), not Stage 0 collectors.

#### Option A: Installing via Chocolatey (Simplest)
Chocolatey is a Windows package manager. If you do not have it, install it by opening an administrator PowerShell prompt and running:
```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force; [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor 3072; iex ((New-Object System.Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1'))
```
Once Chocolatey is installed, run the following commands to install the required forensic tools:
```powershell
# Eric Zimmerman's Tools (PECmd, MFTECmd, RECmd, SBECmd, etc.)
choco install ericzimmerman -y

# KAPE (Kroll Artifact Parser and Extractor)
choco install kape -y

# N2 EVTX parsers (not Stage 0 collect)
choco install hayabusa -y
choco install chainsaw -y

# Static Analysis and Threat Hunting
choco install yara -y
```

#### Option B: Manual Installation
If you cannot use Chocolatey, download the tools manually:
1. **Zimmerman Tools**: Download Eric Zimmerman's tools downloader script [Get-ZimmermanTools.ps1](https://f001.backblazeb0.com/file/EricZimmermanTools/Get-ZimmermanTools.ps1) and run it in a directory (e.g. `C:\Forensics\Zimmerman`).
2. **KAPE**: Download KAPE from [Kroll's official site](https://www.kroll.com/en/services/cyber-risk/incident-response-litigation-support/kroll-artifact-parser-extractor) and extract it to `C:\Forensics\kape`.
3. **Hayabusa / Chainsaw**: Download from their respective GitHub Release pages ([Yamato-Security/hayabusa](https://github.com/Yamato-Security/hayabusa/releases) and [WithSecureLabs/chainsaw](https://github.com/WithSecureLabs/chainsaw/releases)) and extract them.
4. **Capa**: Install via python: `pip install flare-capa`.
5. **Memory Acquisition & Analysis (WinPmem, DumpIt, Moneta)**:
   - WinPmem: Download from [Velocidex/WinPmem](https://github.com/Velocidex/WinPmem/releases) and place `winpmem.exe` in your path.
   - Moneta: Download from [forrest-orr/moneta](https://github.com/forrest-orr/moneta/releases).

---

### 3b. Linux / SIFT Workstation Installation

To run Volatility, Plaso, SleuthKit, Zeek, Yara, and other command-line utilities, you need a Linux environment.

#### Option A: Using SANS SIFT Workstation VM (Recommended)
The **SIFT (SANS Investigative Forensic Toolkit)** Workstation VM contains almost all these tools pre-configured:
1. Download the prebuilt SIFT Workstation Virtual Appliance (OVA format) from the [SANS Portal](https://www.sans.org/tools/sift-workstation/).
2. Import it into VMware Workstation, VMware Fusion, or VirtualBox.
3. SIFT 2024+ includes Python 3.12 out-of-the-box. Run setup scripts directly inside the VM.

*Alternatively, install SIFT tools onto a clean Ubuntu 22.04 LTS system using the SIFT CLI:*
```bash
wget https://github.com/sans-dfir/sift-cli/releases/download/v1.14.0/sift-cli-linux
chmod +x sift-cli-linux
sudo mv sift-cli-linux /usr/local/bin/sift
sudo sift install
```

#### Option B: Manual Tool Installation on Ubuntu 22.04 / 24.04
If you are using a standard Ubuntu host and do not want to install the entire SIFT suite, install individual packages:
```bash
# 1. Install SleuthKit, Yara, Tshark, and bulk_extractor
sudo apt update && sudo apt install -y sleuthkit yara tshark bulk-extractor

# 2. Install Plaso (log2timeline) via the GIFT PPA repository
sudo add-apt-repository ppa:gift/stable -y
sudo apt update && sudo apt install -y plaso-tools

# 3. Install Volatility 3
git clone https://github.com/volatilityfoundation/volatility3.git /opt/volatility3
cd /opt/volatility3 && pip install -r requirements.txt
sudo ln -s /opt/volatility3/vol.py /usr/local/bin/vol

# 4. Install Hayabusa
wget https://github.com/Yamato-Security/hayabusa/releases/download/v2.18.0/hayabusa-2.18.0-lin-x64.zip
unzip hayabusa-2.18.0-lin-x64.zip -d /opt/hayabusa
sudo ln -s /opt/hayabusa/hayabusa /usr/local/bin/hayabusa
```

---

### 3c. How DFIR-Nexus Resolves Executables

DFIR-Nexus resolves binaries when you call `run_command` (Linux) or `run_windows_command` (Windows):
1. **Windows:** `NEXUS_TOOL_PATHS` / `tool_paths` in `~/.nexus/config.yaml`, then the repo folder `Tools/windows/` (including Zimmerman `net10/` and versioned Hayabusa/Suzaku names). System `PATH` is **not** searched — personal copies of PECmd/EvtxECmd elsewhere are ignored.
   The Zimmerman tools are the official .NET 10 builds (2026.10), one folder per tool under `Tools/windows/zimmerman/net10/`, each pinned by URL, version and SHA-256 in `devtools/runbook/zimmerman-net10.json`. Install or check them with `pwsh -NoProfile -File devtools/runbook/zimmerman_net10.ps1 -Install` (or `-Verify`); `tools/fetch-windows-tools.ps1` calls the same installer. The `run_lane.ps1` preflight refuses the lane unless every lane tool matches its pin and the resolver selects that exact file. They need the .NET 10 runtime (`dotnet --list-runtimes` shows `Microsoft.NETCore.App 10.x`). NTFS `$LogFile` is parsed by MFTECmd; LogFileParser is no longer run by the lane.
2. **Linux/SIFT:** `PATH` (`shutil.which`), then `NEXUS_TOOL_PATHS` / `tool_paths`.
3. Specialized checks occur for variables like `NEXUS_HAYABUSA_DIR` (defaults to `/opt/hayabusa` on Linux).

#### Setting up `NEXUS_TOOL_PATHS`
If you installed your forensic tools in a custom directory (e.g. `C:\ForensicTools` on Windows or `/opt/forensics` on Linux), configure the path so DFIR-Nexus can find them:

*On Windows (PowerShell):*
```powershell
# Set for current session
$env:NEXUS_TOOL_PATHS = "C:\ForensicTools;C:\Program Files\KAPE"
# Or write to configuration file permanently:
nexus config --show # Find config path
```

*On Linux (Bash):*
```bash
export NEXUS_TOOL_PATHS="/opt/forensics:/opt/volatility3"
```
> [!NOTE]
> When defining multiple directories in `NEXUS_TOOL_PATHS` via environment variables, use the system PATH separator: `;` on Windows, `:` on Linux. In `config.yaml` it is represented as a YAML list.

---

## 4. Configure Identity & Secrets

Both steps are required before the first case is opened. Both are terminal-only for security — no Web UI or LLM client can set your password.

### Set your examiner name
```bash
nexus config --examiner "alicesmith"
```
This writes `~/.nexus/config.yaml` with your examiner identifier. This identifier is converted to a lowercase, sanitized slug (e.g., `Alice Smith` → `alicesmith`). It is embedded in finding IDs (`F-alicesmith-001`), timeline events, audit trails, and HMAC signatures.

### Set the approval password
```bash
nexus config --setup-password
```
You are prompted **twice** via `getpass` (no echo). The password:
- Must be at least **8 characters**.
- Is hashed with **PBKDF2-SHA256** (600,000 iterations, 32-byte random salt) and stored at `~/.nexus/passwords/<examiner>.json` (`0o600`).
- Is never stored in plaintext.

> [!WARNING]
> The approval password is the human-in-the-loop trust boundary. Without it, `nexus approve` and the portal commit workflow refuse to run. The AI cannot bypass this block.

**Exit condition:** `nexus config --show` shows `password_set: true`.

---

## 5. VM and Lab Network Setup

In a professional environment (or when testing a multi-VM lab ecosystem), you will run DFIR-Nexus across distinct Virtual Machines (SIFT VM for Linux analysis, Windows Analyst VM for Zimmerman/KAPE parsing, and a Host/Client machine for the LLM agent).

```
                     ┌──────────────────────┐
                     │  LLM client          │
                     │  (Claude Code, etc.) │
                     │  IP: 192.0.2.1    │
                     └────┬──────────┬──────┘
                          │          │
           ┌──────────────┘          └──────────────┐
           ▼ (HTTPS / Port 4508)                    ▼ (HTTPS / Port 4508)
  ┌──────────────────────┐                 ┌──────────────────────┐
  │ SIFT VM (Linux)      │                 │ Windows Analyst VM   │
  │ IP: 192.0.2.41    │                 │ IP: 192.0.2.42    │
  │                      │                 │                      │
  │ nexus serve --http   │                 │ nexus serve --http   │
  │ --host 0.0.0.0       │                 │ --host 0.0.0.0       │
  │                      │                 │                      │
  │ Mounts: /evidence/   │                 │ Shares: C:\evidence  │
  └──────────────────────┘                 └──────────────────────┘
```

### 5a. Network Configuration
1. Ensure your VMs are configured with **Host-Only** or **Bridged** networking in VMware Workstation / VirtualBox so they can ping one another.
2. Determine the IP addresses of your VMs:
   - SIFT IP: `192.0.2.41`
   - Windows IP: `192.0.2.42`
3. Configure the firewall on both VMs to allow incoming TCP traffic on port `4508`.
   - On Linux (SIFT): `sudo ufw allow 4508/tcp`
   - On Windows: Add an Inbound Rule in Windows Advanced Firewall for Port `4508`.

### 5b. Evidence share (Windows owns the mount; SIFT maps it)

**Design decision:** the KAPE/triage volume is mounted **once on Windows**
(e.g. `H:\C`). Windows **SMB-shares** that tree. SIFT **CIFS-mounts** it at
`/mnt/windows_mount` (the stock SIFT mount point). Both toolsets then see
the **same bytes**:

| Host | Path | Tools |
|------|------|--------|
| Windows | `H:\C` (`NEXUS_SHARE_ROOT`) | Zimmerman, Hayabusa, … |
| SIFT | `/mnt/windows_mount` (`NEXUS_SIFT_TRIAGE_ROOT`) | Plaso `log2timeline`/`psort`, TSK, RegRipper |

SIFT already exports Samba `[cases]` (`/cases`, writable) and `[mnt]`
(`/mnt`, read-only). Use `\\<sift>\cases` from Windows to read Plaso output.
Do **not** put the HuggingFace/Chroma RAG index on this share.

Lab helper (elevated): `scripts/lab_share_kape.ps1` creates share `kape` on
`H:\C` and mounts it on SIFT. SCP is fallback only.

```powershell
# Windows (elevated)
.\scripts\lab_share_kape.ps1
$env:NEXUS_SHARE_ROOT = "H:\C"
```

```bash
# SIFT (if the script did not mount)
sudo mkdir -p /mnt/windows_mount
sudo mount -t cifs //<windows-host>/kape /mnt/windows_mount -o guest,ro,vers=3.0,uid=1000,gid=1000
export NEXUS_SIFT_TRIAGE_ROOT=/mnt/windows_mount
export NEXUS_SHARE_ROOT=/mnt/windows_mount
```

Super-timeline (FOR508): `log2timeline.py --parsers 'win7,!filestat'` against
the **mounted triage directory**. It does **not** need an E01. Full-disk E01
is a different investigation.

**Super-timelines are ingestion-only (design decision 2026-09-29).** They are
hours-to-days jobs whose output size "can be overwhelming" (FOR508 508.4);
building them inside the case pipeline would hold the lane and the evidence
gate for hours and delay every case behind one deep job. The examiner builds
the super-timeline on SIFT at their own pace
(`log2timeline.py --storage-file x.plaso <source>` → `psort.py -o l2tcsv -w
x.csv x.plaso`; raw disks need their partitions mounted first —
`kpartx -av`/`losetup -P`, `vgchange -ay` for LVM) and **ingests the result**:
`nexus sift ingest x.csv --as plaso` or the portal **Ingest** page. The
bounded in-lane SIFT pass stays quick (vol3, `mmls`, `fls -o`, opt-in
`bulk_extractor`); `NEXUS_SIFT_PLASO=1` remains a lab-only shortcut.

---

### 5c. SIFT lane wiring (integrated or ingest-only — the user's choice)

SIFT is an optional, explicitly selected lane. The user brings the SIFT
workstation; everything else is ours:

```bash
# once (verifies SSH + tools, lays out the case dirs, starts the SIFT-side
# Nexus MCP, prints the env block below)
nexus sift setup --case CASE-XXXX

# per case: mark SIFT analysis as REQUIRED (runs the online check now)
nexus sift enable --case CASE-XXXX      # or the "SIFT lane" selector in Case Setup
nexus sift status --case CASE-XXXX      # selection, remote paths, reachability
nexus sift disable --case CASE-XXXX     # clear the selection (recovery path)
```

Env block (examiner `.env` or the serve session):

```
NEXUS_SIFT_SSH_HOST=<sift-ip>
NEXUS_SIFT_SSH_USER=sansforensics
NEXUS_SIFT_SSH_KEY=~/.ssh/cadre-sift-key
NEXUS_SIFT_MCP_URL=http://<sift-ip>:4508/mcp
```

**Evidence:** the examiner stages it into
`~/.nexus/cases/<case>/evidence/` on the SIFT host (`nexus sift setup --case`
creates the layout). The lane never pushes disk/memory images implicitly.
Evidence already on the host can be registered without a local copy:
`nexus evidence register /remote/path --sift-hosted --sha256 <hex>`.

`scripts/stage-sift-evidence.ps1` is the repeatable version of that step — run it
whenever a case needs SIFT, since nothing is kept on the host between cases:

```powershell
# transfer the compact archive, extract on the host, verify by hash
./scripts/stage-sift-evidence.ps1 -CaseId CASE-XXXX `
    -Evidence  "Evidence-files\_staging\608-sift\dmz-www-disk.img,
                Evidence-files\_staging\608-sift\mem.raw" `
    -Archive   "Evidence-files\03-linux\608-sift\dmz-www\dmz-www-disk.7z" `
    -Extract -Verify

# see the plan without transferring
./scripts/stage-sift-evidence.ps1 -CaseId CASE-XXXX -Evidence path\to\mem.raw -WhatIf
```

Two habits it encodes:

- **Transfer the archive, extract on the host.** The 608-sift disk ships as a
  996 MB `.7z` containing the 20 GiB image, so staging that pair moves **4.2 GB
  instead of 24.7 GB**. Pass the archive with `-Archive`; the script sends it in
  place of the plain file and runs `7z x` on the host.
- **Verify, do not assume.** It compares sizes and hashes after the copy and
  fails on a mismatch; for an extracted archive it checks the file against the
  `.md5` the archive carries rather than re-reading 20 GiB.

It then prints the case-intake keys to set — `sift_required`,
`sift_evidence_root`, `sift_memory_file` and `sift_os` (match the **image**, not
the host) — so the lane can find the evidence.

**Reading a SIFT run.** Three behaviours matter when you read the ledger:

- **The lane names its case and run explicitly.** Command captures, tool output
  directories and retrieval share
  `<remote_cases_root>/<case_id>/runs/<run_id>/extractions`. A new run collects
  only its own products; older remote files remain untouched. The lane also
  aligns the active case for legacy tools. Standalone `run_command` calls may
  omit run identity; a named lane run always supplies both IDs.
- **A saved output is the whole capture**, not the reply slice the MCP returns.
  The command capture has no application-defined byte ceiling. The MCP reply
  may show a bounded preview, while the complete stdout and stderr are saved
  under the selected extraction path. Each invocation reserves a distinct
  capture name, including calls within the same clock tick. A tool timeout or
  non-zero exit remains visible as a failed job.
- **A row can be `WARN`.** The job ran and returned an output, but a
  prerequisite was empty: a process-list plugin with `psscan` > 0, or a registry
  key read when the module list is unreadable. A `WARN` is a **coverage gap, not
  a finding of absence** — it records a `coverage_gap` note that renders in the
  report's coverage section.

**Refusal semantics:** a case that selects unavailable SIFT work receives
explicit failed jobs in tools mode. The gate lists deferred SIFT work as waiting;
other evidence can be analyzed while it waits. A failed output transfer is an
operator-host processing failure and blocks the gate. Recover by restoring the
host and re-running, changing the examiner's selection (`nexus sift disable`),
or recording the examiner's audited skip (`nexus lane skip`). Windows evidence
on the same case keeps processing.

**Ingest-only (no SIFT host required):** outputs the examiner brings (plaso
CSV, TSK lists, vol JSON) are staged and indexed:

```bash
nexus sift ingest /path/to/output.zip --as plaso   # or the portal Ingest page
```

---

## 6. Multi-Machine Wiring

**For network security, configure a bearer token before exposing DFIR-Nexus over the network.** The MCP endpoint runs host binaries (`run_command` on Linux, `run_windows_command` on Windows), so reaching it means executing code as that server's user. What is enforced, precisely:

- **Non-loopback bind ⇒ the token is required.** `nexus serve --http --host 0.0.0.0` (or any non-loopback address) **refuses to start** without `NEXUS_BEARER_TOKEN`, alongside `NEXUS_AUDIT_SECRET` and `NEXUS_PORTAL_PASSWORD`. That is deliberate: fail closed rather than expose execution.
- **The token gates `/mcp` only.** A request to the MCP endpoint without `Authorization: Bearer <token>` gets `401`. The **portal is not gated by it** — it keeps its own password, rate limit and security headers — because a browser cannot send a bearer header on a navigation.
- **A loopback bind needs no token.** `nexus serve --http --host 127.0.0.1` is not reachable off the machine and behaves as before.
- **Both sides must match.** The client sends `NEXUS_BEARER_TOKEN` from its own environment as `Authorization: Bearer …`. If the two differ, every MCP call returns `401`.

### Step 1: Start servers with Bearer Authentication
Run these commands on their respective VM hosts.

*On SIFT VM (Linux):*
```bash
export NEXUS_BEARER_TOKEN="secure-passphrase-token-sift"
nexus serve --http --host 0.0.0.0 --port 4508
```

*On Windows VM:*
```powershell
$env:NEXUS_BEARER_TOKEN = "secure-passphrase-token-windows"
nexus serve --http --host 0.0.0.0 --port 4508
```

> **The SIFT lane does this for you.** `nexus sift setup --case <case>` generates the token into `~/.nexus/sift-mcp.env` on the SIFT host (creating the file, or adding the key to an older one that predates the requirement) and **prints it in the env block** — put that value in your examiner `.env` as `NEXUS_BEARER_TOKEN`. Server and client then match by construction.

### Step 2: Generate the Client configuration
On your examiner/client host (running Claude Code or Cursor), configure the client to communicate with both servers:
```bash
nexus setup client --sift 192.0.2.41:4508 --windows 192.0.2.42:4508
```
If the servers require a bearer token (`NEXUS_BEARER_TOKEN` set on the server),
the client sends `Authorization: Bearer <token>` automatically from its own
`NEXUS_BEARER_TOKEN`. The two values must be identical.

---

## 7. Wire your LLM Client

### 7a. Single Host (Solo Examiner)

#### Claude Code — Stdio transport (Zero Config)
Claude Code spawns DFIR-Nexus as a local subprocess. No network port is exposed. Add this to your project's `.mcp.json` or globally in `~/.claude/settings.json`:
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

#### Claude Code — HTTP transport (For Examiner Portal)
If you want the Examiner Portal web dashboard (`/portal`) running alongside the LLM, use the HTTP transport.
Start the server in a terminal:
```bash
nexus serve --http --port 4508
```
Then write this in `.mcp.json` / `~/.claude/settings.json`:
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

#### Server lifecycle (read this before closing the browser)
`nexus serve` is a **long-lived OS process**. The Examiner Portal is just a
browser client of it - closing the tab, the window, or the whole browser does
**not** stop the server, and any client (MCP) keeps talking to the old code.
Two consequences:

- **Code changes need a restart.** Python imports the modules once at process
  start; edit a file, and the running server still serves the previous code
  until you stop and start it again.
- **Stop it explicitly when you are done.** Started in your own terminal:
  `Ctrl+C`. Started in the background (script, agent, detached shell): kill the
  process tree:

```powershell
# Windows: stop the listener on 4508, then any leftover wrapper processes
Get-NetTCPConnection -State Listen -LocalPort 4508 |
  ForEach-Object { Stop-Process -Id $_.OwningProcess -Force }
Get-CimInstance Win32_Process |
  Where-Object { $_.CommandLine -match 'serve --http' } |
  ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
# verify: should print nothing
Get-NetTCPConnection -State Listen -LocalPort 4508 -ErrorAction SilentlyContinue
```

Rule of thumb: the examiner owns the server lifecycle. An assistant that
starts a server for a smoke test must stop it before finishing.

---

### 7b. Multi-Nexus Fleet Configuration (Lab / VM Topology)

After running the client setup wizard (`nexus setup client`), your global `.mcp.json` is generated to aggregate both SIFT and Windows endpoints:
```json
{
  "mcpServers": {
    "dfir-nexus-sift": {
      "type": "streamable-http",
      "url": "http://192.0.2.41:4508/mcp",
      "headers": {
        "Authorization": "Bearer secure-passphrase-token-sift"
      }
    },
    "dfir-nexus-windows": {
      "type": "streamable-http",
      "url": "http://192.0.2.42:4508/mcp",
      "headers": {
        "Authorization": "Bearer secure-passphrase-token-windows"
      }
    }
  }
}
```

Additionally, `~/.claude/settings.json` is configured with directory security deny rules to protect case files from arbitrary modifications by the LLM:
```json
{
  "denyRules": [
    "Edit(**/CASE.yaml)",
    "Write(**/findings.json)",
    "Bash(nexus approve*)",
    "Edit(**/.nexus/**)"
  ]
}
```

**Exit condition:** The LLM client shows both `dfir-nexus-sift` and `dfir-nexus-windows` tools loaded.

---

## 8. Download Baseline Databases

Certain features (like process triage validation and RAG knowledge search) remain dormant until you retrieve their static databases. The CLI commands work without an MCP client:

```bash
nexus data download-rag
nexus data download-triage
```

| Feature | CLI command | Size | Description |
|---------|----------|------|-------------|
| **RAG Knowledge Base** | `nexus data download-rag` | ~600 MB | ChromaDB semantic index containing SANS material, Sigma rules, MITRE ATT&CK techniques, LOLBAS, and KAPE targets. |
| **Windows Triage Baselines** | `nexus data download-triage` | ~2 GB | SQLite known-good baselines compiled from 2.6M+ clean Windows installations, process models, and named pipes. |

---

## 9. Verification & Troubleshooting

Check off items to ensure setup is functional:
- [ ] `python --version` / `python3 --version` is 3.12+.
- [ ] `nexus --version` prints `dfir-nexus 1.0.0`.
- [ ] `nexus doctor` runs and distinguishes READY core components from OPTIONAL add-ons.
- [ ] `nexus config --show` prints configuration details.
- [ ] `nexus serve --http` runs successfully on port 4508.
- [ ] `nexus portal` opens the portal correctly in a web browser.
- [ ] Mode 2/3/timeline: `NEXUS_ES_URL` is set and Elasticsearch 9.6.0 is reachable.
- [ ] CLI command integrity check: `nexus review verify` evaluates successfully.

The setup scripts print the same READY/OPTIONAL classification at the end. A
missing LLM key, RAG/triage dataset, or lane-specific forensic binary is an
optional capability gap, not a reason to hide the core installation status.

### Security regression checks

```bash
python -m pip install pip-audit
python devtools/security/pip_audit_check.py
cd frontend
npm audit --omit=dev --audit-level=high
npm audit --audit-level=high
```

The Python wrapper fails on every advisory except the exact upstream-blocked
IDs documented in `devtools/security/README.md`. CI runs the same checks on the
lean Python matrix, a full `[all]` security job, and both production/full npm
dependency trees.

For runtime issues, evidence workflows, and hands-on practice, proceed to **[guide.md](guide.md)**.
