# DFIR-Nexus CLI Reference

> Full command reference. See [guide.md](guide.md) for workflow context.

---

## Version

```bash
nexus --version                           # Print DFIR-Nexus version (also -V)
```

## Case Management

```bash
nexus case init "Case Name"               # Create a new case (auto-activates)
nexus case init "Ransomware" --case-id CUSTOM-001  # With custom ID

nexus case activate CASE-XXXXXXXX         # Switch active case
nexus case list                           # List all cases
nexus case close                          # Close active case (or --case-id)
nexus case reopen                         # Reopen closed case
nexus case migrate                        # Import legacy flat-JSON cases into SQLite
nexus case migrate --dry-run              # Preview migration

nexus case intake --question "..." --window 2020-11-14 --extras chrome_profiles
nexus case index INC-...                  # N3: index this case's extractions (needs NEXUS_ES_URL)
nexus case query INC-... --needles sdelete,.pst --backend auto
nexus case detections INC-... --finding-ids F-009,F-010   # D1 drafts for SIEM (not N5)

nexus case clean                          # Delete ALL cases + cases.db + reset active pointer
nexus case clean --yes                    # Skip confirmation prompt
nexus case clean --keep CASE-XXX-XXXX     # Preserve named case(s) while cleaning the rest
```

> **Hygiene:** `nexus case clean` wipes all `CASE-*` folders, `cases.db`, and the
> active-case pointer. It never touches the RAG index, model caches, or config.
> Use after manual/UI/pipeline testing sessions so dummy cases don't accumulate.
> Selective pruning: `python scripts/prune_cases.py` (dry-run) then `--apply`.

Portal **Steer** = intake + register. Portal **Query** = N4 hit table
(processed CSVs / case index, not Evidence-files). Empty hits = INSUFFICIENT.

Mental model: [NEXUS-MODE.md](NEXUS-MODE.md).

## Stage 0 — live IR collect

This is a **live run with authentication**, not a dump-for-Nexus script.
It is a product highlight: the same command produces a case pack against
**current Windows 11** and **modern Linux** (main kernels/distros).

`nexus collect import` is only for an IR tree you already have.

**`--profile disk` (ship spine — default):** collectors that must work on the current OS.

- **Windows:** Sysinternals, PersistenceSniper, wevtutil EVTX, KAPE `!SANS_Triage` (acquire only; `--kape-module none` is the default, and Stage 0 never parses), live Velociraptor `CADRE.Hunts.IRTriage`.
- **Linux:** POSIX volatile snapshot, journalctl (30 days) + ausearch, UAC `-p ir_triage` (SANS-style live response; not UAC `full`), live Velociraptor `CADRE.Hunts.LinuxIRTriage`.

**`--profile full`:** extra collectors (Kansa, DFIR-ORC, WinPmem/AVML, UAC `full`).
Missing or broken tools **skip with a reason**. Hayabusa / Suzaku / Chainsaw are
**N2 parsers** (`nexus pipeline --mode tools`), not Stage 0 collectors.
`--profile volatile` is process/net/log only (no KAPE/UAC/ORC).

```bash
nexus collect tools                       # every collector binary + VR live status
nexus collect plan --os windows --host <windows-host> --user analyst --identity ~/.ssh/id
nexus collect run  --os windows --host <windows-host> --user analyst --identity ~/.ssh/id
nexus collect run  --os linux   --host <linux-host> --user vagrant --identity ~/.ssh/id --sudo
nexus collect run  --os windows --host localhost --no-probe --profile full
nexus collect import D:\kape-out --os windows --hostname rd01 --case INC-...
```

`--only kansa,dfir_orc` or `--profile full` pulls optional collectors.
`--kape-module none` acquires the triage image only. `--kape-remote-path` uses KAPE already installed on the target. `--no-memory` skips WinPmem/AVML (DumpIt is not used — commercial). `--vr-client-id` if hostname match fails. Password SSH/WinRM: `NEXUS_COLLECT_PASSWORD` (never `--password`). Optional extras: install with `[collect]` from source (`pip install -e ".[collect]"`) or the release wheel (`python -m pip install "dfir_nexus-1.0.0-py3-none-any.whl[collect]"`) for paramiko / pywinrm.

### Live Velociraptor (examiner `.env` — required for hunts)

This is **your** host, not the Velociraptor VM install. Full table: [SETUP.md §8](SETUP.md#8-optional-live-velociraptor-hunts-stage-0).

1. Copy `.env.example` → `.env` (gitignored).
2. Set `NEXUS_VR_MCP_URL=http://<vr-host>:8002` and `NEXUS_VR_MCP_API_KEY` from the VR server MCP env (`VR_MCP_API_KEY`, often `/etc/velociraptor/mcp.env`).
3. Do not set `NEXUS_VR_USE_MOCK=1`. Do not point `NEXUS_VR_ENDPOINT` at gRPC `:8001`.
4. Check (no harvest): `nexus collect tools` → `velociraptor_live: True`.
5. `nexus collect run` harvests. Only after the operator says freeze.
   Stage 0 VR calls `CADRE.Hunts.IRTriage` (Windows) or `CADRE.Hunts.LinuxIRTriage` (Linux) after `Generic.Client.Info`. Heavier `CADRE.Hunts.*` packs stay on the VR server for a later hunt. KAPE/UAC on SSH targets do file triage.

Missing binaries are **skipped with a reason**, not omitted silently. Then Register
(separate from N1–N8): `nexus case init "IR host"` → `nexus evidence register <pack>`.
N2 EVTX parsers: `nexus pipeline --mode tools --case <pack>`.

## Evidence

```bash
nexus evidence register /path/to/file --case CASE-XXXXXXXX  # Register file with SHA-256 (--case required)
nexus evidence register file.dmp --case CASE-XXXXXXXX -d "Memory dump from DC01"
nexus evidence list --case CASE-XXXXXXXX                  # List registered evidence
nexus evidence verify --case CASE-XXXXXXXX                # Re-hash all evidence and check integrity
nexus evidence lock --case CASE-XXXXXXXX                  # Make evidence files read-only
nexus evidence unlock --case CASE-XXXXXXXX                # Restore write permissions
```

## Evidence gate (N2)

The tools lane must process every registered artifact before analysis starts.
If anything is unprocessed the gate is **blocked** and every analysis entry
point refuses until the lane is re-run or the examiner records an audited
skip.

```bash
nexus lane status --case CASE-XXXXXXXX                                    # Gate + N1-N8 stage states (exit 1 when blocked)
nexus lane skip --case CASE-XXXXXXXX --reason "accepted parser limitation"  # Password-verified, audited
```

## SIFT lane (optional, explicitly selected)

SIFT is an always-optional lane. Only a case that SELECTS it can be refused —
and only its SIFT jobs; Windows evidence on the same case is never affected.
While the host is unreachable the SIFT jobs fail and analysis is refused; the
recoveries are: bring the host up, clear the selection, or the audited skip.

```bash
nexus sift setup --case CASE-XXXX         # verify host + start MCP + print env block
nexus sift enable --case CASE-XXXX        # mark SIFT required (runs the online check)
nexus sift status --case CASE-XXXX        # selection, paths, reachability (exit 1 when blocked)
nexus sift disable --case CASE-XXXX       # clear the selection
nexus sift ingest timeline.csv --as plaso # ingest SIFT outputs (no host required)

nexus evidence register /remote/path --case CASE-XXXXXXXX --sift-hosted --sha256 <hex>  # evidence on the host
```

Super-timelines are **ingestion-only** by design (hours-to-days jobs): build
them on SIFT at your own pace and ingest the CSV — see [SETUP.md §9b](SETUP.md#9b-dual-machine-security-evidence-share--sift-lane).

## Findings & Approval

```bash
nexus approve --interactive --case CASE-XXXXXXXX            # Walk through all DRAFT findings
nexus approve F-analyst-001 --case CASE-XXXXXXXX            # Approve specific finding
nexus approve F-001 F-002 --case CASE-XXXXXXXX --note "Verified via memory analysis"

nexus reject F-analyst-003 --case CASE-XXXXXXXX --reason "False positive"
nexus reject --interactive --case CASE-XXXXXXXX             # Interactive rejection mode
```

## Review

```bash
nexus review findings --case CASE-XXXXXXXX                  # List all findings
nexus review findings --case CASE-XXXXXXXX --status draft   # Filter by status
nexus review findings --case CASE-XXXXXXXX --detail         # Show descriptions + MITRE techniques

nexus review timeline --case CASE-XXXXXXXX                  # Timeline events
nexus review timeline --case CASE-XXXXXXXX --type malware   # Filter by event type
nexus review timeline --case CASE-XXXXXXXX --start 2026-01-01  # Date range

nexus review iocs --case CASE-XXXXXXXX                      # List extracted IOCs

nexus review audit --case CASE-XXXXXXXX                     # View audit trail
nexus review audit --case CASE-XXXXXXXX --limit 50          # Limit entries

nexus review verify --case CASE-XXXXXXXX                    # Verify HMAC audit chain integrity

nexus review todos --case CASE-XXXXXXXX                     # List TODOs
nexus review todos --case CASE-XXXXXXXX --open              # Open only
```

## Report Generation

```bash
nexus report generate --case CASE-XXXXXXXX                  # Generate report (dfir default, stdout)
nexus report generate --case CASE-XXXXXXXX --profile full -s report.md  # Save full profile to file
nexus report generate --case CASE-XXXXXXXX --pdf --redact   # Vector PDF with secret redaction
nexus report generate --case CASE-XXXXXXXX --from 2026-01-01 --to 2026-06-01
```

## TODO Management

```bash
nexus todo list --case CASE-XXXXXXXX                        # List all TODOs
nexus todo add "Analyze memory dump" --case CASE-XXXXXXXX   # Create TODO
nexus todo complete TODO-analyst-001 --case CASE-XXXXXXXX   # Mark complete
```

## Configuration

```bash
nexus config --examiner "alice"           # Set examiner identity
nexus config --setup-password             # Set approval password (new identity)
# Forgot / never set HMAC password (PowerShell — no hidden prompt):
#   $env:NEXUS_APPROVAL_PASSWORD = '<new password>'
#   nexus config --examiner e2e_host --setup-password --replace
nexus config --show                       # Show current config
# Subcommand form also works: nexus config set --examiner "alice" / nexus config show

# Runtime environment (.env — LLM / Elasticsearch):
nexus config env NEXUS_ES_URL=http://127.0.0.1:9200   # Set ES backend (empty value removes)
nexus config env NEXUS_LLM_MODEL=step-3.7-flash NEXUS_LLM_BASE_URL=https://...
# Allowed `config env` keys: NEXUS_ES_URL, NEXUS_LLM_MODEL, NEXUS_LLM_BASE_URL,
#               NEXUS_LLM_API_KEY, NEXUS_LLM_PROVIDER, NEXUS_LLM_REASONING,
#               NEXUS_LLM_CONTEXT_WINDOW, NEXUS_LLM_EXTRA_BODY
# (Set NEXUS_ES_USER/NEXUS_ES_PASSWORD/NEXUS_ES_API_KEY/NEXUS_ES_BEARER_TOKEN in .env directly.)
# Same keys are settable from the portal Overview/Briefing preflight panel.
nexus data download-rag [--force] [--skip-delta]   # Fetch upstream AppliedIR bundle (~600 MB) + build local delta
nexus data build-rag-delta [--only ...] [--no-embed] [--no-prune]  # Build/refresh ITM/ATT&CK/ATLAS/MBC delta
nexus data download-triage                          # Fetch Windows triage baselines (~2 GB)
nexus data download-fixtures                        # Show paths to Evidence-files / fixtures trees
nexus doctor                                        # Full environment check (ES/LLM/RAG/tools/keys)
```

## Onboarding (quickstart)

```bash
nexus init                                # Environment check + client config
nexus init "Case Name" --evidence /path/to/disk.raw   # Also creates the case
nexus init "Case" --evidence a.evtx --evidence b.pcap # Repeatable evidence
```

Creates the case in the SQLite stack, registers + SHA-256 hashes each evidence
file, checks triage baselines / RAG index, and writes `nexus-config.json` for
your LLM client.

## Server & Services

```bash
nexus serve                               # Start MCP server (stdio mode)
nexus serve --http                        # Start HTTP server (port 4508)
nexus serve --http --port 8080            # Custom port
nexus serve --http --host 0.0.0.0        # Bind to all interfaces
nexus serve --http --dev                  # Debug mode: auto-clean all cases on startup

nexus portal                              # Open Examiner Portal in browser

nexus service status                      # Check service status
nexus service start                       # Start background service
nexus service stop                        # Stop background service
nexus service restart                     # Restart background service
```

## Pipeline (`nexus pipeline`)

```bash
nexus pipeline --mode tools --case /path/to/windows/image     # parsers only → TOOL-RUN.md
nexus pipeline --mode coverage --case /path/to/windows/image  # lane + LLM interpret → DRAFT
nexus pipeline --mode design --case /path/to/windows/image    # lane + ReAct extras + interpret
nexus pipeline --mode interpret --from-case INC-...           # reuse ledger, no re-parse
nexus pipeline --resume                                       # after nexus approve (HITL)
```

Modes: `tools` | `coverage` | `design` | `interpret` (aliases: `debug`→coverage, `react`/`hunt`→design).
Also `NEXUS_PIPELINE_MODE`. Contract: [NEXUS-MODE.md](NEXUS-MODE.md).

Requires the `[pipeline]` extra (included in `[all]`; from source: `pip install -e ".[pipeline]"`, or from the release wheel: `python -m pip install "dfir_nexus-1.0.0-py3-none-any.whl[pipeline]"`) and LLM env for coverage/design/interpret
(`NEXUS_LLM_MODEL` / `NEXUS_LLM_BASE_URL`). `tools` needs no LLM.

## Mode 2 — Multi-role runs (`nexus mode2`)

Supervised agent-role investigation over the active case — one work order at a
time, the same runtime and event stream as the Agent Run page
(`/portal/app/agent-run`). Requires a
configured model and the per-case Elasticsearch index (`NEXUS_ES_URL`);
agents use scoped **read-only** tools only and never stage or approve.

```bash
nexus mode2 plan   --case CASE-XXXXXXXX -q "Trace RDP activity and USB device use"
nexus mode2 run    --case CASE-XXXXXXXX -q "Trace RDP activity and USB device use"
nexus mode2 run    --case CASE-XXXXXXXX --run-id M2-20260925T060304-aacc7b  # continue paused run
nexus mode2 status --case CASE-XXXXXXXX --run-id M2-... [--json]
nexus mode2 steer  --case CASE-XXXXXXXX "chase WS01 and drop the exfil line"
nexus mode2 pause  --case CASE-XXXXXXXX --run-id M2-...
nexus mode2 resume --case CASE-XXXXXXXX --run-id M2-... [--no-run]
nexus mode2 stop   --case CASE-XXXXXXXX --run-id M2-...
nexus mode2 findings --case CASE-XXXXXXXX --run-id M2-... [--json]
nexus mode2 stage  --case CASE-XXXXXXXX --run-id M2-... [--json]
nexus mode2 export --case CASE-XXXXXXXX --run-id M2-... --output run.json
```

Notes:

- A **stopped**, **completed**, or **failed** run is terminal — `resume` and
  `run --run-id` refuse it; start a new run. Pause and stop also halt before
  verify and synthesis. `status` reads pause/stop from the control sidecar.
- `stage` skips candidates without real audit IDs (FD-001) and verifier-refuted
  items, and records `run_id` / `input_call_ids` lineage on each DRAFT.
- Approval stays examiner-only (`nexus approve` / Approval Desk); it is never
  part of `nexus mode2`.
- Elasticsearch is required: a run refuses before any work when the cluster is
  unavailable (`status=failed`, `stop_reason=elasticsearch_required`), matching
  Mode 3 and the pipeline gate.
- Run state lives under `cases/<CASE>/analysis/mode2_runs/` (`<run_id>.json`,
  `<run_id>.jsonl`, `<run_id>.control.json`, `<run_id>.steering.jsonl`).
- Tuning: `NEXUS_MODE2_FOLLOWUPS` (0–24, default 8),
  `NEXUS_MODE2_{ROUNDS,CALLS,SECONDS}` (default 24/48/1800). The character
  ceiling is `NEXUS_LLM_CONTEXT_WINDOW` × `NEXUS_CONTEXT_FILL_RATIO`.

## Mode 3 — Multi-agent runs (`nexus mode3`)

Concurrent investigation: a supervisor (model-chosen seats, deterministic
fallback) fans out evidence / correlation / pattern seats in one superstep.
Each publishes audit-backed **claims** on a shared board; a join opens
**disputes** and can re-dispatch bounded; unresolved disputes stay gaps.
Requires the per-case Elasticsearch index; agents use scoped read-only tools
and never stage or approve. Same UI stream as the **Investigation Board** on
Agent Run.

```bash
nexus mode3 run    --case CASE-XXXXXXXX -q "Trace RDP activity and USB device use"
nexus mode3 status --case CASE-XXXXXXXX --run-id M3-... [--json]
nexus mode3 board  --case CASE-XXXXXXXX --run-id M3-...
nexus mode3 steer  --case CASE-XXXXXXXX "chase WS01" --run-id M3-...
nexus mode3 pause  --case CASE-XXXXXXXX --run-id M3-...
nexus mode3 resume --case CASE-XXXXXXXX --run-id M3-... [--no-run]
nexus mode3 stop   --case CASE-XXXXXXXX --run-id M3-...
nexus mode3 stage  --case CASE-XXXXXXXX --run-id M3-... [--json]
nexus mode3 export --case CASE-XXXXXXXX --run-id M3-... --output run.json
```

## Mode 1, Verification & Cross-Mode Commands

```bash
nexus interpret      --case CASE-XXXXXXXX [--context independent|informed]
nexus brief          CASE-XXXXXXXX                            # Case briefing & leads summary
nexus verify-claims  --case CASE-XXXXXXXX                     # L1 citation/entity/timestamp checks
nexus coverage-audit --case CASE-XXXXXXXX                     # Coverage audit across tools & needles
nexus cross-mode     --case CASE-XXXXXXXX [--json]            # Compare stored Mode 1/2/3 findings
nexus selftest                                                # Prove agent boundary protections
```

Notes:

- Stopped/completed/failed runs are terminal; **resume only works on paused**
  runs and continues from the persisted board snapshot.
- `stage` copies only settled, audit-backed claims (FD-001/FD-003 enforced on
  the board) and keeps `run_id` / `input_call_ids` lineage.
- Tuning: `NEXUS_MODE3_{MAX_AGENTS,MAX_SUPERSTEPS,MAX_CALLS,SETTLE_SUPERSTEPS,MAX_REDISPATCH}`
  and `NEXUS_MODE3_{ROUNDS,CALLS,SECONDS}` per seat.
- Run state lives under `cases/<CASE>/analysis/mode3_runs/`.

## Ingest & Doctor

```bash
nexus ingest conn.log                     # auto-detect format
nexus ingest conn.log --source zeek       # skip sniffing
nexus ingest logs/ --recursive --limit 50
nexus ingest conn.log --case INC-20260815 --source zeek   # I3 merge; prints audit_id
nexus ingest capture.pcap                 # raw PCAP/PCAPNG — tshark-converted, then parsed

nexus index rebuild --case CASE-XXXXXXXX  # rebuild the case's ES index (schema v30)

nexus doctor                              # extras, catalog, indexes, optional keys
nexus doctor --health-url http://127.0.0.1:4508   # probe serve /health
nexus doctor --health-url skip            # skip the probe
```

`/health` not listening is an optional skip (start `nexus serve --http`), not a golden-path fail.
Collect inventory (KAPE/Kansa/DFIR-ORC/UAC/VR skip) is printed as info — missing KAPE or ORC is not a golden-path fail.

---

## Setup & Client Wiring

```bash
nexus setup test                          # Test connectivity
nexus setup client                        # Interactive LLM config wizard
nexus setup client --sift 10.0.0.2:4508 --windows 10.0.0.5:4508
nexus setup client --client claude-code   # Specific client type
nexus setup client --uninstall            # Remove config
```

## Audit & Execution

```bash
nexus exec run --case CASE-XXXXXXXX --purpose "YARA scan" yara rules.yar /evidence/
nexus audit log --case CASE-XXXXXXXX            # View audit trail
nexus audit summary --case CASE-XXXXXXXX        # Audit summary
```

## Backup & Sync

```bash
nexus export bundle.json --case CASE-XXXXXXXX         # Export case bundle
nexus merge bundle.json --case CASE-XXXXXXXX          # Import/merge case bundle
nexus backup create backup.zip --case CASE-XXXXXXXX   # Full case backup
nexus backup restore backup.zip                       # Restore from backup (SHA-256 manifest verified)
nexus backup restore backup.zip --skip-verify         # Explicitly bypass manifest checksum check
```

## Maintenance

```bash
nexus update                              # Pull latest code + rebuild
nexus update --check                      # Check for updates only
nexus update --no-restart                 # Update without restarting service
```
