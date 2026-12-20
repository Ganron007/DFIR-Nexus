# Nexus mode (the investigation loop)

This page is the operator mental model. Open it first: collect → register → N1–N8.

One product, three doors, one `case_id`:

1. **Nexus mode** (this page) — host pack: process, query, interpret, approve, export
2. **Import/ingest** — Zeek, Suricata, EVTX, EDR/SIEM export onto the **same** case
3. **Detection eng** — after the story: draft Sigma/KQL/Suricata for the SIEM team

Do import and detection **after** Nexus mode is honest on one pack.
They reuse the same query / HITL / report brain. They do not replace it.

## Stage 0 — live collect (before Register)

Stage 0 is a **live run** against a host you can authenticate to:

`nexus collect run --os windows --host <ip> --user <acct> --identity <key>`

**`--profile disk` is the default ship spine** (current Windows 11 / modern Linux):
Windows KAPE + Sysinternals + PersistenceSniper + wevtutil + Velociraptor IRTriage;
Linux POSIX volatile + journalctl + UAC `ir_triage` + Velociraptor LinuxIRTriage.
`--profile full` wraps extra *collectors* (Kansa, DFIR-ORC, WinPmem/AVML, UAC `full`)
and **skips with a reason** when a tool is missing or broken.

**Stage 0 is strictly IR collection. No parsers. No Hayabusa, no Suzaku, no
Chainsaw.** Those are N2 parsers. The empty `hayabusa-out/`, `chainsaw-out/`,
`suzaku-out/` folders that appeared in earlier Stage 0 packs were a mistake —
those tools must never run during collection. N2 runs them after Register.

**KAPE packing (forensically sound):** KAPE triage should be packed as a
**zipped VMDK** (or raw image), not as a plain folder of loose files. Stage 0
collects the VMDK; the examiner mounts it into a directory before Register;
N2 parses the mounted directory. A plain KAPE triage dumped into a folder is
not forensically sound and is not acceptable as the Stage 0 pack format going
forward. The pack format is:

```
pack/
├── hosts/<hostname>/
│   ├── kape/           → zipped VMDK or raw image (mounted before N2)
│   ├── velociraptor/   → VR IRTriage JSON (direct host collection)
│   ├── sysinternals/   → Sysinternals output (direct host collection)
│   ├── wevtutil/       → raw EVTX exports (direct host collection)
│   ├── kansa/          → Kansa CSV output (direct host collection)
│   ├── persistencesniper/  → PersistenceSniper CSV (direct host)
│   ├── orc/            → DFIR-ORC exports (direct host collection)
│   ├── volatile/       → POSIX volatile / UAC ir_triage (Linux direct host)
│   └── journal/        → journalctl export (Linux direct host)
├── elk/                → ELK exports (NOT direct host — goes to ingest)
├── monitor/            → Zeek/Suricata (NOT direct host — goes to ingest)
└── manifest.json
```

Writes `hosts/<hostname>/…` + `manifest.json`. **Not** an analysis dump.

Then **Register** (separate from N1–N8): `nexus case init` and
`nexus evidence register` the pack. After that, N2 parsers and N1–N8
run in examiner / thick / agents mode against the same `case_id`.

`nexus collect import <dump>` is the helper when you already have a KAPE image or
Kansa CSVs. Velociraptor is a **Stage 0 collector**: skipped honestly when the
server is mock or unreachable; live hunts run when examiner `.env` has
`NEXUS_VR_MCP_URL` + `NEXUS_VR_MCP_API_KEY` (HTTP `:8002`, not gRPC `:8001`).
See [SETUP.md §8](SETUP.md#8-optional-live-velociraptor-hunts-stage-0).
`nexus collect run` harvests — wait for operator freeze. Opt into overlap with
`--profile full`. Opt out with `--profile volatile`, `--only kansa,kape`,
or `--no-*`.

Without SSH or WinRM (or local) credentials, collection does not run. That is
the orchestrator boundary.

## Register stays outside N1–N8

Do **not** fold Register into N1–N8. Custody is a gate, not analysis.

| Activity | What it is |
|----------|------------|
| **Stage 0 Collect** | Live IR → pack on disk. No case required. No LLM. No parsers. |
| **Register** | `nexus case init` + `nexus evidence register <pack>`. HMAC / chain-of-custody. Also used for import-only cases (no collect). |
| **N1–N8** | Analysis spine on a registered `case_id`. Examiner / thick / agents are *how you drive* that spine, not extra stages. |
| **N2** | All direct host logs (Win/Linux/Mac): binary parsers + pre-collected host output → CSVs under the case with audit_id. Given a directory (pack or mounted VMDK) and recursively parses all host evidence. |
| **N3** | SQLite (default) or ES (optional) index of this case's N2 output. Not the lab SIEM. |

Why Register is separate:

- Import-only cases must register without collect.
- Re-running N2 must not re-register.
- The three Nexus modes all need an existing `case_id`. Mixing Register into N1 makes the LLM/agent modes awkward.

One collect command. Follow-up is **separate CLI commands**, not one mega-script.

A case is stable across retries. Each tools, coverage, design, or interpret execution creates an immutable `runs/<run_id>/` directory containing that execution's extractions, ledger, analysis, and reports. `active_runs.json` selects the current tools and interpretation runs without overwriting earlier output. Register unchanged evidence once; a changed pack must be preserved at a new path and registered as new evidence.

## Surfaces (CLI vs UI)

| Surface | What |
|---------|------|
| **Collect** | Stays **CLI** (`nexus collect`). Portable, headless, freeze-gated. No Portal harvest. |
| **Register + N1–N8 + ingest + detection** | CLI **and** Examiner Portal / MCP. Portal is the investigation desk. |

Do not put live IR behind a browser. Do not skip Register because the Portal can open a case.

## Mode 1 / 2 / 3 — control depth, one cockpit, one case

The N1–N8 spine, the case evidence, the audit chain, and the **Case Analysis
Cockpit** are identical in all three modes. The difference is **who initiates
the next action** — the examiner or the LLM/agent. The modes are **control-depth
presets**, not separate products or UIs.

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

> **UI purpose (all modes):** the Portal is the manual evidence-analysis
> workbench + the LLM/agent steering chat. Whether the LLM is thin (Mode 1),
> thick (Mode 1 guided), or agentic (Modes 2/3), the examiner always sees the
> same evidence, the same chat pane, and the same approval gate.

> **Final mode map (2026-09-25):** the product now ships exactly three modes —
> **Mode 1 — LLM** (the merged examiner-led + LLM-guided surfaces),
> **Mode 2 — Multi-role** (`nexus mode2`, `/mode2/run`), and
> **Mode 3 — Multi-agent** (`nexus mode3`, `/mode3/run`). Stored
> `CASE.yaml` values are canonical `1/2/3` with read aliases for pre-rename
> cases. Below, sections written as "Mode 1 — Examiner-Driven" and "Mode 2 —
> LLM-Guided" are both part of canonical Mode 1.

> **Honest status (2026-09-25):** all three modes are implemented; the one
> operator gate pass for this build remains pending. **Mode 1 — LLM** ships
> the full examiner surface (Explore, persistent Steer Chat with live evidence
> retrieval, Finding Workbench, Approval Desk, report steering) plus the
> coverage/interpretation loop. **Mode 2 —
> Multi-role** ships the supervised runtime (`nexus mode2`): plan approval,
> live steering, pause/resume/stop, verifier verdicts, DRAFT staging with
> lineage. **Mode 3 — Multi-agent** ships the concurrent runtime
> (`nexus mode3`): model-chosen seats, shared claim board, disputes and
> bounded re-dispatch, Investigation Board UI. Agents never stage or approve
> in any mode; the legacy plan/execute sliver endpoints are retired (`410 Gone`). **Phase 4 (enterprise UI rewrite) is
> complete** — React SPA at `/portal/app/*`; **Phase 4e** case segregation,
> SQLite evidence SOR and explicit `X-Nexus-Case` scoping are live.

### The two axes (do not confuse them)

| Axis | What it means |
|------|---------------|
| **Pipeline mode** (`tools` / `interpret` / `coverage` / `design`) | How the LangGraph runs — which nodes execute, in what order. Implementation detail. |
| **Product mode** (Mode 1 / 2 / 3) | Who drives the next action — examiner, LLM guide, or agent. Control depth. |
| **UI surface** (Cockpit: Explore / Timeline / Chat / Workbench / Approve / Report) | The one investigation workbench. Same in all modes. |

> **Depth is a case-level setting, not a chat mode.** Moving Mode 1 → 2 → 3
> changes *who initiates the next action* (examiner → LLM → agent). Evidence,
> parsed outputs (N2/N3), findings, and the audit chain are shared — switching
> depth never re-processes evidence. The seeded demo case is **synthetic**
> (mock files, no parsers ran) and is labelled as such in the dashboard.

### The Case Analysis Cockpit (one surface, all modes)

The Portal is **not** another SIEM dashboard, ticket system, or packet hunter.
It is the single case-reasoning workbench. The CLI remains available for
scripting and headless work, but the UI must expose every N1–N8 action:

| Pane | What the examiner does | What the LLM/agent can do |
|------|------------------------|----------------------------|
| **Explore** | Faceted search over parsed evidence (family, host, date, user, needle, regex). Bookmark hits. | LLM mode: scribe + guided queries. Multi-role / multi-agent: the agents run the same filters via tools and bring back claims/notes. |
| **Timeline** | Time scrubber, histogram, event lanes, brush-to-zoom. | LLM mode: none. Agent modes: events from new tools land here. |
| **Steer Chat** | Ask English questions, drill ("corroborate this", "drill into WS01"), and read cited answers. | **The Mode 1 (LLM) surface** — live evidence retrieval: plans **Elasticsearch query JSON**, runs `es_search`/`es_aggregate` over the case index, answers with citations + per-stage timings. The nav shows it only on Mode 1 cases; a Mode 2/3 case that opens the URL gets a pointer to Agent Run. The legacy plan/execute sliver UI and endpoints are retired (`410 Gone`); `/portal/api/case/seal` remains for case sealing. |
| **Agent Run** | Approve the work-order plan, watch agents/tools live, steer mid-run, pause/resume/stop, review verifier verdicts and lineage, stage DRAFTs, export the run. | Mode 2 (multi-role): one supervisor + scoped roles, one work order at a time. Mode 3 (multi-agent): concurrent seats on the shared board. Every plan, tool call, verdict and output appears in the SSE stream. |
| **Finding Workbench** | Bookmarked hits -> DRAFT builder + evidence list + scribe + validation. | Format DRAFTs (LLM mode). Propose DRAFTs (agent modes). Never self-approve. |
| **Approval Desk** | HMAC sign-off on DRAFT findings. | Nothing. Approval is always human. |
| **Report** | Trigger N8 from APPROVED. Steer the narrative per round (whole report or one finding). | LLM mode: shapes an evidence-constrained narrative from APPROVED findings under examiner steering — adds no evidence or facts, never approves. Agent modes: same boundary over agent-gathered evidence. |

### Mode 1 — LLM: examiner surfaces (merged ship door)

**The examiner does the analysis. The LLM is a thin scribe + NL query helper.**

The examiner explores evidence manually, selects hits, and tells the LLM to
scribe the DRAFT. The LLM does not choose queries, does not select hits, does
not approve.

```
Examiner opens Explore/Timeline
    |
    v
Examiner searches (needles, family, host, time) or types in chat
    |
    v
LLM helps: English -> needles + time window  (thin LLM: NL translator)
    |
    v
N4 query (code) -> hits with audit_id
    |
    v
Examiner reviews and bookmarks hits in Explore
    |
    v
Examiner drags bookmarks to Finding Workbench
    |
    v
LLM scribe formats DRAFT with RAG methodology  (thin LLM: scribe)
    |
    v
Examiner reviews DRAFT -> keep / reject / edit
    |
    v
HMAC on findings the EXAMINER built
    |
    v
N8 report from APPROVED only
```

**What the LLM does in Mode 1:**
- Translates English questions into N4 search terms
- Calls `forensic_rag_search` for methodology context
- Formats the examiner's selected hits into structured DRAFT findings
- Ranks the deterministic numbers into **Suggested Directions** (brief,
  grounded investigation starting points — the Mode 1 head start)
- Shapes the N8 report narrative from APPROVED findings under examiner
  steering (`/report/steer` rounds, whole-report or per-finding) — every
  claim stays constrained to the evidence rows shown

**What the LLM does NOT do in Mode 1:**
- Does not choose which hits become findings
- Does not write findings from scratch
- Does not choose tools or parsers
- Does not approve
- Does not invent facts or evidence beyond N4 hits and approved findings

**UI note:** LLM mode shows the guided walkthrough + Suggested Directions;
the agent modes show the Case Digest card (the digest is also available on the
LLM Briefing). The deterministic base (inventory, ledger, alerts, leads,
typed entities, intake) is shared by all modes. Directions are an LLM-mode layer —
the agent modes never feed directions back.

**Mode 1 is complete when the Portal has:**
- ~~Explore pane with faceted search + histogram~~ — **implemented** (Phase 1.3)
- ~~Timeline pane with time scrubber~~ — **implemented** (Phase 1.5, per-family lanes)
- ~~Persistent Steer Chat~~ — **implemented** (Phase 1.4)
- ~~Finding Workbench (bookmarks -> DRAFT)~~ — **implemented** (Phase 1.4)
- Existing Approval Desk and Report — **wired** (HMAC challenge-response)

> **Gate 1 status:** Mode 1 implementation complete and dual-audited
> (commit `7cc7ec0`), with the Phase 4/4e SPA cockpit on top. Operator review
> on a real case remains the gate before Mode 1 is declared *proven*.

### Mode 1 (LLM) — guided analysis: digest + interpretation loop + steer chat

**The examiner asks in plain language; the LLM queries the case's evidence
index, cites rows, and stages DRAFT findings for approval — then steers
conversationally with live evidence retrieval.**

The guided half of Mode 1 is the **product differentiator**, and it has two halves:

1. **Interpretation at processing time — a bounded loop.** After the
   deterministic lane, the LLM runs Orient → Verify ×N → Reconcile (round
   artifacts in `analysis/interpret_rounds/`): it receives the **Case Digest** — one deterministic artifact holding
   everything the case knows: scope (what IS and explicitly is **NOT** in
   evidence), inventory + parser ledger, the alert surface (every crit/high
   lead, each answered by its audit id), the top leads, entities with
   first/last-seen spans, the per-day timeline, and threat intel. It can pull
   raw detail on demand (`es_sample`/`es_search`/`es_aggregate` — the
   ES-native tools; typed `ts` ranges apply) and must
   **reconcile every digest item** — covered by a finding, assessed benign
   with a reason, or recorded as a gap. The context budget is the model's own
   window (`NEXUS_LLM_CONTEXT_WINDOW × NEXUS_CONTEXT_FILL_RATIO`, default
   1M × 0.7): as much of the case as the model can hold, never a small
   hand-picked cap. Every packed prompt is persisted to
   `analysis/llm_context/` so the examiner can audit exactly what the LLM was
   given.

2. **Live steering.** The examiner asks a question and the LLM answers it
   from the actual evidence, with citations, queries and per-stage timings.

LLM run options (rounds 1–5, default 3; context window) are set **before**
the run in the Briefing run panel.

```
Examiner sets rounds + context window, then runs the interpretation pipeline
    |
    v
Deterministic lane parses, indexes (ES), builds the Case Digest +
entity inventory + TI sweep  (analysis/case_digest.{json,md})
    |
    v
INTERPRET LOOP (bounded, audited; analysis/interpret_rounds/*.json):
  Round 0 ORIENT   — digest (its top leads cite their rows) -> hypotheses + evidence plan
                     (queries/aggregations/samples, each with a why)
  Rounds 1..N      — code executes the plan through the same audited MCP
     VERIFY          tools; the LLM reads the REAL rows and marks each
                     hypothesis confirmed/refuted/unknown (+ next round);
                     early stop when settled
  Final RECONCILE  — findings JSON; the deterministic checklist ensures every
                     alert, high-count needle, entity and gap is dispositioned
                     (one bounded extra pass for anything unmentioned)
    |
    v
Staging: DRAFT findings + interpretation.md (verdict + reconciliation of
        unaddressed items + coverage gaps) -> examiner reviews in Approve
    |
    v
Steer Chat: PLAN (fast path ~2 ms or LLM, each query with a why) -> EXECUTE
(guided/agent modes: allowlisted ES query JSON + ES-native
aggregations/`composite` paging; the typed editor: DSL pushed down to one ES
query) -> ANSWER (rows +
RAG/KB/TI helpers, citations, per-stage timings) + deterministic follow-up
chips (top host/exe/user, list users/hosts) — click to drill
    |
    v
N8 report from APPROVED only
```

**What the LLM does in Mode 1 (guided):**
- Answers examiner questions from the actual evidence rows, with citations
- Plans and runs its own ES queries (case-gated; FD-001 audit_ids)
- Reconciles the full deterministic digest (incl. negative evidence) during
  interpretation; pulls samples for texture
- Suggests DRAFT findings during interpretation; examiner edits or rejects
- Applies FD-006 (single-source stays LOW)

**What the LLM does NOT do in Mode 1 (guided):**
- Does not choose tools or parsers (the deterministic lane decides)
- Does not approve
- Does not write findings inside the steering loop
- Treats absent evidence classes as scope — never as a verdict

### Mode 2 — Multi-role (`nexus mode2`, `/mode2/run`; M1–M7 implemented)

**A supervisor runs scoped read-only agent roles one work order at a time over
the case evidence; the examiner approves the plan, steers mid-run, and stages
DRAFTs. This is a followable multi-role pipeline with agentic turns — the
concurrent multi-agent runtime is Mode 3 (`nexus mode3`, `/mode3/run`).**

Mode 2 turns the case question into a bounded investigation: the director
plans work orders (one per high-value evidence family, plus correlation and
pattern checks, with the relevant KB skill steps and content versions
attached), workers execute them one at a time through the shared audited tool
loop, a verifier re-checks every candidate's cited claims (confirmed /
inferred / refuted), an assessor appends bounded follow-up rounds, and
synthesis produces the narrative + DRAFT candidates. Nothing is staged or
approved by the agents.

> **Status (2026-09-25):** M1–M7 complete — supervisor state machine, seven
> scoped roles, all 37 KB skills mapped to a role, skill/work-order contracts,
> corroboration + examiner findings-feedback, event envelope + SSE, run API
> (`plan/run/status/events/steer/pause/resume/stop/stage`), CLI parity and the
> **Agent Run** page. Pause and stop halt before the next worker and before
> verify/synthesis. Resume refuses stopped, completed, and failed runs.
> Build acceptance was run `M3-20260925T060304-aacc7b` (4 orders, 1 follow-up,
> 13 verdicts, 4 DRAFTs) — the multi-role build-acceptance run of 2026-09-25,
> whose id predates the final M2- prefix. That case has been removed from the
> case store.
> **GATE 4j-D still rides with the operator GATE-B pass.**

```
Examiner question / case intake
    |
    v
Director plans work orders  (families + correlation + pattern; KB skills; examiner feedback)
    |
    v
Workers run read-only tools (es_*, rag_search, run_record, sample_rows) — every call audited
    |                              ^
    |                              |  steer / pause / resume / stop  (examiner, at any work-order boundary)
    v
Verifier: confirmed / inferred / refuted  ->  Assess: bounded follow-up rounds until corroborated or no new evidence
    |
    v
Synthesis: narrative + DRAFT candidates  (lineage: run_id + input_call_ids)
    |
    v
Examiner reviews Agent Run -> "Stage DRAFTs" -> Approval Desk HMAC -> N8 report from APPROVED only
```

**What the agents do in Mode 2:**
- Plan and run bounded read-only tool calls against the case index, shipped versioned skills and optional RAG
- Follow cited skill steps, cite rows with audit IDs, state coverage and gaps
- Corroborate or refute candidates; drop refuted items; stop on convergence

**What the agents do NOT do in Mode 2:**
- No write/approve/stage tools — staging is the examiner's Agent Run action
- No skipped mandatory lane, no invented evidence (negative-evidence rule)
- No hidden chain-of-thought — plans, work orders, tool calls and outputs are recorded and streamed

Mode 2 restores the full persisted work order and selects prior results through structured assignments and dependencies. Every role receives the same mandatory case facts once. Assigned pivots are consumed only by completed work that read evidence; failed, partial or blind work remains open. Convergence requires the remaining questions and pivots to be settled within the existing budgets.

### What stays constant across all modes

- Same `case_id`, same immutable runs, same audit chain
- Same N2 deterministic lane (parsers always run; agent can add, not skip)
- Same N4 code search (no LLM grep of raw disks)
- Same **Case Analysis Cockpit** (one UI for all modes)
- Same N6 human HMAC approval (no auto-approve in any mode)
- Same N8 template from APPROVED only (no new facts)
- Same ingest boundary (network/SIEM/cloud/EDR, not direct host)
- Same detection timing (after N8, not before)
- HMAC / FD-001..007 / AI-cannot-approve: **no compromise** in any mode

### Build order

> Historical build order — items 1–2 use the pre-rename names; both are part
> of canonical **Mode 1 — LLM** today. Item 3 covers the two agent depths.

1. **Mode 1 Cockpit** — Explore + Timeline + Steer Chat + Finding Workbench.
   The examiner can do the full N1–N8 loop without touching the CLI. Ship door.
   **Status: implemented + dual-audited (Phase 1, commit `7cc7ec0`).**
2. **Mode 2 reasoning** — Make the Steer Chat drive iterative query and
   corroboration. LLM proposes; examiner accepts/rejects. Same Cockpit.
   **Status: implemented + dual-audited (Phase 2, commits `fe62295`, `49720eb`).**
3. **Multi-role → multi-agent** — the agentic depths. Same Cockpit; Agent Run
   shows the plan/run/verify/stage lanes (Mode 2, `nexus mode2`) or the
   concurrent Investigation Board (Mode 3, `nexus mode3`).
   **Status: the supervised multi-role runtime M1–M7 is complete (2026-09-25);
   the concurrent multi-agent runtime (reducer board, `Send` seats, disputes,
   model supervisor, Board UI, CLI) is implemented. This dated build history
   does not certify current release acceptance.**
4. **Phase 4 enterprise UI rewrite** — React SPA cockpit at `/portal/app/*`
   replaced the hand-written HTML/JS proof-of-concept. API contracts unchanged.
   **Status: complete (Phase 4b workflow cockpit + Phase 4d UI hardening +
   Phase 4e case-management segregation + Phase 4f design conformance +
   Phase 4g needle quality + Phase 4h evidence intake).**

### Mode 3 — Multi-agent (`nexus mode3`, `/mode3/run`; concurrent)

**A supervisor spawns seats that work at the same time and argue on a board.**

The multi-agent runtime is the concurrent depth: a **model supervisor** reads
the objective, the indexed families, the board and any steering, and emits the
seat list (deterministic fallback kept). Evidence seats (one per family),
correlation and pattern run **in the same superstep**, each with its own
context, role allowlist and budget, and each publishes one **BoardEntry** of
audit-backed claims. The **join** groups claims by the subject their cited rows
give and the claim kind (`(subject type, subject value, claim_kind)`), never
by the seats' wording. It opens **disputes** on polarity conflicts (differing
wording is not one) and can re-dispatch the named seats within existing budgets.
Completion accounts for all leads, questions, pivots and pending verifier work;
quiet wording alone cannot settle open work. A budget stop can leave explicit gaps. Unresolved disputes
are **gaps, never findings**; only settled, audit-backed claims become DRAFT
candidates. A draft's subject and the cross-mode comparison use the same
subject (ARCHITECTURE.md, Finding subject and category). Known gap: a
`time_order` claim carries its ordering in its value, so two contradictory
orderings are not yet a dispute.

Controls and surfaces: `nexus mode3
run|status|board|steer|pause|resume|stop|stage|export`, the API
(`/portal/api/mode3/run*`), and the **Investigation Board** on Agent Run
(concurrent board, disputes, join decisions, live SSE, steer/pause/resume/stop,
examiner staging). Same rules as every mode: read-only tools, every call
audited, DRAFT-only, examiner approves.

Every Mode 3 seat receives mandatory case facts plus context selected by its structured assignment. Shared settlements remain visible, and final composition receives the same once-built facts. Failed, blind or assignment-only seats cannot supply an evidence-backed disposition or verifier corroboration.

All three native modes record model effort in their run record and case-local trace: invocation counts, prompt-content characters, elapsed model time and initial indexed-row/lead counts. Unavailable or interrupted measurements stay explicit. These are client invocation measurements, not billed-token or provider HTTP-request counts. See [SETUP.md §5](SETUP.md#5-where-everything-lives) for storage and [ARCHITECTURE.md](ARCHITECTURE.md#native-model-effort-measurement) for the callback lifecycle.

## Product flow (canonical)

One product, one `case_id`. Stage 0 is skippable for import-only cases. Register is not.
The three Nexus modes are **how you drive** N1–N8 — not extra stages after N8.
After ingest, “Nexus again” means re-run **N4→N8** on merged evidence — not collect / register / N2 from scratch.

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
    N1["N1 Intake<br/>question · window · playbooks"]
    N2["N2 Process<br/>all direct host logs (Win/Linux/Mac)<br/>parsers + pre-collected → extractions/ + audit_id"]
    N3["N3 Index<br/>SQLite default · ES optional<br/>this-case N2 output only · no LLM"]
    N4["N4 Query<br/>code search · hits only · no LLM"]
    N5["N5 Interpret<br/>LLM narrates N4 hits only"]
    N6["N6 Approve<br/>human HMAC · DRAFT → APPROVED"]
    N7["N7 Timeline<br/>hits + ingest chronology"]
    N8["N8 Export<br/>template from APPROVED · no new facts"]

    N1 --> N2 --> N3 --> N4 --> N5 --> N6 --> N7 --> N8
  end

  REG --> N1

  MODE["How you drive the same spine<br/>Mode 1 LLM · Mode 2 multi-role · Mode 3 multi-agent"]
  MODE -.-> NEXUS

  ING["Ingest<br/>Zeek / Suricata / PCAP / EDR / SIEM / cloud / TI<br/>non-direct-host only · PCAP parsed via tshark<br/>onto the same case_id"]

  N8 -->|"host story honest"| ING
  ING -->|"merge onto case"| N4

  DET["Detection eng optional<br/>draft Sigma / KQL / Suricata<br/>after APPROVED story · for SIEM team"]
  N8 -->|"APPROVED narrative ready"| DET

  UI["Examiner Portal / MCP<br/>Register · N1–N8 · Ingest · Detection · HMAC"]
  UI -.-> REG
  UI -.-> NEXUS
  UI -.-> ING
  UI -.-> DET
```

### How to read it

| Step | What it is | What it is not |
|------|------------|----------------|
| **Stage 0** | Live IR → pack on disk | Analysis, parsers, Portal harvest |
| **Register** | Custody gate into a case | An N1–N8 step |
| **N2** | All direct host logs (Win/Linux/Mac) → parsers + pre-collected host output → CSVs + audit_id | Network/SIEM/cloud/EDR (that is ingest, after N8) |
| **N3** | SQLite/ES index of this case's N2 output | The lab SIEM; a global ES store |
| **N1–N8** | The investigation brain | Three separate products |
| **3 modes** | *How* you drive N1–N8 | Extra stages after N8 |
| **Ingest** | Network/SIEM/cloud/EDR/PCAP onto **that** case (after N8) | A second collect / re-register / direct-host re-parse |
| **Nexus again** | Re-run **N4→N8** on merged evidence | Collect / Register / N2 from scratch |
| **Detection** | Optional drafts after APPROVED | Required next click; not N5 |

### Happy path (host first, then network)

```text
Collect (CLI) ──► Register ──► N1→N2→N3→N4→N5→N6→N7→N8
                                      │
                                      ▼ (optional)
                                   Ingest logs
                                      │
                                      ▼
                              N4→N5→N6→N7→N8 again
                                      │
                                      ▼ (optional)
                              Detection drafts (D1)
```

### Import-only shortcut

```text
Existing dump ──► Register ──► N1–N8 ──► (Ingest?) ──► (Detection?)
```

### N1–N8 spine (locked)

```
N1  Intake     examiner question + window + playbooks
N2  Process    all direct host logs (Win/Linux/Mac) → parsers + pre-collected → CSVs + audit_id
N3  Index      ES or SQLite index of THIS case's N2 output (no LLM)
N4  Query      code searches processed output    (no LLM)
N5  Interpret  LLM narrates N4 hits only
N6  Approve    human HMAC; reject / redirect
N7  Timeline   chronology from hits + ingest
N8  Export     Python template from APPROVED     (no new facts)
D1  Optional   draft detections after N8
```

Facts never come from the model. Hits come from N4. Findings cite hits.
Empty hits = INSUFFICIENT, not a coverage gap, not a fake story.

Continuous improvement (AI forensics, better parsers, playbooks, RAG) lands **inside**
N1–N8 — not as a parallel product.

### N2 — host parser lane (all direct host logs)

N2 is the **deterministic host-artifact lane**. It is given a directory
(the registered pack, or a mounted VMDK image) and recursively parses all
direct host evidence it finds. It has two jobs:

1. **Run external binary parsers** against raw host artifacts — Hayabusa,
   Suzaku, Chainsaw, EvtxECmd (EVTX), PECmd (prefetch), MFTECmd (MFT),
   RECmd (registry), AmcacheParser, AppCompatCacheParser, SBECmd
   (shellbags), LECmd/JLECmd (LNK/jumplists), autorunsc, BitsParser, SRUM,
   Volatility (memory). Each tool writes CSVs to
   `runs/<run_id>/extractions/` and gets an `audit_id` in the HMAC chain.

2. **Ingest pre-collected direct host logs** that Stage 0 gathered as
   structured output. These are **direct from the host** — collected live
   or from a mounted image. They include:
   - **Windows:** Velociraptor IRTriage JSON, KAPE CSV modules, Kansa CSV,
     PersistenceSniper CSV, Sysinternals output, DFIR-ORC exports, wevtutil
     EVTX exports
   - **Linux:** Velociraptor LinuxIRTriage JSON, UAC `ir_triage` output,
     journalctl exports, POSIX volatile output (auditd, authlog, bash_history,
     syslog — when collected directly from the host)
   - **Mac:** (future) direct host collection output

   All direct host logs — Windows, Linux, Mac — go through N2, not the
   ingest lane. N2 registers them as extractions with `audit_id`.

**The boundary is "direct from host" vs "from another source":**

| Source | Lane | Why |
|--------|------|-----|
| Collected directly from the host (Stage 0, mounted image, live SSH) | **N2** | Direct host evidence; custody chain; audit_id |
| EDR console export (e.g. Defender, CrowdStrike, SentinelOne) | **Ingest** | Not direct host collection — filtered/processed by the EDR vendor |
| SIEM export (Elastic, Splunk, Wazuh) even if it contains host events | **Ingest** | Aggregated from multiple sources; not direct host collection |
| ELK dashboard export with host details | **Ingest** | From the SIEM, not from the host directly |
| Velociraptor hunt JSON from Stage 0 | **N2** | Direct host collection via VR client |
| Velociraptor server export from ELK/SIEM | **Ingest** | From the SIEM, not direct VR collection |

**Pre-parsed skip:** If the pack already contains parsed CSV/JSON output
(e.g. a prior Hayabusa run), N2 should detect it, skip the redundant parser
run, register the existing CSVs as N2 extractions with `audit_id`, and
proceed to N3. The examiner does not pay for a second Hayabusa pass on
already-timelined EVTX. (Note: Stage 0 no longer runs parsers — but
import-only cases may bring pre-parsed output from another tool.)

**What N2 does NOT cover:**

- Network telemetry (Zeek, Suricata, Wireshark/PCAP, Sysdig)
- SIEM exports (Elastic, Splunk, SecurityOnion, Wazuh, SocRates)
- EDR console exports (Defender, CrowdStrike, SentinelOne — not direct host)
- Cloud logs (Azure, CloudTrail, M365)
- Threat-intel feeds (AbuseIPDB, MISP, OTX, ThreatFox, VirusTotal)
- Any log that was not collected directly from the host

Those are the **ingest lane** (below), which runs after the first N1–N8 pass.

### N3 — case index (not optional in practice)

N3 indexes **this case's N2 extractions** so N4 can query large CSVs without
linear-scanning every file. Two backends:

| Backend | When | Storage |
|---------|------|---------|
| **SQLite** | Default. Always available, no external service. | `runs/<run_id>/analysis/case_index.sqlite` |
| **Elasticsearch** | When `NEXUS_ES_URL` is set and reachable. | Per-case ES index `nexus-case-<case_id>` |

SQLite is the **offline-first default**. It loads N2 CSVs into a local
per-case SQLite database with the same schema as the ES index
(`case_id`, `family`, `file`, `line`, `text`, `ts`). N4 query hits the
SQLite index first; if ES is available and has the case index, N4 can use
it for larger/faster wildcard searches.

ES is **not** your organization's SIEM (`192.0.2.50` / `elk`). N3 must not
point at the lab SIEM — it is a per-case working index, not a global
security monitoring store. See `case_index.py` guard.

N3 is "optional" only in the sense that N4 can fall back to **direct CSV
scan** (the `query_pack.py` needle search) if no index exists. But for any
case with Hayabusa-sized timelines (hundreds of MB of CSV), the index is
what makes N4 usable. The fallback is for small cases and offline-first
guarantees, not the intended production path.

### Ingest lane — network/SIEM/cloud/TI/EDR after N1–N8

The ingest lane is a **separate post-N8 step** that brings non-direct-host
telemetry onto the same `case_id`. It uses the Python importer registry
(`src/nexus/ingest/registry.py`) — 42 importers across 7 categories.

**The rule: if it was not collected directly from the host, it goes to ingest.**

**What belongs in ingest (v2 boundary):**

| Category | Importers | Why |
|----------|-----------|-----|
| **Network** | Zeek, Suricata, Wireshark/PCAP, Sysdig | N2 does not parse network captures. PCAP must be parsed via `tshark` (Wireshark CLI) into structured output before ingestion — not Arkime/NetFlow full packet analytics, but queryable network events for N4. |
| **SIEM** | Elastic, Splunk, SecurityOnion, Wazuh, SocRates | Aggregated from multiple sources. Even if the SIEM holds host events, they are not direct host collection. |
| **EDR** | EDR console exports (Defender, CrowdStrike, SentinelOne) | Processed/filtered by the EDR vendor — not raw direct host collection. |
| **Cloud** | Azure, CloudTrail, M365 | Cloud provider logs, not host logs. |
| **TI** | AbuseIPDB, MISP, OTX, ThreatFox, VirusTotal | Enrichment feeds, not host artifacts. |

**What does NOT belong in ingest (v2 boundary):**

All direct host logs — Windows, Linux, Mac — go through N2. This includes
auditd, authlog, bash_history, syslog, journald **when collected directly
from the host** (Stage 0 or mounted image). The same log types from a SIEM
export go to ingest.

The ~17 host-artifact importers in the registry (EVTX, Hayabusa, KAPE,
Velociraptor, Volatility, AmCache, Registry, LNK, etc.) are **legacy from
the old plan**. In v2, N2 covers them with stronger provenance (audit chain,
run isolation, FAIL/SKIP ledger). They will be either:
1. Re-scoped as N2 output readers (read N2's CSV output into Artifact objects
   for the case store), or
2. Deprecated because N2 covers them.

The re-wiring happens **after** the first N1–N8 host triage run on the
CADRE pack proves N2 is honest.

**PCAP parsing in ingest:** Raw PCAP files are not directly queryable. The
ingest lane must run 	shark (Wireshark CLI) to decompose PCAP into
structured output (conn, dns, http, tls, etc.) before importing. This is
not full packet analytics (Arkime/NetFlow territory) — it is making PCAP
queryable for N4 needle search. The Zeek importer handles Zeek TSV/JSON
logs; the Wireshark importer handles PCAP via tshark decomposition.

**SIEM/EDR differentiation (future):** ELK dashboards, Arkime, and
Velociraptor server exports may all contain host details, but they come
from different sources and are not direct host collection. They go to
ingest. How we differentiate and correlate SIEM-sourced host events from
N2 direct host evidence in the UI is a high-effort problem — the Examiner
Portal must bring both into a unified view without confusing provenance.
For now, the CADRE-run investigation will help us understand what the UI
needs to do.

## Who runs N4 query?

N4 is **search code**, not a chat. Three callers, one function (`n4_hits`):

1. **Playbooks (automatic).** YAML `query_terms` plus tokens from the
   examiner question. Host-compromise / attacker-activity questions load
   execution, persistence, log-tamper, and credential playbooks — not only
   malware family names (mimikatz/beacon). This is the default pack
   `analysis/query_pack.md` that N5 reads. N3 indexes Hayabusa-sized CSVs
   (needle rows); it must not fill the budget with RDP-cache tiles.
2. **Examiner (visual + CLI).** Portal **Query** tab, or
   `nexus case query --needles sdelete,.pst`. You are hunting in
   **already-parsed** CSVs / the case ES index — not in `Evidence-files/`.
3. **Agent / LLM (MCP).** Tool `query_case_hits`. The model may **propose**
   needles from playbooks/RAG. The tool **executes** the search. Empty
   result means stop, do not invent a row.

The LLM does not grep raw disks. It does not treat RAG snippets as evidence.

## Knowledge YAML vs RAG

**YAML** (`src/nexus/data/knowledge/`):

- Artifact cards: where the file lives, which parser
- Playbooks: what to **query** after parse (`query_terms` + Identify/Content steps)
- This is the forensic checklist. It will get better when SANS extracts land.
  Do not bake Rocba plot into prompts.

**RAG** (`forensic_rag_search`, Chroma, two-layer index: 22,268 upstream `AppliedIR/sift-mcp` records / 67 sources + 1,832 local framework delta docs via `nexus data build-rag-delta`):

- Methodology only (Sigma, ATT&CK, KAPE cards, LOLBAS)
- Used at N5, scoped to hit families (prefetch, LNK, SRUM, …)
- Never an `audit_id`. Never a substitute for a CSV row.

`tools` mode does not load RAG. Process first, query second, interpret third.

## Tools vs design (do not skip the lane)

`tools` is the mandatory parser pass for **present** artifacts. FAIL = the
parser ran and lost (timeout/error), or declared SIFT-hosted evidence could not
run because the SIFT host/MCP was unreachable (ES-down semantics: the analysis
is refused, never silently skipped). SKIP = artifact absent, or SIFT was never
configured (Windows-only MCP does not fake a SIFT SKIP). The LLM does not
choose this set.

After the ledger, N2 writes the **evidence gate** (`analysis/lane_gate.json`):
any unprocessed (`FAIL`) artifact blocks the analysis stages — Mode 1
chat, Mode 2 plan/run, Mode 3 run and the interpret/coverage/design
pipeline answer **409** until the item is re-run or an examiner records a
password-verified, audited skip (`nexus lane skip`, the same HMAC
challenge-response as approvals). The gate is visible in
`GET /portal/api/summary` and `/pipeline/status` (`lane_gate`, `n_stages`), in
`nexus lane status`, and on the cockpit banner.

`design` (agentic) runs **the same lane first**. ReAct may then add extras
(carve, extra Volatility plugins). Agentic must not paper over a FAIL by
omitting the parser. Extras after the lane, not instead of it.

## If the analysis is wrong (N6)

Do not re-parse a good ledger. Redirect:

1. Reject the DRAFT (or leave it DRAFT).
2. Add needles: `nexus case query INC-... --needles Prefetch,sdelete --persist`
   or Portal Query, or `query_case_hits(..., persist=true)`.
3. Re-run interpret only:
   `nexus pipeline --mode interpret --from-case INC-...`
4. New DRAFTs. Approve what is supported. INSUFFICIENT is valid.

HITL is the accuracy gate. Lab auto-approve is not 12-pass HITL.

## Report (N8)

`REPORT.md` is a **template** (`dfir_report.py`) filled from APPROVED
findings + N7 timeline. The LLM already wrote observation vs interpretation
at N5. It does not write the file.

Before HMAC, open `reports/REPORT-DRAFT.md` — same template with DRAFT
findings and a PREVIEW watermark. `nexus report generate` writes that
preview when nothing is APPROVED yet. Tools mode writes `TOOL-RUN.md`
only; it must not overwrite `REPORT.md`.

Polish later may rephrase headings. It must not add hosts, times, or
malware names that are not in APPROVED hits. Prefer examiner edits
in the portal / markdown over a second model pass.

## CLI cheat sheet

```
# once: .env, SSH keys, nexus doctor
nexus collect run --os windows --host <ip> --user analyst --identity ~/.ssh/id
nexus case init "IR host"                           # prints INC-... / CASE-...
nexus evidence register <pack> --case INC-...
nexus pipeline --mode tools --from-case INC-...     # N2: parsers + pre-collected host logs
nexus pipeline --mode interpret --from-case INC-... # N5: LLM on N4 hits
nexus case query INC-... --needles sdelete,.pst     # N4: search parsed output
nexus approve --case INC-... --examiner e2e_host F-021  # N6: human HMAC
nexus report generate --case INC-...                # N8: template from APPROVED
# after N8: ingest network/SIEM/cloud onto same case, then N4→N8 again
```

Portal: Steer (intake) → Query (hits) → Findings → Approve → Timeline.

## Beside the loop (workstation — not a second product)

N1–N8 is the investigation brain. Same case, same HMAC, examiner/agent may also call:

- Windows/SIFT catalogs (`run_windows_command` / `run_command`) — N2
- Triage `check_*` — known-good vs UNKNOWN (neutral)
- TI `ti_*` — IOC feeds (no OpenCTI required)
- Sigma library search/translate — not architecture D1 drafts
- VR hunts — mock offline; live = VR-GATE
- FK `get_*` — YAML methodology via MCP (RAG is still Chroma at N5)

OpenCTI is **parked**. Elasticsearch (`nexus-es`) searches **this case’s parsed rows**. OpenCTI would search an org CTI graph about an IOC taken *from* those rows. Different job.

Parser contract: see tool evidence mappings and pipeline specifications in [ARCHITECTURE.md](ARCHITECTURE.md).
Release history: see GitHub repository releases and tags.

Examiner hosts keep a local gitignored `Docs/internal/` tree (ship ledger, live backlog). Those files are not in the public clone.
