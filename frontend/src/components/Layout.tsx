// WO-U3: case-scoped URLs, one status source, Ctrl+K, Findings in the nav.
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { NavLink, useLocation, useNavigate } from "react-router-dom";
import { api } from "../api/client";
import { useCase, type EsStatus, type SiftStatus } from "../context/CaseContext";
import LaneGateBanner from "./LaneGateBanner";
import { CommandPalette, type PaletteCommand } from "../shell/CommandPalette";
import { caseIdFromPath, casePath, pageFor, pageFromPath } from "../shell/caseScope";
import { useCaseStatus } from "../api/queries/caseStatus";
import { caseStateLabel } from "../api/caseStatus";

/**
 * Phase 4e: the sidebar follows the N1-N8 investigation spine only when a
 * case is active. The case switcher previews with a click and switches only
 * through the explicit "Switch" button; "Exit to Dashboard" detaches.
 */
const NAV_SPINE = [
  { to: "/evidence", label: "Evidence", stage: "N2", hint: "Registered evidence + N2 processing status" },
  { to: "/briefing", label: "Briefing", stage: "N3.5", hint: "Case briefing — what was found before you dig" },
  { to: "/explore", label: "Explore", stage: "N3·N4", hint: "Index-backed search over parsed evidence" },
  { to: "/analysis", label: "Analysis", stage: "N5", hint: "Run Mode 1, 2 or 3 on this case: one run at a time, or all three in order" },
  { to: "/steer", label: "Steer Chat", stage: "N5", hint: "Interpretation — scribe, iterative, or agentic" },
  { to: "/agent-run", label: "Agent Run", stage: "N5", hint: "Mode 2 — multi-role Agent Run; Mode 3 — multi-agent Investigation Board" },
  { to: "/workbench", label: "Workbench", stage: "N5", hint: "Build DRAFT findings from bookmarked hits" },
  { to: "/findings", label: "Findings", stage: "N6", hint: "Every finding, its verdict and its lineage" },
  { to: "/approve", label: "Approve", stage: "N6", hint: "HMAC challenge-response approval desk" },
  { to: "/timeline", label: "Timeline", stage: "N7", hint: "Per-family event lanes and brush" },
  { to: "/report", label: "Report", stage: "N8", hint: "Approved findings export" },
];

const NAV_UTILITIES = [
  { to: "/entities", label: "Entities", hint: "Entity pivot across hits" },
  { to: "/ingest", label: "Ingest", hint: "Importers + SIFT outputs onto the same case index (post-N1-N8)" },
  { to: "/iocs", label: "IOCs", hint: "Indicators of compromise from findings" },
  { to: "/todos", label: "TODOs", hint: "Investigation follow-ups" },
  { to: "/transparency", label: "Transparency", hint: "HMAC audit chain verification" },
];

// WP 4b.4: N1-N8 stage stepper
const STAGES = [
  { id: "N1", label: "Intake", to: "/evidence" },
  { id: "N2", label: "Process", to: "/evidence" },
  { id: "N3", label: "Index", to: "/explore" },
  { id: "N4", label: "Query", to: "/explore" },
  { id: "N5", label: "Interpret", to: "/steer" },
  { id: "N6", label: "Approve", to: "/approve" },
  { id: "N7", label: "Timeline", to: "/timeline" },
  { id: "N8", label: "Report", to: "/report" },
];

const LOGO_SVG = `<svg width="28" height="32" viewBox="0 0 128 148" fill="none" xmlns="http://www.w3.org/2000/svg">
  <defs>
    <linearGradient id="blueGradNav" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#2563eb"/>
      <stop offset="55%" stop-color="#1e3a8a"/>
      <stop offset="100%" stop-color="#030712"/>
    </linearGradient>
  </defs>
  <g transform="translate(9,3)">
    <path d="M55 0 L110 18 V62 C110 100 86 128 55 145 C24 128 0 100 0 62 V18 Z" fill="url(#blueGradNav)" stroke="#091a3a" stroke-width="2"/>
    <path d="M78 26 Q78 34 86 34 Q78 34 78 42 Q78 34 70 34 Q78 34 78 26 Z" fill="#ffffff" opacity="0.9"/>
    <path d="M38 62 C38 52, 62 52, 62 62" fill="none" stroke="#ffffff" stroke-width="2" stroke-linecap="round" opacity="0.75"/>
    <path d="M42 62 C42 56, 58 56, 58 62" fill="none" stroke="#ffffff" stroke-width="2" stroke-linecap="round" opacity="0.75"/>
    <path d="M46 62 C46 59, 54 59, 54 62" fill="none" stroke="#ffffff" stroke-width="2" stroke-linecap="round" opacity="0.75"/>
    <path d="M34 62 C34 46, 66 46, 66 62" fill="none" stroke="#ffffff" stroke-width="2" stroke-linecap="round" opacity="0.5"/>
    <path d="M50 62 V76" fill="none" stroke="#ffffff" stroke-width="2" stroke-linecap="round" opacity="0.75"/>
    <path d="M46 62 Q46 72 42 75" fill="none" stroke="#ffffff" stroke-width="2" stroke-linecap="round" opacity="0.6"/>
    <path d="M54 62 Q54 72 58 75" fill="none" stroke="#ffffff" stroke-width="2" stroke-linecap="round" opacity="0.6"/>
    <circle cx="50" cy="62" r="22" fill="none" stroke="#ffffff" stroke-width="4.5" opacity="0.95"/>
    <path d="M36 50 A20 20 0 0 1 64 50" fill="none" stroke="#ffffff" stroke-width="1.5" opacity="0.6" stroke-linecap="round"/>
    <line x1="65" y1="77" x2="85" y2="97" stroke="#ffffff" stroke-width="6.5" stroke-linecap="round" opacity="0.95"/>
  </g>
</svg>`;

/** WP 4b.4: N1-N8 stage stepper — live completion states from CaseContext. */
function StageStepper({ stages, n5To }: { stages: Record<string, boolean>; n5To: string }) {
  return (
    <div className="stage-stepper">
      {STAGES.map((stage, i) => (
        <NavLink
          key={stage.id}
          to={stage.id === "N5" ? n5To : stage.to}
          className={`stage-step ${stages[stage.id] ? "complete" : ""}`}
          title={`${stage.id}: ${stage.label}`}
        >
          <span className="stage-id">{stage.id}</span>
          <span className="stage-label">{stage.label}</span>
          {i < STAGES.length - 1 && <span className="stage-arrow">→</span>}
        </NavLink>
      ))}
    </div>
  );
}

/**
 * Backend liveness + Elasticsearch state as two separate signals — a green
 * backend dot must never be read as "ES is up". ES truthfully shows:
 *   off      — NEXUS_ES_URL not set (Mode 1 runs on the CSV pack)
 *   down     — configured but unreachable (Mode 2/3 processing is blocked)
 *   (green)  — reachable; the N3 index can receive evidence
 */
function StatusCluster({ health, es, sift }: { health: "ok" | "down" | "checking"; es: EsStatus; sift: SiftStatus }) {
  const esTitle = !es.configured
    ? "Elasticsearch not configured — Mode 1 searches the CSV pack. Mode 2/3 require NEXUS_ES_URL."
    : es.reachable
      ? "Elasticsearch reachable — evidence can land in the N3 index for Mode 2/3 queries."
      : "Elasticsearch configured but UNREACHABLE — Mode 2/3 processing is blocked until ES comes online.";
  const esColor = !es.configured ? "var(--text-muted)" : es.reachable ? "var(--success)" : "var(--danger)";
  const esLabel = !es.configured ? "ES off" : es.reachable ? "ES" : "ES down";
  // `selected` is the case's lane choice; `reachable` is the HOST state and is
  // shown even when the lane is not selected (a case-level "off" must never
  // read as "the host is down" - operator report 2026-09-30).
  const siftColor = sift.selected
    ? sift.reachable
      ? "var(--success)"
      : "var(--danger)"
    : sift.reachable === true
      ? "var(--success)"
      : "var(--text-muted)";
  const siftLabel = sift.selected
    ? sift.reachable
      ? "SIFT"
      : "SIFT down"
    : sift.reachable === true
      ? "SIFT ready"
      : sift.reachable === false
        ? "SIFT off"
        : "SIFT ?";
  const siftTitle = sift.selected
    ? sift.reachable
      ? "SIFT lane selected and reachable"
      : `SIFT lane selected but UNREACHABLE — analysis will refuse until the host is up, ` +
      `the selection is cleared (nexus sift disable), or an audited skip is recorded` +
      (sift.message ? ` (${sift.message})` : "")
    : sift.reachable === true
      ? "SIFT host reachable; the lane is not required for this case (`nexus sift enable` to require it)"
      : sift.reachable === false
        ? "SIFT host did not answer the last probe, and the lane is not required for this case" +
        (sift.message ? ` (${sift.message})` : "")
        : "Checking SIFT host reachability…";
  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: 7 }}>
      <span
        title={health === "ok" ? "Backend reachable" : health === "down" ? "Backend unreachable" : "Checking…"}
        style={{
          width: 8,
          height: 8,
          borderRadius: "50%",
          background: health === "ok" ? "var(--success)" : health === "down" ? "var(--danger)" : "var(--warning)",
          boxShadow: health === "ok" ? "0 0 6px rgba(63,185,80,0.6)" : "none",
        }}
      />
      <span
        title={esTitle}
        style={{
          fontSize: 9,
          fontFamily: "monospace",
          letterSpacing: 0.4,
          color: esColor,
          border: `1px solid ${esColor}`,
          borderRadius: 3,
          padding: "0 3px",
          lineHeight: 1.4,
        }}
      >
        {esLabel}
      </span>
      <span
        title={siftTitle}
        style={{
          fontSize: 9,
          fontFamily: "monospace",
          letterSpacing: 0.4,
          color: siftColor,
          border: `1px solid ${siftColor}`,
          borderRadius: 3,
          padding: "0 3px",
          lineHeight: 1.4,
        }}
      >
        {siftLabel}
      </span>
    </span>
  );
}

export default function Layout({ children }: { children: ReactNode }) {
  const {
    cases,
    caseSummaries,
    activeCase,
    mode,
    health,
    es,
    sift,
    stages,
    setActiveCase,
    setPreviewCase,
    exitToDashboard,
    refreshCases,
  } = useCase();
  const location = useLocation();
  const navigate = useNavigate();

  // WO-U3 (UD8): the URL names the case; a legacy path falls back to the
  // server's active case. One helper for both, so nav and redirects agree.
  const scopedCaseId = caseIdFromPath(location.pathname) || activeCase;
  const scopeTo = (legacyPath: string) =>
    casePath(scopedCaseId, pageFor(legacyPath) ?? legacyPath);

  // WO-U3: the one status source for the stepper, the banner and the header.
  const { data: caseStatus } = useCaseStatus(scopedCaseId);
  const statusStages = useMemo(() => {
    const fromStatus = (caseStatus?.stages ?? [])
      .filter((s) => ["complete", "done", "ok"].includes(String(s.status).toLowerCase()))
      .map((s) => s.stage);
    const map: Record<string, boolean> = {};
    for (const id of ["N1", "N2", "N3", "N4", "N5", "N6", "N7", "N8"]) {
      map[id] = fromStatus.includes(id);
    }
    // status unreachable: the context's own view, unchanged rather than blank
    if (!caseStatus) return stages;
    return map;
  }, [caseStatus, stages]);

  const [paletteOpen, setPaletteOpen] = useState(false);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  // Mobile navigation is an overlay drawer; close it on every route change and Esc.
  useEffect(() => {
    setSidebarOpen(false);
  }, [location.pathname]);
  useEffect(() => {
    if (!sidebarOpen) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setSidebarOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [sidebarOpen]);
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setPaletteOpen((open) => !open);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const paletteCommands = useMemo<PaletteCommand[]>(() => {
    const commands: PaletteCommand[] = [...NAV_SPINE, ...NAV_UTILITIES].map(
      (item) => ({
        id: item.to,
        label: item.label,
        group: "Go to" as const,
        hint: item.hint,
        run: () => navigate(scopeTo(item.to)),
      }),
    );
    commands.push({
      id: "findings-search",
      label: "Find a finding by id",
      group: "Finding",
      hint: "type F-... and press Enter",
      run: () => navigate(scopeTo("/findings")),
    });
    commands.push({
      id: "explore-search",
      label: "Search the case index",
      group: "Search",
      hint: "type terms and press Enter",
      run: () => navigate(scopeTo("/explore")),
    });
    return commands;
  }, [navigate, scopedCaseId]);

  const activeStatus = activeCase ? caseSummaries[activeCase]?.status || "" : "";
  const isSealed = activeStatus === "sealed";

  const handleSwitch = async (caseId: string) => {
    if (!caseId) return;
    const page = pageFromPath(location.pathname) ?? pageFor(location.pathname);
    await setActiveCase(caseId);
    setPreviewCase(caseId);
    // The URL names the case: move to the same page on the newly selected
    // case, or RequireCase would bounce the active case back to the old URL.
    if (page) navigate(casePath(caseId, page), { replace: true });
  };

  const handleReopen = async () => {
    try {
      await api.reopenCase(activeCase);
      await refreshCases();
    } catch (e) {
      console.error("Reopen failed:", e);
    }
  };

  const handleExit = async () => {
    await exitToDashboard();
    navigate("/");
  };

  const currentPage = pageFromPath(location.pathname) ?? pageFor(location.pathname);
  const currentLabel =
    [...NAV_SPINE, ...NAV_UTILITIES].find((n) => pageFor(n.to) === currentPage)
      ?.label || "Dashboard";

  // WP 4.8: Landing page is a clean case dashboard — no cockpit sidebar.
  // The cockpit sidebar only appears on investigation pages (requires active case).
  const isDashboard = location.pathname === "/" || location.pathname === "/case-setup";

  if (isDashboard) {
    return (
      <div className="dashboard-layout">
        <header className="dashboard-header">
          <a
            href="/"
            title="Back to landing page"
            style={{ display: "flex", alignItems: "center", gap: 12, textDecoration: "none", color: "inherit" }}
          >
            <span dangerouslySetInnerHTML={{ __html: LOGO_SVG }} />
            <div>
              <h1 className="brand">DFIR-Nexus</h1>
              <span className="brand-sub">Case Management</span>
            </div>
          </a>
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <StatusCluster health={health} es={es} sift={sift} />
          </div>
        </header>
        <main className="dashboard-main">
          <div className="dashboard-content">{children}</div>
        </main>
      </div>
    );
  }

  // Cockpit layout — investigation pages only (requires active case via RequireCase)
  return (
    <div className="cockpit">
      {sidebarOpen && (
        <button
          type="button"
          className="sidebar-backdrop"
          data-testid="sidebar-backdrop"
          aria-label="Close navigation"
          onClick={() => setSidebarOpen(false)}
        />
      )}
      <aside
        className={`sidebar${sidebarOpen ? " open" : ""}`}
        id="cockpit-sidebar"
        data-testid="cockpit-sidebar"
      >
        <div className="sidebar-header">
          <a
            href="/"
            title="Back to landing page"
            style={{ display: "flex", alignItems: "center", gap: 8, textDecoration: "none", color: "inherit" }}
          >
            <span dangerouslySetInnerHTML={{ __html: LOGO_SVG }} />
            <div>
              <h1 className="brand">DFIR-Nexus</h1>
              <span className="brand-sub">Examiner Cockpit</span>
            </div>
          </a>
          <button
            type="button"
            className="mobile-sidebar-close"
            aria-label="Close navigation"
            onClick={() => setSidebarOpen(false)}
          >
            ×
          </button>
        </div>

        <div className="case-switcher">
          <label htmlFor="case-select" className="case-label">Active Case</label>
          <select
            id="case-select"
            aria-label="Active case"
            value={cases.includes(activeCase) ? activeCase : ""}
            onChange={(e) => handleSwitch(e.target.value)}
            disabled={cases.length === 0}
            title="Switch the active case"
          >
            <option value="">
              {cases.length === 0 ? "No cases" : "Select a case…"}
            </option>
            {cases.map((c) => (
              <option key={c} value={c}>
                {caseSummaries[c]?.name && caseSummaries[c].name !== c
                  ? `${caseSummaries[c].name} (${c})`
                  : c}
              </option>
            ))}
          </select>
        </div>

        {/* Mode / investigation summary indicator */}
        {activeCase && mode && (() => {
          const ranModes = caseSummaries[scopedCaseId]?.modes_ran ?? [];
          const summaryTarget =
            ranModes.length > 1
              ? "/analysis"
              : ranModes.length === 1
                ? ranModes[0] === 1
                  ? "/briefing"
                  : `/agent-run?mode=${ranModes[0]}`
                : "/analysis";
          const summaryLabel =
            ranModes.length > 0
              ? `LLM Summary · ${ranModes.map((m) => `M${m}`).join(" · ")}`
              : `Mode ${mode} · LLM Summary`;
          const summaryTitle =
            ranModes.length > 0
              ? `Executed modes: ${ranModes.map((m) => `Mode ${m}`).join(", ")} — click to view Analysis & Cross-mode`
              : `LLM investigation workspace (default setup: Mode ${mode})`;
          return (
            <div className="mode-indicator">
              <NavLink
                to={casePath(scopedCaseId, summaryTarget)}
                className={`mode-badge mode-${ranModes.length > 1 ? "1" : mode}`}
                title={summaryTitle}
              >
                {summaryLabel}
              </NavLink>
            </div>
          );
        })()}

        <nav className="nav">
          <NavLink
            to="/"
            className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}
            title="Case Dashboard — all cases, no case required"
          >
            <span className="nav-stage">⌂</span>
            <span className="nav-label">Dashboard</span>
          </NavLink>

          {activeCase ? (
            <>
              <div className="nav-group-label" style={{ marginTop: 8 }}>Investigation Spine</div>
              {NAV_SPINE.filter((item) => {
                const ranModes = caseSummaries[scopedCaseId]?.modes_ran ?? [];
                if (item.to === "/agent-run") {
                  return mode === "2" || mode === "3" || ranModes.includes(2) || ranModes.includes(3);
                }
                if (item.to === "/steer") {
                  return (mode !== "2" && mode !== "3") || ranModes.includes(1);
                }
                return true;
              }).map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}
                  title={
                    item.to === "/agent-run"
                      ? (mode === "3"
                        ? "Mode 3 — multi-agent Investigation Board"
                        : "Mode 2 — multi-role Agent Run")
                      : item.to === "/steer"
                        ? "Mode 1 — LLM steering"
                        : item.hint
                  }
                >
                  <span className="nav-stage">{item.stage}</span>
                  <span className="nav-label">{item.label}</span>
                </NavLink>
              ))}
              <div className="nav-group-label" style={{ marginTop: 12 }}>Utilities</div>
              {NAV_UTILITIES.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}
                  title={item.hint}
                >
                  <span className="nav-stage">·</span>
                  <span className="nav-label">{item.label}</span>
                </NavLink>
              ))}
            </>
          ) : (
            <div style={{ padding: "12px 8px", fontSize: 11, color: "var(--text-muted)", lineHeight: 1.5 }}>
              Select a case on the dashboard (preview → Enter) to open the investigation cockpit.
            </div>
          )}
        </nav>

        <div className="sidebar-footer">
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
            <span className="version">v2</span>
            {activeCase && (
              <button className="btn btn-sm" onClick={handleExit} title="Detach this case and return to the dashboard">
                Exit
              </button>
            )}
            <StatusCluster health={health} es={es} sift={sift} />
          </div>
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="mobile-nav-toggle"
              aria-label={sidebarOpen ? "Close navigation" : "Open navigation"}
              aria-expanded={sidebarOpen}
              aria-controls="cockpit-sidebar"
              onClick={() => setSidebarOpen((open) => !open)}
            >
              <span aria-hidden="true">{sidebarOpen ? "×" : "☰"}</span>
            </button>
            <span className="breadcrumb">
              DFIR-Nexus / <strong style={{ color: "var(--text-primary)" }}>{currentLabel}</strong>
            </span>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            {activeCase ? (
              <button
                className="btn btn-sm"
                onClick={handleExit}
                style={{ fontSize: 11 }}
                title="Detach this case and return to the dashboard"
              >
                ← Exit to Dashboard
              </button>
            ) : (
              <a href="/" style={{ fontSize: 12, color: "var(--text-muted)", textDecoration: "none" }}>
                ← Landing
              </a>
            )}
            <span className="active-case-badge" title={activeCase || ""}>
              {activeCase
                ? caseSummaries[activeCase]?.name && caseSummaries[activeCase].name !== activeCase
                  ? `${caseSummaries[activeCase].name} · ${activeCase}`
                  : activeCase
                : "no case"}
            </span>
            {activeCase ? (
              <span className="version topbar-case-state" data-testid="case-state">
                {caseStateLabel(caseStatus)}
                <button
                  type="button"
                  className="btn btn-sm"
                  data-testid="open-command-palette"
                  onClick={() => setPaletteOpen(true)}
                >
                  Ctrl+K
                </button>
              </span>
            ) : null}
          </div>
        </header>
        {isSealed && (
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 12,
              background: "rgba(210,153,34,0.12)",
              border: "1px solid rgba(210,153,34,0.4)",
              borderRadius: 6,
              padding: "8px 12px",
              margin: "8px 16px 0",
              fontSize: 12,
            }}
          >
            <span>
              This case is <strong>sealed (completed)</strong> — actions are locked.
              Reopen it to continue the investigation.
            </span>
            <button className="btn btn-sm" onClick={handleReopen}>
              Reopen case
            </button>
          </div>
        )}
        {/* WP 4b.4: N1-N8 stage stepper — only inside an investigation */}
        {activeCase && (
          <StageStepper
            stages={statusStages}
            n5To={scopeTo(mode === "2" || mode === "3" ? "/agent-run" : "/steer")}
          />
        )}
        <CommandPalette
          commands={paletteCommands}
          open={paletteOpen}
          onOpenChange={setPaletteOpen}
          onResolveFinding={(id) =>
            navigate(`${scopeTo("/findings")}?id=${encodeURIComponent(id)}`)
          }
          onSearch={(q) => navigate(`${scopeTo("/explore")}?q=${encodeURIComponent(q)}`)}
        />
        {/* Evidence gate (hard rule, 2026-09-29): a blocked gate must be visible
            here, not discovered as an unexplained 409 on a mode run. */}
        <LaneGateBanner liveStages={caseStatus?.stages} />
        <div className="content">{children}</div>
      </main>
    </div>
  );
}
