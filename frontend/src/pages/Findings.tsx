/**
 * Findings (WP 4b.8 / 4b.12 / 4b.13), migrated to the kit (WO-U8a).
 *
 * The page used to be a stack of cards, one per finding, each carrying its own
 * corroboration and audit-trail state in component dictionaries. It is now a
 * DataGrid of findings with the detail in a Drawer:
 *
 * * the table is filterable and sortable, which a card per finding cannot be -
 *   an examiner asking "every DRAFT" had to scroll;
 * * corroboration (FD-006/007) and the audit trail are per-finding queries,
 *   so they are cached per finding, cannot bleed across a case switch, and no
 *   longer pile up in component state;
 * * the Drawer is a Radix dialog, so focus is trapped, Esc closes it and focus
 *   returns to the row that opened it.
 */
import { memo, useCallback, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";

import { useCase } from "../context/CaseContext";
import {
  severityTone,
  statusTone,
  useCorroboration,
  useFindingAuditTrail,
  useFindings,
} from "../api/queries/findings";
import {
  Badge,
  Button,
  DataGrid,
  Drawer,
  EmptyState,
  KeyValue,
  PageHeader,
  type DataGridColumn,
} from "@/ui";
import type { Finding } from "../api/client";
import styles from "./Findings.module.css";

function findingModes(row: Finding): number[] {
  if (Array.isArray(row.modes) && row.modes.length > 0) {
    return Array.from(new Set(row.modes.filter((m) => m === 1 || m === 2 || m === 3))).sort();
  }
  const pm = row.provenance?.modes;
  if (Array.isArray(pm) && pm.length > 0) {
    return Array.from(new Set(pm.filter((m) => m === 1 || m === 2 || m === 3))).sort();
  }
  if (row.provenance?.mode) return [row.provenance.mode];
  return [];
}

const COLUMNS: DataGridColumn<Finding>[] = [
  {
    id: "id",
    header: "Finding",
    accessorFn: (row) => row.id,
    filterable: true,
    pinnable: true,
    width: 170,
  },
  {
    id: "title",
    header: "Title",
    accessorFn: (row) => row.title,
    filterable: true,
    width: 320,
  },
  {
    id: "status",
    header: "Status",
    accessorFn: (row) => row.status,
    filterable: true,
    width: 110,
  },
  {
    id: "severity",
    header: "Severity",
    accessorFn: (row) => row.severity || "",
    filterable: true,
    width: 100,
  },
  {
    id: "confidence",
    header: "Confidence",
    accessorFn: (row) => row.confidence,
    filterable: true,
    width: 100,
  },
  {
    // WO-1C item 4 — one DRAFT per claim per case, so the lineage says which
    // runs produced it. A claim corroborated by three modes is not the same
    // object as a claim one mode produced once.
    id: "modes",
    header: "Modes",
    accessorFn: (row) => {
      const modes = findingModes(row);
      return modes.length ? modes.join(",") : "";
    },
    filterable: true,
    width: 100,
  },
  {
    // WO-1C item 5 - filter the findings by the run that raised them.
    id: "run",
    header: "Run",
    accessorFn: (row) => {
      const runs = row.run_ids?.length ? row.run_ids : [row.run_id || row.provenance?.run_id || ""];
      return runs.filter(Boolean).join(",");
    },
    filterable: true,
    width: 200,
  },
  {
    id: "audit",
    header: "Audit refs",
    accessorFn: (row) => String(row.audit_ids?.length ?? 0),
    width: 100,
  },
  {
    // Origin matters to a reviewer: an LLM draft that no examiner selected is
    // a different claim from one the examiner picked, and the column says so.
    id: "origin",
    header: "Origin",
    accessorFn: (row) => (row.examiner_selected ? "examiner" : "LLM-drafted"),
    filterable: true,
    width: 120,
  },
];

function FindingDetail({ finding }: { finding: Finding }) {
  const { activeCase } = useCase();
  const [wantCorroboration, setWantCorroboration] = useState(false);
  const [wantAudit, setWantAudit] = useState(false);
  const corroboration = useCorroboration(activeCase, wantCorroboration ? finding.id : null);
  const audit = useFindingAuditTrail(activeCase, wantAudit ? finding.id : null);

  return (
    <div>
      <div className={styles.badgeRow}>
        <Badge tone={statusTone(finding.status)}>{finding.status}</Badge>
        {finding.severity ? (
          <Badge tone={severityTone(finding.severity)}>
            {finding.severity}
          </Badge>
        ) : null}
        <Badge>{finding.confidence}</Badge>
        <Badge tone={finding.examiner_selected ? "origin-examiner" : "origin-llm"}>
          {finding.examiner_selected ? "examiner-selected" : "LLM-drafted"}
        </Badge>
      </div>

      <KeyValue
        className={styles.section}
        items={[
          { label: "Finding id", value: finding.id, mono: true },
          { label: "Audit references", value: String(finding.audit_ids?.length ?? 0) },
          // WO-1C item 4 — the producing run and the merged mode lineage. One
          // DRAFT per claim per case; a run that repeats a claim already staged
          // is recorded here as lineage, not as a second finding.
          ...(finding.run_ids?.length || finding.provenance?.run_id
            ? [{
                label: "Run",
                value: (finding.run_ids?.length ? finding.run_ids : [finding.provenance?.run_id || ""])
                  .filter(Boolean)
                  .join(", "),
                mono: true,
              }]
            : []),
          ...(findingModes(finding).length
            ? [
                {
                  label: "Modes",
                  value: findingModes(finding).join(" · "),
                },
              ]
            : []),
        ]}
      />

      {finding.observation ? (
        <p className={styles.body}>{finding.observation}</p>
      ) : null}
      {finding.interpretation ? (
        <p className={styles.body}>
          <strong>Interpretation:</strong> {finding.interpretation}
        </p>
      ) : null}
      {finding.confidence_justification ? (
        <p className={`${styles.body} ${styles.justification}`}>
          <strong>Justification:</strong> {finding.confidence_justification}
        </p>
      ) : null}

      <div className={styles.section}>
        <h4>Corroboration (FD-006 / FD-007)</h4>
        {!corroboration.data ? (
          <div className={styles.actionRow}>
            <Button size="sm" onClick={() => setWantCorroboration(true)}>
              Check corroboration
            </Button>
          </div>
        ) : corroboration.isPending ? (
          <div className="loading">Checking…</div>
        ) : corroboration.error ? (
          <p role="alert" className="error-banner">
            Corroboration check failed: {corroboration.error.message}
          </p>
        ) : (
          <div>
            <div className={styles.badgeRow}>
              <Badge tone={corroboration.data.ok ? "verifier-confirmed" : "verifier-refuted"}>
                {corroboration.data.ok ? "PASS" : "FAIL"}
              </Badge>
              <span className={styles.justification}>
                {corroboration.data.distinct_families} distinct famil
                {corroboration.data.distinct_families === 1 ? "y" : "ies"} ·{" "}
                {corroboration.data.confidence}
              </span>
            </div>
            {corroboration.data.problems?.length ? (
              <ul className={styles.problems}>
                {corroboration.data.problems.map((problem, index) => (
                  <li key={index}>{problem}</li>
                ))}
              </ul>
            ) : null}
            {corroboration.data.suggested_queries?.length ? (
              <div>
                <span className={styles.justification}>Suggested corroboration queries:</span>
                <div className={styles.queryList}>
                  {corroboration.data.suggested_queries.map((query, index) => (
                    <span key={index} className={styles.query}>
                      {query}
                    </span>
                  ))}
                </div>
              </div>
            ) : null}
          </div>
        )}
      </div>

      <div className={styles.section}>
        <h4>Audit trail</h4>
        {!audit.data ? (
          <div className={styles.actionRow}>
            <Button size="sm" onClick={() => setWantAudit(true)}>
              View audit trail
            </Button>
          </div>
        ) : audit.isPending ? (
          <div className="loading">Loading…</div>
        ) : audit.error ? (
          <p role="alert" className="error-banner">
            Audit trail load failed: {audit.error.message}
          </p>
        ) : (
          <pre className={styles.audit}>{JSON.stringify(audit.data, null, 2)}</pre>
        )}
      </div>
    </div>
  );
}

const FindingsGrid = memo(function FindingsGrid({
  rows,
  onOpen,
}: {
  rows: Finding[];
  onOpen: (row: Finding) => void;
}) {
  return (
    <DataGrid<Finding>
      mode="client"
      columns={COLUMNS}
      rows={rows}
      getRowId={(row) => row.id}
      viewId="findings"
      height={520}
      ariaLabel="Findings"
      emptyMessage="No findings yet."
      onOpenRow={onOpen}
    />
  );
});

export default function Findings() {
  const { activeCase } = useCase();
  const [searchParams, setSearchParams] = useSearchParams();
  const { data, isLoading, error } = useFindings(activeCase);
  const [openId, setOpenId] = useState<string | null>(null);
  const modeFilter = searchParams.get("mode") || "all";

  const findings = useMemo(() => data?.findings ?? [], [data]);
  const counts = useMemo(() => {
    let manual = 0;
    let m1 = 0;
    let m2 = 0;
    let m3 = 0;
    let shared = 0;
    for (const f of findings) {
      const ms = findingModes(f);
      if (ms.length === 0) manual += 1;
      if (ms.includes(1)) m1 += 1;
      if (ms.includes(2)) m2 += 1;
      if (ms.includes(3)) m3 += 1;
      if (ms.length > 1) shared += 1;
    }
    return { all: findings.length, manual, "1": m1, "2": m2, "3": m3, shared };
  }, [findings]);

  const visibleFindings = useMemo(() => {
    if (modeFilter === "all") return findings;
    return findings.filter((f) => {
      const ms = findingModes(f);
      if (modeFilter === "manual") return ms.length === 0;
      if (modeFilter === "shared") return ms.length > 1;
      return ms.includes(Number(modeFilter));
    });
  }, [findings, modeFilter]);

  const setFilter = (next: string) => {
    const updated = new URLSearchParams(searchParams);
    if (next === "all") updated.delete("mode");
    else updated.set("mode", next);
    setSearchParams(updated, { replace: true });
  };

  const selected = findings.find((finding) => finding.id === openId) ?? null;
  const openFinding = useCallback((row: Finding) => {
    const id = row.id;
    // Open after the click returns. A dialog mounted inside the click, while
    // the virtualizer is still measuring, re-enters the grid and the page stops.
    window.setTimeout(() => setOpenId(id), 0);
  }, []);

  return (
    <div className={styles.page}>
      <PageHeader
        title="Findings"
        subtitle={
          isLoading
            ? "Loading…"
            : `${findings.length} finding${findings.length === 1 ? "" : "s"} — all staged DRAFT until an examiner approves them`
        }
        stageCode="N6"
      />

      {error ? (
        <div role="alert" className="error-banner">
          Findings could not be read: {(error as Error).message}
        </div>
      ) : null}

      {findings.length > 0 && (
        <div className={styles.filterBar} role="group" aria-label="Filter findings by mode">
          {[
            { key: "all", label: `All (${counts.all})` },
            { key: "manual", label: `Manual (${counts.manual})` },
            { key: "1", label: `Mode 1 (${counts["1"]})` },
            { key: "2", label: `Mode 2 (${counts["2"]})` },
            { key: "3", label: `Mode 3 (${counts["3"]})` },
            { key: "shared", label: `Corroborated (${counts.shared})` },
          ].map((item) => (
            <Button
              key={item.key}
              size="sm"
              className={modeFilter === item.key ? styles.filterActive : undefined}
              onClick={() => setFilter(item.key)}
            >
              {item.label}
            </Button>
          ))}
        </div>
      )}

      {visibleFindings.length === 0 && !isLoading ? (
        <EmptyState
          title={findings.length === 0 ? "No findings yet" : "No findings match this filter"}
          hint={findings.length === 0 ? "Use Explore and Workbench to promote matching hits into DRAFT findings." : "Clear the mode filter to view all findings."}
        />
      ) : (
        <FindingsGrid rows={visibleFindings} onOpen={openFinding} />
      )}

      <Drawer
        open={Boolean(selected)}
        onOpenChange={(next) => {
          if (!next) setOpenId(null);
        }}
        title={selected ? `${selected.id} — ${selected.title}` : "Finding"}
        width={620}
      >
        {selected ? <FindingDetail finding={selected} /> : null}
      </Drawer>
    </div>
  );
}
