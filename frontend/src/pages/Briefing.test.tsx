import "@testing-library/jest-dom/vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import Briefing from "./Briefing";
import { api } from "../api/client";
import * as caseContext from "../context/CaseContext";

function withCase(mode: "1" | "2" | "3") {
  vi.spyOn(caseContext, "useCase").mockReturnValue({
    activeCase: "CASE-BRIEF0001",
    cases: ["CASE-BRIEF0001"],
    caseSummaries: {},
    previewCase: "CASE-BRIEF0001",
    booting: false,
    mode,
    health: "ok",
    es: { configured: true, reachable: true },
    sift: { selected: false, reachable: false },
    setActiveCase: vi.fn(),
    setPreviewCase: vi.fn(),
    exitToDashboard: vi.fn(),
    refreshCases: vi.fn(),
    refreshMode: vi.fn(),
    refreshStages: vi.fn(),
    setMode: vi.fn(),
    stages: {},
  } as unknown as ReturnType<typeof caseContext.useCase>);
}

function renderPage() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0 } },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter>
        <Briefing />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const briefing = {
  inventory: {},
  families: [],
  total_files: 0,
  total_rows: 0,
  ledger: { run_id: "", entries: [], ok: 0, skip: 0, fail: 0 },
  hosts: [],
  time_range: { start: "", end: "" },
  alerts: [],
  alert_count: 0,
  entities: {},
  intake: {},
  walkthrough: [],
};

describe("Briefing digest visibility", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(api, "caseBriefing").mockResolvedValue(briefing);
    vi.spyOn(api, "caseBriefingDirections").mockResolvedValue({ directions: [] });
    vi.spyOn(api, "caseDigest").mockResolvedValue({ digest: { markdown: "digest" } } as never);
    vi.spyOn(api, "caseRounds").mockResolvedValue({
      rounds: [],
      summary: {
        rounds_run: 0,
        rounds_requested: 0,
        stop_reason: "",
        hypotheses: [],
        notes: [],
        findings_emitted: 0,
        reconciliation: { addressed: 0, unaddressed: [] },
      },
    } as never);
  });

  it("does not show a permanent Building digest placeholder in Mode 1", async () => {
    withCase("1");
    renderPage();
    await screen.findByText("Case Briefing");
    expect(screen.queryByText("Case Digest")).not.toBeInTheDocument();
    expect(screen.queryByText("Building digest…")).not.toBeInTheDocument();
    expect(api.caseDigest).not.toHaveBeenCalled();
  });

  it("shows the digest card in Mode 2", async () => {
    withCase("2");
    renderPage();
    await screen.findByText("Case Briefing");
    await waitFor(() => expect(screen.getByText("Case Digest")).toBeInTheDocument());
    expect(api.caseDigest).toHaveBeenCalled();
  });
});
