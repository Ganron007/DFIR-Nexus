import "@testing-library/jest-dom/vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, useLocation } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import Briefing from "./Briefing";
import { api } from "../api/client";
import * as caseContext from "../context/CaseContext";

function withCase(mode: "1" | "2" | "3", activeCase: string = "CASE-BRIEF0001") {
  vi.spyOn(caseContext, "useCase").mockReturnValue({
    activeCase,
    cases: activeCase ? [activeCase] : [],
    caseSummaries: {},
    previewCase: activeCase,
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

function LocationProbe() {
  const loc = useLocation();
  return <div data-testid="location">{loc.pathname + loc.search}</div>;
}

function renderPage() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0 } },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter>
        <Briefing />
        <LocationProbe />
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

  it("keeps Agent Run, inventory pivots and Explore links case-scoped", async () => {
    withCase("2", "CASE-BRIEF0002");
    vi.spyOn(api, "caseBriefing").mockResolvedValue({
      ...briefing,
      inventory: { evtx: { rows: 12, files: 3 } },
    } as never);
    renderPage();
    await screen.findByText("Case Briefing");

    // The Mode 2/3 Agent Run button navigates under the active case.
    fireEvent.click(screen.getByRole("button", { name: /Open Agent Run/i }));
    expect(screen.getByTestId("location")).toHaveTextContent("/case/CASE-BRIEF0002/agent-run");

    // The inventory family row pivots to the scoped Explore URL.
    fireEvent.click(screen.getByText("evtx"));
    await waitFor(() =>
      expect(screen.getByTestId("location")).toHaveTextContent(
        "/case/CASE-BRIEF0002/explore?family=evtx",
      ),
    );
    expect(screen.getByRole("link", { name: /Open Explore/i })).toHaveAttribute(
      "href",
      "/case/CASE-BRIEF0002/explore",
    );
  });

  it("falls back to legacy paths only when no case is active", async () => {
    withCase("1", "");
    renderPage();
    await screen.findByText("Case Briefing");
    expect(screen.getByRole("link", { name: /Open Explore/i })).toHaveAttribute("href", "/explore");
  });
});
