/**
 * WP 4j.5: Explore page behaviour — needle rotation and interpretation drawer.
 *
 * Regression cover for the manual-test findings:
 *  - a needles-only briefing link (?needles=X) must fire a search for X
 *  - clicking a suggested needle ROTATES the active needle — it never
 *    appends terms into an unmatchable blob
 *  - 4j.5c: clicking a hits-table cell selects the row (event detail); the
 *    needle rotates only via deliberate controls — never a cell click
 *  - the Hit Explanation panel always resolves: empty or failed
 *    interpretations render an honest note instead of a silent gap
 */
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const { mockApi, mockUseCase } = vi.hoisted(() => ({
  mockApi: {
    aggregate: vi.fn(),
    workbench: vi.fn(),
    playbookNeedles: vi.fn(),
    search: vi.fn(),
    histogram: vi.fn(),
    hitInterpret: vi.fn(),
    workbenchAdd: vi.fn(),
    workbenchAddMany: vi.fn(),
    workbenchRemove: vi.fn(),
    needleFeedback: vi.fn(),
  },
  mockUseCase: vi.fn(),
}));

vi.mock("../api/client", async () => {
  const actual = await vi.importActual("../api/client");
  return { ...actual, api: mockApi };
});

vi.mock("../context/CaseContext", () => ({
  useCase: mockUseCase,
}));

import Explore from "./Explore";

const HIT = {
  family: "evtx",
  host: "WS01",
  file: "sec.csv",
  line: "12",
  terms: "rundll32",
  text: "raw row",
  fields: { EventID: "4688", CommandLine: "rundll32.exe x.dll" },
};

const EMPTY_INTERP = {
  meaning: "",
  skills: [],
  techniques: [],
  look_for: [],
  corroborate: [],
  next_queries: [],
  pivots: [],
  negative: [],
  caveats: [],
  confidence_rules: {},
  sources: [],
};

function setup() {
  mockUseCase.mockReturnValue({ activeCase: "CASE-T" });
  mockApi.aggregate.mockResolvedValue({ buckets: { evtx: 5 } });
  mockApi.workbench.mockResolvedValue({ bookmarks: [] });
  mockApi.playbookNeedles.mockResolvedValue({
    suggestions: [
      { slug: "pb", playbook: "PB", needles: ["regsvr32"], strong_needles: [], caveats: [], source: "playbook" },
    ],
  });
  mockApi.search.mockResolvedValue({ hits: [HIT], count: 1, backend: "csv" });
  mockApi.histogram.mockResolvedValue({ buckets: {}, count: 0 });
  mockApi.hitInterpret.mockResolvedValue(EMPTY_INTERP);
  mockApi.workbenchAddMany.mockResolvedValue({
    status: "added", added: 1, skipped: 0, matched: 1, truncated: false, total: 1,
  });
}

function withQueryClient(node: React.ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return <QueryClientProvider client={client}>{node}</QueryClientProvider>;
}

function renderExplore(entry = "/explore") {
  return render(
    withQueryClient(
      <MemoryRouter initialEntries={[entry]}>
        <Explore />
      </MemoryRouter>,
    ),
  );
}

describe("Explore page (WP 4j.5)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    setup();
  });

  it("searches again when the active case changes under the same URL", async () => {
    function Harness() {
      return (
        <MemoryRouter initialEntries={["/explore?needles=rundll32"]}>
          <Explore />
        </MemoryRouter>
      );
    }
    const view = render(withQueryClient(<Harness />));
    await waitFor(() => screen.getByText("4688"));
    const calls = mockApi.search.mock.calls.length;
    mockUseCase.mockReturnValue({ activeCase: "CASE-U" });
    view.rerender(withQueryClient(<Harness />));
    await waitFor(() => expect(mockApi.search.mock.calls.length).toBeGreaterThan(calls));
  });

  it("refreshes case status after a successful N4 search", async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
    const invalidate = vi.spyOn(client, "invalidateQueries");
    mockUseCase.mockReturnValue({ activeCase: "CASE-T" });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={["/explore?needles=rundll32"]}>
          <Explore />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    await waitFor(() => expect(mockApi.search).toHaveBeenCalled());
    await waitFor(() =>
      expect(invalidate).toHaveBeenCalledWith({ queryKey: ["case", "CASE-T", "status"] }),
    );
  });

  it("fires a search for a needles-only briefing link", async () => {
    renderExplore("/explore?needles=rundll32");
    await waitFor(() =>
      expect(mockApi.search).toHaveBeenCalledWith(
        expect.objectContaining({ needles: "rundll32" }),
      ),
    );
    expect(screen.getByDisplayValue("rundll32")).toBeTruthy();
  });

  it("rotates the needle on a playbook suggestion — never appends", async () => {
    renderExplore("/explore?needles=rundll32");
    await waitFor(() => expect(mockApi.search).toHaveBeenCalled());
    fireEvent.click(screen.getByText(/Show playbook suggestions/i));
    fireEvent.click(await screen.findByText("regsvr32"));
    await waitFor(() =>
      expect(mockApi.search).toHaveBeenLastCalledWith(
        expect.objectContaining({ needles: "regsvr32" }),
      ),
    );
    // the box shows exactly the active needle — no piled-up terms
    expect((screen.getByDisplayValue("regsvr32") as HTMLInputElement).value).toBe("regsvr32");
  });

  it("opens the event detail on a cell click — never rotates the needle (4j.5c)", async () => {
    renderExplore("/explore?needles=rundll32");
    await waitFor(() => screen.getByText("4688"));
    const callsBefore = mockApi.search.mock.calls.length;
    // clicking a field cell selects the row — the needle must not move
    fireEvent.click(screen.getByText("4688"));
    await screen.findByText(/No skill procedure covers this row yet/i);
    expect(mockApi.search.mock.calls.length).toBe(callsBefore);
    expect((screen.getByDisplayValue("rundll32") as HTMLInputElement).value).toBe("rundll32");
  });

  it("rotates the needle only via the drawer's explicit search-this-value control", async () => {
    renderExplore("/explore?needles=rundll32");
    await waitFor(() => screen.getByText("4688"));
    fireEvent.click(screen.getByText("4688"));
    const btns = await screen.findAllByTitle(/Search this value/i);
    fireEvent.click(btns[0]);
    await waitFor(() =>
      expect(mockApi.search).toHaveBeenLastCalledWith(
        expect.objectContaining({ needles: expect.stringContaining("4688") }),
      ),
    );
  });

  it("shows a fallback note when a hit has no skill coverage", async () => {
    renderExplore("/explore?needles=rundll32");
    await waitFor(() => screen.getByText("4688"));
    fireEvent.click(screen.getByText("4688"));
    await screen.findByText(/No skill procedure covers this row yet/i);
  });

  it("bookmark-all sends the current search params, not the rendered page (4j.5c)", async () => {
    renderExplore("/explore?needles=rundll32&family=hayabusa");
    await waitFor(() => screen.getByText("4688"));
    fireEvent.click(await screen.findByText(/Bookmark all/i));
    await waitFor(() =>
      expect(mockApi.workbenchAddMany).toHaveBeenCalledWith(
        expect.objectContaining({ needles: "rundll32", family: "hayabusa" }),
      ),
    );
    await screen.findByText(/Bookmarked 1 hit/i);
    // star state refreshed — the workbench list was reloaded
    await waitFor(() => expect(mockApi.workbench).toHaveBeenCalledTimes(2));
  });

  it("shows an honest note when interpretation fails outright", async () => {
    mockApi.hitInterpret.mockRejectedValue(new Error("backend 500"));
    renderExplore("/explore?needles=rundll32");
    await waitFor(() => screen.getByText("4688"));
    fireEvent.click(screen.getByText("4688"));
    await screen.findByText(/Interpretation unavailable for this row/i);
  });
});
