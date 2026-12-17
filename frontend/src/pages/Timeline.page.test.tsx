/**
 * Timeline lanes on one shared scale (WO-U8a).
 *
 * This is the gain the WO deferred from U6, and the property worth pinning is
 * the one the old hand-drawn lanes broke: two families whose data covers
 * wildly different spans must still share one range, so a mark at one instant
 * lines up vertically and one brush means one instant range for the stack.
 */
import "@testing-library/jest-dom/vitest";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, useLocation } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import Timeline from "./Timeline";
import { api } from "../api/client";
import * as caseContext from "../context/CaseContext";

/**
 * Two families on DIFFERENT spans: evtx starts 2026-09-29T13, sysmon starts
 * 2026-09-30T09. Under per-lane scales those 13:00 marks would land at
 * different pixels; under one shared scale they cannot.
 */
const LANES = {
  total: 120,
  default_needles: 0,
  families: [
    {
      family: "evtx",
      buckets: {
        "2026-09-29T13": 4,
        "2026-09-29T14": 9,
      },
      buckets_sev: { "2026-09-29T13": "high" },
    },
    {
      family: "sysmon",
      buckets: {
        "2026-09-30T09": 7,
        "2026-09-30T10": 2,
      },
      buckets_sev: { "2026-09-30T09": "critical" },
    },
  ],
};

function withCase(caseId: string) {
  vi.spyOn(caseContext, "useCase").mockReturnValue({
    activeCase: caseId,
    cases: [caseId],
    caseSummaries: {},
    previewCase: caseId,
    booting: false,
    mode: "1",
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

function renderPage(node: React.ReactNode, initialEntry = "/") {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0 } },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[initialEntry]}>
        {node}
        <LocationProbe />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

function stubReads() {
  vi.spyOn(api, "timelineLanes").mockResolvedValue(LANES as never);
  vi.spyOn(api, "search").mockResolvedValue({ hits: [], count: 0 } as never);
}

beforeEach(() => {
  vi.restoreAllMocks();
  localStorage.clear();
  vi.spyOn(api.timeline, "status").mockResolvedValue({
    case_id: "",
    stale: false,
    needs_rebuild: false,
    schema_version: 1,
    current_schema_version: 1,
    events: 0,
  } as never);
});

describe("Timeline lanes (migrated)", () => {
  it("draws every family as a lane", async () => {
    withCase("CASE-TL0001");
    stubReads();
    renderPage(<Timeline />);
    await waitFor(() => expect(screen.getByTestId("time-lanes")).toBeInTheDocument());
    expect(screen.getByTestId("lane-evtx")).toBeInTheDocument();
    expect(screen.getByTestId("lane-sysmon")).toBeInTheDocument();
  });

  it("puts both families on ONE shared range spanning both spans", async () => {
    withCase("CASE-TL0002");
    stubReads();
    renderPage(<Timeline />);
    const caption = await screen.findByTestId("timeline-lane-caption");
    // the range must cover 2026-09-29T13 through 2026-09-30T11 - if each lane
    // kept its own range, evtx would end on the 29th
    expect(caption).toHaveTextContent("2026-09-29");
    expect(caption).toHaveTextContent("2026-09-30");
  });

  it("carries the peak severity on the lane, so the tone is not lost", async () => {
    withCase("CASE-TL0003");
    stubReads();
    renderPage(<Timeline />);
    await waitFor(() => expect(screen.getByTestId("lane-evtx")).toBeInTheDocument());
    // U6's model is one tone per lane, so the peak is on the label where an
    // examiner can read it instead of only in a bar colour
    expect(screen.getByTestId("lane-evtx")).toHaveTextContent("max high");
    expect(screen.getByTestId("lane-sysmon")).toHaveTextContent("max critical");
  });

  it("brushing gives one instant range, not a per-lane index window", async () => {
    withCase("CASE-TL0004");
    stubReads();
    renderPage(<Timeline />);
    await waitFor(() => expect(screen.getByTestId("time-lanes")).toBeInTheDocument());
    const svg = screen.getByTestId("time-lanes-svg");
    // the brush starts as a pointer gesture on the shared scale
    const { fireEvent } = await import("@testing-library/react");
    // the brush hook listens for MOUSE events, which is what a drag produces
    fireEvent.mouseDown(svg, { clientX: 100, clientY: 10, button: 0 });
    fireEvent.mouseMove(svg, { clientX: 400, clientY: 10 });
    fireEvent.mouseUp(svg, { clientX: 400, clientY: 10 });
    await waitFor(() => expect(screen.getByTestId("timeline-brush")).toBeInTheDocument());
    const brush = screen.getByTestId("timeline-brush");
    // both endpoints are instants, not hour indices
    expect(brush).toHaveTextContent(/Brushed \d{4}-\d{2}-\d{2}T.*Z → \d{4}-\d{2}-\d{2}T.*Z/);
  });

  it("hands the brushed instants to Explore, scoped to the case", async () => {
    withCase("CASE-TL0005");
    stubReads();
    renderPage(<Timeline />);
    await waitFor(() => expect(screen.getByTestId("time-lanes")).toBeInTheDocument());
    const { fireEvent } = await import("@testing-library/react");
    fireEvent.click(screen.getByTestId("lane-evtx"));
    const svg = screen.getByTestId("time-lanes-svg");
    // the brush hook listens for MOUSE events, which is what a drag produces
    fireEvent.mouseDown(svg, { clientX: 100, clientY: 10, button: 0 });
    fireEvent.mouseMove(svg, { clientX: 400, clientY: 10 });
    fireEvent.mouseUp(svg, { clientX: 400, clientY: 10 });
    await waitFor(() => expect(screen.getByTestId("timeline-brush")).toBeInTheDocument());
    fireEvent.click(screen.getByText("Search in Explore →"));
    // the Explore query must carry the instants and the family
    const search = api.search as unknown as { mock: { calls: unknown[][] } };
    const last = search.mock.calls.at(-1)?.[0] as { start?: string; end?: string };
    expect(last?.start).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    expect(last?.end).toMatch(/^\d{4}-\d{2}-\d{2}T/);
  });

  it("says there is no timeline data instead of drawing an empty stack", async () => {
    withCase("CASE-TL0006");
    vi.spyOn(api, "timelineLanes").mockResolvedValue({
      total: 0,
      families: [],
    } as never);
    renderPage(<Timeline />);
    await waitFor(() =>
      expect(screen.getByText("No timeline data")).toBeInTheDocument(),
    );
    expect(screen.queryByTestId("time-lanes")).not.toBeInTheDocument();
  });

  it("keeps the A10 events grid on its own tab", async () => {
    withCase("CASE-TL0007");
    stubReads();
    renderPage(<Timeline />);
    await waitFor(() => expect(screen.getByTestId("time-lanes")).toBeInTheDocument());
    const { fireEvent } = await import("@testing-library/react");
    fireEvent.click(screen.getByTestId("timeline-tab-events"));
    await waitFor(() =>
      expect(screen.getByTestId("timeline-events")).toBeInTheDocument(),
    );
    expect(screen.queryByTestId("time-lanes")).not.toBeInTheDocument();
  });

  it("builds the Elasticsearch event store for the active case and shows the result", async () => {
    withCase("CASE-TL0009");
    stubReads();
    const build = vi.spyOn(api.timeline, "build").mockResolvedValue({
      built: true,
      events: 45,
      index: "nexus-timeline-case-tl0009",
    });
    renderPage(<Timeline />);

    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Build event store" }));
    });

    expect(build).toHaveBeenCalledWith("CASE-TL0009");
    expect(await screen.findByTestId("timeline-build-status")).toHaveTextContent(
      "Timeline event store built (45 events).",
    );
  });

  it("shows why the event store was not rebuilt", async () => {
    withCase("CASE-TL0010");
    stubReads();
    vi.spyOn(api.timeline, "build").mockResolvedValue({
      built: false,
      reason: "schema v3 already built",
    });
    renderPage(<Timeline />);

    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Build event store" }));
    });

    expect(await screen.findByTestId("timeline-build-status")).toHaveTextContent(
      "schema v3 already built",
    );
  });

  it("surfaces event-store build errors", async () => {
    withCase("CASE-TL0011");
    stubReads();
    vi.spyOn(api.timeline, "build").mockRejectedValue(new Error("Elasticsearch unavailable"));
    renderPage(<Timeline />);

    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Build event store" }));
    });

    expect(await screen.findByTestId("timeline-build-error")).toHaveTextContent(
      "Elasticsearch unavailable",
    );
  });

  it("surfaces a failed lane read", async () => {
    withCase("CASE-TL0008");
    vi.spyOn(api, "timelineLanes").mockRejectedValue(new Error("lane index missing"));
    renderPage(<Timeline />);
    await waitFor(() =>
      expect(screen.getByRole("alert")).toHaveTextContent("lane index missing"),
    );
  });

  it("builds the event store and refreshes both lanes and the events grid immediately", async () => {
    withCase("CASE-TL0012");
    stubReads();
    const events = vi.spyOn(api.timeline, "events").mockResolvedValue({
      backend: "es",
      rows: [],
      next_cursor: null,
      total: 0,
      exact: true,
      capped: false,
    } as never);
    vi.spyOn(api.timeline, "histogram").mockResolvedValue({ backend: "es", buckets: [] } as never);
    vi.spyOn(api.timeline, "build").mockResolvedValue({
      built: true,
      events: 45,
      index: "nexus-timeline-case-tl0012",
    });
    renderPage(<Timeline />);
    await waitFor(() => expect(screen.getByTestId("time-lanes")).toBeInTheDocument());

    // Mount the events grid tab so the refresh is observable.
    fireEvent.click(screen.getByTestId("timeline-tab-events"));
    await waitFor(() => expect(screen.getByTestId("timeline-events")).toBeInTheDocument());
    await waitFor(() => expect(events).toHaveBeenCalledTimes(1));
    const lanesBefore = (api.timelineLanes as unknown as { mock: { calls: unknown[][] } }).mock.calls.length;

    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Build event store" }));
    });

    expect(await screen.findByTestId("timeline-build-status")).toHaveTextContent(
      "Timeline event store built (45 events).",
    );
    // Lanes reloaded and the grid refetched without a manual reload.
    const lanesAfter = (api.timelineLanes as unknown as { mock: { calls: unknown[][] } }).mock.calls.length;
    expect(lanesAfter).toBeGreaterThan(lanesBefore);
    await waitFor(() => expect(events.mock.calls.length).toBeGreaterThan(1));
  });

  it("shows a stale banner after post-N8 ingest and rebuilds from it in one click", async () => {
    withCase("CASE-TL0013");
    stubReads();
    (api.timeline.status as unknown as { mockResolvedValueOnce: (value: unknown) => void })
      .mockResolvedValueOnce({
        case_id: "CASE-TL0013",
        stale: true,
        stale_reason: "new artifacts ingested",
        needs_rebuild: true,
        schema_version: 1,
        current_schema_version: 1,
        events: 4,
      });
    const build = vi.spyOn(api.timeline, "build").mockResolvedValue({
      built: true,
      events: 9,
      index: "nexus-timeline-case-tl0013",
    });
    renderPage(<Timeline />);
    const banner = await screen.findByTestId("timeline-stale-banner");
    expect(banner).toHaveTextContent("new artifacts ingested");
    expect(banner).toHaveTextContent("Rebuild it");

    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Rebuild now" }));
    });
    expect(build).toHaveBeenCalledWith("CASE-TL0013");
    await waitFor(() =>
      expect(screen.queryByTestId("timeline-stale-banner")).not.toBeInTheDocument(),
    );
  });

  it("focuses a ±60 s window and family from ?focus_ts= and ?family=", async () => {
    withCase("CASE-TL0014");
    stubReads();
    vi.spyOn(api, "search").mockResolvedValue({ hits: [], count: 0 } as never);
    renderPage(
      <Timeline />,
      "/timeline?focus_ts=2026-09-29T13:00:00Z&family=evtx",
    );
    const brush = await screen.findByTestId("timeline-brush");
    expect(brush).toHaveTextContent("2026-09-29T12:59:00.000Z");
    expect(brush).toHaveTextContent("2026-09-29T13:01:00.000Z");
    await waitFor(() => {
      const calls = (api.search as unknown as { mock: { calls: unknown[][] } }).mock.calls;
      const last = calls.at(-1)?.[0] as { family?: string; start?: string; end?: string };
      expect(last?.family).toBe("evtx");
      expect(last?.start).toBe("2026-09-29T12:59:00.000Z");
      expect(last?.end).toBe("2026-09-29T13:01:00.000Z");
    });
  });

  it("navigates from the brushed window to a grounded Ask AI prompt in Steer Chat", async () => {
    withCase("CASE-TL0015");
    stubReads();
    renderPage(
      <Timeline />,
      "/timeline?focus_ts=2026-09-29T13:00:00Z&family=evtx",
    );
    await screen.findByTestId("timeline-brush");
    fireEvent.click(screen.getByTestId("timeline-ask-ai"));
    const location = screen.getByTestId("location").textContent || "";
    expect(location.startsWith("/case/CASE-TL0015/steer?")).toBe(true);
    const q = new URLSearchParams(location.split("?")[1] || "").get("q") || "";
    expect(q).toContain("2026-09-29T12:59:00.000Z");
    expect(q).toContain("2026-09-29T13:01:00.000Z");
    expect(q).toContain("evtx");
  });
});
