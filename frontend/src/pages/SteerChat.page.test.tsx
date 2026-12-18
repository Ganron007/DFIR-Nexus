/**
 * Steer Chat migration (WO-U8a) — the accessibility gains.
 *
 * The WO asked for labelled controls and message components. Both are pinned
 * here because both are the kind of thing that silently regresses: a control
 * can lose its label in a refactor and the page still looks right.
 */
import "@testing-library/jest-dom/vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, useLocation } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import SteerChat, { compactHistory, dslToExplore, answerTitle } from "./SteerChat";
import { api, type ChatEntry } from "../api/client";
import * as caseContext from "../context/CaseContext";

const ANSWER: ChatEntry = {
  ts: "2026-09-30T10:00:00Z",
  role: "llm",
  action: "steer_answer",
  text: "## What ran\n\nTwo rows matched.",
  meta: { total_hits: "2" },
  data: {
    queries: [{ tool: "es_search", dsl: "family:evtx AND powershell", hits: 2, why: "narrow to execution" }],
    followups: [{ label: "Wider window", question: "widen the window to an hour" }],
    partial: false,
  },
};

function withCase(caseId: string, mode = "1") {
  vi.spyOn(caseContext, "useCase").mockReturnValue({
    activeCase: caseId,
    cases: [caseId],
    caseSummaries: {},
    previewCase: caseId,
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

function sseFetch(events: string[] = []) {
  return vi.fn(async () => {
    const encoder = new TextEncoder();
    let sent = false;
    return {
      ok: true,
      status: 200,
      statusText: "OK",
      body: {
        getReader: () => ({
          read: async () => {
            if (!sent) {
              sent = true;
              return { done: false, value: encoder.encode(events.join("")) };
            }
            return { done: true, value: undefined };
          },
        }),
      },
    } as unknown as Response;
  });
}

function stubReads(messages = [ANSWER]) {
  vi.spyOn(api, "chat").mockResolvedValue({ messages, total: messages.length } as never);
  vi.spyOn(api, "mode1Suggestions").mockResolvedValue({
    suggestions: [{ text: "who ran mshta?", source: "deterministic" }],
    generated_by: "deterministic",
  } as never);
}

beforeEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("Steer Chat (migrated)", () => {
  it("labels the composer — a placeholder is not a label", async () => {
    withCase("CASE-ST0001");
    stubReads([]);
    renderPage(<SteerChat />);
    const input = await screen.findByLabelText("Ask about the evidence");
    expect(input).toBeInTheDocument();
    expect(input).toHaveAttribute("placeholder");
  });

  it("labels the iteration-depth control", async () => {
    withCase("CASE-ST0002");
    stubReads([]);
    renderPage(<SteerChat />);
    const rounds = await screen.findByLabelText("Max rounds");
    expect(rounds).toHaveAttribute("type", "number");
    expect(rounds).toHaveAttribute("min", "1");
    // The control reaches the loop's own ceiling (D9), not an arbitrary 4.
    expect(rounds).toHaveAttribute("max", "8");
  });

  it("makes the transcript a live region so a streamed answer is announced", async () => {
    withCase("CASE-ST0003");
    stubReads([]);
    renderPage(<SteerChat />);
    const transcript = await screen.findByTestId("transcript");
    expect(transcript).toHaveAttribute("role", "log");
    expect(transcript).toHaveAttribute("aria-live", "polite");
  });

  it("shows the query trace with its why, as its own component", async () => {
    withCase("CASE-ST0004");
    stubReads();
    renderPage(<SteerChat />);
    const trace = await screen.findByTestId("query-trace");
    expect(trace).toHaveTextContent("family:evtx AND powershell");
    expect(trace).toHaveTextContent("2 hit(s)");
    expect(trace).toHaveTextContent("narrow to execution");
  });

  it("shows the drill-down chips for the next turn", async () => {
    withCase("CASE-ST0005");
    stubReads();
    renderPage(<SteerChat />);
    await waitFor(() => expect(screen.getByText("Wider window")).toBeInTheDocument());
  });

  it("says an answer was partial, rather than looking complete", async () => {
    withCase("CASE-ST0006");
    stubReads([
      {
        ...ANSWER,
        data: { ...ANSWER.data, partial: true },
      },
    ]);
    renderPage(<SteerChat />);
    expect(await screen.findByTestId("partial-notice")).toBeInTheDocument();
  });

  it("shows suggestions and where they came from", async () => {
    withCase("CASE-ST0007");
    stubReads([]);
    renderPage(<SteerChat />);
    const panel = await screen.findByTestId("suggestions");
    expect(panel).toHaveTextContent("who ran mshta?");
    expect(panel).toHaveTextContent("deterministic");
  });

  it("opens read-only exploratory ES Q&A on a Mode 2 case with the badge and Agent Run link", async () => {
    withCase("CASE-ST0008", "2");
    stubReads([]);
    renderPage(<SteerChat />);
    await waitFor(() =>
      expect(screen.getByText(/Mode 2 \(multi-role\)/)).toBeInTheDocument(),
    );
    expect(screen.getByText("Open Agent Run")).toBeInTheDocument();
    expect(screen.getByTestId("exploratory-badge")).toHaveTextContent(
      "Exploratory ES Q&A — read-only alongside Mode 2/3; does not alter Agent Run state",
    );
    expect(screen.getByLabelText("Ask about the evidence")).toBeEnabled();
    expect(screen.getByTestId("send")).toBeEnabled();
  });

  it("surfaces a failed transcript read", async () => {
    withCase("CASE-ST0009");
    stubReads([]);
    // after stubReads, so the rejection is the one that stands
    vi.spyOn(api, "chat").mockRejectedValue(new Error("transcript unavailable"));
    renderPage(<SteerChat />);
    await waitFor(() =>
      expect(screen.getByRole("alert")).toHaveTextContent("transcript unavailable"),
    );
  });

  it("disables the composer while case mode is unresolved instead of accepting blind Mode 1 input", async () => {
    withCase("CASE-ST0010", "");
    stubReads([]);
    renderPage(<SteerChat />);
    const input = await screen.findByLabelText("Ask about the evidence");
    const sendButton = await screen.findByTestId("send");
    expect(input).toBeDisabled();
    expect(sendButton).toBeDisabled();
  });

  it("opens read-only exploratory ES Q&A on a Mode 3 case too", async () => {
    withCase("CASE-ST0011", "3");
    stubReads([]);
    renderPage(<SteerChat />);
    await waitFor(() =>
      expect(screen.getByText(/Mode 3 \(multi-agent\)/)).toBeInTheDocument(),
    );
    expect(screen.getByTestId("exploratory-badge")).toBeInTheDocument();
    expect(screen.getByTestId("send")).toBeEnabled();
  });

  it("prefills the composer from ?q= and consumes the query param", async () => {
    withCase("CASE-ST0012");
    stubReads([]);
    renderPage(
      <SteerChat />,
      "/case/CASE-ST0012/steer?q=Did%20powershell%20execute%3F&mode=1",
    );
    const input = await screen.findByLabelText("Ask about the evidence");
    expect(input).toHaveValue("Did powershell execute?");
    const location = screen.getByTestId("location").textContent || "";
    expect(location).not.toContain("q=");
    expect(location).toContain("mode=1");
  });

  it("renders skills_consulted badges on a persisted live ES answer", async () => {
    withCase("CASE-ST0013");
    stubReads([
      {
        ...ANSWER,
        data: {
          ...ANSWER.data,
          skills_consulted: [
            {
              skill: "windows_event_log_analysis",
              title: "Windows Event Log Analysis",
              version: "abc123",
            },
          ],
        },
      },
    ]);
    renderPage(<SteerChat />);
    const badges = await screen.findByTestId("skills-consulted");
    expect(badges).toHaveTextContent("Windows Event Log Analysis vabc123");
  });

  it("renders skills_consulted badges on a proposal card with cited hits", async () => {
    withCase("CASE-ST0014");
    stubReads([
      {
        ...ANSWER,
        data: {
          ...ANSWER.data,
          hits: [
            { family: "evtx", file: "sec.csv", line: "1", terms: "powershell", text: "row" },
          ],
          skills_consulted: [
            { skill: "windows_event_log_analysis", title: "Windows Event Log Analysis" },
          ],
        },
      },
    ]);
    renderPage(<SteerChat />);
    expect(await screen.findByTestId("proposal-card")).toBeInTheDocument();
    expect(await screen.findByTestId("skills-consulted")).toHaveTextContent(
      "Windows Event Log Analysis",
    );
  });

  it("sends Mode 2/3 exploratory questions through the mode1 stream request", async () => {
    withCase("CASE-ST0015", "2");
    stubReads([]);
    const fetchMock = sseFetch(["event: done\ndata: {\"reply\":\"ok\"}\n\n"]);
    vi.stubGlobal("fetch", fetchMock);
    renderPage(<SteerChat />);
    const input = await screen.findByLabelText("Ask about the evidence");
    fireEvent.change(input, { target: { value: "What ran on WS01?" } });
    fireEvent.click(screen.getByTestId("send"));
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    const call = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(call[0]).toContain("/portal/api/chat/stream");
    const body = JSON.parse(String(call[1].body));
    expect(body.mode).toBe("mode1");
    expect(body.message).toBe("What ran on WS01?");
  });

  it("shows the 409 active-run contention message clearly", async () => {
    withCase("CASE-ST0016", "2");
    stubReads([]);
    const fetchMock = vi.fn(async () => ({
      ok: false,
      status: 409,
      statusText: "Conflict",
      json: async () => ({ error: "another analysis run is already running on this case" }),
    }) as unknown as Response);
    vi.stubGlobal("fetch", fetchMock);
    renderPage(<SteerChat />);
    const input = await screen.findByLabelText("Ask about the evidence");
    fireEvent.change(input, { target: { value: "What ran?" } });
    fireEvent.click(screen.getByTestId("send"));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "An Agent Run is currently active on this case — wait for it to finish or stop it on Agent Run before starting an exploratory chat turn.",
    );
    await waitFor(() => expect(screen.getByTestId("send")).toHaveTextContent("Send"));
  });

  it("stops an in-flight turn with Stop turn and announces the cancellation", async () => {
    withCase("CASE-ST0017", "3");
    stubReads([]);
    const fetchMock = vi.fn(
      (_url: string, init?: RequestInit) =>
        new Promise((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            const err = new Error("Aborted");
            err.name = "AbortError";
            reject(err);
          });
        }),
    );
    vi.stubGlobal("fetch", fetchMock);
    renderPage(<SteerChat />);
    const input = await screen.findByLabelText("Ask about the evidence");
    fireEvent.change(input, { target: { value: "Long running question" } });
    fireEvent.click(screen.getByTestId("send"));
    const stop = await screen.findByRole("button", { name: "Stop turn" });
    fireEvent.click(stop);
    expect(await screen.findByTestId("turn-cancelled")).toHaveTextContent(
      "Turn cancelled by examiner",
    );
    expect(screen.queryByTestId("stop-turn")).not.toBeInTheDocument();
    expect(screen.getByTestId("send")).toBeEnabled();
  });
});

describe("compactHistory", () => {
  it("keeps compact query/audit references and caps each entry's length", () => {
    const long = "a".repeat(5000);
    const message: ChatEntry = {
      ts: "2026-09-30T10:00:00Z",
      role: "llm",
      action: "steer_answer",
      text: long,
      data: {
        queries: [
          { tool: "es_search", dsl: "family:evtx AND powershell", hits: 2, audit_id: "aud-123" },
        ],
        tool_calls: [{ tool: "es_search", why: "find rows", audit_id: "aud-999" }],
        hits: [{ family: "evtx", file: "sec.csv", line: 12, terms: "powershell", text: "row" }],
      },
    };
    const history = compactHistory([message]);
    expect(history).toHaveLength(1);
    expect(history[0].role).toBe("llm");
    expect(history[0].text.length).toBeLessThanOrEqual(1200);
    expect(history[0].text).toContain("queries: family:evtx AND powershell [audit aud-123]");
    expect(history[0].text).toContain("audit_ids: aud-999");
    expect(history[0].text).toContain("rows: evtx:sec.csv:12");
  });
});

describe("dslToExplore", () => {
  it("scopes the URL to the case and carries the needles", () => {
    const url = dslToExplore("family:evtx AND powershell -enc", "CASE-ST0010");
    expect(url.startsWith("/case/CASE-ST0010/explore?")).toBe(true);
    expect(url).toContain("needles=");
    expect(url).toContain("family=evtx");
    // the boolean and the field qualifiers must not leak into the needles
    expect(url).not.toContain("AND");
  });

  it("falls back to a plain Explore path with no case", () => {
    expect(dslToExplore("", "")).toBe("/explore");
  });

  it("maps an ES-native query JSON trace to term and family facets", () => {
    const esBody = JSON.stringify({
      query: {
        bool: {
          must: [
            {
              multi_match: {
                fields: ["text", "fields.ExecutableName"],
                query: "SDELETE",
              },
            },
          ],
        },
      },
      size: 50,
      sort: [{ ts: "asc" }],
    });
    expect(dslToExplore(esBody, "CASE-T09")).toBe(
      "/case/CASE-T09/explore?needles=SDELETE",
    );

    const familyBody = JSON.stringify({
      family: "rbcmd",
      query: { match_all: {} },
      size: 19,
    });
    expect(dslToExplore(familyBody, "CASE-T09")).toBe(
      "/case/CASE-T09/explore?family=rbcmd",
    );
  });

  it("never forwards raw ES JSON as Explore needles", () => {
    const aggBody = JSON.stringify({
      aggs: { execs: { terms: { field: "ecs.process.name", size: 300 } } },
      family: "pecmd",
      size: 0,
    });
    const url = dslToExplore(aggBody, "CASE-T09");
    expect(url).toBe("/case/CASE-T09/explore?family=pecmd");
    expect(url).not.toContain("{");
    expect(dslToExplore(JSON.stringify({ size: 0 }), "CASE-T09")).toBe(
      "/case/CASE-T09/explore",
    );
  });
});

describe("answerTitle", () => {
  it("takes the first meaningful line and strips markdown", () => {
    expect(answerTitle("## Heading\n\n**Bold claim** here")).toBe("Bold claim here");
  });

  it("never returns an empty title", () => {
    expect(answerTitle("")).toBe("Mode 1 answer");
    expect(answerTitle("| a | b |")).toBe("Mode 1 answer");
  });
});