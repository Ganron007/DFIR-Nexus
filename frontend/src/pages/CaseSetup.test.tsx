import "@testing-library/jest-dom/vitest";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

const { mockApi } = vi.hoisted(() => ({
  mockApi: {
    caseCreate: vi.fn(),
    registerEvidence: vi.fn(),
    caseMode: vi.fn(),
    pipelineRun: vi.fn(),
    pipelineStatus: vi.fn(),
    pipelineLedger: vi.fn(),
    activateCase: vi.fn(),
  },
}));

vi.mock("../api/client", async () => {
  const actual = await vi.importActual("../api/client");
  return { ...actual, api: mockApi };
});

vi.mock("../context/CaseContext", () => ({
  useCase: () => ({ activeCase: "", setActiveCase: vi.fn() }),
}));

import CaseSetup from "./CaseSetup";

describe("CaseSetup mode selection", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockApi.caseCreate.mockResolvedValue({ ok: true, case_id: "CASE-X" });
    mockApi.caseMode.mockResolvedValue({ ok: true });
    mockApi.pipelineLedger.mockResolvedValue({ ledger: [] });
  });

  it("exposes the three mode cards as keyboard-accessible buttons", async () => {
    render(
      <MemoryRouter>
        <CaseSetup />
      </MemoryRouter>,
    );
    fireEvent.change(screen.getByPlaceholderText("e.g. Campaign H — WS01 Investigation"), {
      target: { value: "Mode a11y case" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Create Case/ }));
    await screen.findByText("Register Evidence");
    fireEvent.click(screen.getByRole("button", { name: /Skip for now/ }));
    await screen.findByText("Choose Investigation Mode");

    const mode1 = screen.getByRole("button", { name: /Mode 1 — LLM/ });
    expect(mode1).toHaveAttribute("aria-pressed", "false");
    fireEvent.click(mode1);
    expect(mode1).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByRole("button", { name: /Confirm Mode/ })).toBeEnabled();
    expect(screen.getByRole("button", { name: /Mode 3 — Multi-agent/ })).toBeTruthy();
  });
});
