/**
 * Approval Desk accessibility and form label bindings.
 */
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

const { mockFindings, mockCommitStatus, mockGetChallenge, mockCommit } = vi.hoisted(() => ({
  mockFindings: vi.fn(),
  mockCommitStatus: vi.fn(),
  mockGetChallenge: vi.fn(),
  mockCommit: vi.fn(),
}));

vi.mock("../lib/crypto", () => ({
  computeApprovalResponse: vi.fn().mockResolvedValue("test-hmac"),
}));

vi.mock("../api/client", () => ({
  api: {
    findings: mockFindings,
    commitStatus: mockCommitStatus,
    getChallenge: mockGetChallenge,
    commit: mockCommit,
    reject: vi.fn(),
  },
}));

vi.mock("../context/CaseContext", () => ({
  useCase: () => ({
    activeCase: "CASE-APPROVE-1",
    refreshStages: vi.fn(),
  }),
}));

import Approve from "./Approve";

describe("Approve page labels", () => {
  beforeEach(() => {
    mockFindings.mockResolvedValue({
      findings: [
        {
          id: "F-001",
          title: "Suspicious scheduled task",
          observation: "Observed task creation",
          interpretation: "Persistence candidate",
          confidence: "MEDIUM",
          status: "DRAFT",
          l1: { verdict: "UNVERIFIABLE" },
        },
      ],
    });
    mockCommitStatus.mockResolvedValue({
      examiner: "alice",
      password_configured: true,
      setup_hint: "nexus config --setup-password",
    });
  });

  it("requests the HMAC challenge for the overridden examiner", async () => {
    mockGetChallenge.mockResolvedValue({
      challenge_id: "challenge-1",
      nonce: "nonce-1",
      salt: "salt-1",
      iterations: 600000,
      hash_algorithm: "SHA-256",
    });
    mockCommit.mockResolvedValue({ approved: ["F-001"], errors: [] });
    render(
      <MemoryRouter>
        <Approve />
      </MemoryRouter>,
    );

    fireEvent.change(await screen.findByLabelText(/Examiner Identity/i), {
      target: { value: "bob" },
    });
    fireEvent.change(screen.getByLabelText(/Approval Password/i), {
      target: { value: "secret" },
    });
    fireEvent.change(screen.getByLabelText(/Override Reason/i), {
      target: { value: "reviewed against raw rows" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Approve 1 Finding/i }));

    await waitFor(() => expect(mockGetChallenge).toHaveBeenCalledWith("bob"));
    expect(mockCommit).toHaveBeenCalledWith(
      expect.objectContaining({ examiner: "bob", challenge_id: "challenge-1" }),
    );
  });

  it("associates visible labels with inputs for Examiner Identity, Approval Password, Override Reason, and Rejection Reason", async () => {
    render(
      <MemoryRouter>
        <Approve />
      </MemoryRouter>,
    );

    const examinerInput = await screen.findByLabelText(/Examiner Identity/i);
    const passwordInput = screen.getByLabelText(/Approval Password/i);
    const overrideInput = screen.getByLabelText(/Override Reason/i);

    expect(examinerInput.tagName).toBe("INPUT");
    expect(passwordInput.getAttribute("type")).toBe("password");
    expect(overrideInput.tagName).toBe("INPUT");

    fireEvent.click(screen.getByRole("button", { name: /Reject/i }));
    const rejectInput = screen.getByLabelText(/Reason for Rejection/i);
    expect(rejectInput.tagName).toBe("INPUT");
  });
});
