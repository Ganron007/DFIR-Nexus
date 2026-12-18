import "@testing-library/jest-dom/vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import fs from "node:fs";
import path from "node:path";

vi.mock("../context/CaseContext", () => ({
  useCase: () => ({
    cases: ["CASE-MOBILE01"],
    caseSummaries: { "CASE-MOBILE01": { name: "Mobile Case", modes_ran: [1] } },
    activeCase: "CASE-MOBILE01",
    previewCase: "CASE-MOBILE01",
    booting: false,
    mode: "1",
    health: "ok",
    es: { configured: true, reachable: true },
    sift: { selected: false, reachable: false },
    stages: {},
    setActiveCase: vi.fn(),
    setPreviewCase: vi.fn(),
    exitToDashboard: vi.fn(),
    refreshCases: vi.fn(),
    refreshMode: vi.fn(),
    refreshStages: vi.fn(),
    setMode: vi.fn(),
  }),
}));

vi.mock("../api/queries/caseStatus", () => ({
  useCaseStatus: () => ({ data: undefined }),
}));

vi.mock("../api/client", () => ({
  api: { reopenCase: vi.fn().mockResolvedValue({}) },
}));

vi.mock("./LaneGateBanner", () => ({ default: () => null }));
vi.mock("../shell/CommandPalette", () => ({ CommandPalette: () => null }));

import Layout from "./Layout";

describe("Layout mobile navigation", () => {
  it("opens and closes the off-canvas sidebar from the topbar toggle and backdrop", async () => {
    const user = userEvent.setup();
    render(
      <MemoryRouter initialEntries={["/case/CASE-MOBILE01/explore"]}>
        <Layout>
          <div>Scoped page</div>
        </Layout>
      </MemoryRouter>,
    );

    const sidebar = screen.getByTestId("cockpit-sidebar");
    expect(sidebar).not.toHaveClass("open");

    const toggle = screen.getByRole("button", { name: "Open navigation" });
    expect(toggle).toHaveAttribute("aria-controls", "cockpit-sidebar");
    expect(toggle).toHaveAttribute("aria-expanded", "false");

    await user.click(toggle);
    expect(sidebar).toHaveClass("open");
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByTestId("sidebar-backdrop")).toBeInTheDocument();

    await user.click(screen.getByTestId("sidebar-backdrop"));
    expect(sidebar).not.toHaveClass("open");
    expect(screen.queryByTestId("sidebar-backdrop")).not.toBeInTheDocument();
  });

  it("declares the mobile drawer collapse at <768px", () => {
    const css = fs.readFileSync(path.resolve(process.cwd(), "src/styles/global.css"), "utf8");
    expect(css).toMatch(/@media \(max-width: 768px\)/);
    expect(css).toMatch(/\.sidebar\s*\{[^}]*transform:\s*translateX\(-100%\)/s);
    expect(css).toMatch(/\.sidebar\.open\s*\{\s*transform:\s*translateX\(0\)/s);
    expect(css).toMatch(/\.mobile-nav-toggle\s*\{[^}]*display:\s*inline-flex/s);
  });
});
