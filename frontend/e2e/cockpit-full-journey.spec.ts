/**
 * M2 - full cockpit journey on the real server.
 *
 * Covers the self-teaching loop end to end:
 *   Case selection -> Evidence + lane gate -> Briefing scoped pivot ->
 *   Explore search + Hit Drawer (Ask AI / View +/-60s) -> Timeline build,
 *   auto-refresh + CSV export -> Steer Chat ?q=, Mode 2/3 exploratory badge,
 *   Stop turn -> Findings drawer -> Approval Desk HMAC flow -> Report view.
 *
 * Default run: isolated CSV + blank LLM. Set NEXUS_E2E_LIVE_ES=1 to run the
 * live Elasticsearch variant (indexes the demo case and asserts the Timeline
 * build/refresh/export path).
 */
import { expect, test, type APIRequestContext, type Page } from "@playwright/test";
import crypto from "crypto";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

const here = path.dirname(fileURLToPath(import.meta.url));
const runtime = path.join(here, ".runtime");
const homeDir = path.join(runtime, "home");
const liveEs = process.env.NEXUS_E2E_LIVE_ES === "1";
const APP = "/portal/app";
const CASE_ID = "CASE-DEMO-001";
const APPROVAL_PASSWORD = "e2e-approval-password-123";

function ensureApprovalPassword(): void {
  const dir = path.join(homeDir, ".nexus", "passwords");
  fs.mkdirSync(dir, { recursive: true });
  const salt = "e2e-approval-salt-0123456789abcdef";
  const hash = crypto
    .pbkdf2Sync(APPROVAL_PASSWORD, salt, 600_000, 32, "sha256")
    .toString("hex");
  fs.writeFileSync(
    path.join(dir, "e2e-examiner.json"),
    JSON.stringify({ hash, salt, iterations: 600_000, created: Date.now() / 1000 }),
    "utf-8",
  );
}

/** Index the seeded demo case in Elasticsearch via the real ingest route. */
async function indexDemoCase(request: APIRequestContext): Promise<void> {
  if (!liveEs) return;
  const dir = path.join(runtime, "tmp");
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, `e2e-index-trigger-${Date.now()}.jsonl`);
  fs.writeFileSync(
    file,
    `${JSON.stringify({
      timestamp: new Date().toISOString(),
      host: "WS01",
      message: "e2e indexing trigger",
    })}\n`,
    "utf-8",
  );
  const response = await request.post("/portal/api/ingest", {
    data: { path: file, source: "generic_jsonl" },
  });
  expect(response.ok(), await response.text()).toBeTruthy();
  const body = await response.json();
  expect(body.ok).toBeTruthy();
  expect(body.timeline_stale).toBe(true);
}

async function openHitDrawer(page: Page): Promise<void> {
  await expect(page.getByRole("heading", { name: "Explore" })).toBeVisible();
  const needle = page.getByLabel("Needles");
  await needle.fill("powershell");
  await page.getByRole("button", { name: /^Search$/ }).click();
  const firstRow = page.locator("table tbody tr").first();
  await expect(firstRow).toBeVisible();
  await firstRow.click();
  await expect(page.getByRole("dialog")).toBeVisible();
}

test("cockpit full journey: self-teaching loop, live ES chat, approval and report", async ({
  page,
  request,
}) => {
  test.setTimeout(300_000);
  ensureApprovalPassword();

  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const badResponses: string[] = [];
  let expectedNoRun404 = 0;
  page.on("console", (message) => {
    if (message.type() === "error") consoleErrors.push(message.text());
  });
  page.on("pageerror", (error) => pageErrors.push(String(error)));
  page.on("response", (response) => {
    const status = response.status();
    const url = response.url();
    // The demo case has no saved pipeline run; the cockpit polls its status
    // file and the API correctly answers 404 (no run yet) on first load.
    const expectedNoRun =
      status === 404 && url.includes("/portal/api/pipeline/status");
    if (expectedNoRun) expectedNoRun404 += 1;
    if (status >= 400 && !expectedNoRun) {
      badResponses.push(`${status} ${url}`);
    }
  });

  // --- Case selection: seed the demo from the dashboard and enter it --------
  await page.goto(`${APP}/`);
  await expect(page.getByRole("heading", { name: "Case Dashboard" })).toBeVisible();
  await page.getByRole("button", { name: /Seed Demo Investigation/i }).click();
  await expect(page.getByText(/Seeded CASE-DEMO-001/)).toBeVisible({ timeout: 30_000 });
  await page.locator("tr", { hasText: CASE_ID }).first().click();
  await expect(page.getByText(/Preview:/)).toBeVisible();
  await page.getByRole("button", { name: /Enter Investigation/i }).click();
  await expect(page).toHaveURL(new RegExp(`/case/${CASE_ID}/briefing$`));
  await expect(page.getByRole("heading", { name: "Case Briefing" })).toBeVisible({
    timeout: 120_000,
  });

  // In live ES mode, index the demo case before opening the evidence gate.
  await indexDemoCase(request);

  // --- Evidence & lane-gate banner ----------------------------------------
  await page.getByRole("link", { name: "Evidence" }).first().click();
  await expect(page.getByRole("heading", { name: "Evidence Registry" })).toBeVisible();
  await expect(page.getByTestId("lane-gate-banner")).toContainText(/Evidence gate: clear/i);
  await expect(page.getByText("4 registered items")).toBeVisible();

  // --- Briefing scoped pivot ----------------------------------------------
  await page.getByRole("link", { name: /Briefing/ }).first().click();
  await expect(page.getByRole("heading", { name: "Case Briefing" })).toBeVisible({
    timeout: 120_000,
  });
  await expect(page.getByRole("link", { name: /Open Explore/i })).toHaveAttribute(
    "href",
    new RegExp(`/case/${CASE_ID}/explore$`),
  );
  const inventoryRow = page.locator("tr.vt-clickable-row").first();
  await expect(inventoryRow).toBeVisible();
  const family = (await inventoryRow.locator("td").first().innerText()).trim() || "evtx";
  await inventoryRow.click();
  await expect(page).toHaveURL(
    new RegExp(`/case/${CASE_ID}/explore\\?family=${encodeURIComponent(family)}`),
  );
  await expect(page.getByRole("heading", { name: "Explore" })).toBeVisible();

  // --- Explore search + Hit Drawer: Ask AI and View +/-60s pivots ----------
  await openHitDrawer(page);
  await expect(page.getByRole("button", { name: "Ask AI about this hit" })).toBeEnabled();
  await page.getByRole("button", { name: "Ask AI about this hit" }).click();
  await expect(page).toHaveURL(new RegExp(`/case/${CASE_ID}/steer(?:$|\\?)`));
  await expect(page.getByRole("heading", { name: "Steer Chat" })).toBeVisible();
  const steerInput = page.getByLabel("Ask about the evidence");
  await expect(steerInput).toHaveValue(/Investigate this evidence hit/);
  await expect(page).not.toHaveURL(/[?&]q=/);

  await page.goBack();
  await expect(page.getByRole("heading", { name: "Explore" })).toBeVisible();
  if (!(await page.locator("table tbody tr").first().isVisible().catch(() => false))) {
    await openHitDrawer(page);
  } else {
    await page.locator("table tbody tr").first().click();
    await expect(page.getByRole("dialog")).toBeVisible();
  }
  const viewTimeline = page.getByRole("button", { name: /View ±60s in Timeline/i });
  await expect(viewTimeline).toBeEnabled();
  await viewTimeline.click();
  await expect(page).toHaveURL(
    new RegExp(`/case/${CASE_ID}/timeline\\?focus_ts=[^&]+&family=${encodeURIComponent(family)}`),
  );
  await expect(page.getByRole("heading", { name: "Timeline" })).toBeVisible();
  await expect(page.getByTestId("timeline-brush")).toContainText(/Brushed .+ → .+/);

  // --- Timeline: build, auto-refresh of the events grid and CSV export ------
  if (liveEs) {
    // The ingest above marked the event store stale; one click rebuilds it.
    const staleBanner = page.getByTestId("timeline-stale-banner");
    await expect(staleBanner).toBeVisible();
    await staleBanner.getByRole("button", { name: "Rebuild now" }).click();
    await expect(page.getByTestId("timeline-build-status")).toContainText(
      /Timeline event store built/i,
    );
    await expect(page.getByTestId("timeline-stale-banner")).toHaveCount(0);

    await page.getByTestId("timeline-tab-events").click();
    await expect(page.getByTestId("timeline-events")).toBeVisible();
    await expect(page.getByTestId("timeline-count")).toContainText(/[1-9]\d* events/);

    // D374: building again while the events grid is mounted refetches it
    // without a manual reload.
    const eventsRefetch = page.waitForResponse(
      (response) =>
        response.request().method() === "GET" &&
        response.url().includes("/portal/api/timeline/events?") &&
        response.ok(),
    );
    await page.getByRole("button", { name: "Build event store" }).click();
    await eventsRefetch;
    await expect(page.getByTestId("timeline-build-status")).toBeVisible();
    await expect(page.getByTestId("timeline-count")).toContainText(/[1-9]\d* events/);

    await expect(page.getByTestId("timeline-export")).toHaveAttribute(
      "href",
      /\/portal\/api\/timeline\/events\/export\?/,
    );
    const downloadPromise = page.waitForEvent("download");
    await page.getByTestId("timeline-export").click();
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toBe("timeline-events.csv");
    // The brush bar (and its Ask-AI pivot) lives on the Lanes tab.
    await page.getByTestId("timeline-tab-lanes").click();
    await expect(page.getByTestId("timeline-brush")).toBeVisible();
  } else {
    // CSV default: the shared lanes/brush and Ask-AI pivot still work without ES.
    await expect(page.getByRole("button", { name: "Build event store" })).toBeVisible();
    await expect(page.getByRole("button", { name: /Search in Explore/i })).toBeVisible();
  }

  await page.getByTestId("timeline-ask-ai").click();
  await expect(page).toHaveURL(new RegExp(`/case/${CASE_ID}/steer(?:$|\\?)`));
  await expect(page.getByLabel("Ask about the evidence")).toHaveValue(/Time range:/);
  await expect(page).not.toHaveURL(/[?&]q=/);

  // --- Steer Chat: ?q= prefill, Mode 2/3 exploratory badge, Stop turn ------
  // Mode is fixed once a case has findings, so the Mode 2 surface is a fresh
  // sibling case created in Mode 2 (the product's own route).
  const mode2Created = await request.post("/portal/api/case/create", {
    data: { name: `E2E Mode 2 ${Date.now()}`, mode: "2", activate: true },
  });
  expect(mode2Created.ok(), await mode2Created.text()).toBeTruthy();
  const mode2CaseId = (await mode2Created.json()).case_id as string;
  await page.goto(
    `${APP}/case/${mode2CaseId}/steer?q=${encodeURIComponent("What ran on WS01?")}`,
  );
  await expect(page.getByRole("heading", { name: "Steer Chat" })).toBeVisible();
  await expect(page.getByTestId("exploratory-badge")).toContainText(
    "Exploratory ES Q&A — read-only alongside Mode 2/3; does not alter Agent Run state",
  );
  const modeInput = page.getByLabel("Ask about the evidence");
  await expect(modeInput).toHaveValue("What ran on WS01?");
  await expect(page).not.toHaveURL(/[?&]q=/);

  let streamBody: Record<string, unknown> | null = null;
  let releaseStream: () => void = () => undefined;
  const streamGate = new Promise<void>((resolve) => {
    releaseStream = resolve;
  });
  let streamArrived: () => void = () => undefined;
  const streamRequested = new Promise<void>((resolve) => {
    streamArrived = resolve;
  });
  await page.route("**/portal/api/chat/stream", async (route) => {
    streamBody = route.request().postDataJSON() as Record<string, unknown>;
    streamArrived();
    await streamGate;
    await route.abort().catch(() => undefined);
  });

  await page.getByTestId("send").click();
  await streamRequested;
  expect(streamBody?.mode).toBe("mode1");
  expect(streamBody?.message).toBe("What ran on WS01?");
  const stopTurn = page.getByTestId("stop-turn");
  await expect(stopTurn).toBeVisible();
  await stopTurn.click();
  await expect(page.getByTestId("turn-cancelled")).toHaveText(
    "Turn cancelled by examiner",
  );
  await expect(page.getByTestId("send")).toBeEnabled();
  await expect(page.getByTestId("stop-turn")).toHaveCount(0);
  releaseStream();
  await page.unroute("**/portal/api/chat/stream");

  // Reactivate the demo investigation for the found/approved/report surfaces.
  const restored = await request.post("/portal/api/case/activate", {
    data: { case_id: CASE_ID },
  });
  expect(restored.ok()).toBeTruthy();

  // --- Findings drawer -----------------------------------------------------
  await page.goto(`${APP}/case/${CASE_ID}/findings`);
  await expect(page.getByRole("heading", { name: /Findings/ })).toBeVisible();
  const findingRow = page
    .getByTestId("grid-row")
    .filter({ hasText: "Encoded PowerShell" })
    .first();
  await expect(findingRow).toBeVisible();
  await findingRow.evaluate((node) => {
    node.dispatchEvent(new MouseEvent("click", { bubbles: true }));
  });
  const findingDrawer = page.getByRole("dialog");
  await expect(findingDrawer).toBeVisible();
  await expect(findingDrawer).toContainText("Encoded PowerShell");
  await page.keyboard.press("Escape");
  await expect(findingDrawer).toHaveCount(0);

  // --- Approval Desk: real HMAC challenge-response approval ----------------
  await page.getByRole("link", { name: "Approve" }).first().click();
  await expect(page.getByRole("heading", { name: /Approval Desk/ })).toBeVisible();
  await expect(page.getByText(/DRAFT Findings \(\d+\)/)).toBeVisible();
  const overrideReason = page.locator("#approve-override-reason");
  if ((await overrideReason.count()) > 0 && (await overrideReason.isVisible())) {
    await overrideReason.fill(
      "E2E override: examiner confirmed the cited evidence rows directly.",
    );
  }
  await page.locator("#approve-password").fill(APPROVAL_PASSWORD);
  await page.getByRole("button", { name: /^Approve \d+ Finding/ }).click();
  await expect(page.getByText(/Successfully approved \d+ finding/)).toBeVisible({
    timeout: 60_000,
  });

  // --- Report view ---------------------------------------------------------
  await page.getByRole("link", { name: "Report" }).first().click();
  await expect(page.getByRole("heading", { name: "Official Case Report" })).toBeVisible();
  await expect(page.getByTestId("report-provenance")).toBeVisible();
  await expect(page.getByTestId("report-document")).toBeVisible();
  await expect(page.getByTestId("report-coverage")).toContainText(
    /Approved findings included: \d+ \/ \d+/,
  );

  expect(pageErrors, "uncaught page errors").toEqual([]);
  expect(badResponses, "unexpected HTTP >= 400 responses").toEqual([]);
  // The browser emits one generic console.error per failed resource fetch
  // (no URL). Only the known no-run pipeline poll is tolerated; any other
  // >= 400 response is already in badResponses and fails above.
  const expected404Console =
    "Failed to load resource: the server responded with a status of 404 (Not Found)";
  const console404s = consoleErrors.filter((text) => text === expected404Console).length;
  const unexpectedConsoleErrors = consoleErrors.filter((text) => text !== expected404Console);
  expect(expectedNoRun404, "expected no-run pipeline 404s").toBe(console404s);
  expect(unexpectedConsoleErrors, "console.error messages").toEqual([]);
});
