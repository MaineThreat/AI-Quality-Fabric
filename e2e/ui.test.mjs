// Browser-level QA of the human-oversight console and the executive dashboard.
// Requires the API on BASE_URL (default http://localhost:8000):  cd e2e && npm test
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { chromium } from "playwright";

const BASE = process.env.BASE_URL ?? "http://localhost:8000";
let browser;
before(async () => { browser = await chromium.launch(); });
after(async () => { await browser?.close(); });

async function api(path, key, body) {
  const r = await fetch(BASE + path, { method: body ? "POST" : "GET", headers: { "Content-Type": "application/json", "X-API-Key": key }, body: body && JSON.stringify(body) });
  return { status: r.status, json: await r.json() };
}

const HIGH = { entity_id: "E2E-HIGH", age: 91, length_of_stay: 25, prior_admissions_12m: 7, comorbidity_index: 11, medication_count: 24, followup_scheduled: 0, discharge_disposition: "skilled_nursing" };

test("reviewer approves a high-risk prediction with a rationale", async () => {
  const pred = await api("/v1/healthcare/predict", "demo-analyst", { records: [{ ...HIGH, entity_id: "E2E-" + Date.now() }] });
  assert.equal(pred.status, 200);
  const rid = pred.json.results[0].approval_request_id;
  assert.ok(rid, "high-risk healthcare score must open an approval request");

  const page = await browser.newPage();
  await page.goto(BASE + "/review");
  await page.getByRole("button", { name: "Load pending" }).click();
  const card = page.locator(`[data-request="${rid}"]`);
  await card.waitFor();

  // control: empty rationale is refused by the API and surfaced to the user
  await card.getByRole("button", { name: "Approve" }).click();
  await page.getByTestId("message").waitFor();
  assert.match(await page.getByTestId("message").innerText(), /at least 10 characters|rationale/i);

  await card.getByRole("textbox").fill("Confirmed: high medication burden and no follow-up booked.");
  await card.getByRole("button", { name: "Approve" }).click();
  await page.getByText(`${rid} approved by dr.ortiz`).waitFor();
  assert.equal(await page.locator(`[data-request="${rid}"]`).count(), 0);

  const audit = await api("/v1/audit/verify", "demo-auditor");
  assert.equal(audit.json.valid, true);
  await page.close();
});

test("a role without approval rights is blocked in the UI", async () => {
  const pred = await api("/v1/healthcare/predict", "demo-analyst", { records: [{ ...HIGH, entity_id: "E2E-SOD-" + Date.now() }] });
  const rid = pred.json.results[0].approval_request_id;
  const page = await browser.newPage();
  await page.goto(BASE + "/review");
  await page.getByLabel("API key").fill("demo-auditor");
  await page.getByRole("button", { name: "Load pending" }).click();
  const card = page.locator(`[data-request="${rid}"]`);
  await card.waitFor();
  await card.getByRole("textbox").fill("Auditors must not be able to decide.");
  await card.getByRole("button", { name: "Reject" }).click();
  await page.getByTestId("message").waitFor();
  assert.match(await page.getByTestId("message").innerText(), /not permitted to 'approve'/);
  assert.equal((await api(`/v1/approvals?scenario=healthcare`, "demo-reviewer")).json.some((a) => a.request_id === rid), true,
    "request must still be pending after the denied attempt");
  await page.close();
});

test("executive dashboard renders KPIs, charts and risks without errors", async () => {
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.goto(BASE + "/dashboard");
  for (const k of ["healthcare", "finance", "manufacturing"]) await page.locator(`[data-scenario="${k}"]`).waitFor();
  assert.equal(await page.locator("#tiles .tile").count(), 5);
  assert.ok(await page.locator("#ch-auc svg path").count() >= 3, "AUC chart has a line per scenario");
  assert.ok(await page.locator("#risks .risk").count() >= 3, "risk register populated");
  assert.match(await page.locator("#meta").innerText(), /verified/);
  await page.locator("#ch-auc svg").hover();
  await page.waitForFunction(() => getComputedStyle(document.querySelector("#ch-auc .tip")).opacity === "1");
  assert.match(await page.locator("#ch-auc .tip").innerText(), /Week of/);
  assert.equal(await page.locator("#res-tiles .tile").count(), 5);
  assert.ok(await page.locator("#ch-gantt svg rect").count() > 20, "roadmap gantt has stage bars");
  assert.ok(await page.locator("#pathways .pathway").count() >= 5, "decision pathways listed");
  assert.match(await page.locator("#horizon").innerText(), /0-30 days/);
  assert.deepEqual(errors, []);
  await page.close();
});

test("risk owner records a pathway decision; the issue advances to its next stage", async () => {
  // Any active issue whose current stage a risk owner may decide (closure sign-offs need other authority).
  const issue = (await api("/v1/issues?status=active", "demo-analyst")).json
    .find((i) => i.current_stage.owner !== "@authority");
  assert.ok(issue, "an issue awaiting a risk-owner decision exists");
  const rec = (issue.determination.recommendations[issue.current_stage.key] || {}).option;

  const page = await browser.newPage();
  await page.goto(BASE + "/review");
  await page.getByLabel("API key").fill("demo-risk-owner");
  await page.getByRole("button", { name: "Load open issues" }).click();
  const card = page.locator(`[data-issue="${issue.issue_id}"]`);
  await card.waitFor();
  assert.equal(await card.locator(".rec").count(), rec ? 1 : 0, "the recommended option is marked when there is one");
  if (!rec) await card.getByRole("radio").first().check();
  await card.getByRole("textbox").fill("Decision agreed with the accountable owner.");
  await card.getByRole("button", { name: "Record decision" }).click();
  await page.getByText(`${issue.issue_id}: recorded`).waitFor();
  const after = (await api(`/v1/issues/${issue.issue_id}`, "demo-auditor")).json;
  assert.equal(after.decisions.length, issue.decisions.length + 1);
  assert.equal(after.decisions.at(-1).actor, "sqe.novak");
  if (rec) assert.equal(after.decisions.at(-1).followed_recommendation, 1);
  await page.close();
});
