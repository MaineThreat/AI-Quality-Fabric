// Reproducible release screenshots, taken from the RUNNING application (never mock-ups).
//   node capture.mjs ui  <out_dir>                 dashboard, review console, T=0 released/refused, verification
//   node capture.mjs cli <out_dir> <evidence_dir>  renders the recorded output of real `aiqf backup` commands
//   node capture.mjs manifest <out_dir>            MANIFEST.json: commit, version, source and sha256 per image
// Env: BASE_URL, AIQF_E2E_KEYS (plaintext keys from `aiqf init-secrets`), SOURCE_COMMIT, APP_VERSION.
import { chromium } from "playwright";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync, readdirSync, existsSync } from "node:fs";

const [, , mode, out, evidence] = process.argv;
const BASE = process.env.BASE_URL ?? "http://localhost:8000";
const KEYS = JSON.parse(readFileSync(process.env.AIQF_E2E_KEYS ?? new URL("../secrets/api_keys.local.json", import.meta.url), "utf8"));
const key = (role) => KEYS[role].key;
const log = existsSync(`${out}/.sources.json`) ? JSON.parse(readFileSync(`${out}/.sources.json`, "utf8")) : {};
mkdirSync(out, { recursive: true });

async function api(path, role, body, headers = {}) {
  const r = await fetch(BASE + path, { method: body ? "POST" : "GET", headers: { "Content-Type": "application/json", "X-API-Key": key(role), ...headers }, body: body && JSON.stringify(body) });
  return { status: r.status, json: await r.json() };
}
const HIGH = { entity_id: "REL01-HIGH", age: 91, length_of_stay: 25, prior_admissions_12m: 7, comorbidity_index: 11, medication_count: 24, followup_scheduled: 0, discharge_disposition: "skilled_nursing" };

const browser = await chromium.launch();
const shot = async (page, name, what, source, opts = {}) => {
  await page.screenshot({ path: `${out}/${name}`, ...opts });
  log[name] = { what, source };
  console.log(`captured ${name}`);
};

if (mode === "ui") {
  // Real decisions to look at: one released, one refused by replay protection, one inadmissible.
  const idem = { "Idempotency-Key": `release-0.1-${Date.now()}` };
  const ok = await api("/v1/healthcare/predict", "analyst", { records: [HIGH] }, idem);
  const refused = await api("/v1/healthcare/predict", "analyst", { records: [{ ...HIGH, age: 40 }] }, idem);
  if (ok.status !== 200 || refused.status !== 409) throw new Error(`seed failed: ${ok.status} / ${refused.status}`);
  writeFileSync(`${out}/.seed.json`, JSON.stringify({ released: ok.json.receipt_id, refused: refused.json.receipt_id }));
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 }, deviceScaleFactor: 2 });
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));

  await page.goto(BASE + "/dashboard");
  await page.getByLabel("API key").fill(key("executive"));
  await page.getByRole("button", { name: "Open dashboard" }).click();
  for (const k of ["healthcare", "finance", "manufacturing"]) await page.locator(`[data-scenario="${k}"]`).waitFor();
  await page.waitForTimeout(300);
  await shot(page, "01-executive-dashboard.png", "Executive dashboard (KPIs fetched with an executive credential)", `${BASE}/dashboard`, { fullPage: true });

  await page.goto(BASE + "/review");
  await page.getByLabel("API key").fill(key("reviewer"));
  await page.getByLabel("Scenario").selectOption("healthcare");
  await page.getByRole("button", { name: "Load pending" }).click();
  await page.locator(`[data-request="${ok.json.results[0].approval_request_id}"]`).waitFor();
  await page.getByRole("button", { name: "Load open issues" }).click();
  await page.locator("[data-issue]").first().waitFor();
  await page.evaluate(() => window.scrollTo(0, 0));
  await shot(page, "02-governance-review-console.png", "Human review console: pending high-risk decision and pathway decisions", `${BASE}/review`);

  await page.goto(BASE + "/verification");
  await page.getByLabel("API key").fill(key("auditor"));
  await page.getByRole("button", { name: "Load" }).click();
  const pick = async (id) => {
    await page.locator(`tr[data-id="${id}"]`).click();
    await page.getByRole("table", { name: "Replay" }).waitFor();
    await page.waitForTimeout(200);
  };
  await pick(ok.json.receipt_id);
  await shot(page, "03-t0-authorization-released.png", `T=0 authorization released: every gate and fence check passed (receipt ${ok.json.receipt_id})`, `${BASE}/verification`, { fullPage: true });
  await pick(refused.json.receipt_id);
  await shot(page, "04-t0-refused-execution.png", `Refused execution: idempotency key reused with a different input (receipt ${refused.json.receipt_id})`, `${BASE}/verification`, { fullPage: true });
  await page.getByRole("button", { name: "Verify receipt chain" }).click();
  await page.getByTestId("chain").waitFor();
  await pick(ok.json.receipt_id);
  await shot(page, "05-signed-receipt-verification.png", "Receipt chain verified end to end + independent replay of the released decision", `${BASE}/verification`, { fullPage: true });
  if (errors.length) throw new Error("page errors: " + errors.join("; "));
}

if (mode === "cli") {
  // Terminal renderings of the RECORDED output of real commands (the files are written by the driver script).
  const page = await browser.newPage({ viewport: { width: 1100, height: 400 }, deviceScaleFactor: 2 });
  for (const [name, file, what] of [
    ["06-backup-create-and-verify.png", "backup.txt", "Signed backup created and verified against the independent trust anchor"],
    ["07-backup-restore-inv1.png", "restore.txt", "Restore from an OLDER backup: revocation made after the backup is carried forward (INV-1); restore receipted"],
  ]) {
    const text = readFileSync(`${evidence}/${file}`, "utf8");
    const esc = (s) => s.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
    await page.setContent(`<html><body style="margin:0;background:#0f172a"><div style="padding:18px 22px;font:13px/1.5 ui-monospace,Menlo,Consolas,monospace;color:#e2e8f0;white-space:pre-wrap">${
      esc(text).replace(/^(\$ .*)$/gm, '<span style="color:#7dd3fc">$1</span>').replace(/("valid": true|"inv1_monotonic_security_state": true|"ok": true)/g, '<span style="color:#86efac">$1</span>')}</div></body></html>`);
    await shot(page, name, what, `recorded output of: ${text.split("\n").filter((l) => l.startsWith("$ ")).join(" ; ")}`, { fullPage: true });
  }
  const v = await browser.newPage({ viewport: { width: 1280, height: 900 }, deviceScaleFactor: 2 });
  await v.goto(BASE + "/verification");
  await v.getByLabel("API key").fill(key("auditor"));
  await v.getByRole("button", { name: "Load" }).click();
  await v.getByRole("button", { name: "Verify receipt chain" }).click();
  await v.getByTestId("chain").waitFor();
  const restoreRow = v.locator("tr[data-id]", { hasText: "system.restore" }).first();
  await restoreRow.click();
  await v.getByRole("table", { name: "Gate checks" }).waitFor();
  await shot(v, "08-after-restore-verification.png", "After restore: chain verifies, the restore itself is a signed receipt, INV-1 check passed", `${BASE}/verification`, { fullPage: true });
}

if (mode === "manifest") {
  const images = readdirSync(out).filter((f) => f.endsWith(".png")).sort().map((f) => ({
    file: f, sha256: createHash("sha256").update(readFileSync(`${out}/${f}`)).digest("hex"), ...(log[f] || {}) }));
  writeFileSync(`${out}/MANIFEST.json`, JSON.stringify({
    release: "0.1.0", app_version: process.env.APP_VERSION, source_commit: process.env.SOURCE_COMMIT,
    captured_at: new Date().toISOString(), base_url: BASE, browser: `chromium ${browser.version()}`,
    device_scale_factor: 2, data: "synthetic estate generated by `aiqf build` (no real data)", images }, null, 2) + "\n");
  console.log(`manifest: ${images.length} images`);
}
writeFileSync(`${out}/.sources.json`, JSON.stringify(log));
await browser.close();
