/* Regression: a newer export whose newest run only reports not_assessed must not fall back to an older export's pass. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const dir = mkdtempSync(join(tmpdir(), "portal-xscan-"));
const page_ = join(dir, "portal.html");
execFileSync("python3", [join(root, "portal", "build.py"), "-o", page_]);

const rec = (o) => JSON.stringify({ cloud: "aws", account: "acct-1a2b3c4d5e", region: "ap-south-1", policy_id: "p1",
  collector: "custodian/0.9.53", resource_id: null, raw_artefact_sha256: "a".repeat(64), ...o });
const day = (d, result, id = "CTL-NET-001") => rec({ control_id: id, result, run_id: `202611${d}T010000Z-0a1b2c3d`, checked_at: `2026-11-${d}T01:00:00Z` });

test("older export's pass does not survive a newer export whose newest run is not_assessed", async () => {
  const f1 = join(dir, "export-1.jsonl"), f2 = join(dir, "export-2.jsonl");
  writeFileSync(f1, day("28", "pass") + "\n");
  // full history: the earlier pass run, then a run where the check reports not_assessed; another control keeps the file importable
  writeFileSync(f2, [day("28", "pass"), day("29", "not_assessed"), day("29", "pass", "CTL-NET-002")].join("\n") + "\n");
  const { chromium } = require("playwright");
  const browser = await chromium.launch();
  const page = await browser.newPage();
  // Frozen day, but the clock advances 1 s per read so each saved scan gets its own id.
  await page.addInitScript((d) => { const R = Date; let t = new R(d).getTime(); globalThis.Date = class extends R { constructor(...a) { super(...(a.length ? a : [(t += 1000)])); } static now() { return (t += 1000); } }; }, "2026-11-29T06:00:00Z");
  await page.goto("file://" + page_);
  await page.click('a.btn[href="#setup"]');
  await page.fill("#s-name", "Synthetic Commercial Bank Ltd");
  await page.check('input[name="flags"][value="payment_data"]');
  await page.click("#s-save");
  for (const f of [f1, f2]) {
    await page.evaluate(() => (location.hash = "import"));
    await page.setInputFiles("#scanfile", f);
    await page.waitForSelector("#savescan:not([hidden])");
    await page.click("#savescan");
    await page.waitForTimeout(150);
  }
  await page.evaluate(() => (location.hash = "evidence"));
  await page.fill("#e-q", "CTL-NET-001");
  await page.waitForTimeout(150);
  const card = await page.textContent("#card-CTL-NET-001");
  await browser.close();
  assert.ok(card.includes("Not assessed") && !card.includes("No gap"), card);
});
