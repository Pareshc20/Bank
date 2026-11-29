import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const dir = mkdtempSync(join(tmpdir(), "portal-smoke-"));
const page_ = join(dir, "portal.html");
execFileSync("python3", [join(root, "portal", "build.py"), "-o", page_]);
const URL_ = "file://" + page_;

let browser;
before(async () => { browser = await chromium.launch(); });
after(async () => { await browser.close(); });

async function open(opts = {}) {
  const ctx = await browser.newContext({ viewport: opts.viewport || { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  if (opts.init) await page.addInitScript(opts.init);
  await page.goto(URL_);
  await page.waitForTimeout(300);
  return { page, ctx, errors };
}

async function setupProfile(page, name = "Test Bank") {
  await page.click('a.btn[href="#setup"]');
  await page.fill("#s-name", name);
  await page.check('input[name="flags"][value="payment_data"]');
  await page.check('input[name="flags"][value="personal_data"]');
  await page.click("#s-save");
  await page.waitForTimeout(200);
}

test("first run → setup → sample scan → dashboard", async () => {
  const { page, ctx, errors } = await open();
  assert.ok(await page.isVisible("#v-welcome"));
  await setupProfile(page);
  assert.equal(await page.evaluate(() => location.hash), "#dashboard");
  await page.goto(URL_ + "#import");
  await page.waitForTimeout(100);
  // in-memory state is lost on reload; re-run setup through the UI path instead
  if (await page.isVisible("#v-welcome")) { await setupProfile(page); await page.evaluate(() => (location.hash = "import")); await page.waitForTimeout(100); }
  await page.click("#loadsample");
  await page.waitForSelector("#savescan:not([hidden])");
  await page.click("#savescan");
  await page.waitForTimeout(200);
  const label = await page.textContent("#d-posture");
  assert.ok(["High risk", "Medium risk", "Low risk", "No open gaps"].includes(label));
  assert.equal(await page.isVisible("#d-sample"), true);
  const counts = (await page.$$eval(".bk .n", (e) => e.map((x) => +x.textContent))).reduce((a, b) => a + b, 0);
  await page.click('#navlinks a[data-nav="evidence"]');
  await page.waitForTimeout(100);
  const gapCards = await page.$$eval(".card .rtag:not(.none)", (e) => e.length);
  assert.equal(counts, gapCards);
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("evidence attestation turns a manual control attested", async () => {
  const { page, ctx, errors } = await open();
  await setupProfile(page);
  await page.evaluate(() => (location.hash = "evidence"));
  await page.fill("#e-q", "CTL-AUD-001");
  await page.waitForTimeout(100);
  await page.click('[data-open="CTL-AUD-001"]');
  const bytes = Buffer.from("IS audit report 2026 — test content");
  const f = join(dir, "is-audit.pdf"); writeFileSync(f, bytes);
  await page.setInputFiles('form[data-add="CTL-AUD-001"] input[type=file]', f);
  await page.fill('form[data-add="CTL-AUD-001"] [name=doc_date]', "2026-10-01");
  await page.fill('form[data-add="CTL-AUD-001"] [name=attested_by]', "Head of IS Audit");
  await page.click('form[data-add="CTL-AUD-001"] button[type=submit]');
  await page.waitForTimeout(300);
  const card = await page.textContent("#card-CTL-AUD-001");
  assert.ok(card.includes("Attested"), card);
  const expected = createHash("sha256").update(bytes).digest("hex");
  const fp = await page.getAttribute("#card-CTL-AUD-001 [data-copyfp]", "data-copyfp");
  assert.equal(fp, expected);
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("self-declared not in place on a high control creates a high gap labelled Self-declared", async () => {
  const { page, ctx } = await open();
  await setupProfile(page);
  await page.evaluate(() => (location.hash = "evidence"));
  await page.fill("#e-q", "CTL-GOV-001");
  await page.waitForTimeout(100);
  await page.click('[data-self="CTL-GOV-001"][data-ans="not_in_place"]');
  await page.waitForTimeout(200);
  const card = await page.textContent("#card-CTL-GOV-001");
  assert.ok(card.includes("High risk") && card.includes("Self-declared: Not in place"), card);
  await page.click('[data-self="CTL-GOV-001"][data-ans="in_place"]');
  await page.waitForTimeout(200);
  const card2 = await page.textContent("#card-CTL-GOV-001");
  assert.ok(card2.includes("No gap") && card2.includes("Self-declared: In place"));
  await ctx.close();
});

test("unredacted scan file rejected with the exact message", async () => {
  const { page, ctx } = await open();
  await setupProfile(page);
  await page.evaluate(() => (location.hash = "import"));
  const f = join(dir, "raw.jsonl");
  writeFileSync(f, JSON.stringify({ control_id: "CTL-NET-001", result: "fail", run_id: "r", checked_at: "t", account: "123456789012" }) + "\n");
  await page.setInputFiles("#scanfile", f);
  await page.waitForTimeout(200);
  assert.ok((await page.textContent("#i-result")).includes("This file contains unredacted account IDs or resource names. Export it again with --redacted."));
  assert.equal(await page.isVisible("#savescan"), false);
  await ctx.close();
});

test("read-only viewer", async () => {
  const init = () => {
    const snap = (data) => ({ exists: !!data, id: "current", data: () => data, metadata: {} });
    const profile = { bank_name: "Shared Bank", bank_type: "scb", clouds: ["aws"], flags: ["payment_data"], activities: [] };
    const reject = () => Promise.reject({ code: "invalid_argument", message: "denied" });
    const doc = (path) => ({ set: reject, update: reject, delete: reject, get: async () => snap(path === "profile/current" ? profile : null),
      onSnapshot: (next) => { setTimeout(() => next(snap(path === "profile/current" ? profile : null)), 0); return () => {}; } });
    const coll = () => ({ onSnapshot: (next) => { setTimeout(() => next({ docs: [], size: 0, empty: true, docChanges: () => [] }), 0); return () => {}; }, doc });
    const db = { doc, collection: coll };
    const user = { id: async () => "u-viewer", can: async () => false, profiles: async () => ({}) };
    window.claude = { use: async (n) => (n === "db" ? db : n === "user" ? user : null) };
  };
  const { page, ctx, errors } = await open({ init });
  await page.waitForTimeout(300);
  assert.equal(await page.textContent("#mode"), "View only");
  assert.equal(await page.textContent("#d-bank"), "Shared Bank");
  await page.evaluate(() => (location.hash = "evidence"));
  await page.waitForTimeout(100);
  assert.equal(await page.$$eval("[data-open]", (e) => e.filter((x) => x.offsetParent).length), 0);
  assert.equal(await page.$$eval("[data-self]", (e) => e.filter((x) => x.offsetParent).length), 0);
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("phone width has no horizontal scroll", async () => {
  const { page, ctx } = await open({ viewport: { width: 400, height: 800 } });
  await page.click("#trysample");
  await page.waitForTimeout(300);
  for (const h of ["dashboard", "evidence", "import", "controls", "clauses", "setup"]) {
    await page.evaluate((x) => (location.hash = x), h);
    await page.waitForTimeout(100);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 400, h);
  }
  await ctx.close();
});

test("no compliance claims in rendered text", async () => {
  const { page, ctx } = await open();
  await page.click("#trysample");
  await page.waitForTimeout(300);
  let text = "";
  for (const h of ["dashboard", "evidence", "import", "controls", "clauses", "not-applicable", "setup"]) {
    await page.evaluate((x) => (location.hash = x), h);
    await page.waitForTimeout(80);
    text += (await page.evaluate(() => document.body.innerText)).toLowerCase();
  }
  assert.equal(text.includes("is compliant"), false);
  assert.equal(text.includes("ensures compliance"), false);
  await ctx.close();
});

test("any bank type and cloud can be chosen; provisional baseline is explained", async () => {
  const { page, ctx, errors } = await open();
  await page.click('a.btn[href="#setup"]');
  await page.fill("#s-name", "Co-op Bank");
  assert.equal(await page.isDisabled('input[name="btype"][value="ucb"]'), false);
  for (const c of ["azure", "gcp", "oci"]) assert.equal(await page.isDisabled(`input[name="clouds"][value="${c}"]`), false);
  await page.check('input[name="btype"][value="ucb"]');
  await page.uncheck('input[name="clouds"][value="aws"]');
  await page.check('input[name="clouds"][value="azure"]');
  await page.check('input[name="clouds"][value="oci"]');
  await page.click("#s-save");
  await page.waitForTimeout(200);
  const notice = await page.textContent("#d-notes");
  assert.ok(notice.includes("Urban co-operative bank") && notice.includes("scheduled commercial bank baseline"), notice);
  assert.ok(notice.includes("Azure") && notice.includes("Oracle Cloud"), notice);
  assert.deepEqual(errors, []);
  await ctx.close();
});
