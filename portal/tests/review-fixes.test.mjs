import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const out = join(mkdtempSync(join(tmpdir(), "portal-rf-")), "portal.html");
execFileSync("python3", [join(root, "portal", "build.py"), "-o", out]);

let browser;
before(async () => { browser = await chromium.launch(); });
after(async () => { await browser.close(); });

const PROFILE = { bank_name: "Real Bank", bank_type: "scb", clouds: ["aws"], flags: ["payment_data", "personal_data"], activities: [] };

/* fake db: docs = {"profile/current": {...}, "scans/x": {...}}; delays per path prefix in ms */
function fakeDb() {
  return ({ docs, delays = {} }) => {
    const writes = [];
    window.__writes = writes;
    const snap = (id, data) => ({ exists: data !== undefined && data !== null, id, data: () => data, metadata: {} });
    const doc = (path) => ({
      set: async (d) => { writes.push([path, d]); },
      update: async () => {}, delete: async () => { writes.push([path, null]); },
      get: async () => snap(path.split("/")[1], docs[path]),
      onSnapshot: (next) => { setTimeout(() => next(snap(path.split("/")[1], docs[path])), delays[path] || 0); return () => {}; },
    });
    const collection = (col) => ({
      doc: (id) => doc(col + "/" + id),
      onSnapshot: (next) => {
        const ds = Object.entries(docs).filter(([k]) => k.startsWith(col + "/")).map(([k, v]) => snap(k.split("/")[1], v));
        setTimeout(() => next({ docs: ds, size: ds.length, empty: !ds.length, docChanges: () => [] }), delays[col] || 0);
        return () => {};
      },
    });
    const user = { id: async () => "u1", can: async () => true, profiles: async () => ({}) };
    window.claude = { use: async (n) => (n === "db" ? { doc, collection } : n === "user" ? user : null) };
  };
}

async function open(docs, delays) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  const errors = [], dialogs = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("dialog", (d) => { dialogs.push(d.message()); d.dismiss(); });
  await page.addInitScript(fakeDb(), { docs, delays });
  await page.goto("file://" + out);
  await page.waitForTimeout(400);
  return { page, ctx, errors, dialogs };
}

test("hostile failCount in a scan doc is never markup", async () => {
  const docs = { "profile/current": PROFILE, "scans/s1": { imported_at: "2026-11-28T10:00:00Z", byControl: { "CTL-NET-001": { result: "fail", failCount: '<img src=x onerror="alert(1)">', latest: "2026-11-28T10:00:00Z" } } } };
  const { page, ctx, dialogs, errors } = await open(docs);
  await page.waitForTimeout(300);
  assert.deepEqual(dialogs, []);
  assert.equal(await page.$$eval("#d-gaps img", (e) => e.length), 0);
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("malformed db docs are skipped, page keeps working", async () => {
  const docs = { "profile/current": PROFILE,
    "scans/bad": { byControl: { "CTL-NET-001": { result: "fail", failCount: 1 } } },
    "scans/good": { imported_at: "2026-11-28T10:00:00Z", byControl: { "CTL-NET-002": { result: "pass", failCount: 0, latest: "2026-11-28T10:00:00Z" } } },
    "evidence/CTL-AUD-001": { items: [{ name: "x" }, { name: "IS audit", doc_date: "2026-10-01", attested_by: "A", attested_on: "2026-11-01", sha256: "a".repeat(64) }] },
    "self/CTL-GOV-001": { answer: 42 } };
  const { page, ctx, errors } = await open(docs);
  assert.deepEqual(errors, []);
  assert.ok(["High risk", "Medium risk", "Low risk", "No open gaps"].includes(await page.textContent("#d-posture")));
  await page.evaluate(() => (location.hash = "evidence"));
  await page.fill("#e-q", "CTL-AUD-001");
  await page.waitForTimeout(100);
  assert.ok((await page.textContent("#card-CTL-AUD-001")).includes("Attested"));
  assert.deepEqual(errors, []);
  await ctx.close();
});

test("no first-run view or writes until the saved profile has loaded", async () => {
  const { page, ctx } = await open({ "profile/current": PROFILE }, { "profile/current": 1500 });
  assert.equal(await page.isVisible("#v-welcome"), false);
  assert.equal(await page.isVisible("#trysample"), false);
  assert.ok(await page.isVisible("#v-loading"));
  await page.waitForTimeout(1500);
  assert.equal(await page.textContent("#d-bank"), "Real Bank");
  assert.deepEqual(await page.evaluate(() => window.__writes), []);
  await ctx.close();
});

test("sample results are ignored once a real scan exists", async () => {
  const docs = { "profile/current": PROFILE,
    "scans/a": { sample: true, imported_at: "2026-11-27T10:00:00Z", byControl: { "CTL-IAM-002": { result: "pass", failCount: 0, latest: "2026-11-27T10:00:00Z" }, "CTL-NET-001": { result: "pass", failCount: 0, latest: "2026-11-27T10:00:00Z" } } },
    "scans/b": { imported_at: "2026-11-28T10:00:00Z", byControl: { "CTL-NET-001": { result: "fail", failCount: 1, latest: "2026-11-28T10:00:00Z" } } } };
  const { page, ctx } = await open(docs);
  await page.evaluate(() => (location.hash = "evidence"));
  await page.fill("#e-q", "CTL-IAM-002");
  await page.waitForTimeout(100);
  const card = await page.textContent("#card-CTL-IAM-002");
  assert.ok(card.includes("Not assessed") && card.includes("High risk"), card);
  await ctx.close();
});

test("an older file imported later does not override newer results", async () => {
  const docs = { "profile/current": PROFILE,
    "scans/new": { imported_at: "2026-11-27T10:00:00Z", byControl: { "CTL-NET-001": { result: "pass", failCount: 0, latest: "2026-11-27T09:00:00Z" } } },
    "scans/old": { imported_at: "2026-11-28T10:00:00Z", byControl: { "CTL-NET-001": { result: "fail", failCount: 2, latest: "2026-10-01T09:00:00Z" } } } };
  const { page, ctx } = await open(docs);
  await page.evaluate(() => (location.hash = "evidence"));
  await page.fill("#e-q", "CTL-NET-001");
  await page.waitForTimeout(100);
  const card = await page.textContent("#card-CTL-NET-001");
  assert.ok(card.includes("Pass") && card.includes("No gap"), card);
  await ctx.close();
});

test("a scan can be removed by someone with edit access", async () => {
  const docs = { "profile/current": PROFILE, "scans/s1": { sample: true, imported_at: "2026-11-28T10:00:00Z", file_sha256: "b".repeat(64), byControl: { "CTL-NET-001": { result: "pass", failCount: 0, latest: "2026-11-28T10:00:00Z" } } } };
  const { page, ctx } = await open(docs);
  await page.evaluate(() => (location.hash = "import"));
  await page.waitForTimeout(100);
  await page.click('[data-delscan="s1"]');
  await page.click('[data-delscan-confirm="s1"]');
  await page.waitForTimeout(100);
  assert.deepEqual(await page.evaluate(() => window.__writes), [["scans/s1", null]]);
  await ctx.close();
});
