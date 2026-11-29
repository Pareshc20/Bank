import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { createHash } from "node:crypto";

const require = createRequire(import.meta.url);
const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const P = require(join(root, "portal", "logic.js"));
const committed = join(root, "portal", "samples", "synthetic");
const asOf = JSON.parse(readFileSync(join(committed, "expected.json"), "utf8")).as_of;
const fresh = mkdtempSync(join(tmpdir(), "samples-"));
execFileSync("node", [join(root, "portal", "samples", "generate.mjs"), "--as-of", asOf, "--out", fresh]);

test("committed samples match the generator", () => {
  for (const f of ["expected.json", "evidence/evidence-register.csv", "scans/01-baseline-high-risk.jsonl", "profiles.json"]) {
    assert.equal(readFileSync(join(committed, f), "utf8"), readFileSync(join(fresh, f), "utf8"), f);
  }
});

test("good scan files parse cleanly and contain no raw identifiers", () => {
  for (const f of readdirSync(join(committed, "scans")).filter((n) => !n.startsWith("bad-"))) {
    const r = P.parseScan(readFileSync(join(committed, "scans", f), "utf8"));
    assert.deepEqual(r.errors, [], f);
    assert.ok(r.records.length > 0, f);
  }
});

test("bad scan files are rejected with the documented messages", () => {
  const a = P.parseScan(readFileSync(join(committed, "scans", "bad-01-unredacted.jsonl"), "utf8"));
  assert.deepEqual(a.errors, [P.REDACTION_MESSAGE]);
  const b = P.parseScan(readFileSync(join(committed, "scans", "bad-02-malformed-lines.jsonl"), "utf8"));
  assert.deepEqual(b.errors, ["line 3: not valid JSON", "line 4: missing control_id"]);
});

test("register fingerprints match the evidence files", () => {
  const rows = readFileSync(join(committed, "evidence", "evidence-register.csv"), "utf8").trim().split("\n").slice(1);
  for (const line of rows) {
    const [, file, , , , , sha] = line.match(/(?:"[^"]*"|[^,])+/g);
    assert.equal(createHash("sha256").update(readFileSync(join(committed, file))).digest("hex"), sha, file);
  }
});

test("the real page shows the documented numbers for steps 2 and 4", async () => {
  const { chromium } = require("playwright");
  const page_ = join(fresh, "portal.html");
  execFileSync("python3", [join(root, "portal", "build.py"), "-o", page_]);
  const exp = JSON.parse(readFileSync(join(committed, "expected.json"), "utf8")).steps;
  const browser = await chromium.launch();
  const page = await browser.newPage();
  await page.addInitScript((d) => { const R = Date; globalThis.Date = class extends R { constructor(...a) { super(...(a.length ? a : [d])); } static now() { return new R(d).getTime(); } }; }, asOf + "T06:00:00Z");
  await page.goto("file://" + page_);
  await page.click('a.btn[href="#setup"]');
  await page.fill("#s-name", "Synthetic Commercial Bank Ltd");
  await page.check('input[name="flags"][value="payment_data"]');
  await page.check('input[name="flags"][value="personal_data"]');
  await page.click("#s-save");
  const importFile = async (f) => {
    await page.evaluate(() => (location.hash = "import"));
    await page.setInputFiles("#scanfile", join(committed, "scans", f));
    await page.waitForSelector("#savescan:not([hidden])");
    await page.click("#savescan");
    await page.waitForTimeout(150);
  };
  const read = async () => ({ posture: await page.textContent("#d-posture"), counts: (await page.$$eval(".bk .n", (e) => e.map((x) => +x.textContent))) });
  await importFile("01-baseline-high-risk.jsonl");
  let d = await read();
  assert.equal(d.posture, exp[1].posture); assert.deepEqual(d.counts, [exp[1].high, exp[1].medium, exp[1].low]);
  await importFile("02-remediation-in-progress.jsonl");
  await importFile("03-fully-remediated.jsonl");
  d = await read();
  assert.equal(d.posture, exp[3].posture); assert.deepEqual(d.counts, [exp[3].high, exp[3].medium, exp[3].low]);
  await browser.close();
});
