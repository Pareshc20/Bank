import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..");
const require = createRequire(import.meta.url);
const P = require(join(root, "portal", "logic.js"));

const out = join(mkdtempSync(join(tmpdir(), "portal-")), "p.html");
execFileSync("python3", [join(root, "portal", "build.py"), "-o", out]);
const html = readFileSync(out, "utf8");
const DATA = JSON.parse(html.match(/id="data">([\s\S]*?)<\/script>/)[1].replace(/<\\\//g, "</"));

const PROFILE = { bank_type: "scb", clouds: ["aws"], flags: ["payment_data", "personal_data"], activities: [] };
const ctl = (over = {}) => ({ id: "CTL-X-001", severity: "high", automation: "automatable", frequency: "daily", ...over });
const rec = (o) => ({ cloud: "aws", account: "acct-1", region: "ap-south-1", policy_id: "p1", resource_id: null, checked_at: "2026-11-28T00:00:00Z", ...o });

test("scope applies flags, activities and dates", () => {
  const s = P.scope(DATA, PROFILE, "2026-11-29");
  const ids = new Set([...s.current, ...s.upcoming].map((c) => c.id));
  assert.equal(ids.has("CTL-KMS-004"), false, "SEBI-only control hidden without activity");
  assert.equal(ids.has("CTL-AUD-003"), false, "critical_system control hidden");
  assert.ok(s.upcoming.some((c) => c.id === "CTL-PRIV-002"));
  assert.ok(s.current.some((c) => c.id === "CTL-CON-002"), "null-dated RBI clause keeps control current");
  assert.equal(s.current.length + s.upcoming.length, 50);
  const sebi = P.scope(DATA, { ...PROFILE, activities: ["sebi-qualified-re"] }, "2026-11-29");
  assert.ok(sebi.current.some((c) => c.id === "CTL-KMS-004"));
});

test("rescoping keeps evidence for hidden controls", () => {
  const evidence = { "CTL-DL-001": { items: [{ attested_on: "2026-11-01" }] } };
  const before = JSON.stringify(evidence);
  const s = P.scope(DATA, { ...PROFILE, flags: [] }, "2026-11-29");
  assert.ok(s.hidden.includes("CTL-DL-001"));
  assert.equal(JSON.stringify(evidence), before);
});

test("parse rejects unredacted file", () => {
  for (const bad of ['{"account":"123456789012"}', '{"resource_id":"arn:aws:s3:::b"}', '{"raw":"s3://bucket/x"}']) {
    const r = P.parseScan(bad);
    assert.deepEqual(r.errors, ["This file contains unredacted account IDs or resource names. Export it again with --redacted."]);
    assert.equal(r.records.length, 0);
  }
});

test("parse rejects bad lines with numbers", () => {
  const good = JSON.stringify(rec({ control_id: "CTL-NET-001", result: "pass", run_id: "20261128T000000Z" }));
  const r = P.parseScan([good, "", "{not json", JSON.stringify({ result: "pass", run_id: "r", checked_at: "t" })].join("\n"));
  assert.equal(r.records.length, 0);
  assert.deepEqual(r.errors, ["line 3: not valid JSON", "line 4: missing control_id"]);
  const ok = P.parseScan(good + "\n\n");
  assert.equal(ok.records.length, 1);
  assert.deepEqual(ok.errors, []);
});

test("aggregate ignores out-of-scope controls", () => {
  const r = P.aggregate([rec({ control_id: "CTL-A-001", result: "pass", run_id: "r1" }), rec({ control_id: "CTL-Z-009", result: "fail", run_id: "r1" })], new Set(["CTL-A-001"]));
  assert.deepEqual(Object.keys(r.byControl), ["CTL-A-001"]);
  assert.equal(r.ignored, 1);
});

test("latest run wins across scans", () => {
  const recs = [
    rec({ control_id: "CTL-A-001", result: "fail", run_id: "20261101T000000Z", resource_id: "res-1" }),
    rec({ control_id: "CTL-A-001", result: "pass", run_id: "20261120T000000Z" }),
    rec({ control_id: "CTL-B-001", result: "pass", run_id: "20261101T000000Z" }),
    rec({ control_id: "CTL-B-001", result: "fail", run_id: "20261120T000000Z", resource_id: "res-2" }),
    rec({ control_id: "CTL-B-001", result: "fail", run_id: "20261120T000000Z", resource_id: "res-3" }),
  ];
  const r = P.aggregate(recs, new Set(["CTL-A-001", "CTL-B-001"]));
  assert.equal(r.byControl["CTL-A-001"].result, "pass");
  assert.equal(r.byControl["CTL-B-001"].result, "fail");
  assert.equal(r.byControl["CTL-B-001"].failCount, 2);
});

test("error beats pass, fail beats error", () => {
  const ids = new Set(["CTL-A-001"]);
  const a = P.aggregate([rec({ control_id: "CTL-A-001", result: "pass", run_id: "r", policy_id: "p1" }), rec({ control_id: "CTL-A-001", result: "error", run_id: "r", policy_id: "p2" })], ids);
  assert.equal(a.byControl["CTL-A-001"].result, "error");
  const b = P.aggregate([rec({ control_id: "CTL-A-001", result: "error", run_id: "r", policy_id: "p1" }), rec({ control_id: "CTL-A-001", result: "fail", run_id: "r", policy_id: "p2", resource_id: "res-1" })], ids);
  assert.equal(b.byControl["CTL-A-001"].result, "fail");
  const c = P.aggregate([rec({ control_id: "CTL-A-001", result: "supporting", run_id: "r" })], ids);
  assert.equal(c.byControl["CTL-A-001"].result, "not_assessed"); // entry kept so an older scan cannot win
});


test("run-level latest wins per control, cloud and account", () => {
  const ids = new Set(["CTL-A-001"]);
  const run = (day, o) => rec({ control_id: "CTL-A-001", run_id: `202611${day}T010000Z`, checked_at: `2026-11-${day}T01:00:00Z`, ...o });
  const transient = P.aggregate([run("25", { result: "error", policy_id: null, region: null }), run("26", { result: "pass" }), run("27", { result: "pass" }), run("28", { result: "pass" })], ids);
  assert.equal(transient.byControl["CTL-A-001"].result, "pass");
  const vanished = P.aggregate([run("27", { result: "pass" }), run("28", { result: "not_assessed", policy_id: "p2" })], ids);
  assert.equal(vanished.byControl["CTL-A-001"].result, "not_assessed");
  assert.equal(P.status(ctl(), vanished.byControl["CTL-A-001"], [], new Date("2026-11-29T00:00:00Z")), "not_assessed");
  assert.equal(P.automatedStale(ctl(), { result: "not_assessed", latest: "2020-01-01T00:00:00Z" }, new Date("2026-11-29T00:00:00Z")), false);
  const perAccount = P.aggregate([run("28", { result: "pass" }), run("27", { result: "fail", account: "acct-2", resource_id: "res-1" })], ids);
  assert.equal(perAccount.byControl["CTL-A-001"].result, "fail");
  const manual = P.aggregate([run("20", { result: "fail", resource_id: "res-1" }), run("28", { result: "manual_attested", collector: "manual" })], ids);
  assert.equal(manual.byControl["CTL-A-001"].result, "fail");
});

test("automated results older than the frequency window are stale", () => {
  const now = new Date("2026-11-29T00:00:00Z");
  assert.equal(P.status(ctl(), { result: "pass", latest: "2026-11-27T23:00:00Z" }, [], now), "pass");
  assert.equal(P.status(ctl(), { result: "pass", latest: "2026-11-26T23:00:00Z" }, [], now), "stale");
  assert.equal(P.status(ctl(), { result: "fail", latest: "2026-11-20T00:00:00Z" }, [], now), "stale");
  const part = ctl({ automation: "partial", frequency: "monthly" });
  assert.equal(P.status(part, { result: "pass", latest: "2026-10-01T00:00:00Z" }, [{ attested_on: "2026-11-20" }], now), "stale");
  const ev = ctl({ automation: "partial", frequency: "event" });
  assert.equal(P.status(ev, { result: "pass", latest: "2019-01-01T00:00:00Z" }, [{ attested_on: "2026-11-20" }], now), "pass");
});

test("suffixed run ids (YYYYMMDDTHHMMSSZ-<8 hex>) parse and keep time order", () => {
  const ids = new Set(["CTL-A-001"]);
  const text = [rec({ control_id: "CTL-A-001", result: "fail", run_id: "20261128T000000Z-ffffffff", resource_id: "res-1" }),
    rec({ control_id: "CTL-A-001", result: "pass", run_id: "20261128T000001Z-00000000" })].map((r) => JSON.stringify(r)).join("\n");
  const parsed = P.parseScan(text);
  assert.deepEqual(parsed.errors, []);
  assert.equal(P.aggregate(parsed.records, ids).byControl["CTL-A-001"].result, "pass");
  const mixed = P.aggregate([rec({ control_id: "CTL-A-001", result: "fail", run_id: "20261128T000000Z", resource_id: "res-1" }),
    rec({ control_id: "CTL-A-001", result: "pass", run_id: "20261128T000000Z-0a1b2c3d" })], ids);
  assert.equal(mixed.byControl["CTL-A-001"].result, "pass");
});

test("stale next action: re-run collection when the automated result aged out", () => {
  const now = new Date("2026-11-29T00:00:00Z");
  const auto = ctl();
  const part = ctl({ automation: "partial", frequency: "monthly" });
  const man = ctl({ automation: "manual", frequency: "annual" });
  const oldScan = { result: "pass", latest: "2026-11-01T00:00:00Z" };
  assert.equal(P.automatedStale(auto, oldScan, now), true);
  assert.equal(P.automatedStale(auto, { result: "pass", latest: "2026-11-28T00:00:00Z" }, now), false);
  const row = (c, scan, items) => ({ ...c, status: P.status(c, scan, items, now), staleAuto: P.automatedStale(c, scan, now) });
  const a = row(auto, oldScan, []);
  assert.equal(a.status, "stale"); assert.equal(P.nextAction(a), "Re-run collection");
  const p = row(part, { result: "pass", latest: "2026-10-01T00:00:00Z" }, [{ attested_on: "2026-11-20" }]);
  assert.equal(p.status, "stale"); assert.equal(P.nextAction(p), "Re-run collection");
  const m = row(man, undefined, [{ attested_on: "2020-01-01" }]);
  assert.equal(m.status, "stale"); assert.equal(P.nextAction(m), "Refresh attestation");
});

const NOW = new Date("2026-11-29T00:00:00Z");
test("partial needs scan pass and fresh attestation", () => {
  const c = ctl({ automation: "partial", frequency: "monthly" });
  const fresh = [{ attested_on: "2026-11-20" }];
  assert.equal(P.status(c, { result: "pass" }, fresh, NOW), "pass");
  assert.equal(P.status(c, { result: "pass" }, [], NOW), "incomplete");
  assert.equal(P.status(c, undefined, fresh, NOW), "incomplete");
  assert.equal(P.status(c, { result: "fail" }, fresh, NOW), "fail");
  assert.equal(P.status(c, undefined, [], NOW), "not_assessed");
  assert.equal(P.status(ctl(), undefined, [], NOW), "not_assessed");
  assert.equal(P.status(ctl(), { result: "error" }, [], NOW), "error");
});

test("attestation goes stale after window", () => {
  const m = ctl({ automation: "manual", frequency: "annual" });
  assert.equal(P.status(m, undefined, [{ attested_on: "2026-01-01" }], NOW), "attested");
  assert.equal(P.status(m, undefined, [{ attested_on: "2025-11-27" }], NOW), "stale");
  assert.equal(P.status(ctl({ automation: "manual", frequency: "monthly" }), undefined, [{ attested_on: "2026-10-29" }], NOW), "attested");
  assert.equal(P.status(ctl({ automation: "manual", frequency: "monthly" }), undefined, [{ attested_on: "2026-10-28" }], NOW), "stale");
  assert.equal(P.status(ctl({ automation: "manual", frequency: "event" }), undefined, [{ attested_on: "2019-01-01" }], NOW), "attested");
});

test("bucket rules table", () => {
  const H = ctl({ severity: "high" }), M = ctl({ severity: "medium" }), L = ctl({ severity: "low" });
  for (const s of ["fail", "error", "not_assessed", "stale"]) assert.equal(P.bucket(H, s), "high", `high/${s}`);
  assert.equal(P.bucket(H, "incomplete"), "medium");
  for (const s of ["fail", "error", "not_assessed", "stale", "incomplete"]) { assert.equal(P.bucket(M, s), "medium"); assert.equal(P.bucket(L, s), "low"); }
  for (const s of ["pass", "attested"]) { assert.equal(P.bucket(H, s), null); assert.equal(P.bucket(L, s), null); }
  assert.equal(P.bucket(H, "not_assessed", "not_in_place"), "high");
  assert.equal(P.bucket(H, "not_assessed", "partly"), "medium");
  assert.equal(P.bucket(H, "not_assessed", "in_place"), null);
  assert.equal(P.bucket(M, "not_assessed", "in_place"), null);
  assert.equal(P.bucket(H, "fail", "in_place"), "high", "self answer ignored once evidence exists");
});

test("posture picks worst bucket", () => {
  assert.equal(P.posture(["low", null, "medium"]), "Medium risk");
  assert.equal(P.posture(["low", "high"]), "High risk");
  assert.equal(P.posture(["low"]), "Low risk");
  assert.equal(P.posture([null, null]), "No open gaps");
  assert.equal(P.posture([]), "No open gaps");
});

test("rankGaps order", () => {
  const rows = [
    { id: "C", bucket: "medium", severity: "medium", status: "fail" },
    { id: "B", bucket: "high", severity: "high", status: "not_assessed" },
    { id: "A", bucket: "high", severity: "high", status: "fail" },
    { id: "D", bucket: "low", severity: "low", status: "error" },
    { id: "E", bucket: "medium", severity: "high", status: "incomplete" },
  ];
  assert.deepEqual(P.rankGaps(rows).map((r) => r.id), ["A", "B", "E", "C", "D"]);
});

test("gapCsv columns and next actions", () => {
  const csv = P.gapCsv([
    { id: "CTL-A-001", title: 'Say "hi", ok', area: "Data localisation", bucket: "high", severity: "high", status: "fail", self: null, failCount: 3, clauses: ["RBI-PSD-01"] },
    { id: "CTL-B-001", title: "B", area: "Audit", bucket: "high", severity: "high", status: "not_assessed", self: "not_in_place", failCount: 0, clauses: [] },
  ]);
  const lines = csv.trim().split("\n");
  assert.equal(lines[0], "Control,Requirement,Area,Bucket,Proposed severity,Status,Self-declared,Failing resources,Clauses,Next action");
  assert.ok(lines[1].includes('"Say ""hi"", ok"'));
  assert.ok(lines[1].endsWith(",Remediate failing resources"));
  assert.ok(lines[2].endsWith(",Provide evidence for self-declared answer"));
  assert.ok(lines[1].includes("High risk"));
});

test("sampleScan is redacted and deterministic", () => {
  const s = P.scope(DATA, PROFILE, "2026-11-29");
  const a = P.sampleScan(s.current, NOW), b = P.sampleScan(s.current, NOW);
  assert.equal(a, b);
  const parsed = P.parseScan(a);
  assert.deepEqual(parsed.errors, []);
  const ids = new Set(s.current.map((c) => c.id));
  const agg = P.aggregate(parsed.records, ids);
  const results = Object.values(agg.byControl).map((x) => x.result);
  assert.ok(results.includes("fail") && results.includes("pass") && results.includes("error"));
  assert.ok(Object.keys(agg.byControl).every((id) => s.current.find((c) => c.id === id).automation !== "manual"));
});

test("no compliance claims in strings", () => {
  const src = readFileSync(join(root, "portal", "logic.js"), "utf8").toLowerCase();
  assert.equal(src.includes("is compliant"), false);
  assert.equal(src.includes("ensures compliance"), false);
});

test("other bank types use the SCB baseline, marked provisional", () => {
  const scb = P.scope(DATA, PROFILE, "2026-11-29");
  assert.equal(scb.provisional, false);
  for (const bt of ["sfb", "pb", "ucb", "lab", "rrb"]) {
    const s = P.scope(DATA, { ...PROFILE, bank_type: bt }, "2026-11-29");
    assert.equal(s.provisional, true, bt);
    assert.equal(s.current.length + s.upcoming.length, scb.current.length + scb.upcoming.length, bt);
  }
});

test("scope does not depend on the clouds selected", () => {
  const a = P.scope(DATA, { ...PROFILE, clouds: ["aws"] }, "2026-11-29");
  const b = P.scope(DATA, { ...PROFILE, clouds: ["azure", "gcp", "oci"] }, "2026-11-29");
  assert.deepEqual(a.current.map((c) => c.id), b.current.map((c) => c.id));
});
