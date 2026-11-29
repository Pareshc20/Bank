#!/usr/bin/env node
/*
 * Synthetic test data for the Compliance Posture Portal.
 * Everything here is invented: no real bank, account, resource or document.
 * Usage: node portal/samples/generate.mjs [--as-of YYYY-MM-DD] [--out DIR]
 * Dates are relative to --as-of (default: today), so evidence stays "fresh" when regenerated.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..");
const P = createRequire(import.meta.url)(join(root, "portal", "logic.js"));
const arg = (k, d) => { const i = process.argv.indexOf(k); return i > 0 ? process.argv[i + 1] : d; };
const pad = (n) => String(n).padStart(2, "0");
const iso = (d) => `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
const today = new Date();
const AS_OF = arg("--as-of", `${today.getFullYear()}-${pad(today.getMonth() + 1)}-${pad(today.getDate())}`);
const OUT = arg("--out", join(here, "synthetic"));
const asOf = new Date(AS_OF + "T00:00:00Z");
const daysBefore = (n) => new Date(asOf.getTime() - n * 864e5);
const runId = (d) => iso(d).replace(/-/g, "") + "T020000Z"; // 02:00 UTC = 07:30 IST nightly run
const stamp = (d) => iso(d) + "T02:00:00Z";
const hex = (s, n = 10) => createHash("sha256").update(s).digest("hex").slice(0, n);

/* embedded module data, taken from the portal build so the samples always match the register */
const tmp = mkdtempSync(join(tmpdir(), "bccm-samples-"));
execFileSync("python3", [join(root, "portal", "build.py"), "-o", join(tmp, "p.html")]);
const html = readFileSync(join(tmp, "p.html"), "utf8");
rmSync(tmp, { recursive: true, force: true });
const DATA = JSON.parse(html.match(/id="data">([\s\S]*?)<\/script>/)[1].replace(/<\\\//g, "</"));

const PROFILES = {
  "scb-aws": { bank_name: "Synthetic Commercial Bank Ltd", bank_type: "scb", clouds: ["aws"], flags: ["payment_data", "personal_data"], activities: [] },
  "ucb-azure-oci": { bank_name: "Synthetic Co-operative Bank", bank_type: "ucb", clouds: ["azure", "oci"], flags: ["personal_data"], activities: [] },
  "scb-sebi-multicloud": { bank_name: "Synthetic Capital Bank Ltd", bank_type: "scb", clouds: ["aws", "gcp"], flags: ["payment_data", "personal_data", "critical_system"], activities: ["sebi-qualified-re"] },
};
const scope = (p) => P.scope(DATA, p, AS_OF);
const SCB = scope(PROFILES["scb-aws"]);
const automated = (s) => s.current.filter((c) => c.automation !== "manual").map((c) => c.id);

const ACCOUNTS = { aws: ["prod", "dr"], azure: ["prod-sub"], gcp: ["core-proj"], oci: ["fin-compartment"] };
const acct = (cloud, name) => "acct-" + hex(`${cloud}/${name}`);
const REGION = { aws: "ap-south-1", azure: "centralindia", gcp: "asia-south1", oci: "ap-mumbai-1" };

function scan({ ids, when, fails = {}, errors = [], clouds = ["aws"] }) {
  const lines = [];
  for (const cloud of clouds) for (const a of ACCOUNTS[cloud]) for (const id of ids) {
    const base = { control_id: id, cloud, account: acct(cloud, a), region: REGION[cloud], policy_id: id.toLowerCase() + "-check",
      run_id: runId(when), checked_at: stamp(when), collector: "custodian/0.9.53", raw_artefact_sha256: hex(`${id}/${cloud}/${a}/${iso(when)}`, 64), note: "Synthetic test data" };
    if (errors.includes(id) && a === ACCOUNTS[cloud][0]) { lines.push({ ...base, result: "error", resource_id: null, note: "Synthetic: AccessDenied in one region" }); continue; }
    const n = fails[id] || 0;
    if (n && a === ACCOUNTS[cloud][0]) for (let i = 0; i < n; i++) lines.push({ ...base, result: "fail", resource_id: "res-" + hex(`${id}/${cloud}/${i}/${iso(when)}`) });
    else lines.push({ ...base, result: "pass", resource_id: null });
  }
  return lines.map((l) => JSON.stringify(l)).join("\n") + "\n";
}

const auto = automated(SCB);
const FILES = {
  "scans/01-baseline-high-risk.jsonl": scan({ ids: auto, when: daysBefore(28),
    fails: { "CTL-DL-001": 3, "CTL-DL-003": 1, "CTL-NET-001": 4, "CTL-IAM-001": 6, "CTL-IAM-003": 1, "CTL-KMS-001": 5, "CTL-LOG-001": 1, "CTL-NET-002": 2, "CTL-IAM-005": 3 },
    errors: ["CTL-KMS-003", "CTL-VUL-002"] }),
  "scans/02-remediation-in-progress.jsonl": scan({ ids: auto, when: daysBefore(14),
    fails: { "CTL-NET-002": 1, "CTL-NET-003": 2, "CTL-KMS-003": 1, "CTL-IAM-005": 1 } }),
  "scans/03-fully-remediated.jsonl": scan({ ids: auto, when: daysBefore(1) }),
  "scans/04-old-file-import-last.jsonl": scan({ ids: auto, when: daysBefore(60),
    fails: Object.fromEntries(auto.map((id) => [id, 1])) }),
  "scans/05-multicloud-azure-oci.jsonl": scan({ ids: automated(scope(PROFILES["ucb-azure-oci"])), when: daysBefore(2), clouds: ["azure", "oci"],
    fails: { "CTL-NET-001": 2, "CTL-KMS-001": 1 } }),
  "scans/06-out-of-scope-records.jsonl": scan({ ids: ["CTL-NET-001", "CTL-KMS-004", "CTL-AUD-003"], when: daysBefore(1), fails: { "CTL-KMS-004": 1 } }),
  "scans/bad-01-unredacted.jsonl": JSON.stringify({ control_id: "CTL-NET-001", result: "fail", run_id: runId(daysBefore(1)), checked_at: stamp(daysBefore(1)),
    cloud: "aws", account: "111122223333", resource_id: "arn:aws:ec2:ap-south-1:111122223333:security-group/sg-0123456789abcdef0" }) + "\n",
  "scans/bad-02-malformed-lines.jsonl": [JSON.stringify({ control_id: "CTL-NET-001", result: "pass", run_id: runId(daysBefore(1)), checked_at: stamp(daysBefore(1)) }),
    "", "{this is not json", JSON.stringify({ result: "pass", run_id: runId(daysBefore(1)), checked_at: stamp(daysBefore(1)) })].join("\n") + "\n",
};

/* evidence documents for every manual and partly automated control in the SCB profile */
const ROLE = { GOV: "Company Secretary", CON: "Head of Vendor Management", DD: "Head of Vendor Management", DL: "Chief Information Security Officer",
  IAM: "Chief Information Security Officer", INC: "Chief Information Security Officer", LOG: "Head of Security Operations", BCP: "Head of IT Operations",
  EXIT: "Head of Vendor Management", CONC: "Chief Risk Officer", DLC: "Chief Data Officer", PRIV: "Data Protection Officer", AUD: "Head of IS Audit", VUL: "Chief Information Security Officer" };
const evidenceControls = SCB.current.filter((c) => c.automation !== "automatable");
const register = [["control_id", "document_file", "document_name", "document_date", "attested_by", "attested_on", "sha256", "variant"]];
for (const variant of ["fresh", "stale"]) {
  for (const c of evidenceControls) {
    const slug = c.title.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 60);
    const file = `evidence/${variant}/${c.id.toLowerCase()}-${slug}.txt`;
    const docDate = iso(daysBefore(variant === "fresh" ? 20 : 420));
    const attestedOn = iso(daysBefore(variant === "fresh" ? 5 : 400));
    const body = [
      "SYNTHETIC TEST DOCUMENT — NOT A REAL BANK DOCUMENT",
      "",
      `Control: ${c.id} — ${c.title}`,
      `Prepared for: ${PROFILES["scb-aws"].bank_name} (fictitious)`,
      `Document date: ${docDate}`,
      `Purpose: evidence for "${c.objective}"`,
      `Expected evidence: ${c.evidence.join("; ")}`,
      "",
      "This file exists only so the portal can fingerprint it during testing.",
      "",
    ].join("\n");
    FILES[file] = body;
    register.push([c.id, file, `${c.evidence[0]} (synthetic)`, docDate, ROLE[c.domain] || "Head of Compliance", attestedOn,
      createHash("sha256").update(body).digest("hex"), variant]);
  }
}
const csv = (rows) => rows.map((r) => r.map((v) => (/[",\n]/.test(String(v)) ? `"${String(v).replace(/"/g, '""')}"` : v)).join(",")).join("\n") + "\n";
FILES["evidence/evidence-register.csv"] = csv(register);
FILES["profiles.json"] = JSON.stringify(PROFILES, null, 2) + "\n";

/* expected dashboard results, computed with the portal's own rules (same merge as the page) */
function dashboard(profile, scanFiles, variant) {
  const s = scope(profile);
  const ids = new Set([...s.current, ...s.upcoming].map((c) => c.id));
  const scans = scanFiles.map((f, i) => ({ i, byControl: P.aggregate(P.parseScan(FILES[f]).records, ids).byControl }));
  const recency = (x) => Object.values(x.byControl).reduce((m, v) => (v.latest > m ? v.latest : m), "");
  const ordered = [...scans].sort((a, b) => recency(b).localeCompare(recency(a)));
  const scanFor = (id) => { for (const x of ordered) if (x.byControl[id]) return x.byControl[id]; };
  const items = (id) => register.slice(1).filter((r) => r[0] === id && r[7] === variant).map((r) => ({ attested_on: r[5] }));
  const rows = s.current.map((c) => { const st = P.status(c, scanFor(c.id), variant ? items(c.id) : [], asOf); return { st, b: P.bucket(c, st) }; });
  const n = (b) => rows.filter((r) => r.b === b).length;
  const passing = rows.filter((r) => r.st === "pass" || r.st === "attested").length;
  return { posture: P.posture(rows.map((r) => r.b)), high: n("high"), medium: n("medium"), low: n("low"), passing, total: rows.length, provisional: s.provisional };
}
const STEPS = [
  ["1", "Set up profile `scb-aws`; import nothing", "scb-aws", [], null],
  ["2", "Import `01-baseline-high-risk.jsonl`", "scb-aws", ["scans/01-baseline-high-risk.jsonl"], null],
  ["3", "Then import `02-remediation-in-progress.jsonl`", "scb-aws", ["scans/01-baseline-high-risk.jsonl", "scans/02-remediation-in-progress.jsonl"], null],
  ["4", "Then import `03-fully-remediated.jsonl`", "scb-aws", ["scans/01-baseline-high-risk.jsonl", "scans/02-remediation-in-progress.jsonl", "scans/03-fully-remediated.jsonl"], null],
  ["5", "Then record every document in `evidence/fresh/` (see the register)", "scb-aws", ["scans/03-fully-remediated.jsonl"], "fresh"],
  ["6", "Then import `04-old-file-import-last.jsonl` (results must not change)", "scb-aws", ["scans/03-fully-remediated.jsonl", "scans/04-old-file-import-last.jsonl"], "fresh"],
  ["7", "Alternative to step 5: record `evidence/stale/` instead", "scb-aws", ["scans/03-fully-remediated.jsonl"], "stale"],
  ["8", "New profile `ucb-azure-oci`; import `05-multicloud-azure-oci.jsonl`", "ucb-azure-oci", ["scans/05-multicloud-azure-oci.jsonl"], null],
];
const table = [["Step", "What to do", "Posture", "High", "Medium", "Low", "Passing or attested", "Notes"]];
const expected = [];
for (const [no, what, prof, files, variant] of STEPS) {
  const d = dashboard(PROFILES[prof], files, variant);
  expected.push({ step: no, ...d });
  table.push([no, what, d.posture, d.high, d.medium, d.low, `${d.passing}/${d.total}`, d.provisional ? "Provisional notice (SCB baseline); Azure/Oracle Cloud notice" : ""]);
}
FILES["expected.json"] = JSON.stringify({ as_of: AS_OF, steps: expected }, null, 2) + "\n";
const md = (rows) => [rows[0], rows[0].map(() => "---"), ...rows.slice(1)].map((r) => "| " + r.join(" | ") + " |").join("\n");
FILES["README.md"] = `# Synthetic test data for the Compliance Posture Portal

Everything in this folder is invented for testing. No real bank, cloud account, resource or document is represented.
Account IDs and resource names are already redacted tokens (\`acct-…\`, \`res-…\`), as the portal requires.

Generated for **as-of date ${AS_OF}**. Evidence dates are relative to that date, so regenerate before testing on a later day:

\`\`\`bash
node portal/samples/generate.mjs --as-of YYYY-MM-DD
\`\`\`

## What's here

| Path | Purpose |
|---|---|
| \`profiles.json\` | Three bank profiles to enter on the Bank profile screen |
| \`scans/01-baseline-high-risk.jsonl\` | First scan: failures on data localisation, public exposure, MFA, root account, encryption, logging; two collection errors |
| \`scans/02-remediation-in-progress.jsonl\` | Two weeks later: only medium-severity failures remain |
| \`scans/03-fully-remediated.jsonl\` | Yesterday: every automated check passes |
| \`scans/04-old-file-import-last.jsonl\` | A 60-day-old scan with failures everywhere; import it last to prove older files don't override newer results |
| \`scans/05-multicloud-azure-oci.jsonl\` | Azure and Oracle Cloud results for the co-operative bank profile |
| \`scans/06-out-of-scope-records.jsonl\` | Includes SEBI-only and CII controls; with \`scb-aws\` those records are ignored and counted in the import summary |
| \`scans/bad-01-unredacted.jsonl\` | Contains a raw account ID and ARN; must be rejected with the "unredacted" message |
| \`scans/bad-02-malformed-lines.jsonl\` | Bad JSON and a missing control ID; must be rejected naming lines 3 and 4 |
| \`evidence/fresh/*.txt\` | One dummy document per manual or partly automated control, recently attested |
| \`evidence/stale/*.txt\` | The same, attested over a year ago (tests stale evidence) |
| \`evidence/evidence-register.csv\` | For each document: control, name, document date, attester role, attestation date and the SHA-256 the portal should show |
| \`expected.json\` | Machine-readable expected results |

## Test script and expected dashboard

Set up the profile, then work down the steps. Use the portal's own controls (Scan import, Evidence). Each row shows what the dashboard should display after that step.

${md(table)}

Upcoming DPDP obligations are not counted in the posture. Bucket rules: High = high-severity control failing, erroring, stale or without evidence; Medium = medium-severity gap or high-severity control with only part of its evidence; Low = low-severity gap.

## Other checks

- **Fingerprints:** after recording a document, "Copy full fingerprint" must match the \`sha256\` column in the register.
- **Self-assessment:** on a control with no evidence (step 1), mark "Not in place" on a high-severity control: it stays High risk and shows "Self-declared". Mark "In place": it shows "No gap", but the passing count does not increase.
- **Rejected files:** \`bad-01\` shows "This file contains unredacted account IDs or resource names. Export it again with --redacted."; \`bad-02\` shows "line 3: not valid JSON" and "line 4: missing control_id".
- **Out of scope:** \`06-out-of-scope-records.jsonl\` with \`scb-aws\` reports ignored records and only CTL-NET-001 is used.
`;

for (const [rel, body] of Object.entries(FILES)) { const p = join(OUT, rel); mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, body); }
console.log(`wrote ${Object.keys(FILES).length} files to ${OUT} (as of ${AS_OF})`);
