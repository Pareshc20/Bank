# Compliance Posture Portal Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A single-page portal (claude.ai artifact) where a bank's Head of Compliance sets up the bank profile, imports redacted scan results, registers evidence by fingerprint, and sees a dashboard that classifies cloud posture into High, Medium and Low risk buckets.

**Architecture:** `portal/build.py` exports the module's controls and clauses from the repo (via `bccm`) and inlines them, the pure logic module `portal/logic.js` and `portal/template.html` into `portal/dist/portal.html`. All rules (scoping, scan aggregation, status, buckets, redaction check, CSV) live in `logic.js` and are unit-tested with `node --test`. The UI keeps state in the artifact `db`. Where `db` is unavailable (local file, signed-out), it falls back to in-memory state with a visible "not saved" banner.

**Tech Stack:** Python (existing `bccm`), vanilla JS (no libraries), Node 18+ `node:test`, Playwright (pre-installed) for a smoke test. Artifact capabilities: `db`, `user`, `downloads`.

**Spec:** `docs/superpowers/specs/2026-11-29-compliance-posture-portal-design.md` (parent: `2026-11-22-bank-cloud-compliance-module-design.md`)

## Global Constraints
- The page never asks for cloud keys or passwords and never contacts AWS. There is no `fetch` to any external host.
- Documents are hashed locally with `crypto.subtle.digest("SHA-256")` and never uploaded. No `assets` capability.
- The raw scan file is never stored. Only per-control results and scan metadata (date, record count, file SHA-256) are.
- A scan file is rejected if it matches `\b\d{12}\b`, `arn:aws[\w-]*:` or `s3://`. Message: "This file contains unredacted account IDs or resource names. Export it again with --redacted."
- Bucket rules are exactly as in spec §"Severity buckets". Posture labels are exactly `High risk`, `Medium risk`, `Low risk` and `No open gaps`.
- Never output "is compliant" or "ensures compliance". Severity shows "Proposed" while `severity_approved` is false. Clauses show "Unverified".
- Self-declared answers are always labelled "Self-declared" and never count as `pass`.
- Keep the visual language and the 19 fixes of the published workbook page (`/tmp/claude-0/-home-user/9ec35b05-9db0-566c-8b03-1c3ba926a018/scratchpad/wbhtml/template3.html` is the reference; copy it into `portal/` in Task 3).
- The visible data-location note reads: "Assessment data is stored with this page on claude.ai. Use for demos and pilots; for live use, host this page inside the bank's environment."

## Review Focus
1. **A scan file with records for controls outside the bank's scope.** Expect them ignored and counted in the import summary, with no crash. Test: Task 2 (`aggregate ignores out-of-scope controls`).
2. **A second scan imported later.** Expect the latest run per check key to win and the history to show both. Test: Task 2 (`latest run wins across scans`).
3. **A malformed JSONL line** (blank line, bad JSON, missing `control_id`). Expect blank lines skipped. Any bad line rejects the whole file and names the line numbers. Test: Task 2 (`parse rejects bad lines with numbers`).
4. **A viewer without write access.** Expect a read-only dashboard, with the setup, import and evidence buttons hidden. Test: Task 4 (smoke test with a fake `claude.use` returning a db whose writes reject `not_granted`).
5. **The profile changes after evidence exists.** Expect evidence kept, controls that drop out of scope hidden (not deleted), and buckets recomputed. Test: Task 2 (`rescoping keeps evidence for hidden controls`).

---

### Task 1: Build pipeline and embedded data

**Files:** Create `portal/build.py`, `portal/template.html` (a minimal placeholder containing `__DATA__`, `__LOGIC__` and `<title>Compliance Posture Portal</title>`), `portal/logic.js` (stub exporting `{}`), `tests/test_portal_build.py`. Add `portal/dist/` to `.gitignore`.

**Interfaces:**
- Produces: `build(repo_root: Path, out: Path) -> Path` and a CLI `python portal/build.py [-o portal/dist/portal.html]`.
- The embedded JSON has keys `module_version`, `register_date`, `controls[]` and `clauses[]`.
  - Each control: `id, title, objective, domain, severity, sev_ok, automation, frequency, resp{bank,itsp,csp}, clauses[], flags[], effective_from, evidence[]`.
  - Each clause: `id, source, issuer, title, section, effective, status, summary, url, bank_types[], activities[], superseded`.
- `</` inside the JSON is escaped as `<\/`.
- The build refuses if `validate_repo` has errors.

- [ ] **Step 1:** Write failing tests:
  - `test_build_embeds_all_52_controls`
  - `test_build_escapes_script_close`
  - `test_build_refuses_invalid_repo` (tmp copy with a broken clause ref)
- [ ] **Step 2:** `pytest tests/test_portal_build.py -v` → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `pytest -v` → PASS.
- [ ] **Step 5:** Commit `feat(portal): build pipeline and embedded data`.

### Task 2: Portal logic (pure functions)

**Files:** Create `portal/logic.js` (UMD-style: `globalThis.Portal = api; if (typeof module !== "undefined") module.exports = api;`) and `portal/tests/logic.test.mjs`. Add `npm`-free CI: `node --test portal/tests/` in `.github/workflows/ci.yml`.

**Interfaces (all exported on `Portal`):**
- `scope(data, profile, asOf: "YYYY-MM-DD") -> {current: Control[], upcoming: Control[], hidden: string[]}`
  - A clause applies if it isn't superseded, its `bank_types` includes `profile.bank_type` or `all`, and its `activities` is empty or intersects `profile.activities`.
  - A control is kept if its `flags` is empty or intersects `profile.flags`, and ≥1 clause applies.
  - Effective date: the control's own value, else `null` if any applicable clause has `null`, else the earliest applicable clause date. Current if `null` or ≤ `asOf`.
- `parseScan(text: string) -> {records: object[], errors: string[]}`
  - Run the redaction regexes first; a hit gives the single Global Constraints message.
  - Then parse JSONL, skipping blank lines.
  - Each line must have `control_id`, `result`, `run_id` and `checked_at`; otherwise `"line <n>: <reason>"`.
- `aggregate(records, scopedIds: Set<string>) -> {byControl: {[id]: {result: "pass"|"fail"|"error", failCount: number, latest: string}}, ignored: number}`
  - Key: `(control_id, account, region, policy_id||collector, resource_id)`. The latest `run_id` wins per `(…, policy_id)`.
  - Then per control: `fail` if any fail, else `error` if any error, else `pass` if any pass.
  - `supporting` and `not_assessed` are ignored. Out-of-scope controls are counted in `ignored`.
- `status(control, scanResult|undefined, attestations: object[], now: Date) -> "pass"|"fail"|"error"|"attested"|"incomplete"|"stale"|"not_assessed"`
  - Same rules as Plan 2 Task 7, with frequency windows `daily` 2, `monthly` 31, `quarterly` 92, `annual` 366 days; `event` never goes stale.
- `bucket(control, status, selfAnswer: "in_place"|"partly"|"not_in_place"|undefined) -> "high"|"medium"|"low"|null`
  - Spec rules exactly.
  - A self answer only applies when the status is `not_assessed`. `in_place` gives `null` (closed, but counted as self-declared).
  - `null` also means no gap.
- `posture(buckets: Array<"high"|"medium"|"low"|null>) -> "High risk"|"Medium risk"|"Low risk"|"No open gaps"`
- `rankGaps(rows) -> rows`: sort by bucket (high, medium, low), then severity, then status order `fail, error, stale, not_assessed, incomplete`, then id.
- `gapCsv(rows) -> string`, with columns `Control,Requirement,Area,Bucket,Proposed severity,Status,Self-declared,Failing resources,Clauses,Next action`.
  - Next action by status:
    - `fail`: "Remediate failing resources"
    - `error`: "Fix collection error"
    - `stale`: "Refresh attestation"
    - `incomplete`: "Add missing automated or manual evidence"
    - `not_assessed`: "Collect evidence"
  - When the gap comes from a self answer, use "Provide evidence for self-declared answer".
- `sampleScan(scopedControls, now: Date) -> string`: a deterministic JSONL. For automatable and partial controls with index `i` (in id order): `i % 4 == 0` → fail with 2 resources, `i % 7 == 0` → error, otherwise pass. Accounts are `acct-1a2b3c4d5e` / `acct-9f8e7d6c5b`, resources `res-…` tokens (already redacted), `run_id` from `now`.

- [ ] **Step 1:** Write failing tests (node:test):
  - `scope applies flags, activities and dates` (SEBI-only CTL-KMS-004 hidden without the activity; CTL-PRIV-002 upcoming at 2026-11-29)
  - `parse rejects unredacted file`
  - `parse rejects bad lines with numbers`
  - `aggregate ignores out-of-scope controls`
  - `latest run wins across scans`
  - `error beats pass, fail beats error`
  - `partial needs scan pass and fresh attestation`
  - `attestation goes stale after window`
  - `bucket rules table` (one assertion per spec row, including the self-answer cases)
  - `posture picks worst bucket`
  - `rankGaps order`
  - `gapCsv columns and next actions`
  - `sampleScan is redacted and deterministic` (passes `parseScan`)
  - `rescoping keeps evidence for hidden controls` (`scope` with a narrower profile lists the dropped ids in `hidden`; the evidence map isn't touched)
  - `no compliance claims in strings` (scan `logic.js` source for the forbidden phrases)
- [ ] **Step 2:** `node --test portal/tests/` → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `node --test portal/tests/` → PASS.
- [ ] **Step 5:** Commit `feat(portal): scoping, scan aggregation, status and buckets`.

### Task 3: Portal UI

**Files:** Replace `portal/template.html` (start from the reference page's CSS and structure). Modify `portal/build.py` only if new placeholders are needed.

**Interfaces:**
- Consumes `Portal.*` from Task 2 and the embedded data from Task 1.
- Produces the views, routed on plain `location.hash` names: `#dashboard` (default once a profile exists), `#setup`, `#import`, `#evidence`, `#controls`, `#upcoming`, `#clauses`, `#not-applicable`.
- db docs (two-segment doc paths; spec layout adjusted):
  - `profile/current` = `{bank_name, bank_type, clouds[], flags[], activities[], as_of, updated_by, updated_at}`
  - `scans/<scanId>` = `{imported_at, imported_by, file_sha256, records, ignored, byControl}`
  - `evidence/<controlId>` = `{items:[{name, doc_date, attested_by, attested_on, sha256, size, recorded_by, recorded_at}]}`
  - `self/<controlId>` = `{answer, note, by, at}`
  - `*_by` values are `user.id()` only; names come from `user.profiles` at render.

**Behaviour:**
- **Load and fallback.**
  - Render immediately from embedded data.
  - `claude.use("db")` with a 10 s timer. Subscribe with `onSnapshot` once per collection.
  - If `db` is `null`, use in-memory state and show the banner "Preview mode: changes are not saved."
  - Write failures `not_granted`/`not_writer` switch to read-only: hide the setup, import, evidence and self buttons and show "View only".
- **Setup.**
  - A form with bank name, bank type (only `scb` enabled; others listed as "coming later"), clouds (AWS enabled; Azure, GCP and OCI disabled with "Plan 3"), workload flags, and SEBI activity checkbox `sebi-qualified-re`.
  - Save writes `profile/current` and goes to `#dashboard`.
- **Import.**
  - File input (`.jsonl`) plus a "Load sample scan" button.
  - Show the `parseScan` errors, or a summary: records, controls covered, ignored count. Then "Save scan".
  - The sample scan is saved with `sample: true` and every dashboard view shows "Sample data" while the latest scan is a sample.
- **Evidence** (per control; list filtered to manual and partial controls first, then all):
  - "Add evidence" opens an inline form (document file picker, name prefilled from the file name, document date, attested by, attested on).
  - On save, hash the file locally, append to `items`, and show the first 12 hex characters of the fingerprint plus "Copy full fingerprint".
  - Self-assessment uses three segmented buttons plus a note, shown only while the control's status is `not_assessed`.
- **Dashboard** (approved sketch):
  - posture headline, coloured by bucket (High uses `--high`, Medium `--med`, Low a yellow token `--lowrisk`)
  - bucket counts as three tiles
  - controls passing `n/total (pct%)`, evidence on file, self-declared count
  - top 8 gaps from `rankGaps`, each linking to `#evidence` focused on that control
  - gaps by area: bars split by bucket, select to filter
  - "Coming into force" countdown
  - scan history (date, by, records, file fingerprint, sample flag)
  - "Export gap list": `downloads.save({filename: "gap-list-<as_of>.csv", data})`, hidden if `downloads` is `null`
  - the data-location note
- **Workbook sheets:** the existing four tabs, now with a live Status column from `status()` and a Bucket column.

- [ ] **Step 1:** Run `python portal/build.py`, open the file with Playwright, and check: no console errors, the first-run view shows the three steps, and "Load sample scan" plus Save shows a dashboard with a posture headline from the fixed label set.
- [ ] **Step 2:** Iterate until that holds and the phone width (400px) has no horizontal scroll.
- [ ] **Step 3:** Commit `feat(portal): setup, import, evidence, dashboard UI`.

### Task 4: Smoke tests

**Files:** Create `portal/tests/smoke.test.mjs` (Playwright via `require('playwright')`, run with `node --test`).

Cases:
- `first run → setup → sample scan → dashboard`: posture label is one of the four and the bucket counts sum to the gap rows.
- `evidence attestation turns a manual control attested`: upload a generated file and check the fingerprint shown matches Node's `crypto` SHA-256 of the same bytes.
- `self-declared not in place on a high control creates a high gap labelled Self-declared`
- `unredacted scan file rejected with the exact message`
- `read-only viewer`: inject `window.claude = {use: async n => n === "db" ? fakeDbRejectingWrites : null}` before load; the setup, import and evidence buttons are hidden and "View only" is shown.
- `phone width has no horizontal scroll`
- `no compliance claims in rendered text`

- [ ] **Step 1:** Write the tests.
- [ ] **Step 2:** `node --test portal/tests/` → PASS (fix UI bugs in Task 3's file if not).
- [ ] **Step 3:** Commit `test(portal): end-to-end smoke tests`.

### Task 5: Publish

- [ ] **Step 1:** `python portal/build.py -o <scratchpad>/portal/portal.html`.
- [ ] **Step 2:** Publish as a **new** artifact (the workbook artifact stays as the static snapshot) with:
  - `capabilities: {db: {rules: [{path: "profile", read: "view", write: "interact"}, {path: "scans", read: "view", write: "interact"}, {path: "evidence", read: "view", write: "interact"}, {path: "self", read: "view", write: "interact"}]}, user: {}, downloads: true}`
  - `icon: "shield"`
  - description: "Compliance posture portal for a bank's Head of Compliance: profile, scan import, evidence register and risk dashboard."
- [ ] **Step 3:** Functional pass: one `ArtifactData list` of each of `profile`, `scans`, `evidence`, `self` (expect empty), one probe write and delete if the list alone proves nothing, and the same read at `as_level: "view"`.
- [ ] **Step 4:** Report the link and what was exercised.
