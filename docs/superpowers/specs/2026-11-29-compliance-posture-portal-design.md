# Compliance Posture Portal — Design

**Date:** 2026-11-29 · **Status:** Approved by user 2026-11-29 · **Builds on:** `2026-11-22-bank-cloud-compliance-module-design.md`

## Intent
Turn the published audit-workbook page (claude.ai artifact `KJnPrKdGnCs4h1RDLYLVXB`) into a working tool for a bank's **Head of Compliance**. They open it at any time, set up the bank profile, bring in cloud scan results and evidence, and see the audit gaps on a dashboard. The bank's cloud security posture is classified into three severity buckets.

## Approaches considered (user picked 1)
1. **Upload scan results (chosen).** The bank runs the module's checks in its own account and uploads the redacted results file. Manual evidence is recorded against each control. No credentials are ever shared.
2. **Self-assessment only.** Works without Plan 2, but the cloud posture is self-declared. Kept as a fallback inside option 1.
3. **Hosted service using a read-only cross-account role.** Rejected for now. It is the deferred central platform (spec D3), would be material outsourcing under RBI, and needs a real server.

## Goals
- G1. **Setup.** The bank profile (bank type, clouds, workload flags, SEBI activities) scopes the control set using the module's rules: workload flags, clause applicability by bank type and activity, and effective-date rule 7 as amended.
- G2. **Scan import.** Accept the redacted GRC-export `evidence.jsonl` (Plan 2 Task 8 format: one EvidenceRecord dict per line). Aggregate per control with the Plan 2 Task 7 rules: latest run wins; fail > error > pass; `supporting` and `not_assessed` are ignored. A clearly labelled sample scan is built in.
- G3. **Evidence register.** For manual and partly automated controls, record document name, document date, attester, attested-on date, and a SHA-256 fingerprint computed in the browser. Attestations go stale after the control's frequency window (Plan 2 rule).
- G4. **Self-assessment.** For any control without evidence, record "in place", "partly in place" or "not in place", always labelled as self-declared.
- G5. **Dashboard.**
  - posture headline and bucket counts
  - controls passing
  - evidence on file and self-declared counts
  - top gaps, ranked by bucket, then severity, then status
  - gaps by area
  - countdown to obligations coming into force
  - scan history
  - "Export gap list" CSV, via the `downloads` capability

## Severity buckets (approved)
A gap is any scoped current control whose status is not `pass` or `attested`. Self-declared "in place" counts as a gap closed **only** in a separate "self-declared" tally, and is never shown as `pass`.
- **High risk:** a control with `severity: high` and status `fail`, `error`, `not_assessed`, `stale`, or self-declared "not in place".
- **Medium risk:**
  - `severity: medium` with any gap
  - `severity: high` with status `incomplete` or self-declared "partly in place"
- **Low risk:** `severity: low` with any gap.

Overall posture = the worst bucket with any gaps ("High risk", "Medium risk", "Low risk"). If there are no gaps, it reads "No open gaps", which is never "compliant".

## Constraints
- **No credentials.** The page never asks for cloud keys or passwords and never connects to AWS.
- **No bank documents stored.** Files are hashed locally and never uploaded. The `assets` capability is not used. The raw scan file is not stored; only per-control results and scan metadata are.
- **Data location.** Assessment data lives in the artifact's `db` on claude.ai, so the portal suits demos and pilots. Production use requires hosting the same page inside the bank's environment. The page says this.
- **Access.**
  - Everyone the artifact is shared with can read the assessment.
  - Writing needs Contributor (`interact`) level or above.
  - Viewers see a read-only dashboard.
- **Wording.** No "is compliant" or "ensures compliance". Severity is labelled "Proposed" while `severity_approved` is false. Clauses show "Unverified".
- **Redaction.** The scan file must be the redacted export. The page rejects any file containing a raw account ID, ARN or `s3://` URI (the Plan 2 regexes) and explains why.
- Keep the Apple-inspired look and the 19 design fixes from the workbook page.

## Design
- One HTML page with embedded module data: all 52 controls with clauses, applicability, severity, automation, frequency and evidence list.
- Capabilities: `db` (assessment state), `user` (who recorded what; ids only), `downloads` (CSV export).
- **db layout:**
  - `profile/current` holds the bank profile.
  - `scans/<scanId>` holds per-control aggregated results, scan date, record count and the file's SHA-256.
  - `evidence/<controlId>` holds the list of attestations.
  - `self/<controlId>` holds the self-assessment.
- **Views:** Dashboard (default once a profile exists), Setup, Scan import, Evidence and self-assessment (per control), and the existing workbook sheets.
- **Empty state:** before setup, a designed first-run view explains the three steps and offers "Load sample scan".

## Left to the builder
Exact layout within the approved sketch, component styling, and loading/error copy.
