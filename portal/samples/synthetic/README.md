# Synthetic test data for the Compliance Posture Portal

Everything in this folder is invented for testing. No real bank, cloud account, resource or document is represented.
Account IDs and resource names are already redacted tokens (`acct-…`, `res-…`), as the portal requires.

Generated for **as-of date 2026-11-29**. Evidence dates are relative to that date, so regenerate before testing on a later day:

```bash
node portal/samples/generate.mjs --as-of YYYY-MM-DD
```

## What's here

| Path | Purpose |
|---|---|
| `profiles.json` | Three bank profiles to enter on the Bank profile screen |
| `scans/01-baseline-high-risk.jsonl` | First scan: failures on data localisation, public exposure, MFA, root account, encryption, logging; two collection errors |
| `scans/02-remediation-in-progress.jsonl` | Two weeks later: only medium-severity failures remain |
| `scans/03-fully-remediated.jsonl` | Yesterday: every automated check passes |
| `scans/04-old-file-import-last.jsonl` | A 60-day-old scan with failures everywhere; import it last to prove older files don't override newer results |
| `scans/05-multicloud-azure-oci.jsonl` | Azure and Oracle Cloud results for the co-operative bank profile |
| `scans/06-out-of-scope-records.jsonl` | Includes SEBI-only and CII controls; with `scb-aws` those records are ignored and counted in the import summary |
| `scans/bad-01-unredacted.jsonl` | Contains a raw account ID and ARN; must be rejected with the "unredacted" message |
| `scans/bad-02-malformed-lines.jsonl` | Bad JSON and a missing control ID; must be rejected naming lines 3 and 4 |
| `evidence/fresh/*.txt` | One dummy document per manual or partly automated control, recently attested |
| `evidence/stale/*.txt` | The same, attested over a year ago (tests stale evidence) |
| `evidence/evidence-register.csv` | For each document: control, name, document date, attester role, attestation date and the SHA-256 the portal should show |
| `expected.json` | Machine-readable expected results |

## Test script and expected dashboard

Set up the profile, then work down the steps. Use the portal's own controls (Scan import, Evidence). Each row shows what the dashboard should display after that step.

| Step | What to do | Posture | High | Medium | Low | Passing or attested | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Set up profile `scb-aws`; import nothing | High risk | 29 | 16 | 2 | 0/47 |  |
| 2 | Import `01-baseline-high-risk.jsonl` | High risk | 20 | 18 | 2 | 7/47 |  |
| 3 | Then import `02-remediation-in-progress.jsonl` | High risk | 12 | 19 | 2 | 14/47 |  |
| 4 | Then import `03-fully-remediated.jsonl` | High risk | 12 | 16 | 2 | 17/47 |  |
| 5 | Then record every document in `evidence/fresh/` (see the register) | No open gaps | 0 | 0 | 0 | 47/47 |  |
| 6 | Then import `04-old-file-import-last.jsonl` (results must not change) | No open gaps | 0 | 0 | 0 | 47/47 |  |
| 7 | Alternative to step 5: record `evidence/stale/` instead | High risk | 12 | 15 | 2 | 18/47 |  |
| 8 | New profile `ucb-azure-oci`; import `05-multicloud-azure-oci.jsonl` | High risk | 14 | 15 | 2 | 12/43 | Provisional notice (SCB baseline); Azure/Oracle Cloud notice |

Upcoming DPDP obligations are not counted in the posture. Bucket rules: High = high-severity control failing, erroring, stale or without evidence; Medium = medium-severity gap or high-severity control with only part of its evidence; Low = low-severity gap.

## Other checks

- **Fingerprints:** after recording a document, "Copy full fingerprint" must match the `sha256` column in the register.
- **Self-assessment:** on a control with no evidence (step 1), mark "Not in place" on a high-severity control: it stays High risk and shows "Self-declared". Mark "In place": it shows "No gap", but the passing count does not increase.
- **Rejected files:** `bad-01` shows "This file contains unredacted account IDs or resource names. Export it again with --redacted."; `bad-02` shows "line 3: not valid JSON" and "line 4: missing control_id".
- **Out of scope:** `06-out-of-scope-records.jsonl` with `scb-aws` reports ignored records and only CTL-NET-001 is used.
