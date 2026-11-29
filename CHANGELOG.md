# Changelog

## 0.2.0 — 2026-11-29
- AWS evidence automation: evidence store (local or S3), AWS control mappings, 37 read-only Cloud Custodian policies and native collectors, run with `bccm collect aws`.
- Manual evidence import (`bccm evidence template|import`), status roll-up, `bccm gap-report`, `bccm evidence-index` and `bccm workbook --store`.
- Redaction (`--redacted`, `BCCM_REDACTION_KEY`) and `bccm grc-export`; the redacted `evidence.jsonl` imports into the Compliance Posture Portal.
- In-tenancy deployment: CloudFormation templates and optional baseline stacks in `deploy/aws/`, a Dockerfile (not yet built in CI), and the runbook `docs/aws-runbook.md`.
- Signed releases: `bccm release build|keygen|sign|verify`.
- Merged Compliance Posture Portal (`portal/`) with sample scans.
- Known limits: the SecurityAudit fixture is an unverified copy; other bank types use the SCB baseline (provisional).

## 0.1.0 - 2026-11-22
- Initial SCB register and controls, all clauses unverified.
- Scaffold, JSON Schemas, models and loader; validation, resolver, verification workflow and outputs.
