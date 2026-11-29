# bccm

Bank cloud compliance module: Indian-bank cloud-compliance content (regulation clauses,
controls, overlays) kept as YAML, validated against JSON Schemas, with generated outputs.

    pip install -e '.[dev]'
    pytest
    bccm --repo . --help

## Quick start

Install, then check the content and scope it to a bank profile:

    pip install -e '.[dev]'
    bccm validate                                                  # cross-references and content rules
    bccm resolve profiles/examples/scb-aws-payments.yaml           # counts: current, upcoming, not applicable
    bccm workbook profiles/examples/scb-aws-payments.yaml -o out/workbook.xlsx
    bccm proposal profiles/examples/scb-aws-payments.yaml -o out/proposal.docx [--bid bids/NAME]
    bccm offering -o out/offering.docx

Important: every clause ships `unverified`. Outputs show what is mapped, with its status and
verification state, and carry the module version and register date. They do not certify
compliance with any regulation. Proposal outputs list verified clauses only, so a proposal
stays thin until clauses are verified (see below).

## AWS evidence automation

Read-only checks of a bank's AWS accounts, run inside the bank's own tenancy, write evidence to a
locked bucket and produce redacted reports for consultants.

    bccm collect aws PROFILE --store s3://BUCKET/evidence
    bccm gap-report PROFILE --store s3://BUCKET/evidence -o gap-report.xlsx --redacted
    bccm grc-export PROFILE --store s3://BUCKET/evidence -o grc-export --redacted
    bccm evidence template PROFILE -o manifest.csv      # then: bccm evidence import PROFILE manifest.csv --store ...
    bccm release verify DIR --pubkey vendor.pub         # check a signed release before deploying

Deployment and operation: `docs/aws-runbook.md` and `deploy/aws/README.md`. Consultants receive
redacted outputs only. The redacted `evidence.jsonl` can be imported into the Compliance Posture Portal (`portal/`).

Design: `docs/superpowers/specs/`. Plan: `docs/superpowers/plans/`.

## Verifying clauses

No clause ships as `verified`. External counsel (core sources first: RBI-OUT, RBI-ITG,
RBI-PSD, CERTIN) and the compliance lead verify each clause against the primary source.

    bccm verify-report [--csv PATH]            # clauses not yet verified, core sources first
    bccm mark-verified CLAUSE --by NAME --on YYYY-MM-DD --section-ref REF [--url URL]
    bccm mark-superseded CLAUSE --by NEW_CLAUSE

Edits keep comments and key order; if the result fails validation the file is restored.
Process for regulatory changes: `docs/change-watch.md`.
