# bccm

Bank cloud compliance module: Indian-bank cloud-compliance content (regulation clauses,
controls, overlays) kept as YAML, validated against JSON Schemas, with generated outputs.

    pip install -e '.[dev]'
    pytest
    bccm --repo . --help

Design: `docs/superpowers/specs/`. Plan: `docs/superpowers/plans/`.

## Verifying clauses

No clause ships as `verified`. External counsel (core sources first: RBI-OUT, RBI-ITG,
RBI-PSD, CERTIN) and the compliance lead verify each clause against the primary source.

    bccm verify-report [--csv PATH]            # clauses not yet verified, core sources first
    bccm mark-verified CLAUSE --by NAME --on YYYY-MM-DD --section-ref REF [--url URL]
    bccm mark-superseded CLAUSE --by NEW_CLAUSE

Edits keep comments and key order; if the result fails validation the file is restored.
Process for regulatory changes: `docs/change-watch.md`.
