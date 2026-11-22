import shutil
from pathlib import Path

import pytest

from bccm.loader import load_repo
from bccm.validate import validate_repo
from bccm.verify import mark_superseded, mark_verified, verify_report

MINI = Path(__file__).parent / "fixtures" / "mini_repo"

HAND = """# hand-written note, keep me
source_id: RBI-OUT
title: Mini outsourcing directions
issuer: RBI
circular_no: null
issue_date: 2025-11-11
official_url: https://www.rbi.org.in/Scripts/BS_ViewMasDirections.aspx
clauses:
  - id: RBI-OUT-01
    title: Board-approved outsourcing policy
    section_ref: null
    summary: The board approves a policy governing IT outsourcing.
    verification_status: unverified
  # between clauses comment
  - id: RBI-OUT-02
    title: Materiality assessment
    summary: 'Each arrangement is assessed for materiality.'
    verification_status: unverified
  - id: RBI-OUT-03
    title: Provider due diligence
    summary: Providers are vetted before onboarding.
    verification_status: unverified
"""


def _repo(tmp_path, text=HAND):
    dst = tmp_path / "repo"
    shutil.copytree(MINI, dst)
    (dst / "registers" / "regulations" / "rbi-out.yaml").write_text(text)
    return dst


def _file(root):
    return root / "registers" / "regulations" / "rbi-out.yaml"


def test_verify_report_orders_core_sources_first(tmp_path):
    root = _repo(tmp_path)
    reg = root / "registers" / "regulations"
    (reg / "zz.yaml").write_text(
        "source_id: DPDP\ntitle: T\nissuer: MeitY\nofficial_url: https://www.meity.gov.in/\n"
        "clauses:\n  - id: DPDP-01\n    title: x\n    summary: y\n    verification_status: unverified\n"
        "  - id: DPDP-00\n    title: x\n    summary: y\n    verification_status: verified\n"
        "    section_ref: s\n    verified_by: a\n    verified_on: 2026-01-01\n"
    )
    (reg / "aa.yaml").write_text(
        "source_id: AAA\ntitle: T\nissuer: MeitY\nofficial_url: https://www.meity.gov.in/\n"
        "clauses:\n  - id: AAA-01\n    title: x\n    summary: y\n    verification_status: unverified\n"
    )
    rows = verify_report(load_repo(root))
    ids = [r["clause_id"] for r in rows]
    assert ids == ["RBI-OUT-01", "RBI-OUT-02", "RBI-OUT-03", "AAA-01", "DPDP-01"]
    assert rows[0]["cited_by"] == ["CTL-GOV-001"]
    assert set(rows[0]) == {"clause_id", "source_id", "title", "status", "section_ref",
                            "official_url", "cited_by"}


def test_mark_verified_sets_fields_and_validates(tmp_path):
    root = _repo(tmp_path)
    mark_verified(root, "RBI-OUT-01", "A. Counsel", "2026-11-22", "Para 5.1")
    repo = load_repo(root)
    c = next(c for r in repo.regulations for c in r.clauses if c.id == "RBI-OUT-01")
    assert (c.verification_status, c.verified_by, c.verified_on, c.section_ref) == (
        "verified", "A. Counsel", "2026-11-22", "Para 5.1")
    assert not [f for f in validate_repo(repo) if f.level == "error"]


def test_mark_verified_updates_official_url(tmp_path):
    root = _repo(tmp_path)
    mark_verified(root, "RBI-OUT-01", "A", "2026-11-22", "5", "https://rbi.org.in/x")
    assert "official_url: https://rbi.org.in/x" in _file(root).read_text()


def test_mark_verified_preserves_comments_and_order(tmp_path):
    root = _repo(tmp_path)
    before = _file(root).read_text().splitlines()
    mark_verified(root, "RBI-OUT-01", "A. Counsel", "2026-11-22", "Para 5.1")
    after = _file(root).read_text().splitlines()
    # everything from the comment line onward (second clause) is byte-identical
    i_b = before.index("  # between clauses comment")
    i_a = after.index("  # between clauses comment")
    assert after[i_a:] == before[i_b:]
    # header lines before the clauses are identical
    assert after[:i_a - 0][:8] == before[:8]
    # changed clause: only expected lines differ
    changed = set(after[8:i_a]) - set(before[8:i_b])
    assert changed == {
        "    section_ref: Para 5.1",
        "    verification_status: verified",
        "    verified_by: A. Counsel",
        "    verified_on: 2026-11-22",
    }
    assert after.index("    title: Board-approved outsourcing policy") < after.index(
        "    verification_status: verified")


def test_mark_verified_rejects_bad_date_without_writing(tmp_path):
    root = _repo(tmp_path)
    before = _file(root).read_bytes()
    with pytest.raises(ValueError):
        mark_verified(root, "RBI-OUT-01", "A", "22/11/2026", "5")
    with pytest.raises(ValueError):
        mark_verified(root, "RBI-OUT-01", "A", "2026-11-22", "")
    assert _file(root).read_bytes() == before


def test_mark_verified_restores_file_on_validation_error(tmp_path):
    root = _repo(tmp_path)
    before = _file(root).read_bytes()
    with pytest.raises(ValueError):
        mark_verified(root, "RBI-OUT-01", "A", "2026-11-22", "5", "https://example.com/x")
    assert _file(root).read_bytes() == before


def test_mark_superseded_requires_existing_target(tmp_path):
    root = _repo(tmp_path)
    before = _file(root).read_bytes()
    with pytest.raises(ValueError):
        mark_superseded(root, "RBI-OUT-03", "RBI-OUT-99")
    assert _file(root).read_bytes() == before
    mark_superseded(root, "RBI-OUT-03", "RBI-OUT-02")
    c = next(c for r in load_repo(root).regulations for c in r.clauses if c.id == "RBI-OUT-03")
    assert (c.verification_status, c.superseded_by) == ("superseded", "RBI-OUT-02")


def test_cli_verify_report_and_mark(tmp_path):
    from click.testing import CliRunner

    from bccm.cli import main

    root = _repo(tmp_path)
    r = CliRunner()
    csv_path = tmp_path / "r.csv"
    res = r.invoke(main, ["--repo", str(root), "verify-report", "--csv", str(csv_path)])
    assert res.exit_code == 0 and "RBI-OUT-01" in res.output and csv_path.exists()
    res = r.invoke(main, ["--repo", str(root), "mark-verified", "RBI-OUT-01", "--by", "X",
                          "--on", "bad", "--section-ref", "5"])
    assert res.exit_code == 1 and "ERROR" in res.output
    res = r.invoke(main, ["--repo", str(root), "mark-verified", "RBI-OUT-01", "--by", "X",
                          "--on", "2026-11-22", "--section-ref", "5"])
    assert res.exit_code == 0
    res = r.invoke(main, ["--repo", str(root), "mark-superseded", "RBI-OUT-03", "--by", "RBI-OUT-02"])
    assert res.exit_code == 0


def test_mark_verified_refuses_superseded_clause(tmp_path):
    root = _repo(tmp_path)
    mark_superseded(root, "RBI-OUT-03", "RBI-OUT-02")
    before = _file(root).read_bytes()
    with pytest.raises(ValueError, match="superseded"):
        mark_verified(root, "RBI-OUT-03", "A", "2026-11-22", "5")
    assert _file(root).read_bytes() == before


def test_verify_report_cited_by_includes_overlay_controls(tmp_path):
    root = _repo(tmp_path)
    (root / "overlays" / "bank-types" / "scb.yaml").write_text(
        """id: scb
kind: bank-type
add:
  - id: CTL-GOV-050
    title: Added
    objective: Added by overlay.
    domain: GOV
    clauses: [RBI-OUT-03]
    responsibility: {bank: [A], itsp: [], csp: []}
    automation: manual
    frequency: annual
    evidence_required: [Doc]
    last_reviewed: 2026-11-22
    severity: low
    severity_rationale: x
    severity_approved: false
    solution_response: y
modify:
  - control_id: CTL-GOV-001
    set: {clauses: [RBI-OUT-01, RBI-OUT-03]}
not_applicable: []
""")
    rows = {r["clause_id"]: r for r in verify_report(load_repo(root))}
    assert rows["RBI-OUT-03"]["cited_by"] == ["CTL-GOV-001", "CTL-GOV-002", "CTL-GOV-050"]
    assert rows["RBI-OUT-01"]["cited_by"] == ["CTL-GOV-001"]
