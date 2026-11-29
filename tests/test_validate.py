import shutil
from pathlib import Path

import pytest
from click.testing import CliRunner

from bccm.cli import main
from bccm.loader import load_repo
from bccm.validate import validate_repo

MINI = Path(__file__).parent / "fixtures" / "mini_repo"


def _copy(tmp_path):
    dst = tmp_path / "repo"
    shutil.copytree(MINI, dst)
    return dst


def _sub(path, old, new):
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new, 1))


def _findings(root):
    return validate_repo(load_repo(root))


def _reg(root):
    return root / "registers" / "regulations" / "rbi-out.yaml"


def _ctl(root):
    return root / "controls" / "gov.yaml"


def _errors(root):
    return [f for f in _findings(root) if f.level == "error"]


def test_clean_mini_repo_has_no_findings():
    assert validate_repo(load_repo(MINI)) == []


def test_unknown_clause_reference_reported_with_file(tmp_path):
    root = _copy(tmp_path)
    _sub(_ctl(root), "clauses: [RBI-OUT-01]", "clauses: [RBI-OUT-99]")
    errs = _errors(root)
    assert len(errs) == 1
    f = errs[0]
    assert f.path == str(_ctl(root))
    assert f.subject_id == "CTL-GOV-001"
    assert "RBI-OUT-99" in f.message


def test_duplicate_clause_id_rejected(tmp_path):
    root = _copy(tmp_path)
    _sub(_reg(root), "id: RBI-OUT-02", "id: RBI-OUT-01")
    errs = _errors(root)
    assert any(f.subject_id == "RBI-OUT-01" and "duplicate" in f.message for f in errs)


def test_duplicate_control_id_rejected(tmp_path):
    root = _copy(tmp_path)
    _sub(_ctl(root), "id: CTL-GOV-002", "id: CTL-GOV-001")
    errs = _errors(root)
    assert any(f.subject_id == "CTL-GOV-001" and "duplicate" in f.message for f in errs)


def test_bad_id_pattern_rejected(tmp_path):
    root = _copy(tmp_path)
    # schema permits these in the mini fixture only if patterns are loose; build repo in memory
    repo = load_repo(root)
    from dataclasses import replace

    reg = repo.regulations[0]
    bad = replace(reg.clauses[0], id="rbi-out-1")
    reg2 = replace(reg, clauses=(bad,) + reg.clauses[1:])
    ctl = replace(repo.controls[0], id="CTL-GOV-1")
    repo2 = replace(repo, regulations=(reg2,), controls=(ctl,) + repo.controls[1:])
    msgs = [(f.subject_id, f.message) for f in validate_repo(repo2) if f.level == "error"]
    assert any(s == "rbi-out-1" and "pattern" in m for s, m in msgs)
    assert any(s == "CTL-GOV-1" and "pattern" in m for s, m in msgs)


def test_secondary_source_url_rejected(tmp_path):
    root = _copy(tmp_path)
    _sub(_reg(root), "https://www.rbi.org.in/Scripts/BS_ViewMasDirections.aspx", "https://taxguru.in/rbi/x")
    errs = _errors(root)
    assert len(errs) == 1
    assert errs[0].subject_id == "RBI-OUT"
    assert "taxguru.in" in errs[0].message


def test_lookalike_host_rejected(tmp_path):
    root = _copy(tmp_path)
    _sub(_reg(root), "https://www.rbi.org.in/", "https://evilrbi.org.in/")
    assert len(_errors(root)) == 1


def test_verified_clause_requires_verifier_and_date(tmp_path):
    # the schema now rejects this at load time; validate_repo still guards in-memory repos
    from dataclasses import replace

    repo = load_repo(MINI)
    reg = repo.regulations[0]
    c3 = replace(reg.clauses[2], verification_status="verified", section_ref="Para 1")
    repo2 = replace(repo, regulations=(replace(reg, clauses=reg.clauses[:2] + (c3,)),))
    errs = [f for f in validate_repo(repo2) if f.level == "error"]
    assert len(errs) == 1
    assert errs[0].subject_id == "RBI-OUT-03"
    assert "verified_by" in errs[0].message and "verified_on" in errs[0].message


def test_superseded_clause_needs_resolving_superseded_by(tmp_path):
    root = _copy(tmp_path)
    _sub(_reg(root), "summary: Providers are vetted before onboarding.\n    verification_status: unverified",
         "summary: Providers are vetted before onboarding.\n    verification_status: superseded")
    errs = _errors(root)
    assert any(f.subject_id == "RBI-OUT-03" and "superseded_by" in f.message for f in errs)
    _sub(_reg(root), "verification_status: superseded", "verification_status: superseded\n    superseded_by: RBI-OUT-77")
    errs = _errors(root)
    assert any(f.subject_id == "RBI-OUT-03" and "RBI-OUT-77" in f.message for f in errs)


def _supersede(root, clause_id, target):
    text = _reg(root).read_text()
    head, rest = text.split(f"id: {clause_id}\n", 1)
    rest = rest.replace(
        "verification_status: unverified",
        f"verification_status: superseded\n    superseded_by: {target}", 1)
    _reg(root).write_text(head + f"id: {clause_id}\n" + rest)


def test_control_citing_only_superseded_clauses_fails(tmp_path):
    root = _copy(tmp_path)
    _supersede(root, "RBI-OUT-01", "RBI-OUT-02")  # CTL-GOV-001 cites only RBI-OUT-01
    errs = _errors(root)
    assert any(f.subject_id == "CTL-GOV-001" and "superseded" in f.message for f in errs)


def test_control_citing_superseded_clause_without_replacement_fails(tmp_path):
    root = _copy(tmp_path)
    _supersede(root, "RBI-OUT-02", "RBI-OUT-01")  # CTL-GOV-002 cites 02 and 03, not 01
    errs = _errors(root)
    assert len(errs) == 1
    f = errs[0]
    assert (f.subject_id, f.path) == ("CTL-GOV-002", str(_ctl(root)))
    assert "RBI-OUT-02" in f.message and "RBI-OUT-01" in f.message


def test_control_citing_superseded_clause_and_replacement_warns(tmp_path):
    root = _copy(tmp_path)
    _supersede(root, "RBI-OUT-02", "RBI-OUT-03")  # CTL-GOV-002 cites both
    fs = _findings(root)
    assert [f for f in fs if f.level == "error"] == []
    warns = [f for f in fs if f.level == "warning"]
    assert len(warns) == 1
    assert warns[0].subject_id == "CTL-GOV-002"
    assert "RBI-OUT-02" in warns[0].message


def test_superseded_by_requires_superseded_status(tmp_path):
    root = _copy(tmp_path)
    _sub(_reg(root), "summary: Providers are vetted before onboarding.\n    verification_status: unverified",
         "summary: Providers are vetted before onboarding.\n    superseded_by: RBI-OUT-02\n"
         "    verification_status: unverified")
    errs = _errors(root)
    assert len(errs) == 1
    assert errs[0].subject_id == "RBI-OUT-03"
    assert "superseded_by" in errs[0].message and "unverified" in errs[0].message


def test_two_accountable_parties_rejected(tmp_path):
    root = _copy(tmp_path)
    _sub(_ctl(root), "responsibility: {bank: [A, R], itsp: [], csp: []}",
         "responsibility: {bank: [A], itsp: [A], csp: []}")
    errs = _errors(root)
    assert len(errs) == 1 and errs[0].subject_id == "CTL-GOV-001"
    assert "accountable" in errs[0].message


def test_no_accountable_party_rejected(tmp_path):
    root = _copy(tmp_path)
    _sub(_ctl(root), "responsibility: {bank: [A, R], itsp: [], csp: []}",
         "responsibility: {bank: [R], itsp: [], csp: []}")
    assert len(_errors(root)) == 1


def test_overlay_unknown_control_reported(tmp_path):
    root = _copy(tmp_path)
    (root / "overlays" / "bank-types" / "scb.yaml").write_text(
        "id: scb\nkind: bank-type\nadd: []\n"
        "modify:\n  - control_id: CTL-GOV-009\n    set: {severity: low}\n"
        "not_applicable:\n  - control_id: CTL-GOV-008\n    reason: x\n    clause_ref: y\n"
    )
    errs = _errors(root)
    assert {f.subject_id for f in errs} == {"scb"}
    assert any("CTL-GOV-009" in f.message for f in errs)
    assert any("CTL-GOV-008" in f.message for f in errs)
    assert all(f.path.endswith("scb.yaml") for f in errs)


def test_overlay_may_target_overlay_added_control(tmp_path):
    root = _copy(tmp_path)
    (root / "overlays" / "bank-types" / "scb.yaml").write_text(
        """id: scb
kind: bank-type
add:
  - id: CTL-GOV-050
    title: Added
    objective: Added by overlay.
    domain: GOV
    clauses: [RBI-OUT-01]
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
  - control_id: CTL-GOV-050
    set: {severity: medium}
not_applicable: []
"""
    )
    assert _findings(root) == []


def test_cli_validate_clean_exits_zero():
    r = CliRunner().invoke(main, ["--repo", str(MINI), "validate"])
    assert r.exit_code == 0, r.output


def test_cli_validate_error_prints_line_and_exits_one(tmp_path):
    root = _copy(tmp_path)
    _sub(_ctl(root), "clauses: [RBI-OUT-01]", "clauses: [RBI-OUT-99]")
    r = CliRunner().invoke(main, ["--repo", str(root), "validate"])
    assert r.exit_code == 1
    assert f"ERROR {_ctl(root)} CTL-GOV-001:" in r.output
    assert "RBI-OUT-99" in r.output


def test_cli_validate_schema_error_exits_one(tmp_path):
    root = _copy(tmp_path)
    _sub(_ctl(root), "severity: high", "severity: bogus")
    r = CliRunner().invoke(main, ["--repo", str(root), "validate"])
    assert r.exit_code == 1
    assert "ERROR" in r.output


# --- overlay modifications are validated (final-fixes #2) ---

def _scb_modify(root, set_yaml):
    p = root / "overlays" / "bank-types" / "scb.yaml"
    p.write_text("id: scb\nkind: bank-type\nadd: []\n"
                 f"modify:\n  - control_id: CTL-GOV-001\n    set: {set_yaml}\nnot_applicable: []\n")
    return p


@pytest.mark.parametrize("set_yaml,needle", [
    ("{severity: critical}", "critical"),
    ("{clauses: [NOPE-01]}", "NOPE-01"),
    ("{responsibility: {bank: [A], itsp: [A], csp: []}}", "accountable"),
    ("{effective_from: '2030/01/01'}", "2030/01/01"),
    ("{responsibility: {bank: [A]}}", "itsp"),
    ("{applies_when: {workload_flags: [nonsense]}}", "nonsense"),
    ("{applies_when_flags: [payment_data]}", "applies_when_flags"),
    ("{id: CTL-GOV-009}", "id"),
])
def test_overlay_modify_is_validated(tmp_path, set_yaml, needle):
    root = _copy(tmp_path)
    p = _scb_modify(root, set_yaml)
    errs = _errors(root)
    assert errs, "expected an error"
    assert all(f.path == str(p) and f.subject_id == "CTL-GOV-001" for f in errs)
    assert any(needle in f.message and "scb" in f.message for f in errs), [f.message for f in errs]


def test_overlay_modify_superseded_clause_without_replacement(tmp_path):
    root = _copy(tmp_path)
    _supersede(root, "RBI-OUT-03", "RBI-OUT-02")
    p = _scb_modify(root, "{clauses: [RBI-OUT-03]}")
    errs = _errors(root)
    assert len(errs) == 1
    assert (errs[0].path, errs[0].subject_id) == (str(p), "CTL-GOV-001")
    assert "RBI-OUT-03" in errs[0].message and "RBI-OUT-02" in errs[0].message


def test_overlay_modify_with_yaml_names_is_clean(tmp_path):
    root = _copy(tmp_path)
    _scb_modify(root, "{applies_when: {workload_flags: [personal_data]}, "
                      "responsibility: {bank: [R], itsp: [A], csp: []}, effective_from: 2027-01-01, "
                      "clauses: [RBI-OUT-01, RBI-OUT-02]}")
    assert _findings(root) == []


# --- rule 8: custodian policies are read-only and named after their control ---

def _policy_file(root, text, name="ctl-gov-001.yml", cloud="aws"):
    d = root / "checks" / "custodian" / cloud
    d.mkdir(parents=True, exist_ok=True)
    p = d / name
    p.write_text(text)
    return p


def test_read_only_pull_policies_are_clean(tmp_path):
    root = _copy(tmp_path)
    _policy_file(root, "policies:\n- name: ctl-gov-001-a\n  resource: aws.ec2\n"
                       "- name: ctl-gov-001-b\n  resource: aws.s3\n  mode: {type: pull}\n")
    assert _findings(root) == []


@pytest.mark.parametrize("extra,needle", [
    ("  actions: [delete]\n", "actions"),
    ("  actions: []\n", "actions"),
    ("  mode: {type: periodic, schedule: 'rate(1 day)'}\n", "mode"),
    ("  mode: {}\n", "mode"),
])
def test_policy_with_actions_or_non_pull_mode_rejected(tmp_path, extra, needle):
    root = _copy(tmp_path)
    p = _policy_file(root, "policies:\n- name: ctl-gov-001-a\n  resource: aws.ec2\n" + extra)
    errs = _errors(root)
    assert len(errs) == 1
    assert errs[0].path == str(p) and errs[0].subject_id == "ctl-gov-001-a"
    assert needle in errs[0].message


def test_policy_name_must_start_with_file_control_id(tmp_path):
    root = _copy(tmp_path)
    _policy_file(root, "policies:\n- name: ctl-gov-002-a\n  resource: aws.ec2\n"
                       "- name: ctl-gov-0011\n  resource: aws.ec2\n")
    errs = _errors(root)
    assert sorted(f.subject_id for f in errs) == ["ctl-gov-0011", "ctl-gov-002-a"]
    assert all("ctl-gov-001" in f.message for f in errs)


def test_policy_file_name_must_be_control_id(tmp_path):
    root = _copy(tmp_path)
    p = _policy_file(root, "policies:\n- name: misc-a\n  resource: aws.ec2\n", name="misc.yml", cloud="azure")
    errs = _errors(root)
    assert len(errs) == 1 and errs[0].path == str(p) and "control ID" in errs[0].message


def test_unreadable_policy_file_rejected(tmp_path):
    root = _copy(tmp_path)
    p = _policy_file(root, "policies: [unclosed\n")
    errs = _errors(root)
    assert len(errs) == 1 and errs[0].path == str(p)
