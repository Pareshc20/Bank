import shutil
from pathlib import Path

import pytest
import yaml

from bccm import __version__
from bccm.cli import main
from bccm.loader import load_profile, load_repo
from bccm.resolver import ResolveConflict, resolve

from click.testing import CliRunner

MINI = Path(__file__).parent / "fixtures" / "mini_repo"
REAL = Path(__file__).parent.parent


def _copy(tmp_path):
    dst = tmp_path / "repo"
    shutil.copytree(MINI, dst)
    return dst


def _overlay(root, rel, data):
    p = root / "overlays" / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    base = {"id": p.stem, "kind": "activity", "add": [], "modify": [], "not_applicable": []}
    base.update(data)
    p.write_text(yaml.safe_dump(base))


def _profile(root, **over):
    p = root / "profiles" / "examples" / "scb-aws-payments.yaml"
    d = yaml.safe_load(p.read_text())
    d.update(over)
    d["as_of_date"] = str(d["as_of_date"])
    p.write_text(yaml.safe_dump(d))
    return load_profile(p)


def _run(root, **over):
    profile = _profile(root, **over)
    return resolve(load_repo(root), profile)


def _ids(items):
    return {s.control.id for s in items}


def test_baseline_scb_profile_resolves_all_applicable(tmp_path):
    r = _run(_copy(tmp_path))
    assert _ids(r.current) == {"CTL-GOV-001", "CTL-GOV-002"}
    assert r.upcoming == ()
    assert r.module_version == __version__
    assert r.register_date == load_repo(MINI).register_date
    assert all(s.has_unverified for s in r.current)


def test_workload_flag_filters_controls(tmp_path):
    r = _run(_copy(tmp_path), workload_flags=["personal_data"])
    assert _ids(r.current) == {"CTL-GOV-001"}


def test_effective_date_equal_to_as_of_is_current(tmp_path):
    r = _run(_copy(tmp_path), as_of_date="2026-04-10")
    gov2 = next(s for s in r.current if s.control.id == "CTL-GOV-002")
    assert gov2.effective_from == "2026-04-10"


def test_future_effective_date_is_upcoming(tmp_path):
    r = _run(_copy(tmp_path), as_of_date="2026-04-09")
    assert _ids(r.upcoming) == {"CTL-GOV-001", "CTL-GOV-002"}
    assert r.current == ()


def test_null_clause_date_keeps_control_current(tmp_path):
    root = _copy(tmp_path)
    reg = root / "registers" / "regulations" / "rbi-out.yaml"
    text = reg.read_text().replace("    effective_from: 2026-04-10\n", "", 1)
    text = text.replace("section_ref: null\n", "section_ref: null\n", 1)
    text += "  - id: RBI-OUT-09\n    title: Future\n    summary: s\n    effective_from: 2099-01-01\n    applies_to: {bank_types: [scb]}\n    verification_status: unverified\n"
    reg.write_text(text)
    ctl = root / "controls" / "gov.yaml"
    ctl.write_text(ctl.read_text().replace("clauses: [RBI-OUT-01]", "clauses: [RBI-OUT-01, RBI-OUT-09]"))
    r = _run(root)
    gov1 = next(s for s in r.current if s.control.id == "CTL-GOV-001")
    assert gov1.effective_from is None


def _kms(clause="RBI-SEB-01"):
    return {
        "id": "CTL-KMS-004", "title": "SEBI control", "objective": "o", "domain": "KMS",
        "clauses": [clause], "responsibility": {"bank": ["A"], "itsp": [], "csp": []},
        "automation": "manual", "frequency": "annual", "evidence_required": ["x"],
        "last_reviewed": "2026-11-22", "severity": "high", "severity_rationale": "r",
        "severity_approved": False, "solution_response": "s",
    }


def _with_sebi(root):
    _overlay(root, "activities/sebi-qualified-re.yaml", {"add": [_kms()]})
    reg = root / "registers" / "regulations" / "sebi.yaml"
    reg.write_text(yaml.safe_dump({
        "source_id": "SEBI-X", "title": "SEBI", "issuer": "SEBI", "circular_no": None,
        "issue_date": "2025-11-11", "official_url": "https://www.sebi.gov.in/x",
        "clauses": [{
            "id": "RBI-SEB-01", "title": "t", "summary": "s",
            "applies_to": {"bank_types": ["scb"], "activities": ["sebi-qualified-re"]},
            "verification_status": "unverified",
        }],
    }))


def test_activity_overlay_adds_control_and_activity_clause_applies(tmp_path):
    root = _copy(tmp_path)
    _with_sebi(root)
    r = _run(root, activities=["sebi-qualified-re"])
    assert "CTL-KMS-004" in _ids(r.current)


def test_sebi_clause_ignored_without_activity(tmp_path):
    root = _copy(tmp_path)
    _with_sebi(root)
    r = _run(root)
    assert "CTL-KMS-004" not in _ids(r.current + r.upcoming)


def test_not_applicable_recorded_with_reason(tmp_path):
    root = _copy(tmp_path)
    _overlay(root, "activities/a.yaml", {"not_applicable": [
        {"control_id": "CTL-GOV-001", "reason": "out of scope", "clause_ref": "RBI-OUT-01"}]})
    r = _run(root, activities=["a"])
    assert "CTL-GOV-001" not in _ids(r.current)
    assert r.not_applicable == ({"control_id": "CTL-GOV-001", "reason": "out of scope",
                                 "clause_ref": "RBI-OUT-01", "overlay": "a"},)


def test_conflicting_modify_raises(tmp_path):
    root = _copy(tmp_path)
    _overlay(root, "activities/a.yaml", {"modify": [{"control_id": "CTL-GOV-001", "set": {"severity": "low"}}]})
    _overlay(root, "activities/b.yaml", {"modify": [{"control_id": "CTL-GOV-001", "set": {"severity": "medium"}}]})
    with pytest.raises(ResolveConflict) as ei:
        _run(root, activities=["a", "b"])
    assert ei.value.control_id == "CTL-GOV-001"
    assert set(ei.value.overlays) == {"a", "b"}


def test_identical_modify_is_fine_and_applied(tmp_path):
    root = _copy(tmp_path)
    m = {"modify": [{"control_id": "CTL-GOV-001", "set": {"severity": "low", "evidence_required": ["Y"]}}]}
    _overlay(root, "activities/a.yaml", m)
    _overlay(root, "activities/b.yaml", m)
    r = _run(root, activities=["a", "b"])
    c = next(s.control for s in r.current if s.control.id == "CTL-GOV-001")
    assert c.severity == "low" and c.evidence_required == ("Y",)


def test_modify_unknown_field_raises(tmp_path):
    root = _copy(tmp_path)
    _overlay(root, "activities/a.yaml", {"modify": [{"control_id": "CTL-GOV-001", "set": {"bogus": 1}}]})
    with pytest.raises(ValueError, match="a.*bogus"):
        _run(root, activities=["a"])


def test_modify_after_not_applicable_raises(tmp_path):
    root = _copy(tmp_path)
    _overlay(root, "activities/a.yaml", {"not_applicable": [
        {"control_id": "CTL-GOV-001", "reason": "r", "clause_ref": "RBI-OUT-01"}]})
    _overlay(root, "activities/b.yaml", {"modify": [{"control_id": "CTL-GOV-001", "set": {"severity": "low"}}]})
    with pytest.raises(ResolveConflict) as ei:
        _run(root, activities=["a", "b"])
    assert set(ei.value.overlays) == {"a", "b"}
    # reverse order too
    with pytest.raises(ResolveConflict):
        _run(root, activities=["b", "a"])


def test_unknown_bank_type_overlay_raises(tmp_path):
    with pytest.raises(KeyError, match="no overlay for bank type sfb"):
        _run(_copy(tmp_path), bank_type="sfb")


def test_missing_activity_overlay_raises(tmp_path):
    with pytest.raises(KeyError, match="no overlay for activity zzz"):
        _run(_copy(tmp_path), activities=["zzz"])


def test_real_example_profile():
    repo = load_repo(REAL)
    profile = load_profile(REAL / "profiles" / "examples" / "scb-aws-payments.yaml")
    r = resolve(repo, profile)
    assert "CTL-DL-001" in _ids(r.current)
    assert "CTL-PRIV-002" in _ids(r.upcoming)
    assert {"CTL-CON-002", "CTL-DLC-002"} <= _ids(r.current)
    assert "CTL-KMS-004" not in _ids(r.current + r.upcoming)
    assert "CTL-AUD-003" not in _ids(r.current + r.upcoming)


def test_cli_resolve_prints_counts_and_lines():
    res = CliRunner().invoke(main, ["--repo", str(REAL), "resolve",
                                    str(REAL / "profiles/examples/scb-aws-payments.yaml")])
    assert res.exit_code == 0, res.output
    for word in ("current", "upcoming", "not_applicable", "unverified"):
        assert word in res.output
    assert "CTL-DL-001  current" in res.output
    assert "CTL-PRIV-002  upcoming" in res.output


def test_modify_uses_yaml_names_mapped_to_fields(tmp_path):
    root = _copy(tmp_path)
    _overlay(root, "activities/a.yaml", {"modify": [{"control_id": "CTL-GOV-001", "set": {
        "applies_when": {"workload_flags": ["personal_data"]},
        "responsibility": {"bank": ["R"], "itsp": ["A"], "csp": []},
        "effective_from": "2027-01-01"}}]})
    r = _run(root, activities=["a"])
    c = next(s.control for s in r.upcoming if s.control.id == "CTL-GOV-001")
    assert c.applies_when_flags == ("personal_data",)
    assert (c.responsibility.bank, c.responsibility.itsp) == (("R",), ("A",))
    assert c.effective_from == "2027-01-01"


def test_modify_dataclass_field_name_rejected(tmp_path):
    root = _copy(tmp_path)
    _overlay(root, "activities/a.yaml", {"modify": [
        {"control_id": "CTL-GOV-001", "set": {"applies_when_flags": ["payment_data"]}}]})
    with pytest.raises(ValueError, match="a.*applies_when_flags"):
        _run(root, activities=["a"])


def test_modify_invalid_value_rejected(tmp_path):
    root = _copy(tmp_path)
    _overlay(root, "activities/a.yaml", {"modify": [{"control_id": "CTL-GOV-001", "set": {"severity": "critical"}}]})
    with pytest.raises(ValueError, match="a.*CTL-GOV-001.*critical"):
        _run(root, activities=["a"])


def test_superseded_clause_excluded_from_scope(tmp_path):
    root = _copy(tmp_path)
    p = root / "registers" / "regulations" / "rbi-out.yaml"
    d = yaml.safe_load(p.read_text())
    for c in d["clauses"]:
        if c["id"] == "RBI-OUT-03":
            c.update(verification_status="superseded", superseded_by="RBI-OUT-02")
    p.write_text(yaml.safe_dump(d))
    r = _run(root)
    gov2 = next(s for s in r.current + r.upcoming if s.control.id == "CTL-GOV-002")
    assert [cl.id for cl in gov2.clauses] == ["RBI-OUT-02"]
