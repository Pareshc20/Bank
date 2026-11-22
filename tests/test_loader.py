import shutil
from pathlib import Path

import pytest

from bccm.loader import SchemaError, load_profile, load_repo

MINI = Path(__file__).parent / "fixtures" / "mini_repo"


def test_load_mini_repo_counts():
    repo = load_repo(MINI)
    assert len(repo.regulations) == 1
    assert sum(len(r.clauses) for r in repo.regulations) == 3
    assert len(repo.controls) == 2
    assert repo.register_date == "2026-11-22"
    assert set(repo.overlays) == {"scb"}


def test_models_and_lookups():
    repo = load_repo(MINI)
    c = repo.clause("RBI-OUT-02")
    assert c.source_id == "RBI-OUT"
    assert c.applies_to_bank_types == ("scb",)
    assert repo.clause("RBI-OUT-03").applies_to_bank_types == ()
    ctl = repo.control("CTL-GOV-002")
    assert ctl.applies_when_flags == ("payment_data",)
    assert repo.control("CTL-GOV-001").applies_when_flags == ()
    assert ctl.responsibility.itsp == ("R",)
    with pytest.raises(KeyError):
        repo.clause("NOPE-99")
    with pytest.raises(KeyError):
        repo.control("CTL-XX-999")


def test_yaml_dates_become_iso_strings():
    repo = load_repo(MINI)
    c = repo.clause("RBI-OUT-01")
    assert c.effective_from == "2026-04-10"
    assert isinstance(c.effective_from, str)
    assert repo.control("CTL-GOV-001").last_reviewed == "2026-11-22"


def test_schema_error_names_file(tmp_path):
    root = tmp_path / "repo"
    shutil.copytree(MINI, root)
    f = root / "controls" / "gov.yaml"
    f.write_text(f.read_text().replace("automation: manual", "automation: sometimes", 1))
    with pytest.raises(SchemaError) as exc:
        load_repo(root)
    assert exc.value.path.endswith("gov.yaml")
    assert "automation" in exc.value.message


def test_missing_optional_dirs_are_empty(tmp_path):
    root = tmp_path / "repo"
    (root / "registers").mkdir(parents=True)
    shutil.copy(MINI / "registers" / "REGISTER.yaml", root / "registers")
    repo = load_repo(root)
    assert repo.controls == () and repo.regulations == () and repo.overlays == {}


def test_load_profile():
    p = load_profile(MINI / "profiles" / "examples" / "scb-aws-payments.yaml")
    assert p.bank_type == "scb"
    assert p.clouds == ("aws",)
    assert p.as_of_date == "2026-11-22"


def test_invalid_profile_raises(tmp_path):
    f = tmp_path / "p.yaml"
    f.write_text("bank_name: X\nbank_type: nope\n")
    with pytest.raises(SchemaError) as exc:
        load_profile(f)
    assert exc.value.path == str(f)


_OUT03 = "summary: Providers are vetted before onboarding.\n    verification_status: unverified"


def _load_with(tmp_path, replacement):
    dst = tmp_path / "repo"
    shutil.copytree(MINI, dst)
    f = dst / "registers" / "regulations" / "rbi-out.yaml"
    f.write_text(f.read_text().replace(_OUT03, replacement))
    return load_repo(dst)


def test_section_ref_null_rejected_when_verified(tmp_path):
    with pytest.raises(SchemaError, match="section_ref"):
        _load_with(tmp_path, "summary: x\n    section_ref: null\n    verification_status: verified")


def test_section_ref_missing_rejected_when_verified(tmp_path):
    with pytest.raises(SchemaError, match="section_ref"):
        _load_with(tmp_path, "summary: x\n    verification_status: verified")


def test_section_ref_null_allowed_when_superseded_or_unverified(tmp_path):
    _load_with(tmp_path / "a", "summary: x\n    section_ref: null\n    verification_status: superseded")
    _load_with(tmp_path / "b", "summary: x\n    section_ref: null\n    verification_status: unverified")


def test_section_ref_present_allowed_when_verified(tmp_path):
    _load_with(tmp_path, "summary: x\n    section_ref: Para 3\n    verification_status: verified\n"
                         "    verified_by: Counsel\n    verified_on: 2026-11-01")


_VERIFIED = "summary: x\n    section_ref: Para 3\n    verification_status: verified"


@pytest.mark.parametrize("extra,field", [
    ("\n    verified_on: 2026-11-01", "verified_by"),
    ("\n    verified_by: ''\n    verified_on: 2026-11-01", "verified_by"),
    ("\n    verified_by: Counsel", "verified_on"),
    ("\n    verified_by: Counsel\n    verified_on: null", "verified_on"),
    ("\n    verified_by: Counsel\n    verified_on: '2026/11/01'", "verified_on"),
])
def test_verified_clause_schema_requires_verifier_and_iso_date(tmp_path, extra, field):
    with pytest.raises(SchemaError, match=field):
        _load_with(tmp_path, _VERIFIED + extra)


def test_localisation_exceptions_loaded_and_validated(tmp_path):
    assert load_repo(MINI).localisation_exceptions == ()
    dst = tmp_path / "repo"
    shutil.copytree(MINI, dst)
    f = dst / "registers" / "localisation_exceptions.yaml"
    f.write_text("exceptions:\n  - service: DNS\n    clouds: [aws]\n    position: p\n"
                 "    verification_status: unverified\n")
    repo = load_repo(dst)
    assert repo.localisation_exceptions == (
        {"service": "DNS", "clouds": ["aws"], "position": "p", "verification_status": "unverified"},)
    f.write_text("exceptions:\n  - service: DNS\n    clouds: [ibm]\n    position: p\n"
                 "    verification_status: unverified\n")
    with pytest.raises(SchemaError) as ei:
        load_repo(dst)
    assert ei.value.path == str(f)


def test_real_localisation_exceptions_loaded():
    repo = load_repo(Path(__file__).parent.parent)
    assert len(repo.localisation_exceptions) == 4
    assert all(e["verification_status"] == "unverified" for e in repo.localisation_exceptions)
