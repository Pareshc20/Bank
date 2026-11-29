import shutil
from pathlib import Path

import pytest
import yaml

from bccm.loader import SchemaError, load_repo
from bccm.validate import validate_repo

MINI = Path(__file__).parent / "fixtures" / "mini_repo"
REAL = Path(__file__).resolve().parents[1]


def _repo(tmp_path, mapping_yaml=None, policies=None, name="m.yaml"):
    dst = tmp_path / "repo"
    shutil.copytree(MINI, dst)
    if mapping_yaml is not None:
        d = dst / "mappings" / "aws"
        d.mkdir(parents=True)
        (d / name).write_text(mapping_yaml)
    if policies is not None:
        # policy file is named after the control: rule 2 checks a mapping against its control's file
        d = dst / "checks" / "custodian" / "aws"
        d.mkdir(parents=True)
        cid = yaml.safe_load(mapping_yaml)["control_id"]
        (d / f"{cid.lower()}.yml").write_text(policies)
    return dst


def _errors(root):
    return [f.message for f in validate_repo(load_repo(root)) if f.level == "error"]


def _first(tmp_path):
    """The mini repo's manual control."""
    return load_repo(MINI).controls[0]


def _partial():
    return load_repo(MINI).controls[1]


def test_missing_mappings_dir_is_empty():
    assert load_repo(MINI).mappings == {}


def test_mapping_loads_with_policy_regions(tmp_path):
    cid = _partial().id
    a, b = f"{cid.lower()}-a", f"{cid.lower()}-b"
    root = _repo(tmp_path, f"control_id: {cid}\ncloud: aws\ncoverage: partial\ncustodian_policies: [{a}, {b}]\n"
                           f"regions: non-india\npolicy_regions: {{{b}: global}}\n",
                 f"policies:\n- name: {a}\n  resource: aws.ec2\n- name: {b}\n  resource: aws.s3\n")
    m = load_repo(root).mappings[(cid, "aws")]
    assert m.regions_for_policy(a) == "non-india" and m.regions_for_policy(b) == "global"
    assert _errors(root) == []


def test_bad_regions_value_rejected(tmp_path):
    cid = _partial().id
    root = _repo(tmp_path, f"control_id: {cid}\ncloud: aws\ncoverage: none\nregions: mars\n")
    with pytest.raises(SchemaError):
        load_repo(root)


def test_unknown_control_reported(tmp_path):
    root = _repo(tmp_path, "control_id: CTL-ZZ-999\ncloud: aws\ncoverage: none\n")
    assert any("unknown control CTL-ZZ-999" in m for m in _errors(root))


def test_unknown_policy_reported_when_checks_dir_exists(tmp_path):
    cid = _partial().id
    root = _repo(tmp_path, f"control_id: {cid}\ncloud: aws\ncoverage: partial\ncustodian_policies: [nope]\n",
                 f"policies:\n- name: {cid.lower()}-other\n  resource: aws.ec2\n")
    assert any("unknown custodian policy nope" in m for m in _errors(root))


def test_mapped_policies_require_the_control_policy_file(tmp_path):
    """Rule 2: a mapping that lists custodian policies needs checks/custodian/<cloud>/<control>.yml."""
    cid = _partial().id
    root = _repo(tmp_path, f"control_id: {cid}\ncloud: aws\ncoverage: partial\ncustodian_policies: [nope]\n")
    d = root / "checks" / "custodian" / "aws"
    d.mkdir(parents=True)
    (d / "ctl-gov-001.yml").write_text("policies:\n- name: ctl-gov-001-x\n  resource: aws.ec2\n")
    msgs = _errors(root)
    assert any(f"policy file checks/custodian/aws/{cid.lower()}.yml not found" in m for m in msgs), msgs


def test_policy_must_be_in_its_own_control_file(tmp_path):
    cid = _partial().id
    root = _repo(tmp_path, f"control_id: {cid}\ncloud: aws\ncoverage: partial\ncustodian_policies: [ctl-gov-001-x]\n",
                 f"policies:\n- name: {cid.lower()}-y\n  resource: aws.ec2\n")
    (root / "checks" / "custodian" / "aws" / "ctl-gov-001.yml").write_text(
        "policies:\n- name: ctl-gov-001-x\n  resource: aws.ec2\n")
    assert any("unknown custodian policy ctl-gov-001-x" in m for m in _errors(root))


def test_policy_file_required_without_checks_dir(tmp_path):
    cid = _partial().id
    root = _repo(tmp_path, f"control_id: {cid}\ncloud: aws\ncoverage: partial\ncustodian_policies: [nope]\n")
    assert any("not found" in m for m in _errors(root))


def test_mapping_without_policies_needs_no_policy_file(tmp_path):
    cid = _partial().id
    root = _repo(tmp_path, f"control_id: {cid}\ncloud: aws\ncoverage: partial\ncollectors: [macie-status]\n")
    assert _errors(root) == []


def test_unknown_collector_reported(tmp_path):
    cid = _partial().id
    root = _repo(tmp_path, f"control_id: {cid}\ncloud: aws\ncoverage: partial\ncollectors: [nope]\n")
    assert any("unknown collector nope" in m for m in _errors(root))


def test_policy_regions_key_must_be_listed_policy(tmp_path):
    cid = _partial().id
    root = _repo(tmp_path, f"control_id: {cid}\ncloud: aws\ncoverage: partial\ncollectors: [macie-status]\n"
                           "policy_regions: {x: global}\n")
    assert any("policy_regions names x" in m for m in _errors(root))


def test_manual_control_must_have_no_checks_and_coverage_none(tmp_path):
    c = _first(tmp_path)
    assert c.automation == "manual"
    root = _repo(tmp_path, f"control_id: {c.id}\ncloud: aws\ncoverage: partial\ncollectors: [macie-status]\n")
    msgs = _errors(root)
    assert any("manual" in m and "coverage" in m for m in msgs)
    assert any("manual" in m and "policies or collectors" in m for m in msgs)


def test_full_coverage_requires_a_check(tmp_path):
    cid = _partial().id
    root = _repo(tmp_path, f"control_id: {cid}\ncloud: aws\ncoverage: full\n")
    assert any("coverage full requires" in m for m in _errors(root))


def test_duplicate_mapping_rejected(tmp_path):
    cid = _partial().id
    root = _repo(tmp_path, f"control_id: {cid}\ncloud: aws\ncoverage: none\n")
    (root / "mappings" / "aws" / "b.yaml").write_text(f"control_id: {cid}\ncloud: aws\ncoverage: none\n")
    with pytest.raises(SchemaError):
        load_repo(root)


def test_real_repo_mappings_validate():
    repo = load_repo(REAL)
    assert [f for f in validate_repo(repo) if f.level == "error"] == []


def test_every_control_has_aws_mapping():
    repo = load_repo(REAL)
    assert len(repo.controls) == 52
    missing = [c.id for c in repo.controls if (c.id, "aws") not in repo.mappings]
    assert missing == []
    for c in repo.controls:
        m = repo.mappings[(c.id, "aws")]
        if c.automation == "manual":
            assert m.coverage == "none" and m.manual_evidence == c.evidence_required
