"""Custodian runner and normaliser (moto server; subprocess env points at it)."""
from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import pytest
from c7n.version import version as C7N_VERSION

from bccm.aws import custodian_runner as cr
from bccm.aws.custodian_runner import INDIAN_REGIONS, regions_for, run_custodian
from bccm.evidence.store import LocalStore
from bccm.mappings import Mapping
from bccm.model import Repo

ROOT = Path(__file__).resolve().parents[2]
EBS = "ctl-kms-001-ebs-unencrypted"
ACCT = "111122223333"


def make_repo(policies=(EBS,), regions="india", policy_regions=None) -> Repo:
    m = Mapping(control_id="CTL-KMS-001", cloud="aws", custodian_policies=tuple(policies), collectors=(),
                regions=regions, manual_evidence=(), coverage="full", note="", path="x",
                policy_regions=policy_regions or {})
    return Repo(root=ROOT, register_date="2026-01-01", regulations=(), controls=(), overlays={},
                mappings={("CTL-KMS-001", "aws"): m})


def go(repo, env, tmp_path, enabled=("ap-south-1",)):
    store = LocalStore(tmp_path / "store")
    recs = run_custodian(repo, ACCT, enabled, env, store, "20261129T112500Z", tmp_path / "work")
    return recs, store


def test_regions_for_scopes():
    en = ("ap-south-1", "ap-south-2", "us-east-1", "eu-west-1")
    assert INDIAN_REGIONS == ("ap-south-1", "ap-south-2")
    assert regions_for("global", en) == ("us-east-1",)
    assert regions_for("india", en) == ("ap-south-1", "ap-south-2")
    assert regions_for("india", ("us-east-1",)) == ()
    assert regions_for("non-india", en) == ("us-east-1", "eu-west-1")
    assert regions_for("all", en) == en


def test_empty_result_writes_pass_record(custodian_env, tmp_path):
    recs, _ = go(make_repo(), custodian_env, tmp_path)
    assert len(recs) == 1
    r = recs[0]
    assert (r.result, r.resource_id, r.region, r.account) == ("pass", None, "ap-south-1", ACCT)
    assert (r.control_id, r.cloud, r.policy_id, r.run_id) == ("CTL-KMS-001", "aws", EBS, "20261129T112500Z")
    assert r.collector == f"custodian/{C7N_VERSION}"
    assert r.raw_artefact_uri and r.raw_artefact_sha256
    r.validate()


def test_violations_write_fail_per_resource(custodian_env, aws, tmp_path):
    ec2 = aws("ec2")
    ids = {ec2.create_volume(AvailabilityZone="ap-south-1a", Size=1, Encrypted=False)["VolumeId"]
           for _ in range(2)}
    ec2.create_volume(AvailabilityZone="ap-south-1a", Size=1, Encrypted=True)
    recs, _ = go(make_repo(), custodian_env, tmp_path)
    assert {r.result for r in recs} == {"fail"}
    assert {r.resource_id for r in recs} == ids
    assert all(r.raw_artefact_sha256 for r in recs)


def test_raw_artefact_hash_matches_bytes(custodian_env, aws, tmp_path):
    aws("ec2").create_volume(AvailabilityZone="ap-south-1a", Size=1, Encrypted=False)
    recs, store = go(make_repo(), custodian_env, tmp_path)
    data = store.read_raw(recs[0].raw_artefact_uri)
    assert hashlib.sha256(data).hexdigest() == recs[0].raw_artefact_sha256
    obj = json.loads(data)
    assert set(obj) == {"resources", "metadata"} and len(obj["resources"]) == 1
    assert data == json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def test_region_failure_records_error_and_continues(custodian_env, tmp_path, monkeypatch):
    real = subprocess.run

    def flaky(cmd, **kw):
        if "ap-south-2" in cmd:
            return subprocess.CompletedProcess(cmd, 1, "", "boom\nAuthFailure: region not opted in")
        return real(cmd, **kw)

    monkeypatch.setattr(cr.subprocess, "run", flaky)
    recs, _ = go(make_repo(), custodian_env, tmp_path, ("ap-south-2", "ap-south-1"))
    by = {r.region: r for r in recs}
    assert by["ap-south-2"].result == "error"
    assert by["ap-south-2"].note == "AuthFailure: region not opted in"
    assert by["ap-south-2"].raw_artefact_uri is None
    assert by["ap-south-1"].result == "pass"
    assert len(recs) == 2
    for r in recs:
        r.validate()


def test_access_denied_in_log_is_error_not_pass(custodian_env, tmp_path, monkeypatch):
    def fake(cmd, **kw):
        out = Path(cmd[cmd.index("-s") + 1]) / EBS
        out.mkdir(parents=True)
        (out / "resources.json").write_text("[]")
        (out / "metadata.json").write_text("{}")
        (out / "custodian-run.log").write_text("ok\nERROR An error occurred (AccessDenied) when calling X\n")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(cr.subprocess, "run", fake)
    recs, _ = go(make_repo(), custodian_env, tmp_path)
    assert [r.result for r in recs] == ["error"]
    assert "AccessDenied" in recs[0].note and len(recs[0].note) <= 300


def test_access_denied_in_stderr_with_resources_keeps_fails_plus_error(custodian_env, tmp_path, monkeypatch):
    def fake(cmd, **kw):
        out = Path(cmd[cmd.index("-s") + 1]) / EBS
        out.mkdir(parents=True)
        (out / "resources.json").write_text('[{"VolumeId": "vol-1"}]')
        (out / "metadata.json").write_text("{}")
        return subprocess.CompletedProcess(cmd, 0, "", "x is not authorized to perform y")

    monkeypatch.setattr(cr.subprocess, "run", fake)
    recs, _ = go(make_repo(), custodian_env, tmp_path)
    assert sorted(r.result for r in recs) == ["error", "fail"]


def test_runner_always_uses_dryrun(custodian_env, tmp_path, monkeypatch):
    calls = []

    def fake(cmd, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 1, "", "stop")

    monkeypatch.setattr(cr.subprocess, "run", fake)
    repo = make_repo(("ctl-kms-001-ebs-unencrypted", "ctl-kms-001-s3-no-default-encryption"),
                     policy_regions={"ctl-kms-001-s3-no-default-encryption": "global"})
    go(repo, custodian_env, tmp_path, ("ap-south-1", "ap-south-2", "us-east-1"))
    assert len(calls) == 3  # ebs x 2 india regions + s3 x us-east-1
    for c in calls:
        assert "--dryrun" in c and c[c.index("--cache-period") + 1] == "0" and "-p" in c
    assert {c[c.index("-r") + 1] for c in calls} == {"ap-south-1", "ap-south-2", "us-east-1"}


def test_corrupt_json_output_is_one_error_record_and_continues(custodian_env, tmp_path, monkeypatch):
    def fake(cmd, **kw):
        region = cmd[cmd.index("-r") + 1]
        out = Path(cmd[cmd.index("-s") + 1]) / EBS
        out.mkdir(parents=True)
        (out / "resources.json").write_text("[{trunc" if region == "ap-south-1" else "[]")
        (out / "metadata.json").write_text("{}")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(cr.subprocess, "run", fake)
    recs, _ = go(make_repo(), custodian_env, tmp_path, ("ap-south-1", "ap-south-2"))
    by = {r.region: r for r in recs}
    assert len(recs) == 2
    assert by["ap-south-1"].result == "error" and "not valid JSON" in by["ap-south-1"].note
    assert by["ap-south-2"].result == "pass"


def test_corrupt_metadata_json_is_error(custodian_env, tmp_path, monkeypatch):
    def fake(cmd, **kw):
        out = Path(cmd[cmd.index("-s") + 1]) / EBS
        out.mkdir(parents=True)
        (out / "resources.json").write_text("[]")
        (out / "metadata.json").write_text("{")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(cr.subprocess, "run", fake)
    recs, _ = go(make_repo(), custodian_env, tmp_path)
    assert [r.result for r in recs] == ["error"]


@pytest.mark.parametrize("marker", ["ExpiredToken", "InvalidClientTokenId", "AuthFailure", "OptInRequired"])
def test_credential_and_opt_in_errors_are_denials(marker):
    assert marker in cr.DENIAL_MARKERS
    assert cr._first_denial(f"ok\nAn error occurred ({marker}) when calling DescribeVolumes\n")
