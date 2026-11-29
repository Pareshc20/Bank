"""collect_aws orchestration and the `bccm collect aws` command."""
from __future__ import annotations

import dataclasses
from pathlib import Path

import boto3
import pytest
import yaml
from click.testing import CliRunner

from bccm.aws.collect import collect_aws
from bccm.cli import main
from bccm.evidence.store import LocalStore
from bccm.loader import load_profile, load_repo

ROOT = Path(__file__).resolve().parents[2]
PROFILE = ROOT / "profiles" / "examples" / "scb-aws-payments.yaml"


@pytest.fixture
def local_aws(moto_reset, monkeypatch):
    monkeypatch.setenv("AWS_ENDPOINT_URL", moto_reset)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    return boto3.Session(region_name="ap-south-1")


SUBSET = {"CTL-DL-002", "CTL-LOG-001", "CTL-LOG-002", "CTL-VUL-001", "CTL-INC-001", "CTL-DLC-001"}


def _repo():
    """The real repo narrowed to a few mappings, to keep the number of custodian subprocesses small."""
    repo = load_repo(ROOT)
    return dataclasses.replace(repo, mappings={k: m for k, m in repo.mappings.items() if k[0] in SUBSET})


def _profile(tmp_path, accounts):
    d = yaml.safe_load(PROFILE.read_text())
    d["in_scope_accounts"] = accounts
    p = tmp_path / "p.yaml"
    p.write_text(yaml.safe_dump(d))
    return load_profile(p)


def test_collect_writes_single_run_for_all_accounts(local_aws, custodian_env, tmp_path):
    store = LocalStore(tmp_path / "store")
    accts = ["111111111111", "222222222222"]
    meta = collect_aws(_repo(), _profile(tmp_path, accts), store, base_session=local_aws,
                       workdir=tmp_path / "w", extra_env=custodian_env)
    runs = list(store.iter_runs())
    assert len(runs) == 1 and runs[0].run_id == meta.run_id
    assert meta.kind == "aws" and set(meta.accounts) == set(accts)
    assert {"c7n", "bccm"} <= set(meta.tool_versions)
    recs = list(store.iter_records())
    assert {r.account for r in recs} == set(accts)
    assert all(r.run_id == meta.run_id for r in recs)
    assert {"CTL-DL-002", "CTL-LOG-002", "CTL-VUL-001", "CTL-INC-001", "CTL-LOG-001", "CTL-DLC-001"} <= {
        r.control_id for r in recs}
    assert any(r.collector.startswith("custodian/") for r in recs)


def test_assume_role_failure_records_errors_and_continues(local_aws, custodian_env, tmp_path):
    class Flaky:
        def __init__(self, real):
            self.real = real

        def client(self, name, *a, **k):
            c = self.real.client(name, *a, **k)
            if name == "sts":
                orig = c.assume_role

                def assume(**kw):
                    if "111111111111" in kw["RoleArn"]:
                        from botocore.exceptions import ClientError
                        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "AssumeRole")
                    return orig(**kw)
                c.assume_role = assume
            return c

    store = LocalStore(tmp_path / "store")
    collect_aws(_repo(), _profile(tmp_path, ["111111111111", "222222222222"]), store,
                base_session=Flaky(local_aws), workdir=tmp_path / "w", extra_env=custodian_env)
    recs = list(store.iter_records())
    bad = [r for r in recs if r.account == "111111111111"]
    good = [r for r in recs if r.account == "222222222222"]
    assert bad and {r.result for r in bad} == {"error"}
    assert {"CTL-DL-002", "CTL-LOG-001"} <= {r.control_id for r in bad}
    assert any(r.result != "error" for r in good)


def test_cli_rejects_profile_without_aws(tmp_path):
    d = yaml.safe_load(PROFILE.read_text())
    d["clouds"] = ["azure"]
    p = tmp_path / "p.yaml"
    p.write_text(yaml.safe_dump(d))
    r = CliRunner().invoke(main, ["--repo", str(ROOT), "collect", "aws", str(p), "--store", str(tmp_path / "s")])
    assert r.exit_code == 1
    assert "aws" in r.output


def test_cli_rejects_profile_without_accounts(tmp_path):
    d = yaml.safe_load(PROFILE.read_text())
    d["in_scope_accounts"] = []
    p = tmp_path / "p.yaml"
    p.write_text(yaml.safe_dump(d))
    r = CliRunner().invoke(main, ["--repo", str(ROOT), "collect", "aws", str(p), "--store", str(tmp_path / "s")])
    assert r.exit_code == 1
    assert "in_scope_accounts" in r.output
