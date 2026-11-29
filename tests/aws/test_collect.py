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
    assert SUBSET <= {r.control_id for r in bad}
    assert any(r.control_id == "CTL-DL-002" for r in good)  # moto has no member-account Organizations semantics
    for cid in ("CTL-LOG-001", "CTL-LOG-002", "CTL-VUL-001", "CTL-INC-001", "CTL-DLC-001"):
        assert any(r.control_id == cid and r.result != "error" for r in good), cid


def test_assumed_credentials_reach_custodian(local_aws, tmp_path, monkeypatch):
    import bccm.aws.collect as mod

    seen, assumed = [], []

    class Spy:
        def client(self, name, *a, **k):
            c = local_aws.client(name, *a, **k)
            if name == "sts":
                orig = c.assume_role

                def assume(**kw):
                    out = orig(**kw)
                    assumed.append(out["Credentials"])
                    return out
                c.assume_role = assume
            return c

    monkeypatch.setattr(mod, "run_custodian", lambda repo, acct, en, env, *a: seen.append(env) or [])
    collect_aws(_repo(), _profile(tmp_path, ["111111111111"]), LocalStore(tmp_path / "s"), base_session=Spy(),
                workdir=tmp_path / "w")
    assert len(seen) == 1 and assumed
    env, creds = seen[0], assumed[0]
    assert env["AWS_ACCESS_KEY_ID"] == creds["AccessKeyId"] != "testing"
    assert env["AWS_SECRET_ACCESS_KEY"] == creds["SecretAccessKey"]
    assert env["AWS_SESSION_TOKEN"] == creds["SessionToken"]
    assert env["AWS_DEFAULT_REGION"]
    assert "AWS_SECURITY_TOKEN" not in env


def test_unexpected_exceptions_become_errors_and_run_is_still_written(local_aws, tmp_path, monkeypatch):
    import bccm.aws.collect as mod

    def boom(*a, **k):
        raise KeyError("Parents")

    monkeypatch.setitem(mod.COLLECTORS, "org-region-guardrail", boom)
    monkeypatch.setattr(mod, "run_custodian", boom)
    store = LocalStore(tmp_path / "s")
    meta = collect_aws(_repo(), _profile(tmp_path, ["111111111111"]), store, base_session=local_aws,
                       workdir=tmp_path / "w")
    assert [m.run_id for m in store.iter_runs()] == [meta.run_id]
    recs = list(store.iter_records())
    dl = [r for r in recs if r.control_id == "CTL-DL-002"]
    assert [r.result for r in dl] == ["error"] and "KeyError" in dl[0].note and len(dl[0].note) <= 300
    assert any(r.collector == "bccm/macie-status" for r in recs)  # other collectors still ran
    assert any(r.result == "error" and "custodian failed" in r.note for r in recs)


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


def test_endpoint_settings_reach_custodian_but_credential_sources_do_not(local_aws, tmp_path, monkeypatch):
    """`bccm collect aws` passes no extra_env: custodian must use the same endpoints as the native collectors."""
    import os

    import bccm.aws.collect as mod

    seen = []
    endpoint = os.environ["AWS_ENDPOINT_URL"]
    monkeypatch.setenv("AWS_ENDPOINT_URL_SECURITYHUB", endpoint)
    monkeypatch.setenv("AWS_CA_BUNDLE", "/etc/bank-ca.pem")
    monkeypatch.setenv("AWS_USE_FIPS_ENDPOINT", "false")
    cfg = tmp_path / "aws-config"
    cfg.write_text("[profile operator]\nregion = ap-south-1\n")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", "/home/op/.aws/credentials")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(cfg))
    monkeypatch.setenv("AWS_PROFILE", "operator")
    # Ambient credential sources (ECS/Fargate task role, IRSA web identity): if any reached custodian it
    # could fall back to the collector host's own role and check the wrong account.
    ambient = {"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials/x",
               "AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://169.254.170.23/v1/credentials",
               "AWS_CONTAINER_AUTHORIZATION_TOKEN": "tok",
               "AWS_WEB_IDENTITY_TOKEN_FILE": "/var/run/secrets/token",
               "AWS_ROLE_ARN": "arn:aws:iam::999999999999:role/collector-host"}
    for k, v in ambient.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(mod, "run_custodian", lambda repo, acct, en, env, *a: seen.append(env) or [])
    collect_aws(_repo(), _profile(tmp_path, ["111111111111"]), LocalStore(tmp_path / "s"),
                base_session=boto3.Session(region_name="ap-south-1"),
                workdir=tmp_path / "w")
    assert seen, [r.note for r in LocalStore(tmp_path / "s").iter_records()][:2]  # collection got as far as custodian
    env = seen[0]
    assert env["AWS_ENDPOINT_URL"] == endpoint and env["AWS_ENDPOINT_URL_SECURITYHUB"] == endpoint
    assert env["AWS_CA_BUNDLE"] == "/etc/bank-ca.pem" and env["AWS_USE_FIPS_ENDPOINT"] == "false"
    dropped = {"AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE", "AWS_PROFILE", "AWS_SECURITY_TOKEN", *ambient}
    assert os.environ["AWS_SECURITY_TOKEN"]  # set in the parent by tests/conftest.py
    leaked = dropped & set(env)
    assert not leaked, leaked
    assert env["AWS_ACCESS_KEY_ID"] != "testing"
