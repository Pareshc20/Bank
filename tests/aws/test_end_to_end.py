"""End-to-end AWS evidence flow against a moto server, driven through the CLI.

An Organization with two member accounts: one seeded with violations (open security group,
unencrypted EBS volume, a bucket in us-east-1), one clean. Then:
collect aws -> evidence import -> gap-report -> evidence-index -> grc-export --redacted.
"""
from __future__ import annotations

import csv
import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import boto3
import pytest
import yaml
from click.testing import CliRunner
from openpyxl import load_workbook

from bccm.cli import main
from bccm.evidence.manual import MANIFEST_COLUMNS
from bccm.evidence.store import LocalStore
from bccm.status import STATUS_WORDS
from test_redact import FORBIDDEN, KEY, PORTAL, scan_text

pytestmark = pytest.mark.e2e

ROOT = Path(__file__).resolve().parents[2]
# The three automated controls asserted on, narrowed to policies that run once or per Indian region
# (the full DL-001 set runs per non-Indian region, which is ~36 custodian runs per policy).
KEEP = {
    "CTL-NET-001": ["ctl-net-001-sg-open-ingress", "ctl-net-001-s3-public"],
    "CTL-KMS-001": ["ctl-kms-001-ebs-unencrypted", "ctl-kms-001-s3-no-default-encryption"],
    "CTL-DL-001": ["ctl-dl-001-s3-outside-india"],
}
MANUAL = "CTL-GOV-001"


def _repo_copy(dst: Path) -> Path:
    """The real repo, with AWS mappings that run anything narrowed to KEEP."""
    shutil.copytree(ROOT, dst, ignore=shutil.ignore_patterns(
        ".git", "tests", "portal", "out", "node_modules", "__pycache__", ".superpowers", "*.egg-info"))
    for p in sorted((dst / "mappings" / "aws").glob("*.yaml")):
        m = yaml.safe_load(p.read_text())
        if m["control_id"] in KEEP:
            keep = KEEP[m["control_id"]]
            m["custodian_policies"] = keep
            m["policy_regions"] = {k: v for k, v in (m.get("policy_regions") or {}).items() if k in keep}
            p.write_text(yaml.safe_dump(m, sort_keys=False))
        elif m.get("custodian_policies") or m.get("collectors"):
            p.unlink()
    return dst


def _seed(endpoint: str) -> tuple[str, str]:
    """Organization with a violating and a clean member account. Returns (bad, good) account IDs."""
    kw = dict(endpoint_url=endpoint, aws_access_key_id="testing", aws_secret_access_key="testing")
    org = boto3.client("organizations", region_name="us-east-1", **kw)
    org.create_organization(FeatureSet="ALL")
    bad, good = (org.create_account(Email=f"{n}@example.com", AccountName=n)["CreateAccountStatus"]["AccountId"]
                 for n in ("bad", "good"))
    sts = boto3.client("sts", region_name="us-east-1", **kw)

    def member(account: str) -> boto3.session.Session:
        c = sts.assume_role(RoleArn=f"arn:aws:iam::{account}:role/OrganizationAccountAccessRole",
                            RoleSessionName="seed")["Credentials"]
        return boto3.session.Session(aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"],
                                     aws_session_token=c["SessionToken"])

    s = member(bad)
    ec2 = s.client("ec2", region_name="ap-south-1", endpoint_url=endpoint)
    sg = ec2.create_security_group(GroupName="open-ssh", Description="open ssh")["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    ec2.create_volume(Size=1, AvailabilityZone="ap-south-1a", Encrypted=False)
    s.client("s3", region_name="us-east-1", endpoint_url=endpoint).create_bucket(Bucket="bad-bucket-us-east-1")

    s = member(good)
    s.client("ec2", region_name="ap-south-1", endpoint_url=endpoint).create_volume(
        Size=1, AvailabilityZone="ap-south-1a", Encrypted=True)
    s3 = s.client("s3", region_name="ap-south-1", endpoint_url=endpoint)
    s3.create_bucket(Bucket="good-bucket-mumbai", CreateBucketConfiguration={"LocationConstraint": "ap-south-1"})
    s3.put_public_access_block(Bucket="good-bucket-mumbai", PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_encryption(Bucket="good-bucket-mumbai", ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
    return bad, good


def _statuses_in(xlsx: Path) -> list[str]:
    """Every value in a 'Status' column of any sheet with a header row."""
    out = []
    for ws in load_workbook(xlsx):
        rows = list(ws.iter_rows(values_only=True))
        for i, row in enumerate(rows):
            if "Status" in row and ("Control ID" in row or "ID" in row):
                col = row.index("Status")
                out += [r[col] for r in rows[i + 1:] if r and len(r) > col and r[0]]
                break
    return out


def test_aws_end_to_end(moto_reset, custodian_env, tmp_path, monkeypatch):
    bad, good = _seed(moto_reset)
    repo = _repo_copy(tmp_path / "repo")
    prof = yaml.safe_load((repo / "profiles" / "examples" / "scb-aws-payments.yaml").read_text())
    prof["in_scope_accounts"] = [bad, good]
    profile = tmp_path / "profile.yaml"
    profile.write_text(yaml.safe_dump(prof))
    # The operator's shell: moto endpoint, fake creds, and a dead proxy for anything that ignores the endpoint.
    for k, v in custodian_env.items():
        if k.startswith("AWS_") or "proxy" in k.lower():
            monkeypatch.setenv(k, v)
    store_dir = tmp_path / "store"
    st, base, run = str(store_dir), ["--repo", str(repo)], CliRunner()

    def cli(*args):
        res = run.invoke(main, base + list(args))
        assert res.exit_code == 0, (args, res.output, res.exception)
        return res

    # 1. collect
    cli("collect", "aws", str(profile), "--store", st)
    recs = list(LocalStore(store_dir).iter_records())
    assert {r.account for r in recs} == {bad, good}
    errors = [(r.control_id, r.account, r.region, r.policy_id, r.note) for r in recs if r.result == "error"]
    assert not errors, errors
    for cid in KEEP:
        assert any(r.control_id == cid and r.account == bad and r.result == "fail" for r in recs), cid
        good_recs = [r for r in recs if r.control_id == cid and r.account == good]
        assert good_recs and {r.result for r in good_recs} == {"pass"}, cid
    for r in recs:
        if r.result in ("pass", "fail"):
            assert r.raw_artefact_uri and r.raw_artefact_sha256

    # 2. manual attestation
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "policy.pdf").write_bytes(b"%PDF board policy")
    today = datetime.now(timezone.utc).date().isoformat()
    manifest = docs / "manifest.csv"
    with manifest.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(MANIFEST_COLUMNS)
        w.writerow([MANUAL, "policy.pdf", "Board-approved cloud policy", "CISO", today, "A. Rao", today])
    cli("evidence", "import", str(profile), str(manifest), "--store", st)

    # 3-5. reports, all redacted
    monkeypatch.setenv("BCCM_REDACTION_KEY", KEY)
    cli("gap-report", str(profile), "--store", st, "-o", str(tmp_path / "gap.xlsx"), "--redacted")
    cli("evidence-index", str(profile), "--store", st, "-o", str(tmp_path / "idx.xlsx"), "--redacted")
    cli("grc-export", str(profile), "--store", st, "-o", str(tmp_path / "grc"), "--redacted")
    gap, idx, grc = tmp_path / "gap-redacted.xlsx", tmp_path / "idx-redacted.xlsx", tmp_path / "grc-redacted"

    controls = {r["id"]: r["status"] for r in csv.DictReader((grc / "controls.csv").open(encoding="utf-8"))}
    for cid in KEEP:
        assert controls[cid] == "fail", (cid, controls[cid])
    assert controls[MANUAL] == "attested"
    assert set(controls.values()) <= set(STATUS_WORDS)

    gap_statuses = _statuses_in(gap)
    assert gap_statuses and set(gap_statuses) <= set(STATUS_WORDS), set(gap_statuses)
    assert {"fail"} <= set(gap_statuses)

    # Redacted outputs: Task 8 regex scan over every file, and no account ID in any form.
    for out in (gap, idx, *sorted(grc.iterdir())):
        t = scan_text(out) if out.suffix == ".xlsx" else out.read_text(encoding="utf-8")
        assert t, out
        hits = [p.pattern for p in FORBIDDEN if p.search(t)]
        assert not hits, (out, hits)
        assert bad not in t and good not in t, out

    # Redacted evidence.jsonl imports in the published portal with zero errors.
    script = ("const P=require(process.argv[1]);const fs=require('fs');"
              "const r=P.parseScan(fs.readFileSync(process.argv[2],'utf8'));"
              "console.log(JSON.stringify({e:r.errors,n:r.records.length}))")
    proc = subprocess.run(["node", "-e", script, str(PORTAL), str(grc / "evidence.jsonl")],
                          capture_output=True, text=True, check=True)
    got = json.loads(proc.stdout)
    n_lines = len((grc / "evidence.jsonl").read_text().splitlines())
    assert got["e"] == [] and got["n"] == n_lines > 0

    # Exactly two runs: one collection, one manual import.
    runs = list(LocalStore(store_dir).iter_runs())
    assert sorted(r.kind for r in runs) == ["aws", "manual"]
