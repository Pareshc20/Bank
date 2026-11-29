"""Behaviour tests for the CTL-DL / CTL-NET / CTL-LOG Custodian policies against a moto server.

Each policy finds violations: the test seeds one violating and one compliant resource and asserts
the policy returns exactly the violating one.
"""
from __future__ import annotations

import io
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest
from click.testing import CliRunner
from policy_harness import (
    POLICY_DIR,
    VALIDATE_ONLY,
    all_policy_names,
    policy_names,
    run_policy_file,
    runnable_names,
)

from bccm.cli import main

REPO = Path(__file__).resolve().parents[2]
OUTSIDE = "us-east-1"
INDIA = "ap-south-1"

TESTED = {
    *(f"ctl-dl-001-{t}-outside-india" for t in (
        "ec2", "ebs", "rds", "rds-cluster", "dynamodb-table", "lambda", "efs", "sns", "kinesis",
        "redshift", "secrets-manager", "ecr", "s3")),
    "ctl-dl-003-backup-vault-outside-india",
    "ctl-dl-003-ebs-snapshot-outside-india",
    "ctl-dl-003-rds-snapshot-outside-india",
    "ctl-net-001-sg-open-ingress",
    "ctl-net-001-s3-public",
    "ctl-net-001-rds-public",
    "ctl-net-001-ebs-snapshot-public",
    "ctl-net-002-ec2-in-default-vpc",
    "ctl-log-001-no-multiregion-trail",
    "ctl-log-002-log-group-retention-short",
}

FILES = ["ctl-dl-001", "ctl-dl-003", "ctl-net-001", "ctl-net-002", "ctl-net-003", "ctl-log-001", "ctl-log-002"]


def _file(control: str) -> Path:
    return POLICY_DIR / f"{control}.yml"


def _ids(resources: list[dict], key: str) -> set[str]:
    return {r[key] for r in resources}


def _run(control, region, tmp_path, env, tag="run"):
    path = _file(control)
    return run_policy_file(path, region, tmp_path / f"{control}-{region}-{tag}", env, runnable_names(path))


def _ami(ec2):
    return ec2.describe_images()["Images"][0]["ImageId"]


def _instance(ec2, **kw) -> str:
    return ec2.run_instances(ImageId=_ami(ec2), MinCount=1, MaxCount=1, **kw)["Instances"][0]["InstanceId"]


def _db(rds, name, public=False) -> str:
    rds.create_db_instance(DBInstanceIdentifier=name, Engine="postgres", DBInstanceClass="db.t3.micro",
                           MasterUsername="admin1", MasterUserPassword="password123",
                           AllocatedStorage=20, PubliclyAccessible=public)
    return name


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("index.py", "def handler(e, c):\n    return 1\n")
    return buf.getvalue()


def _seed_dl001(aws, region, tag) -> dict[str, set[str]]:
    """One resource of every moto-testable CTL-DL-001 type in `region` (not SQS, see VALIDATE_ONLY)."""
    ec2 = aws("ec2", region)
    iid = _instance(ec2)
    vol = ec2.create_volume(AvailabilityZone=f"{region}a", Size=1)["VolumeId"]
    vols = {v["VolumeId"] for v in ec2.describe_volumes()["Volumes"]}
    assert vol in vols
    _db(aws("rds", region), f"db-{tag}")
    aws("rds", region).create_db_cluster(DBClusterIdentifier=f"cl-{tag}", Engine="aurora-postgresql",
                                         MasterUsername="admin1", MasterUserPassword="password123")
    aws("dynamodb", region).create_table(
        TableName=f"t-{tag}", KeySchema=[{"AttributeName": "k", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "k", "AttributeType": "S"}], BillingMode="PAY_PER_REQUEST")
    role = aws("iam", region).create_role(
        RoleName=f"r-{tag}", AssumeRolePolicyDocument='{"Version":"2012-10-17","Statement":[]}')["Role"]["Arn"]
    aws("lambda", region).create_function(FunctionName=f"fn-{tag}", Runtime="python3.12", Role=role,
                                          Handler="index.handler", Code={"ZipFile": _zip()})
    fs = aws("efs", region).create_file_system(CreationToken=f"fs-{tag}")["FileSystemId"]
    topic = aws("sns", region).create_topic(Name=f"topic-{tag}")["TopicArn"]
    aws("kinesis", region).create_stream(StreamName=f"s-{tag}", ShardCount=1)
    aws("redshift", region).create_cluster(ClusterIdentifier=f"rs-{tag}", NodeType="dc2.large",
                                           MasterUsername="admin1", MasterUserPassword="Password123")
    aws("secretsmanager", region).create_secret(Name=f"sec-{tag}", SecretString="x")
    aws("ecr", region).create_repository(repositoryName=f"repo-{tag}")
    return {
        "ec2": {iid}, "ebs": vols, "rds": {f"db-{tag}"}, "rds-cluster": {f"cl-{tag}"},
        "dynamodb-table": {f"t-{tag}"}, "lambda": {f"fn-{tag}"}, "efs": {fs}, "sns": {topic},
        "kinesis": {f"s-{tag}"}, "redshift": {f"rs-{tag}"}, "secrets-manager": {f"sec-{tag}"},
        "ecr": {f"repo-{tag}"},
    }


DL001_KEYS = {
    "ec2": "InstanceId", "ebs": "VolumeId", "rds": "DBInstanceIdentifier", "rds-cluster": "DBClusterIdentifier",
    "dynamodb-table": "TableName", "lambda": "FunctionName", "efs": "FileSystemId",
    "sns": "TopicArn", "kinesis": "StreamName", "redshift": "ClusterIdentifier", "secrets-manager": "Name",
    "ecr": "repositoryName",
}


# --- CTL-DL-001 --------------------------------------------------------------------------------

def test_dl001_finds_every_resource_outside_india(aws, custodian_env, tmp_path):
    violating = _seed_dl001(aws, OUTSIDE, "out")
    _seed_dl001(aws, INDIA, "in")  # compliant: never reported by a run scoped to a non-India region
    res = _run("ctl-dl-001", OUTSIDE, tmp_path, custodian_env)
    for t, key in DL001_KEYS.items():
        assert _ids(res[f"ctl-dl-001-{t}-outside-india"], key) == violating[t], t


def test_dl001_s3_finds_buckets_located_outside_india(aws, custodian_env, tmp_path):
    for name, region in (("b-mumbai", "ap-south-1"), ("b-hyderabad", "ap-south-2"), ("b-ireland", "eu-west-1")):
        aws("s3", region).create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": region})
    aws("s3", "us-east-1").create_bucket(Bucket="b-virginia")
    res = _run("ctl-dl-001", INDIA, tmp_path, custodian_env)
    assert _ids(res["ctl-dl-001-s3-outside-india"], "Name") == {"b-virginia", "b-ireland"}


# --- CTL-DL-003 --------------------------------------------------------------------------------

def _seed_dl003(aws, region, tag):
    aws("backup", region).create_backup_vault(BackupVaultName=f"vault-{tag}")
    ec2 = aws("ec2", region)
    vol = ec2.create_volume(AvailabilityZone=f"{region}a", Size=1)["VolumeId"]
    snap = ec2.create_snapshot(VolumeId=vol)["SnapshotId"]
    rds = aws("rds", region)
    _db(rds, f"db-{tag}")
    rds.create_db_snapshot(DBInstanceIdentifier=f"db-{tag}", DBSnapshotIdentifier=f"dbsnap-{tag}")
    return snap


def test_dl003_finds_backups_outside_india(aws, custodian_env, tmp_path):
    # moto pre-creates account-owned snapshots (AMI backing); they are outside India too
    baseline = {s["SnapshotId"] for s in aws("ec2", OUTSIDE).describe_snapshots(OwnerIds=["self"])["Snapshots"]}
    snap = _seed_dl003(aws, OUTSIDE, "out")
    _seed_dl003(aws, INDIA, "in")
    res = _run("ctl-dl-003", OUTSIDE, tmp_path, custodian_env)
    assert _ids(res["ctl-dl-003-backup-vault-outside-india"], "BackupVaultName") == {"vault-out"}
    assert _ids(res["ctl-dl-003-ebs-snapshot-outside-india"], "SnapshotId") == baseline | {snap}
    assert {s["DBSnapshotIdentifier"] for s in res["ctl-dl-003-rds-snapshot-outside-india"]
            if s.get("SnapshotType") == "manual"} == {"dbsnap-out"}


# --- CTL-NET-001 -------------------------------------------------------------------------------

def _sg(ec2, name, perms) -> str:
    gid = ec2.create_security_group(GroupName=name, Description=name)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=perms)
    return gid


def test_net001_sg_open_ingress(aws, custodian_env, tmp_path):
    ec2 = aws("ec2", INDIA)
    ssh = _sg(ec2, "open-ssh", [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                                 "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    v6 = _sg(ec2, "open-v6-all", [{"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}])
    wide = _sg(ec2, "open-range", [{"IpProtocol": "tcp", "FromPort": 0, "ToPort": 1000,
                                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    _sg(ec2, "web", [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                     {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}])
    _sg(ec2, "private", [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                          "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}])
    res = _run("ctl-net-001", INDIA, tmp_path, custodian_env)
    assert _ids(res["ctl-net-001-sg-open-ingress"], "GroupId") == {ssh, v6, wide}


def test_net001_s3_rds_snapshot_public(aws, custodian_env, tmp_path):
    full = {k: True for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")}
    s3 = aws("s3", INDIA)
    loc = {"CreateBucketConfiguration": {"LocationConstraint": INDIA}}
    s3.create_bucket(Bucket="locked", **loc)
    s3.put_public_access_block(Bucket="locked", PublicAccessBlockConfiguration=full)
    s3.create_bucket(Bucket="no-block", **loc)
    s3.create_bucket(Bucket="partial-block", **loc)
    s3.put_public_access_block(Bucket="partial-block",
                               PublicAccessBlockConfiguration={**full, "RestrictPublicBuckets": False})
    s3.create_bucket(Bucket="public-grant", ACL="public-read", **loc)
    s3.put_public_access_block(Bucket="public-grant", PublicAccessBlockConfiguration=full)

    rds = aws("rds", INDIA)
    _db(rds, "db-public", public=True)
    _db(rds, "db-private", public=False)

    ec2 = aws("ec2", INDIA)
    vol = ec2.create_volume(AvailabilityZone=f"{INDIA}a", Size=1)["VolumeId"]
    pub = ec2.create_snapshot(VolumeId=vol)["SnapshotId"]
    ec2.create_snapshot(VolumeId=vol)
    ec2.modify_snapshot_attribute(SnapshotId=pub, Attribute="createVolumePermission",
                                  OperationType="add", GroupNames=["all"])

    res = _run("ctl-net-001", INDIA, tmp_path, custodian_env)
    assert _ids(res["ctl-net-001-s3-public"], "Name") == {"no-block", "partial-block", "public-grant"}
    assert _ids(res["ctl-net-001-rds-public"], "DBInstanceIdentifier") == {"db-public"}
    assert _ids(res["ctl-net-001-ebs-snapshot-public"], "SnapshotId") == {pub}


# --- CTL-NET-002 -------------------------------------------------------------------------------

def test_net002_ec2_in_default_vpc(aws, custodian_env, tmp_path):
    ec2 = aws("ec2", INDIA)
    in_default = _instance(ec2)
    vpc = ec2.create_vpc(CidrBlock="10.10.0.0/16")["Vpc"]["VpcId"]
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock="10.10.1.0/24")["Subnet"]["SubnetId"]
    _instance(ec2, SubnetId=sub)
    res = _run("ctl-net-002", INDIA, tmp_path, custodian_env)
    assert _ids(res["ctl-net-002-ec2-in-default-vpc"], "InstanceId") == {in_default}


# --- CTL-NET-003 -------------------------------------------------------------------------------

def test_net003_internet_facing_alb_scheme_smoke(aws, custodian_env, tmp_path):
    """Partial: with no web ACLs in the region, only internet-facing ALBs are reported.

    The WAF-association half cannot run on moto (see VALIDATE_ONLY), so this policy stays VALIDATE_ONLY.
    """
    ec2 = aws("ec2", INDIA)
    vpc = ec2.create_vpc(CidrBlock="10.20.0.0/16")["Vpc"]["VpcId"]
    subs = [ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.20.{i}.0/24", AvailabilityZone=f"{INDIA}{az}")
            ["Subnet"]["SubnetId"] for i, az in ((1, "a"), (2, "b"))]
    elb = aws("elbv2", INDIA)

    def alb(name, scheme):
        return elb.create_load_balancer(Name=name, Subnets=subs, Scheme=scheme, Type="application")[
            "LoadBalancers"][0]["LoadBalancerArn"]

    bare = alb("public-no-waf", "internet-facing")
    alb("internal", "internal")
    name = "ctl-net-003-alb-internet-facing-no-waf"
    res = run_policy_file(_file("ctl-net-003"), INDIA, tmp_path / "net003", custodian_env, [name])
    assert _ids(res[name], "LoadBalancerArn") == {bare}


# --- CTL-LOG-001 -------------------------------------------------------------------------------

def test_log001_account_without_full_multiregion_trail(aws, custodian_env, tmp_path):
    name = "ctl-log-001-no-multiregion-trail"
    assert len(_run("ctl-log-001", INDIA, tmp_path, custodian_env, "none")[name]) == 1

    s3 = aws("s3", INDIA)
    s3.create_bucket(Bucket="trail-logs", CreateBucketConfiguration={"LocationConstraint": INDIA})
    ct = aws("cloudtrail", INDIA)
    ct.create_trail(Name="partial", S3BucketName="trail-logs", IsMultiRegionTrail=True,
                    IncludeGlobalServiceEvents=True, EnableLogFileValidation=False)
    ct.create_trail(Name="single", S3BucketName="trail-logs", IsMultiRegionTrail=False,
                    IncludeGlobalServiceEvents=True, EnableLogFileValidation=True)
    assert len(_run("ctl-log-001", INDIA, tmp_path, custodian_env, "partial")[name]) == 1

    ct.start_logging(Name="partial")
    ct.start_logging(Name="single")
    assert len(_run("ctl-log-001", INDIA, tmp_path, custodian_env, "partial-logging")[name]) == 1

    ct.create_trail(Name="full", S3BucketName="trail-logs", IsMultiRegionTrail=True,
                    IncludeGlobalServiceEvents=True, EnableLogFileValidation=True)
    assert len(_run("ctl-log-001", INDIA, tmp_path, custodian_env, "full-stopped")[name]) == 1  # not logging

    ct.start_logging(Name="full")
    assert _run("ctl-log-001", INDIA, tmp_path, custodian_env, "full")[name] == []


# --- CTL-LOG-002 -------------------------------------------------------------------------------

def test_log002_log_group_retention_short(aws, custodian_env, tmp_path):
    logs = aws("logs", INDIA)
    for name, days in (("short", 30), ("long", 365), ("edge", 180), ("forever", None)):
        logs.create_log_group(logGroupName=name)
        if days:
            logs.put_retention_policy(logGroupName=name, retentionInDays=days)
    res = _run("ctl-log-002", INDIA, tmp_path, custodian_env)
    assert _ids(res["ctl-log-002-log-group-retention-short"], "logGroupName") == {"short"}


# --- coverage, validation and the read-only lint -----------------------------------------------

def test_every_policy_is_tested_or_declared_validate_only():
    names = all_policy_names()
    for control in FILES:
        assert _file(control).is_file(), control
    assert names, "no policies found"
    assert names <= TESTED | set(VALIDATE_ONLY), sorted(names - TESTED - set(VALIDATE_ONLY))
    assert not TESTED & set(VALIDATE_ONLY)
    expected = {n for c in FILES if _file(c).is_file() for n in policy_names(_file(c))}
    assert TESTED | set(VALIDATE_ONLY) >= expected


@pytest.mark.parametrize("control", FILES)
def test_all_policies_pass_custodian_validate(control):
    path = _file(control)
    assert path.is_file(), path
    proc = subprocess.run(["custodian", "validate", str(path)], capture_output=True, text=True, timeout=300, check=False)
    assert proc.returncode == 0, proc.stdout + proc.stderr


def _repo_copy(tmp_path) -> Path:
    dst = tmp_path / "repo"
    shutil.copytree(REPO, dst, ignore=shutil.ignore_patterns(
        ".git", "node_modules", "out", "tests", "portal", "src", ".superpowers", "*.egg-info", "__pycache__"))
    return dst


def _validate(root):
    return CliRunner().invoke(main, ["--repo", str(root), "validate"])


def test_validate_accepts_repo_policies(tmp_path):
    r = _validate(_repo_copy(tmp_path))
    assert r.exit_code == 0, r.output


def test_validate_rejects_policy_with_actions(tmp_path):
    root = _repo_copy(tmp_path)
    p = root / "checks" / "custodian" / "aws" / "ctl-net-002.yml"
    p.write_text(p.read_text() + "  actions: [delete]\n")
    r = _validate(root)
    assert r.exit_code == 1
    assert "ctl-net-002-ec2-in-default-vpc" in r.output and "actions" in r.output
