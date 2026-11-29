"""Behaviour tests for the CTL-IAM / CTL-KMS / CTL-INC / CTL-VUL / CTL-BCP Custodian policies (moto server).

Each policy finds violations: the test seeds violating and compliant resources and asserts the policy
returns exactly the violating ones. State that no AWS API can set (root MFA, credential last-used
dates, CloudHSM cluster state) is seeded directly in moto's in-process backend.
"""
from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from moto.cloudhsmv2.models import cloudhsmv2_backends
from moto.core import DEFAULT_ACCOUNT_ID
from moto.core.responses import ActionResult
from moto.iam.models import AccessKeyLastUsed, iam_backends
from moto.iam.responses import IamResponse
from policy_harness import (
    POLICY_DIR,
    assert_policy_coverage,
    policy_names,
    run_policy_file,
    runnable_names,
)
from test_policies_dl_net_log import FILES as DL_NET_LOG_FILES

INDIA = "ap-south-1"

TESTED = {
    "ctl-iam-001-console-user-no-mfa",
    "ctl-iam-002-policy-allows-all",
    "ctl-iam-003-root-no-mfa",
    "ctl-iam-003-root-access-keys",
    "ctl-iam-005-unused-credentials",
    "ctl-kms-001-ebs-unencrypted",
    "ctl-kms-001-rds-unencrypted",
    "ctl-kms-001-efs-unencrypted",
    "ctl-kms-001-s3-no-default-encryption",
    "ctl-kms-002-alb-http-listener-no-redirect",
    "ctl-kms-002-alb-tls-policy-below-1-2",
    "ctl-kms-002-s3-allows-non-tls",
    "ctl-kms-003-cmk-rotation-disabled",
    "ctl-kms-004-no-active-cloudhsm",
    "ctl-inc-001-guardduty-disabled",
    "ctl-inc-001-securityhub-disabled",
    "ctl-bcp-001-backup-copy-outside-india",
    "ctl-bcp-002-rds-backups-disabled",
}

FILES = ["ctl-iam-001", "ctl-iam-002", "ctl-iam-003", "ctl-iam-005", "ctl-kms-001", "ctl-kms-002",
         "ctl-kms-003", "ctl-kms-004", "ctl-inc-001", "ctl-vul-002", "ctl-bcp-001", "ctl-bcp-002"]

NOW = datetime.now(UTC)


def _file(control: str) -> Path:
    return POLICY_DIR / f"{control}.yml"


def _ids(resources: list[dict], key: str) -> set[str]:
    return {r[key] for r in resources}


def _run(control, tmp_path, env, tag="run", path=None):
    path = path or _file(control)
    return run_policy_file(path, INDIA, tmp_path / f"{control}-{tag}", env, runnable_names(path))


def _iam_backend():
    return iam_backends[DEFAULT_ACCOUNT_ID]["aws"]


@pytest.fixture
def fresh_credential_report(monkeypatch):
    """moto stamps every credential report as generated in 2015, so c7n would regenerate it and sleep
    10 s on every credential filter; report it as generated now (the moto server runs in-process)."""
    def get_credential_report(self):
        return ActionResult({"Content": self.backend.get_credential_report(), "ReportFormat": "text/csv",
                             "GeneratedTime": NOW.strftime("%Y-%m-%dT%H:%M:%SZ")})
    monkeypatch.setattr(IamResponse, "get_credential_report", get_credential_report)


def _days_ago(n: int) -> datetime:
    return (NOW - timedelta(days=n)).replace(tzinfo=None)


# --- CTL-IAM-001 -------------------------------------------------------------------------------

def _user(iam, name, password=False):
    iam.create_user(UserName=name)
    if password:
        iam.create_login_profile(UserName=name, Password="Pa55word!x")


def test_iam001_console_user_without_mfa(aws, custodian_env, tmp_path, fresh_credential_report):
    iam = aws("iam")
    _user(iam, "console-no-mfa", password=True)
    _user(iam, "console-mfa", password=True)
    serial = iam.create_virtual_mfa_device(VirtualMFADeviceName="m1")["VirtualMFADevice"]["SerialNumber"]
    iam.enable_mfa_device(UserName="console-mfa", SerialNumber=serial,
                          AuthenticationCode1="123456", AuthenticationCode2="654321")
    _user(iam, "api-only")
    iam.generate_credential_report()
    res = _run("ctl-iam-001", tmp_path, custodian_env)
    assert _ids(res["ctl-iam-001-console-user-no-mfa"], "UserName") == {"console-no-mfa"}


# --- CTL-IAM-002 -------------------------------------------------------------------------------

def _policy(iam, name, *statements):
    iam.create_policy(PolicyName=name,
                      PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": list(statements)}))


def test_iam002_customer_policy_allowing_all(aws, custodian_env, tmp_path):
    iam = aws("iam")
    _policy(iam, "star", {"Effect": "Allow", "Action": "*", "Resource": "*"})
    _policy(iam, "star-list", {"Effect": "Allow", "Action": ["*"], "Resource": ["*"]},
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"})
    _policy(iam, "conditional", {"Effect": "Allow", "Action": "*", "Resource": "*",
                                 "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}})
    _policy(iam, "narrow", {"Effect": "Allow", "Action": "s3:*", "Resource": "*"})
    _policy(iam, "deny-all", {"Effect": "Deny", "Action": "*", "Resource": "*"})
    res = _run("ctl-iam-002", tmp_path, custodian_env)
    # AWS-managed AdministratorAccess (also * on *) is not customer-managed and is not reported
    assert _ids(res["ctl-iam-002-policy-allows-all"], "PolicyName") == {"star", "star-list"}


# --- CTL-IAM-003 -------------------------------------------------------------------------------

def test_iam003_root_mfa_and_access_keys(aws, custodian_env, tmp_path):
    summary = _iam_backend().account_summary
    summary._account_mfa_enabled, summary._account_access_keys_present = 0, 0
    res = _run("ctl-iam-003", tmp_path, custodian_env, "no-mfa")
    assert len(res["ctl-iam-003-root-no-mfa"]) == 1
    assert res["ctl-iam-003-root-access-keys"] == []

    summary._account_mfa_enabled, summary._account_access_keys_present = 1, 1
    res = _run("ctl-iam-003", tmp_path, custodian_env, "keys")
    assert res["ctl-iam-003-root-no-mfa"] == []
    assert len(res["ctl-iam-003-root-access-keys"]) == 1


# --- CTL-IAM-005 -------------------------------------------------------------------------------

def _seed_iam005(iam) -> set[str]:
    """Users with credentials of every age; returns the names that have a credential unused > 90 days."""
    users = _iam_backend().users

    def key(user, created_days=0, used_days=None, active=True):
        kid = iam.create_access_key(UserName=user)["AccessKey"]["AccessKeyId"]
        if not active:
            iam.update_access_key(UserName=user, AccessKeyId=kid, Status="Inactive")
        k = next(k for k in users[user].access_keys if k.access_key_id == kid)
        k.create_date = _days_ago(created_days)
        if used_days is not None:
            k.last_used = AccessKeyLastUsed(timestamp=_days_ago(used_days), service="s3", region=INDIA)

    def pw_user(name, created_days, used_days=None):
        _user(iam, name, password=True)
        users[name].create_date = _days_ago(created_days)  # moto reports this as password_last_changed
        users[name].password_last_used = None if used_days is None else _days_ago(used_days)

    pw_user("pw-stale", 400, used_days=120)
    pw_user("pw-fresh", 400, used_days=10)
    pw_user("pw-never-used-old", 120)
    pw_user("pw-never-used-new", 5)
    for name in ("key-ancient", "key-stale", "key-fresh", "key-never-used-old", "key-never-used-new",
                 "key-inactive-old", "key-mixed", "nothing"):
        _user(iam, name)
        users[name].create_date = _days_ago(400)
    key("key-ancient", created_days=300, used_days=200)
    key("key-stale", created_days=300, used_days=120)
    key("key-fresh", created_days=300, used_days=5)
    key("key-never-used-old", created_days=120)
    key("key-never-used-new", created_days=5)
    key("key-inactive-old", created_days=300, used_days=200, active=False)
    key("key-mixed", created_days=300, used_days=3)
    key("key-mixed", created_days=300, used_days=200, active=False)  # stale key is already disabled
    iam.generate_credential_report()
    return {"pw-stale", "pw-never-used-old", "key-ancient", "key-stale", "key-never-used-old"}


def test_iam005_unused_credentials(aws, custodian_env, tmp_path, fresh_credential_report):
    expected = _seed_iam005(aws("iam"))
    res = _run("ctl-iam-005", tmp_path, custodian_env)
    assert _ids(res["ctl-iam-005-unused-credentials"], "UserName") == expected


def test_iam005_threshold_is_a_policy_variable(aws, custodian_env, tmp_path, fresh_credential_report):
    text = _file("ctl-iam-005").read_text(encoding="utf-8")
    assert "unused_days: &unused_days 90" in text
    copy = tmp_path / "policy" / "ctl-iam-005.yml"
    copy.parent.mkdir()
    copy.write_text(text.replace("unused_days: &unused_days 90", "unused_days: &unused_days 150"))
    _seed_iam005(aws("iam"))
    res = _run("ctl-iam-005", tmp_path, custodian_env, "150", path=copy)
    # at 150 days only the active key last used 200 days ago is still unused for too long
    assert _ids(res["ctl-iam-005-unused-credentials"], "UserName") == {"key-ancient"}


# --- CTL-KMS-001 -------------------------------------------------------------------------------

def _db(rds, name, **kw) -> str:
    rds.create_db_instance(DBInstanceIdentifier=name, Engine="postgres", DBInstanceClass="db.t3.micro",
                           MasterUsername="admin1", MasterUserPassword="password123", AllocatedStorage=20, **kw)
    return name


def test_kms001_unencrypted_storage(aws, custodian_env, tmp_path):
    ec2 = aws("ec2", INDIA)
    plain = ec2.create_volume(AvailabilityZone=f"{INDIA}a", Size=1)["VolumeId"]
    ec2.create_volume(AvailabilityZone=f"{INDIA}a", Size=1, Encrypted=True)
    rds = aws("rds", INDIA)
    _db(rds, "db-plain", StorageEncrypted=False)
    _db(rds, "db-enc", StorageEncrypted=True)
    efs = aws("efs", INDIA)
    fs_plain = efs.create_file_system(CreationToken="plain", Encrypted=False)["FileSystemId"]
    efs.create_file_system(CreationToken="enc", Encrypted=True)
    s3 = aws("s3", INDIA)
    loc = {"CreateBucketConfiguration": {"LocationConstraint": INDIA}}
    s3.create_bucket(Bucket="b-plain", **loc)
    for name, rule in (("b-sse-s3", {"SSEAlgorithm": "AES256"}),
                       ("b-sse-kms", {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": "alias/aws/s3"})):
        s3.create_bucket(Bucket=name, **loc)
        s3.put_bucket_encryption(Bucket=name, ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": rule}]})
    res = _run("ctl-kms-001", tmp_path, custodian_env)
    assert _ids(res["ctl-kms-001-ebs-unencrypted"], "VolumeId") == {plain}
    assert _ids(res["ctl-kms-001-rds-unencrypted"], "DBInstanceIdentifier") == {"db-plain"}
    assert _ids(res["ctl-kms-001-efs-unencrypted"], "FileSystemId") == {fs_plain}
    assert _ids(res["ctl-kms-001-s3-no-default-encryption"], "Name") == {"b-plain"}


# --- CTL-KMS-002 -------------------------------------------------------------------------------

def _albs(aws):
    ec2 = aws("ec2", INDIA)
    vpc = ec2.create_vpc(CidrBlock="10.30.0.0/16")["Vpc"]["VpcId"]
    subs = [ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.30.{i}.0/24", AvailabilityZone=f"{INDIA}{az}")
            ["Subnet"]["SubnetId"] for i, az in ((1, "a"), (2, "b"))]
    tg = aws("elbv2", INDIA).create_target_group(Name="tg", Protocol="HTTP", Port=80, VpcId=vpc)[
        "TargetGroups"][0]["TargetGroupArn"]
    cert = aws("acm", INDIA).request_certificate(DomainName="example.com")["CertificateArn"]
    return subs, tg, cert


def test_kms002_alb_listeners(aws, custodian_env, tmp_path):
    subs, tg, cert = _albs(aws)
    elb = aws("elbv2", INDIA)
    redirect = [{"Type": "redirect", "RedirectConfig": {"Protocol": "HTTPS", "Port": "443",
                                                        "StatusCode": "HTTP_301"}}]
    forward = [{"Type": "forward", "TargetGroupArn": tg}]

    def alb(name, *listeners):
        arn = elb.create_load_balancer(Name=name, Subnets=subs, Type="application")["LoadBalancers"][0][
            "LoadBalancerArn"]
        for proto, port, actions, policy in listeners:
            kw = {"Certificates": [{"CertificateArn": cert}], "SslPolicy": policy} if proto == "HTTPS" else {}
            elb.create_listener(LoadBalancerArn=arn, Protocol=proto, Port=port, DefaultActions=actions, **kw)
        return arn

    modern = "ELBSecurityPolicy-TLS13-1-2-2021-06"
    alb("good", ("HTTP", 80, redirect, None), ("HTTPS", 443, forward, modern))
    http_forward = alb("http-forward", ("HTTP", 80, forward, None), ("HTTPS", 443, forward, modern))
    old_tls = alb("old-tls", ("HTTP", 80, redirect, None), ("HTTPS", 443, forward, "ELBSecurityPolicy-2016-08"))
    tls11 = alb("tls11", ("HTTPS", 443, forward, "ELBSecurityPolicy-TLS-1-1-2017-01"))
    tls10_13 = alb("tls13-1-0", ("HTTPS", 443, forward, "ELBSecurityPolicy-TLS13-1-0-2021-06"))
    alb("fs12", ("HTTPS", 443, forward, "ELBSecurityPolicy-FS-1-2-Res-2020-10"))
    alb("tls12", ("HTTPS", 8443, forward, "ELBSecurityPolicy-TLS-1-2-Ext-2018-06"))
    res = _run("ctl-kms-002", tmp_path, custodian_env)
    assert _ids(res["ctl-kms-002-alb-http-listener-no-redirect"], "LoadBalancerArn") == {http_forward}
    assert _ids(res["ctl-kms-002-alb-tls-policy-below-1-2"], "LoadBalancerArn") == {old_tls, tls11, tls10_13}


def _bucket_policy(s3, bucket, *statements):
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": list(statements)}))


def test_kms002_s3_allows_non_tls(aws, custodian_env, tmp_path):
    s3 = aws("s3", INDIA)
    loc = {"CreateBucketConfiguration": {"LocationConstraint": INDIA}}
    insecure = {"Bool": {"aws:SecureTransport": "false"}}

    def deny(bucket, action):
        return {"Sid": "DenyInsecure", "Effect": "Deny", "Principal": "*", "Action": action,
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"], "Condition": insecure}

    for b in ("tls-s3-star", "tls-star", "tls-list", "no-policy", "deny-put-only", "allow-only"):
        s3.create_bucket(Bucket=b, **loc)
    _bucket_policy(s3, "tls-s3-star", deny("tls-s3-star", "s3:*"))
    _bucket_policy(s3, "tls-star", {**deny("tls-star", "*"), "Principal": {"AWS": "*"}})
    _bucket_policy(s3, "tls-list", {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                                    "Action": "s3:GetObject", "Resource": "arn:aws:s3:::tls-list/*"},
                   deny("tls-list", ["s3:*"]))
    _bucket_policy(s3, "deny-put-only", deny("deny-put-only", "s3:PutObject"))
    _bucket_policy(s3, "allow-only", {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                                      "Action": "s3:*", "Resource": "arn:aws:s3:::allow-only/*"})
    res = _run("ctl-kms-002", tmp_path, custodian_env)
    assert _ids(res["ctl-kms-002-s3-allows-non-tls"], "Name") == {"no-policy", "deny-put-only", "allow-only"}


# --- CTL-KMS-003 -------------------------------------------------------------------------------

def test_kms003_cmk_rotation_disabled(aws, custodian_env, tmp_path):
    kms = aws("kms", INDIA)

    def key(**kw) -> str:
        return kms.create_key(**kw)["KeyMetadata"]["KeyId"]

    rotating = key()
    kms.enable_key_rotation(KeyId=rotating)
    not_rotating = key()
    disabled = key()
    kms.disable_key(KeyId=disabled)
    key(KeySpec="RSA_2048", KeyUsage="SIGN_VERIFY")  # asymmetric keys cannot rotate automatically
    key(Origin="EXTERNAL")  # imported key material cannot rotate automatically
    res = _run("ctl-kms-003", tmp_path, custodian_env)
    assert _ids(res["ctl-kms-003-cmk-rotation-disabled"], "KeyId") == {not_rotating}


# --- CTL-KMS-004 -------------------------------------------------------------------------------

def test_kms004_no_active_cloudhsm_cluster(aws, custodian_env, tmp_path):
    name = "ctl-kms-004-no-active-cloudhsm"
    assert len(_run("ctl-kms-004", tmp_path, custodian_env, "none")[name]) == 1

    ec2 = aws("ec2", INDIA)
    vpc = ec2.create_vpc(CidrBlock="10.40.0.0/16")["Vpc"]["VpcId"]
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock="10.40.1.0/24", AvailabilityZone=f"{INDIA}a")["Subnet"]["SubnetId"]
    cid = aws("cloudhsmv2", INDIA).create_cluster(HsmType="hsm1.medium", SubnetIds=[sub])["Cluster"]["ClusterId"]
    cluster = cloudhsmv2_backends[DEFAULT_ACCOUNT_ID][INDIA].clusters[cid]
    cluster.state = "UNINITIALIZED"
    assert len(_run("ctl-kms-004", tmp_path, custodian_env, "uninitialized")[name]) == 1

    cluster.state = "ACTIVE"
    assert _run("ctl-kms-004", tmp_path, custodian_env, "active")[name] == []


# --- CTL-INC-001 -------------------------------------------------------------------------------

def test_inc001_guardduty_and_securityhub(aws, custodian_env, tmp_path):
    gd, sh = "ctl-inc-001-guardduty-disabled", "ctl-inc-001-securityhub-disabled"
    res = _run("ctl-inc-001", tmp_path, custodian_env, "none")
    assert len(res[gd]) == 1 and len(res[sh]) == 1

    guardduty = aws("guardduty", INDIA)
    det = guardduty.create_detector(Enable=False)["DetectorId"]
    assert len(_run("ctl-inc-001", tmp_path, custodian_env, "gd-off")[gd]) == 1

    guardduty.update_detector(DetectorId=det, Enable=True)
    aws("securityhub", INDIA).enable_security_hub()
    res = _run("ctl-inc-001", tmp_path, custodian_env, "on")
    assert res[gd] == [] and res[sh] == []


# --- CTL-BCP-001 -------------------------------------------------------------------------------

def test_bcp001_backup_copy_outside_india(aws, custodian_env, tmp_path):
    backup = aws("backup", INDIA)
    acct = DEFAULT_ACCOUNT_ID

    def vault_arn(region, name="dr"):
        return f"arn:aws:backup:{region}:{acct}:backup-vault:{name}"

    def plan(name, *copy_regions_per_rule):
        rules = [{"RuleName": f"r{i}", "TargetBackupVaultName": "Default", "ScheduleExpression": "cron(0 5 ? * * *)",
                  "CopyActions": [{"DestinationBackupVaultArn": vault_arn(r)} for r in regions]}
                 for i, regions in enumerate(copy_regions_per_rule)]
        return backup.create_backup_plan(BackupPlan={"BackupPlanName": name, "Rules": rules})["BackupPlanId"]

    plan("no-copy", [])
    plan("copy-hyderabad", ["ap-south-2"])
    plan("copy-mumbai-hyderabad", ["ap-south-1"], ["ap-south-2"])
    plan("copy-virginia", ["us-east-1"])
    plan("copy-mixed", ["ap-south-2"], ["ap-south-2", "eu-west-1"])
    res = _run("ctl-bcp-001", tmp_path, custodian_env)
    assert _ids(res["ctl-bcp-001-backup-copy-outside-india"], "BackupPlanName") == {"copy-virginia", "copy-mixed"}


# --- CTL-BCP-002 -------------------------------------------------------------------------------

def test_bcp002_rds_backups_disabled(aws, custodian_env, tmp_path):
    rds = aws("rds", INDIA)
    _db(rds, "db-no-backup", BackupRetentionPeriod=0)
    _db(rds, "db-backup", BackupRetentionPeriod=7)
    res = _run("ctl-bcp-002", tmp_path, custodian_env)
    assert _ids(res["ctl-bcp-002-rds-backups-disabled"], "DBInstanceIdentifier") == {"db-no-backup"}


# --- coverage and validation -------------------------------------------------------------------

def test_every_policy_is_tested_or_declared_validate_only():
    assert_policy_coverage(FILES, TESTED)


def test_every_policy_file_is_covered_by_a_test_module():
    assert {p.stem for p in POLICY_DIR.glob("*.yml")} == set(FILES) | set(DL_NET_LOG_FILES)


@pytest.mark.parametrize("control", FILES)
def test_all_policies_pass_custodian_validate(control):
    path = _file(control)
    assert path.is_file(), path
    assert policy_names(path)
    proc = subprocess.run(["custodian", "validate", str(path)], capture_output=True, text=True, timeout=300, check=False)
    assert proc.returncode == 0, proc.stdout + proc.stderr
