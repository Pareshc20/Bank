"""Native collectors against a moto server (in-process boto3 clients pointed at it via AWS_ENDPOINT_URL)."""
from __future__ import annotations

import hashlib
import json

import boto3
import pytest
from botocore.exceptions import ClientError

from bccm.aws.collectors import COLLECTORS
from bccm.evidence.store import LocalStore

ACCT = "111122223333"
RUN = "20261129T112500Z"
CIS = "arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark/v/1.2.0/rule/1.4"


@pytest.fixture
def session(moto_reset, monkeypatch):
    monkeypatch.setenv("AWS_ENDPOINT_URL", moto_reset)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    return boto3.Session(region_name="ap-south-1")


@pytest.fixture
def store(tmp_path):
    return LocalStore(tmp_path / "store")


def run(name, control, session, store):
    recs = COLLECTORS[name](session, ACCT, control, store, RUN, regions=("ap-south-1",))
    for r in recs:
        r.validate()
    return recs


def test_registry_names():
    assert set(COLLECTORS) == {"org-region-guardrail", "trail-bucket-retention", "securityhub-findings",
                               "config-recorder-status", "macie-status"}


# ---- org-region-guardrail
def _org(aws):
    org = aws("organizations", "us-east-1")
    org.create_organization(FeatureSet="ALL")
    root = org.list_roots()["Roots"][0]["Id"]
    acct = org.create_account(AccountName="a", Email="a@example.com")["CreateAccountStatus"]["AccountId"]
    return org, root, acct


def _scp(org, allowed):
    doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*",
           "Condition": {"StringNotEquals": {"aws:RequestedRegion": allowed}}}]}
    return org.create_policy(Content=json.dumps(doc), Description="d", Name="regions",
                             Type="SERVICE_CONTROL_POLICY")["Policy"]["PolicySummary"]["Id"]


def test_org_guardrail_pass_when_attached_to_root(aws, session, store):
    org, root, acct = _org(aws)
    org.attach_policy(PolicyId=_scp(org, ["ap-south-1", "ap-south-2"]), TargetId=root)
    r = COLLECTORS["org-region-guardrail"](session, acct, "CTL-DL-002", store, RUN)
    assert [x.result for x in r] == ["pass"]
    assert r[0].raw_artefact_uri and r[0].raw_artefact_sha256
    r[0].validate()


def test_org_guardrail_fail_when_scp_allows_other_regions(aws, session, store):
    org, root, acct = _org(aws)
    org.attach_policy(PolicyId=_scp(org, ["ap-south-1", "us-east-1"]), TargetId=root)
    r = COLLECTORS["org-region-guardrail"](session, acct, "CTL-DL-002", store, RUN)
    assert [x.result for x in r] == ["fail"]


def test_org_guardrail_pass_when_attached_to_account_ou(aws, session, store):
    org, root, acct = _org(aws)
    ou = org.create_organizational_unit(ParentId=root, Name="ou")["OrganizationalUnit"]["Id"]
    org.move_account(AccountId=acct, SourceParentId=root, DestinationParentId=ou)
    org.attach_policy(PolicyId=_scp(org, ["ap-south-1"]), TargetId=ou)
    r = COLLECTORS["org-region-guardrail"](session, acct, "CTL-DL-002", store, RUN)
    assert [x.result for x in r] == ["pass"]


def test_org_guardrail_not_assessed_without_org_access(session, store):
    class Member:
        def client(self, name, *a, **k):
            c = session.client(name, *a, **k)

            def deny(**kw):
                raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "not management"}},
                                  "ListParents")
            c.list_parents = deny
            return c
    r = COLLECTORS["org-region-guardrail"](Member(), ACCT, "CTL-DL-002", store, RUN)
    assert [x.result for x in r] == ["not_assessed"]
    assert r[0].note


# ---- trail-bucket-retention
def _trail(aws, bucket="trail-bkt", region="ap-south-1", multi=True):
    s3 = aws("s3", region)
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": region},
                     ObjectLockEnabledForBucket=True)
    aws("cloudtrail", region).create_trail(Name="trail1", S3BucketName=bucket, IsMultiRegionTrail=multi)
    return s3


def test_trail_bucket_pass_with_object_lock(aws, session, store):
    s3 = _trail(aws)
    s3.put_object_lock_configuration(Bucket="trail-bkt", ObjectLockConfiguration={
        "ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 365}}})
    r = run("trail-bucket-retention", "CTL-LOG-002", session, store)
    assert [x.result for x in r] == ["pass"]
    assert r[0].raw_artefact_sha256


def test_trail_bucket_fail_short_lifecycle(aws, session, store):
    s3 = _trail(aws)
    s3.put_bucket_lifecycle_configuration(Bucket="trail-bkt", LifecycleConfiguration={"Rules": [
        {"ID": "x", "Status": "Enabled", "Filter": {"Prefix": ""}, "Expiration": {"Days": 30}}]})
    r = run("trail-bucket-retention", "CTL-LOG-002", session, store)
    assert [x.result for x in r] == ["fail"]


def test_trail_bucket_fail_outside_india(aws, session, store):
    aws("s3", "us-east-1").create_bucket(Bucket="far-bkt")
    aws("cloudtrail", "ap-south-1").create_trail(Name="trail1", S3BucketName="far-bkt", IsMultiRegionTrail=True)
    r = run("trail-bucket-retention", "CTL-LOG-002", session, store)
    assert [x.result for x in r] == ["fail"]


def test_trail_bucket_not_assessed_without_multiregion_trail(session, store):
    r = run("trail-bucket-retention", "CTL-LOG-002", session, store)
    assert [x.result for x in r] == ["not_assessed"]
    assert "cloudtrail not enabled" in r[0].note


# ---- config-recorder-status
def test_config_recorder_enabled_is_supporting(aws, session, store):
    cfg = aws("config")
    aws("s3").create_bucket(Bucket="cfg-bkt", CreateBucketConfiguration={"LocationConstraint": "ap-south-1"})
    cfg.put_configuration_recorder(ConfigurationRecorder={
        "name": "default", "roleARN": f"arn:aws:iam::{ACCT}:role/r",
        "recordingGroup": {"allSupported": True, "includeGlobalResourceTypes": True}})
    cfg.put_delivery_channel(DeliveryChannel={"name": "default", "s3BucketName": "cfg-bkt"})
    cfg.start_configuration_recorder(ConfigurationRecorderName="default")
    r = run("config-recorder-status", "CTL-LOG-001", session, store)
    assert [x.result for x in r] == ["supporting"]


def test_config_recorder_not_enabled(session, store):
    r = run("config-recorder-status", "CTL-LOG-001", session, store)
    assert [x.result for x in r] == ["not_assessed"]
    assert r[0].note == "config not enabled"


# ---- macie-status
def test_macie_enabled_is_supporting(aws, session, store):
    aws("macie2").enable_macie()
    r = run("macie-status", "CTL-DLC-001", session, store)
    assert [x.result for x in r] == ["supporting"]


def test_macie_not_enabled(session, store):
    # moto reports Macie as enabled by default; real AWS answers AccessDeniedException "Macie is not enabled".
    class Off:
        def client(self, name, *a, **k):
            c = session.client(name, *a, **k)

            def deny():
                raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "Macie is not enabled."}},
                                  "GetMacieSession")
            c.get_macie_session = deny
            return c
    r = run("macie-status", "CTL-DLC-001", Off(), store)
    assert [x.result for x in r] == ["not_assessed"]
    assert r[0].note == "macie not enabled"


# ---- securityhub-findings
def _finding(rid, rtype, status, fid="f1"):
    return {"SchemaVersion": "2018-10-08", "Id": fid, "ProductArn": "arn:aws:securityhub:ap-south-1::product/x/y",
            "GeneratorId": CIS, "AwsAccountId": ACCT, "Types": ["Software and Configuration Checks"],
            "CreatedAt": "2026-11-01T00:00:00.000Z", "UpdatedAt": "2026-11-01T00:00:00.000Z",
            "Severity": {"Label": "HIGH"}, "Title": "t", "Description": "d", "RecordState": "ACTIVE",
            "Compliance": {"Status": status},
            "Resources": [{"Type": rtype, "Id": rid, "Region": "ap-south-1"}]}


def _hub(aws, finding):
    hub = aws("securityhub")
    hub.enable_security_hub()
    hub.batch_import_findings(Findings=[finding])


def test_securityhub_not_enabled(session, store):
    r = run("securityhub-findings", "CTL-VUL-001", session, store)
    assert [x.result for x in r] == ["not_assessed"]
    assert r[0].note == "securityhub not enabled"


def test_native_failed_finding_without_config_item_is_fail(aws, session, store):
    """R1: a FAILED finding fails with or without a config snapshot."""
    _hub(aws, _finding("arn:aws:s3:::no-such-bucket", "AwsS3Bucket", "FAILED"))
    r = run("securityhub-findings", "CTL-VUL-001", session, store)
    assert [x.result for x in r] == ["fail"]
    assert r[0].raw_artefact_uri and not r[0].config_snapshot_uri


def test_native_passed_finding_without_config_item_is_supporting(aws, session, store):
    _hub(aws, _finding("arn:aws:s3:::no-such-bucket", "AwsS3Bucket", "PASSED"))
    r = run("securityhub-findings", "CTL-VUL-001", session, store)
    assert [x.result for x in r] == ["supporting"]
    assert r[0].raw_artefact_uri and not r[0].config_snapshot_uri


def test_native_unknown_status_without_config_item_is_supporting(aws, session, store):
    _hub(aws, _finding("arn:aws:s3:::no-such-bucket", "AwsS3Bucket", "WARNING"))
    assert [x.result for x in run("securityhub-findings", "CTL-VUL-001", session, store)] == ["supporting"]


def test_mixed_passed_with_config_and_failed_account_finding_fails_control(aws, session, store):
    from datetime import datetime, timezone

    from bccm.status import _status
    aws("s3").create_bucket(Bucket="real-bkt", CreateBucketConfiguration={"LocationConstraint": "ap-south-1"})
    hub = aws("securityhub")
    hub.enable_security_hub()
    hub.batch_import_findings(Findings=[
        _finding("arn:aws:s3:::real-bkt", "AwsS3Bucket", "PASSED", fid="f1"),
        _finding(f"AWS::::Account:{ACCT}", "AwsAccount", "FAILED", fid="f2")])
    r = run("securityhub-findings", "CTL-VUL-001", session, store)
    assert sorted(x.result for x in r) == ["fail", "pass"]
    assert _status("automatable", "daily", r, datetime.now(timezone.utc)) == "fail"


def test_securityhub_no_findings_note_is_not_good_news(aws, session, store):
    aws("securityhub").enable_security_hub()
    r = run("securityhub-findings", "CTL-VUL-001", session, store)
    assert [x.result for x in r] == ["supporting"]
    assert r[0].note == "no legacy CIS v1.2 findings found (consolidated control findings not yet supported)"


def test_native_finding_with_config_item_can_pass(aws, session, store):
    aws("s3").create_bucket(Bucket="real-bkt", CreateBucketConfiguration={"LocationConstraint": "ap-south-1"})
    _hub(aws, _finding("arn:aws:s3:::real-bkt", "AwsS3Bucket", "PASSED"))
    r = run("securityhub-findings", "CTL-VUL-001", session, store)
    assert [x.result for x in r] == ["pass"]
    rec = r[0]
    assert rec.config_snapshot_uri and rec.raw_artefact_uri
    assert hashlib.sha256(store.read_raw(rec.config_snapshot_uri)).hexdigest() == rec.config_snapshot_sha256
    assert hashlib.sha256(store.read_raw(rec.raw_artefact_uri)).hexdigest() == rec.raw_artefact_sha256


def test_native_finding_with_config_item_can_fail(aws, session, store):
    aws("s3").create_bucket(Bucket="real-bkt", CreateBucketConfiguration={"LocationConstraint": "ap-south-1"})
    _hub(aws, _finding("arn:aws:s3:::real-bkt", "AwsS3Bucket", "FAILED"))
    assert [x.result for x in run("securityhub-findings", "CTL-INC-001", session, store)] == ["fail"]


# ---- review fixes: SCP shape, unrelated OU, read errors, per-region isolation
def _scp_doc(org, stmt):
    doc = {"Version": "2012-10-17", "Statement": [stmt]}
    return org.create_policy(Content=json.dumps(doc), Description="d", Name="p",
                             Type="SERVICE_CONTROL_POLICY")["Policy"]["PolicySummary"]["Id"]


COND = {"StringNotEquals": {"aws:RequestedRegion": ["ap-south-1", "ap-south-2"]}}


def test_org_guardrail_fail_when_deny_limited_to_some_actions(aws, session, store):
    org, root, acct = _org(aws)
    org.attach_policy(PolicyId=_scp_doc(org, {"Effect": "Deny", "Action": ["ec2:RunInstances"], "Resource": "*",
                                              "Condition": COND}), TargetId=root)
    r = COLLECTORS["org-region-guardrail"](session, acct, "CTL-DL-002", store, RUN)
    assert [x.result for x in r] == ["fail"]


def test_org_guardrail_pass_with_notaction_exemptions(aws, session, store):
    org, root, acct = _org(aws)
    org.attach_policy(PolicyId=_scp_doc(org, {"Effect": "Deny", "NotAction": ["iam:*", "sts:*"], "Resource": "*",
                                              "Condition": COND}), TargetId=root)
    r = COLLECTORS["org-region-guardrail"](session, acct, "CTL-DL-002", store, RUN)
    assert [x.result for x in r] == ["pass"]


def test_org_guardrail_fail_when_attached_to_unrelated_ou(aws, session, store):
    org, root, acct = _org(aws)
    other = org.create_organizational_unit(ParentId=root, Name="other")["OrganizationalUnit"]["Id"]
    org.attach_policy(PolicyId=_scp(org, ["ap-south-1"]), TargetId=other)
    r = COLLECTORS["org-region-guardrail"](session, acct, "CTL-DL-002", store, RUN)
    assert [x.result for x in r] == ["fail"]


def _deny(session, service, method, code="AccessDenied", region_only=None):
    """Session wrapper whose `service` client raises `code` from `method` (get_findings: its paginator)."""
    class W:
        def client(self, name, *a, **k):
            c = session.client(name, *a, **k)
            if name == service and (region_only is None or k.get("region_name") == region_only):
                def boom(*aa, **kk):
                    raise ClientError({"Error": {"Code": code, "Message": "denied"}}, method)
                if method == "get_findings":
                    c.get_paginator = boom
                else:
                    setattr(c, method, boom)
            return c
    return W()


def test_trail_bucket_read_access_denied_is_error(aws, session, store):
    _trail(aws)
    r = run("trail-bucket-retention", "CTL-LOG-002", _deny(session, "s3", "get_bucket_lifecycle_configuration"),
            store)
    assert [x.result for x in r] == ["error"]
    assert "AccessDenied" in r[0].note


def test_securityhub_get_findings_access_denied_is_error(aws, session, store):
    aws("securityhub").enable_security_hub()
    r = run("securityhub-findings", "CTL-VUL-001", _deny(session, "securityhub", "get_findings"), store)
    assert [x.result for x in r] == ["error"]


def test_one_region_failing_does_not_stop_other_regions(session, store):
    s = _deny(session, "config", "describe_configuration_recorders", region_only="ap-south-1")
    recs = COLLECTORS["config-recorder-status"](s, ACCT, "CTL-LOG-001", store, RUN,
                                                regions=("ap-south-1", "ap-south-2"))
    assert {(r.region, r.result) for r in recs} == {("ap-south-1", "error"), ("ap-south-2", "not_assessed")}


# ---- SCP matcher: principal exemptions and NotAction allowlist
def _guard(aws, session, store, stmt):
    org, root, acct = _org(aws)
    org.attach_policy(PolicyId=_scp_doc(org, stmt), TargetId=root)
    return [x.result for x in COLLECTORS["org-region-guardrail"](session, acct, "CTL-DL-002", store, RUN)]


# AWS Organizations SCP example "Deny access to AWS based on the requested AWS Region", in full.
AWS_DOC_NOTACTION = [
    "a4b:*", "acm:*", "aws-marketplace-management:*", "aws-marketplace:*", "aws-portal:*", "budgets:*", "ce:*",
    "chime:*", "cloudfront:*", "config:*", "cur:*", "directconnect:*", "ec2:DescribeRegions",
    "ec2:DescribeTransitGateways", "ec2:DescribeVpnGateways", "fms:*", "globalaccelerator:*", "health:*", "iam:*",
    "importexport:*", "kms:*", "mobileanalytics:*", "networkmanager:*", "organizations:*", "pricing:*",
    "route53:*", "route53domains:*", "route53-recovery-cluster:*", "route53-recovery-control-config:*",
    "route53-recovery-readiness:*", "s3:CreateMultiRegionAccessPoint", "s3:DeleteMultiRegionAccessPoint",
    "s3:DescribeMultiRegionAccessPointOperation", "s3:GetAccountPublicAccessBlock", "s3:GetBucketLocation",
    "s3:GetMultiRegionAccessPoint", "s3:GetMultiRegionAccessPointPolicy",
    "s3:GetMultiRegionAccessPointPolicyStatus", "s3:GetStorageLensConfiguration", "s3:GetStorageLensDashboard",
    "s3:ListAllMyBuckets", "s3:ListMultiRegionAccessPoints", "s3:ListStorageLensConfigurations",
    "s3:PutAccountPublicAccessBlock", "s3:PutMultiRegionAccessPointPolicy", "savingsplans:*", "shield:*",
    "sts:*", "support:*", "trustedadvisor:*", "waf-regional:*", "waf:*", "wafv2:*", "wellarchitected:*"]


def test_org_guardrail_aws_documented_region_deny_scp_passes(aws, session, store):
    stmt = {"Sid": "DenyAllOutsideIndia", "Effect": "Deny", "NotAction": AWS_DOC_NOTACTION, "Resource": "*",
            "Condition": {"StringNotEquals": {"aws:RequestedRegion": ["ap-south-1", "ap-south-2"]},
                          "ArnNotLike": {"aws:PrincipalARN": [
                              "arn:aws:iam::*:role/Role1AllowedToBypassThisSCP",
                              "arn:aws:iam::*:role/Role2AllowedToBypassThisSCP"]}}}
    assert _guard(aws, session, store, stmt) == ["pass"]


def test_org_guardrail_principal_tag_exemption_passes(aws, session, store):
    stmt = {"Effect": "Deny", "Action": "*", "Resource": "*",
            "Condition": {"StringNotEquals": {"aws:RequestedRegion": ["ap-south-1"]},
                          "StringNotLike": {"aws:PrincipalTag/exempt": "yes"},
                          "ArnNotEquals": {"aws:PrincipalArn": "arn:aws:iam::111122223333:role/x"}}}
    assert _guard(aws, session, store, stmt) == ["pass"]


@pytest.mark.parametrize("not_action", [["ec2:*"], ["s3:*"], ["iam:*", "rds:*"], ["iam:*", "dynamodb:*"],
                                        ["iam:*", "lambda:*"], ["iam:*", "s3:GetObject"],
                                        AWS_DOC_NOTACTION + ["s3:*"]])
def test_org_guardrail_notaction_outside_allowlist_fails(aws, session, store, not_action):
    stmt = {"Effect": "Deny", "NotAction": not_action, "Resource": "*", "Condition": COND}
    assert _guard(aws, session, store, stmt) == ["fail"]


def test_org_guardrail_other_condition_fails(aws, session, store):
    stmt = {"Effect": "Deny", "Action": "*", "Resource": "*",
            "Condition": {"StringNotEquals": {"aws:RequestedRegion": ["ap-south-1"]},
                          "StringEquals": {"aws:ResourceTag/env": "prod"}}}
    assert _guard(aws, session, store, stmt) == ["fail"]


@pytest.mark.parametrize("op,key,value", [
    ("ArnNotLike", "aws:PrincipalArn", "*"),
    ("ArnNotLike", "aws:PrincipalARN", "arn:aws:iam::*:*"),
    ("ArnNotLike", "aws:PrincipalArn", ["arn:aws:iam::*:role/BreakGlass", "arn:aws:iam::*:role/*"]),
    ("ArnNotEquals", "aws:PrincipalArn", "arn:aws:iam::*:user/*"),
    ("StringNotLike", "aws:PrincipalTag/team", "*"),
])
def test_org_guardrail_wildcard_principal_exemption_fails(aws, session, store, op, key, value):
    """An exemption that matches every principal exempts everyone, so the SCP denies nothing."""
    stmt = {"Effect": "Deny", "NotAction": AWS_DOC_NOTACTION, "Resource": "*",
            "Condition": {"StringNotEquals": {"aws:RequestedRegion": ["ap-south-1", "ap-south-2"]},
                          op: {key: value}}}
    assert _guard(aws, session, store, stmt) == ["fail"]
