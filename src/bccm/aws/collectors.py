"""Native read-only collectors (Get/List/Describe calls only) for checks Cloud Custodian cannot express.

Each collector has the signature (session, account, control_id, store, run_id, regions=None) and returns
evidence records. A service that is off gives `not_assessed` ("<service> not enabled"); AccessDenied or any
other API error gives `error`, never `pass`.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Callable

from botocore.exceptions import BotoCoreError, ClientError

from .. import __version__
from ..evidence.model import EvidenceRecord
from ..evidence.store import EvidenceStore
from .custodian_runner import GLOBAL_REGION, INDIAN_REGIONS

MIN_RETENTION_DAYS = 180
CIS_GENERATOR_PREFIX = "arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark"
# Security Hub resource type -> AWS Config resource type.
CONFIG_TYPES = {
    "AwsS3Bucket": "AWS::S3::Bucket", "AwsEc2Instance": "AWS::EC2::Instance", "AwsEc2Volume": "AWS::EC2::Volume",
    "AwsEc2SecurityGroup": "AWS::EC2::SecurityGroup", "AwsEc2Vpc": "AWS::EC2::VPC",
    "AwsIamUser": "AWS::IAM::User", "AwsIamRole": "AWS::IAM::Role", "AwsIamPolicy": "AWS::IAM::Policy",
    "AwsIamGroup": "AWS::IAM::Group", "AwsKmsKey": "AWS::KMS::Key", "AwsCloudTrailTrail": "AWS::CloudTrail::Trail",
    "AwsRdsDbInstance": "AWS::RDS::DBInstance", "AwsLambdaFunction": "AWS::Lambda::Function",
}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()


class _Ctx:
    def __init__(self, name: str, account: str, control_id: str, store: EvidenceStore, run_id: str):
        self.name, self.account, self.control_id, self.store, self.run_id = name, account, control_id, store, run_id

    def rec(self, result: str, region: str | None, resource_id: str | None = None, note: str | None = None,
            raw: object = None, **extra) -> EvidenceRecord:
        art = {}
        if raw is not None:
            uri, sha = self.store.put_raw(_json(raw), "json")
            art = dict(raw_artefact_uri=uri, raw_artefact_sha256=sha)
        return EvidenceRecord(control_id=self.control_id, cloud="aws", account=self.account, region=region,
                              resource_id=resource_id, result=result, checked_at=_now(),
                              collector=f"bccm/{self.name}", module_version=__version__, policy_id=self.name,
                              run_id=self.run_id, note=(note[:300] if note else None), **art, **extra)

    def error(self, region: str | None, e: Exception, resource_id: str | None = None) -> EvidenceRecord:
        code = e.response.get("Error", {}).get("Code", "ClientError") if isinstance(e, ClientError) else type(e).__name__
        return self.rec("error", region, resource_id, note=f"{code}: {e}")


def _code(e: ClientError) -> str:
    return e.response.get("Error", {}).get("Code", "")


def _indian_regions(session, regions) -> tuple[str, ...]:
    if regions is not None:
        return tuple(r for r in regions if r in INDIAN_REGIONS)
    ec2 = session.client("ec2", region_name=GLOBAL_REGION)
    enabled = {r["RegionName"] for r in ec2.describe_regions(AllRegions=False)["Regions"]}
    return tuple(r for r in INDIAN_REGIONS if r in enabled)


def _per_region(name: str, fn):
    """Wrap a per-region check: resolve Indian regions, isolate each region's failure as an error record."""
    def collector(session, account, control_id, store, run_id, regions=None):
        ctx = _Ctx(name, account, control_id, store, run_id)
        try:
            todo = _indian_regions(session, regions)
        except (ClientError, BotoCoreError) as e:
            return [ctx.error(None, e)]
        out: list[EvidenceRecord] = []
        for region in todo:
            try:
                out.extend(fn(session, region, ctx))
            except (ClientError, BotoCoreError) as e:
                out.append(ctx.error(region, e))
        return out
    return collector


# ---- org-region-guardrail (CTL-DL-002)
def _star(v) -> bool:
    return v == "*" or v == ["*"]


# NotAction entries a region-deny SCP may exempt. This mirrors the NotAction list of AWS's published
# Organizations SCP example "Deny access to AWS based on the requested AWS Region"; refresh it when AWS
# updates that example. Entries must match exactly (case-insensitive): anything else, e.g. ec2:*, s3:*,
# rds:*, dynamodb:*, lambda:* or s3:GetObject, means the SCP does not deny everything outside India.
AWS_REGION_DENY_NOTACTION = frozenset(a.lower() for a in (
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
    "sts:*", "support:*", "trustedadvisor:*", "waf-regional:*", "waf:*", "wafv2:*", "wellarchitected:*"))
# Condition operators that only narrow who the deny applies to (exempt principals).
PRINCIPAL_OPERATORS = frozenset({"ArnNotLike", "ArnNotEquals", "StringNotLike"})


def _as_list(v) -> list:
    return [v] if isinstance(v, str) else list(v or [])


def _global_only(not_action) -> bool:
    entries = _as_list(not_action)
    return bool(entries) and all(isinstance(a, str) and a.lower() in AWS_REGION_DENY_NOTACTION for a in entries)


def _principal_key(key: str) -> bool:
    k = key.lower()
    return k == "aws:principalarn" or k.startswith("aws:principaltag/")


def _exempts_everyone(value) -> bool:
    """True if a principal-exemption value matches every principal: a bare "*", or an ARN pattern for any
    account ("::*:") whose principal part is a wildcard (":*", "role/*", "user/*", ...)."""
    for v in _as_list(value):
        if not isinstance(v, str):
            return True
        v = v.strip()
        if v in ("*", "") or v.endswith(":*") and v.count(":") <= 1:
            return True
        if "::*:" in v:
            principal = v.split("::*:", 1)[1]
            if principal in ("*", "") or principal.endswith("/*") and "/" not in principal[:-2]:
                return True
    return False


def _region_condition(cond: dict) -> list[str] | None:
    """The allowed regions if the condition is a region deny plus only principal exemptions, else None."""
    allowed = None
    for op, keys in cond.items():
        if not isinstance(keys, dict):
            return None
        base = op[:-len("IfExists")] if op.endswith("IfExists") else op
        for key, value in keys.items():
            if key.lower() == "aws:requestedregion" and base == "StringNotEquals" and allowed is None:
                allowed = _as_list(value)
            elif base in PRINCIPAL_OPERATORS and _principal_key(key) and not _exempts_everyone(value):
                continue
            else:
                return None
    return allowed


def _denies_outside_india(content: dict) -> bool:
    """A Deny on every resource and (all actions, or all but AWS's documented NotAction exemptions) unless
    the region is Indian; principal exemptions (ArnNotLike/ArnNotEquals/StringNotLike on aws:PrincipalArn or
    aws:PrincipalTag/*) are allowed alongside the region condition."""
    stmts = content.get("Statement", [])
    for s in stmts if isinstance(stmts, list) else [stmts]:
        if s.get("Effect") != "Deny" or not _star(s.get("Resource")):
            continue
        if "NotAction" in s:
            if "Action" in s or not _global_only(s["NotAction"]):
                continue
        elif not _star(s.get("Action")):
            continue
        allowed = _region_condition(s.get("Condition") or {})
        if allowed and all(a in INDIAN_REGIONS for a in allowed):
            return True
    return False


def org_region_guardrail(session, account, control_id, store, run_id, regions=None):
    ctx = _Ctx("org-region-guardrail", account, control_id, store, run_id)
    org = session.client("organizations", region_name=GLOBAL_REGION)
    try:
        # Ancestors of the account: the account, each parent OU, and the root.
        chain, child = [account], account
        while True:
            parent = org.list_parents(ChildId=child)["Parents"][0]
            chain.append(parent["Id"])
            if parent["Type"] == "ROOT":
                break
            child = parent["Id"]
        guard, seen = [], []
        for p in org.get_paginator("list_policies").paginate(Filter="SERVICE_CONTROL_POLICY"):
            for summary in p["Policies"]:
                content = json.loads(org.describe_policy(PolicyId=summary["Id"])["Policy"]["Content"])
                if not _denies_outside_india(content):
                    continue
                targets = [t["TargetId"] for pg in org.get_paginator("list_targets_for_policy").paginate(
                    PolicyId=summary["Id"]) for t in pg["Targets"]]
                seen.append({"policy": summary["Id"], "targets": targets})
                if set(targets) & set(chain):
                    guard.append(summary["Id"])
    except ClientError as e:
        if _code(e) in ("AccessDeniedException", "AWSOrganizationsNotInUseException"):
            return [ctx.rec("not_assessed", GLOBAL_REGION, note="management-account access not available "
                            f"({_code(e)})")]
        return [ctx.error(GLOBAL_REGION, e)]
    except BotoCoreError as e:
        return [ctx.error(GLOBAL_REGION, e)]
    raw = {"account_ancestors": chain, "region_guardrail_scps": seen}
    if guard:
        return [ctx.rec("pass", GLOBAL_REGION, note="SCP denying requests outside Indian regions is attached "
                        "to the account's root or OU", raw=raw)]
    return [ctx.rec("fail", GLOBAL_REGION, note="no SCP denying aws:RequestedRegion outside Indian regions "
                    "is attached to the account's root or OU", raw=raw)]


# ---- trail-bucket-retention (CTL-LOG-002)
def _retention_ok(s3, bucket: str) -> tuple[bool, dict]:
    detail: dict = {}
    lock_days = 0
    try:
        rule = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"].get("Rule", {})
        ret = rule.get("DefaultRetention", {})
        lock_days = ret.get("Days", 0) or ret.get("Years", 0) * 365
    except ClientError as e:
        if _code(e) != "ObjectLockConfigurationNotFoundError":
            raise
    detail["object_lock_default_days"] = lock_days
    short = []
    try:
        for rule in s3.get_bucket_lifecycle_configuration(Bucket=bucket).get("Rules", []):
            days = (rule.get("Expiration") or {}).get("Days")
            if rule.get("Status") == "Enabled" and days is not None and days < MIN_RETENTION_DAYS:
                short.append({"id": rule.get("ID"), "expiration_days": days})
    except ClientError as e:
        if _code(e) != "NoSuchLifecycleConfiguration":
            raise
    detail["lifecycle_rules_expiring_under_180_days"] = short
    return lock_days >= MIN_RETENTION_DAYS or not short, detail


def trail_bucket_retention(session, account, control_id, store, run_id, regions=None):
    ctx = _Ctx("trail-bucket-retention", account, control_id, store, run_id)
    try:
        todo = _indian_regions(session, regions)
    except (ClientError, BotoCoreError) as e:
        return [ctx.error(None, e)]
    out: list[EvidenceRecord] = []
    trails: dict[str, dict] = {}
    for region in todo:
        try:
            for t in session.client("cloudtrail", region_name=region).describe_trails(
                    includeShadowTrails=False)["trailList"]:
                if t.get("IsMultiRegionTrail") and t.get("S3BucketName"):
                    trails.setdefault(t["TrailARN"], t)
        except (ClientError, BotoCoreError) as e:
            out.append(ctx.error(region, e))
    if not trails and not out:
        return [ctx.rec("not_assessed", None, note="cloudtrail not enabled (no multi-region trail)")]
    for arn, t in sorted(trails.items()):
        bucket, home = t["S3BucketName"], t.get("HomeRegion")
        try:
            s3 = session.client("s3", region_name=GLOBAL_REGION)
            loc = s3.get_bucket_location(Bucket=bucket).get("LocationConstraint") or "us-east-1"
            if loc == "EU":
                loc = "eu-west-1"
            ok, detail = _retention_ok(session.client("s3", region_name=loc), bucket)
            raw = {"trail": arn, "bucket": bucket, "bucket_region": loc, **detail}
            if loc not in INDIAN_REGIONS:
                out.append(ctx.rec("fail", home, arn, note=f"trail bucket is in {loc}, outside Indian regions", raw=raw))
            elif ok:
                out.append(ctx.rec("pass", home, arn, note="bucket in an Indian region; retention is at least "
                                   f"{MIN_RETENTION_DAYS} days", raw=raw))
            else:
                out.append(ctx.rec("fail", home, arn, note=f"retention is under {MIN_RETENTION_DAYS} days", raw=raw))
        except (ClientError, BotoCoreError) as e:
            out.append(ctx.error(home, e, arn))
    return out


# ---- config-recorder-status (CTL-LOG-001)
def _config(session, region, ctx):
    cfg = session.client("config", region_name=region)
    recorders = cfg.describe_configuration_recorders()["ConfigurationRecorders"]
    if not recorders:
        return [ctx.rec("not_assessed", region, note="config not enabled")]
    status = cfg.describe_configuration_recorder_status()["ConfigurationRecordersStatus"]
    raw = {"recorders": recorders, "status": status}
    on = any(s.get("recording") for s in status)
    if not on:
        return [ctx.rec("not_assessed", region, note="config not enabled (recorder is stopped)", raw=raw)]
    if any((r.get("recordingGroup") or {}).get("allSupported") for r in recorders):
        return [ctx.rec("supporting", region, note="config recorder on and recording all supported resources",
                        raw=raw)]
    return [ctx.rec("supporting", region, note="config recorder on but not recording all resource types", raw=raw)]


# ---- macie-status (CTL-DLC-001)
def _macie(session, region, ctx):
    try:
        s = session.client("macie2", region_name=region).get_macie_session()
    except ClientError as e:
        if _code(e) == "ResourceNotFoundException" or (
                _code(e) == "AccessDeniedException" and "not enabled" in str(e).lower()):
            return [ctx.rec("not_assessed", region, note="macie not enabled")]
        raise
    raw = {k: s.get(k) for k in ("status", "findingPublishingFrequency", "createdAt", "updatedAt")}
    if s.get("status") == "ENABLED":
        return [ctx.rec("supporting", region, note="macie enabled", raw=raw)]
    return [ctx.rec("not_assessed", region, note="macie not enabled", raw=raw)]


# ---- securityhub-findings (CTL-VUL-001, CTL-INC-001)
def _config_item(session, region, rtype, rid):
    """The latest AWS Config configuration item for the resource, or None when there is none."""
    ctype = CONFIG_TYPES.get(rtype)
    if not ctype:
        return None
    short = rid.rsplit("/", 1)[-1] if rid.startswith("arn:") and ctype != "AWS::S3::Bucket" else rid
    if rid.startswith("arn:") and ctype == "AWS::S3::Bucket":
        short = rid.rsplit(":", 1)[-1]
    try:
        items = session.client("config", region_name=region).get_resource_config_history(
            resourceType=ctype, resourceId=short, limit=1).get("configurationItems", [])
    except (ClientError, BotoCoreError):
        return None
    return items[0] if items else None


def _securityhub(session, region, ctx):
    hub = session.client("securityhub", region_name=region)
    try:
        hub.describe_hub()
    except ClientError as e:
        if _code(e) in ("InvalidAccessException", "ResourceNotFoundException"):
            return [ctx.rec("not_assessed", region, note="securityhub not enabled")]
        raise
    filters = {"RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
               "GeneratorId": [{"Value": CIS_GENERATOR_PREFIX, "Comparison": "PREFIX"}]}
    findings = [f for page in hub.get_paginator("get_findings").paginate(Filters=filters) for f in page["Findings"]
                if f.get("RecordState", "ACTIVE") == "ACTIVE"]
    if not findings:
        return [ctx.rec("supporting", region, note="no legacy CIS v1.2 findings found (consolidated control "
                        "findings not yet supported)", raw={"findings": []})]
    out = []
    for f in findings:
        res = (f.get("Resources") or [{}])[0]
        rid, rtype = res.get("Id"), res.get("Type")
        item = _config_item(session, region, rtype, rid) if rid else None
        status = (f.get("Compliance") or {}).get("Status")
        extra = {}
        if item is not None:
            uri, sha = ctx.store.put_raw(_json(item), "json")
            extra = dict(config_snapshot_uri=uri, config_snapshot_sha256=sha)
        # A FAILED finding fails with or without a config snapshot; only a pass needs the snapshot
        # (a native finding cannot close a control without one). Other statuses only support.
        if status == "FAILED":
            result, note = "fail", f"finding {f.get('Id')}: FAILED"
        elif status == "PASSED" and item is not None:
            result, note = "pass", f"finding {f.get('Id')}: PASSED"
        elif status == "PASSED":
            result, note = "supporting", f"finding {f.get('Id')}: PASSED but no AWS Config configuration item stored"
        else:
            result, note = "supporting", f"finding {f.get('Id')}: compliance status {status}"
        out.append(ctx.rec(result, region, rid, note=note, raw=f, **extra))
    return out


COLLECTORS: dict[str, Callable[..., list[EvidenceRecord]]] = {
    "org-region-guardrail": org_region_guardrail,
    "trail-bucket-retention": trail_bucket_retention,
    "securityhub-findings": _per_region("securityhub-findings", _securityhub),
    "config-recorder-status": _per_region("config-recorder-status", _config),
    "macie-status": _per_region("macie-status", _macie),
}
