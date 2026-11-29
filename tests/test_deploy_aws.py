"""AWS in-tenancy deployment: CloudFormation templates, container image and the container entrypoint.

Templates are parsed with cfn-lint's decoder and linted offline; nothing here calls AWS.
"""
from __future__ import annotations

import fnmatch
import importlib.util
import json
import re
import string
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml
from cfnlint.api import ManualArgs, lint_file
from cfnlint.decode import decode

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deploy" / "aws"
COMPLIANCE = DEPLOY / "compliance-account.yaml"
MEMBER = DEPLOY / "member-readonly-role.yaml"
BASELINE = sorted((DEPLOY / "baseline-optional").glob("*.yaml"))
RUNTIME = [COMPLIANCE, MEMBER]
ALL_TEMPLATES = RUNTIME + BASELINE
INDIA = {"ap-south-1", "ap-south-2"}
SECURITY_AUDIT_ARN = "arn:aws:iam::aws:policy/SecurityAudit"
READ_ACTION = re.compile(r"^[a-z0-9-]+:(Get|List|Describe|BatchGet|Search|Lookup)")
DATA_DENY = {"s3:GetObject*", "dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:Scan",
             "dynamodb:PartiQLSelect", "secretsmanager:GetSecretValue", "kms:Decrypt", "rds-data:*",
             "ssm:GetParameter*", "rds:DownloadDBLogFilePortion", "rds:DownloadCompleteDBLogFile",
             "logs:GetLogEvents", "logs:FilterLogEvents", "logs:StartQuery", "logs:GetQueryResults",
             "kinesis:GetRecords", "sqs:ReceiveMessage", "athena:GetQueryResults", "ec2:GetConsoleOutput",
             "ec2:GetConsoleScreenshot", "lambda:GetFunction"}
# Native collectors (src/bccm/aws/collectors.py and collect.py) call these APIs in member accounts.
COLLECTOR_ACTIONS = {
    "ec2:DescribeRegions",
    "organizations:ListParents", "organizations:ListPolicies", "organizations:DescribePolicy",
    "organizations:ListTargetsForPolicy",
    "cloudtrail:DescribeTrails",
    "s3:GetBucketLocation", "s3:GetBucketObjectLockConfiguration", "s3:GetLifecycleConfiguration",
    "config:DescribeConfigurationRecorders", "config:DescribeConfigurationRecorderStatus",
    "config:GetResourceConfigHistory",
    "macie2:GetMacieSession",
    "securityhub:DescribeHub", "securityhub:GetFindings",
}
# Not expressed in c7n's permission metadata for the filters used, but called by them.
CUSTODIAN_EXTRA_ACTIONS = {
    "guardduty:ListDetectors", "guardduty:GetDetector", "iam:GetPolicyVersion",
    "elasticloadbalancing:DescribeListeners", "s3:GetBucketPublicAccessBlock", "wafv2:GetWebACLForResource",
}


def load(path: Path) -> dict:
    tpl, matches = decode(str(path))
    assert not matches, f"{path.name}: {matches}"
    return tpl


def resources(tpl: dict, rtype: str | None = None) -> dict:
    return {k: r for k, r in tpl.get("Resources", {}).items() if rtype is None or r["Type"] == rtype}


def as_list(v) -> list:
    return v if isinstance(v, list) else [v]


def statements(policy_doc: dict) -> list[dict]:
    return as_list(policy_doc["Statement"])


def inline_statements(role: dict) -> list[dict]:
    return [s for p in role["Properties"].get("Policies", []) for s in statements(p["PolicyDocument"])]


def member_role() -> dict:
    roles = resources(load(MEMBER), "AWS::IAM::Role")
    (role,) = [r for r in roles.values() if r["Properties"].get("RoleName") == "bccm-readonly"]
    return role


def compliance() -> dict:
    return load(COMPLIANCE)


def task_def(tpl: dict) -> dict:
    (td,) = resources(tpl, "AWS::ECS::TaskDefinition").values()
    return td["Properties"]


def ref_name(value) -> str | None:
    """The logical ID a Ref or Fn::GetAtt points at."""
    if isinstance(value, dict):
        if "Ref" in value:
            return value["Ref"]
        if "Fn::GetAtt" in value:
            ga = value["Fn::GetAtt"]
            return (ga[0] if isinstance(ga, list) else ga.split(".")[0])
    return None


def role_by_ref(tpl: dict, value) -> dict:
    return tpl["Resources"][ref_name(value)]


def sub_refs(value) -> set[str]:
    """Logical IDs referenced in a Ref/GetAtt/Sub expression (including ${X} and ${X.Arn})."""
    if isinstance(value, dict):
        if "Fn::Sub" in value:
            s = value["Fn::Sub"]
            s = s[0] if isinstance(s, list) else s
            return {m.split(".")[0] for m in re.findall(r"\$\{([^}!]+)\}", s)}
        name = ref_name(value)
        return {name} if name else set()
    return set()


# ---------------------------------------------------------------- lint and region rule
def test_templates_pass_cfn_lint():
    assert len(BASELINE) == 4
    for path in ALL_TEMPLATES:
        matches = lint_file(path, config=ManualArgs(regions=sorted(INDIA)))
        errors = [m for m in matches if m.rule.id.startswith("E")]
        assert not errors, f"{path.name}: " + "; ".join(f"{m.rule.id} {m.message}" for m in errors)
        warnings = [f"{m.rule.id} {m.message}" for m in matches]
        assert not warnings, f"{path.name}: unexpected cfn-lint findings: {warnings}"


@pytest.mark.parametrize("path", ALL_TEMPLATES, ids=lambda p: p.name)
def test_region_rule_restricts_to_india(path):
    rules = load(path).get("Rules", {})
    found = False
    for rule in rules.values():
        for a in rule.get("Assertions", []):
            cond = a["Assert"]
            if "Fn::Contains" in cond:
                allowed, value = cond["Fn::Contains"]
                if value == {"Ref": "AWS::Region"}:
                    assert set(allowed) == INDIA
                    assert "RuleCondition" not in rule
                    found = True
    assert found, f"{path.name} has no Rules assertion restricting AWS::Region to {sorted(INDIA)}"


# ---------------------------------------------------------------- evidence bucket
def evidence_bucket(tpl: dict) -> tuple[str, dict]:
    (item,) = resources(tpl, "AWS::S3::Bucket").items()
    return item


def test_compliance_parameters():
    p = compliance()["Parameters"]
    assert p["EvidenceRetentionDays"]["Type"] == "Number"
    assert "Default" not in p["EvidenceRetentionDays"]
    assert int(p["EvidenceRetentionDays"]["MinValue"]) == 180
    assert p["ScheduleExpression"]["Default"] == "cron(30 20 * * ? *)"
    for name in ("ImageUri", "OrgId", "ProfileS3Key", "BreakGlassRoleArn"):
        assert name in p


def test_bucket_object_lock_compliance_mode():
    tpl = compliance()
    _, bucket = evidence_bucket(tpl)
    props = bucket["Properties"]
    assert props["ObjectLockEnabled"] is True
    lock = props["ObjectLockConfiguration"]
    assert lock["ObjectLockEnabled"] == "Enabled"
    ret = lock["Rule"]["DefaultRetention"]
    assert ret["Mode"] == "COMPLIANCE"
    assert ret["Days"] == {"Ref": "EvidenceRetentionDays"}
    assert bucket["DeletionPolicy"] == "Retain" and bucket["UpdateReplacePolicy"] == "Retain"


def test_bucket_versioning_public_block_and_kms():
    tpl = compliance()
    _, bucket = evidence_bucket(tpl)
    props = bucket["Properties"]
    assert props["VersioningConfiguration"]["Status"] == "Enabled"
    assert props["PublicAccessBlockConfiguration"] == {
        "BlockPublicAcls": True, "BlockPublicPolicy": True, "IgnorePublicAcls": True, "RestrictPublicBuckets": True}
    (rule,) = props["BucketEncryption"]["ServerSideEncryptionConfiguration"]
    sse = rule["ServerSideEncryptionByDefault"]
    assert sse["SSEAlgorithm"] == "aws:kms"
    key = tpl["Resources"][ref_name(sse["KMSMasterKeyID"])]
    assert key["Type"] == "AWS::KMS::Key"
    assert key["Properties"]["EnableKeyRotation"] is True


def test_bucket_policy_denies_insecure_transport_and_lock_or_delete_changes():
    tpl = compliance()
    bucket_id, _ = evidence_bucket(tpl)
    (pol,) = resources(tpl, "AWS::S3::BucketPolicy").values()
    assert ref_name(pol["Properties"]["Bucket"]) == bucket_id
    stmts = statements(pol["Properties"]["PolicyDocument"])
    tls = [s for s in stmts if s["Effect"] == "Deny"
           and s.get("Condition", {}).get("Bool", {}).get("aws:SecureTransport") in (False, "false")]
    assert tls and as_list(tls[0]["Action"]) == ["s3:*"] and tls[0]["Principal"] == "*"
    guarded = [s for s in stmts if s["Effect"] == "Deny" and "s3:PutBucketObjectLockConfiguration" in as_list(s["Action"])]
    assert len(guarded) == 1
    s = guarded[0]
    assert set(as_list(s["Action"])) == {"s3:PutBucketObjectLockConfiguration", "s3:DeleteObject*"}
    assert s["Principal"] == "*"
    assert s["Condition"] == {"ArnNotEquals": {"aws:PrincipalArn": {"Ref": "BreakGlassRoleArn"}}}


# ---------------------------------------------------------------- runtime
def test_runtime_resources_present():
    tpl = compliance()
    for rtype in ("AWS::ECR::Repository", "AWS::ECS::Cluster", "AWS::ECS::TaskDefinition", "AWS::Events::Rule",
                  "AWS::SecretsManager::Secret", "AWS::Logs::LogGroup"):
        assert resources(tpl, rtype), rtype
    td = task_def(tpl)
    assert td["RequiresCompatibilities"] == ["FARGATE"]
    (rule,) = resources(tpl, "AWS::Events::Rule").values()
    assert rule["Properties"]["ScheduleExpression"] == {"Ref": "ScheduleExpression"}
    (target,) = rule["Properties"]["Targets"]
    assert target["EcsParameters"]["LaunchType"] == "FARGATE"
    assert ref_name(target["EcsParameters"]["TaskDefinitionArn"]) in tpl["Resources"]


def test_log_group_retention_365():
    tpl = compliance()
    (lg,) = resources(tpl, "AWS::Logs::LogGroup").values()
    assert lg["Properties"]["RetentionInDays"] == 365


def test_task_definition_runs_entrypoint_with_secret_key():
    tpl = compliance()
    td = task_def(tpl)
    (c,) = td["ContainerDefinitions"]
    assert c["Image"] == {"Ref": "ImageUri"}
    assert c["EntryPoint"] == ["python", "/app/deploy/aws/entrypoint.py"]
    env = {e["Name"]: e["Value"] for e in c["Environment"]}
    assert env["PROFILE_S3_KEY"] == {"Ref": "ProfileS3Key"}
    assert ref_name(env["EVIDENCE_BUCKET"]) == evidence_bucket(tpl)[0]
    assert "BCCM_REDACTION_KEY" not in env
    (secret_id,) = resources(tpl, "AWS::SecretsManager::Secret")
    assert c["Secrets"] == [{"Name": "BCCM_REDACTION_KEY", "ValueFrom": {"Ref": secret_id}}]
    assert ref_name(c["LogConfiguration"]["Options"]["awslogs-group"]) in resources(tpl, "AWS::Logs::LogGroup")
    # The execution role (which injects Secrets) may read only that secret.
    exec_role = role_by_ref(tpl, td["ExecutionRoleArn"])
    gets = [s for s in inline_statements(exec_role) if "secretsmanager:GetSecretValue" in as_list(s["Action"])]
    assert gets and all(as_list(s["Resource"]) == [{"Ref": secret_id}] for s in gets)
    assert not exec_role["Properties"].get("ManagedPolicyArns")


def test_redaction_secret_is_64_hex():
    tpl = compliance()
    (secret,) = resources(tpl, "AWS::SecretsManager::Secret").values()
    g = secret["Properties"]["GenerateSecretString"]
    assert g["PasswordLength"] == 64
    # Secrets Manager draws from letters, digits and this punctuation set (and space when IncludeSpace).
    pool = set(string.ascii_lowercase + string.ascii_uppercase + string.digits)
    pool |= set("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")
    if g.get("IncludeSpace"):
        pool.add(" ")
    for flag, chars in (("ExcludeUppercase", string.ascii_uppercase), ("ExcludeLowercase", string.ascii_lowercase),
                        ("ExcludeNumbers", string.digits), ("ExcludePunctuation", "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")):
        if g.get(flag):
            pool -= set(chars)
    pool -= set(g.get("ExcludeCharacters", ""))
    assert pool == set("0123456789abcdef")
    assert "SecretStringTemplate" not in g  # a bare string, not JSON: the container gets the hex directly


# ---------------------------------------------------------------- task role
def task_role(tpl: dict) -> dict:
    return role_by_ref(tpl, task_def(tpl)["TaskRoleArn"])


def task_role_statements(tpl: dict) -> list[dict]:
    """Inline statements of the task role plus those of AWS::IAM::RolePolicy resources attached to it."""
    role_id = ref_name(task_def(tpl)["TaskRoleArn"])
    out = inline_statements(tpl["Resources"][role_id])
    for rp in resources(tpl, "AWS::IAM::RolePolicy").values():
        if ref_name(rp["Properties"]["RoleName"]) == role_id:
            out += statements(rp["Properties"]["PolicyDocument"])
    assert not [p for p in resources(tpl, "AWS::IAM::Policy").values()
                if role_id in {ref_name(r) for r in p["Properties"].get("Roles", [])}]
    return out


def test_task_role_s3_scoped_to_evidence_bucket():
    tpl = compliance()
    bucket_id, _ = evidence_bucket(tpl)
    s3_stmts = [s for s in task_role_statements(tpl) if any(a.startswith("s3:") for a in as_list(s["Action"]))]
    actions = {a for s in s3_stmts for a in as_list(s["Action"])}
    assert actions == {"s3:PutObject", "s3:GetObject", "s3:ListBucket"}
    for s in s3_stmts:
        assert s["Effect"] == "Allow"
        for res in as_list(s["Resource"]):
            assert sub_refs(res) == {bucket_id}, res
        if "s3:ListBucket" in as_list(s["Action"]):
            assert as_list(s["Action"]) == ["s3:ListBucket"]
            assert all(ref_name(r) == bucket_id for r in as_list(s["Resource"]))
        else:
            assert all(isinstance(r, dict) and "Fn::Sub" in r and r["Fn::Sub"].endswith("/*")
                       for r in as_list(s["Resource"]))


def test_task_role_assume_role_scoped_and_no_secret_access():
    tpl = compliance()
    stmts = task_role_statements(tpl)
    allowed = {a for s in stmts if s["Effect"] == "Allow" for a in as_list(s["Action"])}
    assert allowed == {"sts:AssumeRole", "s3:PutObject", "s3:GetObject", "s3:ListBucket"}
    (assume,) = [s for s in stmts if "sts:AssumeRole" in as_list(s["Action"])]
    assert as_list(assume["Action"]) == ["sts:AssumeRole"]
    assert as_list(assume["Resource"]) == ["arn:aws:iam::*:role/bccm-readonly"]
    assert assume["Condition"] == {"StringEquals": {"aws:PrincipalOrgID": {"Ref": "OrgId"}}}
    # The redaction key is injected by the execution role (task definition Secrets); the task role never reads it.
    assert not [a for st in stmts for a in as_list(st["Action"]) if a.lower().startswith("secretsmanager:")]
    assert not task_role(tpl)["Properties"].get("ManagedPolicyArns")


def test_kms_key_lets_task_role_use_it_only_through_s3():
    tpl = compliance()
    _, bucket = evidence_bucket(tpl)
    sse = bucket["Properties"]["BucketEncryption"]["ServerSideEncryptionConfiguration"][0]
    key = tpl["Resources"][ref_name(sse["ServerSideEncryptionByDefault"]["KMSMasterKeyID"])]
    task_role_id = ref_name(task_def(tpl)["TaskRoleArn"])
    grants = [s for s in statements(key["Properties"]["KeyPolicy"])
              if s["Effect"] == "Allow" and task_role_id in sub_refs(s["Principal"].get("AWS", {}))]
    assert grants
    for s in grants:
        assert "kms:ViaService" in s["Condition"]["StringEquals"]


# ---------------------------------------------------------------- member role
def test_member_role_trusts_only_task_role():
    role = member_role()
    (stmt,) = statements(role["Properties"]["AssumeRolePolicyDocument"])
    assert stmt["Effect"] == "Allow"
    assert stmt["Action"] == "sts:AssumeRole"
    assert stmt["Principal"] == {"AWS": {"Ref": "ComplianceTaskRoleArn"}}


def test_member_role_allows_only_read_actions():
    role = member_role()
    assert role["Properties"]["ManagedPolicyArns"] == [SECURITY_AUDIT_ARN]
    allowed = [a for s in inline_statements(role) if s["Effect"] == "Allow" for a in as_list(s["Action"])]
    assert allowed
    for a in allowed:
        assert READ_ACTION.match(a), a
    assert not any("*" in a for a in allowed)


def test_member_role_has_explicit_data_deny():
    role = member_role()
    denies = [s for s in inline_statements(role) if s["Effect"] == "Deny"]
    assert len(denies) == 1
    (deny,) = denies
    assert set(as_list(deny["Action"])) == DATA_DENY
    assert as_list(deny["Resource"]) == ["*"]
    assert "Condition" not in deny


def _custodian_permissions() -> set[str]:
    from c7n.config import Config
    from c7n.policy import Policy
    from c7n.resources import load_resources

    load_resources(("aws.*",))
    perms: set[str] = set()
    for f in sorted((ROOT / "checks" / "custodian" / "aws").glob("*.yml")):
        for p in yaml.safe_load(f.read_text())["policies"]:
            pol = Policy(p, Config.empty(region="ap-south-1", account_id="123456789012"))
            pol.validate()
            perms |= set(pol.get_permissions())
    return perms


def test_member_role_covers_check_permissions():
    """Every permission the checks need is granted by SecurityAudit or the inline policy, and none is denied.

    The SecurityAudit fixture is an UNVERIFIED snapshot taken from a third-party mirror (see its `_source`), not
    from AWS directly. Re-check it with `aws iam get-policy-version --policy-arn
    arn:aws:iam::aws:policy/SecurityAudit --version-id <v>` before relying on it.
    """
    snapshot = json.loads((ROOT / "tests" / "fixtures" / "aws" / "security-audit-actions.json").read_text())
    assert "unverified" in snapshot["_source"].lower() and snapshot["version_id"] in snapshot["_source"]
    granted = [a.lower() for a in snapshot["actions"]]
    inline = {a.lower() for s in inline_statements(member_role()) if s["Effect"] == "Allow"
              for a in as_list(s["Action"])}
    needed = _custodian_permissions() | COLLECTOR_ACTIONS | CUSTODIAN_EXTRA_ACTIONS
    missing = sorted(a for a in needed
                     if a.lower() not in inline and not any(fnmatch.fnmatchcase(a.lower(), g) for g in granted))
    assert not missing, f"not granted by SecurityAudit or the inline policy: {missing}"
    # No action a check needs may fall under the explicit data-plane Deny (Deny would win and break the check).
    deny = DATA_DENY | {a for s in inline_statements(member_role()) if s["Effect"] == "Deny" for a in as_list(s["Action"])}
    denied = sorted(a for a in needed if any(fnmatch.fnmatchcase(a.lower(), d.lower()) for d in deny))
    assert not denied, f"needed by checks but explicitly denied: {denied}"
    # The inline policy only adds what SecurityAudit lacks.
    redundant = sorted(a for a in inline if any(fnmatch.fnmatchcase(a, g) for g in granted))
    assert not redundant


# ---------------------------------------------------------------- baseline separation
SERVICE_PREFIXES = ("AWS::Config::", "AWS::SecurityHub::", "AWS::GuardDuty::", "AWS::CloudTrail::",
                    "AWS::WAF::", "AWS::WAFRegional::", "AWS::WAFv2::")


def test_baseline_templates_separate_from_runtime():
    for path in RUNTIME:
        types = {r["Type"] for r in load(path)["Resources"].values()}
        assert not [t for t in types if t.startswith(SERVICE_PREFIXES)], path.name
    names = {p.name for p in BASELINE}
    assert names == {"config-recorder.yaml", "securityhub-cis.yaml", "guardduty.yaml", "org-trail.yaml"}
    expected = {"config-recorder.yaml": "AWS::Config::ConfigurationRecorder",
                "securityhub-cis.yaml": "AWS::SecurityHub::Standard",
                "guardduty.yaml": "AWS::GuardDuty::Detector",
                "org-trail.yaml": "AWS::CloudTrail::Trail"}
    for p in BASELINE:
        assert resources(load(p), expected[p.name]), p.name


def test_org_trail_bucket_object_lock_and_trail_settings():
    tpl = load(DEPLOY / "baseline-optional" / "org-trail.yaml")
    _, bucket = evidence_bucket(tpl)
    assert bucket["Properties"]["ObjectLockEnabled"] is True
    assert bucket["Properties"]["ObjectLockConfiguration"]["Rule"]["DefaultRetention"]["Mode"] == "COMPLIANCE"
    assert int(tpl["Parameters"]["RetentionDays"]["MinValue"]) >= 180
    (trail,) = resources(tpl, "AWS::CloudTrail::Trail").values()
    p = trail["Properties"]
    assert p["IsOrganizationTrail"] and p["IsMultiRegionTrail"] and p["EnableLogFileValidation"]
    assert p["IncludeGlobalServiceEvents"] and p["IsLogging"]


def test_readme_states_baseline_changes_environment_and_cost():
    text = (DEPLOY / "README.md").read_text().lower()
    assert "baseline-optional" in text
    assert "change" in text and "cost" in text


# ---------------------------------------------------------------- container image
def test_dockerfile():
    lines = [ln.strip() for ln in (ROOT / "Dockerfile").read_text().splitlines()
             if ln.strip() and not ln.strip().startswith("#")]
    assert lines[0] == "FROM python:3.12-slim"
    assert 'ENTRYPOINT ["bccm"]' in lines
    users = [ln.split(None, 1)[1] for ln in lines if ln.startswith("USER ")]
    assert users and users[-1] not in ("root", "0", "0:0")
    assert any("deploy/aws/requirements.txt" in ln and "pip install" in ln for ln in lines)
    assert any("deploy/aws/entrypoint.py" in ln for ln in lines if ln.startswith("COPY"))
    reqs = [ln.strip() for ln in (DEPLOY / "requirements.txt").read_text().splitlines()
            if ln.strip() and not ln.startswith("#")]
    assert reqs and all(re.fullmatch(r"[A-Za-z0-9_.\-]+==[A-Za-z0-9_.\-]+", r) for r in reqs), reqs
    pinned = {r.split("==")[0].lower() for r in reqs}
    for dep in ("pyyaml", "ruamel.yaml", "jsonschema", "click", "openpyxl", "python-docx", "boto3", "c7n"):
        assert dep in pinned, dep
    # The image does an editable install with --no-build-isolation: setuptools < 70.1 needs a separate `wheel`.
    versions = {r.split("==")[0].lower(): r.split("==")[1] for r in reqs}
    st = tuple(int(x) for x in versions["setuptools"].split(".")[:2])
    assert st >= (70, 1) or "wheel" in versions, versions["setuptools"]
    ignore = (ROOT / ".dockerignore").read_text().splitlines()
    for entry in (".git", ".superpowers", "out", "tests"):
        assert entry in ignore, entry


# ---------------------------------------------------------------- entrypoint (pure parts)
@pytest.fixture(scope="module")
def ep():
    spec = importlib.util.spec_from_file_location("bccm_deploy_entrypoint", DEPLOY / "entrypoint.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # dataclasses resolve string annotations through sys.modules
    try:
        spec.loader.exec_module(mod)
        yield mod
    finally:
        sys.modules.pop(spec.name, None)


ENV = {"EVIDENCE_BUCKET": "bank-evidence", "PROFILE_S3_KEY": "profiles/bank.yaml",
       "BCCM_REDACTION_KEY": "ab" * 32}


def test_entrypoint_config_requires_env(ep):
    cfg = ep.load_config(ENV)
    assert cfg.bucket == "bank-evidence" and cfg.profile_key == "profiles/bank.yaml"
    assert cfg.repo == "/app"
    for name in ep.REQUIRED_ENV:
        with pytest.raises(ep.ConfigError, match=name):
            ep.load_config({k: v for k, v in ENV.items() if k != name})
    with pytest.raises(ep.ConfigError, match="BCCM_REDACTION_KEY"):
        ep.load_config({**ENV, "BCCM_REDACTION_KEY": "zz" * 32})
    with pytest.raises(ep.ConfigError, match="BCCM_REDACTION_KEY"):
        ep.load_config({**ENV, "BCCM_REDACTION_KEY": "ab" * 31})
    assert ep.load_config({**ENV, "BCCM_REPO": "/srv/content"}).repo == "/srv/content"


def test_entrypoint_run_date_is_ist(ep):
    # 20:30 UTC on 28 Nov is 02:00 IST on 29 Nov.
    assert ep.run_date(datetime(2026, 11, 28, 20, 30, tzinfo=timezone.utc)) == "2026-11-29"


def test_entrypoint_plan_commands(ep, tmp_path):
    cfg = ep.load_config(ENV)
    plan = ep.build_plan(cfg, tmp_path)
    profile = str(tmp_path / "bank.yaml")
    store = "s3://bank-evidence/evidence"
    assert plan.profile_path == tmp_path / "bank.yaml"
    assert plan.commands == [
        ["bccm", "--repo", "/app", "collect", "aws", profile, "--store", store],
        ["bccm", "--repo", "/app", "gap-report", profile, "--store", store,
         "-o", str(tmp_path / "gap-report-redacted.xlsx"), "--redacted"],
        ["bccm", "--repo", "/app", "grc-export", profile, "--store", store,
         "-o", str(tmp_path / "grc-export-redacted"), "--redacted"],
    ]
    for cmd in plan.commands:
        assert ENV["BCCM_REDACTION_KEY"] not in " ".join(cmd)


def test_entrypoint_upload_keys(ep, tmp_path):
    (tmp_path / "gap-report-redacted.xlsx").write_bytes(b"x")
    grc = tmp_path / "grc-export-redacted"
    (grc / "sub").mkdir(parents=True)
    (grc / "controls.csv").write_text("a")
    (grc / "sub" / "x.jsonl").write_text("b")
    plan = ep.build_plan(ep.load_config(ENV), tmp_path)
    assert ep.upload_keys(plan, "2026-11-29") == [
        (tmp_path / "gap-report-redacted.xlsx", "reports/2026-11-29/gap-report-redacted.xlsx"),
        (grc / "controls.csv", "reports/2026-11-29/grc-export-redacted/controls.csv"),
        (grc / "sub" / "x.jsonl", "reports/2026-11-29/grc-export-redacted/sub/x.jsonl"),
    ]


class FakeS3:
    def __init__(self):
        self.downloads, self.uploads = [], []

    def download_file(self, bucket, key, path):
        self.downloads.append((bucket, key))
        Path(path).write_text("bank_name: x\n")

    def upload_file(self, path, bucket, key):
        self.uploads.append((bucket, key))


def test_entrypoint_main_runs_steps_and_uploads(ep):
    s3, calls = FakeS3(), []

    def run(cmd):
        calls.append(cmd)
        if cmd[3] == "gap-report":
            Path(cmd[cmd.index("-o") + 1]).write_bytes(b"x")
        if cmd[3] == "grc-export":
            out = Path(cmd[cmd.index("-o") + 1])
            out.mkdir()
            (out / "controls.csv").write_text("a")
        return 0

    rc = ep.main(env=ENV, s3=s3, run=run, now=datetime(2026, 11, 28, 20, 30, tzinfo=timezone.utc))
    assert rc == 0
    assert s3.downloads == [("bank-evidence", "profiles/bank.yaml")]
    assert [c[3] for c in calls] == ["collect", "gap-report", "grc-export"]
    assert s3.uploads == [("bank-evidence", "reports/2026-11-29/gap-report-redacted.xlsx"),
                          ("bank-evidence", "reports/2026-11-29/grc-export-redacted/controls.csv")]


def test_entrypoint_main_stops_on_failure(ep):
    s3, calls = FakeS3(), []

    def run(cmd):
        calls.append(cmd)
        return 1

    assert ep.main(env=ENV, s3=s3, run=run) == 1
    assert [c[3] for c in calls] == ["collect"]
    assert s3.uploads == []


def test_entrypoint_main_bad_config_exits_nonzero(ep):
    assert ep.main(env={}, s3=FakeS3(), run=lambda cmd: 0) == 2


# ---------------------------------------------------------------- deploy docs agree with the templates
def test_readme_describes_task_entrypoint_not_bccm_entrypoint():
    text = (DEPLOY / "README.md").read_text()
    assert 'ENTRYPOINT ["bccm"]' not in text
    assert "deploy/aws/entrypoint.py" in text


def test_readme_deploy_order_matches_runbook_bootstrap():
    text = (DEPLOY / "README.md").read_text()
    first_deploy = text.index("aws cloudformation deploy")
    assert "placeholder" in text[:first_deploy + 600].lower()
    i_placeholder = text.index("ImageUri=placeholder.invalid/bccm:pending")
    i_push = text.index("docker push")
    i_update = text.index("ImageUri=<RepositoryUri>@sha256:<digest>")
    assert i_placeholder < i_push < i_update


def test_runbook_checks_and_uploads_the_same_profile():
    text = (ROOT / "docs" / "aws-runbook.md").read_text()
    resolved = re.findall(r"^bccm resolve (\S+)", text, re.M)
    uploaded = re.findall(r"^aws s3 cp (\S+) s3://<evidence-bucket>/config/profile\.yaml", text, re.M)
    assert resolved and uploaded and set(resolved) == set(uploaded), (resolved, uploaded)


def test_org_id_description_does_not_overclaim():
    desc = compliance()["Parameters"]["OrgId"]["Description"].lower()
    assert "defence-in-depth" in desc and "trust policy" in desc
    assert "only within" not in desc
