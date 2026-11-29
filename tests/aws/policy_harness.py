"""Run Cloud Custodian policy files in dry-run mode and collect the resources each policy found."""
from __future__ import annotations

import json
import subprocess
from collections.abc import Iterable
from pathlib import Path

import yaml

POLICY_DIR = Path(__file__).resolve().parents[2] / "checks" / "custodian" / "aws"

# Policies moto cannot exercise end to end; they are covered by `custodian validate` only.
VALIDATE_ONLY: dict[str, str] = {
    # c7n pins the SQS client to https://sqs.<region>.amazonaws.com, ignoring AWS_ENDPOINT_URL,
    # so the policy cannot reach the moto server (and must not reach real AWS from tests).
    "ctl-dl-001-sqs-outside-india": "c7n hard-codes the SQS endpoint; moto server unreachable",
    # moto 5.2 does not implement wafv2 ListResourcesForWebACL, which c7n's wafv2-enabled filter calls
    # once any web ACL exists. Only the scheme half is smoke-tested (no web ACLs present).
    "ctl-net-003-alb-internet-facing-no-waf": "moto lacks wafv2 ListResourcesForWebACL",
    # moto 5.2 does not implement ssm DescribeInstanceInformation, which c7n's ec2 `ssm` filter calls
    # for every instance; there is no moto state that makes an instance SSM-managed.
    "ctl-vul-002-ec2-not-ssm-managed": "moto lacks ssm DescribeInstanceInformation",
}


def policy_names(path: Path) -> list[str]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return [p["name"] for p in data.get("policies", [])]


def all_policy_names() -> set[str]:
    return {n for p in sorted(POLICY_DIR.glob("*.yml")) for n in policy_names(p)}


def runnable_names(path: Path) -> list[str]:
    """Policy names in `path` that moto can exercise (everything not in VALIDATE_ONLY)."""
    return [n for n in policy_names(path) if n not in VALIDATE_ONLY]


def assert_policy_coverage(files: Iterable[str], tested: set[str]) -> None:
    """Every policy in the given control files is behaviour-tested or declared VALIDATE_ONLY, not both."""
    for control in files:
        assert (POLICY_DIR / f"{control}.yml").is_file(), control
    expected = {n for c in files for n in policy_names(POLICY_DIR / f"{c}.yml")}
    assert expected, "no policies found"
    validate_only = set(VALIDATE_ONLY) & expected
    assert not tested & validate_only, sorted(tested & validate_only)
    assert tested <= expected, f"tested names not in the files: {sorted(tested - expected)}"
    assert expected <= tested | validate_only, f"untested: {sorted(expected - tested - validate_only)}"
    assert set(VALIDATE_ONLY) <= all_policy_names(), f"stale VALIDATE_ONLY: {sorted(set(VALIDATE_ONLY) - all_policy_names())}"


def run_policy_file(path: Path, region: str, outdir: Path, env: dict,
                    policies: Iterable[str] | None = None) -> dict[str, list[dict]]:
    """`custodian run --dryrun -s outdir -r region path`; returns {policy name: resources}.

    `policies` restricts the run to those names (`-p` each); default is every policy in the file.
    The resource cache is disabled so a run never sees resources from an earlier run.
    """
    names = list(policy_names(path) if policies is None else policies)
    cmd = ["custodian", "run", "--dryrun", "--cache-period", "0", "-s", str(outdir), "-r", region, str(path)]
    if policies is not None:
        for n in names:
            cmd += ["-p", n]
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=300, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"custodian run failed ({proc.returncode}):\n{proc.stdout}\n{proc.stderr}")
    out: dict[str, list[dict]] = {}
    for name in names:
        f = outdir / name / "resources.json"
        if not f.is_file():
            raise RuntimeError(f"no resources.json for policy {name}:\n{proc.stderr}")
        out[name] = json.loads(f.read_text(encoding="utf-8"))
    return out
