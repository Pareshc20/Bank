"""Orchestrate one AWS evidence collection run: custodian policies plus native collectors, per account."""
from __future__ import annotations

import dataclasses
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from c7n.version import version as C7N_VERSION

from .. import __version__
from ..evidence.model import EvidenceRecord, RunMeta, new_run_id
from ..evidence.store import EvidenceStore
from ..model import Profile, Repo
from ..resolver import resolve
from .collectors import COLLECTORS
from .custodian_runner import GLOBAL_REGION, run_custodian


# Non-credential AWS settings the operator's shell may carry (private/VPC endpoints, a corporate CA,
# FIPS endpoints). They reach the custodian subprocesses so custodian talks to the same endpoints as
# the in-process native collectors; credential and profile sources are still dropped.
TRANSPORT_SETTINGS = ("AWS_CA_BUNDLE", "AWS_USE_FIPS_ENDPOINT", "AWS_USE_DUALSTACK_ENDPOINT",
                      "AWS_STS_REGIONAL_ENDPOINTS", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS")


def _is_transport_setting(name: str) -> bool:
    return name in TRANSPORT_SETTINGS or name == "AWS_ENDPOINT_URL" or name.startswith("AWS_ENDPOINT_URL_")


def _iso(now: datetime) -> str:
    return now.strftime("%Y-%m-%dT%H:%M:%SZ")


def collect_aws(repo: Repo, profile: Profile, store: EvidenceStore, role_name: str = "bccm-readonly",
                base_session=None, workdir: Path | None = None, extra_env: dict | None = None) -> RunMeta:
    started = datetime.now(timezone.utc)
    run_id = new_run_id(started)
    base = base_session or boto3.session.Session()
    scoped = resolve(repo, profile)
    ids = {s.control.id for s in scoped.current + scoped.upcoming}
    mappings = {k: m for k, m in repo.mappings.items() if k[1] == "aws" and k[0] in ids}
    scoped_repo = dataclasses.replace(repo, mappings=mappings)
    # collector name -> controls (sorted) that list it; each collector runs once per account.
    by_collector: dict[str, list[str]] = {}
    for (cid, _), m in sorted(mappings.items()):
        for name in m.collectors:
            by_collector.setdefault(name, []).append(cid)

    records: list[EvidenceRecord] = []
    regions_seen: set[str] = set()
    tmp = None if workdir else tempfile.TemporaryDirectory(prefix="bccm-collect-")
    work = Path(workdir) if workdir else Path(tmp.name)
    try:
        for account in profile.in_scope_accounts:
            def errors(note: str, controls=None) -> list[EvidenceRecord]:
                return [EvidenceRecord(control_id=cid, cloud="aws", account=account, region=None,
                                       resource_id=None, result="error", checked_at=_iso(datetime.now(timezone.utc)),
                                       collector="bccm/collect-aws", module_version=__version__, policy_id=None,
                                       run_id=run_id, note=note[:300]) for cid in (controls if controls is not None else [c for c, _ in sorted(mappings)])]
            try:
                creds = base.client("sts").assume_role(
                    RoleArn=f"arn:aws:iam::{account}:role/{role_name}",
                    RoleSessionName="bccm-collect")["Credentials"]
                session = boto3.session.Session(
                    aws_access_key_id=creds["AccessKeyId"], aws_secret_access_key=creds["SecretAccessKey"],
                    aws_session_token=creds["SessionToken"], region_name=GLOBAL_REGION)
            except (ClientError, BotoCoreError) as e:
                records += errors(f"could not assume role {role_name}: {e}")
                continue
            try:
                enabled = tuple(sorted(r["RegionName"] for r in session.client(
                    "ec2", region_name=GLOBAL_REGION).describe_regions(AllRegions=False)["Regions"]))
            except (ClientError, BotoCoreError) as e:
                records += errors(f"could not list enabled regions: {e}")
                continue
            regions_seen.update(enabled)
            env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_") or _is_transport_setting(k)}
            env.update(extra_env or {})
            for k in ("AWS_SECURITY_TOKEN", "AWS_PROFILE"):
                env.pop(k, None)
            env.update(AWS_ACCESS_KEY_ID=creds["AccessKeyId"], AWS_SECRET_ACCESS_KEY=creds["SecretAccessKey"],
                       AWS_SESSION_TOKEN=creds["SessionToken"], AWS_DEFAULT_REGION=GLOBAL_REGION)
            try:
                records += run_custodian(scoped_repo, account, enabled, env, store, run_id, work)
            except Exception as e:  # noqa: BLE001 - one failure must not lose the whole run's evidence
                records += errors(f"custodian failed: {type(e).__name__}: {e}",
                                  [c for (c, _), m in sorted(mappings.items()) if m.custodian_policies])
            for name, controls in sorted(by_collector.items()):
                fn = COLLECTORS[name]
                try:
                    first = fn(session, account, controls[0], store, run_id, regions=enabled)
                except Exception as e:  # noqa: BLE001
                    records += errors(f"collector {name} failed: {type(e).__name__}: {e}", controls)
                    continue
                records += first
                for cid in controls[1:]:
                    records += [dataclasses.replace(r, control_id=cid) for r in first]
    finally:
        if tmp:
            tmp.cleanup()
    meta = RunMeta(run_id=run_id, started_at=_iso(started), finished_at=_iso(datetime.now(timezone.utc)),
                   module_version=__version__, kind="aws", accounts=tuple(profile.in_scope_accounts),
                   regions=tuple(sorted(regions_seen)), tool_versions={"c7n": C7N_VERSION, "bccm": __version__})
    store.write_run(meta, records)
    return meta
