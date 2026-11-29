"""Container entrypoint for the scheduled bccm ECS task.

1. Download the engagement profile from s3://$EVIDENCE_BUCKET/$PROFILE_S3_KEY.
2. `bccm collect aws` into s3://$EVIDENCE_BUCKET/evidence (assumes bccm-readonly in each in-scope account).
3. Write the redacted gap report and redacted GRC export locally (key from $BCCM_REDACTION_KEY).
4. Upload them to s3://$EVIDENCE_BUCKET/reports/<run date, IST>/.

Exits non-zero on the first failure: 2 for bad configuration, otherwise the failing step's exit code.
Raw evidence stays in the bucket; only the redacted outputs are written under reports/.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath

IST = timezone(timedelta(hours=5, minutes=30))
REQUIRED_ENV = ("EVIDENCE_BUCKET", "PROFILE_S3_KEY", "BCCM_REDACTION_KEY")
EVIDENCE_PREFIX = "evidence"
REPORTS_PREFIX = "reports"
GAP_REPORT = "gap-report-redacted.xlsx"
GRC_EXPORT = "grc-export-redacted"


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Config:
    bucket: str
    profile_key: str
    repo: str


@dataclass(frozen=True)
class Plan:
    profile_path: Path
    gap_report: Path
    grc_export: Path
    commands: list[list[str]]


def load_config(env) -> Config:
    missing = [n for n in REQUIRED_ENV if not (env.get(n) or "").strip()]
    if missing:
        raise ConfigError(f"missing environment variable(s): {', '.join(missing)}")
    try:
        key = bytes.fromhex(env["BCCM_REDACTION_KEY"].strip())
    except ValueError:
        raise ConfigError("BCCM_REDACTION_KEY is not hex") from None
    if len(key) < 32:
        raise ConfigError("BCCM_REDACTION_KEY is shorter than 32 bytes")
    return Config(bucket=env["EVIDENCE_BUCKET"].strip(), profile_key=env["PROFILE_S3_KEY"].strip(),
                  repo=(env.get("BCCM_REPO") or "/app").strip())


def run_date(now: datetime) -> str:
    """The IST calendar date of the run (the default schedule fires at 02:00 IST)."""
    return now.astimezone(IST).strftime("%Y-%m-%d")


def build_plan(cfg: Config, workdir: Path) -> Plan:
    workdir = Path(workdir)
    profile = workdir / (PurePosixPath(cfg.profile_key).name or "profile.yaml")
    gap, grc = workdir / GAP_REPORT, workdir / GRC_EXPORT
    store = f"s3://{cfg.bucket}/{EVIDENCE_PREFIX}"
    base = ["bccm", "--repo", cfg.repo]
    return Plan(profile_path=profile, gap_report=gap, grc_export=grc, commands=[
        base + ["collect", "aws", str(profile), "--store", store],
        base + ["gap-report", str(profile), "--store", store, "-o", str(gap), "--redacted"],
        base + ["grc-export", str(profile), "--store", store, "-o", str(grc), "--redacted"],
    ])


def upload_keys(plan: Plan, date: str) -> list[tuple[Path, str]]:
    prefix = f"{REPORTS_PREFIX}/{date}"
    out = [(plan.gap_report, f"{prefix}/{plan.gap_report.name}")]
    for p in sorted(x for x in plan.grc_export.rglob("*") if x.is_file()):
        out.append((p, f"{prefix}/{plan.grc_export.name}/{p.relative_to(plan.grc_export).as_posix()}"))
    return out


def _run(cmd: list[str]) -> int:
    return subprocess.run(cmd, check=False).returncode


def main(env=None, s3=None, run=_run, now: datetime | None = None) -> int:
    env = os.environ if env is None else env
    try:
        cfg = load_config(env)
    except ConfigError as e:
        print(f"ERROR {e}", file=sys.stderr)
        return 2
    if s3 is None:
        import boto3

        s3 = boto3.client("s3")
    date = run_date(now or datetime.now(timezone.utc))
    with tempfile.TemporaryDirectory(prefix="bccm-run-") as tmp:
        plan = build_plan(cfg, Path(tmp))
        print(f"downloading profile s3://{cfg.bucket}/{cfg.profile_key}", flush=True)
        try:
            s3.download_file(cfg.bucket, cfg.profile_key, str(plan.profile_path))
        except Exception as e:  # noqa: BLE001 - report and exit non-zero
            print(f"ERROR could not download profile: {type(e).__name__}: {e}", file=sys.stderr)
            return 1
        for cmd in plan.commands:
            print("running: " + " ".join(cmd[3:5]), flush=True)
            rc = run(cmd)
            if rc != 0:
                print(f"ERROR step {cmd[3]} exited {rc}", file=sys.stderr)
                return rc
        try:
            for path, key in upload_keys(plan, date):
                s3.upload_file(str(path), cfg.bucket, key)
                print(f"uploaded {key}", flush=True)
        except Exception as e:  # noqa: BLE001
            print(f"ERROR upload failed: {type(e).__name__}: {e}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
