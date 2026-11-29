"""Run read-only Cloud Custodian policies in dry-run mode and normalise the output to evidence records."""
from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import yaml
from c7n.version import version as C7N_VERSION

from .. import __version__
from ..evidence.model import EvidenceRecord
from ..evidence.store import EvidenceStore
from ..model import Repo

INDIAN_REGIONS = ("ap-south-1", "ap-south-2")
GLOBAL_REGION = "us-east-1"
# c7n filters swallow AccessDenied on per-resource calls, so an empty resources.json is not proof of a pass.
DENIAL_MARKERS = ("AccessDenied", "UnauthorizedOperation", "AccessDeniedException",
                  "is not authorized", "UnrecognizedClientException", "ExpiredToken", "InvalidClientTokenId",
                  "AuthFailure", "OptInRequired")
FALLBACK_ID_KEYS = ("Arn", "arn", "ARN", "VolumeId", "InstanceId", "GroupId", "DBInstanceIdentifier",
                    "FileSystemId", "Name", "KeyId", "UserName", "id", "Id")


def regions_for(scope: str, enabled: tuple[str, ...]) -> tuple[str, ...]:
    if scope == "global":
        return (GLOBAL_REGION,)
    if scope == "india":
        return tuple(r for r in enabled if r in INDIAN_REGIONS)
    if scope == "non-india":
        return tuple(r for r in enabled if r not in INDIAN_REGIONS)
    if scope == "all":
        return tuple(enabled)
    raise ValueError(f"unknown region scope {scope!r}")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _id_key(resource_type: str | None) -> str | None:
    """The c7n id field for e.g. 'aws.ebs', or None when it cannot be resolved."""
    try:
        from c7n.provider import clouds
        from c7n.resources import load_resources

        load_resources(("aws.*",))
        cloud, _, name = (resource_type or "").partition(".")
        return clouds[cloud].resources.get(name).resource_type.id
    except Exception:  # noqa: BLE001 - fall back to the common keys
        return None


def _resource_id(res: dict, id_key: str | None) -> str | None:
    for k in ("Arn", "arn", "ARN"):
        if res.get(k):
            return str(res[k])
    for k in ((id_key,) if id_key else ()) + FALLBACK_ID_KEYS:
        if k and res.get(k):
            return str(res[k])
    return None


def _first_denial(*texts: str) -> str | None:
    for text in texts:
        for line in text.splitlines():
            if any(m in line for m in DENIAL_MARKERS):
                return line.strip()[:300]
    return None


def _last_line(text: str) -> str:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    return lines[-1][:300] if lines else ""


def run_custodian(repo: Repo, account: str, regions_enabled: tuple[str, ...], env: dict,
                  store: EvidenceStore, run_id: str, workdir: Path) -> list[EvidenceRecord]:
    records: list[EvidenceRecord] = []
    collector = f"custodian/{C7N_VERSION}"
    for (control_id, cloud), m in sorted(repo.mappings.items()):
        if cloud != "aws" or not m.custodian_policies:
            continue
        pfile = repo.root / "checks" / "custodian" / "aws" / f"{control_id.lower()}.yml"
        types = {p["name"]: p.get("resource")
                 for p in (yaml.safe_load(pfile.read_text(encoding="utf-8")) or {}).get("policies", [])}
        for name in m.custodian_policies:
            for region in regions_for(m.regions_for_policy(name), regions_enabled):
                outdir = Path(workdir) / account / region
                base = dict(control_id=control_id, cloud="aws", account=account, region=region,
                            checked_at=_now(), collector=collector, module_version=__version__,
                            policy_id=name, run_id=run_id)

                def error(note: str) -> EvidenceRecord:
                    return EvidenceRecord(resource_id=None, result="error", note=note[:300] or "custodian error",
                                          **base)

                cmd = ["custodian", "run", "--dryrun", "--cache-period", "0", "-s", str(outdir),
                       "-r", region, str(pfile), "-p", name]
                try:
                    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=600, check=False)
                except (subprocess.TimeoutExpired, OSError) as e:
                    records.append(error(f"custodian did not complete: {e}"))
                    continue
                pdir = outdir / name
                log = pdir / "custodian-run.log"
                log_text = log.read_text(encoding="utf-8", errors="replace") if log.is_file() else ""
                denial = _first_denial(proc.stderr, log_text)
                res_f, meta_f = pdir / "resources.json", pdir / "metadata.json"
                if proc.returncode != 0 or not res_f.is_file():
                    records.append(error(denial or _last_line(proc.stderr) or "custodian produced no output"))
                    continue
                try:
                    resources = json.loads(res_f.read_text(encoding="utf-8"))
                    metadata = json.loads(meta_f.read_text(encoding="utf-8")) if meta_f.is_file() else {}
                except (json.JSONDecodeError, UnicodeDecodeError) as e:
                    records.append(error(denial or f"custodian output is not valid JSON: {e}"))
                    continue
                raw = json.dumps({"resources": resources, "metadata": metadata}, sort_keys=True,
                                 separators=(",", ":")).encode()
                uri, sha = store.put_raw(raw, "json")
                art = dict(raw_artefact_uri=uri, raw_artefact_sha256=sha)
                if resources:
                    key = _id_key(types.get(name))
                    for res in resources:
                        records.append(EvidenceRecord(resource_id=_resource_id(res, key), result="fail",
                                                      **art, **base))
                elif not denial:
                    records.append(EvidenceRecord(resource_id=None, result="pass", **art, **base))
                if denial:
                    records.append(error(denial))
    return records
