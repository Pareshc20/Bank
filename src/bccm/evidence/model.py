"""Evidence record and run metadata."""
from __future__ import annotations

import json
import secrets
from dataclasses import asdict, dataclass, fields
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any

from jsonschema import Draft202012Validator

from ..loader import SCHEMA_DIR

RESULTS = ("pass", "fail", "not_applicable", "error", "manual_attested", "not_assessed", "supporting")
KINDS = ("aws", "manual")


@lru_cache(maxsize=None)
def _validator() -> Draft202012Validator:
    return Draft202012Validator(json.loads((SCHEMA_DIR / "evidence.schema.json").read_text()))


@dataclass(frozen=True)
class EvidenceRecord:
    control_id: str
    cloud: str
    account: str | None
    region: str | None
    resource_id: str | None
    result: str
    checked_at: str
    collector: str
    module_version: str
    policy_id: str | None
    run_id: str
    raw_artefact_uri: str | None = None
    raw_artefact_sha256: str | None = None
    config_snapshot_uri: str | None = None
    config_snapshot_sha256: str | None = None
    attested_by: str | None = None
    note: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "EvidenceRecord":
        names = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in d.items() if k in names})

    def validate(self) -> None:
        """Raise ValueError naming the first offending field."""
        errors = sorted(_validator().iter_errors(self.to_dict()), key=lambda e: list(e.absolute_path))
        if errors:
            e = errors[0]
            where = ".".join(str(p) for p in e.absolute_path) or "<record>"
            raise ValueError(f"invalid evidence record: {where}: {e.message}")


@dataclass(frozen=True)
class RunMeta:
    run_id: str
    started_at: str
    finished_at: str
    module_version: str
    kind: str
    accounts: tuple
    regions: tuple
    tool_versions: dict

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["accounts"] = list(self.accounts)
        d["regions"] = list(self.regions)
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "RunMeta":
        return cls(
            run_id=d["run_id"], started_at=d["started_at"], finished_at=d["finished_at"],
            module_version=d["module_version"], kind=d["kind"],
            accounts=tuple(d.get("accounts", ())), regions=tuple(d.get("regions", ())),
            tool_versions=dict(d.get("tool_versions", {})),
        )


def new_run_id(now: datetime) -> str:
    """`YYYYMMDDTHHMMSSZ-<8 hex>`: sorts by time; the random suffix keeps runs in the same second apart."""
    if now.tzinfo is not None:
        now = now.astimezone(timezone.utc)
    return now.strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(4)
