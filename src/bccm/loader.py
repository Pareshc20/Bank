"""Load YAML content into models, validating each file against its JSON Schema."""
from __future__ import annotations

import datetime as _dt
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from .mappings import Mapping
from .model import (
    Clause,
    Control,
    Overlay,
    Profile,
    Regulation,
    Repo,
    Responsibility,
)

SCHEMA_DIR = Path(__file__).resolve().parents[2] / "schemas"
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class SchemaError(Exception):
    def __init__(self, path: str, message: str):
        super().__init__(f"{path}: {message}")
        self.path = path
        self.message = message


@lru_cache(maxsize=None)
def _validator(name: str) -> Draft202012Validator:
    schemas = {p.name: json.loads(p.read_text()) for p in SCHEMA_DIR.glob("*.schema.json")}
    registry = Registry().with_resources(
        (s["$id"], Resource.from_contents(s, default_specification=DRAFT202012))
        for s in schemas.values()
    )
    return Draft202012Validator(schemas[f"{name}.schema.json"], registry=registry)


def _iso(obj: Any) -> Any:
    """Recursively convert YAML date/datetime objects to ISO strings."""
    if isinstance(obj, _dt.datetime):
        return obj.date().isoformat()
    if isinstance(obj, _dt.date):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {k: _iso(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_iso(v) for v in obj]
    return obj


def _read(path: Path, schema: str | None) -> Any:
    try:
        data = _iso(yaml.safe_load(path.read_text(encoding="utf-8")))
    except (yaml.YAMLError, OSError, UnicodeDecodeError) as e:
        raise SchemaError(str(path), f"cannot read YAML: {e}") from e
    if schema is not None:
        errors = sorted(_validator(schema).iter_errors(data), key=lambda e: list(e.absolute_path))
        if errors:
            e = errors[0]
            where = ".".join(str(p) for p in e.absolute_path) or "<root>"
            raise SchemaError(str(path), f"{where}: {e.message}")
    return data


def control_schema_errors(d: dict) -> list[str]:
    """Schema errors for one control in YAML form, as 'field: message' strings."""
    errors = sorted(_validator("control").iter_errors({"controls": [d]}), key=lambda e: list(e.absolute_path))
    out = []
    for e in errors:
        where = ".".join(str(p) for p in list(e.absolute_path)[2:]) or "<control>"
        out.append(f"{where}: {e.message}")
    return out


def control_fields() -> frozenset[str]:
    """YAML field names a control may carry (per the control schema)."""
    return frozenset(_validator("control").schema["$defs"]["control"]["properties"])


def control_to_dict(c: Control) -> dict:
    """Inverse of control_from_dict: the control in its YAML form."""
    r = c.responsibility
    d = {
        "id": c.id,
        "title": c.title,
        "objective": c.objective,
        "domain": c.domain,
        "clauses": list(c.clauses),
        "responsibility": {"bank": list(r.bank), "itsp": list(r.itsp), "csp": list(r.csp)},
        "automation": c.automation,
        "frequency": c.frequency,
        "effective_from": c.effective_from,
        "evidence_required": list(c.evidence_required),
        "last_reviewed": c.last_reviewed,
        "severity": c.severity,
        "severity_rationale": c.severity_rationale,
        "severity_approved": c.severity_approved,
        "solution_response": c.solution_response,
    }
    if c.applies_when_flags:
        d["applies_when"] = {"workload_flags": list(c.applies_when_flags)}
    return d


def control_from_dict(d: dict, path: str) -> Control:
    r = d["responsibility"]
    return Control(
        id=d["id"],
        title=d["title"],
        objective=d["objective"],
        domain=d["domain"],
        clauses=tuple(d["clauses"]),
        responsibility=Responsibility(tuple(r["bank"]), tuple(r["itsp"]), tuple(r["csp"])),
        automation=d["automation"],
        frequency=d["frequency"],
        effective_from=d.get("effective_from"),
        evidence_required=tuple(d["evidence_required"]),
        last_reviewed=d["last_reviewed"],
        severity=d["severity"],
        severity_rationale=d["severity_rationale"],
        severity_approved=d["severity_approved"],
        solution_response=d["solution_response"],
        applies_when_flags=tuple((d.get("applies_when") or {}).get("workload_flags", [])),
        path=path,
    )


def _regulation(d: dict, path: str) -> Regulation:
    clauses = []
    for c in d["clauses"]:
        at = c.get("applies_to") or {}
        clauses.append(
            Clause(
                id=c["id"],
                source_id=d["source_id"],
                title=c["title"],
                section_ref=c.get("section_ref"),
                effective_from=c.get("effective_from"),
                summary=c["summary"],
                applies_to_bank_types=tuple(at.get("bank_types", [])),
                applies_to_activities=tuple(at.get("activities", [])),
                superseded_by=c.get("superseded_by"),
                verification_status=c["verification_status"],
                verified_by=c.get("verified_by"),
                verified_on=c.get("verified_on"),
            )
        )
    return Regulation(
        source_id=d["source_id"],
        title=d["title"],
        issuer=d["issuer"],
        circular_no=d.get("circular_no"),
        issue_date=d.get("issue_date"),
        official_url=d["official_url"],
        clauses=tuple(clauses),
        path=path,
    )


def _overlay(d: dict, path: str) -> Overlay:
    return Overlay(
        id=d["id"],
        kind=d["kind"],
        add=tuple(control_from_dict(c, path) for c in d.get("add", [])),
        modify=tuple(d.get("modify", [])),
        not_applicable=tuple(d.get("not_applicable", [])),
        path=path,
    )


def _register_date(root: Path) -> str:
    path = root / "registers" / "REGISTER.yaml"
    data = _read(path, None)
    value = data.get("register_date") if isinstance(data, dict) else None
    if not isinstance(value, str) or not _DATE_RE.match(value):
        raise SchemaError(str(path), "register_date: expected an ISO date YYYY-MM-DD")
    return value


def load_repo(root: Path) -> Repo:
    root = Path(root)
    register_date = _register_date(root)

    regulations = tuple(
        _regulation(_read(p, "regulation"), str(p))
        for p in sorted((root / "registers" / "regulations").glob("*.yaml"))
    )
    controls: list[Control] = []
    for p in sorted((root / "controls").glob("*.yaml")):
        controls.extend(control_from_dict(c, str(p)) for c in _read(p, "control")["controls"])

    overlays: dict[str, Overlay] = {}
    for p in sorted((root / "overlays").glob("**/*.yaml")):
        ov = _overlay(_read(p, "overlay"), str(p))
        if ov.id in overlays:
            raise SchemaError(str(p), f"id: duplicate overlay id {ov.id!r} (also in {overlays[ov.id].path})")
        overlays[ov.id] = ov

    exc_path = root / "registers" / "localisation_exceptions.yaml"
    localisation_exceptions = (
        tuple(_read(exc_path, "localisation_exceptions")["exceptions"]) if exc_path.exists() else ()
    )

    mappings: dict[tuple[str, str], Mapping] = {}
    for p in sorted((root / "mappings").glob("**/*.yaml")):
        d = _read(p, "mapping")
        key = (d["control_id"], d["cloud"])
        if key in mappings:
            raise SchemaError(str(p), f"duplicate mapping for {key[0]} on {key[1]} (also in {mappings[key].path})")
        mappings[key] = Mapping(
            control_id=d["control_id"],
            cloud=d["cloud"],
            custodian_policies=tuple(d.get("custodian_policies", [])),
            collectors=tuple(d.get("collectors", [])),
            regions=d.get("regions", "all"),
            manual_evidence=tuple(d.get("manual_evidence", [])),
            coverage=d["coverage"],
            note=d.get("note", ""),
            path=str(p),
            policy_regions=dict(d.get("policy_regions", {})),
        )

    return Repo(
        root=root,
        register_date=register_date,
        regulations=regulations,
        controls=tuple(controls),
        overlays=overlays,
        localisation_exceptions=localisation_exceptions,
        mappings=mappings,
    )


def load_profile(path: Path) -> Profile:
    d = _read(Path(path), "profile")
    return Profile(
        bank_name=d["bank_name"],
        bank_type=d["bank_type"],
        activities=tuple(d["activities"]),
        clouds=tuple(d["clouds"]),
        in_scope_accounts=tuple(d["in_scope_accounts"]),
        workload_flags=tuple(d["workload_flags"]),
        as_of_date=d["as_of_date"],
    )


def load_bid(path: Path) -> dict[str, str]:
    """Load a bid responses file (control ID -> response text), schema-validated."""
    return dict(_read(Path(path), "bid_responses")["responses"])
