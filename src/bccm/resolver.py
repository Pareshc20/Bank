"""Resolve the applicable control set for a profile by applying overlays."""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass

from . import __version__
from .model import Clause, Control, Profile, Repo, Responsibility


@dataclass(frozen=True)
class ScopedControl:
    control: Control
    clauses: tuple[Clause, ...]
    effective_from: str | None
    has_unverified: bool


@dataclass(frozen=True)
class ScopedControlSet:
    profile: Profile
    current: tuple[ScopedControl, ...]
    upcoming: tuple[ScopedControl, ...]
    not_applicable: tuple[dict, ...]
    module_version: str
    register_date: str


class ResolveConflict(Exception):
    def __init__(self, control_id: str, overlays: tuple[str, str], detail: str):
        super().__init__(f"{control_id}: {detail} (overlays {overlays[0]!r} and {overlays[1]!r})")
        self.control_id = control_id
        self.overlays = overlays


_FIELDS = {f.name for f in dataclasses.fields(Control)} - {"id", "path"}


def _coerce(field: str, value):
    if field == "responsibility" and isinstance(value, dict):
        return Responsibility(
            tuple(value.get("bank", [])), tuple(value.get("itsp", [])), tuple(value.get("csp", []))
        )
    if isinstance(value, list):
        return tuple(value)
    return value


def _apply_overlays(repo: Repo, profile: Profile):
    overlays = []
    bt = next(
        (o for o in repo.overlays.values() if o.kind == "bank-type" and o.id == profile.bank_type), None
    )
    if bt is None:
        raise KeyError(f"no overlay for bank type {profile.bank_type}")
    overlays.append(bt)
    for act in profile.activities:
        ov = repo.overlays.get(act)
        if ov is None or ov.kind != "activity":
            raise KeyError(f"no overlay for activity {act}")
        overlays.append(ov)

    controls: dict[str, Control] = {c.id: c for c in repo.controls}
    set_by: dict[tuple[str, str], tuple[str, object]] = {}
    modified_by: dict[str, str] = {}
    removed_by: dict[str, str] = {}
    na: list[dict] = []

    for ov in overlays:
        for c in ov.add:
            if c.id in controls:
                raise ValueError(f"overlay {ov.id}: cannot add {c.id}, it already exists")
            controls[c.id] = c
        for m in ov.modify:
            cid = m["control_id"]
            if cid in removed_by:
                raise ResolveConflict(cid, (removed_by[cid], ov.id), "modified after being marked not applicable")
            if cid not in controls:
                raise ValueError(f"overlay {ov.id}: modify of unknown control {cid}")
            changes = {}
            for field, raw in m["set"].items():
                if field not in _FIELDS:
                    raise ValueError(f"overlay {ov.id}: cannot set unknown control field {field!r} on {cid}")
                value = _coerce(field, raw)
                prev = set_by.get((cid, field))
                if prev is not None and prev[1] != value:
                    raise ResolveConflict(cid, (prev[0], ov.id), f"field {field!r} set to different values")
                set_by.setdefault((cid, field), (ov.id, value))
                changes[field] = value
            controls[cid] = dataclasses.replace(controls[cid], **changes)
            modified_by.setdefault(cid, ov.id)
        for n in ov.not_applicable:
            cid = n["control_id"]
            if cid in modified_by:
                raise ResolveConflict(cid, (modified_by[cid], ov.id), "marked not applicable after being modified")
            if cid not in controls:
                raise ValueError(f"overlay {ov.id}: not_applicable of unknown control {cid}")
            if cid in removed_by:
                continue
            removed_by[cid] = ov.id
            na.append({"control_id": cid, "reason": n["reason"], "clause_ref": n["clause_ref"], "overlay": ov.id})
    for cid in removed_by:
        del controls[cid]
    return list(controls.values()), tuple(na)


def _clause_applies(c: Clause, profile: Profile) -> bool:
    if c.superseded_by or c.verification_status == "superseded":
        return False
    if profile.bank_type not in c.applies_to_bank_types and "all" not in c.applies_to_bank_types:
        return False
    return not c.applies_to_activities or bool(set(c.applies_to_activities) & set(profile.activities))


def effective_date(control: Control, clauses) -> str | None:
    """Date a control takes effect given the clauses that back it; None means in force."""
    if control.effective_from:
        return control.effective_from
    dates = [cl.effective_from for cl in clauses]
    if not dates or any(d is None for d in dates):
        return None  # a clause with no effective date is already in force
    return min(dates)


def resolve(repo: Repo, profile: Profile) -> ScopedControlSet:
    controls, na = _apply_overlays(repo, profile)
    current: list[ScopedControl] = []
    upcoming: list[ScopedControl] = []
    for c in controls:
        if c.applies_when_flags and not set(c.applies_when_flags) & set(profile.workload_flags):
            continue
        clauses = []
        for cid in c.clauses:
            try:
                cl = repo.clause(cid)
            except KeyError:
                continue
            if _clause_applies(cl, profile):
                clauses.append(cl)
        if not clauses:
            continue
        eff = effective_date(c, clauses)
        sc = ScopedControl(
            control=c,
            clauses=tuple(clauses),
            effective_from=eff,
            has_unverified=any(cl.verification_status == "unverified" for cl in clauses),
        )
        (current if eff is None or eff <= profile.as_of_date else upcoming).append(sc)
    return ScopedControlSet(
        profile=profile,
        current=tuple(current),
        upcoming=tuple(upcoming),
        not_applicable=na,
        module_version=__version__,
        register_date=repo.register_date,
    )
