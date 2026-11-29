from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .mappings import Mapping


@dataclass(frozen=True)
class Clause:
    id: str
    source_id: str
    title: str
    section_ref: str | None
    effective_from: str | None
    summary: str
    applies_to_bank_types: tuple[str, ...]
    applies_to_activities: tuple[str, ...]
    superseded_by: str | None
    verification_status: str
    verified_by: str | None
    verified_on: str | None


@dataclass(frozen=True)
class Regulation:
    source_id: str
    title: str
    issuer: str
    circular_no: str | None
    issue_date: str | None
    official_url: str
    clauses: tuple[Clause, ...]
    path: str


@dataclass(frozen=True)
class Responsibility:
    bank: tuple[str, ...]
    itsp: tuple[str, ...]
    csp: tuple[str, ...]


@dataclass(frozen=True)
class Control:
    id: str
    title: str
    objective: str
    domain: str
    clauses: tuple[str, ...]
    responsibility: Responsibility
    automation: str
    frequency: str
    effective_from: str | None
    evidence_required: tuple[str, ...]
    last_reviewed: str
    severity: str
    severity_rationale: str
    severity_approved: bool
    solution_response: str
    applies_when_flags: tuple[str, ...]
    path: str


@dataclass(frozen=True)
class Overlay:
    id: str
    kind: str
    add: tuple[Control, ...]
    modify: tuple[dict, ...]
    not_applicable: tuple[dict, ...]
    path: str


@dataclass(frozen=True)
class Profile:
    bank_name: str
    bank_type: str
    activities: tuple[str, ...]
    clouds: tuple[str, ...]
    in_scope_accounts: tuple[str, ...]
    workload_flags: tuple[str, ...]
    as_of_date: str


@dataclass(frozen=True)
class Repo:
    root: Path
    register_date: str
    regulations: tuple[Regulation, ...]
    controls: tuple[Control, ...]
    overlays: dict[str, Overlay]
    localisation_exceptions: tuple[dict, ...] = ()
    mappings: dict[tuple[str, str], Mapping] = field(default_factory=dict)

    def clause(self, id: str) -> Clause:
        for reg in self.regulations:
            for c in reg.clauses:
                if c.id == id:
                    return c
        raise KeyError(id)

    def control(self, id: str) -> Control:
        for c in self.controls:
            if c.id == id:
                return c
        raise KeyError(id)
