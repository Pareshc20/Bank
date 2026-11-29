"""Cross-reference validation of a loaded content repository."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

import yaml

from .mappings import COLLECTORS
from .model import Control, Repo
from .resolver import InvalidModification, apply_modification

PRIMARY_HOSTS = ("rbi.org.in", "sebi.gov.in", "cert-in.org.in", "meity.gov.in", "egazette.gov.in")
CONTROL_ID_RE = re.compile(r"^CTL-[A-Z]{2,4}-\d{3}$")
CLAUSE_ID_RE = re.compile(r"^[A-Z]+(-[A-Z]+)*-\d{2}$")


@dataclass(frozen=True)
class Finding:
    level: str  # "error" | "warning"
    path: str
    subject_id: str
    message: str


def _host_allowed(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return any(host == h or host.endswith("." + h) for h in PRIMARY_HOSTS)


def validate_repo(repo: Repo) -> list[Finding]:
    out: list[Finding] = []

    def err(path: str, subject: str, msg: str) -> None:
        out.append(Finding("error", path, subject, msg))

    clauses = {}  # id -> Clause (first occurrence)
    for reg in repo.regulations:
        if not _host_allowed(reg.official_url):
            err(reg.path, reg.source_id,
                f"official_url host {urlparse(reg.official_url).hostname!r} is not a primary source "
                f"({', '.join(PRIMARY_HOSTS)})")
        for c in reg.clauses:
            if not CLAUSE_ID_RE.match(c.id):
                err(reg.path, c.id, f"clause id does not match pattern {CLAUSE_ID_RE.pattern}")
            if c.id in clauses:
                err(reg.path, c.id, "duplicate clause id")
            else:
                clauses[c.id] = c

    # controls: baseline plus overlay-added
    seen_controls: dict[str, str] = {}
    all_controls = [(c, c.path) for c in repo.controls]
    for ov in repo.overlays.values():
        all_controls.extend((c, ov.path) for c in ov.add)
    for ctl, path in all_controls:
        if not CONTROL_ID_RE.match(ctl.id):
            err(path, ctl.id, f"control id does not match pattern {CONTROL_ID_RE.pattern}")
        if ctl.id in seen_controls:
            err(path, ctl.id, f"duplicate control id (also in {seen_controls[ctl.id]})")
        else:
            seen_controls[ctl.id] = path

    for reg in repo.regulations:
        for c in reg.clauses:
            if c.verification_status == "verified":
                missing = [n for n, v in (("verified_by", c.verified_by), ("verified_on", c.verified_on)) if not v]
                if missing:
                    err(reg.path, c.id, f"verified clause is missing {' and '.join(missing)}")
            if c.verification_status == "superseded":
                if not c.superseded_by:
                    err(reg.path, c.id, "superseded clause has no superseded_by")
            elif c.superseded_by:
                err(reg.path, c.id, f"superseded_by {c.superseded_by} is set but verification_status is "
                                    f"{c.verification_status!r}, not 'superseded'")
            if c.superseded_by and c.superseded_by not in clauses:
                err(reg.path, c.id, f"superseded_by {c.superseded_by} does not resolve to a clause")

    for ctl, path in all_controls:
        _check_control(ctl, path, clauses, out)

    by_id: dict = {}
    for ctl, _ in all_controls:
        by_id.setdefault(ctl.id, ctl)
    for ov in repo.overlays.values():
        for kind, entries in (("modify", ov.modify), ("not_applicable", ov.not_applicable)):
            for e in entries:
                cid = e.get("control_id")
                if cid not in seen_controls:
                    err(ov.path, ov.id, f"{kind} references unknown control {cid}")
        for m in ov.modify:
            base = by_id.get(m.get("control_id"))
            if base is None:
                continue
            try:
                merged = apply_modification(base, m["set"], ov.id)
            except InvalidModification as e:
                for msg in e.errors:
                    err(ov.path, base.id, f"overlay {ov.id} modify: {msg}")
                continue
            _check_control(merged, ov.path, clauses, out, f"overlay {ov.id} modify: ")
    _check_mappings(repo, by_id, out)
    return out


def _policy_names(repo: Repo, cloud: str) -> set[str] | None:
    """Custodian policy names for a cloud, or None when checks/custodian/<cloud>/ does not exist."""
    d = repo.root / "checks" / "custodian" / cloud
    if not d.is_dir():
        return None
    names: set[str] = set()
    for p in sorted(d.glob("*.yml")):
        try:
            data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        except (yaml.YAMLError, OSError, UnicodeDecodeError):
            continue
        for pol in data.get("policies", []) if isinstance(data, dict) else []:
            if isinstance(pol, dict) and isinstance(pol.get("name"), str):
                names.add(pol["name"])
    return names


def _check_mappings(repo: Repo, by_id: dict, out: list[Finding]) -> None:
    known: dict[str, set[str] | None] = {}
    for (cid, cloud), m in repo.mappings.items():
        def err(msg: str, m=m) -> None:
            out.append(Finding("error", m.path, m.control_id, msg))

        ctl = by_id.get(cid)
        if ctl is None:
            err(f"mapping references unknown control {cid}")
        if cloud not in known:
            known[cloud] = _policy_names(repo, cloud)
        if known[cloud] is not None:
            for name in m.custodian_policies:
                if name not in known[cloud]:
                    err(f"unknown custodian policy {name}")
        if cloud == "aws":
            for name in m.collectors:
                if name not in COLLECTORS:
                    err(f"unknown collector {name}")
        for name in m.policy_regions:
            if name not in m.custodian_policies:
                err(f"policy_regions names {name}, which is not in custodian_policies")
        if ctl is not None and ctl.automation == "manual":
            if m.coverage != "none":
                err(f"control {cid} is manual so mapping coverage must be none, not {m.coverage}")
            if m.custodian_policies or m.collectors:
                err(f"control {cid} is manual so mapping must list no policies or collectors")
        if m.coverage == "full" and not (m.custodian_policies or m.collectors):
            err("coverage full requires at least one policy or collector")


def _check_control(ctl: Control, path: str, clauses: dict, out: list[Finding], prefix: str = "") -> None:
    """Clause references, supersession and accountability rules for one control."""

    def add(level: str, msg: str) -> None:
        out.append(Finding(level, path, ctl.id, prefix + msg))

    known = [cid for cid in ctl.clauses if cid in clauses]
    for cid in ctl.clauses:
        if cid not in clauses:
            add("error", f"unknown clause reference {cid}")
    sup = [cid for cid in known if clauses[cid].verification_status == "superseded"]
    dropped = False
    for cid in sup:
        repl = clauses[cid].superseded_by
        if repl and repl not in ctl.clauses:
            dropped = True
            add("error", f"control {ctl.id} cites superseded clause {cid} but not its replacement {repl}")
    if not dropped:
        if known and len(sup) == len(known) and len(known) == len(ctl.clauses):
            add("error", f"control cites only superseded clauses ({', '.join(sup)})")
        elif sup:
            add("warning", f"control cites superseded clauses: {', '.join(sup)}")
    r = ctl.responsibility
    n_a = sum("A" in party for party in (r.bank, r.itsp, r.csp))
    if n_a != 1:
        add("error", f"responsibility must have exactly one accountable party (A), found {n_a}")
