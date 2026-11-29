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
    _check_policies(repo, out)
    return out


POLICY_FILE_RE = re.compile(r"^ctl-[a-z]{2,4}-\d{3}$")


def _load_policy_file(path) -> list | None:
    """The `policies` list of a Custodian file, or None when it cannot be read or is malformed."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (yaml.YAMLError, OSError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("policies", []), list):
        return None
    return data.get("policies", [])


def _policy_names_for_control(repo: Repo, cloud: str, control_id: str) -> set[str] | None:
    """Policy names in checks/custodian/<cloud>/<control-id-lower>.yml, or None when that file does not exist."""
    p = repo.root / "checks" / "custodian" / cloud / f"{control_id.lower()}.yml"
    if not p.is_file():
        return None
    return {pol["name"] for pol in _load_policy_file(p) or []
            if isinstance(pol, dict) and isinstance(pol.get("name"), str)}


def _check_policies(repo: Repo, out: list[Finding]) -> None:
    """Rule 8: every policy under checks/custodian/ is read-only and named after its file's control."""
    root = repo.root / "checks" / "custodian"
    if not root.is_dir():
        return
    for path in sorted(p for p in root.rglob("*") if p.suffix in (".yml", ".yaml") and p.is_file()):
        def err(subject: str, msg: str, path=path) -> None:
            out.append(Finding("error", str(path), subject, msg))

        stem = path.stem
        if not POLICY_FILE_RE.match(stem) or path.suffix != ".yml":
            err(stem, "policy file name must be a lower-case control ID with .yml (e.g. ctl-dl-001.yml)")
            continue
        policies = _load_policy_file(path)
        if policies is None:
            err(stem, "policy file cannot be parsed as YAML with a 'policies' list")
            continue
        for i, pol in enumerate(policies):
            name = pol.get("name") if isinstance(pol, dict) else None
            if not isinstance(name, str):
                err(f"{stem}[{i}]", "policy has no name")
                continue
            if not name.startswith(stem + "-"):
                err(name, f"policy name must start with its file's control ID {stem}-")
            if "actions" in pol:
                err(name, "policy must not have actions (checks are read-only)")
            if "mode" in pol:
                mode = pol["mode"]
                if not (isinstance(mode, dict) and mode.get("type") == "pull"):
                    err(name, "policy mode must be absent or type pull")


def _check_mappings(repo: Repo, by_id: dict, out: list[Finding]) -> None:
    for (cid, cloud), m in repo.mappings.items():
        def err(msg: str, m=m) -> None:
            out.append(Finding("error", m.path, m.control_id, msg))

        ctl = by_id.get(cid)
        if ctl is None:
            err(f"mapping references unknown control {cid}")
        # rule 2: a mapping that lists custodian policies needs its control's policy file, and every
        # mapped policy must be defined in it
        known = _policy_names_for_control(repo, cloud, cid)
        if known is None and m.custodian_policies:
            err(f"policy file checks/custodian/{cloud}/{cid.lower()}.yml not found for the mapped custodian "
                "policies")
        if known is not None:
            for name in m.custodian_policies:
                if name not in known:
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
