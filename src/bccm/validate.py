"""Cross-reference validation of a loaded content repository."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

from .model import Repo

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
            elif c.verification_status == "superseded":
                if not c.superseded_by:
                    err(reg.path, c.id, "superseded clause has no superseded_by")
                elif c.superseded_by not in clauses:
                    err(reg.path, c.id, f"superseded_by {c.superseded_by} does not resolve to a clause")

    for ctl, path in all_controls:
        known = [cid for cid in ctl.clauses if cid in clauses]
        for cid in ctl.clauses:
            if cid not in clauses:
                err(path, ctl.id, f"unknown clause reference {cid}")
        sup = [cid for cid in known if clauses[cid].verification_status == "superseded"]
        if known and len(sup) == len(known) and len(known) == len(ctl.clauses):
            err(path, ctl.id, f"control cites only superseded clauses ({', '.join(sup)})")
        elif sup:
            out.append(Finding("warning", path, ctl.id, f"control cites superseded clauses: {', '.join(sup)}"))
        r = ctl.responsibility
        n_a = sum("A" in party for party in (r.bank, r.itsp, r.csp))
        if n_a != 1:
            err(path, ctl.id, f"responsibility must have exactly one accountable party (A), found {n_a}")

    for ov in repo.overlays.values():
        for kind, entries in (("modify", ov.modify), ("not_applicable", ov.not_applicable)):
            for e in entries:
                cid = e.get("control_id")
                if cid not in seen_controls:
                    err(ov.path, ov.id, f"{kind} references unknown control {cid}")
    return out
