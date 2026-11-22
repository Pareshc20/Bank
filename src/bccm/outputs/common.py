from __future__ import annotations

from ..model import Repo, Responsibility

NO_CERTIFY = "It does not certify compliance."


def split_text(r: Responsibility) -> str:
    parts = []
    for label, roles in (("Bank", r.bank), ("ITSP", r.itsp), ("CSP", r.csp)):
        if roles:
            parts.append(f"{label}: {', '.join(roles)}")
    return " · ".join(parts)


def regulation_for(repo: Repo, source_id: str):
    return next(r for r in repo.regulations if r.source_id == source_id)
