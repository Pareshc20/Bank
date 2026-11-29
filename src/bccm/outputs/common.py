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


def ist(ts: str | None) -> str:
    """Render a stored UTC timestamp in IST, e.g. '29 Nov 2026, 07:30 IST'."""
    if not ts:
        return ""
    from datetime import timedelta, timezone

    from ..status import parse_ts

    d = parse_ts(ts).astimezone(timezone(timedelta(hours=5, minutes=30)))
    return f"{d.day:02d} {d.strftime('%b %Y, %H:%M')} IST"


def newest_run(cs) -> str:
    return max((r.run_id for r in cs.records), default="")
