"""Control status aggregation. Mirrors portal/logic.js status() exactly."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable

from .evidence.model import EvidenceRecord
from .model import Repo
from .resolver import ScopedControlSet

WINDOW_DAYS = {"daily": 2, "monthly": 31, "quarterly": 92, "annual": 366}
STATUS_WORDS = ("pass", "fail", "error", "attested", "incomplete", "stale", "not_assessed")
CHECK_RESULTS = ("pass", "fail", "error")


@dataclass(frozen=True)
class ControlStatus:
    control_id: str
    status: str
    counts: dict[str, int]
    latest_checked_at: str | None
    records: tuple[EvidenceRecord, ...]


def parse_ts(ts: str) -> datetime:
    d = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return d.replace(tzinfo=timezone.utc) if d.tzinfo is None else d.astimezone(timezone.utc)


def age_days(checked_at: str, now: datetime) -> int:
    """Whole UTC calendar days between the record date and now."""
    return (now.astimezone(timezone.utc).date() - parse_ts(checked_at).date()).days


def latest_checks(records: Iterable[EvidenceRecord]) -> list[EvidenceRecord]:
    """Records of the newest run for each check (control, cloud, account, region, policy or collector).

    A newer run's result for a check replaces everything older for that check, including
    resource-level failures, so an older fail never overrides a newer pass.
    """
    best: dict[tuple, tuple[str, list[EvidenceRecord]]] = {}
    for r in records:
        if r.result not in CHECK_RESULTS:
            continue
        key = (r.control_id, r.cloud, r.account, r.region, r.policy_id or r.collector)
        cur = best.get(key)
        if cur is None or r.run_id > cur[0]:
            best[key] = (r.run_id, [r])
        elif r.run_id == cur[0]:
            cur[1].append(r)
    return [r for _, recs in best.values() for r in recs]


def failing_count(cs: ControlStatus) -> int:
    return sum(1 for r in latest_checks(cs.records) if r.result == "fail")


def _status(automation: str, frequency: str, recs: list[EvidenceRecord], now: datetime) -> str:
    window = WINDOW_DAYS.get(frequency)
    atts = [r for r in recs if r.result == "manual_attested"]
    fresh = any(window is None or age_days(r.checked_at, now) <= window for r in atts)
    stale = bool(atts) and not fresh
    results = {r.result for r in latest_checks(recs)}
    if automation == "automatable":
        for s in ("fail", "error", "pass"):
            if s in results:
                return s
        return "not_assessed"
    if automation == "manual":
        return "attested" if fresh else "stale" if stale else "not_assessed"
    if "fail" in results:
        return "fail"
    if "error" in results:
        return "error"
    has_pass = "pass" in results
    if has_pass and fresh:
        return "pass"
    if has_pass or fresh:
        return "incomplete"
    return "stale" if stale else "not_assessed"


def control_statuses(scoped: ScopedControlSet, repo: Repo, records: Iterable[EvidenceRecord],
                     now: datetime) -> dict[str, ControlStatus]:
    now = now.astimezone(timezone.utc) if now.tzinfo else now.replace(tzinfo=timezone.utc)
    controls = {s.control.id: s.control for s in scoped.current + scoped.upcoming}
    usable: dict[str, list[EvidenceRecord]] = {cid: [] for cid in controls}
    future: dict[str, int] = {cid: 0 for cid in controls}
    for r in records:
        if r.control_id not in controls:
            continue
        if parse_ts(r.checked_at) > now:
            future[r.control_id] += 1
        else:
            usable[r.control_id].append(r)
    out: dict[str, ControlStatus] = {}
    for cid, c in controls.items():
        recs = sorted(usable[cid], key=lambda r: (r.checked_at, r.run_id))
        counts: dict[str, int] = {}
        for r in recs:
            counts[r.result] = counts.get(r.result, 0) + 1
        counts["future_dated"] = future[cid]
        out[cid] = ControlStatus(
            control_id=cid,
            status=_status(c.automation, c.frequency, recs, now),
            counts=counts,
            latest_checked_at=max((r.checked_at for r in recs), key=parse_ts, default=None),
            records=tuple(recs),
        )
    return out
