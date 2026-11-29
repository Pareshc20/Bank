from __future__ import annotations

from collections import Counter
from pathlib import Path

from openpyxl import Workbook

from ..model import Repo
from ..resolver import ScopedControlSet
from ..status import STATUS_WORDS, failing_count
from .common import ist
from .workbook import YELLOW, _control_sheet, _header, write_cover

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}
STATUS_ORDER = {"fail": 0, "error": 1, "stale": 2, "incomplete": 3, "not_assessed": 4}
NEXT_ACTION = {
    "fail": "Remediate failing resources",
    "error": "Fix collection error",
    "stale": "Refresh attestation",
    "incomplete": "Add missing automated or manual evidence",
    "not_assessed": "Collect evidence",
}
RERUN_COLLECTION = "Re-run collection"
GAP_COLS = ["Control ID", "Title", "Severity", "Status", "Clauses", "Clause verification",
            "Failing resources", "Latest checked", "Next action"]


def next_action(st) -> str:
    """Stale because the automated result aged out -> re-run collection; otherwise by status."""
    if st.status == "stale" and getattr(st, "stale_reason", None) == "automated":
        return RERUN_COLLECTION
    return NEXT_ACTION[st.status]


def write_gap_report(scoped: ScopedControlSet, repo: Repo, statuses, out: Path, redactor=None) -> None:
    wb = Workbook()
    ws = wb.active
    ws.title = "Summary"
    write_cover(ws, scoped)
    ws.append([])
    ws.append(["Current controls by status"])
    counts = Counter(statuses[s.control.id].status for s in scoped.current)
    for st in STATUS_WORDS:
        ws.append([st, counts.get(st, 0)])

    gaps = [s for s in scoped.current if statuses[s.control.id].status not in ("pass", "attested")]
    gaps.sort(key=lambda s: (SEVERITY_ORDER.get(s.control.severity, 9),
                             STATUS_ORDER.get(statuses[s.control.id].status, 9), s.control.id))
    ws = wb.create_sheet("Gaps")
    _header(ws, GAP_COLS)
    for s in gaps:
        c, st = s.control, statuses[s.control.id]
        ws.append([c.id, c.title, c.severity, st.status, ", ".join(cl.id for cl in s.clauses),
                   "UNVERIFIED" if s.has_unverified else "VERIFIED", failing_count(st),
                   ist(st.latest_checked_at), next_action(st)])
        if s.has_unverified:
            ws.cell(row=ws.max_row, column=6).fill = YELLOW
    for col, w in zip("ABCDEFGHI", (14, 44, 10, 14, 30, 18, 16, 26, 44)):
        ws.column_dimensions[col].width = w

    up = wb.create_sheet("Upcoming")
    _control_sheet(up, scoped.upcoming, True, statuses)

    ws = wb.create_sheet("Localisation exceptions")
    _header(ws, ["Service", "Clouds", "Position", "Verification status"])
    for e in repo.localisation_exceptions:
        ws.append([e.get("service", ""), ", ".join(e.get("clouds", [])), e.get("position", ""),
                   e.get("verification_status", "")])
    for col, w in zip("ABCD", (40, 24, 80, 20)):
        ws.column_dimensions[col].width = w

    Path(out).parent.mkdir(parents=True, exist_ok=True)
    if redactor:
        redactor.sheet_values(wb)
    wb.save(out)
