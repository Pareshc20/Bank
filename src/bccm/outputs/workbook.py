from __future__ import annotations

from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill

from ..model import Repo
from ..resolver import ScopedControl, ScopedControlSet
from .common import NO_CERTIFY, newest_run, regulation_for, split_text

YELLOW = PatternFill(start_color="FFFF00", end_color="FFFF00", fill_type="solid")
CONTROL_COLS = [
    "Control ID", "Title", "Domain", "Severity", "Automation", "Frequency",
    "Bank responsibility", "ITSP responsibility", "CSP responsibility",
    "Clauses", "Clause verification", "Evidence required", "Status", "Owner", "Evidence link",
]


def _header(ws, cols):
    ws.append(cols)
    for cell in ws[1]:
        cell.font = Font(bold=True)
    ws.freeze_panes = "A2"


def _control_sheet(ws, items: tuple[ScopedControl, ...], upcoming: bool, statuses=None) -> None:
    cols = CONTROL_COLS + (["Effective from"] if upcoming else [])
    _header(ws, cols)
    vcol = cols.index("Clause verification") + 1
    for s in items:
        c = s.control
        row = [
            c.id, c.title, c.domain, c.severity, c.automation, c.frequency,
            ", ".join(c.responsibility.bank), ", ".join(c.responsibility.itsp),
            ", ".join(c.responsibility.csp),
            ", ".join(cl.id for cl in s.clauses),
            "UNVERIFIED" if s.has_unverified else "VERIFIED",
            "; ".join(c.evidence_required),
            statuses[c.id].status if statuses else "not_assessed", "",
            newest_run(statuses[c.id]) if statuses else "",
        ]
        if upcoming:
            row.append(s.effective_from or "")
        ws.append(row)
        if s.has_unverified:
            ws.cell(row=ws.max_row, column=vcol).fill = YELLOW
    for col in ws.columns:
        ws.column_dimensions[col[0].column_letter].width = min(
            60, max(12, max(len(str(c.value or "")) for c in col) + 2)
        )


def write_cover(cover, scoped: ScopedControlSet) -> None:
    p = scoped.profile
    unverified = sum(1 for s in scoped.current + scoped.upcoming if s.has_unverified)
    for k, v in [
        ("Bank name", p.bank_name),
        ("Bank type", p.bank_type),
        ("Activities", ", ".join(p.activities)),
        ("Clouds", ", ".join(p.clouds)),
        ("As-of date", p.as_of_date),
        ("Module version", scoped.module_version),
        ("Register date", scoped.register_date),
        ("Current controls", len(scoped.current)),
        ("Upcoming controls", len(scoped.upcoming)),
        ("Not applicable controls", len(scoped.not_applicable)),
        ("Controls with unverified clauses", unverified),
    ]:
        cover.append([k, v])
    cover.append([])
    cover.append([f"This workbook maps regulatory requirements to controls. {NO_CERTIFY}"])
    cover.column_dimensions["A"].width = 36
    cover.column_dimensions["B"].width = 40


def write_workbook(scoped: ScopedControlSet, repo: Repo, out: Path, statuses=None, redactor=None) -> None:
    wb = Workbook()
    cover = wb.active
    cover.title = "Cover"
    write_cover(cover, scoped)

    _control_sheet(wb.create_sheet("Controls"), scoped.current, False, statuses)
    _control_sheet(wb.create_sheet("Upcoming"), scoped.upcoming, True, statuses)

    ws = wb.create_sheet("Clauses")
    _header(ws, ["Clause ID", "Source", "Title", "Section ref", "Effective from",
                 "Verification status", "Verified by", "Verified on", "Official URL"])
    seen = {}
    for s in scoped.current + scoped.upcoming:
        for cl in s.clauses:
            seen[cl.id] = cl
    for cid in sorted(seen):
        cl = seen[cid]
        reg = regulation_for(repo, cl.source_id)
        ws.append([cl.id, reg.title, cl.title, cl.section_ref or "", cl.effective_from or "",
                   cl.verification_status, cl.verified_by or "", cl.verified_on or "", reg.official_url])
    for col, w in zip("ABCDEFGHI", (14, 40, 40, 16, 14, 18, 18, 14, 50)):
        ws.column_dimensions[col].width = w

    ws = wb.create_sheet("Not applicable")
    _header(ws, ["Control ID", "Reason", "Clause ref", "Overlay"])
    for n in scoped.not_applicable:
        ws.append([n["control_id"], n["reason"], n["clause_ref"], n["overlay"]])

    Path(out).parent.mkdir(parents=True, exist_ok=True)
    if redactor:
        redactor.sheet_values(wb)
    wb.save(out)
