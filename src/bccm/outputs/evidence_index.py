from __future__ import annotations

from pathlib import Path

from openpyxl import Workbook

from ..model import Repo
from ..resolver import ScopedControlSet
from .common import ist
from .workbook import _header


def _locations(cs, redactor) -> str:
    seen: list[str] = []
    for r in cs.records:
        uri = redactor.token(r.raw_artefact_uri, "resource") if redactor and r.raw_artefact_uri \
            else r.raw_artefact_uri
        item = r.run_id + (f" {uri}" if uri else "")
        if item not in seen:
            seen.append(item)
    return "; ".join(seen)


def write_evidence_index(scoped: ScopedControlSet, repo: Repo, statuses, out: Path, redactor=None) -> None:
    wb = Workbook()
    ws = wb.active
    ws.title = "Evidence index"
    _header(ws, ["Clause ID", "Section ref", "Verification", "Control ID", "Status",
                 "Evidence by result", "Newest evidence", "Evidence locations"])
    rows = []
    for s in scoped.current + scoped.upcoming:
        cs = statuses[s.control.id]
        by_result = "; ".join(f"{k}={v}" for k, v in sorted(cs.counts.items()) if v)
        for cl in s.clauses:
            rows.append([cl.id, cl.section_ref or "", cl.verification_status, s.control.id, cs.status,
                         by_result, ist(cs.latest_checked_at), _locations(cs, redactor)])
    rows.sort(key=lambda r: (r[0], r[3]))
    for r in rows:
        ws.append(r)
    for col, w in zip("ABCDEFGH", (14, 16, 16, 14, 14, 30, 26, 80)):
        ws.column_dimensions[col].width = w
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    if redactor:
        redactor.sheet_values(wb)
    wb.save(out)
