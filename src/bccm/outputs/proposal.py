from __future__ import annotations

from collections import defaultdict
from pathlib import Path

from docx import Document

from ..loader import load_bid
from ..model import Repo
from ..resolver import ScopedControl, ScopedControlSet, effective_date
from .common import NO_CERTIFY, regulation_for, split_text


def _verified(s: ScopedControl):
    return [cl for cl in s.clauses if cl.verification_status == "verified"]


def _eff(s: ScopedControl):
    return effective_date(s.control, _verified(s))


def _domain_tables(doc, repo, items, bid, with_date):
    by_domain: dict[str, list] = defaultdict(list)
    for s in items:
        by_domain[s.control.domain].append(s)
    for domain in sorted(by_domain):
        doc.add_heading(domain, level=3)
        cols = ["Requirement", "Control", "Responsibility split", "How addressed"]
        if with_date:
            cols.append("Effective from")
        t = doc.add_table(rows=1, cols=len(cols))
        t.style = "Table Grid"
        for i, c in enumerate(cols):
            t.rows[0].cells[i].text = c
        for s in by_domain[domain]:
            c = s.control
            req = "\n".join(
                f"{cl.id}" + (f" {cl.section_ref}" if cl.section_ref else "")
                + f" ({regulation_for(repo, cl.source_id).title})"
                for cl in _verified(s)
            )
            vals = [req, f"{c.id} {c.title}", split_text(c.responsibility),
                    bid.get(c.id, c.solution_response)]
            if with_date:
                vals.append(_eff(s) or "")
            cells = t.add_row().cells
            for i, v in enumerate(vals):
                cells[i].text = v


def write_proposal(scoped: ScopedControlSet, repo: Repo, out: Path, bid_dir: Path | None = None) -> None:
    bid = load_bid(Path(bid_dir) / "responses.yaml") if bid_dir else {}
    name = scoped.profile.bank_name
    doc = Document()
    doc.add_heading(f"Regulatory compliance mapping — {name}", level=0)
    doc.add_paragraph(f"Module version: {scoped.module_version}")
    doc.add_paragraph(f"Register date: {scoped.register_date}")
    doc.add_paragraph(f"As-of date: {scoped.profile.as_of_date}")
    doc.add_paragraph(
        "This section maps regulatory requirements to controls. " + NO_CERTIFY
    )

    asof = scoped.profile.as_of_date
    cur, up = [], []
    for s in scoped.current + scoped.upcoming:
        if _verified(s):
            e = _eff(s)
            (cur if e is None or e <= asof else up).append(s)
    doc.add_heading("Requirements in force", level=1)
    if cur:
        _domain_tables(doc, repo, cur, bid, False)
    else:
        doc.add_paragraph("No verified requirements are listed at this time.")
    doc.add_heading("Obligations taking effect later", level=1)
    if up:
        _domain_tables(doc, repo, up, bid, True)
    else:
        doc.add_paragraph("No verified later obligations are listed at this time.")

    omitted = [s for s in scoped.current + scoped.upcoming if not _verified(s)]
    omitted_cur = sum(1 for s in omitted if s in scoped.current)
    omitted_up = len(omitted) - omitted_cur
    doc.add_heading("Requirements pending verification", level=1)
    doc.add_paragraph(
        f"Controls omitted because their requirements are not yet verified "
        f"against the primary source: {omitted_cur} current, {omitted_up} later."
    )
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    doc.save(out)
