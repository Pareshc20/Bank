from __future__ import annotations

from collections import Counter
from pathlib import Path

from docx import Document

from .. import __version__
from ..model import Repo
from .common import NO_CERTIFY


def write_offering(repo: Repo, out: Path) -> None:
    doc = Document()
    doc.add_heading("Bank cloud compliance module — offering description", level=0)
    doc.add_paragraph(f"Module version: {__version__}")
    doc.add_paragraph(f"Register date: {repo.register_date}")
    doc.add_paragraph(
        "The module maps Indian regulatory requirements to cloud controls and produces "
        "audit workbooks and proposal sections. " + NO_CERTIFY
    )
    doc.add_heading("Coverage", level=1)
    doc.add_paragraph(f"Total controls: {len(repo.controls)}")
    doc.add_heading("Controls per domain", level=2)
    for k, v in sorted(Counter(c.domain for c in repo.controls).items()):
        doc.add_paragraph(f"{k}: {v}", style="List Bullet")
    doc.add_heading("Controls per automation level", level=2)
    for k, v in sorted(Counter(c.automation for c in repo.controls).items()):
        doc.add_paragraph(f"{k}: {v}", style="List Bullet")
    doc.add_heading("Clouds", level=1)
    doc.add_paragraph("AWS, Azure, GCP, OCI")
    doc.add_heading("Deployment model", level=1)
    doc.add_paragraph(
        "The module runs inside the bank's own cloud accounts; raw evidence never leaves the "
        "bank's environment; reports are exported only in redacted form to systems in India."
    )
    doc.add_heading("Installation", level=1)
    doc.add_paragraph("Installed by the bank's team from signed releases.")
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    doc.save(out)
