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
        "This release provides a regulation register, a control mapping from Indian regulatory "
        "requirements to cloud controls, an audit workbook and a proposal mapping. " + NO_CERTIFY
    )
    doc.add_heading("Coverage", level=1)
    doc.add_paragraph(f"Total controls: {len(repo.controls)}")
    doc.add_heading("Controls per domain", level=2)
    for k, v in sorted(Counter(c.domain for c in repo.controls).items()):
        doc.add_paragraph(f"{k}: {v}", style="List Bullet")
    doc.add_heading("Controls per automation level", level=2)
    for k, v in sorted(Counter(c.automation for c in repo.controls).items()):
        doc.add_paragraph(f"{k}: {v}", style="List Bullet")
    doc.add_heading("Planned in subsequent releases", level=1)
    for item in (
        "Automated cloud checks for AWS, Azure, GCP, OCI.",
        (
            "An in-tenancy runtime that runs inside the bank's own cloud accounts, so raw evidence "
            "never leaves the bank's environment and reports are exported only in redacted form to "
            "systems in India."
        ),
        "Installation by the bank's team from signed releases.",
    ):
        doc.add_paragraph(item, style="List Bullet")
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    doc.save(out)
