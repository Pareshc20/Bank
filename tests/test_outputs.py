import re
import shutil
from pathlib import Path

import pytest
import yaml
from docx import Document
from openpyxl import load_workbook

from bccm.loader import SchemaError, load_profile, load_repo
from bccm.outputs import write_offering, write_proposal, write_workbook
from bccm.resolver import resolve

MINI = Path(__file__).parent / "fixtures" / "mini_repo"
REAL = Path(__file__).parent.parent
FORBIDDEN = re.compile(r"is compliant|ensures compliance", re.I)


def _mini(tmp_path, verified=()):
    dst = tmp_path / "repo"
    shutil.copytree(MINI, dst)
    if verified:
        p = dst / "registers" / "regulations" / "rbi-out.yaml"
        d = yaml.safe_load(p.read_text())
        for c in d["clauses"]:
            if c["id"] in verified:
                c.update(verification_status="verified", verified_by="Counsel", verified_on="2026-11-01",
                         section_ref=c.get("section_ref") or "para 5")
        p.write_text(yaml.safe_dump(d))
    repo = load_repo(dst)
    profile = load_profile(dst / "profiles" / "examples" / "scb-aws-payments.yaml")
    return repo, resolve(repo, profile)


def _real():
    repo = load_repo(REAL)
    return repo, resolve(repo, load_profile(REAL / "profiles" / "examples" / "scb-aws-payments.yaml"))


def _doc_text(path):
    d = Document(path)
    parts = [p.text for p in d.paragraphs]
    for t in d.tables:
        for row in t.rows:
            parts.extend(c.text for c in row.cells)
    return "\n".join(parts)


def _wb_text(path):
    wb = load_workbook(path)
    return "\n".join(str(c.value) for ws in wb for row in ws.iter_rows() for c in row if c.value is not None)


def test_workbook_has_expected_sheets_and_cover_metadata(tmp_path):
    repo, scoped = _real()
    out = tmp_path / "wb.xlsx"
    write_workbook(scoped, repo, out)
    wb = load_workbook(out)
    assert wb.sheetnames == ["Cover", "Controls", "Upcoming", "Clauses", "Not applicable"]
    cover = {r[0].value: r[1].value for r in wb["Cover"].iter_rows() if r[0].value}
    assert cover["Module version"] == scoped.module_version
    assert cover["Register date"] == scoped.register_date
    assert "does not certify compliance" in _wb_text(out)
    heads = [c.value for c in wb["Controls"][1]]
    assert heads[:3] == ["Control ID", "Title", "Domain"]
    assert "Clause verification" in heads and "Evidence link" in heads
    assert "Effective from" in [c.value for c in wb["Upcoming"][1]]
    ids = [r[0].value for r in wb["Clauses"].iter_rows(min_row=2)]
    assert ids == sorted(ids) and len(ids) == len(set(ids))


def test_workbook_marks_unverified_clauses_yellow(tmp_path):
    repo, scoped = _mini(tmp_path, verified=("RBI-OUT-01",))
    out = tmp_path / "wb.xlsx"
    write_workbook(scoped, repo, out)
    ws = load_workbook(out)["Controls"]
    col = [c.value for c in ws[1]].index("Clause verification")
    rows = {r[0].value: r[col] for r in ws.iter_rows(min_row=2)}
    assert rows["CTL-GOV-001"].value == "VERIFIED"
    assert rows["CTL-GOV-002"].value == "UNVERIFIED"
    assert rows["CTL-GOV-002"].fill.start_color.rgb.endswith("FFFF00")
    assert rows["CTL-GOV-001"].fill.start_color.rgb.endswith("FFFF00") is False


def test_workbook_upcoming_sheet_contains_future_controls(tmp_path):
    repo, scoped = _real()
    out = tmp_path / "wb.xlsx"
    write_workbook(scoped, repo, out)
    ws = load_workbook(out)["Upcoming"]
    assert "CTL-PRIV-002" in [r[0].value for r in ws.iter_rows(min_row=2)]


def test_proposal_excludes_unverified_entirely(tmp_path):
    repo, scoped = _mini(tmp_path)
    out = tmp_path / "p.docx"
    write_proposal(scoped, repo, out)
    text = _doc_text(out)
    assert not re.search(r"RBI-OUT-\d\d", text)
    assert "CTL-GOV-001" not in text
    assert f"{len(scoped.current)} current, {len(scoped.upcoming)} later" in text


def test_mixed_control_lists_only_verified_clauses(tmp_path):
    repo, scoped = _mini(tmp_path, verified=("RBI-OUT-02",))
    out = tmp_path / "p.docx"
    write_proposal(scoped, repo, out)
    text = _doc_text(out)
    assert "CTL-GOV-002" in text
    assert "RBI-OUT-02" in text
    assert "RBI-OUT-03" not in text and "RBI-OUT-01" not in text
    assert "Bank: A · ITSP: R · CSP: C" in text
    assert "1 current, 0 later" in text


def test_bid_override_replaces_solution_response(tmp_path):
    repo, scoped = _mini(tmp_path, verified=("RBI-OUT-02",))
    bid = tmp_path / "bids" / "x"
    bid.mkdir(parents=True)
    (bid / "responses.yaml").write_text(yaml.safe_dump({"responses": {"CTL-GOV-002": "Bespoke answer."}}))
    out = tmp_path / "p.docx"
    write_proposal(scoped, repo, out, bid)
    text = _doc_text(out)
    assert "Bespoke answer." in text
    assert "We provide an assessment template." not in text


def test_invalid_bid_file_rejected(tmp_path):
    repo, scoped = _mini(tmp_path)
    bid = tmp_path / "bid"
    bid.mkdir()
    (bid / "responses.yaml").write_text("responses: {not-a-control: x}\n")
    with pytest.raises(SchemaError):
        write_proposal(scoped, repo, tmp_path / "p.docx", bid)


def test_no_output_claims_compliance(tmp_path):
    repo, scoped = _mini(tmp_path, verified=("RBI-OUT-01", "RBI-OUT-02"))
    write_workbook(scoped, repo, tmp_path / "w.xlsx")
    write_proposal(scoped, repo, tmp_path / "out" / "p.docx")
    write_offering(repo, tmp_path / "o.docx")
    for text in (_wb_text(tmp_path / "w.xlsx"), _doc_text(tmp_path / "out" / "p.docx"),
                 _doc_text(tmp_path / "o.docx")):
        assert not FORBIDDEN.search(text)
    assert "does not certify compliance" in _doc_text(tmp_path / "o.docx")


def test_offering_counts_match_repo(tmp_path):
    repo, _ = _real()
    out = tmp_path / "o.docx"
    write_offering(repo, out)
    text = _doc_text(out)
    assert f"Total controls: {len(repo.controls)}" in text
    for dom in {c.domain for c in repo.controls}:
        n = sum(1 for c in repo.controls if c.domain == dom)
        assert f"{dom}: {n}" in text
    for lvl in {c.automation for c in repo.controls}:
        n = sum(1 for c in repo.controls if c.automation == lvl)
        assert f"{lvl}: {n}" in text
    for cloud in ("AWS", "Azure", "GCP", "OCI"):
        assert cloud in text
    assert "raw evidence never leaves the bank's environment" in text


def test_effective_date_uses_verified_clauses_only(tmp_path):
    repo, _ = _mini(tmp_path)
    dst = tmp_path / "repo"
    p = dst / "registers" / "regulations" / "rbi-out.yaml"
    d = yaml.safe_load(p.read_text())
    for c in d["clauses"]:
        if c["id"] == "RBI-OUT-02":  # undated, stays unverified
            c.pop("effective_from", None)
        if c["id"] == "RBI-OUT-03":
            c.update(verification_status="verified", verified_by="Counsel", verified_on="2026-11-01",
                     section_ref="para 9", effective_from="2027-05-13",
                     applies_to={"bank_types": ["scb"]})
    p.write_text(yaml.safe_dump(d))
    cp = dst / "controls" / "gov.yaml"
    cd = yaml.safe_load(cp.read_text())
    for c in cd["controls"]:
        c.pop("effective_from", None)
    cp.write_text(yaml.safe_dump(cd))
    repo = load_repo(dst)
    scoped = resolve(repo, load_profile(dst / "profiles" / "examples" / "scb-aws-payments.yaml"))
    assert "CTL-GOV-002" in [s.control.id for s in scoped.current]
    out = tmp_path / "p.docx"
    write_proposal(scoped, repo, out)
    doc = Document(out)
    sections, cur = {}, None
    for el in doc.element.body.iterchildren():
        tag = el.tag.split("}")[1]
        txt = "".join(t.text or "" for t in el.iter() if t.tag.endswith("}t"))
        if tag == "p" and txt in ("Requirements in force", "Obligations taking effect later",
                                  "Requirements pending verification"):
            cur = txt
            sections[cur] = ""
        elif cur:
            sections[cur] += txt
    assert "CTL-GOV-002" in sections["Obligations taking effect later"]
    assert "2027-05-13" in sections["Obligations taking effect later"]
    assert "CTL-GOV-002" not in sections["Requirements in force"]
    assert "1 current, 0 later" in sections["Requirements pending verification"]


def test_offering_states_release_scope_and_planned_items(tmp_path):
    repo, _ = _real()
    out = tmp_path / "o.docx"
    write_offering(repo, out)
    text = _doc_text(out)
    for provided in ("regulation register", "control mapping", "audit workbook", "proposal mapping"):
        assert provided in text
    planned = text[text.index("Planned in subsequent releases"):]
    for item in ("AWS, Azure, GCP, OCI", "inside the bank's own cloud accounts", "signed releases"):
        assert item in planned
    assert "Installed by the bank's team from signed releases." not in text
    assert "does not certify compliance" in text
    assert not FORBIDDEN.search(text)
