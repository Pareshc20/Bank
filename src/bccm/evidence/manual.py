"""Manual evidence: a manifest of attested documents imported into the evidence store."""
from __future__ import annotations

import csv
from datetime import date, datetime, timezone
from pathlib import Path

from openpyxl import Workbook, load_workbook
from openpyxl.styles import Font

from .. import __version__
from ..model import Repo
from ..resolver import ScopedControlSet
from .model import EvidenceRecord, RunMeta, new_run_id
from .store import EvidenceStore

MANIFEST_COLUMNS = ("control_id", "document_path", "description", "owner",
                    "document_date", "attested_by", "attested_on")


def _control_rows(scoped: ScopedControlSet) -> list[list[str]]:
    return [[s.control.id, s.control.title, s.control.automation, "; ".join(s.control.evidence_required)]
            for s in scoped.current + scoped.upcoming if s.control.automation in ("manual", "partial")]


CONTROL_COLUMNS = ["control_id", "title", "automation", "evidence_required"]


def controls_csv_path(out: Path) -> Path:
    out = Path(out)
    return out.with_name(out.stem + "-controls.csv")


def write_manifest_template(scoped: ScopedControlSet, repo: Repo, out: Path) -> list[Path]:
    """Write the manifest template. .xlsx: Manifest + Controls sheets. .csv: the manifest (header only)
    plus `<name>-controls.csv` listing the controls that need manual evidence. Returns the files written."""
    out = Path(out)
    suffix = out.suffix.lower()
    if suffix == ".csv":
        with out.open("w", newline="", encoding="utf-8") as fh:
            csv.writer(fh).writerow(MANIFEST_COLUMNS)
        controls = controls_csv_path(out)
        with controls.open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(CONTROL_COLUMNS)
            w.writerows(_control_rows(scoped))
        return [out, controls]
    if suffix != ".xlsx":
        raise ValueError(f"manifest template must be .csv or .xlsx, not {out.name!r}")
    wb = Workbook()
    ws = wb.active
    ws.title = "Manifest"
    ws.append(list(MANIFEST_COLUMNS))
    cs = wb.create_sheet("Controls")
    cs.append(CONTROL_COLUMNS)
    for sheet in (ws, cs):
        for cell in sheet[1]:
            cell.font = Font(bold=True)
        sheet.freeze_panes = "A2"
    for row in _control_rows(scoped):
        cs.append(row)
    for sheet in (ws, cs):
        for col in sheet.columns:
            sheet.column_dimensions[col[0].column_letter].width = min(
                60, max(14, max(len(str(c.value or "")) for c in col) + 2))
    wb.save(out)
    return [out]


def _read_rows(manifest: Path) -> list[tuple[int, dict[str, str]]]:
    """Return (spreadsheet row number, row dict) for each non-blank data row."""
    if manifest.suffix.lower() == ".csv":
        with manifest.open(newline="", encoding="utf-8-sig") as fh:
            raw = list(csv.reader(fh))
    else:
        wb = load_workbook(manifest, read_only=True, data_only=True)
        raw = [list(r) for r in wb.worksheets[0].iter_rows(values_only=True)]
    if not raw:
        raise ValueError("manifest is empty")
    header = [str(h).strip() if h is not None else "" for h in raw[0]]
    missing = [c for c in MANIFEST_COLUMNS if c not in header]
    if missing:
        raise ValueError(f"manifest is missing column(s): {', '.join(missing)}")
    out = []
    for n, r in enumerate(raw[1:], start=2):
        vals = {}
        for h, v in zip(header, r):
            if isinstance(v, datetime):
                v = v.date().isoformat()
            elif isinstance(v, date):
                v = v.isoformat()
            vals[h] = "" if v is None else str(v).strip()
        if any(vals.get(c) for c in MANIFEST_COLUMNS):
            out.append((n, {c: vals.get(c, "") for c in MANIFEST_COLUMNS}))
    return out


def _iso(value: str) -> bool:
    try:
        date.fromisoformat(value)
        return len(value) == 10
    except ValueError:
        return False


def import_manifest(manifest: Path, base_dir: Path, scoped: ScopedControlSet,
                    store: EvidenceStore) -> RunMeta:
    rows = _read_rows(Path(manifest))
    base = Path(base_dir).resolve()
    in_scope = {s.control.id for s in scoped.current + scoped.upcoming}
    today = datetime.now(timezone.utc).date()
    errors: list[str] = []
    good: list[tuple[dict[str, str], Path]] = []
    for n, r in rows:
        bad: list[str] = []
        if r["control_id"] not in in_scope:
            bad.append(f"control_id {r['control_id']!r} is not in the scoped control set")
        path = None
        if not r["document_path"]:
            bad.append("document_path is empty")
        else:
            p = (base / r["document_path"]).resolve()
            if not p.is_relative_to(base):
                bad.append(f"document_path {r['document_path']!r} is outside the base directory")
            elif not p.is_file():
                bad.append(f"file not found: {r['document_path']}")
            else:
                path = p
        for col in ("document_date", "attested_on"):
            if not _iso(r[col]):
                bad.append(f"{col} {r[col]!r} is not an ISO date (YYYY-MM-DD)")
            elif date.fromisoformat(r[col]) > today:
                bad.append(f"{col} {r[col]} is in the future")
        if not r["attested_by"]:
            bad.append("attested_by is empty")
        errors += [f"row {n}: {b}" for b in bad]
        if not bad:
            good.append((r, path))
    if errors:
        raise ValueError("manifest rejected, nothing imported:\n" + "\n".join(errors))
    if not good:
        raise ValueError("manifest has no data rows")

    now = datetime.now(timezone.utc)
    run_id = new_run_id(now)
    records = []
    for r, path in good:
        uri, sha = store.put_raw(path.read_bytes(), path.suffix.lstrip(".").lower() or "bin")
        records.append(EvidenceRecord(
            control_id=r["control_id"], cloud="manual", account=None, region=None, resource_id=None,
            result="manual_attested", checked_at=f"{r['attested_on']}T00:00:00Z", collector="manual",
            module_version=__version__, policy_id=None, run_id=run_id,
            raw_artefact_uri=uri, raw_artefact_sha256=sha, attested_by=r["attested_by"],
            note=r["description"] or None))
    ts = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    meta = RunMeta(run_id=run_id, started_at=ts, finished_at=ts, module_version=__version__,
                   kind="manual", accounts=(), regions=(), tool_versions={"bccm": __version__})
    store.write_run(meta, records)
    return meta
