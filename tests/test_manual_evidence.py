import hashlib
import shutil
from pathlib import Path

import pytest
from openpyxl import Workbook, load_workbook

from bccm.evidence.manual import MANIFEST_COLUMNS, import_manifest, write_manifest_template
from bccm.evidence.store import LocalStore
from bccm.loader import load_profile, load_repo
from bccm.resolver import resolve

MINI = Path(__file__).parent / "fixtures" / "mini_repo"


@pytest.fixture
def ctx(tmp_path):
    dst = tmp_path / "repo"
    shutil.copytree(MINI, dst)
    repo = load_repo(dst)
    scoped = resolve(repo, load_profile(dst / "profiles" / "examples" / "scb-aws-payments.yaml"))
    return repo, scoped


def _manifest(tmp_path, rows):
    wb = Workbook()
    ws = wb.active
    ws.append(list(MANIFEST_COLUMNS))
    for r in rows:
        ws.append(r)
    p = tmp_path / "docs" / "manifest.xlsx"
    p.parent.mkdir(exist_ok=True)
    wb.save(p)
    return p


def _good(cid="CTL-GOV-001", path="policy.pdf"):
    return [cid, path, "Board policy", "CISO", "2026-10-01", "A. Rao", "2026-11-20"]


def test_template_lists_manual_and_partial_controls(ctx, tmp_path):
    repo, scoped = ctx
    out = tmp_path / "t.xlsx"
    write_manifest_template(scoped, repo, out)
    wb = load_workbook(out)
    assert [c.value for c in wb.worksheets[0][1]] == list(MANIFEST_COLUMNS)
    rows = list(wb["Controls"].iter_rows(values_only=True))
    ids = {r[0] for r in rows[1:]}
    expected = {s.control.id for s in scoped.current + scoped.upcoming
                if s.control.automation in ("manual", "partial")}
    assert ids == expected and ids
    assert any("Policy document" in str(c) for r in rows[1:] for c in r)


def test_import_writes_attested_records_with_hashes(ctx, tmp_path):
    _, scoped = ctx
    m = _manifest(tmp_path, [_good()])
    (tmp_path / "docs" / "policy.pdf").write_bytes(b"PDFDATA")
    store = LocalStore(tmp_path / "store")
    meta = import_manifest(m, m.parent, scoped, store)
    assert meta.kind == "manual"
    recs = list(store.iter_records())
    assert len(recs) == 1
    r = recs[0]
    assert r.result == "manual_attested" and r.collector == "manual" and r.cloud == "manual"
    assert r.control_id == "CTL-GOV-001" and r.attested_by == "A. Rao" and r.note == "Board policy"
    assert r.checked_at == "2026-11-20T00:00:00Z"
    assert r.raw_artefact_sha256 == hashlib.sha256(b"PDFDATA").hexdigest()
    assert r.raw_artefact_uri.endswith(".pdf")
    assert r.account is None and r.region is None and r.policy_id is None


def test_bad_row_rejects_whole_import(ctx, tmp_path):
    _, scoped = ctx
    m = _manifest(tmp_path, [
        _good(),
        _good(path="missing.pdf"),
        ["CTL-GOV-001", "policy.pdf", "d", "o", "01/10/2026", "A. Rao", "2026-11-20"],
        ["CTL-GOV-001", "policy.pdf", "d", "o", "2026-10-01", "", "2026-11-20"],
    ])
    (tmp_path / "docs" / "policy.pdf").write_bytes(b"x")
    store = LocalStore(tmp_path / "store")
    with pytest.raises(ValueError) as e:
        import_manifest(m, m.parent, scoped, store)
    msg = str(e.value)
    assert "row 3:" in msg and "row 4:" in msg and "row 5:" in msg and "row 2:" not in msg
    assert not (tmp_path / "store").exists()


def test_out_of_scope_control_rejected(ctx, tmp_path):
    _, scoped = ctx
    m = _manifest(tmp_path, [_good(cid="CTL-NOPE-999")])
    (tmp_path / "docs" / "policy.pdf").write_bytes(b"x")
    with pytest.raises(ValueError, match=r"row 2: .*CTL-NOPE-999"):
        import_manifest(m, m.parent, scoped, LocalStore(tmp_path / "store"))


def test_path_escape_rejected(ctx, tmp_path):
    _, scoped = ctx
    (tmp_path / "secret.txt").write_text("s")
    m = _manifest(tmp_path, [_good(path="../secret.txt"), _good(path=str(tmp_path / "secret.txt"))])
    with pytest.raises(ValueError) as e:
        import_manifest(m, m.parent, scoped, LocalStore(tmp_path / "store"))
    assert "row 2:" in str(e.value) and "row 3:" in str(e.value)


def test_csv_manifest_accepted(ctx, tmp_path):
    _, scoped = ctx
    (tmp_path / "policy.pdf").write_bytes(b"x")
    m = tmp_path / "m.csv"
    m.write_text(",".join(MANIFEST_COLUMNS) + "\n" + ",".join(_good()) + "\n")
    store = LocalStore(tmp_path / "store")
    import_manifest(m, tmp_path, scoped, store)
    assert len(list(store.iter_records())) == 1


def test_cli_template_and_import(ctx, tmp_path):
    from click.testing import CliRunner

    from bccm.cli import main

    repo_dir = tmp_path / "repo"
    prof = str(repo_dir / "profiles" / "examples" / "scb-aws-payments.yaml")
    r = CliRunner().invoke(main, ["--repo", str(repo_dir), "evidence", "template", prof, "-o", str(tmp_path / "t.xlsx")])
    assert r.exit_code == 0, r.output
    m = _manifest(tmp_path, [_good()])
    (tmp_path / "docs" / "policy.pdf").write_bytes(b"x")
    r = CliRunner().invoke(main, ["--repo", str(repo_dir), "evidence", "import", prof, str(m),
                                  "--store", str(tmp_path / "st")])
    assert r.exit_code == 0, r.output
    m2 = _manifest(tmp_path, [_good(cid="BAD")])
    r = CliRunner().invoke(main, ["--repo", str(repo_dir), "evidence", "import", prof, str(m2),
                                  "--store", str(tmp_path / "st2")])
    assert r.exit_code == 1 and "row 2:" in r.output


@pytest.mark.parametrize("col", ["document_date", "attested_on"])
def test_future_dates_rejected_with_row_numbers(ctx, tmp_path, col):
    from datetime import date, timedelta

    _, scoped = ctx
    tomorrow = (date.today() + timedelta(days=2)).isoformat()
    bad = _good()
    bad[MANIFEST_COLUMNS.index(col)] = tomorrow
    m = _manifest(tmp_path, [_good(), bad])
    (tmp_path / "docs" / "policy.pdf").write_bytes(b"x")
    store = LocalStore(tmp_path / "store")
    with pytest.raises(ValueError) as e:
        import_manifest(m, m.parent, scoped, store)
    assert f"row 3: {col} {tomorrow} is in the future" in str(e.value)
    assert "row 2" not in str(e.value)
    assert list(store.iter_records()) == []


def _cli(*args):
    from click.testing import CliRunner

    from bccm.cli import main
    return CliRunner().invoke(main, list(args))


@pytest.mark.parametrize("suffix", [".csv", ".xlsx"])
def test_template_fill_import_roundtrip(ctx, tmp_path, suffix):
    import csv

    repo_dir = tmp_path / "repo"
    prof = str(repo_dir / "profiles" / "examples" / "scb-aws-payments.yaml")
    out = tmp_path / ("manifest" + suffix)
    r = _cli("--repo", str(repo_dir), "evidence", "template", prof, "-o", str(out))
    assert r.exit_code == 0, r.output
    (tmp_path / "policy.pdf").write_bytes(b"x")
    if suffix == ".csv":
        text = out.read_text(encoding="utf-8")
        assert text.splitlines()[0] == ",".join(MANIFEST_COLUMNS)
        controls = tmp_path / "manifest-controls.csv"
        rows = list(csv.reader(controls.open(encoding="utf-8")))
        assert rows[0] == ["control_id", "title", "automation", "evidence_required"]
        assert any(row[0] == "CTL-GOV-001" for row in rows[1:])
        with out.open("a", newline="", encoding="utf-8") as fh:
            csv.writer(fh).writerow(_good())
    else:
        wb = load_workbook(out)
        wb.worksheets[0].append(_good())
        wb.save(out)
    r = _cli("--repo", str(repo_dir), "evidence", "import", prof, str(out), "--store", str(tmp_path / "st"))
    assert r.exit_code == 0, r.output
    assert len(list(LocalStore(tmp_path / "st").iter_records())) == 1


def test_template_rejects_other_suffixes(ctx, tmp_path):
    repo_dir = tmp_path / "repo"
    prof = str(repo_dir / "profiles" / "examples" / "scb-aws-payments.yaml")
    r = _cli("--repo", str(repo_dir), "evidence", "template", prof, "-o", str(tmp_path / "m.txt"))
    assert r.exit_code == 1 and ".csv or .xlsx" in r.output
    assert not (tmp_path / "m.txt").exists()
