import csv
import shutil
from pathlib import Path

from click.testing import CliRunner

from bccm.cli import main

MINI = Path(__file__).parent / "fixtures" / "mini_repo"
PROFILE = MINI / "profiles" / "examples" / "scb-aws-payments.yaml"


def _copy(tmp_path) -> Path:
    dst = tmp_path / "repo"
    shutil.copytree(MINI, dst)
    return dst


def test_validate_exit_codes(tmp_path):
    ok = CliRunner().invoke(main, ["--repo", str(MINI), "validate"])
    assert ok.exit_code == 0, ok.output
    root = _copy(tmp_path)
    ctl = next((root / "controls").rglob("*.yaml"))
    ctl.write_text(ctl.read_text().replace("RBI-OUT-01", "RBI-OUT-98"))
    bad = CliRunner().invoke(main, ["--repo", str(root), "validate"])
    assert bad.exit_code == 1
    assert "RBI-OUT-98" in bad.output


def test_resolve_prints_counts():
    r = CliRunner().invoke(main, ["--repo", str(MINI), "resolve", str(PROFILE)])
    assert r.exit_code == 0, r.output
    lines = r.output.splitlines()
    for key in ("current:", "upcoming:", "not_applicable:", "unverified:"):
        line = next(x for x in lines if x.startswith(key))
        assert line.split(":")[1].strip().isdigit()
    assert "module_version:" in r.output


def test_verify_report_csv_written(tmp_path):
    out = tmp_path / "report.csv"
    r = CliRunner().invoke(main, ["--repo", str(MINI), "verify-report", "--csv", str(out)])
    assert r.exit_code == 0, r.output
    with out.open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert rows
    assert {"clause_id", "status", "official_url", "cited_by"} <= set(rows[0])
    assert all(row["status"] != "verified" for row in rows)
    assert f"{len(rows)} clause(s) not verified" in r.output
