import csv
import shutil
from pathlib import Path

import pytest
import yaml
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


# --- output commands refuse invalid content (final-fixes #1) ---


def _make_verified_without_verifier(root: Path) -> None:
    p = root / "registers" / "regulations" / "rbi-out.yaml"
    d = yaml.safe_load(p.read_text())
    c = d["clauses"][0]
    c.update(verification_status="verified", section_ref="para 1")
    p.write_text(yaml.safe_dump(d))


def _make_secondary_url(root: Path) -> None:
    p = root / "registers" / "regulations" / "rbi-out.yaml"
    p.write_text(p.read_text().replace("https://www.rbi.org.in/Scripts/BS_ViewMasDirections.aspx",
                                       "https://taxguru.in/rbi/x"))


def _output_args(root: Path, cmd: str, out: Path) -> list[str]:
    profile = root / "profiles" / "examples" / "scb-aws-payments.yaml"
    if cmd == "offering":
        return ["--repo", str(root), "offering", "-o", str(out)]
    return ["--repo", str(root), cmd, str(profile), "-o", str(out)]


@pytest.mark.parametrize("cmd", ["workbook", "proposal", "offering"])
@pytest.mark.parametrize("breaker", [_make_verified_without_verifier, _make_secondary_url])
def test_output_commands_refuse_invalid_repo(tmp_path, cmd, breaker):
    root = _copy(tmp_path)
    breaker(root)
    out = tmp_path / "out" / f"{cmd}.bin"
    r = CliRunner().invoke(main, _output_args(root, cmd, out))
    assert r.exit_code == 1, r.output
    assert "ERROR" in r.output
    assert not out.exists()


def test_output_commands_print_findings_like_validate(tmp_path):
    root = _copy(tmp_path)
    _make_secondary_url(root)
    reg = root / "registers" / "regulations" / "rbi-out.yaml"
    r = CliRunner().invoke(main, _output_args(root, "offering", tmp_path / "o.docx"))
    assert f"ERROR {reg} RBI-OUT: official_url host 'taxguru.in'" in r.output


@pytest.mark.parametrize("cmd", ["workbook", "proposal", "offering"])
def test_output_commands_write_for_valid_repo(tmp_path, cmd):
    out = tmp_path / f"{cmd}.bin"
    r = CliRunner().invoke(main, _output_args(MINI, cmd, out))
    assert r.exit_code == 0, r.output
    assert out.exists()
