import csv
import json
import shutil
from pathlib import Path

from bccm.loader import load_profile, load_repo
from bccm.outputs.grc_export import write_grc_export
from bccm.outputs.redact import Redactor
from bccm.resolver import resolve
from bccm.status import control_statuses
from test_gap_and_index import NOW, rec

MINI = Path(__file__).parent / "fixtures" / "mini_repo"


def test_grc_export_files_and_columns(tmp_path):
    dst = tmp_path / "repo"
    shutil.copytree(MINI, dst)
    repo = load_repo(dst)
    scoped = resolve(repo, load_profile(dst / "profiles" / "examples" / "scb-aws-payments.yaml"))
    sts = control_statuses(scoped, repo, [rec("CTL-GOV-002", "pass", raw_artefact_uri="/s/raw/x.json")], NOW)
    out = tmp_path / "grc"
    write_grc_export(scoped, repo, sts, out)
    assert sorted(p.name for p in out.iterdir()) == ["clauses.csv", "controls.csv", "evidence.jsonl", "manifest.json"]
    c = list(csv.reader((out / "controls.csv").open(encoding="utf-8")))
    assert c[0] == ["id", "title", "domain", "severity", "automation", "status", "clauses"]
    assert {r[0] for r in c[1:]} == {s.control.id for s in scoped.current + scoped.upcoming}
    assert next(r for r in c[1:] if r[0] == "CTL-GOV-002")[5] == sts["CTL-GOV-002"].status
    cl = list(csv.reader((out / "clauses.csv").open(encoding="utf-8")))
    assert cl[0] == ["id", "source", "section_ref", "effective_from", "verification_status", "official_url"]
    assert len(cl) > 1
    lines = [json.loads(x) for x in (out / "evidence.jsonl").read_text().splitlines()]
    assert len(lines) == 1 and lines[0]["raw_artefact_uri"] == "/s/raw/x.json"
    m = json.loads((out / "manifest.json").read_text())
    assert set(m) == {"module_version", "register_date", "generated_at", "redacted"} and m["redacted"] is False
    red = tmp_path / "grc2"
    write_grc_export(scoped, repo, sts, red, Redactor(b"k" * 32))
    assert json.loads((red / "manifest.json").read_text())["redacted"] is True
    assert "raw_artefact_uri" not in (red / "evidence.jsonl").read_text()
