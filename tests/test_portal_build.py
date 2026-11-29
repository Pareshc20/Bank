import json
import re
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "portal"))


def _embedded(html: str) -> dict:
    m = re.search(r'<script type="application/json" id="data">(.*?)</script>', html, re.S)
    assert m, "embedded data script missing"
    return json.loads(m.group(1).replace("<\\/", "</"))


def test_build_embeds_all_52_controls(tmp_path):
    from build import build
    out = build(ROOT, tmp_path / "portal.html")
    d = _embedded(out.read_text())
    assert len(d["controls"]) == 52
    c = next(x for x in d["controls"] if x["id"] == "CTL-DL-001")
    assert c["flags"] == ["payment_data"] and c["sev_ok"] is False
    k = next(x for x in d["clauses"] if x["id"] == "SEBI-CSCRF-03")
    assert k["bank_types"] == ["all"] and k["activities"] == ["sebi-qualified-re"]
    assert d["module_version"] and d["register_date"] == "2026-11-22"


def test_build_escapes_script_close(tmp_path):
    from build import build
    out = build(ROOT, tmp_path / "portal.html")
    html = out.read_text()
    data = re.search(r'id="data">(.*?)</script>', html, re.S).group(1)
    assert "</" not in data


def test_build_refuses_invalid_repo(tmp_path):
    from build import build
    repo = tmp_path / "repo"
    shutil.copytree(ROOT, repo, ignore=shutil.ignore_patterns(".git", ".superpowers", "out", "*.egg-info"))
    f = repo / "controls" / "gov.yaml"
    f.write_text(f.read_text().replace("RBI-OUT-01", "RBI-OUT-99", 1))
    with pytest.raises(ValueError, match="RBI-OUT-99"):
        build(repo, tmp_path / "x.html")
