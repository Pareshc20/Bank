"""Build the compliance posture portal: embed module data and logic into one HTML page."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from bccm import __version__
from bccm.loader import load_repo
from bccm.outputs.common import regulation_for
from bccm.validate import validate_repo

HERE = Path(__file__).resolve().parent


def _data(repo) -> dict:
    controls = [
        dict(id=c.id, title=c.title, objective=c.objective, domain=c.domain, severity=c.severity,
             sev_ok=c.severity_approved, automation=c.automation, frequency=c.frequency,
             resp={"bank": list(c.responsibility.bank), "itsp": list(c.responsibility.itsp),
                   "csp": list(c.responsibility.csp)},
             clauses=list(c.clauses), flags=list(c.applies_when_flags), effective_from=c.effective_from,
             evidence=list(c.evidence_required))
        for c in sorted(repo.controls, key=lambda c: c.id)
    ]
    clauses = []
    for reg in repo.regulations:
        for k in reg.clauses:
            clauses.append(dict(id=k.id, source=reg.title, issuer=reg.issuer, title=k.title, section=k.section_ref,
                                effective=k.effective_from, status=k.verification_status, summary=k.summary,
                                url=reg.official_url, bank_types=list(k.applies_to_bank_types),
                                activities=list(k.applies_to_activities),
                                superseded=k.verification_status == "superseded"))
    clauses.sort(key=lambda k: k["id"])
    return dict(module_version=__version__, register_date=repo.register_date, controls=controls, clauses=clauses)


def build(repo_root: Path, out: Path) -> Path:
    repo = load_repo(Path(repo_root))
    errors = [f for f in validate_repo(repo) if f.level == "error"]
    if errors:
        raise ValueError("repository has validation errors: " + "; ".join(f"{f.subject_id}: {f.message}" for f in errors))
    data = json.dumps(_data(repo), separators=(",", ":")).replace("</", "<\\/")
    logic = (HERE / "logic.js").read_text()
    html = (HERE / "template.html").read_text().replace("__DATA__", data).replace("__LOGIC__", logic)
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html)
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("-o", "--out", default=str(HERE / "dist" / "portal.html"))
    ap.add_argument("--repo", default=str(HERE.parent))
    a = ap.parse_args()
    print(f"wrote {build(Path(a.repo), Path(a.out))}")
