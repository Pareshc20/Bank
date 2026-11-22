from pathlib import Path

from bccm.loader import load_repo
from bccm.validate import validate_repo

ROOT = Path(__file__).resolve().parents[1]

DOMAINS = ["GOV", "DD", "CON", "DL", "IAM", "KMS", "LOG", "INC", "VUL", "NET", "BCP", "EXIT", "CONC", "DLC", "PRIV", "AUD"]

PLANNED = """GOV-001 GOV-002 GOV-003 GOV-004 DD-001 DD-002 CON-001 CON-002 CON-003 CON-004
DL-001 DL-002 DL-003 DL-004 IAM-001 IAM-002 IAM-003 IAM-004 IAM-005 KMS-001 KMS-002 KMS-003 KMS-004
LOG-001 LOG-002 LOG-003 LOG-004 INC-001 INC-002 INC-003 INC-004 VUL-001 VUL-002 VUL-003
NET-001 NET-002 NET-003 BCP-001 BCP-002 BCP-003 EXIT-001 EXIT-002 CONC-001 CONC-002
DLC-001 DLC-002 PRIV-001 PRIV-002 PRIV-003 AUD-001 AUD-002 AUD-003""".split()


def test_repo_validates_clean():
    findings = validate_repo(load_repo(ROOT))
    assert [f for f in findings if f.level == "error"] == []


def test_all_planned_controls_present():
    ids = {c.id for c in load_repo(ROOT).controls}
    missing = [f"CTL-{p}" for p in PLANNED if f"CTL-{p}" not in ids]
    assert len(PLANNED) == 52
    assert missing == []


def test_every_domain_has_a_control():
    domains = {c.domain for c in load_repo(ROOT).controls}
    assert set(DOMAINS) <= domains


def test_nothing_seeded_verified():
    repo = load_repo(ROOT)
    clauses = [c for r in repo.regulations for c in r.clauses]
    assert clauses
    assert all(c.verification_status != "verified" for c in clauses)


def test_sebi_clauses_scoped_to_activity():
    repo = load_repo(ROOT)
    sebi = [c for r in repo.regulations for c in r.clauses if c.id.startswith("SEBI-CSCRF-")]
    assert len(sebi) == 4
    assert all(c.applies_to_activities == ("sebi-qualified-re",) for c in sebi)
