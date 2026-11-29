import re
import shutil
from datetime import datetime, timezone
from pathlib import Path

import pytest
from click.testing import CliRunner
from openpyxl import load_workbook

from bccm.cli import main
from bccm.evidence.store import LocalStore
from bccm.loader import load_profile, load_repo
from bccm.outputs import write_evidence_index, write_gap_report, write_workbook
from bccm.resolver import resolve
from bccm.status import control_statuses
from test_status import att, rec

MINI = Path(__file__).parent / "fixtures" / "mini_repo"
REAL = Path(__file__).parent.parent
NOW = datetime(2026, 11, 29, 2, 0, tzinfo=timezone.utc)
FORBIDDEN = re.compile(r"is compliant|ensures compliance", re.I)


@pytest.fixture(scope="module")
def real():
    repo = load_repo(REAL)
    return repo, resolve(repo, load_profile(REAL / "profiles" / "examples" / "scb-aws-payments.yaml"))


@pytest.fixture
def mini(tmp_path):
    dst = tmp_path / "repo"
    shutil.copytree(MINI, dst)
    repo = load_repo(dst)
    return dst, repo, resolve(repo, load_profile(dst / "profiles" / "examples" / "scb-aws-payments.yaml"))


def rows(path, sheet):
    return list(load_workbook(path)[sheet].iter_rows(values_only=True))


def text(path):
    return "\n".join(str(c) for ws in load_workbook(path) for r in ws.iter_rows(values_only=True)
                     for c in r if c is not None)


def mixed_records(scoped):
    autos = sorted(s.control.id for s in scoped.current if s.control.automation == "automatable")
    sev = {s.control.id: s.control.severity for s in scoped.current}
    recs = [rec(autos[0], "fail", resource="vol-0123456789abcdef0", account="111111111111"),
            rec(autos[0], "fail", resource="vol-0123456789abcdef1", account="111111111111"),
            rec(autos[1], "pass"), rec(autos[2], "error")]
    return autos, sev, recs


def test_gap_report_sorted_and_excludes_passes(real, tmp_path):
    repo, scoped = real
    autos, sev, recs = mixed_records(scoped)
    sts = control_statuses(scoped, repo, recs, NOW)
    out = tmp_path / "gap.xlsx"
    write_gap_report(scoped, repo, sts, out)
    assert load_workbook(out).sheetnames == ["Summary", "Gaps", "Upcoming", "Localisation exceptions"]
    g = rows(out, "Gaps")
    assert g[0] == ("Control ID", "Title", "Severity", "Status", "Clauses", "Clause verification",
                    "Failing resources", "Latest checked", "Next action")
    body = g[1:]
    ids = [r[0] for r in body]
    assert autos[1] not in ids  # pass excluded
    assert not any(r[3] in ("pass", "attested") for r in body)
    sev_o = {"high": 0, "medium": 1, "low": 2}
    st_o = {"fail": 0, "error": 1, "stale": 2, "incomplete": 3, "not_assessed": 4}
    keys = [(sev_o[r[2]], st_o[r[3]], r[0]) for r in body]
    assert keys == sorted(keys)
    first = next(r for r in body if r[0] == autos[0])
    assert first[3] == "fail" and first[6] == 2 and first[7] == "28 Nov 2026, 05:30 IST"
    assert first[8] == "Remediate failing resources"
    assert next(r for r in body if r[0] == autos[2])[8] == "Fix collection error"
    assert len(ids) == len(scoped.current) - 1
    summary = text(out)
    assert "does not certify compliance" in summary and not FORBIDDEN.search(summary)
    assert any(r[0] == "not_assessed" for r in rows(out, "Summary"))


def test_gap_report_lists_localisation_exceptions(real, tmp_path):
    repo, scoped = real
    out = tmp_path / "gap.xlsx"
    write_gap_report(scoped, repo, control_statuses(scoped, repo, [], NOW), out)
    r = rows(out, "Localisation exceptions")
    assert r[0] == ("Service", "Clouds", "Position", "Verification status")
    assert len(r) - 1 == len(repo.localisation_exceptions) > 0
    assert r[1][0] == repo.localisation_exceptions[0]["service"]
    assert r[1][3] == "unverified"


def test_evidence_index_rows_per_clause_control(mini, tmp_path):
    _, repo, scoped = mini
    c = "CTL-GOV-001"
    recs = [att(c, "2026-11-20T00:00:00Z"), rec("CTL-GOV-002", "pass", raw_artefact_uri="/s/raw/ab.json")]
    sts = control_statuses(scoped, repo, recs, NOW)
    out = tmp_path / "idx.xlsx"
    write_evidence_index(scoped, repo, sts, out)
    r = rows(out, "Evidence index")
    assert r[0][0] == "Clause ID" and r[0][3] == "Control ID" and r[0][7] == "Evidence locations"
    expected = sorted((cl.id, s.control.id) for s in scoped.current + scoped.upcoming for cl in s.clauses)
    assert [(x[0], x[3]) for x in r[1:]] == expected
    row = next(x for x in r[1:] if x[3] == c)
    assert row[4] == "attested" and "manual_attested=1" in row[5] and row[6] == "20 Nov 2026, 05:30 IST"
    assert "20261128T000000Z" in next(x for x in r[1:] if x[3] == "CTL-GOV-002")[7]
    assert "/s/raw/ab.json" in next(x for x in r[1:] if x[3] == "CTL-GOV-002")[7]


def test_workbook_status_from_evidence(mini, tmp_path):
    _, repo, scoped = mini
    recs = [att("CTL-GOV-001", "2026-11-20T00:00:00Z")]
    sts = control_statuses(scoped, repo, recs, NOW)
    out = tmp_path / "w.xlsx"
    write_workbook(scoped, repo, out, statuses=sts)
    ws = load_workbook(out)["Controls"]
    h = [c.value for c in ws[1]]
    by = {r[0].value: r for r in ws.iter_rows(min_row=2)}
    assert by["CTL-GOV-001"][h.index("Status")].value == "attested"
    assert by["CTL-GOV-001"][h.index("Evidence link")].value == "20261128T000000Z"
    assert by["CTL-GOV-002"][h.index("Status")].value == "not_assessed"
    assert by["CTL-GOV-002"][h.index("Evidence link")].value in (None, "")
    plain = tmp_path / "p.xlsx"
    write_workbook(scoped, repo, plain)
    assert {r[h.index("Status")].value for r in load_workbook(plain)["Controls"].iter_rows(min_row=2)} == {"not_assessed"}


def test_no_output_claims_compliance(mini, tmp_path):
    _, repo, scoped = mini
    sts = control_statuses(scoped, repo, [att("CTL-GOV-001", "2026-11-20T00:00:00Z")], NOW)
    for name, fn in (("g", write_gap_report), ("i", write_evidence_index)):
        fn(scoped, repo, sts, tmp_path / f"{name}.xlsx")
        assert not FORBIDDEN.search(text(tmp_path / f"{name}.xlsx"))
    write_workbook(scoped, repo, tmp_path / "w.xlsx", statuses=sts)
    assert not FORBIDDEN.search(text(tmp_path / "w.xlsx"))


def test_cli_commands(mini, tmp_path):
    repo_dir, repo, scoped = mini
    store = LocalStore(tmp_path / "store")
    from bccm.evidence.model import RunMeta
    store.write_run(RunMeta("20261128T000000Z", "2026-11-28T00:00:00Z", "2026-11-28T00:01:00Z", "0.2.0",
                            "manual", (), (), {}), [att("CTL-GOV-001", "2026-11-28T00:00:00Z")])
    prof = str(repo_dir / "profiles" / "examples" / "scb-aws-payments.yaml")
    run = CliRunner()
    base = ["--repo", str(repo_dir)]
    for cmd, name in (("gap-report", "g"), ("evidence-index", "i")):
        out = tmp_path / f"{name}.xlsx"
        res = run.invoke(main, base + [cmd, prof, "--store", str(tmp_path / "store"), "-o", str(out)])
        assert res.exit_code == 0, res.output
        assert out.exists()
    out = tmp_path / "w.xlsx"
    res = run.invoke(main, base + ["workbook", prof, "--store", str(tmp_path / "store"), "-o", str(out)])
    assert res.exit_code == 0 and out.exists()


def test_gap_report_orders_all_statuses_and_next_actions(real, tmp_path):
    repo, scoped = real
    high = {a: sorted(x.control.id for x in scoped.current
                      if x.control.severity == "high" and x.control.automation == a)
            for a in ("automatable", "manual", "partial")}
    fail_c, err_c, pass_c = high["automatable"][:3]
    stale_c, inc_c = high["manual"][0], high["partial"][0]
    recs = [rec(fail_c, "fail", resource="r1"), rec(err_c, "error"), rec(pass_c, "pass"),
            att(stale_c, "2020-01-01T00:00:00Z"), rec(inc_c, "pass")]
    sts = control_statuses(scoped, repo, recs, NOW)
    out = tmp_path / "gap.xlsx"
    write_gap_report(scoped, repo, sts, out)
    body = [r for r in rows(out, "Gaps")[1:] if r[2] == "high"]
    assert [r[0] for r in body[:4]] == [fail_c, err_c, stale_c, inc_c]
    assert [r[3] for r in body[:4]] == ["fail", "error", "stale", "incomplete"]
    assert [r[8] for r in body[:4]] == ["Remediate failing resources", "Fix collection error",
                                       "Refresh attestation",
                                       "Add missing automated or manual evidence"]
    rest = body[4:]
    assert rest and all(r[3] == "not_assessed" and r[8] == "Collect evidence" for r in rest)
    assert pass_c not in [r[0] for r in body]


def test_next_action_for_stale_depends_on_what_aged_out(real, tmp_path):
    repo, scoped = real
    pick = lambda a, f: sorted(x.control.id for x in scoped.current  # noqa: E731
                               if x.control.automation == a and x.control.frequency == f)
    auto_c = pick("automatable", "daily")[0]
    part_c = pick("partial", "monthly")[0]
    man_c = pick("manual", "annual")[0]
    recs = [rec(auto_c, "pass", at="2026-11-01T00:00:00Z"),
            rec(part_c, "pass", at="2026-10-01T00:00:00Z"), att(part_c, "2026-11-20T00:00:00Z"),
            att(man_c, "2020-01-01T00:00:00Z")]
    sts = control_statuses(scoped, repo, recs, NOW)
    assert {c: sts[c].status for c in (auto_c, part_c, man_c)} == dict.fromkeys((auto_c, part_c, man_c), "stale")
    assert (sts[auto_c].stale_reason, sts[part_c].stale_reason, sts[man_c].stale_reason) == \
        ("automated", "automated", "attestation")
    out = tmp_path / "gap.xlsx"
    write_gap_report(scoped, repo, sts, out)
    action = {r[0]: r[8] for r in rows(out, "Gaps")[1:]}
    assert action[auto_c] == "Re-run collection"
    assert action[part_c] == "Re-run collection"
    assert action[man_c] == "Refresh attestation"
