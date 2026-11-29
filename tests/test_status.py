import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

from bccm.evidence.model import EvidenceRecord
from bccm.loader import load_profile, load_repo
from bccm.resolver import resolve
from bccm.status import control_statuses

MINI = Path(__file__).parent / "fixtures" / "mini_repo"
REAL = Path(__file__).parent.parent
NOW = datetime(2026, 11, 29, 6, 0, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def real():
    repo = load_repo(REAL)
    return repo, resolve(repo, load_profile(REAL / "profiles" / "examples" / "scb-aws-payments.yaml"))


@pytest.fixture
def mini(tmp_path):
    dst = tmp_path / "repo"
    shutil.copytree(MINI, dst)
    repo = load_repo(dst)
    return repo, resolve(repo, load_profile(dst / "profiles" / "examples" / "scb-aws-payments.yaml"))


def rec(cid, result, run="20261128T000000Z", at="2026-11-28T00:00:00Z", resource=None, policy="p1",
        account="111111111111", region="ap-south-1", collector="custodian", **kw):
    return EvidenceRecord(control_id=cid, cloud="aws", account=account, region=region, resource_id=resource,
                          result=result, checked_at=at, collector=collector, module_version="0.2.0",
                          policy_id=policy, run_id=run, **kw)


def att(cid, at):
    return rec(cid, "manual_attested", at=at, policy=None, account=None, region=None)


def auto_id(scoped):
    return next(s.control.id for s in scoped.current if s.control.automation == "automatable")


def status_of(scoped, repo, records, cid):
    return control_statuses(scoped, repo, records, NOW)[cid].status


def test_latest_run_wins(real):
    repo, scoped = real
    c = auto_id(scoped)
    old_fail = rec(c, "fail", run="20261127T000000Z", resource="vol-0123456789abcdef0")
    new_pass = rec(c, "pass", run="20261128T000000Z")
    assert status_of(scoped, repo, [old_fail, new_pass], c) == "pass"
    assert status_of(scoped, repo, [new_pass, old_fail], c) == "pass"
    new_fail = rec(c, "fail", run="20261129T000000Z", resource="vol-0123456789abcdef0")
    assert status_of(scoped, repo, [old_fail, new_pass, new_fail], c) == "fail"
    st = control_statuses(scoped, repo, [old_fail, new_pass, new_fail], NOW)[c]
    assert st.counts["fail"] == 2 and st.counts["pass"] == 1


def test_error_beats_pass(real):
    repo, scoped = real
    c = auto_id(scoped)
    recs = [rec(c, "pass", region="ap-south-1"), rec(c, "error", region="ap-south-2")]
    assert status_of(scoped, repo, recs, c) == "error"
    assert status_of(scoped, repo, recs + [rec(c, "fail", policy="p2", resource="x")], c) == "fail"
    assert status_of(scoped, repo, [], c) == "not_assessed"


def test_partial_needs_both(mini):
    repo, scoped = mini
    c = "CTL-GOV-002"
    p, a = rec(c, "pass"), att(c, "2026-11-20T00:00:00Z")
    assert status_of(scoped, repo, [p, a], c) == "pass"
    assert status_of(scoped, repo, [p], c) == "incomplete"
    assert status_of(scoped, repo, [a], c) == "incomplete"
    assert status_of(scoped, repo, [], c) == "not_assessed"
    assert status_of(scoped, repo, [att(c, "2026-01-01T00:00:00Z")], c) == "stale"
    assert status_of(scoped, repo, [rec(c, "fail"), a], c) == "fail"


def test_stale_attestation(mini):
    repo, scoped = mini
    c = "CTL-GOV-001"  # annual: 366 days
    assert status_of(scoped, repo, [att(c, "2026-11-20T00:00:00Z")], c) == "attested"
    assert status_of(scoped, repo, [att(c, "2025-11-29T00:00:00Z")], c) == "attested"  # 365 days
    assert status_of(scoped, repo, [att(c, "2025-11-28T23:59:00Z")], c) == "attested"  # 366 days
    assert status_of(scoped, repo, [att(c, "2025-11-27T00:00:00Z")], c) == "stale"  # 367 days
    old, new = att(c, "2024-01-01T00:00:00Z"), att(c, "2026-11-01T00:00:00Z")
    assert status_of(scoped, repo, [old, new], c) == "attested"


def test_future_dated_records_are_ignored(mini):
    repo, scoped = mini
    c = "CTL-GOV-001"
    sts = control_statuses(scoped, repo, [att(c, "2027-06-01T00:00:00Z")], NOW)
    assert sts[c].status == "not_assessed" and sts[c].counts["future_dated"] == 1
    assert sts[c].latest_checked_at is None


def test_supporting_ignored_for_status(real):
    repo, scoped = real
    c = auto_id(scoped)
    sup = rec(c, "supporting", resource="r1")
    na = rec(c, "not_assessed", resource="r2")
    st = control_statuses(scoped, repo, [sup, na], NOW)[c]
    assert st.status == "not_assessed"
    assert st.counts["supporting"] == 1 and st.counts["not_assessed"] == 1
    assert st.latest_checked_at == "2026-11-28T00:00:00Z"
    assert status_of(scoped, repo, [sup, rec(c, "pass")], c) == "pass"


def test_status_matches_portal_logic(mini):
    """The same cases through portal/logic.js status() and bccm.status give identical results."""
    repo, scoped = mini
    cases = []
    for automation, cid in (("manual", "CTL-GOV-001"), ("partial", "CTL-GOV-002")):
        for scan in (None, "pass", "fail", "error"):
            for att_date in (None, "2026-11-28", "2026-10-01", "2026-04-01", "2025-11-01"):
                cases.append((automation, cid, scan, att_date))
    freq = {s.control.id: s.control.frequency for s in scoped.current}
    js = """
const P = require(process.argv[1]);
const cases = JSON.parse(process.argv[2]);
const now = new Date(process.argv[3]);
console.log(JSON.stringify(cases.map(([auto, freq, scan, a]) =>
  P.status({automation: auto, frequency: freq}, scan ? {result: scan} : null,
           a ? [{attested_on: a}] : [], now))));
"""
    payload = [(a, freq[c], s, d) for a, c, s, d in cases]
    out = subprocess.run(["node", "-e", js, str(REAL / "portal" / "logic.js"), json.dumps(payload),
                          NOW.isoformat()], capture_output=True, text=True, check=True)
    expected = json.loads(out.stdout)
    got = []
    for _, cid, scan, d in cases:
        recs = []
        if scan:
            recs.append(rec(cid, scan))
        if d:
            recs.append(att(cid, d + "T12:00:00Z"))
        got.append(status_of(scoped, repo, recs, cid))
    assert got == expected


@pytest.mark.parametrize("newer", ["supporting", "not_assessed"])
def test_newer_run_with_only_non_check_records_supersedes_older_fail(real, newer):
    """R2: the newest run for (control, cloud, account) decides, even if it only has non-check records."""
    repo, scoped = real
    c = auto_id(scoped)
    old_fail = rec(c, "fail", run="20261127T000000Z", resource="r1")
    newer_rec = rec(c, newer, run="20261129T000000Z", at="2026-11-29T00:00:00Z", resource="r1")
    assert status_of(scoped, repo, [old_fail, newer_rec], c) == "not_assessed"
    assert status_of(scoped, repo, [newer_rec, old_fail], c) == "not_assessed"


def _runs(c, results_by_day):
    out = []
    for day, result, kw in results_by_day:
        out.append(rec(c, result, run=f"202611{day:02d}T010000Z", at=f"2026-11-{day:02d}T01:00:00Z", **kw))
    return out


def test_transient_account_error_cleared_by_later_clean_runs(real):
    repo, scoped = real
    c = auto_id(scoped)
    recs = _runs(c, [(25, "error", {"policy": None, "region": None}),
                     (26, "pass", {}), (27, "pass", {}), (28, "pass", {})])
    assert status_of(scoped, repo, recs, c) == "pass"


def test_vanished_check_does_not_keep_old_pass(real):
    repo, scoped = real
    c = auto_id(scoped)
    recs = _runs(c, [(27, "pass", {}), (28, "not_assessed", {"policy": "p2"})])
    assert status_of(scoped, repo, recs, c) == "not_assessed"


def test_latest_run_is_per_account(real):
    repo, scoped = real
    c = auto_id(scoped)
    recs = [rec(c, "fail", run="20261128T000000Z", account="222222222222", resource="r1"),
            rec(c, "pass", run="20261129T000000Z", at="2026-11-29T00:00:00Z")]
    assert status_of(scoped, repo, recs, c) == "fail"


def test_automated_result_older_than_window_is_stale(real, mini):
    repo, scoped = real
    c = auto_id(scoped)  # daily: 2 days
    assert status_of(scoped, repo, [rec(c, "pass", at="2026-11-27T23:00:00Z")], c) == "pass"
    assert status_of(scoped, repo, [rec(c, "pass", at="2026-11-26T23:00:00Z")], c) == "stale"
    assert status_of(scoped, repo, [rec(c, "fail", at="2026-11-20T00:00:00Z", resource="r")], c) == "stale"
    assert status_of(scoped, repo, [rec(c, "error", at="2026-11-20T00:00:00Z")], c) == "stale"
    mrepo, mscoped = mini
    p = "CTL-GOV-002"  # partial, monthly
    fresh_att = att(p, "2026-11-20T00:00:00Z")
    assert status_of(mscoped, mrepo, [rec(p, "pass", at="2026-10-01T00:00:00Z"), fresh_att], p) == "stale"


def test_manual_records_do_not_supersede_automated_runs(mini):
    repo, scoped = mini
    c = "CTL-GOV-002"
    recs = [rec(c, "fail", run="20261120T000000Z", at="2026-11-20T00:00:00Z", resource="r"),
            att(c, "2026-11-28T00:00:00Z")]
    assert status_of(scoped, repo, recs, c) == "fail"


SCENARIOS = {
    # name: (automation, frequency, [(run_day, account, result, policy), ...], [attested_on, ...])
    "error-then-clean": ("automatable", "daily",
                         [(25, "a1", "error", None), (26, "a1", "pass", "p1"), (27, "a1", "pass", "p1"),
                          (28, "a1", "pass", "p1")], []),
    "pass-then-not-assessed": ("automatable", "daily", [(27, "a1", "pass", "p1"), (28, "a1", "not_assessed", "p2")], []),
    "pass-then-supporting": ("automatable", "daily", [(27, "a1", "pass", "p1"), (28, "a1", "supporting", "p2")], []),
    "stale-pass": ("automatable", "daily", [(20, "a1", "pass", "p1")], []),
    "stale-fail": ("automatable", "daily", [(20, "a1", "fail", "p1")], []),
    "edge-window": ("automatable", "daily", [(27, "a1", "pass", "p1")], []),
    "per-account": ("automatable", "daily", [(28, "a1", "pass", "p1"), (27, "a2", "fail", "p1")], []),
    "same-run-error-and-pass": ("automatable", "daily", [(28, "a1", "pass", "p1"), (28, "a1", "error", "p2")], []),
    "fail-newer-error": ("automatable", "daily", [(27, "a1", "fail", "p1"), (28, "a1", "error", None)], []),
    "partial-stale-auto": ("partial", "monthly", [(1, "a1", "pass", "p1")], ["2026-11-20"]),
    "partial-fresh": ("partial", "monthly", [(28, "a1", "pass", "p1")], ["2026-11-20"]),
    "partial-event": ("partial", "event", [(1, "a1", "pass", "p1")], ["2026-11-20"]),
    "partial-newer-na": ("partial", "monthly", [(20, "a1", "fail", "p1"), (28, "a1", "not_assessed", "p1")],
                         ["2026-11-20"]),
    "fresh-na-account-old-pass-account": ("automatable", "daily",
                                          [(28, "a1", "not_assessed", "p1"), (20, "a2", "pass", "p1")], []),
    # 5th element: index of the exported file (portal scan) the record is in; the portal merges scans.
    "two-scans-older-pass-newer-history-na": ("automatable", "daily",
                                              [(27, "a1", "pass", "p1", 0), (27, "a1", "pass", "p1", 1),
                                               (28, "a1", "not_assessed", "p1", 1)], []),
    "two-scans-older-pass-newer-na-only": ("automatable", "daily",
                                           [(27, "a1", "pass", "p1", 0), (28, "a1", "not_assessed", "p1", 1)], []),
    "two-scans-partial": ("partial", "monthly", [(20, "a1", "pass", "p1", 0), (28, "a1", "supporting", "p1", 1)],
                          ["2026-11-20"]),
}


def test_run_level_status_matches_portal(real, mini):
    """R2 scenarios through portal aggregate()+status() and bccm.status give identical results."""
    cids = {("automatable", "daily"): ("real", auto_id(real[1])), ("partial", "monthly"): ("mini", "CTL-GOV-002")}
    event_partial = next((s.control.id for s in real[1].current
                          if s.control.automation == "partial" and s.control.frequency == "event"), None)
    assert event_partial
    cids[("partial", "event")] = ("real", event_partial)
    payload, got = [], []
    for name, (automation, freq, runs, atts) in SCENARIOS.items():
        which, cid = cids[(automation, freq)]
        repo, scoped = real if which == "real" else mini
        recs, scans = [], {}
        for day, account, result, policy, *where in runs:
            d = f"2026-11-{day:02d}"
            r = rec(cid, result, run=f"{d.replace('-', '')}T010000Z", at=f"{d}T01:00:00Z",
                    account=account, policy=policy, resource="r" if result == "fail" else None)
            if r not in recs:  # the same run exported in two files is one set of records to bccm
                recs.append(r)
            scans.setdefault(where[0] if where else 0, []).append(r.to_dict())
        recs += [att(cid, a + "T00:00:00Z") for a in atts]
        got.append(status_of(scoped, repo, recs, cid))
        payload.append({"automation": automation, "frequency": freq, "cid": cid,
                        "scans": [scans[k] for k in sorted(scans)],
                        "atts": [{"attested_on": a} for a in atts]})
    js = """
const P = require(process.argv[1]);
const cases = JSON.parse(process.argv[2]);
const now = new Date(process.argv[3]);
// Same merge as portal/template.html compute(): newest scan (by latest result) that has the control wins.
console.log(JSON.stringify(cases.map((c) => {
  const scans = c.scans.map((recs) => P.aggregate(recs, new Set([c.cid])).byControl);
  const recency = (b) => Object.values(b).reduce((m, v) => (v.latest > m ? v.latest : m), "");
  const ordered = [...scans].sort((a, b) => recency(b).localeCompare(recency(a)));
  const scan = ordered.map((b) => b[c.cid]).find(Boolean);
  return P.status({automation: c.automation, frequency: c.frequency}, scan, c.atts, now);
})));
"""
    out = subprocess.run(["node", "-e", js, str(REAL / "portal" / "logic.js"), json.dumps(payload),
                          NOW.isoformat()], capture_output=True, text=True, check=True)
    expected = dict(zip(SCENARIOS, json.loads(out.stdout)))
    assert dict(zip(SCENARIOS, got)) == expected
    assert expected["error-then-clean"] == "pass"
    assert expected["pass-then-not-assessed"] == "not_assessed"
    assert expected["stale-pass"] == "stale"
    assert expected["per-account"] == "fail"
    assert expected["fresh-na-account-old-pass-account"] == "stale"
    assert expected["two-scans-older-pass-newer-history-na"] == "not_assessed"
    assert expected["two-scans-older-pass-newer-na-only"] == "not_assessed"
