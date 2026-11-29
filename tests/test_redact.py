import csv
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from click.testing import CliRunner
from openpyxl import load_workbook

from bccm.cli import main
from bccm.evidence.model import RunMeta
from bccm.evidence.store import LocalStore
from bccm.loader import load_profile, load_repo
from bccm.outputs.redact import Redactor, redactor_from_env
from bccm.resolver import resolve
from leak_scan import leaks
from test_gap_and_index import NOW, rec
from test_status import att

MINI = Path(__file__).parent / "fixtures" / "mini_repo"
PORTAL = Path(__file__).parent.parent / "portal" / "logic.js"
KEY = "ab" * 32
ARN = "arn:aws:ec2:ap-south-1:111122223333:volume/vol-0123456789abcdef0"
RAW = "/data/store/raw/" + "a" * 64 + ".json"


def test_tokens_are_stable_and_keyed():
    a, b = Redactor(b"k" * 32), Redactor(b"j" * 32)
    assert a.token("111122223333", "account") == a.token("111122223333", "account")
    assert a.token("111122223333", "account") != b.token("111122223333", "account")
    assert re.fullmatch(r"acct-[0-9a-f]{10}", a.token("111122223333", "account"))
    assert re.fullmatch(r"res-[0-9a-f]{10}", a.token("vol-0123456789abcdef0", "resource"))
    for t in (a.token("111122223333", "account"), a.token("x", "resource")):
        assert not leaks(t)


def test_ids_inside_free_text_are_masked():
    r = Redactor(b"k" * 32)
    s = f"see {ARN} for acct 111122223333 and i-0abc123def4567890 at s3://bkt/k and {RAW}; run 20261128T000000Z"
    out = r.text(s)
    assert not leaks(out)
    assert "20261128T000000Z" in out and "acct-" in out and "res-" in out
    assert r.text(None) is None


def test_record_drops_uris_and_tokenises():
    r = Redactor(b"k" * 32)
    d = r.record(rec("C", "fail", resource="vol-0123456789abcdef0", raw_artefact_uri=RAW,
                     config_snapshot_uri="s3://b/c.json", note=f"x {ARN}"))
    assert "raw_artefact_uri" not in d and "config_snapshot_uri" not in d
    assert d["account"].startswith("acct-") and d["resource_id"].startswith("res-")
    assert d["run_id"] == "20261128T000000Z" and d["checked_at"] == "2026-11-28T00:00:00Z"
    assert not leaks(json.dumps(d))
    assert r.record(rec("C", "pass"))["resource_id"] is None


def test_redactor_from_env(monkeypatch):
    monkeypatch.delenv("BCCM_REDACTION_KEY", raising=False)
    with pytest.raises(RuntimeError, match="BCCM_REDACTION_KEY not set or shorter than 32 bytes"):
        redactor_from_env()
    monkeypatch.setenv("BCCM_REDACTION_KEY", "ab" * 31)
    with pytest.raises(RuntimeError):
        redactor_from_env()
    monkeypatch.setenv("BCCM_REDACTION_KEY", KEY)
    assert isinstance(redactor_from_env(), Redactor)


@pytest.fixture
def seeded(tmp_path):
    dst = tmp_path / "repo"
    shutil.copytree(MINI, dst)
    repo = load_repo(dst)
    scoped = resolve(repo, load_profile(dst / "profiles" / "examples" / "scb-aws-payments.yaml"))
    store = LocalStore(tmp_path / "store")
    recs = [
        rec("CTL-GOV-002", "fail", resource="vol-0123456789abcdef0", raw_artefact_uri=RAW,
            raw_artefact_sha256="a" * 64, config_snapshot_uri="s3://bkt/cfg.json",
            note=f"finding on {ARN} in 111122223333"),
        rec("CTL-GOV-002", "pass", resource="i-0abc123def4567890", run="20261127T000000Z",
            raw_artefact_uri=RAW, raw_artefact_sha256="a" * 64),
        att("CTL-GOV-001", "2026-11-20T00:00:00Z").__class__(
            **{**att("CTL-GOV-001", "2026-11-20T00:00:00Z").to_dict(),
               "attested_by": "ops 111122223333", "note": f"see {ARN}"}),
    ]
    store.write_run(RunMeta("20261128T000000Z", "2026-11-28T00:00:00Z", "2026-11-28T00:01:00Z", "0.2.0",
                            "aws", (), (), {}), recs[:1] + recs[2:])
    store.write_run(RunMeta("20261127T000000Z", "2026-11-27T00:00:00Z", "2026-11-27T00:01:00Z", "0.2.0",
                            "aws", (), (), {}), recs[1:2])
    return dst, tmp_path


def scan_text(path: Path) -> str:
    if path.is_dir():
        return "\n".join(p.read_text() for p in sorted(path.iterdir()))
    return "\n".join(str(c) for ws in load_workbook(path) for r in ws.iter_rows(values_only=True)
                     for c in r if c is not None)


def test_redacted_outputs_contain_no_raw_ids(seeded, monkeypatch):
    repo_dir, tmp = seeded
    monkeypatch.setenv("BCCM_REDACTION_KEY", KEY)
    prof = str(repo_dir / "profiles" / "examples" / "scb-aws-payments.yaml")
    st = str(tmp / "store")
    run, base = CliRunner(), ["--repo", str(repo_dir)]
    outs = []
    for cmd, name in (("gap-report", "gap.xlsx"), ("evidence-index", "idx.xlsx"),
                      ("workbook", "wb.xlsx"), ("grc-export", "grc")):
        res = run.invoke(main, base + [cmd, prof, "--store", st, "-o", str(tmp / name), "--redacted"])
        assert res.exit_code == 0, res.output
        out = tmp / (name.replace(".xlsx", "-redacted.xlsx") if name.endswith("xlsx") else name + "-redacted")
        assert out.exists() and not (tmp / name).exists()
        outs.append(out)
    for out in outs:
        t = scan_text(out)
        assert t and not leaks(t), out
    # unredacted grc export does contain raw ids (sanity)
    res = run.invoke(main, base + ["grc-export", prof, "--store", st, "-o", str(tmp / "plain")])
    assert res.exit_code == 0 and "111122223333" in (tmp / "plain" / "evidence.jsonl").read_text()


def test_redacted_evidence_jsonl_imports_in_portal(seeded, monkeypatch):
    repo_dir, tmp = seeded
    monkeypatch.setenv("BCCM_REDACTION_KEY", KEY)
    prof = str(repo_dir / "profiles" / "examples" / "scb-aws-payments.yaml")
    res = CliRunner().invoke(main, ["--repo", str(repo_dir), "grc-export", prof, "--store",
                                    str(tmp / "store"), "-o", str(tmp / "g"), "--redacted"])
    assert res.exit_code == 0, res.output
    jl = tmp / "g-redacted" / "evidence.jsonl"
    lines = [json.loads(x) for x in jl.read_text().splitlines()]
    assert lines
    for d in lines:
        assert {"control_id", "result", "run_id", "checked_at", "cloud", "account", "region",
                "resource_id"} <= set(d) and (d.get("policy_id") or d.get("collector"))
    script = ("const P=require(process.argv[1]);const fs=require('fs');"
              "const r=P.parseScan(fs.readFileSync(process.argv[2],'utf8'));"
              "console.log(JSON.stringify({e:r.errors,n:r.records.length}))")
    out = subprocess.run(["node", "-e", script, str(PORTAL), str(jl)], capture_output=True, text=True, check=True)
    got = json.loads(out.stdout)
    assert got["e"] == [] and got["n"] >= 1


def test_redacted_without_key_exits_1(seeded, monkeypatch):
    repo_dir, tmp = seeded
    monkeypatch.delenv("BCCM_REDACTION_KEY", raising=False)
    prof = str(repo_dir / "profiles" / "examples" / "scb-aws-payments.yaml")
    run, base = CliRunner(), ["--repo", str(repo_dir)]
    for args in (["gap-report", prof, "--store", str(tmp / "store")],
                 ["evidence-index", prof, "--store", str(tmp / "store")],
                 ["grc-export", prof, "--store", str(tmp / "store")], ["workbook", prof]):
        res = run.invoke(main, base + args + ["-o", str(tmp / "x"), "--redacted"])
        assert res.exit_code == 1 and "BCCM_REDACTION_KEY not set or shorter than 32 bytes" in res.output
    assert not list(tmp.glob("x*"))


@pytest.mark.parametrize("s", ["acct_123456789012", "123456789012abc", "\u00e9123456789012",
                               "arn%3Aaws%3Aiam%3A%3A123456789012%3Arole"])
def test_joined_account_ids_are_masked(s):
    out = Redactor(b"k" * 32).text(s)
    assert "123456789012" not in out and "acct-" in out


def test_hashes_run_ids_and_timestamps_unchanged():
    r = Redactor(b"k" * 32)
    h = "ab" + "123456789012" + "c" * 50
    assert len(h) == 64 and r.text(h) == h
    assert r.text("20261128T000000Z") == "20261128T000000Z"
    assert r.text("2026-11-28T00:00:00Z") == "2026-11-28T00:00:00Z"
    d = r.record(rec("C", "pass", raw_artefact_sha256=h))
    assert d["raw_artefact_sha256"] == h


def test_leak_scan_ignores_sha256_but_not_account_ids():
    sha = "ab" + "123456789012" + "c" * 50  # a kept raw_artefact_sha256 with a 12-digit run
    assert len(sha) == 64
    clean = json.dumps({"account": "acct-0123abcdef", "raw_artefact_sha256": sha})
    assert leaks(clean) == []
    dirty = clean + "\n" + json.dumps({"account": "210987654321", "raw_artefact_sha256": sha})
    assert leaks(dirty) == [r"(?<![0-9])[0-9]{12}(?![0-9])"]


def test_leak_scan_still_catches_raw_artefact_paths():
    assert r"raw/[0-9a-f]{64}" in leaks("see raw/" + "1" * 64 + ".json")


def test_redacted_name_without_flag_is_refused(seeded, monkeypatch):
    repo_dir, tmp = seeded
    monkeypatch.setenv("BCCM_REDACTION_KEY", KEY)
    prof = str(repo_dir / "profiles" / "examples" / "scb-aws-payments.yaml")
    run, base = CliRunner(), ["--repo", str(repo_dir)]
    for args, name in ((["gap-report", prof, "--store", str(tmp / "store")], "gap-redacted.xlsx"),
                       (["evidence-index", prof, "--store", str(tmp / "store")], "idx-redacted.xlsx"),
                       (["grc-export", prof, "--store", str(tmp / "store")], "grc-redacted"),
                       (["workbook", prof], "wb-redacted.xlsx")):
        res = run.invoke(main, base + args + ["-o", str(tmp / name)])
        assert res.exit_code == 1, res.output
        assert "-redacted" in res.output and "--redacted" in res.output
        assert not (tmp / name).exists()
    res = run.invoke(main, base + ["gap-report", prof, "--store", str(tmp / "store"), "-o",
                                   str(tmp / "gap-redacted.xlsx"), "--redacted"])
    assert res.exit_code == 0, res.output


C7N_DENIAL = ("2026-11-29 01:02:03,456 - custodian.filters - WARNING - Bucket:prod-payments-ledger-archive "
              "unable to invoke method:get_bucket_encryption error:An error occurred (AccessDenied) when "
              "calling the GetBucketEncryption operation: Access Denied")


def test_custodian_note_reduced_to_error_codes():
    r = Redactor(b"k" * 32)
    d = r.record(rec("C", "error", collector="custodian/0.9.53", note=C7N_DENIAL))
    assert "prod-payments-ledger-archive" not in json.dumps(d)
    assert d["note"] == "AccessDenied"
    for prefix in ("InstanceId:i-abc", "GroupId:my-sg-name", "DBInstanceIdentifier:payments-db"):
        d = r.record(rec("C", "error", collector="custodian/0.9.53",
                         note=f"{prefix} error: UnauthorizedOperation"))
        assert prefix.split(":")[1] not in d["note"] and d["note"] == "UnauthorizedOperation"
    d = r.record(rec("C", "error", collector="custodian/0.9.53", note="Bucket:secret-bkt boom"))
    assert "secret-bkt" not in d["note"]


def test_record_masks_own_resource_id_and_c7n_prefixes_in_note():
    r = Redactor(b"k" * 32)
    d = r.record(rec("C", "fail", collector="bccm/trail-bucket-retention", resource="payments-trail-bucket",
                     raw_artefact_uri=RAW, raw_artefact_sha256="a" * 64,
                     note="payments-trail-bucket retention under 180 days; Bucket:other-bkt denied"))
    assert "payments-trail-bucket" not in d["note"] and "other-bkt" not in d["note"]
    assert d["resource_id"] in d["note"]
