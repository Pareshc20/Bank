import hashlib
from datetime import datetime, timezone

import boto3
import pytest
from moto import mock_aws

from bccm import __version__
from bccm.evidence.model import EvidenceRecord, RunMeta, new_run_id
from bccm.evidence.store import LocalStore, S3Store, open_store


def rec(**kw):
    d = dict(
        control_id="C-1", cloud="aws", account="111122223333", region="ap-south-1",
        resource_id="r-1", result="pass", checked_at="2026-11-28T10:00:00Z",
        collector="custodian/0.9.53", module_version=__version__, policy_id="p1",
        run_id="20261128T100000Z", raw_artefact_uri="raw/x.json", raw_artefact_sha256="b" * 64,
        config_snapshot_uri=None, config_snapshot_sha256=None, attested_by=None, note=None,
    )
    d.update(kw)
    return EvidenceRecord(**d)


def meta(run_id="20261128T100000Z"):
    return RunMeta(run_id, "2026-11-28T10:00:00Z", "2026-11-28T10:05:00Z", __version__,
                   "aws", ("111122223333",), ("ap-south-1",), {"c7n": "0.9.53"})


def test_new_run_id():
    import re
    now = datetime(2026, 11, 28, 10, 0, 0, tzinfo=timezone.utc)
    rid = new_run_id(now)
    assert re.fullmatch(r"20261128T100000Z-[0-9a-f]{8}", rid)
    assert new_run_id(datetime(2026, 11, 28, 10, 0, 1, tzinfo=timezone.utc)) > rid  # time order kept
    rec(run_id=rid).validate()


def test_two_runs_in_the_same_second_do_not_collide(tmp_path):
    now = datetime(2026, 11, 28, 10, 0, 0, tzinfo=timezone.utc)
    a, b = new_run_id(now), new_run_id(now)
    assert a != b
    s = LocalStore(tmp_path)
    s.write_run(meta(a), [rec(run_id=a)])
    s.write_run(meta(b), [rec(run_id=b)])
    assert {m.run_id for m in s.iter_runs()} == {a, b}


def test_put_raw_is_content_addressed(tmp_path):
    s = LocalStore(tmp_path)
    a = s.put_raw(b"hello", "json")
    b = s.put_raw(b"hello", "json")
    assert a == b
    assert a[1] == hashlib.sha256(b"hello").hexdigest()
    assert s.read_raw(a[0]) == b"hello"


def test_write_and_read_back_run(tmp_path):
    s = LocalStore(tmp_path)
    records = [rec(), rec(resource_id="r-2", result="fail")]
    s.write_run(meta(), records)
    assert list(s.iter_runs()) == [meta()]
    assert list(s.iter_records()) == records
    assert (tmp_path / "runs/20261128T100000Z/records.jsonl").exists()


def test_run_never_overwritten(tmp_path):
    s = LocalStore(tmp_path)
    s.write_run(meta(), [rec()])
    with pytest.raises(FileExistsError):
        s.write_run(meta(), [rec()])


def test_invalid_record_rejected(tmp_path):
    s = LocalStore(tmp_path)
    with pytest.raises(ValueError, match="result"):
        s.write_run(meta(), [rec(result="ok")])
    assert not (tmp_path / "runs").exists() or not list((tmp_path / "runs").iterdir())


@mock_aws
def test_s3_store_roundtrip():
    boto3.client("s3", region_name="ap-south-1").create_bucket(
        Bucket="evbucket", CreateBucketConfiguration={"LocationConstraint": "ap-south-1"})
    s = S3Store("evbucket", "ev")
    uri, sha = s.put_raw(b"x", "json")
    assert uri == f"s3://evbucket/ev/raw/{sha}.json"
    assert s.put_raw(b"x", "json") == (uri, sha)
    assert s.read_raw(uri) == b"x"
    s.write_run(meta(), [rec(raw_artefact_uri=uri, raw_artefact_sha256=sha)])
    assert list(s.iter_runs()) == [meta()]
    assert list(s.iter_records())[0].raw_artefact_sha256 == sha
    with pytest.raises(FileExistsError):
        s.write_run(meta(), [rec()])


def test_open_store_dispatch(tmp_path):
    assert isinstance(open_store(str(tmp_path)), LocalStore)
    with mock_aws():
        s = open_store("s3://bucket/pre/fix")
        assert isinstance(s, S3Store) and s.bucket == "bucket" and s.prefix == "pre/fix"


@mock_aws
def test_s3_second_write_of_same_run_key_fails_even_if_listing_misses_it(monkeypatch):
    """Conditional put (IfNoneMatch="*") makes the S3 write atomic against a racing writer."""
    boto3.client("s3", region_name="ap-south-1").create_bucket(
        Bucket="evbucket", CreateBucketConfiguration={"LocationConstraint": "ap-south-1"})
    s = S3Store("evbucket", "ev")
    s.write_run(meta(), [rec()])
    real_list = s._s3.list_objects_v2
    monkeypatch.setattr(s._s3, "list_objects_v2", lambda **kw: {"KeyCount": 0} if kw.get("MaxKeys") == 1
                        else real_list(**kw))
    with pytest.raises(FileExistsError):
        s.write_run(meta(), [rec(resource_id="other")])
    assert [r.resource_id for r in S3Store("evbucket", "ev").iter_records()] == ["r-1"]


SHA = "a" * 64


@pytest.mark.parametrize("result", ["pass", "fail"])
def test_automated_pass_fail_requires_raw_artefact(result):
    with pytest.raises(ValueError, match="raw_artefact"):
        rec(result=result, raw_artefact_uri=None, raw_artefact_sha256=None).validate()
    with pytest.raises(ValueError, match="raw_artefact"):
        rec(result=result, raw_artefact_uri="raw/x.json", raw_artefact_sha256=None).validate()
    with pytest.raises(ValueError, match="raw_artefact"):
        rec(result=result, raw_artefact_uri=None, raw_artefact_sha256=SHA).validate()
    rec(result=result, raw_artefact_uri="raw/x.json", raw_artefact_sha256=SHA).validate()


def test_raw_artefact_not_required_for_other_results_or_manual():
    bare = dict(raw_artefact_uri=None, raw_artefact_sha256=None)
    for result in ("error", "not_assessed", "supporting", "not_applicable"):
        rec(result=result, **bare).validate()
    rec(result="pass", collector="manual", **bare).validate()
    rec(result="manual_attested", collector="manual").validate()


def test_pyproject_requires_boto3_with_conditional_puts():
    """S3Store.write_run relies on put_object(IfNoneMatch=...), available from boto3 1.36."""
    from pathlib import Path
    text = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text()
    assert '"boto3>=1.36"' in text
