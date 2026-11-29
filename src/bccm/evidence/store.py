"""Append-only evidence stores (local directory or S3). Never deletes or overwrites a run."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Iterator, Protocol

from botocore.exceptions import ClientError

from .model import EvidenceRecord, RunMeta


class EvidenceStore(Protocol):
    def put_raw(self, data: bytes, ext: str) -> tuple[str, str]: ...
    def read_raw(self, uri: str) -> bytes: ...
    def write_run(self, meta: RunMeta, records: list[EvidenceRecord]) -> None: ...
    def iter_runs(self) -> Iterator[RunMeta]: ...
    def iter_records(self) -> Iterator[EvidenceRecord]: ...


def _prepare(meta: RunMeta, records: list[EvidenceRecord]) -> tuple[str, str]:
    for r in records:
        r.validate()
    meta_text = json.dumps(meta.to_dict(), indent=2, sort_keys=True)
    lines = "".join(json.dumps(r.to_dict(), sort_keys=True) + "\n" for r in records)
    return meta_text, lines


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class LocalStore:
    def __init__(self, root: Path):
        self.root = Path(root)

    def put_raw(self, data: bytes, ext: str) -> tuple[str, str]:
        sha = _sha(data)
        path = self.root / "raw" / f"{sha}.{ext}"
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        return str(path), sha

    def read_raw(self, uri: str) -> bytes:
        return Path(uri).read_bytes()

    def write_run(self, meta: RunMeta, records: list[EvidenceRecord]) -> None:
        meta_text, lines = _prepare(meta, records)
        run_dir = self.root / "runs" / meta.run_id
        run_dir.parent.mkdir(parents=True, exist_ok=True)
        run_dir.mkdir()  # FileExistsError if present
        (run_dir / "records.jsonl").write_text(lines, encoding="utf-8")
        (run_dir / "meta.json").write_text(meta_text, encoding="utf-8")

    def _run_dirs(self) -> list[Path]:
        base = self.root / "runs"
        if not base.is_dir():
            return []
        return sorted(p for p in base.iterdir() if (p / "meta.json").is_file())

    def iter_runs(self) -> Iterator[RunMeta]:
        for d in self._run_dirs():
            yield RunMeta.from_dict(json.loads((d / "meta.json").read_text(encoding="utf-8")))

    def iter_records(self) -> Iterator[EvidenceRecord]:
        for d in self._run_dirs():
            f = d / "records.jsonl"
            if f.is_file():
                for line in f.read_text(encoding="utf-8").splitlines():
                    if line.strip():
                        yield EvidenceRecord.from_dict(json.loads(line))


class S3Store:
    def __init__(self, bucket: str, prefix: str, session=None):
        import boto3

        self.bucket = bucket
        self.prefix = prefix.strip("/")
        self._s3 = (session or boto3.session.Session()).client("s3")

    def _key(self, rel: str) -> str:
        return f"{self.prefix}/{rel}" if self.prefix else rel

    def _exists(self, key: str) -> bool:
        r = self._s3.list_objects_v2(Bucket=self.bucket, Prefix=key, MaxKeys=1)
        return any(o["Key"] == key for o in r.get("Contents", []))

    def put_raw(self, data: bytes, ext: str) -> tuple[str, str]:
        sha = _sha(data)
        key = self._key(f"raw/{sha}.{ext}")
        if not self._exists(key):
            self._s3.put_object(Bucket=self.bucket, Key=key, Body=data)
        return f"s3://{self.bucket}/{key}", sha

    def read_raw(self, uri: str) -> bytes:
        bucket, _, key = uri[len("s3://"):].partition("/")
        return self._s3.get_object(Bucket=bucket, Key=key)["Body"].read()

    def write_run(self, meta: RunMeta, records: list[EvidenceRecord]) -> None:
        meta_text, lines = _prepare(meta, records)
        run = self._key(f"runs/{meta.run_id}/")
        r = self._s3.list_objects_v2(Bucket=self.bucket, Prefix=run, MaxKeys=1)
        if r.get("KeyCount", 0):
            raise FileExistsError(f"run already exists: s3://{self.bucket}/{run}")
        # Conditional puts: a racing writer of the same run key gets PreconditionFailed, never an overwrite.
        for name, body in (("records.jsonl", lines), ("meta.json", meta_text)):
            try:
                self._s3.put_object(Bucket=self.bucket, Key=run + name, Body=body.encode(), IfNoneMatch="*")
            except ClientError as e:
                if e.response.get("Error", {}).get("Code") in ("PreconditionFailed", "ConditionalRequestConflict"):
                    raise FileExistsError(f"run already exists: s3://{self.bucket}/{run}") from e
                raise

    def _run_ids(self) -> list[str]:
        base = self._key("runs/")
        ids: list[str] = []
        for page in self._s3.get_paginator("list_objects_v2").paginate(
            Bucket=self.bucket, Prefix=base, Delimiter="/"
        ):
            for cp in page.get("CommonPrefixes", []):
                ids.append(cp["Prefix"][len(base):].strip("/"))
        return sorted(ids)

    def _get(self, key: str) -> str:
        return self._s3.get_object(Bucket=self.bucket, Key=key)["Body"].read().decode("utf-8")

    def iter_runs(self) -> Iterator[RunMeta]:
        for rid in self._run_ids():
            yield RunMeta.from_dict(json.loads(self._get(self._key(f"runs/{rid}/meta.json"))))

    def iter_records(self) -> Iterator[EvidenceRecord]:
        for rid in self._run_ids():
            for line in self._get(self._key(f"runs/{rid}/records.jsonl")).splitlines():
                if line.strip():
                    yield EvidenceRecord.from_dict(json.loads(line))


def open_store(spec: str) -> EvidenceStore:
    if spec.startswith("s3://"):
        bucket, _, prefix = spec[len("s3://"):].partition("/")
        return S3Store(bucket, prefix)
    return LocalStore(Path(spec))
