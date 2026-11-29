"""Keyed redaction of account and resource identifiers for outputs that leave the tenancy."""
from __future__ import annotations

import hashlib
import hmac
import os
import re

from ..evidence.model import EvidenceRecord

_ARN = re.compile(r"arn:aws[\w-]*:[^\s,;\"'<>)\]]*")
_S3 = re.compile(r"s3://[^\s,;\"'<>)\]]*")
_RAW_PATH = re.compile(r"[^\s,;\"'<>]*raw/[0-9a-fA-F]{8,}[^\s,;\"'<>]*")
_RES = re.compile(r"\b(?:i|vol|snap|sg|subnet|vpc|eni|ami|rtb|igw|nat|db|cluster|fs|key)-[0-9a-f]{8,17}\b")
_ACCT = re.compile(r"(?<![0-9])[0-9]{12}(?![0-9])")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_DROP = ("raw_artefact_uri", "config_snapshot_uri")
# Cloud Custodian log lines name resources without an ARN, e.g. "Bucket:<name> ... (AccessDenied)".
_C7N_NAMED = re.compile(r"\b(?:Bucket|InstanceId|GroupId|DBInstanceIdentifier|VolumeId|KeyId|FunctionName|"
                        r"TableName|UserName|RoleName)[:=]\s*[^\s,;\"'<>)\]]+")
_BOTO_CODE = re.compile(r"An error occurred \(([A-Za-z][A-Za-z0-9.]*)\)")
_KNOWN_CODES = re.compile(r"\b(AccessDenied(?:Exception)?|UnauthorizedOperation|UnrecognizedClientException|"
                          r"ExpiredToken|InvalidClientTokenId|AuthFailure|OptInRequired|Throttling(?:Exception)?|"
                          r"RequestLimitExceeded)\b")


class Redactor:
    def __init__(self, key: bytes):
        self._key = key

    def token(self, value: str, kind: str) -> str:
        digest = hmac.new(self._key, value.encode("utf-8"), hashlib.sha256).hexdigest()[:10]
        return ("acct-" if kind == "account" else "res-") + digest

    def text(self, s: str | None) -> str | None:
        if s is None:
            return None
        if _SHA256.fullmatch(s):
            return s  # a whole-value fingerprint, not an identifier
        for pat in (_ARN, _S3, _RAW_PATH, _RES):
            s = pat.sub(lambda m: self.token(m.group(0), "resource"), s)
        return _ACCT.sub(lambda m: self.token(m.group(0), "account"), s)

    def _note(self, r: EvidenceRecord) -> str | None:
        note = r.note
        if note is None:
            return None
        if r.collector.startswith("custodian/"):
            # Custodian stderr/log lines carry resource names in many shapes: keep only the error code(s).
            codes: list[str] = []
            for m in list(_BOTO_CODE.finditer(note)) + list(_KNOWN_CODES.finditer(note)):
                if m.group(1) not in codes:
                    codes.append(m.group(1))
            if not codes and "is not authorized" in note:
                codes.append("not authorized")
            return ", ".join(codes) if codes else "custodian error (details redacted)"
        if r.resource_id:
            note = note.replace(r.resource_id, self.token(r.resource_id, "resource"))
        note = _C7N_NAMED.sub(lambda m: self.token(m.group(0), "resource"), note)
        return self.text(note)

    def record(self, r: EvidenceRecord) -> dict:
        d = {k: v for k, v in r.to_dict().items() if k not in _DROP}
        if d.get("account"):
            d["account"] = self.token(d["account"], "account")
        if d.get("resource_id"):
            d["resource_id"] = self.token(d["resource_id"], "resource")
        for k in ("region", "policy_id", "attested_by"):
            d[k] = self.text(d.get(k))
        d["note"] = self._note(r)
        return d

    def sheet_values(self, wb) -> None:
        """Route every string cell of an openpyxl workbook through text()."""
        for ws in wb.worksheets:
            for row in ws.iter_rows():
                for c in row:
                    if isinstance(c.value, str):
                        c.value = self.text(c.value)


def redactor_from_env() -> Redactor:
    msg = "BCCM_REDACTION_KEY not set or shorter than 32 bytes"
    raw = os.environ.get("BCCM_REDACTION_KEY", "").strip()
    try:
        key = bytes.fromhex(raw)
    except ValueError:
        raise RuntimeError(msg) from None
    if len(key) < 32:
        raise RuntimeError(msg)
    return Redactor(key)
