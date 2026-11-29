"""Shared leak scan for redacted outputs (the Task 8 regex set)."""
from __future__ import annotations

import re

FORBIDDEN = [re.compile(p) for p in (
    r"(?<![0-9])[0-9]{12}(?![0-9])", r"arn:aws[\w-]*:", r"s3://",
    r"\b(i|vol|snap|sg|subnet|vpc|eni|ami|rtb|igw|nat|db|cluster|fs|key)-[0-9a-f]{8,17}\b",
    r"/raw/", r"raw/[0-9a-f]{64}")]


# Whole SHA-256 hex digests (e.g. raw_artefact_sha256, kept in redacted output by design) are removed
# before scanning: a random digest often contains a 12-digit run. A digest in a raw artefact path
# (raw/<sha>) is kept so that path is still caught.
SHA256 = re.compile(r"(?<!raw/)\b[0-9a-f]{64}\b")


def leaks(text: str) -> list[str]:
    """The FORBIDDEN patterns that match text, ignoring whole SHA-256 digests."""
    text = SHA256.sub("<sha256>", text)
    return [p.pattern for p in FORBIDDEN if p.search(text)]
