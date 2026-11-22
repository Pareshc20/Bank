"""Clause verification and supersession workflow."""
from __future__ import annotations

import re
from datetime import date
from pathlib import Path

from ruamel.yaml import YAML

from .loader import SchemaError, load_repo
from .model import Repo
from .validate import validate_repo

CORE_SOURCES = ("RBI-OUT", "RBI-ITG", "RBI-PSD", "CERTIN")


def verify_report(repo: Repo) -> list[dict]:
    """One row per clause not verified; core sources first, then by clause ID."""
    cited: dict[str, set[str]] = {}

    def cite(clause_ids, control_id) -> None:
        for cid in clause_ids if isinstance(clause_ids, (list, tuple)) else ():
            cited.setdefault(cid, set()).add(control_id)

    for ctl in repo.controls:
        cite(ctl.clauses, ctl.id)
    for ov in repo.overlays.values():
        for ctl in ov.add:
            cite(ctl.clauses, ctl.id)
        for m in ov.modify:
            cite(m.get("set", {}).get("clauses"), m.get("control_id"))
    rows = []
    for reg in repo.regulations:
        for c in reg.clauses:
            if c.verification_status == "verified":
                continue
            rows.append(
                {
                    "clause_id": c.id,
                    "source_id": c.source_id,
                    "title": c.title,
                    "status": c.verification_status,
                    "section_ref": c.section_ref,
                    "official_url": reg.official_url,
                    "cited_by": sorted(cited.get(c.id, [])),
                }
            )

    def key(r: dict) -> tuple:
        s = r["source_id"]
        return (CORE_SOURCES.index(s) if s in CORE_SOURCES else len(CORE_SOURCES), r["clause_id"])

    rows.sort(key=key)
    return rows


def _yaml_for(text: str) -> YAML:
    y = YAML(typ="rt")
    y.preserve_quotes = True
    y.width = 4096
    y.representer.add_representer(
        type(None), lambda r, _d: r.represent_scalar("tag:yaml.org,2002:null", "null")
    )
    m = re.search(r"^( *)- ", text, re.M)
    offset = len(m.group(1)) if m else 0
    y.indent(mapping=2, sequence=offset + 2, offset=offset)
    return y


def _find_clause(repo: Repo, clause_id: str):
    for reg in repo.regulations:
        for c in reg.clauses:
            if c.id == clause_id:
                return reg
    raise ValueError(f"unknown clause {clause_id}")


def _edit(root: Path, clause_id: str, mutate) -> None:
    root = Path(root)
    reg = _find_clause(load_repo(root), clause_id)
    path = Path(reg.path)
    original = path.read_bytes()
    text = original.decode("utf-8")
    y = _yaml_for(text)
    data = y.load(text)
    for c in data["clauses"]:
        if c["id"] == clause_id:
            mutate(data, c)
            break
    else:  # pragma: no cover
        raise ValueError(f"unknown clause {clause_id}")
    import io

    buf = io.StringIO()
    y.dump(data, buf)
    path.write_text(buf.getvalue(), encoding="utf-8")
    try:
        errors = [f for f in validate_repo(load_repo(root)) if f.level == "error"]
    except SchemaError as e:
        path.write_bytes(original)
        raise ValueError(f"edit rejected, file restored: {e.message}") from e
    if errors:
        path.write_bytes(original)
        reasons = "; ".join(f"{f.subject_id}: {f.message}" for f in errors)
        raise ValueError(f"edit rejected, file restored: {reasons}")


def _set(m, key: str, value, after: str = "verification_status") -> None:
    if key in m:
        m[key] = value
        return
    keys = list(m.keys())
    pos = keys.index(after) + 1 if after in m else len(keys)
    m.insert(pos, key, value)
    if pos == len(keys) and keys:
        # a comment trailing the old last key belongs after the new last key
        tok = m.ca.items.pop(keys[-1], None)
        if tok is not None:
            m.ca.items[key] = tok


def mark_verified(
    root: Path,
    clause_id: str,
    by: str,
    on: str,
    section_ref: str,
    official_url: str | None = None,
) -> None:
    try:
        when = date.fromisoformat(on)
    except (TypeError, ValueError):
        raise ValueError(f"'on' must be an ISO date YYYY-MM-DD, got {on!r}") from None
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", on):
        raise ValueError(f"'on' must be an ISO date YYYY-MM-DD, got {on!r}")
    if not section_ref or not section_ref.strip():
        raise ValueError("section_ref must not be empty")
    if not by or not by.strip():
        raise ValueError("verified_by must not be empty")
    repo = load_repo(Path(root))
    _find_clause(repo, clause_id)  # ValueError for an unknown clause
    clause = repo.clause(clause_id)
    if clause.verification_status == "superseded" or clause.superseded_by:
        raise ValueError(f"{clause_id} is superseded (by {clause.superseded_by}); verify its replacement instead")

    def mutate(data, c) -> None:
        c["verification_status"] = "verified"
        _set(c, "verified_by", by)
        _set(c, "verified_on", when, after="verified_by")
        _set(c, "section_ref", section_ref, after="title")
        if official_url:
            data["official_url"] = official_url

    _edit(root, clause_id, mutate)


def mark_superseded(root: Path, clause_id: str, superseded_by: str) -> None:
    repo = load_repo(Path(root))
    ids = {c.id for reg in repo.regulations for c in reg.clauses}
    if superseded_by not in ids:
        raise ValueError(f"superseded_by target {superseded_by} does not exist")
    if superseded_by == clause_id:
        raise ValueError("a clause cannot supersede itself")

    def mutate(data, c) -> None:
        c["verification_status"] = "superseded"
        _set(c, "superseded_by", superseded_by)

    _edit(root, clause_id, mutate)
