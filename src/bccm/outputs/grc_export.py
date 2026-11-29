"""Flat CSV/JSONL export for GRC tools."""
from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path

from ..model import Repo
from ..resolver import ScopedControlSet
from .common import regulation_for


def write_grc_export(scoped: ScopedControlSet, repo: Repo, statuses, out_dir: Path, redactor=None) -> None:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    t = (lambda v: redactor.text(v)) if redactor else (lambda v: v)
    items = scoped.current + scoped.upcoming

    def write_csv(name, header, rows):
        with (out_dir / name).open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(header)
            for r in rows:
                w.writerow([t(str(v)) if v is not None else "" for v in r])

    write_csv("controls.csv", ["id", "title", "domain", "severity", "automation", "status", "clauses"],
              [[s.control.id, s.control.title, s.control.domain, s.control.severity, s.control.automation,
                statuses[s.control.id].status if statuses else "not_assessed",
                ";".join(cl.id for cl in s.clauses)] for s in items])

    seen = {cl.id: cl for s in items for cl in s.clauses}
    write_csv("clauses.csv",
              ["id", "source", "section_ref", "effective_from", "verification_status", "official_url"],
              [[cl.id, cl.source_id, cl.section_ref, cl.effective_from, cl.verification_status,
                regulation_for(repo, cl.source_id).official_url] for _, cl in sorted(seen.items())])

    recs = sorted((r for s in items for r in (statuses[s.control.id].records if statuses else ())),
                  key=lambda r: (r.control_id, r.run_id, r.checked_at))
    with (out_dir / "evidence.jsonl").open("w", encoding="utf-8") as fh:
        for r in recs:
            d = redactor.record(r) if redactor else r.to_dict()
            fh.write(json.dumps(d, sort_keys=True) + "\n")

    manifest = {"module_version": scoped.module_version, "register_date": scoped.register_date,
                "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "redacted": redactor is not None}
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
