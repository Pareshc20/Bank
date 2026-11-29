from pathlib import Path

import click

from .loader import SchemaError, load_profile, load_repo
from .validate import validate_repo


@click.group()
@click.option(
    "--repo",
    "repo",
    type=click.Path(file_okay=False, path_type=Path),
    default=Path("."),
    show_default=True,
    help="Path to the content repository root.",
)
@click.pass_context
def main(ctx: click.Context, repo: Path) -> None:
    """Bank cloud compliance module."""
    ctx.ensure_object(dict)
    ctx.obj["repo"] = repo


@main.command()
@click.pass_context
def validate(ctx: click.Context) -> None:
    """Validate cross-references and content rules."""
    try:
        findings = validate_repo(load_repo(ctx.obj["repo"]))
    except SchemaError as e:
        click.echo(f"ERROR {e.path} -: {e.message}")
        ctx.exit(1)
    _echo_findings(findings)
    if any(f.level == "error" for f in findings):
        ctx.exit(1)


def _echo_findings(findings) -> None:
    for f in findings:
        click.echo(f"{f.level.upper()} {f.path} {f.subject_id}: {f.message}")


def _load_valid_repo(ctx: click.Context):
    """Load and validate the repo; on any error print the findings and exit 1."""
    try:
        repo = load_repo(ctx.obj["repo"])
    except SchemaError as e:
        click.echo(f"ERROR {e.path} -: {e.message}")
        ctx.exit(1)
    findings = validate_repo(repo)
    if any(f.level == "error" for f in findings):
        _echo_findings(findings)
        ctx.exit(1)
    return repo


@main.command()
@click.argument("profile", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.pass_context
def resolve(ctx: click.Context, profile: Path) -> None:
    """Resolve the scoped control set for PROFILE."""
    from .resolver import ResolveConflict, resolve as do_resolve

    try:
        result = do_resolve(load_repo(ctx.obj["repo"]), load_profile(profile))
    except SchemaError as e:
        click.echo(f"ERROR {e.path} -: {e.message}")
        ctx.exit(1)
    except (KeyError, ValueError, ResolveConflict) as e:
        click.echo(f"ERROR {e.args[0] if isinstance(e, KeyError) else e}")
        ctx.exit(1)
    unverified = sum(1 for s in result.current + result.upcoming if s.has_unverified)
    click.echo(f"module_version: {result.module_version}  register_date: {result.register_date}")
    click.echo(f"current: {len(result.current)}")
    click.echo(f"upcoming: {len(result.upcoming)}")
    click.echo(f"not_applicable: {len(result.not_applicable)}")
    click.echo(f"unverified: {unverified}")
    for status, items in (("current", result.current), ("upcoming", result.upcoming)):
        for s in items:
            click.echo(f"{s.control.id}  {status}  {s.control.title}")


@main.command("verify-report")
@click.option("--csv", "csv_path", type=click.Path(dir_okay=False, path_type=Path), default=None,
              help="Also write the report to this CSV file.")
@click.pass_context
def verify_report_cmd(ctx: click.Context, csv_path: Path | None) -> None:
    """List clauses that are not yet verified."""
    import csv

    from .verify import verify_report

    try:
        rows = verify_report(load_repo(ctx.obj["repo"]))
    except SchemaError as e:
        click.echo(f"ERROR {e.path} -: {e.message}")
        ctx.exit(1)
    for r in rows:
        click.echo(f"{r['clause_id']}  {r['status']}  {r['title']}  cited_by={','.join(r['cited_by'])}")
    click.echo(f"{len(rows)} clause(s) not verified")
    if csv_path:
        fields = ["clause_id", "source_id", "title", "status", "section_ref", "official_url", "cited_by"]
        with csv_path.open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=fields)
            w.writeheader()
            for r in rows:
                w.writerow({**r, "section_ref": r["section_ref"] or "", "cited_by": ";".join(r["cited_by"])})


@main.command("mark-verified")
@click.argument("clause")
@click.option("--by", required=True, help="Name of the verifier.")
@click.option("--on", "on", required=True, help="Verification date, YYYY-MM-DD.")
@click.option("--section-ref", required=True, help="Section reference in the primary source.")
@click.option("--url", default=None, help="Official URL of the primary source.")
@click.pass_context
def mark_verified_cmd(ctx: click.Context, clause: str, by: str, on: str, section_ref: str,
                      url: str | None) -> None:
    """Mark CLAUSE verified against its primary source."""
    from .verify import mark_verified

    try:
        mark_verified(ctx.obj["repo"], clause, by, on, section_ref, url)
    except (ValueError, SchemaError) as e:
        click.echo(f"ERROR {e}")
        ctx.exit(1)
    click.echo(f"{clause} marked verified")


@main.command("mark-superseded")
@click.argument("clause")
@click.option("--by", "by", required=True, help="Clause ID that supersedes CLAUSE.")
@click.pass_context
def mark_superseded_cmd(ctx: click.Context, clause: str, by: str) -> None:
    """Mark CLAUSE superseded by another clause."""
    from .verify import mark_superseded

    try:
        mark_superseded(ctx.obj["repo"], clause, by)
    except (ValueError, SchemaError) as e:
        click.echo(f"ERROR {e}")
        ctx.exit(1)
    click.echo(f"{clause} marked superseded by {by}")


def _scoped(ctx: click.Context, profile: Path):
    from .resolver import ResolveConflict, resolve as do_resolve

    repo = _load_valid_repo(ctx)
    try:
        return repo, do_resolve(repo, load_profile(profile))
    except SchemaError as e:
        click.echo(f"ERROR {e.path} -: {e.message}")
        ctx.exit(1)
    except (KeyError, ValueError, ResolveConflict) as e:
        click.echo(f"ERROR {e.args[0] if isinstance(e, KeyError) else e}")
        ctx.exit(1)


def _redactor(ctx: click.Context, redacted: bool):
    """The Redactor for --redacted (exit 1 without a valid key), else None."""
    if not redacted:
        return None
    from .outputs.redact import redactor_from_env

    try:
        return redactor_from_env()
    except RuntimeError as e:
        click.echo(f"ERROR {e}")
        ctx.exit(1)


def _out_path(ctx: click.Context, path: Path, redactor) -> Path:
    """Redacted outputs carry a -redacted suffix on the name unless it is already there.

    An unredacted output may not be named "-redacted" (exit 1): the name would claim a redaction
    that did not happen."""
    if redactor is None:
        if "-redacted" in path.name:
            click.echo(f"ERROR output name {path.name!r} contains '-redacted' but --redacted was not given; "
                       "add --redacted or choose another name")
            ctx.exit(1)
        return path
    if "-redacted" in path.name:
        return path
    return path.with_name(path.stem + "-redacted" + path.suffix)


def _statuses(scoped, repo, store_spec: str | None):
    from datetime import datetime, timezone

    from .evidence.store import open_store
    from .status import control_statuses

    if store_spec is None:
        return None
    return control_statuses(scoped, repo, open_store(store_spec).iter_records(), datetime.now(timezone.utc))


@main.command()
@click.argument("profile", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("-o", "--output", "out", required=True, type=click.Path(dir_okay=False, path_type=Path))
@click.option("--store", "store_spec", default=None, help="Evidence store: a directory or s3://bucket/prefix.")
@click.option("--redacted", is_flag=True, help="Redact account and resource identifiers.")
@click.pass_context
def workbook(ctx: click.Context, profile: Path, out: Path, store_spec: str | None, redacted: bool) -> None:
    """Write the audit workbook for PROFILE."""
    from .outputs import write_workbook

    red = _redactor(ctx, redacted)
    out = _out_path(ctx, out, red)
    repo, scoped = _scoped(ctx, profile)
    write_workbook(scoped, repo, out, statuses=_statuses(scoped, repo, store_spec), redactor=red)
    click.echo(f"wrote {out}")


@main.command("gap-report")
@click.argument("profile", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--store", "store_spec", required=True, help="Evidence store: a directory or s3://bucket/prefix.")
@click.option("-o", "--output", "out", required=True, type=click.Path(dir_okay=False, path_type=Path))
@click.option("--redacted", is_flag=True, help="Redact account and resource identifiers.")
@click.pass_context
def gap_report_cmd(ctx: click.Context, profile: Path, store_spec: str, out: Path, redacted: bool) -> None:
    """Write the gap report for PROFILE from the evidence store."""
    from .outputs import write_gap_report

    red = _redactor(ctx, redacted)
    out = _out_path(ctx, out, red)
    repo, scoped = _scoped(ctx, profile)
    write_gap_report(scoped, repo, _statuses(scoped, repo, store_spec), out, red)
    click.echo(f"wrote {out}")


@main.command("evidence-index")
@click.argument("profile", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--store", "store_spec", required=True, help="Evidence store: a directory or s3://bucket/prefix.")
@click.option("-o", "--output", "out", required=True, type=click.Path(dir_okay=False, path_type=Path))
@click.option("--redacted", is_flag=True, help="Redact account and resource identifiers.")
@click.pass_context
def evidence_index_cmd(ctx: click.Context, profile: Path, store_spec: str, out: Path, redacted: bool) -> None:
    """Write the evidence-pack index for PROFILE from the evidence store."""
    from .outputs import write_evidence_index

    red = _redactor(ctx, redacted)
    out = _out_path(ctx, out, red)
    repo, scoped = _scoped(ctx, profile)
    write_evidence_index(scoped, repo, _statuses(scoped, repo, store_spec), out, red)
    click.echo(f"wrote {out}")


@main.command("grc-export")
@click.argument("profile", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--store", "store_spec", required=True, help="Evidence store: a directory or s3://bucket/prefix.")
@click.option("-o", "--output", "out", required=True, type=click.Path(file_okay=False, path_type=Path))
@click.option("--redacted", is_flag=True, help="Redact account and resource identifiers.")
@click.pass_context
def grc_export_cmd(ctx: click.Context, profile: Path, store_spec: str, out: Path, redacted: bool) -> None:
    """Write CSV/JSONL files for a GRC tool from the evidence store."""
    from .outputs import write_grc_export

    red = _redactor(ctx, redacted)
    out = _out_path(ctx, out, red)
    repo, scoped = _scoped(ctx, profile)
    write_grc_export(scoped, repo, _statuses(scoped, repo, store_spec), out, red)
    click.echo(f"wrote {out}")


@main.command()
@click.argument("profile", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("-o", "--output", "out", required=True, type=click.Path(dir_okay=False, path_type=Path))
@click.option("--bid", "bid", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None,
              help="Bid directory containing responses.yaml.")
@click.pass_context
def proposal(ctx: click.Context, profile: Path, out: Path, bid: Path | None) -> None:
    """Write the proposal section for PROFILE (verified clauses only)."""
    from .outputs import write_proposal

    repo, scoped = _scoped(ctx, profile)
    try:
        write_proposal(scoped, repo, out, bid)
    except SchemaError as e:
        click.echo(f"ERROR {e.path} -: {e.message}")
        ctx.exit(1)
    click.echo(f"wrote {out}")


@main.command()
@click.option("-o", "--output", "out", required=True, type=click.Path(dir_okay=False, path_type=Path))
@click.pass_context
def offering(ctx: click.Context, out: Path) -> None:
    """Write the offering description."""
    from .outputs import write_offering

    repo = _load_valid_repo(ctx)
    write_offering(repo, out)
    click.echo(f"wrote {out}")


@main.group()
def collect() -> None:
    """Collect evidence from a cloud account."""


@collect.command("aws")
@click.argument("profile", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--store", "store_spec", required=True, help="Evidence store: a directory or s3://bucket/prefix.")
@click.option("--role-name", default="bccm-readonly", show_default=True,
              help="Read-only role to assume in each in-scope account.")
@click.pass_context
def collect_aws_cmd(ctx: click.Context, profile: Path, store_spec: str, role_name: str) -> None:
    """Collect read-only AWS evidence for the in-scope accounts of PROFILE."""
    from .aws.collect import collect_aws
    from .evidence.store import open_store

    repo = _load_valid_repo(ctx)
    try:
        prof = load_profile(profile)
    except SchemaError as e:
        click.echo(f"ERROR {e.path} -: {e.message}")
        ctx.exit(1)
    if "aws" not in prof.clouds:
        click.echo("ERROR profile clouds does not include aws; nothing to collect")
        ctx.exit(1)
    if not prof.in_scope_accounts:
        click.echo("ERROR profile has no in_scope_accounts; nothing to collect")
        ctx.exit(1)
    try:
        meta = collect_aws(repo, prof, open_store(store_spec), role_name=role_name)
    except (KeyError, ValueError, FileExistsError) as e:
        click.echo(f"ERROR {e.args[0] if isinstance(e, KeyError) else e}")
        ctx.exit(1)
    click.echo(f"run {meta.run_id}: accounts={len(meta.accounts)} regions={','.join(meta.regions)}")


@main.group()
def evidence() -> None:
    """Manual evidence manifests and import."""


@evidence.command("template")
@click.argument("profile", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("-o", "--output", "out", required=True, type=click.Path(dir_okay=False, path_type=Path))
@click.pass_context
def evidence_template_cmd(ctx: click.Context, profile: Path, out: Path) -> None:
    """Write a manual-evidence manifest template for PROFILE."""
    from .evidence.manual import write_manifest_template

    repo, scoped = _scoped(ctx, profile)
    try:
        written = write_manifest_template(scoped, repo, out)
    except ValueError as e:
        click.echo(f"ERROR {e}")
        ctx.exit(1)
    click.echo("wrote " + " and ".join(str(p) for p in written))


@evidence.command("import")
@click.argument("profile", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.argument("manifest", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--store", "store_spec", required=True, help="Evidence store: a directory or s3://bucket/prefix.")
@click.option("--base-dir", type=click.Path(exists=True, file_okay=False, path_type=Path), default=None,
              help="Folder that manifest document paths are relative to (default: the manifest's folder).")
@click.pass_context
def evidence_import_cmd(ctx: click.Context, profile: Path, manifest: Path, store_spec: str,
                        base_dir: Path | None) -> None:
    """Import manual evidence listed in MANIFEST for PROFILE."""
    from .evidence.manual import import_manifest
    from .evidence.store import open_store

    _, scoped = _scoped(ctx, profile)
    try:
        meta = import_manifest(manifest, base_dir or manifest.parent, scoped, open_store(store_spec))
    except (ValueError, FileExistsError) as e:
        click.echo(f"ERROR {e}")
        ctx.exit(1)
    click.echo(f"run {meta.run_id}: manual evidence imported")


@main.group()
def release() -> None:
    """Build, sign and verify release packages."""


@release.command("build")
@click.option("-o", "--out", "out", required=True, type=click.Path(file_okay=False, path_type=Path))
@click.pass_context
def release_build(ctx: click.Context, out: Path) -> None:
    """Build the release archive, SHA256SUMS and RELEASE_NOTES.md in OUT."""
    from .release import build_release

    try:
        archive = build_release(ctx.obj["repo"], out)
    except ValueError as e:
        click.echo(f"ERROR {e}")
        ctx.exit(1)
    click.echo(f"wrote {archive}")


@release.command("keygen")
@click.option("--private", "private", required=True, type=click.Path(dir_okay=False, path_type=Path))
@click.option("--public", "public", required=True, type=click.Path(dir_okay=False, path_type=Path))
def release_keygen(private: Path, public: Path) -> None:
    """Generate an Ed25519 signing key pair (PEM)."""
    from .release import keygen

    try:
        keygen(private, public)
    except ValueError as e:
        click.echo(f"ERROR {e}")
        raise SystemExit(1)
    click.echo(f"wrote {private} (keep secret) and {public}")


@release.command("sign")
@click.argument("directory", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--key", required=True, type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.pass_context
def release_sign(ctx: click.Context, directory: Path, key: Path) -> None:
    """Sign SHA256SUMS in DIRECTORY."""
    from .release import sign_release

    try:
        click.echo(f"wrote {sign_release(directory, key)}")
    except (ValueError, OSError) as e:
        click.echo(f"ERROR {e}")
        ctx.exit(1)


@release.command("verify")
@click.argument("directory", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--pubkey", required=True, type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.pass_context
def release_verify(ctx: click.Context, directory: Path, pubkey: Path) -> None:
    """Verify the signature and hashes of the release in DIRECTORY."""
    from .release import verify_release

    try:
        verify_release(directory, pubkey)
    except (ValueError, OSError) as e:
        click.echo(f"ERROR {e}")
        ctx.exit(1)
    click.echo("release verified")
