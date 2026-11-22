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
    for f in findings:
        click.echo(f"{f.level.upper()} {f.path} {f.subject_id}: {f.message}")
    if any(f.level == "error" for f in findings):
        ctx.exit(1)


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
