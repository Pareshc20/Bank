from pathlib import Path

import click

from .loader import SchemaError, load_repo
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
