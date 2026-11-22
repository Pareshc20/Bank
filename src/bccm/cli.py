from pathlib import Path

import click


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
