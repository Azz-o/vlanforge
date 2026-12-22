from pathlib import Path
from typing import Annotated

import typer

from vlanforge import __version__

app = typer.Typer(
    name="vlanforge",
    help="Cisco IOS VLAN network planning, validation, and configuration toolkit.",
    no_args_is_help=True,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"vlanforge {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            callback=_version_callback,
            is_eager=True,
            help="Show version and exit.",
        ),
    ] = False,
) -> None:
    """Design, validate, and generate Cisco IOS campus network configurations."""


@app.command()
def init(
    path: Annotated[Path, typer.Argument(help="Destination YAML file path.")] = Path("campus.yaml"),
) -> None:
    """Create a starter campus YAML project file."""
    typer.echo(f"[stub] init -> {path}")


@app.command()
def validate(
    file: Annotated[Path, typer.Argument(help="Path to the project YAML file.")],
    strict: Annotated[
        bool,
        typer.Option("--strict", help="Treat validation warnings as errors."),
    ] = False,
) -> None:
    """Validate topology, hardware bounds, VLAN rules, and addressing."""
    typer.echo(f"[stub] validate -> {file} (strict={strict})")


@app.command()
def plan(
    file: Annotated[Path, typer.Argument(help="Path to the project YAML file.")],
    output_format: Annotated[
        str,
        typer.Option("--format", "-f", help="Output format: table or md."),
    ] = "table",
) -> None:
    """Compute and display the VLSM addressing and switch management plan."""
    typer.echo(f"[stub] plan -> {file} (format={output_format})")


@app.command()
def generate(
    file: Annotated[Path, typer.Argument(help="Path to the project YAML file.")],
    output_dir: Annotated[
        Path,
        typer.Option("--output", "-o", help="Directory for generated configs and reports."),
    ] = Path("output"),
    force: Annotated[
        bool,
        typer.Option("--force", help="Overwrite existing files in the output directory."),
    ] = False,
) -> None:
    """Validate, plan, and generate per-device Cisco IOS configuration files."""
    typer.echo(f"[stub] generate -> {file} (out={output_dir}, force={force})")

