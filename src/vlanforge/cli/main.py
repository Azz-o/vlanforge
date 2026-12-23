from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from vlanforge import __version__
from vlanforge.advisor import advise_project
from vlanforge.generator import (
    STARTER_PROJECT_YAML,
    GenerationError,
    write_generation_bundle,
)
from vlanforge.importer import PktDecodeError, PktParseError, import_pkt_bytes
from vlanforge.models import ProjectLoadError, load_project
from vlanforge.planner import PlanningError, build_plan
from vlanforge.reporting import (
    render_advice_markdown,
    render_advice_rich,
    render_plan_markdown,
    render_plan_rich,
    render_validation_rich,
)
from vlanforge.validator import validate_project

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
    force: Annotated[
        bool,
        typer.Option("--force", help="Overwrite an existing project file."),
    ] = False,
) -> None:
    """Create a starter campus YAML project file."""
    if path.exists() and not force:
        typer.echo(f"File already exists: {path}. Pass --force to overwrite.", err=True)
        raise typer.Exit(code=2)

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(STARTER_PROJECT_YAML, encoding="utf-8")
    Console().print(f"[green]Created starter project:[/green] {path}")


@app.command("import")
def import_pkt(
    file: Annotated[Path, typer.Argument(help="Path to a Packet Tracer .pkt or .xml file.")],
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Destination YAML file path."),
    ] = None,
    force: Annotated[
        bool,
        typer.Option("--force", help="Overwrite an existing YAML file."),
    ] = False,
) -> None:
    """Import a Cisco Packet Tracer topology (.pkt / .xml) into VLANForge YAML."""
    if not file.is_file():
        typer.echo(f"File not found: {file}", err=True)
        raise typer.Exit(code=2)

    dest = output if output is not None else file.with_suffix(".yaml")
    if dest.exists() and not force:
        typer.echo(f"Destination exists: {dest}. Pass --force to overwrite.", err=True)
        raise typer.Exit(code=2)

    try:
        yaml_text, summary, _ = import_pkt_bytes(file.read_bytes(), filename=file.name)
    except (PktDecodeError, PktParseError, OSError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc

    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(yaml_text, encoding="utf-8")

    console = Console()
    console.print(f"[green]Imported topology ->[/green] {dest}")
    console.print(
        f"Routers: {len(summary.routers)} ({', '.join(summary.routers) or 'none'})  |  "
        f"Switches: {len(summary.switches)} ({', '.join(summary.switches) or 'none'})  |  "
        f"Hosts: {len(summary.hosts)}  |  Trunks: {summary.trunk_count}"
    )
    for note in summary.notes:
        console.print(f"[yellow]Note:[/yellow] {note}")


@app.command()
def validate(
    file: Annotated[Path, typer.Argument(help="Path to the project YAML file.")],
    strict: Annotated[
        bool,
        typer.Option("--strict", help="Treat validation warnings as errors."),
    ] = False,
) -> None:
    """Validate topology, hardware bounds, VLAN rules, and addressing."""
    try:
        project = load_project(file)
    except ProjectLoadError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc

    report, _ = validate_project(project)
    render_validation_rich(report, project.project.name, Console(), strict=strict)

    if not report.passed(strict=strict):
        raise typer.Exit(code=1)


@app.command()
def advise(
    file: Annotated[Path, typer.Argument(help="Path to the project YAML file.")],
    output_format: Annotated[
        str,
        typer.Option("--format", "-f", help="Output format: table or md."),
    ] = "table",
) -> None:
    """Analyze addressing choices and recommend better subnet sizes or RFC 1918 pools."""
    fmt = output_format.lower()
    if fmt not in {"table", "md"}:
        typer.echo(f"Invalid format '{output_format}'. Expected 'table' or 'md'.", err=True)
        raise typer.Exit(code=2)

    try:
        project = load_project(file)
    except ProjectLoadError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc

    try:
        resolved = build_plan(project)
    except PlanningError as exc:
        prefix = f"[{exc.code}] " if exc.code else ""
        typer.echo(f"{prefix}{exc.message}", err=True)
        raise typer.Exit(code=1) from exc

    advice = advise_project(project, resolved)
    if fmt == "md":
        typer.echo(render_advice_markdown(advice, project.project.name), nl=False)
    else:
        render_advice_rich(advice, project.project.name, Console())


@app.command()
def plan(
    file: Annotated[Path, typer.Argument(help="Path to the project YAML file.")],
    output_format: Annotated[
        str,
        typer.Option("--format", "-f", help="Output format: table or md."),
    ] = "table",
) -> None:
    """Compute and display the VLSM addressing and switch management plan."""
    fmt = output_format.lower()
    if fmt not in {"table", "md"}:
        typer.echo(f"Invalid format '{output_format}'. Expected 'table' or 'md'.", err=True)
        raise typer.Exit(code=2)

    try:
        project = load_project(file)
    except ProjectLoadError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc

    try:
        resolved = build_plan(project)
    except PlanningError as exc:
        prefix = f"[{exc.code}] " if exc.code else ""
        typer.echo(f"{prefix}{exc.message}", err=True)
        raise typer.Exit(code=1) from exc

    if fmt == "md":
        typer.echo(render_plan_markdown(resolved), nl=False)
    else:
        render_plan_rich(resolved, Console())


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
    strict: Annotated[
        bool,
        typer.Option("--strict", help="Treat validation warnings as errors."),
    ] = False,
) -> None:
    """Validate, plan, and generate per-device Cisco IOS configuration files."""
    try:
        project = load_project(file)
    except ProjectLoadError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc

    console = Console()
    report, resolved = validate_project(project)
    render_validation_rich(report, project.project.name, console, strict=strict)

    if not report.passed(strict=strict) or resolved is None:
        typer.echo("Generation aborted due to validation failures.", err=True)
        raise typer.Exit(code=1)

    try:
        artifacts = write_generation_bundle(
            resolved,
            report,
            output_dir,
            force=force,
            strict=strict,
        )
    except GenerationError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc

    console.print()
    table = Table(title="Generated Artifacts")
    table.add_column("Type", style="cyan", no_wrap=True)
    table.add_column("Path", style="green")
    for artifact in artifacts:
        table.add_row(artifact.kind, str(artifact.path))
    console.print(table)


@app.command()
def web(
    file: Annotated[
        Path | None,
        typer.Argument(help="Optional YAML project file to preload in the editor."),
    ] = None,
    host: Annotated[
        str,
        typer.Option("--host", help="Bind host address."),
    ] = "127.0.0.1",
    port: Annotated[
        int,
        typer.Option("--port", "-p", help="Bind port number."),
    ] = 8000,
) -> None:
    """Launch the local VLANForge Web Studio in your browser."""
    try:
        import uvicorn

        from vlanforge.web import create_app
    except ImportError as exc:
        typer.echo(
            'Web UI dependencies are not installed. Run: pip install -e ".[web]"',
            err=True,
        )
        raise typer.Exit(code=2) from exc

    initial_yaml: str | None = None
    initial_filename = "campus.yaml"
    if file is not None:
        if not file.is_file():
            typer.echo(f"Project file not found: {file}", err=True)
            raise typer.Exit(code=2)
        initial_yaml = file.read_text(encoding="utf-8")
        initial_filename = file.name

    console = Console()
    console.print(f"[bold green]VLANForge Web Studio[/bold green] -> http://{host}:{port}")
    web_app = create_app(initial_yaml=initial_yaml, initial_filename=initial_filename)
    uvicorn.run(web_app, host=host, port=port, log_level="warning")

