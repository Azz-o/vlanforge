"""Rich terminal and Markdown renderers for ValidationReport."""

from __future__ import annotations

from rich.console import Console
from rich.table import Table

from vlanforge.validator.types import ValidationReport


def render_validation_rich(
    report: ValidationReport,
    project_name: str,
    console: Console,
    *,
    strict: bool = False,
) -> None:
    """Print validation summary and findings table using Rich."""
    passed = report.passed(strict=strict)
    status = "[bold green]PASSED[/bold green]" if passed else "[bold red]FAILED[/bold red]"
    strict_tag = " (strict)" if strict else ""
    console.print(
        f"[bold]{project_name}[/bold]  |  Validation: {status}{strict_tag}  |  "
        f"Errors: [red]{report.error_count}[/red]  |  "
        f"Warnings: [yellow]{report.warning_count}[/yellow]"
    )

    if not report.findings:
        console.print("[green]No issues detected.[/green]")
        return

    console.print()
    table = Table(title="Validation Findings")
    table.add_column("Code", style="cyan", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Target", no_wrap=True)
    table.add_column("Message")
    table.add_column("Hint")

    for finding in report.findings:
        sev_style = "bold red" if finding.severity == "ERROR" else "yellow"
        table.add_row(
            finding.code,
            f"[{sev_style}]{finding.severity}[/{sev_style}]",
            finding.target,
            finding.message,
            finding.hint or "—",
        )

    console.print(table)


def render_validation_markdown(
    report: ValidationReport,
    project_name: str,
    *,
    strict: bool = False,
) -> str:
    """Render validation findings as Markdown for output/validation-report.md."""
    status = "PASSED" if report.passed(strict=strict) else "FAILED"
    lines = [
        f"# Validation Report — {project_name}",
        "",
        f"- **Status:** `{status}`" + (" (strict)" if strict else ""),
        f"- **Errors:** {report.error_count}",
        f"- **Warnings:** {report.warning_count}",
        "",
    ]

    if not report.findings:
        lines.append("No errors or warnings detected.")
        lines.append("")
        return "\n".join(lines)

    lines.extend(
        [
            "## Findings",
            "",
            "| Code | Severity | Target | Message | Hint |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for finding in report.findings:
        hint = finding.hint or "—"
        lines.append(
            f"| `{finding.code}` | **{finding.severity}** | `{finding.target}` "
            f"| {finding.message} | {hint} |"
        )
    lines.append("")
    return "\n".join(lines)

