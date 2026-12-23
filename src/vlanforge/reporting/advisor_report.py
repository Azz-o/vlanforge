"""Rich terminal and Markdown renderers for AdviceReport."""

from __future__ import annotations

from rich.console import Console
from rich.table import Table

from vlanforge.advisor.engine import AdviceReport


def render_advice_rich(report: AdviceReport, project_name: str, console: Console) -> None:
    """Print addressing advisor recommendations using Rich."""
    rec_pref = f"/{report.recommended_base_prefix}" if report.recommended_base_prefix else "—"
    console.print(
        f"[bold]{project_name}[/bold]  |  Advisor Recommendations: [cyan]{report.count}[/cyan]  |  "
        f"Required IPs: {report.total_required_ips}  |  "
        f"Suggested Base Size: [green]{rec_pref}[/green]"
    )

    if not report.items:
        console.print("[green]Addressing plan looks well-sized and RFC 1918 clean.[/green]")
        return

    console.print()
    table = Table(title="Addressing & Design Recommendations")
    table.add_column("Code", style="cyan", no_wrap=True)
    table.add_column("Impact", no_wrap=True)
    table.add_column("Target", no_wrap=True)
    table.add_column("Finding & Why")
    table.add_column("Recommendation")

    style_map = {"HIGH": "bold red", "MEDIUM": "yellow", "INFO": "blue"}
    for item in report.items:
        style = style_map[item.impact]
        why_block = f"[bold]{item.title}[/bold]\n{item.why}"
        rec_block = item.recommendation
        if item.tradeoff:
            rec_block += f"\n[dim]Tradeoff: {item.tradeoff}[/dim]"
        table.add_row(
            item.code,
            f"[{style}]{item.impact}[/{style}]",
            item.target,
            why_block,
            rec_block,
        )

    console.print(table)


def render_advice_markdown(report: AdviceReport, project_name: str) -> str:
    """Render addressing advisor recommendations as Markdown."""
    rec_pref = f"`/{report.recommended_base_prefix}`" if report.recommended_base_prefix else "—"
    lines = [
        f"# Addressing Advisor — {project_name}",
        "",
        f"- **Recommendations:** {report.count}",
        f"- **Total Required IPs:** {report.total_required_ips}",
        f"- **Recommended Base Prefix:** {rec_pref}",
        "",
    ]
    if not report.items:
        lines.append("Addressing plan is well-sized with no recommendations.")
        lines.append("")
        return "\n".join(lines)

    for item in report.items:
        lines.extend(
            [
                f"## [{item.code}] {item.title} ({item.impact})",
                "",
                f"- **Target:** `{item.target}`",
                f"- **Why:** {item.why}",
                f"- **Recommendation:** {item.recommendation}",
            ]
        )
        if item.tradeoff:
            lines.append(f"- **Tradeoff:** {item.tradeoff}")
        lines.append("")

    return "\n".join(lines)

