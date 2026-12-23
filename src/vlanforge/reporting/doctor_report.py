"""Rich terminal and Markdown renderers for Network Doctor DiagnosisReport."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from vlanforge.doctor.engine import DiagnosisReport


def render_doctor_rich(report: DiagnosisReport, filename: str, console: Console) -> None:
    """Print Network Doctor findings, hop trace, and minimal CLI fixes using Rich."""
    status = (
        "[bold green]HEALTHY[/bold green]"
        if report.healthy
        else "[bold red]ISSUES DETECTED[/bold red]"
    )
    console.print(
        f"[bold]{filename}[/bold]  |  Doctor ({report.symptom}): {status}  |  "
        f"Critical: [red]{report.critical_count}[/red]  |  "
        f"Warnings: [yellow]{report.warning_count}[/yellow]"
    )

    if report.trace:
        console.print()
        trace_table = Table(title="Packet Path Trace")
        trace_table.add_column("Hop / Device", style="cyan", no_wrap=True)
        trace_table.add_column("Status", no_wrap=True)
        trace_table.add_column("Detail")
        color_map = {"OK": "green", "FAIL": "bold red", "WARN": "yellow"}
        for hop in report.trace:
            c = color_map[hop.status]
            trace_table.add_row(hop.device, f"[{c}]{hop.status}[/{c}]", hop.detail)
        console.print(trace_table)

    if not report.findings:
        console.print("[green]No configuration faults detected for this check.[/green]")
        return

    console.print()
    table = Table(title="Diagnostic Findings")
    table.add_column("Code", style="cyan", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Device", no_wrap=True)
    table.add_column("Root Cause")
    table.add_column("How to Fix")

    for finding in report.findings:
        sev_style = "bold red" if finding.severity == "CRITICAL" else "yellow"
        table.add_row(
            finding.code,
            f"[{sev_style}]{finding.severity}[/{sev_style}]",
            finding.device,
            f"[bold]{finding.title}[/bold]\n{finding.explanation}",
            finding.how_to_fix,
        )
    console.print(table)

    if report.remediation_by_device:
        console.print()
        for device, script in report.remediation_by_device.items():
            console.print(Panel(script.rstrip("\n"), title=f"Minimal IOS Fix — {device}"))

    if report.host_fixes:
        console.print()
        hf_table = Table(title="Recommended PC / Host IP Fixes")
        hf_table.add_column("Host", style="cyan", no_wrap=True)
        hf_table.add_column("IP Address", style="green", no_wrap=True)
        hf_table.add_column("Subnet Mask", no_wrap=True)
        hf_table.add_column("Gateway", no_wrap=True)
        hf_table.add_column("Reason")
        for hf in report.host_fixes:
            hf_table.add_row(hf.host, hf.ip_address, hf.subnet_mask, hf.gateway, hf.reason)
        console.print(hf_table)


def render_doctor_markdown(report: DiagnosisReport, filename: str) -> str:
    """Render Network Doctor diagnosis as Markdown."""
    status = "HEALTHY" if report.healthy else "ISSUES DETECTED"
    lines = [
        f"# Network Doctor Report — {filename}",
        "",
        f"- **Symptom:** `{report.symptom}`",
        f"- **Status:** `{status}`",
        f"- **Critical Faults:** {report.critical_count}",
        f"- **Warnings:** {report.warning_count}",
        "",
    ]

    if not report.findings:
        lines.append("No configuration faults detected.")
        lines.append("")
        return "\n".join(lines)

    lines.append("## Findings")
    lines.append("")
    for f in report.findings:
        lines.extend(
            [
                f"### [{f.code}] {f.title} ({f.severity})",
                "",
                f"- **Device:** `{f.device}`",
                f"- **Cause:** {f.explanation}",
                f"- **Fix:** {f.how_to_fix}",
                "",
            ]
        )

    if report.remediation_by_device:
        lines.append("## Minimal IOS Remediation Scripts")
        lines.append("")
        for dev, script in report.remediation_by_device.items():
            lines.extend([f"### {dev}", "", "```ios", script.rstrip("\n"), "```", ""])

    return "\n".join(lines)

