"""Rich terminal table and Markdown renderers for ResolvedNetwork addressing plans."""

from __future__ import annotations

from rich.console import Console
from rich.table import Table

from vlanforge.planner.ir import ResolvedNetwork, ResolvedVlan


def _vlan_role_label(vlan: ResolvedVlan) -> str:
    tags: list[str] = []
    if vlan.is_management:
        tags.append("MGMT")
    if vlan.is_native:
        tags.append("NATIVE")
    if vlan.is_parking:
        tags.append("PARKING")
    if not vlan.routed:
        tags.append("L2-only")
    return ", ".join(tags) if tags else "Data"


def render_plan_rich(plan: ResolvedNetwork, console: Console) -> None:
    """Print the VLSM addressing plan, switch management, and PC guide using Rich."""
    console.print(
        f"[bold]{plan.project_name}[/bold] ({plan.platform})  |  "
        f"Base: [cyan]{plan.base_network}[/cyan]  |  "
        f"Gateway: {plan.gateway_position}  |  "
        f"Mgmt VLAN: {plan.management_vlan}  |  Native VLAN: {plan.native_vlan}"
    )
    console.print()

    vlan_table = Table(title="VLSM Addressing Plan")
    vlan_table.add_column("VLAN", justify="right", style="cyan", no_wrap=True)
    vlan_table.add_column("Name", no_wrap=True)
    vlan_table.add_column("Role")
    vlan_table.add_column("Subnet", style="green", no_wrap=True)
    vlan_table.add_column("Mask", no_wrap=True)
    vlan_table.add_column("Gateway", no_wrap=True)
    vlan_table.add_column("Usable Range", overflow="fold")
    vlan_table.add_column("Req / Cap", justify="right", no_wrap=True)
    vlan_table.add_column("Util", justify="right", no_wrap=True)
    vlan_table.add_column("Source", no_wrap=True)

    for vlan in plan.vlans:
        role = _vlan_role_label(vlan)
        alloc = vlan.allocation
        if alloc is None:
            vlan_table.add_row(str(vlan.id), vlan.name, role, "—", "—", "—", "—", "—", "—", "—")
            continue
        util_str = f"{alloc.utilization_pct:.1f}%"
        if alloc.utilization_pct > 80.0:
            util_str = f"[yellow]{util_str}[/yellow]"
        vlan_table.add_row(
            str(vlan.id),
            vlan.name,
            role,
            str(alloc.subnet),
            alloc.netmask,
            str(alloc.gateway),
            alloc.host_range_str,
            f"{alloc.required_ips} / {alloc.usable_count}",
            util_str,
            "Pinned" if alloc.pinned else "Auto",
        )

    console.print(vlan_table)

    if plan.switches:
        console.print()
        sw_table = Table(title="Switch Management Addressing")
        sw_table.add_column("Switch", style="cyan", no_wrap=True)
        sw_table.add_column("Model", no_wrap=True)
        sw_table.add_column("Mgmt VLAN", justify="right", no_wrap=True)
        sw_table.add_column("IP Address", style="green", no_wrap=True)
        sw_table.add_column("Mask", no_wrap=True)
        sw_table.add_column("Default Gateway", no_wrap=True)
        sw_table.add_column("Source", no_wrap=True)

        for sw in plan.switches:
            if sw.management is None:
                continue
            mgmt = sw.management
            sw_table.add_row(
                sw.name,
                sw.model,
                str(mgmt.vlan_id),
                str(mgmt.ip_address),
                mgmt.netmask,
                str(mgmt.default_gateway),
                "Pinned" if mgmt.pinned else "Auto",
            )

        console.print(sw_table)

    if plan.host_guides:
        console.print()
        pc_table = Table(title="PC / End-Host Addressing Guide")
        pc_table.add_column("Switch", style="cyan", no_wrap=True)
        pc_table.add_column("Ports", no_wrap=True)
        pc_table.add_column("VLAN", justify="right", no_wrap=True)
        pc_table.add_column("Sample PC IP", style="green", no_wrap=True)
        pc_table.add_column("Mask", no_wrap=True)
        pc_table.add_column("Gateway", no_wrap=True)
        pc_table.add_column("Available PC Range", overflow="fold")

        for guide in plan.host_guides:
            pc_table.add_row(
                guide.switch_name,
                guide.ports,
                f"{guide.vlan_id} ({guide.vlan_name})",
                str(guide.sample_pc_ip) if guide.sample_pc_ip else "—",
                guide.netmask,
                str(guide.gateway),
                guide.usable_host_range,
            )

        console.print(pc_table)


def render_plan_markdown(plan: ResolvedNetwork) -> str:
    """Render the addressing plan, switch management, and PC guide as Markdown."""
    lines = [
        f"# Addressing Plan — {plan.project_name}",
        "",
        f"- **Platform:** `{plan.platform}`",
        f"- **Base Network:** `{plan.base_network}`",
        f"- **Gateway Position:** `{plan.gateway_position}`",
        f"- **Management VLAN:** `{plan.management_vlan}`",
        f"- **Native VLAN:** `{plan.native_vlan}`",
        "",
        "## VLAN Subnets",
        "",
        (
            "| VLAN | Name | Role | Subnet | Mask | Gateway "
            "| Usable Range | Req / Cap | Util | Source |"
        ),
        "| ---: | :--- | :--- | :--- | :--- | :--- | :--- | ---: | ---: | :--- |",
    ]

    for vlan in plan.vlans:
        role = _vlan_role_label(vlan)
        alloc = vlan.allocation
        if alloc is None:
            lines.append(f"| {vlan.id} | {vlan.name} | {role} | — | — | — | — | — | — | — |")
            continue
        source = "Pinned" if alloc.pinned else "Auto"
        lines.append(
            f"| {vlan.id} | {vlan.name} | {role} | `{alloc.subnet}` | `{alloc.netmask}` "
            f"| `{alloc.gateway}` | `{alloc.host_range_str}` "
            f"| {alloc.required_ips} / {alloc.usable_count} "
            f"| {alloc.utilization_pct:.1f}% | {source} |"
        )

    if plan.switches:
        lines.extend(
            [
                "",
                "## Switch Management",
                "",
                "| Switch | Model | Mgmt VLAN | IP Address | Mask | Default Gateway | Source |",
                "| :--- | :--- | ---: | :--- | :--- | :--- | :--- |",
            ]
        )
        for sw in plan.switches:
            if sw.management is None:
                continue
            mgmt = sw.management
            source = "Pinned" if mgmt.pinned else "Auto"
            lines.append(
                f"| {sw.name} | `{sw.model}` | {mgmt.vlan_id} | `{mgmt.ip_address}` "
                f"| `{mgmt.netmask}` | `{mgmt.default_gateway}` | {source} |"
            )

    if plan.host_guides:
        lines.extend(
            [
                "",
                "## PC / End-Host Addressing Guide",
                "",
                (
                    "| Switch | Ports | VLAN | Description | Sample PC IP "
                    "| Mask | Gateway | Available PC Range |"
                ),
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for guide in plan.host_guides:
            sample = f"`{guide.sample_pc_ip}`" if guide.sample_pc_ip else "—"
            desc = guide.description or "—"
            lines.append(
                f"| {guide.switch_name} | `{guide.ports}` | {guide.vlan_id} ({guide.vlan_name}) "
                f"| {desc} | {sample} | `{guide.netmask}` "
                f"| `{guide.gateway}` | `{guide.usable_host_range}` |"
            )

    lines.append("")
    return "\n".join(lines)

