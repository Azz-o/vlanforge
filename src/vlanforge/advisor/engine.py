"""Opinionated network addressing and VLSM design advisor (never blocks generation)."""

from __future__ import annotations

import math
from dataclasses import dataclass
from ipaddress import IPv4Network
from typing import Any, Literal

from vlanforge.models.schema import ProjectConfig
from vlanforge.planner.ir import ResolvedNetwork, SubnetAllocation
from vlanforge.planner.vlsm import prefix_for_hosts

ImpactLevel = Literal["HIGH", "MEDIUM", "INFO"]

RFC1918_NETWORKS: tuple[IPv4Network, ...] = (
    IPv4Network("10.0.0.0/8"),
    IPv4Network("172.16.0.0/12"),
    IPv4Network("192.168.0.0/16"),
)

HOME_ROUTER_CONFLICTS: tuple[IPv4Network, ...] = (
    IPv4Network("192.168.0.0/24"),
    IPv4Network("192.168.1.0/24"),
)

GROWTH_FACTOR = 1.25


@dataclass(frozen=True)
class AdviceAction:
    """Optional one-click remediation payload understood by the Web Studio."""

    label: str
    kind: Literal["set_base", "set_vlan_hosts"]
    params: dict[str, Any]


@dataclass(frozen=True)
class AdviceItem:
    """A single actionable design recommendation with rationale and tradeoff."""

    code: str
    impact: ImpactLevel
    target: str
    title: str
    why: str
    recommendation: str
    tradeoff: str | None = None
    action: AdviceAction | None = None


@dataclass(frozen=True)
class AdviceReport:
    """Aggregated addressing recommendations for a resolved network."""

    items: tuple[AdviceItem, ...]
    recommended_base_prefix: int | None
    total_required_ips: int
    total_allocated_ips: int
    base_capacity: int

    @property
    def count(self) -> int:
        return len(self.items)


def _min_supernet_prefix(allocations: tuple[SubnetAllocation, ...]) -> int | None:
    """Compute tightest VLSM supernet prefix fitting all routed VLANs with 25% headroom."""
    if not allocations:
        return None
    total_block_size = 0
    for alloc in allocations:
        grown_ips = max(alloc.required_ips, math.ceil(alloc.required_ips * GROWTH_FACTOR))
        pref = prefix_for_hosts(grown_ips)
        total_block_size += 1 << (32 - pref)

    bits = (max(4, total_block_size) - 1).bit_length()
    return max(8, min(28, 32 - bits))


def _is_rfc1918(net: IPv4Network) -> bool:
    return any(net.subnet_of(priv) for priv in RFC1918_NETWORKS)


def _pick_rfc1918_base(prefix: int) -> str:
    if prefix <= 16:
        return str(IPv4Network((int(IPv4Network("10.0.0.0/8").network_address), prefix), False))
    return str(IPv4Network((int(IPv4Network("10.10.0.0/16").network_address), prefix), False))


def _check_base_pool(
    project: ProjectConfig,
    resolved: ResolvedNetwork,
    rec_prefix: int | None,
) -> list[AdviceItem]:
    items: list[AdviceItem] = []
    base = project.network.base
    allocs = resolved.allocations

    # ADV-002: Non-RFC 1918 private addressing
    if not _is_rfc1918(base):
        target_pref = rec_prefix if rec_prefix is not None else min(base.prefixlen, 24)
        suggested = _pick_rfc1918_base(target_pref)
        items.append(
            AdviceItem(
                code="ADV-002",
                impact="HIGH",
                target="network.base",
                title=f"Base network {base} is outside RFC 1918 private space",
                why=(
                    "Using public or non-RFC1918 IP space inside a campus LAN can shadow real "
                    "internet routes behind NAT and cause asymmetric routing failures."
                ),
                recommendation=(
                    f"Move the campus block into RFC 1918 space such as {suggested} "
                    "(10.0.0.0/8, 172.16.0.0/12, or 192.168.0.0/16)."
                ),
                tradeoff="Keep public space only if this block is genuinely assigned to you.",
                action=AdviceAction(
                    label=f"Switch base to {suggested}",
                    kind="set_base",
                    params={"base": suggested, "clear_incompatible_pins": True},
                ),
            )
        )

    # ADV-001: Oversized base pool (>= 4x larger / 2+ prefix bits wider than needed)
    if rec_prefix is not None and (rec_prefix - base.prefixlen) >= 2:
        total_req = sum(a.required_ips for a in allocs)
        base_usable = max(1, base.num_addresses - 2)
        usage_pct = (total_req / base_usable) * 100.0
        tight_net = IPv4Network((int(base.network_address), rec_prefix), strict=False)
        pinned_outside = [
            a.vlan_id
            for a in allocs
            if a.pinned and not a.subnet.subnet_of(tight_net)
        ]

        pin_note = ""
        btn_label = f"Right-size base to {tight_net}"
        if pinned_outside:
            vlist = ", ".join(str(v) for v in pinned_outside)
            pin_note = f" Applying this will unpin VLAN {vlist} so auto-VLSM packs it inside."
            btn_label = f"Right-size to {tight_net} (unpin VLAN {vlist})"

        items.append(
            AdviceItem(
                code="ADV-001",
                impact="MEDIUM",
                target="network.base",
                title=(
                    f"Base pool {base} is significantly oversized "
                    f"({total_req} IPs needed vs {base_usable:,} available)"
                ),
                why=(
                    f"Your routed VLANs need {total_req} IPs total ({usage_pct:.2f}% of {base}). "
                    "Over-allocating wastes private supernet space and produces overly broad "
                    "summary routes."
                ),
                recommendation=(
                    f"Right-size the campus base to {tight_net} — it fits all current VLANs "
                    f"with ~25% growth headroom.{pin_note}"
                ),
                tradeoff=(
                    "Keep /16 only if you intentionally prefer human-readable octet-per-VLAN "
                    "numbering (e.g. 192.168.10.0/24 for VLAN 10) over tight VLSM packing."
                ),
                action=AdviceAction(
                    label=btn_label,
                    kind="set_base",
                    params={
                        "base": str(tight_net),
                        "clear_incompatible_pins": bool(pinned_outside),
                    },
                ),
            )
        )

    # ADV-004: Home-router / remote-access VPN subnet overlap
    conflicting = [
        net
        for net in HOME_ROUTER_CONFLICTS
        if any(a.subnet.overlaps(net) for a in allocs)
    ]
    if conflicting:
        overlap_str = ", ".join(str(c) for c in conflicting)
        pref = rec_prefix if rec_prefix is not None else min(base.prefixlen, 24)
        alt_base = _pick_rfc1918_base(pref)
        items.append(
            AdviceItem(
                code="ADV-004",
                impact="INFO",
                target="network.base",
                title=f"Allocated subnets overlap common home-router space ({overlap_str})",
                why=(
                    "Consumer routers default to 192.168.0.0/24 and 192.168.1.0/24. When users "
                    "connect over remote-access VPN, identical local and campus subnets break "
                    "routing."
                ),
                recommendation=(
                    f"Use a less common RFC 1918 block such as {alt_base} for VPN-safe campuses."
                ),
                tradeoff="Fine to ignore in isolated classroom or Packet Tracer labs.",
                action=AdviceAction(
                    label=f"Move to VPN-safe {alt_base}",
                    kind="set_base",
                    params={"base": alt_base, "clear_incompatible_pins": True},
                ),
            )
        )

    return items


def _check_vlan_allocations(
    project: ProjectConfig,
    resolved: ResolvedNetwork,
) -> list[AdviceItem]:
    items: list[AdviceItem] = []
    base = project.network.base

    for alloc in resolved.allocations:
        target = f"vlan:{alloc.vlan_id}"
        spare = alloc.usable_count - alloc.required_ips

        # ADV-005: Power-of-2 cliff caused by gateway / switch SVI spillover
        if not alloc.pinned and alloc.requested_hosts > 0:
            hosts_only_pref = prefix_for_hosts(alloc.requested_hosts)
            if hosts_only_pref > alloc.subnet.prefixlen:
                tighter_usable = (1 << (32 - hosts_only_pref)) - 2
                max_hosts_tighter = tighter_usable - alloc.infra_ips
                if max_hosts_tighter >= 1:
                    idle = alloc.usable_count - alloc.required_ips
                    items.append(
                        AdviceItem(
                            code="ADV-005",
                            impact="MEDIUM",
                            target=target,
                            title=(
                                f"VLAN {alloc.vlan_id} ({alloc.vlan_name}) crossed a subnet "
                                f"boundary due to infrastructure IPs"
                            ),
                            why=(
                                f"Requesting {alloc.requested_hosts} hosts plus "
                                f"{alloc.infra_ips} gateway/SVI IP(s) ({alloc.required_ips} "
                                f"total) exceeds /{hosts_only_pref} ({tighter_usable} usable), "
                                f"doubling the subnet to /{alloc.subnet.prefixlen} with "
                                f"{idle} idle IPs."
                            ),
                            recommendation=(
                                f"Cap VLAN {alloc.vlan_id} at {max_hosts_tighter} hosts to stay "
                                f"in /{hosts_only_pref}, or keep /{alloc.subnet.prefixlen} "
                                "intentionally for growth."
                            ),
                            tradeoff="Capping saves 50% of the block but leaves zero spare IPs.",
                            action=AdviceAction(
                                label=(
                                    f"Cap VLAN {alloc.vlan_id} at {max_hosts_tighter} "
                                    f"hosts (/{hosts_only_pref})"
                                ),
                                kind="set_vlan_hosts",
                                params={
                                    "vlan_id": alloc.vlan_id,
                                    "hosts": max_hosts_tighter,
                                    "clear_pin": False,
                                },
                            ),
                        )
                    )
                    continue

        # ADV-005 (pinned oversized): Pinned subnet < 25% utilized and >= /27
        if alloc.pinned and alloc.usable_count >= 30 and alloc.utilization_pct < 25.0:
            ideal_pref = prefix_for_hosts(
                max(alloc.required_ips, math.ceil(alloc.required_ips * GROWTH_FACTOR))
            )
            if ideal_pref > alloc.subnet.prefixlen:
                items.append(
                    AdviceItem(
                        code="ADV-005",
                        impact="INFO",
                        target=target,
                        title=(
                            f"Pinned VLAN {alloc.vlan_id} ({alloc.subnet}) is only "
                            f"{alloc.utilization_pct:.1f}% utilized"
                        ),
                        why=(
                            f"VLAN {alloc.vlan_id} needs {alloc.required_ips} IPs, while pinned "
                            f"{alloc.subnet} locks {alloc.usable_count} usable addresses."
                        ),
                        recommendation=(
                            f"Unpin VLAN {alloc.vlan_id} or tighten it to /{ideal_pref} to "
                            "reclaim address space."
                        ),
                        tradeoff="Keep a larger pinned block if future expansion is planned.",
                        action=AdviceAction(
                            label=f"Unpin VLAN {alloc.vlan_id} (auto /{ideal_pref})",
                            kind="set_vlan_hosts",
                            params={
                                "vlan_id": alloc.vlan_id,
                                "hosts": alloc.requested_hosts,
                                "clear_pin": True,
                            },
                        ),
                    )
                )

        # ADV-003: Tight growth headroom (> 75% utilized or < 4 spare IPs)
        if alloc.utilization_pct > 75.0 or spare < 4:
            next_pref = alloc.subnet.prefixlen - 1
            if next_pref >= base.prefixlen:
                bumped_hosts = max(
                    alloc.usable_count - alloc.infra_ips + 1,
                    math.ceil(alloc.requested_hosts * GROWTH_FACTOR),
                )
                next_usable = (1 << (32 - next_pref)) - 2
                items.append(
                    AdviceItem(
                        code="ADV-003",
                        impact="MEDIUM",
                        target=target,
                        title=(
                            f"VLAN {alloc.vlan_id} ({alloc.vlan_name}) has tight headroom "
                            f"({alloc.utilization_pct:.1f}% full, {spare} spare)"
                        ),
                        why=(
                            f"{alloc.required_ips} of {alloc.usable_count} usable IPs on "
                            f"{alloc.subnet} are already spoken for. Adding just {spare + 1} "
                            "device(s) will force re-IPing the subnet."
                        ),
                        recommendation=(
                            f"Plan for ~{bumped_hosts} hosts to step up to /{next_pref} "
                            f"({next_usable} usable IPs) with room for growth."
                        ),
                        tradeoff=(
                            "Acceptable to keep tight if this is a fixed-size lab or exam VLSM "
                            "problem."
                        ),
                        action=AdviceAction(
                            label=f"Expand VLAN {alloc.vlan_id} to /{next_pref}",
                            kind="set_vlan_hosts",
                            params={
                                "vlan_id": alloc.vlan_id,
                                "hosts": bumped_hosts,
                                "clear_pin": alloc.pinned,
                            },
                        ),
                    )
                )

    return items


def advise_project(project: ProjectConfig, resolved: ResolvedNetwork) -> AdviceReport:
    """Analyze a resolved network design and return prioritized addressing advice."""
    rec_prefix = _min_supernet_prefix(resolved.allocations)
    items: list[AdviceItem] = []
    items.extend(_check_base_pool(project, resolved, rec_prefix))
    items.extend(_check_vlan_allocations(project, resolved))

    impact_rank = {"HIGH": 0, "MEDIUM": 1, "INFO": 2}
    ordered = tuple(sorted(items, key=lambda x: (impact_rank[x.impact], x.code, x.target)))

    return AdviceReport(
        items=ordered,
        recommended_base_prefix=rec_prefix,
        total_required_ips=sum(a.required_ips for a in resolved.allocations),
        total_allocated_ips=sum(a.usable_count for a in resolved.allocations),
        base_capacity=max(0, project.network.base.num_addresses - 2),
    )

