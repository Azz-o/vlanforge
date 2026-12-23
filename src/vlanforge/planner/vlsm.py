"""Deterministic VLSM subnet calculator with pinned CIDR support."""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Network
from typing import Literal

from vlanforge.planner.ir import SubnetAllocation


class PlanningError(Exception):
    """Raised when IP planning or IR resolution cannot complete cleanly."""

    def __init__(self, message: str, code: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class SubnetRequest:
    vlan_id: int
    vlan_name: str
    requested_hosts: int
    infra_ips: int
    pinned_subnet: IPv4Network | None = None

    @property
    def required_ips(self) -> int:
        return self.requested_hosts + self.infra_ips


def prefix_for_hosts(required_ips: int) -> int:
    """Return the tightest IPv4 prefix length fitting required_ips (minimum /30)."""
    if required_ips < 0:
        raise PlanningError(f"Required IP count cannot be negative: {required_ips}")
    host_bits = (max(2, required_ips) + 1).bit_length()
    if host_bits >= 32:
        raise PlanningError(
            f"Required IP count ({required_ips}) exceeds IPv4 address space.",
            code="VF-E012",
        )
    return 32 - host_bits


def _make_allocation(
    req: SubnetRequest,
    subnet: IPv4Network,
    gateway_position: Literal["first", "last"],
    pinned: bool,
) -> SubnetAllocation:
    first_usable = subnet.network_address + 1
    last_usable = subnet.broadcast_address - 1
    usable_count = subnet.num_addresses - 2
    gateway = first_usable if gateway_position == "first" else last_usable
    return SubnetAllocation(
        vlan_id=req.vlan_id,
        vlan_name=req.vlan_name,
        subnet=subnet,
        gateway=gateway,
        first_usable=first_usable,
        last_usable=last_usable,
        usable_count=usable_count,
        requested_hosts=req.requested_hosts,
        infra_ips=req.infra_ips,
        pinned=pinned,
    )


def _carve_block(free_blocks: list[IPv4Network], target: IPv4Network) -> bool:
    """Remove target CIDR from free_blocks using exact CIDR exclusion."""
    for idx, block in enumerate(free_blocks):
        if target.subnet_of(block):
            remainder = [] if target == block else list(block.address_exclude(target))
            free_blocks[idx : idx + 1] = remainder
            free_blocks.sort(key=lambda net: (int(net.network_address), net.prefixlen))
            return True
    return False


def allocate_subnets(
    base: IPv4Network,
    requests: list[SubnetRequest],
    gateway_position: Literal["first", "last"] = "first",
) -> list[SubnetAllocation]:
    """Reserve pinned subnets first, then allocate remaining VLANs largest-first."""
    free_blocks: list[IPv4Network] = [base]
    allocations: list[SubnetAllocation] = []
    reserved_pinned: list[tuple[int, IPv4Network]] = []

    pinned_reqs = [req for req in requests if req.pinned_subnet is not None]
    auto_reqs = [req for req in requests if req.pinned_subnet is None]

    for req in sorted(pinned_reqs, key=lambda r: r.vlan_id):
        pinned = req.pinned_subnet
        assert pinned is not None

        if pinned.prefixlen > 30:
            raise PlanningError(
                f"VLAN {req.vlan_id} ({req.vlan_name}) pinned subnet {pinned} "
                "must be /30 or larger.",
                code="VF-E011",
            )
        if not pinned.subnet_of(base):
            raise PlanningError(
                f"VLAN {req.vlan_id} ({req.vlan_name}) pinned subnet {pinned} "
                f"is outside base network {base}.",
                code="VF-E011",
            )
        for other_id, other_net in reserved_pinned:
            if pinned.overlaps(other_net):
                raise PlanningError(
                    f"VLAN {req.vlan_id} ({req.vlan_name}) pinned subnet {pinned} "
                    f"overlaps VLAN {other_id} subnet {other_net}.",
                    code="VF-E011",
                )
        usable = pinned.num_addresses - 2
        if usable < req.required_ips:
            raise PlanningError(
                f"VLAN {req.vlan_id} ({req.vlan_name}) pinned subnet {pinned} has {usable} usable "
                f"IPs, but {req.required_ips} are required "
                f"({req.requested_hosts} hosts + {req.infra_ips} infra).",
                code="VF-E011",
            )

        _carve_block(free_blocks, pinned)
        reserved_pinned.append((req.vlan_id, pinned))
        allocations.append(_make_allocation(req, pinned, gateway_position, pinned=True))

    auto_reqs.sort(key=lambda r: (-r.required_ips, r.vlan_id))
    for req in auto_reqs:
        target_prefix = prefix_for_hosts(req.required_ips)
        chosen: IPv4Network | None = None
        for block in free_blocks:
            if block.prefixlen <= target_prefix:
                chosen = (
                    block
                    if block.prefixlen == target_prefix
                    else next(block.subnets(new_prefix=target_prefix))
                )
                break

        if chosen is None:
            raise PlanningError(
                f"Base network {base} cannot fit VLAN {req.vlan_id} ({req.vlan_name}) "
                f"requiring /{target_prefix} ({req.required_ips} IPs).",
                code="VF-E012",
            )

        _carve_block(free_blocks, chosen)
        allocations.append(_make_allocation(req, chosen, gateway_position, pinned=False))

    allocations.sort(key=lambda a: a.vlan_id)
    return allocations

