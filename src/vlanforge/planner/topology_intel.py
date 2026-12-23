"""Graph-based switch ranking for STP root bridge and VTP server recommendations."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass

from vlanforge.models.schema import ProjectConfig


@dataclass(frozen=True)
class SwitchRecommendation:
    """Ranked switch candidate for core roles (STP root bridge, VTP server)."""

    switch_name: str
    rank: int
    hops_to_router: int | None
    trunk_count: int
    recommended_role: str | None
    reason: str


def rank_switches_for_core(project: ProjectConfig) -> tuple[SwitchRecommendation, ...]:
    """Rank switches by shortest hop distance to the router, then highest trunk count."""
    switches = [d.name for d in project.devices if d.type == "switch"]
    if not switches:
        return ()

    routers = [d.name for d in project.devices if d.type == "router"]
    adj: dict[str, set[str]] = {d.name: set() for d in project.devices}
    trunk_counts: dict[str, int] = dict.fromkeys(switches, 0)

    for link in project.links:
        ep_a, ep_b = link.endpoints
        if ep_a.device in adj and ep_b.device in adj and ep_a.device != ep_b.device:
            adj[ep_a.device].add(ep_b.device)
            adj[ep_b.device].add(ep_a.device)
            if ep_a.device in trunk_counts:
                trunk_counts[ep_a.device] += 1
            if ep_b.device in trunk_counts:
                trunk_counts[ep_b.device] += 1

    # Multi-source BFS from router(s) to measure distance to core uplink
    distances: dict[str, int] = {}
    queue: deque[str] = deque()
    for rtr in routers:
        distances[rtr] = 0
        queue.append(rtr)

    while queue:
        current = queue.popleft()
        for neighbor in sorted(adj.get(current, ())):
            if neighbor not in distances:
                distances[neighbor] = distances[current] + 1
                queue.append(neighbor)

    router_label = routers[0] if len(routers) == 1 else "router"

    scored = sorted(
        switches,
        key=lambda name: (
            distances.get(name, 999),
            -trunk_counts[name],
            name,
        ),
    )

    results: list[SwitchRecommendation] = []
    for idx, name in enumerate(scored, start=1):
        hops = distances.get(name)
        trunks = trunk_counts[name]
        trunk_word = "trunk" if trunks == 1 else "trunks"
        if hops is not None:
            hop_word = "hop" if hops == 1 else "hops"
            reason = f"{hops} {hop_word} from {router_label}, {trunks} {trunk_word}"
        else:
            reason = f"not linked to {router_label}, {trunks} {trunk_word}"

        role: str | None = None
        if idx == 1:
            role = "primary"
        elif idx == 2:
            role = "secondary"

        results.append(
            SwitchRecommendation(
                switch_name=name,
                rank=idx,
                hops_to_router=hops,
                trunk_count=trunks,
                recommended_role=role,
                reason=reason,
            )
        )

    return tuple(results)

