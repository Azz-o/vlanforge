"""VLSM planning, topology intelligence, and Resolved Network IR."""

from vlanforge.planner.addressing import build_plan
from vlanforge.planner.ir import (
    ResolvedAccessGroup,
    ResolvedHardening,
    ResolvedHostGuide,
    ResolvedNetwork,
    ResolvedPortSecurity,
    ResolvedRouter,
    ResolvedRouterUplink,
    ResolvedStp,
    ResolvedSubinterface,
    ResolvedSwitch,
    ResolvedSwitchManagement,
    ResolvedTrunkPort,
    ResolvedVlan,
    ResolvedVtp,
    SubnetAllocation,
)
from vlanforge.planner.topology_intel import SwitchRecommendation, rank_switches_for_core
from vlanforge.planner.vlsm import PlanningError, SubnetRequest, allocate_subnets, prefix_for_hosts

__all__ = [
    "PlanningError",
    "ResolvedAccessGroup",
    "ResolvedHardening",
    "ResolvedHostGuide",
    "ResolvedNetwork",
    "ResolvedPortSecurity",
    "ResolvedRouter",
    "ResolvedRouterUplink",
    "ResolvedStp",
    "ResolvedSubinterface",
    "ResolvedSwitch",
    "ResolvedSwitchManagement",
    "ResolvedTrunkPort",
    "ResolvedVlan",
    "ResolvedVtp",
    "SubnetAllocation",
    "SubnetRequest",
    "SwitchRecommendation",
    "allocate_subnets",
    "build_plan",
    "prefix_for_hosts",
    "rank_switches_for_core",
]

