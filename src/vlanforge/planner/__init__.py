"""VLSM planning and Resolved Network Intermediate Representation."""

from vlanforge.planner.addressing import build_plan
from vlanforge.planner.ir import (
    ResolvedAccessGroup,
    ResolvedNetwork,
    ResolvedPortSecurity,
    ResolvedRouter,
    ResolvedRouterUplink,
    ResolvedSubinterface,
    ResolvedSwitch,
    ResolvedSwitchManagement,
    ResolvedTrunkPort,
    ResolvedVlan,
    SubnetAllocation,
)
from vlanforge.planner.vlsm import PlanningError, SubnetRequest, allocate_subnets, prefix_for_hosts

__all__ = [
    "PlanningError",
    "ResolvedAccessGroup",
    "ResolvedNetwork",
    "ResolvedPortSecurity",
    "ResolvedRouter",
    "ResolvedRouterUplink",
    "ResolvedSubinterface",
    "ResolvedSwitch",
    "ResolvedSwitchManagement",
    "ResolvedTrunkPort",
    "ResolvedVlan",
    "SubnetAllocation",
    "SubnetRequest",
    "allocate_subnets",
    "build_plan",
    "prefix_for_hosts",
]

