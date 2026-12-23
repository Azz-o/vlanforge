"""Orchestrates pre-plan validation, IR resolution, and post-plan validation."""

from __future__ import annotations

from vlanforge.models.schema import ProjectConfig
from vlanforge.planner.addressing import build_plan
from vlanforge.planner.ir import ResolvedNetwork
from vlanforge.planner.vlsm import PlanningError
from vlanforge.validator.addressing import (
    validate_addressing_pre_plan,
    validate_resolved_network,
)
from vlanforge.validator.topology import validate_topology
from vlanforge.validator.types import ValidationFinding, ValidationReport
from vlanforge.validator.vlan import validate_vlans


def _sort_findings(findings: list[ValidationFinding]) -> tuple[ValidationFinding, ...]:
    severity_rank = {"ERROR": 0, "WARNING": 1}
    return tuple(
        sorted(findings, key=lambda f: (severity_rank[f.severity], f.code, f.target, f.message))
    )


def validate_project(project: ProjectConfig) -> tuple[ValidationReport, ResolvedNetwork | None]:
    """Run all pre-plan checks, resolve IR if valid, then run post-plan checks."""
    findings: list[ValidationFinding] = []
    findings.extend(validate_vlans(project))
    findings.extend(validate_topology(project))
    findings.extend(validate_addressing_pre_plan(project))

    has_pre_errors = any(f.severity == "ERROR" for f in findings)
    resolved: ResolvedNetwork | None = None

    if not has_pre_errors:
        try:
            resolved = build_plan(project)
        except PlanningError as exc:
            findings.append(
                ValidationFinding(
                    code=exc.code or "VF-E011",
                    severity="ERROR",
                    target="planner",
                    message=exc.message,
                )
            )
        else:
            findings.extend(validate_resolved_network(resolved))

    return ValidationReport(findings=_sort_findings(findings)), resolved

