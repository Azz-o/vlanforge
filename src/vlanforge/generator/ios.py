"""Cisco IOS configuration renderer and output bundle writer."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from jinja2 import Environment, PackageLoader, StrictUndefined

from vlanforge import __version__
from vlanforge.models.schema import RuntimeSecrets
from vlanforge.planner.ir import ResolvedNetwork, ResolvedRouter, ResolvedSwitch
from vlanforge.reporting import render_plan_markdown, render_validation_markdown
from vlanforge.validator.types import ValidationReport


class GenerationError(Exception):
    """Raised when configuration artifacts cannot be written safely."""


@dataclass(frozen=True)
class GeneratedArtifact:
    kind: str
    path: Path


def _build_env() -> Environment:
    return Environment(
        loader=PackageLoader("vlanforge.generator", "templates"),
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
        undefined=StrictUndefined,
    )


def render_router_config(
    router: ResolvedRouter,
    *,
    project_name: str,
    version: str = __version__,
    secrets: RuntimeSecrets | None = None,
) -> str:
    """Render a Cisco IOS Router-on-a-Stick configuration from a ResolvedRouter."""
    template = _build_env().get_template("router.cfg.j2")
    rendered = template.render(
        router=router,
        project_name=project_name,
        version=version,
        secrets=secrets or RuntimeSecrets(),
    )
    return rendered.rstrip("\n") + "\n"


def render_switch_config(
    switch: ResolvedSwitch,
    *,
    project_name: str,
    version: str = __version__,
    secrets: RuntimeSecrets | None = None,
) -> str:
    """Render a hardened Cisco IOS L2 switch configuration from a ResolvedSwitch."""
    template = _build_env().get_template("switch.cfg.j2")
    rendered = template.render(
        switch=switch,
        project_name=project_name,
        version=version,
        secrets=secrets or RuntimeSecrets(),
    )
    return rendered.rstrip("\n") + "\n"


def generate_configs(
    resolved: ResolvedNetwork,
    *,
    version: str = __version__,
    secrets: RuntimeSecrets | None = None,
) -> dict[str, str]:
    """Render per-device Cisco IOS configs keyed by device hostname."""
    eff_secrets = secrets or RuntimeSecrets()
    configs: dict[str, str] = {}
    for router in resolved.routers:
        configs[router.name] = render_router_config(
            router,
            project_name=resolved.project_name,
            version=version,
            secrets=eff_secrets,
        )
    for switch in resolved.switches:
        configs[switch.name] = render_switch_config(
            switch,
            project_name=resolved.project_name,
            version=version,
            secrets=eff_secrets,
        )
    return configs


def write_generation_bundle(
    resolved: ResolvedNetwork,
    report: ValidationReport,
    output_dir: Path,
    *,
    force: bool = False,
    strict: bool = False,
    version: str = __version__,
    secrets: RuntimeSecrets | None = None,
) -> list[GeneratedArtifact]:
    """Write device configs, addressing-plan.md, and validation-report.md to output_dir."""
    configs = generate_configs(resolved, version=version, secrets=secrets)
    configs_dir = output_dir / "configs"

    planned_files: list[tuple[str, Path, str]] = []
    for device_name, content in configs.items():
        planned_files.append(("config", configs_dir / f"{device_name}.cfg", content))
    planned_files.append(
        ("plan", output_dir / "addressing-plan.md", render_plan_markdown(resolved))
    )
    planned_files.append(
        (
            "validation",
            output_dir / "validation-report.md",
            render_validation_markdown(report, resolved.project_name, strict=strict),
        )
    )

    if not force:
        existing = [path for _, path, _ in planned_files if path.exists()]
        if existing:
            joined = ", ".join(str(p) for p in existing)
            raise GenerationError(
                f"Refusing to overwrite existing output files ({joined}). "
                "Re-run with --force to overwrite."
            )

    configs_dir.mkdir(parents=True, exist_ok=True)
    artifacts: list[GeneratedArtifact] = []
    for kind, path, content in planned_files:
        path.write_text(content, encoding="utf-8")
        artifacts.append(GeneratedArtifact(kind=kind, path=path))

    return artifacts

