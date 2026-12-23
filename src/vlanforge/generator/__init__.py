"""Cisco IOS configuration generator and starter project template."""

from vlanforge.generator.ios import (
    GeneratedArtifact,
    GenerationError,
    generate_configs,
    render_router_config,
    render_switch_config,
    write_generation_bundle,
)
from vlanforge.generator.starter import STARTER_PROJECT_YAML

__all__ = [
    "STARTER_PROJECT_YAML",
    "GeneratedArtifact",
    "GenerationError",
    "generate_configs",
    "render_router_config",
    "render_switch_config",
    "write_generation_bundle",
]

