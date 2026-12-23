"""YAML loading and human-readable schema error reporting."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import ValidationError

from vlanforge.models.schema import ProjectConfig


class ProjectLoadError(Exception):
    """Raised when a YAML project file cannot be read, parsed, or schema-validated."""


def load_project_from_string(raw_text: str, source: str = "<input>") -> ProjectConfig:
    """Parse and structurally validate a VLANForge project from a YAML string."""
    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ProjectLoadError(f"Invalid YAML syntax in '{source}': {exc}") from exc

    if not isinstance(data, dict):
        raise ProjectLoadError(f"Expected a YAML mapping at root of '{source}'.")

    try:
        return ProjectConfig.model_validate(data)
    except ValidationError as exc:
        details = []
        for err in exc.errors():
            loc = ".".join(str(part) for part in err["loc"])
            details.append(f"  - {loc}: {err['msg']}")
        formatted = "\n".join(details)
        raise ProjectLoadError(f"Schema validation failed for '{source}':\n{formatted}") from exc


def load_project(path: Path) -> ProjectConfig:
    """Load and structurally validate a VLANForge project YAML file."""
    if not path.exists():
        raise ProjectLoadError(f"Project file not found: {path}")
    if not path.is_file():
        raise ProjectLoadError(f"Path is not a file: {path}")

    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ProjectLoadError(f"Failed to read '{path}': {exc}") from exc

    return load_project_from_string(raw_text, source=str(path))

