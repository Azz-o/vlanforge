"""Core validation finding and report models."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

Severity = Literal["ERROR", "WARNING"]


@dataclass(frozen=True)
class ValidationFinding:
    """A single error or warning emitted during network validation."""

    code: str
    severity: Severity
    target: str
    message: str
    hint: str | None = None


@dataclass(frozen=True)
class ValidationReport:
    """Aggregated results from pre-plan and post-plan validation."""

    findings: tuple[ValidationFinding, ...]

    @property
    def errors(self) -> tuple[ValidationFinding, ...]:
        return tuple(f for f in self.findings if f.severity == "ERROR")

    @property
    def warnings(self) -> tuple[ValidationFinding, ...]:
        return tuple(f for f in self.findings if f.severity == "WARNING")

    @property
    def error_count(self) -> int:
        return len(self.errors)

    @property
    def warning_count(self) -> int:
        return len(self.warnings)

    @property
    def is_valid(self) -> bool:
        return self.error_count == 0

    def passed(self, *, strict: bool = False) -> bool:
        if not self.is_valid:
            return False
        if strict and self.warning_count > 0:
            return False
        return True

