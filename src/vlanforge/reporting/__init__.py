"""Terminal and Markdown report renderers."""

from vlanforge.reporting.advisor_report import render_advice_markdown, render_advice_rich
from vlanforge.reporting.doctor_report import render_doctor_markdown, render_doctor_rich
from vlanforge.reporting.plan_report import render_plan_markdown, render_plan_rich
from vlanforge.reporting.validation_report import (
    render_validation_markdown,
    render_validation_rich,
)

__all__ = [
    "render_advice_markdown",
    "render_advice_rich",
    "render_doctor_markdown",
    "render_doctor_rich",
    "render_plan_markdown",
    "render_plan_rich",
    "render_validation_markdown",
    "render_validation_rich",
]

