"""FastAPI application exposing VLANForge validation, planning, and ZIP export."""

from __future__ import annotations

import io
import re
import zipfile
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel

from vlanforge import __version__
from vlanforge.generator import STARTER_PROJECT_YAML, generate_configs
from vlanforge.models import ProjectLoadError, load_project_from_string
from vlanforge.planner import ResolvedNetwork
from vlanforge.reporting import render_plan_markdown, render_validation_markdown
from vlanforge.validator import validate_project

STATIC_DIR = Path(__file__).resolve().parent / "static"
SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")


class AnalyzeRequest(BaseModel):
    yaml: str
    strict: bool = False


def _serialize_plan(resolved: ResolvedNetwork) -> dict[str, Any]:
    vlans = []
    for vlan in resolved.vlans:
        roles: list[str] = []
        if vlan.is_management:
            roles.append("MGMT")
        if vlan.is_native:
            roles.append("NATIVE")
        if vlan.is_parking:
            roles.append("PARKING")
        if not vlan.routed:
            roles.append("L2-only")
        role_label = ", ".join(roles) if roles else "Data"

        alloc = vlan.allocation
        vlans.append(
            {
                "id": vlan.id,
                "name": vlan.name,
                "role": role_label,
                "routed": vlan.routed,
                "subnet": str(alloc.subnet) if alloc else None,
                "netmask": alloc.netmask if alloc else None,
                "gateway": str(alloc.gateway) if alloc else None,
                "usable_range": alloc.host_range_str if alloc else None,
                "required_ips": alloc.required_ips if alloc else None,
                "usable_count": alloc.usable_count if alloc else None,
                "utilization_pct": round(alloc.utilization_pct, 1) if alloc else None,
                "source": ("Pinned" if alloc.pinned else "Auto") if alloc else None,
            }
        )

    switches = []
    for sw in resolved.switches:
        if sw.management is None:
            continue
        mgmt = sw.management
        switches.append(
            {
                "name": sw.name,
                "model": sw.model,
                "vlan_id": mgmt.vlan_id,
                "ip_address": str(mgmt.ip_address),
                "netmask": mgmt.netmask,
                "default_gateway": str(mgmt.default_gateway),
                "source": "Pinned" if mgmt.pinned else "Auto",
            }
        )

    return {
        "project_name": resolved.project_name,
        "platform": resolved.platform,
        "base_network": str(resolved.base_network),
        "gateway_position": resolved.gateway_position,
        "management_vlan": resolved.management_vlan,
        "native_vlan": resolved.native_vlan,
        "vlans": vlans,
        "switches": switches,
    }


def _safe_slug(name: str) -> str:
    cleaned = SAFE_FILENAME_RE.sub("-", name.strip()).strip("-")
    return cleaned or "vlanforge-project"


def create_app(
    initial_yaml: str | None = None,
    initial_filename: str = "campus.yaml",
) -> FastAPI:
    """Create a configured VLANForge Web Studio FastAPI instance."""
    app = FastAPI(title="VLANForge Web Studio", version=__version__)
    starter_yaml = initial_yaml if initial_yaml is not None else STARTER_PROJECT_YAML

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
        return HTMLResponse(content=html)

    @app.get("/api/starter")
    def get_starter() -> dict[str, str]:
        return {
            "version": __version__,
            "filename": initial_filename,
            "yaml": starter_yaml,
        }

    @app.post("/api/analyze")
    def analyze(payload: AnalyzeRequest) -> dict[str, Any]:
        try:
            project = load_project_from_string(payload.yaml, source="editor.yaml")
        except ProjectLoadError as exc:
            return {
                "status": "schema_error",
                "project_name": None,
                "schema_error": str(exc),
                "validation": None,
                "plan": None,
                "configs": {},
            }

        report, resolved = validate_project(project)
        passed = report.passed(strict=payload.strict)
        configs = generate_configs(resolved) if (passed and resolved is not None) else {}

        return {
            "status": "passed" if passed else "failed",
            "project_name": project.project.name,
            "schema_error": None,
            "validation": {
                "passed": passed,
                "strict": payload.strict,
                "error_count": report.error_count,
                "warning_count": report.warning_count,
                "findings": [
                    {
                        "code": f.code,
                        "severity": f.severity,
                        "target": f.target,
                        "message": f.message,
                        "hint": f.hint,
                    }
                    for f in report.findings
                ],
            },
            "plan": _serialize_plan(resolved) if resolved is not None else None,
            "configs": configs,
        }

    @app.post("/api/export")
    def export_zip(payload: AnalyzeRequest) -> Response:
        try:
            project = load_project_from_string(payload.yaml, source="editor.yaml")
        except ProjectLoadError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        report, resolved = validate_project(project)
        if not report.passed(strict=payload.strict) or resolved is None:
            raise HTTPException(
                status_code=422,
                detail="Cannot export bundle while validation errors remain.",
            )

        configs = generate_configs(resolved)
        slug = _safe_slug(resolved.project_name)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for device_name, content in configs.items():
                zf.writestr(f"configs/{device_name}.cfg", content)
            zf.writestr("addressing-plan.md", render_plan_markdown(resolved))
            zf.writestr(
                "validation-report.md",
                render_validation_markdown(report, resolved.project_name, strict=payload.strict),
            )
            zf.writestr(f"{slug}.yaml", payload.yaml.rstrip("\n") + "\n")

        headers = {"Content-Disposition": f'attachment; filename="{slug}-vlanforge.zip"'}
        return Response(content=buf.getvalue(), media_type="application/zip", headers=headers)

    return app

