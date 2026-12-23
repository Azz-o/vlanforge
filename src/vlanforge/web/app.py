"""FastAPI application exposing VLANForge validation, wizard overrides, .pkt import, and export."""

from __future__ import annotations

import io
import re
import zipfile
from pathlib import Path
from typing import Any

import yaml
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, ValidationError

from vlanforge import __version__
from vlanforge.generator import STARTER_PROJECT_YAML, generate_configs
from vlanforge.importer import PktDecodeError, PktParseError, import_pkt_bytes
from vlanforge.models import (
    DeviceHardeningConfig,
    ProjectConfig,
    ProjectLoadError,
    RuntimeSecrets,
    StpConfig,
    VtpConfig,
    load_project_from_string,
)
from vlanforge.planner import ResolvedNetwork, rank_switches_for_core
from vlanforge.reporting import render_plan_markdown, render_validation_markdown
from vlanforge.validator import validate_project

STATIC_DIR = Path(__file__).resolve().parent / "static"
SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")


class AnalyzeRequest(BaseModel):
    yaml: str
    strict: bool = False
    stp: dict[str, Any] | None = None
    vtp: dict[str, Any] | None = None
    hardening: dict[str, Any] | None = None
    secrets: dict[str, Any] | None = None


class SyncYamlRequest(BaseModel):
    yaml: str
    stp: dict[str, Any] | None = None
    vtp: dict[str, Any] | None = None
    hardening: dict[str, Any] | None = None


def _format_pydantic_error(section: str, exc: ValidationError) -> str:
    details = []
    for err in exc.errors():
        loc = ".".join(str(part) for part in err["loc"])
        path = f"{section}.{loc}" if loc else section
        details.append(f"  - {path}: {err['msg']}")
    return "Wizard input validation failed:\n" + "\n".join(details)


def _apply_wizard_overrides(
    project: ProjectConfig,
    *,
    stp_data: dict[str, Any] | None,
    vtp_data: dict[str, Any] | None,
    hardening_data: dict[str, Any] | None,
    secrets_data: dict[str, Any] | None,
) -> tuple[ProjectConfig, RuntimeSecrets]:
    updates: dict[str, Any] = {}
    if stp_data is not None:
        try:
            updates["stp"] = StpConfig.model_validate(stp_data)
        except ValidationError as exc:
            raise ProjectLoadError(_format_pydantic_error("stp", exc)) from exc
    if vtp_data is not None:
        try:
            updates["vtp"] = VtpConfig.model_validate(vtp_data)
        except ValidationError as exc:
            raise ProjectLoadError(_format_pydantic_error("vtp", exc)) from exc
    if hardening_data is not None:
        try:
            updates["hardening"] = DeviceHardeningConfig.model_validate(hardening_data)
        except ValidationError as exc:
            raise ProjectLoadError(_format_pydantic_error("hardening", exc)) from exc

    try:
        secrets = (
            RuntimeSecrets.model_validate(secrets_data)
            if secrets_data is not None
            else RuntimeSecrets()
        )
    except ValidationError as exc:
        raise ProjectLoadError(_format_pydantic_error("secrets", exc)) from exc

    updated_project = project.model_copy(update=updates) if updates else project
    return updated_project, secrets


def _serialize_rankings(project: ProjectConfig) -> list[dict[str, Any]]:
    return [
        {
            "switch_name": r.switch_name,
            "rank": r.rank,
            "hops_to_router": r.hops_to_router,
            "trunk_count": r.trunk_count,
            "recommended_role": r.recommended_role,
            "reason": r.reason,
        }
        for r in rank_switches_for_core(project)
    ]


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
                "stp_role": sw.stp.role if sw.stp else None,
                "vtp_mode": sw.vtp.mode if sw.vtp else None,
            }
        )

    host_guides = [
        {
            "switch_name": g.switch_name,
            "ports": g.ports,
            "vlan_id": g.vlan_id,
            "vlan_name": g.vlan_name,
            "description": g.description,
            "subnet": str(g.subnet),
            "netmask": g.netmask,
            "gateway": str(g.gateway),
            "sample_pc_ip": str(g.sample_pc_ip) if g.sample_pc_ip else None,
            "usable_host_range": g.usable_host_range,
        }
        for g in resolved.host_guides
    ]

    return {
        "project_name": resolved.project_name,
        "platform": resolved.platform,
        "base_network": str(resolved.base_network),
        "gateway_position": resolved.gateway_position,
        "management_vlan": resolved.management_vlan,
        "native_vlan": resolved.native_vlan,
        "vlans": vlans,
        "switches": switches,
        "host_guides": host_guides,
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

    @app.post("/api/import-pkt")
    async def import_pkt_endpoint(
        request: Request,
        filename: str = Query(default="imported.pkt"),
    ) -> dict[str, Any]:
        """Decode a dropped .pkt/.xml file and convert its topology into VLANForge YAML."""
        raw_bytes = await request.body()
        if not raw_bytes:
            raise HTTPException(status_code=400, detail="Uploaded file is empty.")

        try:
            yaml_text, summary, _ = import_pkt_bytes(raw_bytes, filename=filename)
        except (PktDecodeError, PktParseError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        return {
            "filename": f"{summary.project_name}.yaml",
            "yaml": yaml_text,
            "summary": {
                "project_name": summary.project_name,
                "routers": list(summary.routers),
                "switches": list(summary.switches),
                "hosts": list(summary.hosts),
                "trunk_count": summary.trunk_count,
                "access_group_count": summary.access_group_count,
                "notes": list(summary.notes),
            },
        }

    @app.post("/api/analyze")
    def analyze(payload: AnalyzeRequest) -> dict[str, Any]:
        try:
            base_project = load_project_from_string(payload.yaml, source="editor.yaml")
            project, secrets = _apply_wizard_overrides(
                base_project,
                stp_data=payload.stp,
                vtp_data=payload.vtp,
                hardening_data=payload.hardening,
                secrets_data=payload.secrets,
            )
        except ProjectLoadError as exc:
            return {
                "status": "schema_error",
                "project_name": None,
                "schema_error": str(exc),
                "validation": None,
                "plan": None,
                "configs": {},
                "rankings": [],
                "wizard": None,
            }

        report, resolved = validate_project(project)
        passed = report.passed(strict=payload.strict)
        configs = (
            generate_configs(resolved, secrets=secrets)
            if (passed and resolved is not None)
            else {}
        )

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
            "rankings": _serialize_rankings(project),
            "wizard": {
                "stp": project.stp.model_dump(),
                "vtp": project.vtp.model_dump(),
                "hardening": project.hardening.model_dump(),
            },
        }

    @app.post("/api/sync-yaml")
    def sync_yaml(payload: SyncYamlRequest) -> dict[str, str]:
        """Merge non-secret wizard settings (stp/vtp/hardening) cleanly into project YAML."""
        try:
            raw = yaml.safe_load(payload.yaml)
        except yaml.YAMLError as exc:
            raise HTTPException(status_code=422, detail=f"Invalid YAML: {exc}") from exc

        if not isinstance(raw, dict):
            raise HTTPException(status_code=422, detail="Expected a YAML mapping at root.")

        try:
            if payload.stp is not None:
                stp_cfg = StpConfig.model_validate(payload.stp)
                if stp_cfg.enabled:
                    raw["stp"] = stp_cfg.model_dump()
                else:
                    raw.pop("stp", None)
            if payload.vtp is not None:
                vtp_cfg = VtpConfig.model_validate(payload.vtp)
                if vtp_cfg.enabled:
                    raw["vtp"] = vtp_cfg.model_dump()
                else:
                    raw.pop("vtp", None)
            if payload.hardening is not None:
                hard_cfg = DeviceHardeningConfig.model_validate(payload.hardening)
                if hard_cfg.enabled:
                    raw["hardening"] = hard_cfg.model_dump(exclude_none=True)
                else:
                    raw.pop("hardening", None)
        except ValidationError as exc:
            raise HTTPException(
                status_code=422, detail=_format_pydantic_error("wizard", exc)
            ) from exc

        dumped = yaml.safe_dump(raw, sort_keys=False, indent=2)
        return {"yaml": dumped}

    @app.post("/api/export")
    def export_zip(payload: AnalyzeRequest) -> Response:
        try:
            base_project = load_project_from_string(payload.yaml, source="editor.yaml")
            project, secrets = _apply_wizard_overrides(
                base_project,
                stp_data=payload.stp,
                vtp_data=payload.vtp,
                hardening_data=payload.hardening,
                secrets_data=payload.secrets,
            )
        except ProjectLoadError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        report, resolved = validate_project(project)
        if not report.passed(strict=payload.strict) or resolved is None:
            raise HTTPException(
                status_code=422,
                detail="Cannot export bundle while validation errors remain.",
            )

        configs = generate_configs(resolved, secrets=secrets)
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

