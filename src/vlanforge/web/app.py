"""FastAPI application exposing VLANForge Designer, Advisor, Wizard, .pkt import, and Doctor."""

from __future__ import annotations

import io
import re
import zipfile
from ipaddress import IPv4Network
from pathlib import Path
from typing import Any, Literal, cast

import yaml
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, ValidationError

from vlanforge import __version__
from vlanforge.advisor import AdviceReport, advise_project
from vlanforge.doctor import DiagnosisReport, SymptomType, diagnose_topology, patch_pkt_bytes
from vlanforge.generator import STARTER_PROJECT_YAML, generate_configs
from vlanforge.importer import (
    PktDecodeError,
    PktParseError,
    decode_pkt_to_xml,
    import_pkt_bytes,
    parse_packet_tracer_xml,
)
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
from vlanforge.reporting import (
    render_doctor_markdown,
    render_plan_markdown,
    render_validation_markdown,
)
from vlanforge.validator import validate_project

STATIC_DIR = Path(__file__).resolve().parent / "static"
SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")
VALID_SYMPTOMS = {"full_audit", "ping_failure", "trunk_issue", "mgmt_unreachable"}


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


class DesignNetworkInput(BaseModel):
    base: str
    management_vlan: int
    native_vlan: int
    gateway_position: Literal["first", "last"] = "first"


class DesignVlanInput(BaseModel):
    id: int
    name: str
    hosts: int = 0
    routed: bool = True
    subnet: str | None = None


class DesignAccessPortInput(BaseModel):
    ports: str
    vlan: int
    description: str | None = None


class DesignDevicePortsInput(BaseModel):
    name: str
    access_ports: list[DesignAccessPortInput]


class UpdateDesignRequest(BaseModel):
    yaml: str
    network: DesignNetworkInput | None = None
    vlans: list[DesignVlanInput] | None = None
    device_ports: list[DesignDevicePortsInput] | None = None
    sync_trunks: bool = True
    clear_incompatible_pins: bool = False


def _format_pydantic_error(section: str, exc: ValidationError) -> str:
    details = []
    for err in exc.errors():
        loc = ".".join(str(part) for part in err["loc"])
        path = f"{section}.{loc}" if loc else section
        details.append(f"  - {path}: {err['msg']}")
    return "Input validation failed:\n" + "\n".join(details)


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


def _serialize_design(project: ProjectConfig) -> dict[str, Any]:
    return {
        "network": {
            "base": str(project.network.base),
            "management_vlan": project.network.management_vlan,
            "native_vlan": project.network.native_vlan,
            "gateway_position": project.network.gateway_position,
        },
        "vlans": [
            {
                "id": v.id,
                "name": v.name,
                "hosts": v.hosts,
                "routed": v.routed,
                "subnet": str(v.subnet) if v.subnet else "",
            }
            for v in project.vlans
        ],
        "switches": [
            {
                "name": d.name,
                "model": d.model,
                "access_ports": [
                    {
                        "ports": g.ports,
                        "vlan": g.vlan,
                        "description": g.description or "",
                    }
                    for g in d.access_ports
                ],
            }
            for d in project.devices
            if d.type == "switch"
        ],
    }


def _serialize_advice(report: AdviceReport | None) -> dict[str, Any] | None:
    if report is None:
        return None
    return {
        "count": report.count,
        "recommended_base_prefix": report.recommended_base_prefix,
        "total_required_ips": report.total_required_ips,
        "total_allocated_ips": report.total_allocated_ips,
        "base_capacity": report.base_capacity,
        "items": [
            {
                "code": item.code,
                "impact": item.impact,
                "target": item.target,
                "title": item.title,
                "why": item.why,
                "recommendation": item.recommendation,
                "tradeoff": item.tradeoff,
                "action": (
                    {
                        "label": item.action.label,
                        "kind": item.action.kind,
                        "params": item.action.params,
                    }
                    if item.action
                    else None
                ),
            }
            for item in report.items
        ],
    }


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


def _serialize_doctor(report: DiagnosisReport, filename: str) -> dict[str, Any]:
    return {
        "filename": filename,
        "symptom": report.symptom,
        "healthy": report.healthy,
        "critical_count": report.critical_count,
        "warning_count": report.warning_count,
        "devices_inspected": report.devices_inspected,
        "hosts_available": list(report.hosts_available),
        "source_host": report.source_host,
        "target_host": report.target_host,
        "trace": [
            {"device": hop.device, "detail": hop.detail, "status": hop.status}
            for hop in report.trace
        ],
        "findings": [
            {
                "code": f.code,
                "severity": f.severity,
                "device": f.device,
                "title": f.title,
                "explanation": f.explanation,
                "how_to_fix": f.how_to_fix,
                "has_cli_fix": bool(f.cli_fixes),
                "has_host_fix": f.host_fix is not None,
            }
            for f in report.findings
        ],
        "remediation_by_device": report.remediation_by_device,
        "host_fixes": [
            {
                "host": hf.host,
                "ip_address": hf.ip_address,
                "subnet_mask": hf.subnet_mask,
                "gateway": hf.gateway,
                "reason": hf.reason,
            }
            for hf in report.host_fixes
        ],
        "report_markdown": render_doctor_markdown(report, filename),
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

    @app.post("/api/doctor/diagnose")
    async def doctor_diagnose_endpoint(
        request: Request,
        filename: str = Query(default="lab.pkt"),
        symptom: str = Query(default="full_audit"),
        source: str | None = Query(default=None),
        target: str | None = Query(default=None),
    ) -> dict[str, Any]:
        """Run Network Doctor on an uploaded .pkt/.xml topology and return root causes + fixes."""
        if symptom not in VALID_SYMPTOMS:
            raise HTTPException(status_code=400, detail=f"Invalid symptom '{symptom}'.")

        raw_bytes = await request.body()
        if not raw_bytes:
            raise HTTPException(status_code=400, detail="Uploaded file is empty.")

        try:
            xml_text = decode_pkt_to_xml(raw_bytes)
            topology = parse_packet_tracer_xml(xml_text)
        except (PktDecodeError, PktParseError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        report = diagnose_topology(
            topology,
            symptom=cast(SymptomType, symptom),
            source_host=source or None,
            target_host=target or None,
        )
        return _serialize_doctor(report, filename)

    @app.post("/api/doctor/patch")
    async def doctor_patch_endpoint(
        request: Request,
        filename: str = Query(default="lab.pkt"),
        symptom: str = Query(default="full_audit"),
        source: str | None = Query(default=None),
        target: str | None = Query(default=None),
    ) -> Response:
        """Apply Network Doctor remediations to a .pkt/.xml file and return a patched .pkt."""
        if symptom not in VALID_SYMPTOMS:
            raise HTTPException(status_code=400, detail=f"Invalid symptom '{symptom}'.")

        raw_bytes = await request.body()
        if not raw_bytes:
            raise HTTPException(status_code=400, detail="Uploaded file is empty.")

        try:
            xml_text = decode_pkt_to_xml(raw_bytes)
            topology = parse_packet_tracer_xml(xml_text)
        except (PktDecodeError, PktParseError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        report = diagnose_topology(
            topology,
            symptom=cast(SymptomType, symptom),
            source_host=source or None,
            target_host=target or None,
        )
        patched = patch_pkt_bytes(xml_text, report)
        stem = _safe_slug(Path(filename).stem)
        headers = {"Content-Disposition": f'attachment; filename="{stem}-fixed.pkt"'}
        return Response(
            content=patched,
            media_type="application/octet-stream",
            headers=headers,
        )

    @app.post("/api/update-design")
    def update_design(payload: UpdateDesignRequest) -> dict[str, str]:
        """Apply interactive Network, VLAN, and Switch Port edits back into clean YAML."""
        try:
            raw = yaml.safe_load(payload.yaml)
        except yaml.YAMLError as exc:
            raise HTTPException(status_code=422, detail=f"Invalid YAML: {exc}") from exc

        if not isinstance(raw, dict):
            raise HTTPException(status_code=422, detail="Expected a YAML mapping at root.")

        if payload.network is not None:
            raw["network"] = {
                "base": payload.network.base.strip(),
                "management_vlan": payload.network.management_vlan,
                "native_vlan": payload.network.native_vlan,
                "gateway_position": payload.network.gateway_position,
            }

        if payload.vlans is not None:
            vlan_list: list[dict[str, Any]] = []
            for v in payload.vlans:
                entry: dict[str, Any] = {"id": v.id, "name": v.name.strip()}
                if v.routed:
                    entry["hosts"] = v.hosts
                else:
                    entry["routed"] = False
                if v.subnet and v.subnet.strip():
                    entry["subnet"] = v.subnet.strip()
                vlan_list.append(entry)
            raw["vlans"] = vlan_list

        if payload.clear_incompatible_pins:
            base_str = (raw.get("network") or {}).get("base")
            if isinstance(base_str, str):
                try:
                    new_base = IPv4Network(base_str, strict=True)
                except ValueError:
                    new_base = None
                if new_base is not None:
                    for v_entry in raw.get("vlans") or []:
                        sub_str = v_entry.get("subnet")
                        if not sub_str:
                            continue
                        try:
                            pinned_net = IPv4Network(str(sub_str), strict=True)
                            if not pinned_net.subnet_of(new_base):
                                v_entry.pop("subnet", None)
                        except ValueError:
                            v_entry.pop("subnet", None)

        if payload.device_ports is not None:
            updates_by_name = {d.name: d.access_ports for d in payload.device_ports}
            for dev in raw.get("devices") or []:
                dname = dev.get("name")
                if dname not in updates_by_name:
                    continue
                prior_ps = {
                    g.get("ports"): g.get("port_security")
                    for g in (dev.get("access_ports") or [])
                    if isinstance(g, dict) and g.get("port_security")
                }
                new_groups: list[dict[str, Any]] = []
                for g in updates_by_name[dname]:
                    ports_clean = g.ports.strip()
                    if not ports_clean:
                        continue
                    item: dict[str, Any] = {"ports": ports_clean, "vlan": g.vlan}
                    if g.description and g.description.strip():
                        item["description"] = g.description.strip()
                    if ports_clean in prior_ps:
                        item["port_security"] = prior_ps[ports_clean]
                    new_groups.append(item)
                if new_groups:
                    dev["access_ports"] = new_groups
                else:
                    dev.pop("access_ports", None)

        if payload.sync_trunks and isinstance(raw.get("links"), list):
            all_vlan_ids = sorted(
                {int(v["id"]) for v in (raw.get("vlans") or []) if "id" in v}
            )
            net_native = (raw.get("network") or {}).get("native_vlan")
            for link in raw["links"]:
                if isinstance(link, dict):
                    if all_vlan_ids:
                        link["allowed_vlans"] = all_vlan_ids
                    if net_native is not None:
                        link["native_vlan"] = int(net_native)

        return {"yaml": yaml.safe_dump(raw, sort_keys=False, indent=2)}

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
                "advice": None,
                "configs": {},
                "rankings": [],
                "wizard": None,
                "design": None,
            }

        report, resolved = validate_project(project)
        passed = report.passed(strict=payload.strict)
        configs = (
            generate_configs(resolved, secrets=secrets)
            if (passed and resolved is not None)
            else {}
        )
        advice = advise_project(project, resolved) if resolved is not None else None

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
            "advice": _serialize_advice(advice),
            "configs": configs,
            "rankings": _serialize_rankings(project),
            "wizard": {
                "stp": project.stp.model_dump(),
                "vtp": project.vtp.model_dump(),
                "hardening": project.hardening.model_dump(),
            },
            "design": _serialize_design(project),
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

