# VLANForge

Cisco IOS campus VLAN planning, validation, Packet Tracer (`.pkt`) topology import, and automated troubleshooting toolkit—available as both a lightweight CLI and an interactive local Web Studio.

## Capabilities

- **Packet Tracer `.pkt` / `.xml` Importer:** Pure-Python Twofish-128-EAX + Qt zlib decoder reads physical routers, switches, PCs, cables, and live running configs directly from Packet Tracer files.
- **Interactive Network, VLAN & Port Designer:** Customize base CIDR, add/remove VLANs with estimated host budgets, remap switch ports via dropdowns, and auto-sync trunk allowed lists without hand-editing YAML.
- **Deterministic VLSM Planner & PC Guide:** Packs variable-length subnets largest-first, assigns switch management SVIs, and builds a non-colliding static IP cheat sheet for end hosts.
- **Smart Addressing Advisor (`ADV-001`–`ADV-005`):** Flags oversized pools, non-RFC 1918 space, home-router/VPN conflicts, tight growth headroom, and power-of-2 gateway cliffs with rationale, tradeoffs, and 1-click fixes.
- **Topology Intelligence & Hardening Wizard:** Ranks switches by hop distance to the router and trunk count to recommend STP Primary/Secondary Root Bridges and VTP Servers, plus session-only credential rendering (`enable secret`, console, VTY/SSH v2, MOTD banner) that never writes passwords to YAML.
- **Pre-Deployment Validator (`VF-E001`–`VF-E016`, `VF-W001`–`VF-W007`):** Catches hardware port bounds errors, port collisions, blackholed multi-hop VLANs, and subnet overlaps before generating a single config line.
- **Network Doctor (`DOC-001`–`DOC-012`):** Upload a broken `.pkt`, select the symptom (`full_audit`, `ping_failure`, `trunk_issue`, `mgmt_unreachable`), trace hops end-to-end, copy minimal per-device IOS fixes, or download an experimental patched `-fixed.pkt`.

## Installation

Requires **Python 3.12+**.

```bash
# CLI only (lightweight — no FastAPI/Uvicorn)
pip install -e .

# CLI + Local Web Studio
pip install -e ".[web]"

# Development & test suite
pip install -e ".[web,dev]"

