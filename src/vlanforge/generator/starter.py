"""Clean starter project template emitted by `vlanforge init`."""

from __future__ import annotations

STARTER_PROJECT_YAML = """\
project:
  name: campus-network
  platform: cisco-ios

network:
  base: 192.168.0.0/16
  management_vlan: 50
  native_vlan: 99
  gateway_position: first

security:
  shutdown_unused_ports: true
  parking_vlan: 999
  disable_dtp: true
  bpdu_guard: true
  port_security:
    enabled: true
    max_mac: 1
    mac_mode: sticky
    violation: shutdown

vlans:
  - id: 10
    name: STAFF
    hosts: 40

  - id: 20
    name: GUEST
    hosts: 40

  - id: 50
    name: ADMIN
    hosts: 6

  - id: 99
    name: NATIVE
    routed: false

devices:
  - name: R1
    type: router
    model: cisco-2911

  - name: SW1
    type: switch
    model: cisco-2960
    access_ports:
      - ports: FastEthernet0/1-12
        vlan: 10
        description: Staff Workstations
      - ports: FastEthernet0/13-20
        vlan: 20
        description: Guest Ports
      - ports: FastEthernet0/21-22
        vlan: 50
        description: Admin Ports
        port_security:
          max_mac: 2
          violation: restrict

  - name: SW2
    type: switch
    model: cisco-2960
    access_ports:
      - ports: FastEthernet0/1-10
        vlan: 20
        description: Guest Wing B

links:
  - type: trunk
    endpoints: [SW1:GigabitEthernet0/1, R1:GigabitEthernet0/0]
    native_vlan: 99
    allowed_vlans: [10, 20, 50, 99]

  - type: trunk
    endpoints: [SW1:GigabitEthernet0/2, SW2:GigabitEthernet0/1]
    native_vlan: 99
    allowed_vlans: [20, 50, 99]
"""

