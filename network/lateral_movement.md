---
kind: response
title: "Lateral movement — SMB / RDP / WinRM"
subtitle: "Authenticated movement between hosts beyond normal pattern"
category: network
authored: 2025-06-18
match_signals:
  - T1021
  - T1021.001
  - T1021.002
  - T1021.003
  - T1021.004
  - T1021.006
  - T1569.002
  - T1047
  - lateral_movement_multi_host_logon
  - workstation_to_dc_lateral_movement
  - rdp_lateral_movement_pattern
  - smb_admin_share_access
  - psexec_remote_execution
  - ssh_lateral_movement_chain
  - winrm_remote_execution
  - wmi_remote_execution
  - lateral_movement
  - lateral-movement
danger_policy:
  "action:high": approval
  "action:medium": approval
  "action:low": approval
review_cadence: 90d
scope: tenant
tags:
  - network
  - lateral_movement
  - lateral-movement
  - smb
  - rdp
---
# Lateral movement

## Triage

/query: every SMB, RDP, or WinRM session from this host in 8h
  window: 8h
  from:   edr-network
  where:  class_uid = 4001 AND (device.hostname = "{{entity.host}}" OR src_endpoint.hostname = "{{entity.host}}") AND dst_endpoint.port IN (445, 3389, 5985, 5986)
  show:   timestamp, src_endpoint.hostname, dst_endpoint.hostname, dst_endpoint.ip, dst_endpoint.port

## Investigate

/pivot: file activity on destination host or by moving actor in 2h
  window: 2h
  from:   edr-filesystem
  where:  class_uid = 1001 AND (device.hostname = "{{default event.dst_endpoint.hostname entity.host}}" OR actor.user.name = "{{entity.user}}")
  show:   timestamp, device.hostname, actor.user.name, file.path
  note:   "Expand device.hostname IN (...) in Search to cover every additional destination host observed in the network query."

/decision: is unauthorized lateral movement confirmed, and were tier-0 assets touched?
  id: d1
  options:
    - tier0 · unauthorized movement touching domain controllers or tier-0
    - confirmed · unauthorized lateral movement on standard hosts
    - benign · authorized admin or jump-host activity
  note_required_on: tier0, confirmed

## Contain

/action: isolate source host immediately
  kind:   edr.isolate
  target: "{{entity.host}}"
  danger: high
  reversible: true
  require_approval: true
  when:   d1 in [tier0, confirmed]
  note:   'Isolate source host {{entity.host}} first; manually isolate each additional touched destination host ({{join entities.host ", "}}) identified in the lateral movement query.'

/action: suspend compromised lateral-movement account
  kind:   iam.suspend_user
  target: "{{entity.user}}"
  danger: high
  reversible: true
  require_approval: true
  when:   d1 in [tier0, confirmed]
  note:   "Suspend {{entity.user}} to block further credential reuse across SMB, RDP, and WinRM."

/action: page IR lead on tier-0 exposure
  kind:   page.create
  target: "ir-oncall"
  danger: low
  require_approval: true
  when:   d1 = tier0
  note:   "Escalate immediately for domain controller or tier-0 lateral exposure from {{entity.host}}."

## Close

/action: open lateral-movement containment ticket
  kind:   ticket.create
  target: "ir-queue"
  danger: low
  require_approval: true
  when:   d1 in [tier0, confirmed]
  note:   'Track manual containment of additional lateral targets ({{join entities.host ", "}}) and credential rotation for {{entity.user}}.'
