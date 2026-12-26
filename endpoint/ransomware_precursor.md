---
kind: response
title: "Ransomware precursor — shadow copy deletion, bulk file rename"
subtitle: "Early-stage ransomware indicators · act fast"
category: endpoint
owner: "team · soc-leads"
authored: 2025-07-11
match_signals:
  - T1490
  - T1486
  - T1489
  - T1561
  - T1685
  - T1685.005
  - system_restore_disabled
  - ransomware_file_encryption_pattern
  - ransom_note_file_creation
  - critical_service_stopped
  - windows_defender_disabled
  - ransomware
danger_policy:
  "action:high": approval
  "action:medium": approval
  "action:low": approval
review_cadence: 90d
scope: tenant
tags:
  - endpoint
  - ransomware
  - ir
  - impact
---
# Ransomware precursor

**Treat as active IR until disproven.** Triage immediately, confirm precursor activity, isolate the host, and check lateral spread.

## Triage

/query: every process spawned on this host in the last hour
  window: 1h
  from:   edr-telemetry
  where:  class_uid = 1007 AND device.hostname = "{{entity.host}}"
  show:   timestamp, actor.user.name, process.parent_process.name, process.name, process.cmd_line

/decision: confirm active ransomware precursor (not authorized backup or maintenance)?
  id: d1
  options:
    - yes · confirmed precursor, isolate immediately
    - no · authorized backup or maintenance job
  note_required_on: "no"

## Contain

/action: isolate host immediately
  kind:   edr.isolate
  target: "{{entity.host}}"
  danger: high
  reversible: true
  require_approval: true
  when:   d1 = yes
  note:   "Approve immediately to halt shadow-copy deletion, encryption, and lateral spread on {{entity.host}}."

/action: page on-call IR lead
  kind:   page.create
  target: "ir-oncall"
  danger: low
  require_approval: true
  when:   d1 = yes
  note:   "Escalate confirmed ransomware precursor activity on {{entity.host}}."

## Investigate

/pivot: lateral SMB or RDP from this host in 4h
  window: 4h
  from:   edr-network
  where:  class_uid = 4001 AND (device.hostname = "{{entity.host}}" OR src_endpoint.hostname = "{{entity.host}}") AND dst_endpoint.port IN (445, 3389)
  show:   timestamp, src_endpoint.ip, dst_endpoint.ip, dst_endpoint.hostname, dst_endpoint.port

## Close

/action: open active IR incident ticket
  kind:   ticket.create
  target: "ir-queue"
  danger: low
  require_approval: true
  when:   d1 = yes
  note:   "Track lateral host checks, backup integrity verification, and containment lift criteria for {{entity.host}}."
