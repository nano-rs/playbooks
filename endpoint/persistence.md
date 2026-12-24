---
kind: response
title: "Persistence mechanism — scheduled task / service / startup"
subtitle: "Attacker footprint on the box — find it, document it, remove it"
category: endpoint
authored: 2025-06-04
match_signals:
  - T1547.001
  - T1053.002
  - T1053.003
  - T1053.005
  - T1543.002
  - T1543.003
  - T1546.003
  - T1546.012
  - T1037.001
  - T1098.004
  - T1574.001
  - T1176
  - T1505.003
  - registry_run_key_modification
  - suspicious_scheduled_task_creation
  - new_suspicious_windows_service
  - wmi_event_subscription_persistence
  - persistence
danger_policy:
  "action:high": approval
  "action:medium": approval
  "action:low": approval
review_cadence: 90d
scope: tenant
tags:
  - endpoint
  - persistence
---
# Persistence mechanism

## Triage

/query: new scheduled tasks, services, and run keys in 7d
  window: 7d
  from:   edr-telemetry
  where:  device.hostname = "{{entity.host}}" AND (class_uid IN (1006, 201004) OR (class_uid IN (201001, 201002) AND (reg_key.path = "*\\CurrentVersion\\Run*" OR reg_value.path = "*\\CurrentVersion\\Run*")))
  show:   timestamp, class_uid, actor.user.name, reg_key.path, reg_value.path, process.cmd_line
  note:   "1006 is Scheduled Job Activity, 201004 Windows Service Activity, 201001/201002 registry key/value changes."

## Investigate

/review: compare against known-good baseline and software deployment logs
  hint: "Confirm signer provenance and whether a matching change ticket or installer explains the entry."

/decision: is the persistence mechanism legitimate?
  id: d1
  options:
    - yes · approved software or admin change
    - no · unauthorized persistence
    - unclear · needs endpoint owner verification
  note_required_on: yes, no

## Contain

/action: isolate host if active intrusion suspected
  kind:   edr.isolate
  target: "{{entity.host}}"
  danger: high
  reversible: true
  require_approval: true
  when:   d1 = no
  note:   "Isolate {{entity.host}} before removing unauthorized persistence to prevent attacker re-entry."

/action: remove persistence artifact and document
  kind:   edr.remediate
  target: "{{default entity.file entity.process}}"
  danger: medium
  reversible: false
  require_approval: true
  when:   d1 = no
  note:   "Manual guidance: remove the unauthorized task, service, or run key on {{entity.host}} after forensic capture."

## Close

/action: open persistence cleanup ticket
  kind:   ticket.create
  target: "ir-queue"
  danger: low
  require_approval: true
  when:   d1 in [no, unclear]
  note:   "Record removed persistence artifacts on {{entity.host}} and verify no sibling footholds remain."
