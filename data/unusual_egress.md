---
kind: response
title: "Unusual outbound data transfer"
subtitle: "Volume or destination deviates from baseline · possible exfiltration"
category: data
authored: 2025-07-25
match_signals:
  - T1041
  - T1048
  - T1048.003
  - T1567.002
  - large_outbound_data_transfer
  - large_upload_to_cloud_storage
  - base64_encoded_data_transfer
  - data_theft
  - egress.anomaly
danger_policy:
  "action:high": approval
  "action:medium": approval
  "action:low": approval
review_cadence: 90d
scope: tenant
tags:
  - data-exfil
  - exfiltration
  - egress
  - network
---
# Unusual outbound transfer

## Triage

/query: outbound bytes per destination in 24h
  window: 24h
  from:   network-flows
  where:  class_uid IN (4001, 4002) AND (device.hostname = "{{entity.host}}" OR src_endpoint.hostname = "{{entity.host}}")
  group:  dst_endpoint.hostname
  show:   dst_endpoint.hostname, dst_endpoint.ip, traffic.bytes_out

/enrichment: destination domain reputation
  services: passivedns, whois
  target: "{{entity.domain}}"

## Investigate

/pivot: processes active on source host during transfer window
  window: 24h
  from:   edr-telemetry
  where:  class_uid = 1007 AND device.hostname = "{{entity.host}}"
  show:   timestamp, actor.user.name, process.name, process.cmd_line

/decision: is the destination a known corporate tool (SaaS, backup)?
  id: d1
  options:
    - yes · approved corporate SaaS or backup destination
    - no · unauthorized external destination
    - unclear · awaiting asset owner confirmation
  note_required_on: yes, no

## Contain

/action: block destination domain at egress
  kind:   network.block_domain
  target: "{{entity.domain}}"
  danger: medium
  reversible: true
  require_approval: true
  when:   d1 = no
  note:   "Block outbound egress to {{entity.domain}} via SWG or DNS resolver policy."

/action: register containment tag for destination IP
  kind:   network.register_containment_tag
  target: "{{default event.dst_endpoint.ip entity.ip}}"
  danger: medium
  reversible: true
  require_approval: true
  when:   d1 = no
  note:   "Tag destination IP for perimeter firewall egress blocking."

/action: isolate source host if active exfiltration continues
  kind:   edr.isolate
  target: "{{entity.host}}"
  danger: high
  reversible: true
  require_approval: true
  when:   d1 = no
  note:   "Isolate {{entity.host}} if unauthorized outbound transfer continues after egress block."

## Close

/action: open data-exfiltration investigation ticket
  kind:   ticket.create
  target: "ir-queue"
  danger: low
  require_approval: true
  when:   d1 in [no, unclear]
  note:   "Track destination {{entity.domain}}, transferred volume, and host {{entity.host}} forensics."
