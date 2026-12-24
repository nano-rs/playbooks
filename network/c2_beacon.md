---
kind: response
title: "C2 beacon — periodic outbound to suspicious host"
subtitle: "Low-volume, regular interval callouts matching beaconing signature"
category: network
authored: 2025-09-08
match_signals:
  - T1071
  - T1071.001
  - T1095
  - T1090.001
  - T1090.003
  - T1090.004
  - T1572
  - T1573.002
  - T1219
  - regular_beacon_interval_detection
  - cobalt_strike_indicators
  - rundll32_javascript_c2_beacon
  - reverse_shell_connection
  - proxy_blocked_high_risk_traffic
  - rare_process_network_connection
  - c2
  - beacon
danger_policy:
  "action:high": approval
  "action:medium": approval
  "action:low": approval
review_cadence: 90d
scope: tenant
tags:
  - network
  - c2
  - beacon
---
# C2 beacon

## Triage

/query: outbound connections from this host in 24h
  window: 24h
  from:   network-flows
  where:  class_uid = 4001 AND (device.hostname = "{{entity.host}}" OR src_endpoint.hostname = "{{entity.host}}")
  group:  dst_endpoint.ip
  show:   dst_endpoint.ip, dst_endpoint.port, traffic.bytes_out
  note:   "Inspect inter-arrival cadence in Search for tight jitter around a fixed beaconing period."

/enrichment: threat intelligence on destination IP
  services: virustotal, otx
  target: "{{default event.dst_endpoint.ip entity.ip}}"

## Investigate

/pivot: processes executing on source host during beacon window
  window: 4h
  from:   edr-telemetry
  where:  class_uid = 1007 AND device.hostname = "{{entity.host}}"
  show:   timestamp, actor.user.name, process.parent_process.name, process.name, process.cmd_line

/decision: confirmed malicious C2 beacon?
  id: d1
  options:
    - yes · confirmed C2 beacon or unauthorized implant
    - no · benign polling, monitoring, or vendor agent
  note_required_on: yes, no

## Contain

/action: register containment tag for C2 destination IP
  kind:   network.register_containment_tag
  target: "{{default event.dst_endpoint.ip entity.ip}}"
  danger: medium
  reversible: true
  require_approval: true
  when:   d1 = yes
  note:   "Block outbound egress to the confirmed C2 destination IP at perimeter firewall."

/action: isolate beaconing host from network
  kind:   edr.isolate
  target: "{{entity.host}}"
  danger: high
  reversible: true
  require_approval: true
  when:   d1 = yes
  note:   "Isolate {{entity.host}} via EDR to sever active command-and-control channel."

## Close

/action: open C2 incident ticket
  kind:   ticket.create
  target: "ir-queue"
  danger: low
  require_approval: true
  when:   d1 = yes
  note:   "Record C2 indicator {{default event.dst_endpoint.ip entity.ip}}, owning process, and containment status for {{entity.host}}."
