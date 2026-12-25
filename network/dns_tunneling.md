---
kind: response
title: "DNS tunneling — high entropy subdomains"
subtitle: "Covert channel via oversized or encoded DNS queries"
category: network
authored: 2025-04-22
match_signals:
  - T1071.004
  - T1048.001
  - T1048.003
  - dns_data_exfiltration
  - dns_over_https_usage
  - dns.tunneling
  - tunneling
danger_policy:
  "action:high": approval
  "action:medium": approval
  "action:low": approval
review_cadence: 90d
scope: tenant
tags:
  - network
  - dns
  - tunneling
  - exfiltration
---
# DNS tunneling

## Triage

/query: DNS queries to this domain in 12h
  window: 12h
  from:   dns-logs
  where:  class_uid = 4003 AND query.hostname = "*{{entity.domain}}"
  show:   timestamp, src_endpoint.ip, src_endpoint.hostname, query.hostname, query.type
  note:   "Evaluate first-label length and entropy() in Search; check whether TXT/NULL queries come from a single host."

/enrichment: domain registration and passive DNS metadata
  services: whois, passivedns
  target: "{{entity.domain}}"

## Investigate

/pivot: identify process activity on the querying host
  window: 12h
  from:   edr-telemetry
  where:  class_uid = 1007 AND device.hostname = "{{entity.host}}"
  show:   timestamp, actor.user.name, process.parent_process.name, process.name, process.cmd_line

/decision: confirmed DNS tunneling or covert exfiltration?
  id: d1
  options:
    - yes · confirmed tunneling or covert DNS channel
    - no · benign CDN, AV lookup, or DNSBL service
  note_required_on: yes, no

## Contain

/action: sinkhole or block domain at DNS resolver
  kind:   network.block_domain
  target: "{{entity.domain}}"
  danger: medium
  reversible: true
  require_approval: true
  when:   d1 = yes
  note:   "Block or sinkhole {{entity.domain}} via protective DNS resolver or SWG policy."

/action: isolate querying host if single-host tunnel confirmed
  kind:   edr.isolate
  target: "{{entity.host}}"
  danger: high
  reversible: true
  require_approval: true
  when:   d1 = yes
  note:   "Isolate {{entity.host}} via EDR while collecting the tunneling binary and staging artifacts."

## Close

/action: open DNS tunneling incident ticket
  kind:   ticket.create
  target: "ir-queue"
  danger: low
  require_approval: true
  when:   d1 = yes
  note:   "Document estimated encoded label throughput to {{entity.domain}} and remediation on {{entity.host}}."
