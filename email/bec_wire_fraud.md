---
kind: response
title: "BEC — wire fraud / invoice redirect"
subtitle: "Executive impersonation or invoice tampering · notify finance · preserve evidence"
category: email
authored: 2025-09-28
match_signals:
  - T1566.002
  - T1566.003
  - T1114.001
  - T1114.003
  - T1656
  - email_collection_via_powershell
  - bec.wire
  - ceo_impersonation
danger_policy:
  "action:high": approval
  "action:medium": approval
  "action:low": approval
review_cadence: 90d
scope: tenant
tags:
  - email
  - bec
  - fraud
---
# BEC · wire fraud

## Triage

/review: preserve original message and headers (do not delete)
  hint: "Retain raw MIME headers, DKIM/SPF/DMARC results, and reply-to fields for legal and bank recall."

/enrichment: sender authentication details
  from:   mail-security
  message: "{{event.email.uid}}"
  sender:  "{{event.email.from}}"
  fields: spf, dkim, dmarc, reply_to, sender_ip

## Investigate

/query: previous communication history between these parties
  window: 90d
  from:   mail-metadata
  where:  class_uid = 4009 AND ((email.from = "{{event.email.from}}" AND email.to = "{{entity.email}}") OR (email.from = "{{entity.email}}" AND email.to = "{{event.email.from}}"))
  show:   timestamp, email.from, email.to, email.subject, email.uid

/pivot: check mailbox forwarding or inbox rules created by affected user
  window: 7d
  from:   cloud-audit
  where:  class_uid = 6003 AND actor.user.name = "{{entity.user}}" AND (api.operation CONTAINS "InboxRule" OR api.operation CONTAINS "Forward")
  show:   timestamp, actor.user.name, api.operation, resources.name, src_endpoint.ip

/decision: is this confirmed BEC or wire fraud?
  id: d1
  options:
    - yes · confirmed impersonation or invoice tampering
    - no · legitimate finance request verified out-of-band
  note_required_on: "yes, no"

## Contain

/action: page finance on-call to halt any in-flight wires
  kind:   page.create
  target: "finance-oncall"
  danger: low
  require_approval: true
  when:   d1 = yes
  note:   "Halt pending wires or ACH changes linked to sender {{event.email.from}}."

/action: block impersonating sender at mail gateway
  kind:   mail.block_sender
  target: "{{default event.email.from entity.domain}}"
  danger: medium
  reversible: true
  require_approval: true
  when:   d1 = yes
  note:   "Block sender or lookalike domain after preserving original message {{event.email.uid}}."

/action: open case with legal and fraud
  kind:   ticket.create
  target: "legal-fraud-queue"
  danger: low
  require_approval: true
  when:   d1 = yes
  note:   "Attach preserved headers for message {{event.email.uid}} and out-of-band verification log."

## Close

/decision: was money transferred?
  id: d2
  options:
    - yes · wire initiated, engage bank recall immediately
    - no · halted prior to transfer
    - unknown · awaiting finance confirmation
  note_required_on: "yes"
