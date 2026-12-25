---
kind: response
title: "DLP hit — sensitive content in motion"
subtitle: "Classified or regulated data detected in outbound channel"
category: data
authored: 2025-05-30
match_signals:
  - T1048
  - T1048.002
  - T1052.001
  - T1074.001
  - T1560.001
  - T1567
  - T1567.002
  - T1005
  - data_staging_and_exfiltration
  - suspicious_data_archiving
  - data_exfiltration_via_email
  - usb_mass_storage_data_copy
  - dlp
  - exfiltration
danger_policy:
  "action:high": approval
  "action:medium": approval
  "action:low": approval
review_cadence: 90d
scope: tenant
tags:
  - data-exfil
  - exfiltration
  - dlp
  - compliance
---
# DLP hit

## Triage

/review: inspect the matched content and data classification
  hint: "Confirm whether regulated PII, source code, or financial data left an approved boundary."

/enrichment: user context
  system: workday
  user:   "{{entity.user}}"
  fields: team, role, manager

## Investigate

/query: recent file, web upload, and email activity for this user in 24h
  window: 24h
  from:   events
  where:  class_uid IN (1001, 4002, 4009) AND (actor.user.name = "{{entity.user}}" OR email.from = "{{entity.email}}")
  show:   timestamp, class_uid, file.path, http_request.url.url_string, email.to

/decision: is this a legitimate business process?
  id: d1
  options:
    - yes · routine transfer with change ticket or approval
    - no · policy violation or unauthorized exfiltration
    - unclear · escalate to manager for confirmation
  note_required_on: yes, no

## Contain

/action: quarantine the flagged message or upload
  kind:   dlp.quarantine
  target: "{{event.id}}"
  danger: medium
  reversible: true
  require_approval: true
  when:   d1 = no
  note:   "Manual guidance: quarantine event {{event.id}} in DLP or email gateway and preserve the original payload."

/action: suspend user account if intentional data theft is confirmed
  kind:   iam.suspend_user
  target: "{{entity.user}}"
  danger: high
  reversible: true
  require_approval: true
  when:   d1 = no
  note:   "Approve only when malicious exfiltration or compromised account activity is confirmed."

## Close

/action: open compliance and incident follow-up ticket
  kind:   ticket.create
  target: "dlp-compliance-queue"
  danger: low
  require_approval: true
  when:   d1 in [no, unclear]
  note:   "Record matched classification, recipient, manager review, and event reference {{event.id}}."
