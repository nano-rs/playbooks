---
kind: response
title: "User-reported phish"
subtitle: "Scope the campaign · pull identical messages from other mailboxes · purge"
category: email
owner: "team · email-sec"
authored: 2025-10-10
match_signals:
  - T1566
  - T1566.001
  - T1566.002
  - T1204.001
  - T1027.006
  - T1553.005
  - phishing_email_to_execution_chain
  - suspicious_email_attachment_opened
  - html_smuggling_detection
  - phishing
  - email.user_report
danger_policy:
  "action:high": approval
  "action:medium": approval
  "action:low": approval
review_cadence: 90d
scope: tenant
tags:
  - email
  - phishing
  - phish
  - mailbox
---
# User-reported phish

## Triage

/enrichment: message headers and URL unfurl
  from:   mail-security
  message: "{{event.email.uid}}"
  fields: sender_ip, spf, dkim, dmarc, urls, attachments

/query: identical or near-identical messages in the last 24h
  window: 24h
  from:   mail-metadata
  where:  class_uid = 4009 AND (email.subject CONTAINS "{{event.email.subject}}" OR email.from = "{{event.email.from}}")
  group:  email.to
  show:   timestamp, email.from, email.to, email.subject, email.uid

## Investigate

/pivot: who clicked the phishing URL
  window: 24h
  from:   proxy-logs
  where:  class_uid = 4002 AND http_request.url.url_string = "{{entity.url}}"
  show:   actor.user.name, timestamp, src_endpoint.ip, src_endpoint.hostname

/decision: confirmed phish?
  id: d1
  options:
    - yes · confirmed malicious phish
    - no · legitimate email
    - marketing · unwanted bulk mail, not phish
  note_required_on: "yes"

## Contain

/action: purge phishing message from all mailboxes
  kind:   mail.purge
  target: "{{event.email.uid}}"
  danger: medium
  reversible: false
  require_approval: true
  when:   d1 = yes
  note:   "Purge message {{event.email.uid}} and matching campaign copies across affected recipient mailboxes."

/action: block sender domain at mail gateway
  kind:   mail.block_sender
  target: "{{default entity.domain event.email.from}}"
  danger: low
  reversible: true
  require_approval: true
  when:   d1 = yes
  note:   "Block sender {{event.email.from}} and domain {{entity.domain}} at perimeter mail security."

/action: revoke sessions for compromised clicker
  kind:   iam.revoke_sessions
  target: "{{entity.user}}"
  danger: medium
  reversible: false
  require_approval: true
  when:   d1 = yes
  note:   "Revoke active sessions for {{entity.user}} and any additional clickers found in proxy logs."

## Close

/action: follow up with affected clickers
  kind:   ticket.create
  target: "ir-queue"
  danger: low
  require_approval: true
  when:   d1 = yes
  note:   'Create follow-up tasks for clickers ({{join entities.user ", "}}) covering password reset and endpoint check.'
