---
kind: response
title: "IAM privilege escalation"
subtitle: "Actor gained higher privileges than expected — via role assumption, policy attach, or user creation"
category: cloud
authored: 2025-09-15
match_signals:
  - T1098
  - T1098.003
  - T1078.004
  - T1526
  - T1580
  - cloud_api_excessive_enumeration
  - cloudtrail_access_denied_burst
  - cloudtrail_destructive_ops_suspicious_source
  - iam.policy_attach
danger_policy:
  "action:high": approval
  "action:medium": approval
  "action:low": approval
review_cadence: 90d
scope: tenant
tags:
  - cloud
  - iam
  - privilege_escalation
---
# IAM privilege escalation

## Triage

/query: IAM policy changes by this actor in 24h
  window: 24h
  from:   cloudtrail
  where:  class_uid = 6003 AND (actor.user.name = "{{entity.user}}" OR actor.user.uid = "{{entity.user}}") AND api.operation IN ("AttachUserPolicy", "AttachRolePolicy", "PutUserPolicy", "PutRolePolicy", "CreatePolicy")
  show:   timestamp, actor.user.name, api.operation, resources.uid, resources.name, src_endpoint.ip

## Investigate

/pivot: recent API calls referencing the attached policy or target resource
  window: 24h
  from:   cloudtrail
  where:  class_uid = 6003 AND (resources.uid = "{{event.resources.uid}}" OR resources.name = "{{event.resources.name}}")
  show:   timestamp, actor.user.name, api.operation, resources.uid, status_id

/decision: was this privilege change authorized?
  id: d1
  options:
    - yes · change ticket verified
    - no · unauthorized privilege escalation
    - needs_review · awaiting owner confirmation
  note_required_on: no, needs_review

## Contain

/action: suspend the escalating IAM user
  kind:   iam.suspend_user
  target: "{{entity.user}}"
  danger: high
  reversible: true
  require_approval: true
  when:   d1 = no
  note:   "Suspend the actor account while reverting unauthorized policy attachments."

/action: revoke active sessions for the actor
  kind:   iam.revoke_sessions
  target: "{{entity.user}}"
  danger: medium
  reversible: false
  require_approval: true
  when:   d1 = no
  note:   "Invalidate active IdP sessions and temporary STS tokens; manually detach unauthorized policy {{event.resources.uid}}."

## Close

/action: open IAM remediation ticket
  kind:   ticket.create
  target: "cloud-sec-queue"
  danger: low
  require_approval: true
  when:   d1 in [no, needs_review]
  note:   "Manual follow-up: detach policy {{event.resources.uid}} from affected principals and audit least-privilege grants."
