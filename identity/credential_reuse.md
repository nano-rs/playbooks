---
kind: response
title: "Credential reuse — offboarded / dormant account"
subtitle: "Attacker using old credentials for a user who has since left or gone inactive"
category: identity
owner: "team · soc-leads"
authored: 2025-11-14
match_signals:
  - T1078
  - T1078.001
  - T1078.002
  - T1078.004
  - T1550.002
  - T1558.001
  - T1558.003
  - T1558.004
  - T1003.001
  - T1003.002
  - T1003.003
  - T1003.006
  - T1555.003
  - T1199
  - pass_the_hash_detection
  - golden_ticket_usage
  - kerberoasting_activity
  - dcsync_replication_attack
  - iam.credential_reuse
  - offboarded
  - dormant_account
danger_policy:
  "action:high": approval
  "action:medium": approval
  "action:low": approval
review_cadence: 90d
scope: tenant
tags:
  - identity
  - offboarding
  - iam
  - credentials
---
# Credential reuse · offboarded / dormant account

Agent-first identity investigation for an account that should not be active. Establish employment state, scope blast radius, then contain.

## Triage

/enrichment: HR system — is the user currently employed
  system: workday
  employee: "{{entity.user}}"
  fields: status, end_date, manager, team

/query: last 30d of auth events for this user
  window: 30d
  from:   auth-events
  where:  class_uid = 3002 AND (user.name = "{{entity.user}}" OR actor.user.name = "{{entity.user}}")
  show:   timestamp, user.name, actor.user.name, src_endpoint.ip, status_id
  note:   "Compare auth continuity against HR end_date to separate a live account from a resurrected one."

/pivot: cloud IAM access-key activity for this user
  window: 30d
  from:   cloudtrail
  where:  class_uid = 6003 AND actor.user.name = "{{entity.user}}"
  show:   timestamp, api.operation, unmapped.user_identity.access_key_id, src_endpoint.ip, status_id

/decision: is this a live user account?
  id: d1
  options:
    - yes · user is employed and active
    - no · user is offboarded
    - partial · employed but on leave or role changed
  note_required_on: no, partial

/review: check the credential timeline against HR end_date
  hint: "Any key or session use after HR end_date is a strong compromise or deprovisioning-gap indicator."

## Investigate

/query: every cloud API action taken by this actor in 24h
  window: 24h
  from:   cloudtrail
  where:  class_uid = 6003 AND actor.user.name = "{{entity.user}}"
  show:   timestamp, api.operation, resources.name, src_endpoint.ip

/pivot: succeeded API operations in 24h
  window: 24h
  from:   cloudtrail
  where:  class_uid = 6003 AND actor.user.name = "{{entity.user}}" AND status_id = 1
  group:  api.operation

/enrichment: source IP reputation
  services: greynoise, spur, ipinfo
  ip: "{{entity.ip}}"

## Contain

/action: disable the compromised access key
  kind:   iam.key_disable
  target: "{{default event.unmapped.user_identity.access_key_id entity.user}}"
  danger: medium
  reversible: true
  require_approval: true
  when:   d1 in [no, partial]
  note:   "Disable exposed or post-offboarding access keys immediately."

/action: revoke active sessions for this user
  kind:   iam.revoke_sessions
  target: "{{entity.user}}"
  danger: medium
  reversible: false
  require_approval: true
  when:   d1 in [no, partial]
  note:   "Terminate all active IdP tokens and federated sessions for {{entity.user}}."

/action: suspend the user account
  kind:   iam.suspend_user
  target: "{{entity.user}}"
  danger: high
  reversible: true
  require_approval: true
  when:   d1 = no
  note:   "Suspend {{entity.user}} in the IdP after confirming offboarded status."

## Close

/decision: root-cause category
  id: d2
  options:
    - offboarding_gap · HR to IAM deprovisioning failed
    - credential_theft · key leaked via paste, repo, or endpoint
    - third_party · upstream SaaS compromise
    - other · document root cause in note
  note_required_on: other

/action: create a follow-up ticket for offboarding or credential hygiene
  kind:   ticket.create
  target: "soc-engineering"
  danger: low
  require_approval: true
  when:   d1 in [no, partial]
  note:   "Consider auto-disable on HR offboarding webhook and document blast radius for {{entity.user}}."
