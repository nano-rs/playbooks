---
kind: response
title: "Login spray — multi-tenant / multi-user"
subtitle: "Low-and-slow distributed login attempts across many accounts from related infra"
category: identity
owner: "team · soc-leads"
authored: 2025-10-19
match_signals:
  - T1110
  - T1110.003
  - T1110.004
  - password_spray_attack
  - credential_stuffing_attack
  - vpn_brute_force_attempt
  - windows_failed_login_threshold
  - password_spray
  - brute_force
danger_policy:
  "action:high": approval
  "action:medium": approval
  "action:low": approval
review_cadence: 90d
scope: tenant
tags:
  - identity
  - password_spray
  - brute_force
  - firewall
---
# Login spray · multi-tenant

Coordinated authentication failures across multiple accounts. Confirm the spray pattern, flag any successful logins from the spraying infrastructure, and contain the source IP and any landed account.

## Triage

/query: spray shape — auth failures per source IP and user in 4h
  window: 4h
  from:   auth-events
  where:  class_uid = 3002 AND status_id = 2
  group:  src_endpoint.ip, user.name
  limit:  200

/pivot: any successful logins from the spraying IP
  window: 4h
  from:   auth-events
  where:  class_uid = 3002 AND status_id = 1 AND src_endpoint.ip = "{{entity.ip}}"
  show:   timestamp, user.name, src_endpoint.ip, dst_endpoint.hostname
  note:   "Any row here is an immediate account-takeover escalation. Use cidrmatch() in Search if the spray spans a /24 prefix."

## Investigate

/enrichment: ASN and hosting reputation for spraying IP
  services: greynoise, asnlookup
  ip: "{{entity.ip}}"

/decision: confirmed password spray, and did any login succeed?
  id: d1
  options:
    - compromised · spray confirmed with at least one successful login
    - failures_only · spray confirmed, failures only
    - benign · misconfigured service or authorized test
  note_required_on: compromised, benign

## Contain

/action: register containment tag for the spraying source IP
  kind:   network.register_containment_tag
  target: "{{entity.ip}}"
  danger: medium
  reversible: true
  require_approval: true
  when:   d1 in [compromised, failures_only]
  note:   "Block {{entity.ip}} at perimeter firewall; manually propose /24 CIDR block if distributed across adjacent hosts."

/action: suspend compromised user account
  kind:   iam.suspend_user
  target: "{{entity.user}}"
  danger: high
  reversible: true
  require_approval: true
  when:   d1 = compromised
  note:   "Suspend {{entity.user}} immediately after confirming a successful spray login."

/action: revoke active sessions for compromised user
  kind:   iam.revoke_sessions
  target: "{{entity.user}}"
  danger: medium
  reversible: false
  require_approval: true
  when:   d1 = compromised
  note:   "Terminate sessions issued from {{entity.ip}} for {{entity.user}} and any other landed accounts."

## Close

/action: open customer communication and follow-up ticket
  kind:   ticket.create
  target: "soc-comms-queue"
  danger: low
  require_approval: true
  when:   d1 in [compromised, failures_only]
  note:   "Use customer-update.password-spray guidance if more than 3 tenants are impacted; record blocked source {{entity.ip}}."
