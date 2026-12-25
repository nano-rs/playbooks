---
kind: response
title: "MFA bypass / push fatigue"
subtitle: "Repeated MFA challenges, accepted push from new geo, session token hijack"
category: identity
owner: "team · soc-leads"
authored: 2025-09-02
match_signals:
  - T1621
  - T1111
  - T1539
  - T1550.001
  - mfa_push_notification_fatigue
  - mfa
  - fatigue
  - mfa.fatigue
danger_policy:
  "action:high": approval
  "action:medium": approval
  "action:low": approval
review_cadence: 90d
scope: tenant
tags:
  - identity
  - mfa
  - session
---
# MFA bypass · push fatigue

Suspected **MFA fatigue** (push spam until approved) or **session token replay**. Inspect the challenge sequence and device trust posture, then contain the session and identity.

## Triage

/query: MFA and authentication events for this user in the last 4h
  window: 4h
  from:   idp-events
  where:  class_uid = 3002 AND (user.name = "{{entity.user}}" OR actor.user.name = "{{entity.user}}")
  show:   timestamp, activity_name, is_mfa, device.uid, src_endpoint.ip, status_id
  note:   "MFA challenges and push responses are the rows where is_mfa = true."

/enrichment: device trust posture
  system: okta
  user:   "{{entity.user}}"
  fields: device_id, trust, first_seen, os

## Investigate

/pivot: cloud or SaaS actions by this user after the MFA event
  window: 4h
  from:   cloud-audit
  where:  class_uid = 6003 AND actor.user.name = "{{entity.user}}"
  show:   timestamp, api.operation, resources.name, src_endpoint.ip

/decision: was a push accepted from a new or untrusted device, or was a session hijacked?
  id: d1
  options:
    - yes · unauthorized MFA approval or token replay
    - no · verified legitimate user device
  note_required_on: yes, no

## Contain

/action: revoke active sessions for this user
  kind:   iam.revoke_sessions
  target: "{{entity.user}}"
  danger: medium
  reversible: false
  require_approval: true
  when:   d1 = yes
  note:   "Invalidate all active IdP and application sessions for {{entity.user}}."

/action: suspend user account pending credential reset
  kind:   iam.suspend_user
  target: "{{entity.user}}"
  danger: high
  reversible: true
  require_approval: true
  when:   d1 = yes
  note:   "Suspend {{entity.user}} until password reset and MFA factor review complete."

/action: require MFA re-enrollment
  kind:   idp.mfa_reset
  target: "{{entity.user}}"
  danger: medium
  reversible: true
  require_approval: true
  when:   d1 = yes
  note:   "Manual guidance: revoke suspicious MFA factors and enroll phishing-resistant MFA (FIDO2/WebAuthn) for {{entity.user}}."

## Close

/action: open identity incident ticket
  kind:   ticket.create
  target: "ir-queue"
  danger: low
  require_approval: true
  when:   d1 = yes
  note:   "Document MFA challenge timeline, source IP {{entity.ip}}, and post-reset verification for {{entity.user}}."
