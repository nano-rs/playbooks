---
kind: response
title: "Suspicious OAuth app consent"
subtitle: "Third-party app granted broad mailbox permissions"
category: email
authored: 2025-08-05
match_signals:
  - T1528
  - T1550.001
  - oauth_consent_phishing
  - oauth
  - consent
  - oauth.consent_broad
danger_policy:
  "action:high": approval
  "action:medium": approval
  "action:low": approval
review_cadence: 90d
scope: tenant
tags:
  - email
  - oauth
  - saas
---
# OAuth app consent

## Triage

/enrichment: app publisher and reputation
  from:   idp-oauth-apps
  app_id: "{{event.resources.uid}}"
  fields: publisher, verified, scopes, users_consented

## Investigate

/query: other users who granted this app consent in 30d
  window: 30d
  from:   idp-events
  where:  class_uid = 6003 AND resources.uid = "{{event.resources.uid}}" AND (api.operation CONTAINS "Consent" OR api.operation CONTAINS "OAuth2PermissionGrant")
  show:   timestamp, actor.user.name, api.operation, resources.name, src_endpoint.ip

/decision: is the app approved or known-good?
  id: d1
  options:
    - approved · verified publisher and authorized scope
    - unknown · unverified publisher, needs owner review
    - malicious · unauthorized or abusive OAuth grant
  note_required_on: unknown, malicious

## Contain

/action: revoke OAuth app consent for all users
  kind:   oauth.revoke_app
  target: "{{default event.resources.uid event.resources.name}}"
  danger: high
  reversible: true
  require_approval: true
  when:   d1 = malicious
  note:   "Manual guidance: revoke enterprise app grant and OAuth2PermissionGrants for {{event.resources.uid}} across the tenant."

/action: revoke active sessions for consenting user
  kind:   iam.revoke_sessions
  target: "{{entity.user}}"
  danger: medium
  reversible: false
  require_approval: true
  when:   d1 = malicious
  note:   "Invalidate refresh tokens issued to {{entity.user}} following malicious OAuth consent."

/action: suspend user account if post-consent abuse observed
  kind:   iam.suspend_user
  target: "{{entity.user}}"
  danger: high
  reversible: true
  require_approval: true
  when:   d1 = malicious
  note:   "Suspend {{entity.user}} if unauthorized mail access or inbox rules were created."

## Close

/action: open OAuth governance follow-up ticket
  kind:   ticket.create
  target: "iam-sec-queue"
  danger: low
  require_approval: true
  when:   d1 in [unknown, malicious]
  note:   "Review scopes granted to app {{event.resources.uid}} and tighten tenant user-consent policy."
