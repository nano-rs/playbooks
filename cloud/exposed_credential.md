---
kind: response
title: "Exposed cloud credential — public paste / repo"
subtitle: "Access key or token discovered in a public source · rotate and blast-radius"
category: cloud
owner: "team · cloud-sec"
authored: 2025-10-01
match_signals:
  - T1098.001
  - T1552
  - T1552.001
  - T1078.004
  - additional_cloud_credentials
  - credential_search_in_files
  - credential-add
  - secret.leak
  - github.secret_scanning
danger_policy:
  "action:high": approval
  "action:medium": approval
  "action:low": approval
review_cadence: 90d
scope: tenant
tags:
  - cloud
  - iam
  - secrets
---
# Exposed cloud credential

## Triage

/enrichment: credential metadata
  from:   iam-keys
  key:    "{{event.unmapped.user_identity.access_key_id}}"
  user:   "{{entity.user}}"
  fields: owner, created, permissions, last_used, mfa

/query: every action this key or user has taken in 48h
  window: 48h
  from:   cloudtrail
  where:  class_uid = 6003 AND (unmapped.user_identity.access_key_id = "{{event.unmapped.user_identity.access_key_id}}" OR actor.user.name = "{{entity.user}}")
  show:   timestamp, api.operation, resources.name, src_endpoint.ip, status_id

## Investigate

/pivot: source IPs for this key
  window: 48h
  from:   cloudtrail
  where:  class_uid = 6003 AND (unmapped.user_identity.access_key_id = "{{event.unmapped.user_identity.access_key_id}}" OR actor.user.name = "{{entity.user}}")
  group:  src_endpoint.ip

/decision: any activity from IPs not matching the owner's normal pattern or confirmed public leak?
  id: d1
  options:
    - yes · unauthorized activity or confirmed public leak
    - no · false alarm or already rotated key
  note_required_on: "yes"

## Contain

/action: disable the exposed access key
  kind:   iam.key_disable
  target: "{{default event.unmapped.user_identity.access_key_id entity.user}}"
  danger: high
  reversible: true
  require_approval: true
  when:   d1 = yes
  note:   "Disable the exposed access key immediately; rotate and apply a temporary deny policy if active abuse is observed."

/action: suspend compromised IAM user if unauthorized API calls confirmed
  kind:   iam.suspend_user
  target: "{{entity.user}}"
  danger: high
  reversible: true
  require_approval: true
  when:   d1 = yes
  note:   "Suspend the owning identity when unauthorized cloud API activity is confirmed."

## Close

/action: open credential-rotation follow-up ticket
  kind:   ticket.create
  target: "cloud-sec-queue"
  danger: low
  require_approval: true
  when:   d1 = yes
  note:   "Track secret removal from public repo or paste, key rotation, and blast-radius review."
