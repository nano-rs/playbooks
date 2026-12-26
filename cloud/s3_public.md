---
kind: response
title: "S3 bucket made public"
subtitle: "Public ACL or policy granting world read — data exposure risk"
category: cloud
authored: 2025-08-10
match_signals:
  - T1530
  - T1537
  - T1567.002
  - T1485
  - cloudtrail_destructive_ops_suspicious_source
  - cloud_storage
  - s3.put_public
  - s3.bucket_policy_public
danger_policy:
  "action:high": approval
  "action:medium": approval
  "action:low": approval
review_cadence: 90d
scope: tenant
tags:
  - cloud
  - s3
  - cloud_storage
  - data-exposure
---
# S3 bucket made public

## Triage

/enrichment: bucket contents summary
  from:   s3-inventory
  bucket: "{{event.resources.name}}"
  fields: object_count, size, sample_names, sensitivity_tags

/query: who made the bucket public in 24h
  window: 24h
  from:   cloudtrail
  where:  class_uid = 6003 AND resources.name = "{{event.resources.name}}" AND api.operation IN ("PutBucketAcl", "PutBucketPolicy", "DeleteBucketPublicAccessBlock")
  show:   timestamp, actor.user.name, api.operation, resources.name, src_endpoint.ip

## Investigate

/pivot: other cloud API actions by the modifying user in 24h
  window: 24h
  from:   cloudtrail
  where:  class_uid = 6003 AND actor.user.name = "{{entity.user}}"
  group:  api.operation

/decision: is public access intentional?
  id: d1
  options:
    - yes · approved static site or public CDN
    - no · unintended public exposure
  note_required_on: "yes"

## Contain

/action: revert bucket to private access
  kind:   s3.lock_down
  target: "{{event.resources.name}}"
  danger: medium
  reversible: true
  require_approval: true
  when:   d1 = no
  note:   "Manual guidance: enable S3 Block Public Access and remove public ACL or bucket policy grants on {{event.resources.name}}."

/action: suspend modifying account if credential compromise suspected
  kind:   iam.suspend_user
  target: "{{entity.user}}"
  danger: high
  reversible: true
  require_approval: true
  when:   d1 = no
  note:   "Approve only if the modifying identity appears compromised rather than a routine misconfiguration."

## Close

/action: open data-exposure review ticket
  kind:   ticket.create
  target: "cloud-sec-queue"
  danger: low
  require_approval: true
  when:   d1 = no
  note:   "Audit S3 server access logs for external reads on {{event.resources.name}} during the exposure window."
