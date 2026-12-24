---
kind: hunt
title: "Baseline Anomaly Sweep"
subtitle: "Finds mid-tier, un-escalated multi-family deviations, privileged high-surprise hits, and mature dynamic-baseline anomalies, then pivots into raw OCSF events"
category: identity  # placeholder — see "A note on this playbook's metadata" below
owner: "team · soc-leads"
authored: 2026-12-23
schedule: "30 6 * * *"
timezone: "UTC"
lookback_window: 24h

# Deliberately NO all_of / one_of. This hunt reads nano's own continuous
# baseline deviations stream (dataset: deviations, class_uid=2099), so
# semantic capabilities stay optional and never hold a sweep.
telemetry:
  optional:
    - identity.authentication
    - endpoint.process
    - network.connection
    - cloud.control_plane

hypothesis: "High-confidence multi-stage intrusions often trip mid-tier continuous baseline deviations hours or days before a static rule or automated episode threshold fires. A subject accumulating deviations across two or more distinct families (for example identity plus cloud IAM, or process plus network), a privileged relation firing at high surprise on a mature baseline, or a non-shadow deviation above 8 bits on a subject with a week or more of history is a slow-burn intrusion candidate. The benign twins are newly provisioned assets with short active_days, scheduled software rollouts, or parser drift; pivoting into dataset=events settles which one it is."
risk_weight: 6
default_severity: medium
pivots:
  - name: deviation_census
    role: coverage
    dataset: deviations
    query: '* | stats count AS deviations, dc(deviation.subject) AS subjects, max(deviation.surprise_bits) AS max_surprise, avg(deviation.active_days) AS avg_active_days by deviation.family, deviation.relation, deviation.shadow | sort -deviations, deviation.relation | head 200'
  - name: multi_family_subjects
    role: discovery
    dataset: deviations
    query: 'deviation.shadow=false deviation.parser_quarantined=false deviation.surprise_bits>=6.0 deviation.subject!="" | stats dc(deviation.family) AS distinct_families, dc(deviation.relation) AS distinct_relations, count AS deviations, max(deviation.surprise_bits) AS max_surprise, values(deviation.family) AS families, values(deviation.relation) AS relations, values(deviation.object) AS objects, min(deviation.active_days) AS min_active_days, values(deviation.origin_source_type) AS sources, max(timestamp) AS last_seen by deviation.subject | where distinct_families>=2 OR distinct_relations>=3 | sort -distinct_families, -max_surprise, deviation.subject | head 200'
    scorer:
      method: zscore
      field: distinct_relations
      threshold: 2
  - name: privileged_high_surprise
    role: discovery
    dataset: deviations
    query: 'deviation.shadow=false deviation.parser_quarantined=false deviation.privileged=true deviation.surprise_bits>=6.0 deviation.active_days>=3 deviation.subject!="" | stats count AS deviations, dc(deviation.relation) AS distinct_relations, max(deviation.surprise_bits) AS max_surprise, values(deviation.relation) AS relations, values(deviation.object) AS objects, values(deviation.origin_source_type) AS sources, min(timestamp) AS first_seen, max(timestamp) AS last_seen by deviation.subject | sort -max_surprise, -deviations, deviation.subject | head 200'
    scorer:
      method: iqr
      field: max_surprise
      threshold: 2
  - name: novel_baseline_tail
    role: discovery
    dataset: deviations
    query: 'deviation.shadow=false deviation.parser_quarantined=false deviation.surprise_bits>=8.0 deviation.active_days>=7 deviation.subject!="" | table timestamp, deviation.family, deviation.relation, deviation.subject, deviation.object, deviation.surprise_bits, deviation.observed, deviation.expected, deviation.peer_expected, deviation.active_days, deviation.coverage, deviation.origin_source_type | sort -deviation.surprise_bits, -timestamp | head 200'
  - name: corroborating_host_events
    role: discovery
    query: 'class_uid IN (1001, 1007, 4001, 4002, 4003) device.hostname IN [dataset=deviations deviation.shadow=false deviation.parser_quarantined=false deviation.family IN ("process","network","file","registry") deviation.surprise_bits>=6.0 deviation.subject!="" | stats dc(deviation.family) AS families, max(deviation.surprise_bits) AS max_surprise by deviation.subject | where families>=2 OR max_surprise>=8.0 | sort -families, -max_surprise, deviation.subject | head 10 | return deviation.subject] | table id, timestamp, source_type, class_uid, device.hostname, actor.user.name, src_endpoint.ip, dst_endpoint.ip, dst_endpoint.port, process.parent_process.name, process.name, process.cmd_line, query.hostname, file.path | sort -timestamp | head 200'
  - name: corroborating_identity_events
    role: discovery
    query: 'class_uid IN (3002, 6003) (user.name IN [dataset=deviations deviation.shadow=false deviation.parser_quarantined=false deviation.family IN ("identity","cloud_iam") deviation.surprise_bits>=6.0 deviation.subject!="" | stats dc(deviation.family) AS families, max(deviation.surprise_bits) AS max_surprise by deviation.subject | where families>=2 OR max_surprise>=8.0 | sort -families, -max_surprise, deviation.subject | head 10 | return deviation.subject] OR actor.user.name IN [dataset=deviations deviation.shadow=false deviation.parser_quarantined=false deviation.family IN ("identity","cloud_iam") deviation.surprise_bits>=6.0 deviation.subject!="" | stats dc(deviation.family) AS families, max(deviation.surprise_bits) AS max_surprise by deviation.subject | where families>=2 OR max_surprise>=8.0 | sort -families, -max_surprise, deviation.subject | head 10 | return deviation.subject]) | table id, timestamp, source_type, class_uid, user.name, actor.user.name, src_endpoint.ip, api.operation, resources.name, status_id | sort -timestamp | head 200'

budget:
  max_turns: 45
  max_tool_calls: 140
  max_rows: 8000
  max_wall_seconds: 2700

tags:
  - baselines
  - deviations
  - anomaly-detection
  - meta
---
# Baseline Anomaly Sweep

**Hypothesis:** automated episodes and static rules escalate the loud spikes, while slow-burn intrusions sit in the mid-tier of continuous baseline deviations (`dataset: deviations`, `class_uid = 2099`). When one subject triggers multiple deviation families, hits a privileged baseline relation at high surprise on a mature history, or produces rare non-shadow deviations above 8 bits, pivoting back to raw OCSF events turns statistical surprise into a verified incident — or rules it out as a rollout or parser shift.

## Read the deviation landscape

/note: how dataset=deviations is structured
  note:   "Continuous baselines emit materialized OCSF class_uid 2099 rows into
           dataset=deviations. Canonical fields are deviation.relation,
           deviation.family, deviation.subject, deviation.object,
           deviation.observed, deviation.expected, deviation.peer_expected,
           deviation.surprise_bits, deviation.active_days, deviation.coverage,
           deviation.shadow, deviation.privileged,
           deviation.origin_source_type, and deviation.parser_quarantined.

           Ignore shadow=true and parser_quarantined=true rows when ranking
           primary candidates unless corroborating a confirmed multi-stage
           chain. Never rely on relative queue rank; judge every subject on
           reproducible surprise_bits, active_days, coverage, and family
           convergence."

/query: 24h deviation census by family and relation
  window: 24h
  from:   deviations
  note:   "The deviation_census pivot measures volume, distinct subjects, max
           surprise_bits, and average active_days per relation and shadow
           flag. Check whether one relation spiked fleet-wide before chasing
           individual subjects — a fleet-wide spike on one relation is almost
           always a deployment, agent upgrade, or parser change."

## Find multi-family convergence and privileged outliers

/query: subjects with multi-family or high-surprise privileged deviations
  note:   "multi_family_subjects surfaces subjects with surprise_bits >= 6.0
           across at least two families or three distinct relations (z-scored
           on distinct_relations). privileged_high_surprise surfaces
           deviation.privileged = true hits with at least three active_days
           (IQR-scored on max_surprise). novel_baseline_tail pulls mature
           non-shadow subjects (active_days >= 7) at surprise_bits >= 8.0.

           Cross-family convergence (e.g. identity + cloud_iam, or process +
           network + registry) outranks repeated hits in one family."

/baseline: check baseline maturity and peer prevalence
  window: 7d
  note:   "Read deviation.active_days, deviation.coverage, and
           deviation.peer_expected together. A subject with active_days = 1 is
           still warming up; a subject with active_days >= 14 and low
           peer_expected doing something no peer host or user does is a strong
           behavioral outlier."

## Pivot back to raw OCSF events

/pivot: inspect the raw OCSF telemetry underneath top anomalous subjects
  note:   "REQUIRED before emitting a lead. A class_uid 2099 deviation row is
           a statistical summary, not raw evidence, and lead corroboration
           extracts entities from raw OCSF event rows (dataset=events).
           corroborating_host_events and corroborating_identity_events pull
           the matching process, file, network, DNS, auth, and cloud API rows
           for the top ten anomalous subjects.

           Verify what actually happened in sequence: did a new ASN login
           precede IAM enumeration? Did a novel child process precede an
           outbound connection or persistence write? Cite those raw
           dataset=events rows as evidence."

## Rule out the boring explanation

/enrichment: distinguish slow-burn compromise from rollouts and onboarding
  note:   "Check whether many peer hosts or users hit the same
           deviation.object in the same window (patch rollout, new SaaS app,
           VPN egress migration) or whether deviation.origin_source_type
           changed schema. Single-subject uniqueness across multiple families
           survives this check; fleet-wide synchronized drift does not."

## Emit

/lead: un-escalated behavioral anomaly corroborated by raw OCSF telemetry
  entity: host
  note:   "Choose the canonical entity type from the nine allowed values
           (ip, user, host, domain, hash, process, url, email, file) that
           matches the OCSF field in the corroborating dataset=events rows
           (host for process/network/file/registry subjects, user for
           identity/cloud_iam subjects, ip for source-IP subjects).

           Evidence must carry the triggering deviation relations,
           surprise_bits, active_days, family convergence timeline, and the
           corroborating raw dataset=events rows."

## A note on this playbook's metadata

/note: why category is a placeholder and MITRE fields are absent
  note:   "category: identity is a placeholder because this meta-hunt spans
           all baseline families (identity, cloud_iam, process, network, file,
           registry, web_api), and the playbook schema accepts only the six
           telemetry-domain categories. mitre_tactic and mitre_technique are
           deliberately omitted so a cross-domain baseline sweep does not skew
           technique coverage analytics."
