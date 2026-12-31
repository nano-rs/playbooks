---
kind: hunt
title: "Web-to-Host & SSRF Baseline Chain Hunt"
subtitle: "Detects front-door web exploitation, webshells, and SSRF / OOB callbacks by chaining host process, novel egress, and DNS baseline deviations back into raw OCSF telemetry — even without WAF or load-balancer logs"
category: endpoint
owner: "team · soc-leads"
authored: 2026-12-23
schedule: "15 */4 * * *"
timezone: "UTC"
lookback_window: 24h

telemetry:
  all_of:
    - endpoint.process
  optional:
    - network.connection
    - network.dns
    - network.web

mitre_tactic: initial-access
mitre_technique: T1190

hypothesis: "Most production estates lack load-balancer logs or forwarded trace headers, yet front-door web exploitation and SSRF leave an unmistakable behavioral chain on the backend server itself: a web worker spawning a novel shell or command skeleton (process.host_parent_child, process.host_process, process.host_cmdline_skeleton), followed by novel outbound destinations or external ports (network.host_destination, network.process_destination, network.host_external_port), cloud metadata SSRF (169.254.169.254), or obscure out-of-band DNS callbacks (dns.host_nxdomain_novel, dns.host_rare_query_type). The benign twins are monitoring probes, configuration management, and habitual app helper binaries that recur across active_days."
risk_weight: 8
default_severity: high
pivots:
  - name: web_edr_deviation_coverage
    role: coverage
    dataset: deviations
    query: 'deviation.family IN ("process","network","web_api") | stats count AS deviations, dc(deviation.subject) AS subjects, max(deviation.surprise_bits) AS max_surprise by deviation.family, deviation.relation, deviation.shadow | sort -deviations, deviation.relation | head 100'
  - name: web_process_deviations
    role: discovery
    dataset: deviations
    query: 'deviation.shadow=false deviation.parser_quarantined=false deviation.relation IN ("process.host_parent_child","process.host_process","process.host_cmdline_skeleton","process.host_file_hash","process.web_child") deviation.surprise_bits>=6.0 deviation.subject!="" | stats count AS deviations, dc(deviation.relation) AS distinct_relations, max(deviation.surprise_bits) AS max_surprise, values(deviation.relation) AS relations, values(deviation.object) AS objects, min(deviation.active_days) AS min_active_days, min(timestamp) AS first_seen, max(timestamp) AS last_seen by deviation.subject | sort -max_surprise, -deviations, deviation.subject | head 200'
    scorer:
      method: zscore
      field: max_surprise
      threshold: 2
  - name: novel_egress_and_dns_callbacks
    role: discovery
    dataset: deviations
    query: 'deviation.parser_quarantined=false deviation.relation IN ("network.host_destination","network.process_destination","network.host_external_port","network.host_internal_lateral","dns.host_nxdomain_novel","dns.host_rare_query_type","dns.host_domain") deviation.surprise_bits>=6.0 deviation.subject!="" | stats count AS deviations, dc(deviation.relation) AS distinct_relations, max(deviation.surprise_bits) AS max_surprise, values(deviation.relation) AS relations, values(deviation.object) AS objects, min(timestamp) AS first_seen, max(timestamp) AS last_seen by deviation.subject | sort -distinct_relations, -max_surprise, deviation.subject | head 200'
  - name: web_worker_shell_spawns
    role: discovery
    query: 'class_uid=1007 activity_id=1 (process.parent_process.name IN ("w3wp.exe","httpd","httpd.exe","apache2","nginx","nginx.exe","php-fpm","php-cgi.exe","tomcat","tomcat9.exe","java","java.exe","node","node.exe","gunicorn","uvicorn","dotnet","dotnet.exe") OR actor.process.name IN ("w3wp.exe","httpd","httpd.exe","apache2","nginx","nginx.exe","php-fpm","php-cgi.exe","tomcat","tomcat9.exe","java","java.exe","node","node.exe","gunicorn","uvicorn","dotnet","dotnet.exe")) process.name IN ("cmd.exe","powershell.exe","pwsh.exe","sh","bash","dash","zsh","whoami","whoami.exe","net.exe","net1.exe","curl","curl.exe","wget","certutil.exe","nc","ncat","python","python3","perl","id","uname") | eval parent_process=if(process.parent_process.name!="", process.parent_process.name, actor.process.name) | stats count, dc(process.cmd_line) AS distinct_cmds, values(process.cmd_line) AS cmds, values(actor.user.name) AS users, min(timestamp) AS first_seen, max(timestamp) AS last_seen by device.hostname, parent_process, process.name | sort -count, device.hostname | head 200'
  - name: imds_and_oob_ssrf_probe
    role: discovery
    query: '(class_uid=4001 (dst_endpoint.ip IN ("169.254.169.254","169.254.170.2") OR dst_endpoint.port IN (1389,1099))) OR (class_uid=4003 (query.hostname=*oast* OR query.hostname=*burpcollaborator* OR query.hostname=*interact.sh* OR query.hostname=*canarytokens*)) | stats count, values(dst_endpoint.ip) AS dst_ips, values(dst_endpoint.port) AS dst_ports, values(query.hostname) AS queries, min(timestamp) AS first_seen, max(timestamp) AS last_seen by device.hostname, src_endpoint.hostname, src_endpoint.ip | sort -count | head 100'

budget:
  max_turns: 45
  max_tool_calls: 140
  max_rows: 8000
  max_wall_seconds: 2700

tags:
  - endpoint
  - web-exploitation
  - ssrf
  - baselines
  - deviations
---
# Web-to-Host & SSRF Baseline Chain Hunt

**Hypothesis:** you do not need load-balancer logs or distributed trace headers to catch front-door web exploitation and SSRF. A compromised web server betrays itself in continuous baseline deviations across three layers — novel web-worker child processes, novel outbound ports or destinations, and obscure DNS callbacks — and pivoting back to raw OCSF `class_uid IN (1007, 4001, 4002, 4003)` events reconstructs the full execution and callback chain.

## Surface web-worker and egress deviations

/query: novel process, egress, and DNS baseline deviations on backend hosts
  window: 24h
  from:   deviations
  note:   "web_edr_deviation_coverage establishes which process, network, and
           web_api baseline relations are active. web_process_deviations
           ranks non-shadow process anomalies (process.host_parent_child,
           process.host_process, process.host_cmdline_skeleton,
           process.host_file_hash, and custom process.web_child relations) at
           surprise_bits >= 6.0. novel_egress_and_dns_callbacks captures
           novel outbound destinations, external ports, internal lateral
           connections, and rare DNS queries (including shadow network lanes
           when they corroborate a process anomaly)."

## Reconstruct the host process and SSRF chain in raw telemetry

/pivot: verify web-worker parent-child lineage and host timeline in raw events
  window: 24h
  from:   events
  note:   "Take the top anomalous deviation.subject hostnames returned by
           web_process_deviations and novel_egress_and_dns_callbacks,
           cross-reference them with web_worker_shell_spawns, and query
           dataset=events directly for those hosts with class_uid IN (1007,
           4001, 4002, 4003) AND (device.hostname IN (...) OR
           src_endpoint.hostname IN (...)) (never nest dataset=deviations
           inside a [...] subsearch; the hunts audit gate refuses inline
           deviations subsearches). Inspect process.parent_process.name,
           actor.process.name, and process.cmd_line to separate web workers
           (nginx, apache2, httpd, php-fpm, java, tomcat, node, gunicorn,
           uvicorn, w3wp.exe, dotnet) spawning interactive shells,
           interpreters, curl/wget, or recon commands from habitual app
           helpers (convert, wkhtmltopdf, csc.exe) and monitoring agents."

/pivot: check for SSRF, cloud IMDS, JNDI/LDAP, and OOB DNS callbacks
  window: 24h
  from:   events
  note:   "imds_and_oob_ssrf_probe surfaces direct cloud metadata requests
           (169.254.169.254, 169.254.170.2), JNDI/RMI callbacks (ports 1389
           and 1099), and known OAST/Collaborator/Canary DNS lookups. Join
           those timestamps against the raw dataset=events host timeline and
           web_worker_shell_spawns: a web-worker process connecting to IMDS or
           a unique high-entropy domain with fleet prevalence of 1 is a strong
           SSRF or blind-RCE chain even with zero WAF telemetry."

/pivot: correlate optional edge HTTP logs by tight causal lag when present
  note:   "If class_uid=4002 CDN/WAF/proxy logs exist, check non-blocked
           requests (excluding 403/404/429 scanner noise) in the 3 seconds
           preceding each novel shell spawn or SSRF callback. Never guess a
           front-door IP when requests are tied or edge telemetry is absent —
           state the backend host chain plainly and note front-door
           attribution as unavailable."

## Rule out the boring explanation

/baseline: separate deployments, health checks, and SRE maintenance
  window: 14d
  note:   "Monitoring agents (Datadog, Nagios, Zabbix), config management
           (Ansible, Puppet, Chef), and CI deploy hooks run shells on web
           servers routinely, but from their own service parentage rather than
           from a web worker and with recurring schedules. Check whether the
           same parent-child pair or destination appears on sibling web nodes
           in the same fleet."

## Emit

/lead: corroborated web-worker RCE, webshell, or SSRF/OOB callback chain
  entity: host
  note:   "Emit on the compromised backend host (device.hostname /
           src_endpoint.hostname) and cite the raw dataset=events rows
           (class_uid 1007/4001/4002/4003) — never only class_uid 2099
           deviation rows. Include the exact parent-child process tree and
           command lines verbatim, novel outbound IP/port or DNS domain,
           triggering deviation relations and surprise_bits, and any
           causally matched front-door HTTP request if edge logs were
           present."
