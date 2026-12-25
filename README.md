# nano Playbooks

Official playbook library for [nano](https://nanos.sh): Markdown + slash-command format that analysts can sync, fork, and customize.

## Usage

Add this repository in nano:

1. Navigate to **Settings → Playbook Repositories**
2. Click **Add Repository**
3. Enter:
   - **URL**: `https://github.com/nano-rs/playbooks`
   - **Branch**: `main`
   - **Format**: `nano-playbook-md`
4. Click **Sync** to fetch playbooks
5. Browse and attach response playbooks to cases, or enable scheduled hunts as needed

## Repository Structure

```
├── identity/   # auth, sessions, credentials, IdP (response playbooks)
├── endpoint/   # workstations, malware, EDR (response playbooks)
├── cloud/      # AWS/GCP/Azure, IAM, workloads (response playbooks)
├── data/       # DLP, S3, egress, large transfers (response playbooks)
├── network/    # firewall, DNS, lateral movement (response playbooks)
├── email/      # phish, BEC, OAuth app abuse (response playbooks)
└── hunts/      # proactive scheduled hunt playbooks (playbook v2)
```

See [hunts/README.md](hunts/README.md) for the proactive hunt contract.

## Playbook Format

Each playbook is a single `.md` file with YAML frontmatter describing metadata and a body written as Markdown with `/slash-commands` for each investigative step. The parser turns that body into a step tree the nano agent and SOAR bridge can execute.

**Filename convention:** `{category}/{slug}.md` (for example `identity/credential_reuse.md`) for response playbooks, and `hunts/{slug}.md` for hunt playbooks.

### Full example

```markdown
---
kind: response
title: "Credential reuse — offboarded / dormant account"
subtitle: "Attacker using old credentials for a user who has since left or gone inactive"
category: identity
owner: "team · soc-leads"
authored: 2025-11-14
match_signals:
  - T1078
  - offboarded
  - dormant_account
  - iam.credential_reuse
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
---
# Credential reuse · offboarded / dormant account

Agent-first identity investigation for an account that should not be active.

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

/decision: is this a live user account?
  id: d1
  options:
    - yes · user is employed and active
    - no · user is offboarded
    - partial · employed but on leave or role changed
  note_required_on: no, partial

## Contain

/action: disable the compromised access key
  kind:   iam.key_disable
  target: "{{default event.unmapped.user_identity.access_key_id entity.user}}"
  danger: medium
  reversible: true
  require_approval: true
  when:   d1 in [no, partial]
```

### Frontmatter fields

| Field | Purpose |
|-------|---------|
| `kind` | `response` (case-attached runbook) or `hunt` (scheduled proactive hunt) |
| `title` | Display title for the playbook |
| `subtitle` | One-line summary of when to use it |
| `category` | One of `identity`, `endpoint`, `cloud`, `data`, `network`, `email` |
| `owner` | Team or person responsible for maintaining the playbook |
| `authored` | ISO date (`YYYY-MM-DD`) the playbook was first published |
| `match_signals` | MITRE ATT&CK technique IDs, rule names, and tags that auto-suggest this playbook on matching cases |
| `danger_policy` | Per-danger-level approval policy (`approval`, `manual`, or `auto`; note that the SOAR playbook bridge enforces human approval on every automated action) |
| `review_cadence` | How often the playbook should be revisited (default `90d`) |
| `scope` | `tenant` or `environment` |
| `tags` | Free-form tags for search and filtering |

## Template tokens

Playbook steps may interpolate `{{ ... }}` tokens from the frozen run context:

- **Canonical entities** (`EntityExtractor` 9 types): `{{entity.user}}`, `{{entity.host}}`, `{{entity.ip}}`, `{{entity.domain}}`, `{{entity.hash}}`, `{{entity.url}}`, `{{entity.file}}`, `{{entity.process}}`, `{{entity.email}}` (and array forms `{{entities.<type>}}`, e.g. `{{join entities.host ", "}}`).
- **Top matched OCSF event paths**: `{{event.<ocsf.path>}}` (e.g. `{{event.id}}`, `{{event.email.uid}}`, `{{event.email.from}}`, `{{event.dst_endpoint.ip}}`, `{{event.resources.name}}`, `{{event.unmapped.user_identity.access_key_id}}`).
- **Case / alert / rule metadata**: `{{case.id}}`, `{{case.title}}`, `{{case.severity}}`, `{{alert.id}}`, `{{rule.id}}`, `{{rule.name}}`, `{{source_type}}`.
- **Helpers**: `lower`, `upper`, `default`, `join`.

Always double-quote string template interpolations inside nPL `where:` clauses (for example `src_endpoint.ip = "{{entity.ip}}"`).

## Step kinds

Step kinds exposed by the slash syntax:

| Kind | Purpose |
|------|---------|
| `/query` | nano OCSF search query; analyst or agent runs within the step `window:` |
| `/pivot` | Entity expansion (same primitive as PIVT) |
| `/enrichment` | Third-party lookup (WHOIS, VT, HR, IdP, etc.) |
| `/decision` | Human decision with explicit `id:` and unambiguous `options:`; gates downstream `/action:` steps via `when:` |
| `/action` | Mutates the case or external system (containment, ticketing, paging); automated SOAR bridge actions always wait for human approval |
| `/review` | "Look at this" checkpoint; human ticks when read |
| `/note` | Inline guidance / playbook author commentary (not executed) |

A step block looks like:

```
/query: find other failed logins from this IP
  window: 24h
  from:   auth-events
  where:  class_uid = 3002 AND status_id = 2 AND src_endpoint.ip = "{{entity.ip}}"
```

The indented body is a YAML-ish param bag (strict YAML for `/decision` and `/action` blocks) the parser and SOAR bridge read.

## Promoted playbooks

Several stock playbooks are marked as **promoted** in the nano UI, so they surface first in the picker based on high attach/complete rates across deployments. Current promoted set: `credential_reuse`, `login_spray`, `malware_detection`, `ransomware_precursor`, `exposed_credential`, `phish_reported`, `bec_wire_fraud`. Promotion is a runtime stat managed by nano and is not carried in the playbook file itself.

## Validation & Contributing

Run both validators locally before opening a pull request (CI enforces both):

```sh
pip install pyyaml
python3 scripts/validate_hunts.py hunts
python3 scripts/validate_response_playbooks.py .
```

1. Fork this repository
2. Add or edit a playbook following the format above in the category folder (or `hunts/`) that best fits the investigation surface
3. Run both validation scripts and verify zero errors
4. Submit a pull request

## License

MIT. See [LICENSE](LICENSE).
