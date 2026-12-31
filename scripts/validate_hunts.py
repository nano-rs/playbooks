#!/usr/bin/env python3
"""Validate the hunt playbooks in hunts/ against the nano playbook v2 contract.

Mirrors the import rules of the nano product (nanosiem-core hunts::spec and
hunts::playbook) so a file that would fail to sync, or a pivot that would
never run, fails the pull request instead:

  * the YAML frontmatter parses and declares `kind: hunt`;
  * the body has an opening /query or /baseline step and no /decision,
    /review or /action step;
  * every `/lead:` step declares a canonical `entity:` type matching Postgres
    `hunt_leads_entity_type_check` (ip, user, host, domain, hash, process,
    url, email, file);
  * schedule, lookback_window, mitre ids, required_fields, charter and the
    budget are inside the product's ceilings;
  * `hypothesis` is present and bounded;
  * `pivots`: 1 to 12, unique names, known roles / datasets (events, signals,
    risk, deviations) / scorers, the scorer thresholds in range, and every
    legacy SQL `dataset: signals` query obeys the guarded-SQL shape;
  * events pivots use OCSF field names, never the legacy UDM ones;
  * deviations pivots never reference queue-relative fields (rank / priority_score);
  * no pivot embeds a non-leading `dataset=deviations` / `dataset=deviation`
    selector inside a subsearch (the hunts audit gate refuses inline deviations
    subsearches fail-closed);
  * risk_weight 1..10 and default_severity a known value; no `enabled` or
    `escalation_mode` (both are decisions made in the product).

Optionally, with NANO_VALIDATE_URL and NANO_VALIDATE_TOKEN set, every pivot is
also compiled by a live nano (POST /api/hunts/pivots/validate, which runs
nothing), the same check hunt create and PATCH apply.

Usage: python3 scripts/validate_hunts.py [hunts-dir]
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

import yaml

MAX_PIVOTS = 12
MAX_PIVOT_QUERY_CHARS = 8192
MAX_HYPOTHESIS_CHARS = 4000
MAX_REQUIRED_FIELDS = 32
MAX_REQUIRED_FIELD_LEN = 128
MAX_CHARTER_SECTION_CHARS = 4000
MAX_CHARTER_TOTAL_CHARS = 8000
CHARTER_SECTIONS = {"scope", "crown_jewels", "known_good", "escalation_bar", "analyst_notes"}
PIVOT_NAME_RE = re.compile(r"^[a-z0-9_-]{1,64}$")
REQUIRED_FIELD_RE = re.compile(r"^[a-z0-9_.-]{1,128}$")
SCORER_FIELD_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,128}$")
SEVERITIES = {"critical", "high", "medium", "low", "info"}
CEILINGS = {
    "max_turns": 200,
    "max_tool_calls": 1000,
    "max_rows": 100_000,
    "max_wall_seconds": 14_400,
}
MAX_LOOKBACK_MINUTES = 30 * 24 * 60
CATEGORIES = {"identity", "endpoint", "cloud", "data", "network", "email"}
DATASETS = {"events", "signals", "risk", "deviations"}
CANONICAL_LEAD_ENTITY_TYPES = {
    "ip", "user", "host", "domain", "hash", "process", "url", "email", "file",
}
DEVIATIONS_BANNED_FIELDS = {"rank", "priority_score", "deviation.rank", "deviation.priority_score"}
DEVIATIONS_UNPREFIXED_FIELDS = {
    "relation", "family", "subject", "object", "observed", "expected",
    "peer_expected", "surprise_bits", "active_days", "coverage",
    "baseline_version", "shadow", "privileged", "origin_source_type",
    "parser_quarantined", "fast_lane_ewma", "lexical_perplexity_bits",
    "privileged_budget_30d", "exemplar_event_uids", "definition_id",
    "definition_version",
}
WINDOW_START = "{earliest:DateTime64(6, 'UTC')}"
WINDOW_END = "{latest:DateTime64(6, 'UTC')}"
STEP_RE = re.compile(r"^/(query|pivot|enrichment|baseline|lead|decision|action|review|note):", re.M)
TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
TACTIC_RE = re.compile(r"^[a-z-]{1,64}$")
# Legacy UDM column names that must not appear as field names in an OCSF
# pivot. Matched as whole field tokens (not inside a dotted OCSF path).
UDM_FIELDS = {
    "src_ip", "dest_ip", "src_host", "dest_host", "src_port", "dest_port", "user",
    "process_name", "command_line", "parent_process_name", "parent_command_line",
    "process_hash", "file_hash", "file_action", "auth_type", "auth_result",
    "event_id", "bytes_in", "bytes_out", "dvc_ip", "src_user",
    "dest_user", "user_agent", "http_method", "query_type",
    "enriched_src_country", "enriched_src_asn",
}
FIELD_TOKEN_RE = re.compile(r"(?<![\w.`\"'])([a-z_][a-z0-9_]*)(?=\s*(=|!=|<|>|\bIN\b|\bby\b|,|\)|\||$))", re.I)
DOTTED_FIELD_TOKEN_RE = re.compile(
    r"(?<![\w.`\"'])([a-z_][a-z0-9_.]*)(?=\s*(=|!=|<|>|\bIN\b|\bby\b|,|\)|\||$))",
    re.I,
)
# Matches a leading Search `dataset=` selector (which belongs in YAML `dataset:`).
LEADING_DATASET_RE = re.compile(r"^\s*dataset\s*=", re.I)
# Matches a leading `dataset=deviations` / `dataset=deviation` token (whitespace-delimited),
# mirroring nanosiem-hunts/src/audit_gate.rs::leading_dataset_is_deviations.
LEADING_DEVIATIONS_TOKEN_RE = re.compile(
    r'^\s*dataset\s*=\s*(?:"deviations?"|\'deviations?\'|deviations?)(?=$|\s)',
    re.I,
)
# Matches any `dataset=deviations` / `dataset=deviation` selector (unquoted or
# value-quoted) at token boundaries without quote-swallowing, mirroring
# nanosiem-hunts/src/audit_gate.rs::has_non_leading_deviations_selector.
NON_LEADING_DEVIATIONS_SELECTOR_RE = re.compile(
    r'(?:^|(?<=[\s(\[]))dataset\s*=\s*(?:"deviations?"|\'deviations?\'|deviations?)(?=$|[\s|)\]])',
    re.I,
)


def fail(errors: list[str], file: str, message: str) -> None:
    errors.append(f"{file}: {message}")


def split_frontmatter(text: str):
    text = text.lstrip("\ufeff")
    if not text.startswith("---"):
        return None, text
    lines = text.split("\n")
    for i in range(1, len(lines)):
        if lines[i].rstrip("\r") in ("---", "..."):
            return "\n".join(lines[1:i]), "\n".join(lines[i + 1 :])
    return None, text


def lookback_minutes(raw: str):
    m = re.fullmatch(r"(\d+)([mhd])", raw.strip().lower())
    if not m or int(m.group(1)) <= 0:
        return None
    return int(m.group(1)) * {"m": 1, "h": 60, "d": 1440}[m.group(2)]


def table_targets(query: str) -> list[str]:
    tokens = query.split()
    out = []
    for i, tok in enumerate(tokens):
        kw = tok.lstrip("(").lower()
        if kw in ("from", "join") and i + 1 < len(tokens):
            out.append(tokens[i + 1].rstrip(",)"))
    return out


def has_comma_join(query: str) -> bool:
    tokens = query.split()
    for i, tok in enumerate(tokens):
        if tok.lstrip("(").lower() == "from":
            for t in tokens[i + 1 : i + 4]:
                if t.endswith(",") or t == ",":
                    return True
                low = t.lower()
                if low in ("where", "join") or low.endswith(")"):
                    break
    return False


def check_signals_query(name: str, q: str) -> list[str]:
    problems = []
    head = q.lstrip().lower()
    if not (head.startswith("select") or head.startswith("with")):
        problems.append(f"signals pivot `{name}` must be one SELECT (or WITH ... SELECT)")
    if ";" in q:
        problems.append(f"signals pivot `{name}` must be a single statement")
    if "{signals}" not in q:
        problems.append(f"signals pivot `{name}` must read FROM {{signals}}")
    if WINDOW_START not in q or WINDOW_END not in q:
        problems.append(f"signals pivot `{name}` must bind the sweep window ({WINDOW_START} / {WINDOW_END})")
    if has_comma_join(q):
        problems.append(f"signals pivot `{name}` may not use a comma join; use JOIN")
    for target in table_targets(q):
        if not (target.startswith("(") or target in ("{signals}", "{events}")):
            problems.append(f"signals pivot `{name}` may read only {{signals}}, {{events}} or a subquery (found `{target[:80]}`)")
    if re.search(r"\bsettings\b", q, re.I):
        problems.append(f"signals pivot `{name}` may not carry SETTINGS")
    if "--" in q or "/*" in q:
        problems.append(f"signals pivot `{name}` may not contain comments")
    if re.search(r"\bprewhere\b", q, re.I):
        problems.append(f"signals pivot `{name}` must not use PREWHERE (one WHERE; auto move-to-prewhere places it)")
    # Each read of a table placeholder must be window-bound.
    reads = q.count("{events}") + q.count("{signals}")
    bounds = q.count(WINDOW_START)
    if bounds < reads:
        problems.append(f"signals pivot `{name}` reads {reads} table(s) but binds the window {bounds} time(s); bound every read")
    return problems


def strip_quoted(q: str) -> str:
    return re.sub(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'', '""', q)


def _escaped_unmapped_key_len(rest: str, prev: str | None) -> int | None:
    """Return length of an `unmapped.` key containing a backslash-escaped glued
    `."..."` segment (NAN-6307), or None.

    Mirrors `nanosiem-query/src/query/parser.rs::escaped_key_len` +
    `values::field_name` (capped at 1024 chars) so `unmapped."foo\\"bar"=" /* "`
    does not invert quote state during comment stripping.
    """
    if not rest.startswith("unmapped.") or (
        prev is not None and (prev.isalnum() or prev in "_.~")
    ):
        return None
    s = rest[:1024]
    pos = len("unmapped")
    n = len(s)
    while pos < n and s[pos] == ".":
        after = pos + 1
        if after < n and s[after] == '"':
            j = after + 1
            seg_non_empty = False
            closed = False
            while j < n:
                ch = s[j]
                if ch == '"':
                    closed = seg_non_empty
                    j += 1
                    break
                if ch == "\\":
                    if j + 1 >= n:
                        break
                    seg_non_empty = True
                    j += 2
                    continue
                seg_non_empty = True
                j += 1
            if not closed:
                break
            rest_after = s[j:]
            rest_trimmed = rest_after.lstrip()
            followed_by_concat = rest_trimmed.startswith(".") and (
                pos != len("unmapped")
                or not rest_after.startswith(".")
                or rest_after[1:].lstrip().startswith(('"', "'"))
                or rest_after[1:].startswith("unmapped.")
            )
            if followed_by_concat:
                break
            pos = j
            continue
        if s[after:].lstrip().startswith(('"', "'")):
            break
        seg_start = after
        j = seg_start
        while j < n:
            if s[j].isalnum() or s[j] == "_":
                j += 1
            elif s[j] == "~" and j + 1 < n and s[j + 1] in ("0", "1"):
                j += 2
            elif (
                j > seg_start
                and s[j] in ("/", "-")
                and j + 1 < n
                and (s[j + 1].isalpha() or s[j + 1] == "_")
                and not s[j + 1 :].startswith("unmapped.")
            ):
                j += 2
            else:
                break
        if j == seg_start:
            break
        pos = j
    field = s[:pos]
    return pos if ('"' in field and "\\" in field) else None


def strip_npl_comments(q: str) -> str:
    """Strip nPL `//` line comments and `/* ... */` block comments outside quotes.

    Mirrors `nanosiem-query/src/query/parser.rs::strip_comments`:
    - Steps verbatim over `unmapped."…\\"…"` keys with backslash escapes (NAN-6307).
    - Comment openers (`//`, `/*`) count only at start-of-input or after
      whitespace, outside quotes (preserving `http://x/y`, `https://x/y`, and `/path/*`).
    - Backslashes inside `"..."` and `'...'` are literal characters (NAN-1157),
      never C-style escapes, so Windows paths like `"C:\\Temp\\"` close cleanly.
    - Each stripped comment is replaced with a single space `' '`.
    """
    out: list[str] = []
    in_string = False
    string_char = ""
    prev: str | None = None
    key_end = 0
    i = 0
    n = len(q)
    while i < n:
        c = q[i]
        if i < key_end:
            out.append(c)
            prev = c
            i += 1
            continue
        if not in_string:
            key_len = _escaped_unmapped_key_len(q[i:], prev)
            if key_len is not None:
                key_end = i + key_len
                out.append(c)
                prev = c
                i += 1
                continue
        at_boundary = prev is None or prev.isspace()
        prev = c
        if not in_string and c in ('"', "'"):
            in_string = True
            string_char = c
            out.append(c)
            i += 1
            continue
        if in_string:
            out.append(c)
            if c == string_char:
                in_string = False
            i += 1
            continue
        if c == "/" and at_boundary and i + 1 < n:
            nxt = q[i + 1]
            if nxt == "/":
                i += 2
                while i < n and q[i] not in ("\n", "\r"):
                    i += 1
                out.append(" ")
                continue
            if nxt == "*":
                i += 2
                while i < n:
                    if q[i] == "*" and i + 1 < n and q[i + 1] == "/":
                        i += 2
                        break
                    i += 1
                out.append(" ")
                continue
        out.append(c)
        i += 1
    return "".join(out)


def _has_non_leading_deviations_selector_stripped(cleaned: str) -> bool:
    """Check an already comment-stripped nPL query for a non-leading
    `dataset=deviations` or `dataset=deviation` selector.
    """
    trimmed = cleaned.strip()
    m = LEADING_DEVIATIONS_TOKEN_RE.match(trimmed)
    rest = trimmed[m.end() :] if m else trimmed
    return bool(NON_LEADING_DEVIATIONS_SELECTOR_RE.search(rest))


def has_non_leading_deviations_selector(q: str) -> bool:
    """Return True if `q` contains a non-leading `dataset=deviations` or
    `dataset=deviation` selector after stripping nPL comments once.

    Mirrors `nanosiem-hunts/src/audit_gate.rs::has_non_leading_deviations_selector`
    fail-closed without quote-swallowing, closing Windows trailing-backslash
    (`"C:\\Temp\\"`), `/regex/`, and comment bypasses.
    """
    return _has_non_leading_deviations_selector_stripped(strip_npl_comments(q))


def check_npl_query(name: str, q: str, dataset: str) -> list[str]:
    cleaned = strip_npl_comments(q)
    if dataset == "events":
        problems = check_events_query(name, cleaned)
    elif dataset == "deviations":
        problems = check_deviations_query(name, cleaned)
    else:
        problems = []
    if LEADING_DATASET_RE.match(cleaned):
        problems.append(
            f"pivot `{name}` starts with a Search `dataset=` selector; set the `dataset:` field instead"
        )
    if _has_non_leading_deviations_selector_stripped(cleaned):
        problems.append(
            f"pivot `{name}` embeds inline `dataset=deviations` inside a subsearch; "
            "the hunts audit gate refuses non-leading deviations selectors — "
            "use a dedicated `dataset: deviations` pivot instead"
        )
    search = strip_quoted(cleaned)
    # `where a=b` compares field a with the TEXT "b": two-field compares go in eval.
    for m in re.finditer(r"\|\s*where\s+([^|]+)", search, re.I):
        for c in re.finditer(r"\b([a-z_][\w.]*)\s*(==|!=|=)\s*([a-z_][\w.]*)\b", m.group(1), re.I):
            if c.group(3).lower() not in ("and", "or", "not", "true", "false", "null"):
                problems.append(
                    f"pivot `{name}` compares `{c.group(1)}` with `{c.group(3)}` in where, which reads the second as text; "
                    "compare fields in eval (`eval same=if(a==b, 1, 0) | where same=1`)"
                )
    return problems


def check_events_query(name: str, q: str) -> list[str]:
    problems = []
    search = strip_quoted(q)
    # Names the query defines itself (`... AS bytes_out`, `eval x=...`) are
    # result columns, not field references.
    aliases = {a.lower() for a in re.findall(r"\bAS\s+([A-Za-z_][A-Za-z0-9_]*)", search, re.I)}
    aliases |= {a.lower() for a in re.findall(r"\|\s*eval\s+([A-Za-z_][A-Za-z0-9_]*)\s*=", search, re.I)}
    for m in FIELD_TOKEN_RE.finditer(search):
        token = m.group(1)
        if token.lower() in UDM_FIELDS and token.lower() not in aliases:
            problems.append(f"pivot `{name}` uses `{token}`, a legacy UDM name and not an OCSF column; hunts are OCSF only")
    banned = re.search(r"\|\s*(ai|inputlookup|join|append|transaction|sequence|output)\b", q)
    if banned:
        problems.append(f"pivot `{name}` uses `{banned.group(1)}`, which a deterministic pivot may not")
    return problems


def check_deviations_query(name: str, q: str) -> list[str]:
    problems = []
    search = strip_quoted(q)
    aliases = {a.lower() for a in re.findall(r"\bAS\s+([A-Za-z_][A-Za-z0-9_]*)", search, re.I)}
    aliases |= {a.lower() for a in re.findall(r"\|\s*eval\s+([A-Za-z_][A-Za-z0-9_]*)\s*=", search, re.I)}
    for m in DOTTED_FIELD_TOKEN_RE.finditer(search):
        token = m.group(1).lower()
        if token in DEVIATIONS_BANNED_FIELDS and token not in aliases:
            problems.append(
                f"deviations pivot `{name}` references `{token}`, which is banned on dataset=deviations "
                "(use reproducible statistical fields like deviation.surprise_bits)"
            )
        elif token in DEVIATIONS_UNPREFIXED_FIELDS and token not in aliases:
            problems.append(
                f"deviations pivot `{name}` uses unprefixed `{token}`; dataset=deviations requires `deviation.{token}`"
            )
    banned = re.search(r"\|\s*(ai|inputlookup|join|append|transaction|sequence|output)\b", q)
    if banned:
        problems.append(f"pivot `{name}` uses `{banned.group(1)}`, which a deterministic pivot may not")
    return problems


def warn_events_query(name: str, q: str) -> list[str]:
    warnings = []
    search = strip_quoted(q).split("|", 1)[0]
    if not re.search(r"\bclass_uid\s*(=|IN\b)", search, re.I):
        warnings.append(f"pivot `{name}` does not filter on class_uid; make sure it is cheap over the whole window")
    return warnings


def validate_required_fields(value, context: str, errors: list[str], file: str) -> None:
    if value is None:
        return
    if not isinstance(value, list):
        fail(errors, file, f"{context} must be a list of OCSF field paths")
        return
    seen: set[str] = set()
    for entry in value:
        if not isinstance(entry, str):
            fail(errors, file, f"{context} entries must be strings")
            continue
        norm = entry.strip().lower()
        if not norm or len(norm) > MAX_REQUIRED_FIELD_LEN or not REQUIRED_FIELD_RE.match(norm):
            fail(
                errors,
                file,
                f"{context} entry `{entry}` must be 1..={MAX_REQUIRED_FIELD_LEN} characters of [a-z0-9_.-]",
            )
            continue
        seen.add(norm)
    if len(seen) > MAX_REQUIRED_FIELDS:
        fail(errors, file, f"{context} may contain at most {MAX_REQUIRED_FIELDS} unique entries")


def validate_charter(value, errors: list[str], file: str) -> None:
    if value is None:
        return
    if not isinstance(value, dict):
        fail(errors, file, "`charter` must be a mapping of text sections")
        return
    unknown = set(value) - CHARTER_SECTIONS
    if unknown:
        fail(errors, file, f"`charter` has unknown section(s) {sorted(unknown)}")
    total = 0
    for key, text in value.items():
        if key not in CHARTER_SECTIONS or text is None:
            continue
        if not isinstance(text, str):
            fail(errors, file, f"charter.{key} must be a string")
            continue
        trimmed = text.strip()
        if len(trimmed) > MAX_CHARTER_SECTION_CHARS:
            fail(errors, file, f"charter.{key} exceeds {MAX_CHARTER_SECTION_CHARS} characters")
        total += len(trimmed)
    if total > MAX_CHARTER_TOTAL_CHARS:
        fail(errors, file, f"`charter` total length ({total}) exceeds {MAX_CHARTER_TOTAL_CHARS} characters")


def check_lead_entities(body: str, errors: list[str], file: str) -> None:
    lines = body.split("\n")
    i = 0
    while i < len(lines):
        if lines[i].startswith("/lead:"):
            block_lines = []
            i += 1
            while i < len(lines):
                ln = lines[i]
                if ln.startswith("  "):
                    block_lines.append(ln)
                    i += 1
                elif ln.strip() == "":
                    if i + 1 < len(lines) and lines[i + 1].startswith("  "):
                        block_lines.append(ln)
                        i += 1
                    else:
                        break
                else:
                    break
            entity_val = None
            for bl in block_lines:
                m = re.match(r"^  entity:\s*(.+?)\s*$", bl)
                if m:
                    entity_val = m.group(1).strip().strip("\"'").lower()
                    break
            if entity_val is None:
                fail(
                    errors,
                    file,
                    f"/lead step is missing `entity:` (must be one of {sorted(CANONICAL_LEAD_ENTITY_TYPES)})",
                )
            elif entity_val not in CANONICAL_LEAD_ENTITY_TYPES:
                fail(
                    errors,
                    file,
                    f"/lead `entity: {entity_val}` is illegal under hunt_leads_entity_type_check; "
                    f"must be one of {sorted(CANONICAL_LEAD_ENTITY_TYPES)}",
                )
        else:
            i += 1


def check_file(path: Path, errors: list[str]) -> list[dict]:
    file = path.name
    text = path.read_text(encoding="utf-8")
    raw_fm, body = split_frontmatter(text)
    if raw_fm is None:
        fail(errors, file, "no YAML frontmatter")
        return []
    try:
        fm = yaml.safe_load(raw_fm) or {}
    except yaml.YAMLError as e:
        fail(errors, file, f"frontmatter does not parse: {e}")
        return []
    if fm.get("kind") != "hunt":
        fail(errors, file, "frontmatter must declare kind: hunt")
        return []
    for key in ("title", "subtitle", "category"):
        if not fm.get(key):
            fail(errors, file, f"missing `{key}`")
    if fm.get("category") and str(fm["category"]).strip() not in CATEGORIES:
        fail(errors, file, f"category `{fm['category']}` is not one of {sorted(CATEGORIES)}")
    if "enabled" in fm:
        fail(errors, file, "`enabled` has no effect: a synced hunt always lands disabled; remove it")

    steps = STEP_RE.findall(body)
    if not any(s in ("query", "baseline") for s in steps):
        fail(errors, file, "the body needs an opening /query or /baseline step")
    for s in steps:
        if s in ("decision", "review", "action"):
            fail(errors, file, f"/{s} is not available to hunts")
    check_lead_entities(body, errors, file)

    if fm.get("lookback_window") is not None:
        minutes = lookback_minutes(str(fm["lookback_window"]))
        if minutes is None:
            fail(errors, file, f"lookback_window `{fm['lookback_window']}` must look like 15m, 24h or 7d")
        elif minutes > MAX_LOOKBACK_MINUTES:
            fail(errors, file, "lookback_window exceeds the 30d ceiling")
    if fm.get("mitre_technique") and not TECHNIQUE_RE.match(str(fm["mitre_technique"]).upper()):
        fail(errors, file, f"mitre_technique `{fm['mitre_technique']}` is not an ATT&CK id")
    if fm.get("mitre_tactic") and not TACTIC_RE.match(str(fm["mitre_tactic"]).lower()):
        fail(errors, file, f"mitre_tactic `{fm['mitre_tactic']}` is not a tactic shortname")

    validate_required_fields(fm.get("required_fields"), "required_fields", errors, file)
    validate_charter(fm.get("charter"), errors, file)

    budget = fm.get("budget") or {}
    for key, value in budget.items():
        if key not in CEILINGS:
            fail(errors, file, f"budget.{key} is not a budget field")
            continue
        if not isinstance(value, int) or value <= 0:
            fail(errors, file, f"budget.{key} must be a positive integer")
        elif value > CEILINGS[key]:
            fail(errors, file, f"budget.{key} {value} exceeds the ceiling {CEILINGS[key]}")

    hyp = fm.get("hypothesis")
    if not isinstance(hyp, str) or not hyp.strip():
        fail(errors, file, "missing `hypothesis`")
    elif len(hyp.strip()) > MAX_HYPOTHESIS_CHARS:
        fail(errors, file, f"hypothesis exceeds {MAX_HYPOTHESIS_CHARS} characters")

    rw = fm.get("risk_weight")
    if rw is not None and (not isinstance(rw, int) or not 1 <= rw <= 10):
        fail(errors, file, "risk_weight must be an integer 1..10")
    sev = fm.get("default_severity")
    if sev is not None and str(sev).strip().lower() not in SEVERITIES - {"critical"}:
        fail(errors, file, "default_severity must be high, medium, low or info (critical is set in the product)")
    if "escalation_mode" in fm:
        fail(errors, file, "`escalation_mode` is chosen in the product, never by a file; remove it")

    pivots = fm.get("pivots")
    if not isinstance(pivots, list) or not pivots:
        fail(errors, file, "missing `pivots` (1 to 12)")
        return []
    if len(pivots) > MAX_PIVOTS:
        fail(errors, file, f"at most {MAX_PIVOTS} pivots")
    seen = set()
    roles = set()
    out = []
    for i, p in enumerate(pivots, 1):
        if not isinstance(p, dict):
            fail(errors, file, f"pivot #{i} is not a mapping")
            continue
        unknown = set(p) - {"name", "role", "query", "scorer", "dataset", "sources", "required_fields"}
        if unknown:
            fail(errors, file, f"pivot #{i} has unknown keys {sorted(unknown)}")
        name = str(p.get("name", "")).strip().lower()
        if not PIVOT_NAME_RE.match(name):
            fail(errors, file, f"pivot #{i} name `{p.get('name')}` must be 1-64 of a-z, 0-9, _ or -")
        if name in seen:
            fail(errors, file, f"pivot name `{name}` is used twice")
        seen.add(name)
        role = p.get("role")
        if role not in ("coverage", "discovery"):
            fail(errors, file, f"pivot `{name}` role must be coverage or discovery")
        roles.add(role)
        dataset = p.get("dataset", "events")
        if dataset not in DATASETS:
            fail(errors, file, f"pivot `{name}` dataset must be one of {sorted(DATASETS)}")
        validate_required_fields(p.get("required_fields"), f"pivot `{name}` required_fields", errors, file)
        q = str(p.get("query", "")).strip()
        if not q:
            fail(errors, file, f"pivot `{name}` has an empty query")
        if len(q) > MAX_PIVOT_QUERY_CHARS:
            fail(errors, file, f"pivot `{name}` query exceeds {MAX_PIVOT_QUERY_CHARS} characters")
        sql = bool(re.match(r"\s*(select|with)\b", q, re.I))
        if sql and dataset != "signals":
            problems = [f"pivot `{name}` must be nPL (only a legacy signals pivot may be SQL)"]
        elif sql:
            problems = check_signals_query(name, q)
            print(f"WARN  {file}: pivot `{name}` is legacy SQL; author it in nPL so analysts can read it")
        else:
            problems = check_npl_query(name, q, dataset)
        for problem in problems:
            fail(errors, file, problem)
        if dataset == "events" and not sql:
            for w in warn_events_query(name, strip_npl_comments(q)):
                print(f"WARN  {file}: {w}")
        scorer = p.get("scorer")
        if scorer is not None:
            if not isinstance(scorer, dict) or set(scorer) - {"method", "field", "threshold"}:
                fail(errors, file, f"pivot `{name}` scorer must be {{method, field, threshold}}")
            else:
                method = scorer.get("method")
                t = scorer.get("threshold")
                if method not in ("zscore", "iqr", "rare"):
                    fail(errors, file, f"pivot `{name}` scorer method must be zscore, iqr or rare")
                if not SCORER_FIELD_RE.match(str(scorer.get("field", ""))):
                    fail(errors, file, f"pivot `{name}` scorer field is invalid")
                if not isinstance(t, (int, float)) or (
                    method in ("zscore", "iqr") and not 0 < t <= 100
                ) or (method == "rare" and not 1 <= t <= 1_000_000):
                    fail(errors, file, f"pivot `{name}` scorer threshold {t} is out of range")
        out.append({"name": name, "dataset": dataset, "query": q, "sources": p.get("sources", [])})
    if "discovery" not in roles:
        fail(errors, file, "at least one pivot must have role: discovery")
    return out


def live_compile(file: str, pivots: list[dict], errors: list[str]) -> None:
    url = os.environ.get("NANO_VALIDATE_URL")
    token = os.environ.get("NANO_VALIDATE_TOKEN")
    if not url or not token:
        return
    for p in pivots:
        body = json.dumps({"query": p["query"], "dataset": p["dataset"], "sources": p["sources"]}).encode()
        req = urllib.request.Request(
            url.rstrip("/") + "/api/hunts/pivots/validate",
            data=body,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                verdict = json.load(resp)
        except (urllib.error.URLError, ValueError) as e:
            fail(errors, file, f"pivot `{p['name']}` could not be validated on {url}: {e}")
            continue
        if not verdict.get("ok"):
            msgs = "; ".join(e.get("message", "") for e in verdict.get("errors", []))
            fail(errors, file, f"pivot `{p['name']}` does not compile: {msgs}")


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "hunts")
    files = sorted(f for f in root.glob("*.md") if f.name != "README.md")
    errors: list[str] = []
    total = 0
    for f in files:
        pivots = check_file(f, errors)
        total += len(pivots)
        live_compile(f.name, pivots, errors)
    for e in errors:
        print(f"ERROR {e}")
    print(f"{len(files)} hunts, {total} pivots, {len(errors)} problem(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
