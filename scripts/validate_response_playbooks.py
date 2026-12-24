#!/usr/bin/env python3
"""Validate all response playbooks against nano runtime, OCSF/nPL, and SOAR bridge rules.

Mirrors nanosiem-core (`playbooks::frontmatter`, `playbooks::parser`,
`playbooks::runtime`) and nanosiem-enterprise (`soar::flow::playbook`) so a
broken template token, legacy field name, unquoted nPL interpolation, invalid
SOAR action parameter, or decision option collision fails CI:

  * YAML frontmatter parses, declares `kind: response`, valid `category`,
    valid `scope` (`tenant` | `environment`), and non-empty `match_signals`;
  * `danger_policy` never marks `"action:high": auto`;
  * every `{{ ... }}` token uses only the 9 canonical `EntityExtractor` types
    (`entity.<type>` / `entities.<type>`) or valid `event.*` / `alert.*` /
    `case.*` / `rule.*` / `source_type` paths (with optional helpers
    `lower`, `upper`, `default`, `join`), never `event.ts` or arithmetic;
  * every `/query:` and `/pivot:` `where:` clause filters on `class_uid`,
    double-quotes string template interpolations, avoids `IN {{...}}`, avoids
    legacy/non-OCSF fields (`sender`, `recipient`, `app_id`, `owner`, `event`,
    and UDM columns), and widens `class_uid = 4001` host predicates to include
    `src_endpoint.hostname`;
  * every `/decision:` block parses as strict YAML, defines an explicit `id:`,
    uses only valid decision keys, has non-empty string options with zero
    `normalize_answer` collisions, and validates `note_required_on` keys;
  * every `/action:` block parses as strict YAML, uses only `MAPPED_ACTION_KEYS`
    (no `body`, `per`, `template`), never sets `require_approval: false`, and
    every `when:` clause references a prior unconditional decision and valid
    option answer key(s).

Usage: python3 scripts/validate_response_playbooks.py [repo-root]
"""

from __future__ import annotations

import re
import shlex
import sys
from pathlib import Path

import yaml

CATEGORIES = ("cloud", "data", "email", "endpoint", "identity", "network")
SCOPES = {"tenant", "environment"}
DANGER_POLICY_VALUES = {"approval", "manual", "auto"}
VALID_ENTITY_TYPES = {"user", "host", "ip", "domain", "hash", "url", "file", "process", "email"}
VALID_CASE_KEYS = {"id", "title", "severity"}
VALID_RULE_KEYS = {"id", "name", "severity"}
VALID_HELPERS = {"lower", "upper", "default", "join"}
MAPPED_ACTION_KEYS = {
    "id", "when", "kind", "danger", "connection", "inputs",
    "target", "reversible", "require_approval", "note",
}
DECISION_KEYS = {
    "id", "when", "options", "note_required_on", "note-required-on",
    "_suggested", "_suggested_confidence", "_auto_result", "hint",
}
STEP_KINDS = {"query", "pivot", "enrichment", "baseline", "lead", "decision", "action", "review", "note"}
LEGACY_NON_OCSF_FIELDS = {
    "sender", "recipient", "app_id", "owner", "event",
    "src_ip", "dest_ip", "src_host", "dest_host", "src_port", "dest_port", "user",
    "process_name", "command_line", "parent_process_name", "parent_command_line",
    "process_hash", "file_hash", "file_action", "auth_type", "auth_result",
    "event_id", "bytes_in", "bytes_out", "dvc_ip", "src_user", "dest_user",
    "user_agent", "http_method", "query_type",
}

TOKEN_RE = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")
STEP_HEADER_RE = re.compile(r"^/([a-z]+):\s*(.*)$")
IDENT_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
PATH_SEGMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\[\d+\])*$")
NORMALIZE_SEP_RE = re.compile(r"\s*[·—-]\s*")
WHEN_IN_RE = re.compile(r"^([\w-]+)\s+in\s+\[(.+)\]$")
WHEN_EQ_RE = re.compile(r"^([\w-]+)\s*==?\s*(.+)$")
FIELD_TOKEN_RE = re.compile(
    r"(?<![\w.`\"'])([a-z_][a-z0-9_]*)(?=\s*(=|!=|<|>|\bIN\b|\bCONTAINS\b|\bSTARTSWITH\b))",
    re.I,
)
MAX_GUIDANCE_CHARS = 3000


def fail(errors: list[str], file: str, msg: str) -> None:
    errors.append(f"{file}: {msg}")


def split_frontmatter(text: str):
    text = text.lstrip("\ufeff")
    if not text.startswith("---"):
        return None, text
    lines = text.split("\n")
    for i in range(1, len(lines)):
        if lines[i].rstrip("\r") in ("---", "..."):
            return "\n".join(lines[1:i]), "\n".join(lines[i + 1 :])
    return None, text


def normalize_answer(s: str) -> str:
    trimmed = s.strip()
    parts = NORMALIZE_SEP_RE.split(trimmed)
    return (parts[0] if parts else trimmed).strip().lower()


def strip_quotes(s: str) -> str:
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        return s[1:-1]
    return s


def parse_when(raw: str):
    s = raw.strip()
    m = WHEN_IN_RE.match(s)
    if m:
        vals = [strip_quotes(v.strip()) for v in m.group(2).split(",") if v.strip()]
        return (m.group(1), "in", vals) if vals else None
    m = WHEN_EQ_RE.match(s)
    if m:
        val = strip_quotes(m.group(2).strip())
        return (m.group(1), "=", [val]) if val else None
    return None


def validate_path(raw: str, file: str, errors: list[str]) -> None:
    p = raw.strip()
    if not p:
        fail(errors, file, "empty template path")
        return
    if any(ch in p for ch in ("+", "-", "*", "/", " ")):
        fail(errors, file, f"invalid arithmetic or whitespace in template path `{{{{{raw}}}}}`")
        return
    parts = p.split(".")
    for seg in parts:
        if not PATH_SEGMENT_RE.match(seg):
            fail(errors, file, f"malformed path segment `{seg}` in `{{{{{raw}}}}}`")
            return
    root = parts[0].split("[", 1)[0]
    rest = [s.split("[", 1)[0] for s in parts[1:]]

    if root in ("entity", "entities"):
        if not rest:
            fail(errors, file, f"`{{{{{raw}}}}}` missing entity type")
        elif rest[0] not in VALID_ENTITY_TYPES:
            fail(
                errors,
                file,
                f"invalid entity key `{root}.{rest[0]}` (allowed: {sorted(VALID_ENTITY_TYPES)})",
            )
    elif root == "event":
        if not rest:
            fail(errors, file, f"`{{{{{raw}}}}}` missing OCSF field path")
        elif rest[0] == "ts":
            fail(errors, file, f"forbidden `{{{{{raw}}}}}` token (use `window:` instead of event.ts)")
    elif root == "case":
        if not rest or rest[0] not in VALID_CASE_KEYS:
            fail(errors, file, f"invalid case key in `{{{{{raw}}}}}`")
    elif root == "rule":
        if not rest or rest[0] not in VALID_RULE_KEYS:
            fail(errors, file, f"invalid rule key in `{{{{{raw}}}}}`")
    elif root == "alert":
        if not rest:
            fail(errors, file, f"`{{{{{raw}}}}}` missing alert field")
        elif rest[0] == "ts":
            fail(errors, file, f"forbidden `{{{{{raw}}}}}` token")
    elif root == "source_type":
        if rest:
            fail(errors, file, f"`source_type` takes no subfields in `{{{{{raw}}}}}`")
    else:
        fail(errors, file, f"unknown template namespace `{root}` in `{{{{{raw}}}}}`")


def validate_tokens(text: str, file: str, errors: list[str]) -> None:
    for m in TOKEN_RE.finditer(text):
        body = m.group(1).strip()
        try:
            toks = shlex.split(body, posix=False)
        except ValueError as e:
            fail(errors, file, f"malformed template `{{{{{body}}}}}`: {e}")
            continue
        if not toks:
            fail(errors, file, "empty `{{}}` template")
            continue
        idx = 0
        helper = None
        if toks[0] in VALID_HELPERS:
            helper = toks[0]
            idx = 1
        if idx >= len(toks):
            fail(errors, file, f"helper `{helper}` missing path in `{{{{{body}}}}}`")
            continue
        if any(t in ("+", "-", "*", "/") for t in toks[idx:]):
            fail(errors, file, f"unsupported arithmetic in template `{{{{{body}}}}}`")
            continue
        validate_path(toks[idx], file, errors)
        for arg in toks[idx + 1 :]:
            if arg.startswith('"') and arg.endswith('"') and len(arg) >= 2:
                continue
            validate_path(arg, file, errors)


def check_where_clause(where: str, step_label: str, file: str, errors: list[str]) -> None:
    # 1. class_uid filter required
    if not re.search(r"\bclass_uid\s*(=|IN\b)", where, re.I):
        fail(errors, file, f"step `{step_label}` `where:` is missing a `class_uid` filter")

    # 2. Invalid unparenthesized `IN {{...}}`
    if re.search(r"\bIN\s+\{\{", where, re.I):
        fail(errors, file, f"step `{step_label}` `where:` uses invalid `IN {{{{...}}}}` syntax")

    # 3. Every {{...}} inside where: must sit inside double quotes
    in_dq = False
    i = 0
    while i < len(where):
        ch = where[i]
        if ch == "\\" and in_dq and i + 1 < len(where):
            i += 2
            continue
        if ch == '"':
            in_dq = not in_dq
            i += 1
            continue
        if where[i : i + 2] == "{{" and not in_dq:
            end = where.find("}}", i + 2)
            tok = where[i : (end + 2 if end != -1 else len(where))]
            fail(errors, file, f"step `{step_label}` `where:` has unquoted template `{tok}`")
            i = end + 2 if end != -1 else len(where)
            continue
        i += 1

    # 4. Reject legacy / non-OCSF bare field names outside double quotes
    stripped = re.sub(r'"(?:[^"\\]|\\.)*"', '""', where)
    for m in FIELD_TOKEN_RE.finditer(stripped):
        field = m.group(1).lower()
        if field in LEGACY_NON_OCSF_FIELDS:
            fail(
                errors,
                file,
                f"step `{step_label}` `where:` uses legacy/non-OCSF field `{m.group(1)}`",
            )

    # 5. Widen class_uid = 4001 host filters to include src_endpoint.hostname
    if re.search(r"\bclass_uid\s*=\s*4001\b", stripped) and "device.hostname" in stripped:
        if "src_endpoint.hostname" not in stripped:
            fail(
                errors,
                file,
                f"step `{step_label}` `where:` filters class_uid=4001 on device.hostname without src_endpoint.hostname",
            )


def extract_steps(body: str, file: str, errors: list[str]) -> list[tuple[str, str, list[str]]]:
    steps: list[tuple[str, str, list[str]]] = []
    lines = body.split("\n")
    cur: tuple[str, str, list[str]] | None = None
    for idx, line in enumerate(lines, 1):
        if len(line) > 8192:
            fail(errors, file, f"line {idx} exceeds 8192-char limit")
        stripped_leading = line.lstrip(" ")
        if stripped_leading.startswith("\t"):
            fail(errors, file, f"line {idx} uses tab indentation")
        m = STEP_HEADER_RE.match(line)
        if m and m.group(1) in STEP_KINDS:
            if cur is not None:
                steps.append(cur)
            cur = (m.group(1), m.group(2).strip(), [])
            continue
        if cur is not None:
            if line.startswith("  "):
                cur[2].append(line)
            elif line.strip() == "":
                nxt = lines[idx] if idx < len(lines) else ""
                if nxt.startswith("  "):
                    cur[2].append(line)
                else:
                    steps.append(cur)
                    cur = None
            else:
                steps.append(cur)
                cur = None
    if cur is not None:
        steps.append(cur)
    return steps


def check_duplicate_step_keys(block_lines: list[str], step_label: str, file: str, errors: list[str]) -> None:
    maps: list[tuple[int, set[str]]] = []
    for line in block_lines:
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        trimmed = line.strip()
        if trimmed.startswith("-") or ":" not in trimmed:
            continue
        key = trimmed.split(":", 1)[0].strip()
        if not key or not re.fullmatch(r"[A-Za-z0-9_-]+", key):
            continue
        while maps and maps[-1][0] > indent:
            maps.pop()
        if not maps or maps[-1][0] < indent:
            maps.append((indent, set()))
        if key in maps[-1][1]:
            fail(errors, file, f"step `{step_label}` has duplicate parameter `{key}`")
        maps[-1][1].add(key)


def parse_loose_kv(block_lines: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in block_lines:
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*(.*)$", line)
        if m:
            out[m.group(1)] = m.group(2).strip()
    return out


def check_file(path: Path, expected_category: str, errors: list[str]) -> int:
    rel = f"{path.parent.name}/{path.name}"
    text = path.read_text(encoding="utf-8")
    raw_fm, body = split_frontmatter(text)
    if raw_fm is None:
        fail(errors, rel, "missing YAML frontmatter")
        return 0
    try:
        fm = yaml.safe_load(raw_fm) or {}
    except yaml.YAMLError as e:
        fail(errors, rel, f"frontmatter does not parse: {e}")
        return 0
    if not isinstance(fm, dict):
        fail(errors, rel, "frontmatter must be a YAML mapping")
        return 0

    if fm.get("kind") != "response":
        fail(errors, rel, "frontmatter must declare `kind: response`")
    for key in ("title", "subtitle", "category"):
        if not fm.get(key):
            fail(errors, rel, f"missing `{key}` in frontmatter")
    cat = str(fm.get("category", "")).strip().lower()
    if cat != expected_category:
        fail(errors, rel, f"category `{cat}` does not match directory `{expected_category}`")

    scope = str(fm.get("scope", "")).strip().lower()
    if scope not in SCOPES:
        fail(errors, rel, f"scope `{fm.get('scope')}` must be one of {sorted(SCOPES)}")

    signals = fm.get("match_signals")
    if not isinstance(signals, list) or not signals or any(not isinstance(s, str) or not s.strip() for s in signals):
        fail(errors, rel, "frontmatter `match_signals` must be a non-empty list of strings")

    dp = fm.get("danger_policy")
    if dp is not None:
        if not isinstance(dp, dict):
            fail(errors, rel, "`danger_policy` must be a mapping")
        else:
            for k, v in dp.items():
                val = str(v).strip().lower()
                if val not in DANGER_POLICY_VALUES:
                    fail(errors, rel, f"danger_policy `{k}: {v}` must be one of {sorted(DANGER_POLICY_VALUES)}")
            if str(dp.get("action:high", "")).strip().lower() == "auto":
                fail(errors, rel, 'danger_policy `"action:high": auto` is misleading (runtime enforces approval)')

    # Validate every {{ ... }} token across the body
    validate_tokens(body, rel, errors)

    # Bound check against Shadow Investigator 3,000-char guidance budget
    if len(body.strip()) > MAX_GUIDANCE_CHARS * 2:
        fail(errors, rel, f"playbook body is excessively long ({len(body.strip())} chars)")

    steps = extract_steps(body, rel, errors)
    if not steps:
        fail(errors, rel, "playbook contains no slash-command steps")
        return 0

    seen_ids: set[str] = set()
    decisions: dict[str, list[str]] = {}
    decision_count = 0

    for idx, (kind, label, block_lines) in enumerate(steps, 1):
        check_duplicate_step_keys(block_lines, label, rel, errors)
        raw_block = "\n".join(block_lines)

        if kind in ("query", "pivot"):
            kv = parse_loose_kv(block_lines)
            if "where" in kv:
                check_where_clause(kv["where"], label, rel, errors)
            if "group" in kv and kv["group"].lower().startswith("by "):
                fail(errors, rel, f"step `{label}` `group:` uses pseudo-syntax (`{kv['group']}`); list OCSF columns directly")

        elif kind == "decision":
            decision_count += 1
            try:
                params = yaml.safe_load(raw_block) if raw_block.strip() else {}
            except yaml.YAMLError as e:
                fail(errors, rel, f"/decision `{label}` is not strict YAML: {e}")
                continue
            if not isinstance(params, dict):
                fail(errors, rel, f"/decision `{label}` parameters must be a YAML mapping")
                continue
            unknown = set(params) - DECISION_KEYS
            if unknown:
                fail(errors, rel, f"/decision `{label}` has unsupported keys {sorted(unknown)}")
            step_id = params.get("id")
            if not isinstance(step_id, str) or not IDENT_RE.match(step_id):
                fail(errors, rel, f"/decision `{label}` must declare an explicit valid `id:` (e.g. `id: d1`)")
                step_id = f"d{decision_count}"
            if step_id in seen_ids:
                fail(errors, rel, f"duplicate step id `{step_id}`")
            seen_ids.add(step_id)

            opts = params.get("options")
            if not isinstance(opts, list) or not opts or len(opts) > 32:
                fail(errors, rel, f"/decision `{label}` must define 1..=32 list `options:`")
                continue
            norm_seen: dict[str, str] = {}
            opt_strs: list[str] = []
            for o in opts:
                if not isinstance(o, str) or not o.strip() or len(o) > 256:
                    fail(errors, rel, f"/decision `{label}` option `{o!r}` must be a 1..=256 byte string")
                    continue
                opt_strs.append(o)
                key = normalize_answer(o)
                if key in norm_seen:
                    fail(
                        errors,
                        rel,
                        f"/decision `{label}` option collision: `{norm_seen[key]}` and `{o}` both normalize to `{key}`",
                    )
                norm_seen[key] = o

            nro = params.get("note_required_on", params.get("note-required-on"))
            if nro is not None:
                if isinstance(nro, bool):
                    fail(
                        errors,
                        rel,
                        f'/decision `{label}` note_required_on parsed as YAML boolean `{nro}`; quote `"yes"` / `"no"`',
                    )
                elif not isinstance(nro, (str, list)):
                    fail(errors, rel, f"/decision `{label}` note_required_on must be a string or list")
                else:
                    raw_keys = nro if isinstance(nro, list) else [k.strip() for k in nro.split(",") if k.strip()]
                    for rk in raw_keys:
                        if not isinstance(rk, str):
                            fail(errors, rel, f"/decision `{label}` note_required_on item `{rk!r}` must be a string")
                            continue
                        nk = normalize_answer(rk)
                        if not any(normalize_answer(o) == nk or o == rk for o in opt_strs):
                            fail(
                                errors,
                                rel,
                                f"/decision `{label}` note_required_on `{rk}` does not match any offered option",
                            )

            if "when" not in params:
                decisions[step_id] = opt_strs

        elif kind == "action":
            try:
                params = yaml.safe_load(raw_block) if raw_block.strip() else {}
            except yaml.YAMLError as e:
                fail(errors, rel, f"/action `{label}` is not strict YAML: {e}")
                continue
            if not isinstance(params, dict):
                fail(errors, rel, f"/action `{label}` parameters must be a YAML mapping")
                continue
            unknown = set(params) - MAPPED_ACTION_KEYS
            if unknown:
                fail(errors, rel, f"/action `{label}` has unsupported keys {sorted(unknown)}")
            if "id" in params:
                sid = params["id"]
                if not isinstance(sid, str) or not IDENT_RE.match(sid) or sid in seen_ids:
                    fail(errors, rel, f"/action `{label}` has invalid or duplicate id `{sid}`")
                else:
                    seen_ids.add(sid)
            if not isinstance(params.get("kind"), str) or not params["kind"].strip():
                fail(errors, rel, f"/action `{label}` missing `kind:`")
            if "target" not in params and "inputs" not in params:
                fail(errors, rel, f"/action `{label}` must declare `target:` or `inputs:`")
            if params.get("require_approval") is False:
                fail(errors, rel, f"/action `{label}` sets misleading `require_approval: false`")
            when_raw = params.get("when")
            if when_raw is not None:
                parsed_when = parse_when(str(when_raw))
                if parsed_when is None:
                    fail(errors, rel, f"/action `{label}` has malformed `when: {when_raw}`")
                else:
                    ref_id, _, values = parsed_when
                    if ref_id not in decisions:
                        fail(
                            errors,
                            rel,
                            f"/action `{label}` `when:` references missing, later, or conditional decision `{ref_id}`",
                        )
                    else:
                        offered = decisions[ref_id]
                        for val in values:
                            nk = normalize_answer(val)
                            if not any(normalize_answer(o) == nk or o == val for o in offered):
                                fail(
                                    errors,
                                    rel,
                                    f"/action `{label}` `when:` value `{val}` does not match any option of `{ref_id}`",
                                )
            elif str(params.get("danger", "")).strip().lower() == "high":
                fail(errors, rel, f"high-danger /action `{label}` must declare a `when:` decision gate")

    return len(steps)


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent)
    files: list[tuple[Path, str]] = []
    for cat in CATEGORIES:
        d = root / cat
        if d.is_dir():
            for f in sorted(d.glob("*.md")):
                if f.name != "README.md":
                    files.append((f, cat))
    errors: list[str] = []
    total_steps = 0
    for path, cat in files:
        total_steps += check_file(path, cat, errors)
    for e in errors:
        print(f"ERROR {e}")
    print(f"{len(files)} response playbooks, {total_steps} steps, {len(errors)} problem(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
