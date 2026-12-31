#!/usr/bin/env python3
"""Unit tests for scripts/validate_hunts.py."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import validate_hunts as vh


def _make_hunt_doc(query: str, name: str = "test_pivot") -> str:
    return f"""---
kind: hunt
title: "Test Hunt"
subtitle: "Sub"
category: endpoint
hypothesis: "Test hypothesis."
pivots:
  - name: {name}
    role: discovery
    query: {json.dumps(query)}
---
# Test Hunt

/query: seed
  note: "seed"
"""


class StripNplCommentsTests(unittest.TestCase):
    def test_strips_line_and_block_comments_at_boundaries(self) -> None:
        self.assertEqual(
            vh.strip_npl_comments("/* lead */dataset=deviations | stats count").strip(),
            "dataset=deviations | stats count",
        )
        self.assertEqual(
            vh.strip_npl_comments("// line comment\nclass_uid=1007 /* mid */ | stats count"),
            " \nclass_uid=1007   | stats count",
        )
        # Adjacent block/line comments with no whitespace between them leave the
        # second comment unstripped on a single pass (matching parser.rs).
        self.assertEqual(
            vh.strip_npl_comments("/* a *//* b */ dataset=deviations | stats count"),
            " /* b */ dataset=deviations | stats count",
        )
        self.assertEqual(
            vh.strip_npl_comments("/* a */// b\ndataset=deviations | stats count"),
            " // b\ndataset=deviations | stats count",
        )

    def test_preserves_urls_globs_escaped_unmapped_keys_and_literal_backslashes(self) -> None:
        self.assertEqual(
            vh.strip_npl_comments("http_request.url.url_string=http://example.com/path/*"),
            "http_request.url.url_string=http://example.com/path/*",
        )
        self.assertEqual(
            vh.strip_npl_comments("http_request.url.url_string=https://example.com/path/*"),
            "http_request.url.url_string=https://example.com/path/*",
        )
        self.assertEqual(
            vh.strip_npl_comments('message="/* keep */ // keep"'),
            'message="/* keep */ // keep"',
        )
        # NAN-1157: backslashes inside quotes are literal, so trailing `\`
        # closes `"C:\Temp\"` and the comment after it is stripped.
        self.assertEqual(
            vh.strip_npl_comments(r'process.file.path="C:\Temp\" /* drop */ | stats count'),
            r'process.file.path="C:\Temp\"   | stats count',
        )
        # NAN-6307: glued `unmapped."foo\"bar"` keys step over `\"` verbatim so
        # subsequent quoted values (`" /* "`, `" // "`) do not invert quote state.
        for q in (
            'unmapped."foo\\"bar"=" /* " device.hostname IN [dataset=deviations | return deviation.subject]',
            'unmapped."foo\\"bar"=" // " device.hostname IN [dataset=deviations | return deviation.subject]',
        ):
            with self.subTest(query=q):
                self.assertEqual(vh.strip_npl_comments(q), q)


class NonLeadingDeviationsSelectorTests(unittest.TestCase):
    def test_rejects_inline_deviations_subsearch_variants(self) -> None:
        bad_queries = [
            'class_uid=1007 device.hostname IN [dataset=deviations deviation.surprise_bits>=6.0 | return deviation.subject]',
            'class_uid=1007 device.hostname IN [dataset=deviation deviation.surprise_bits>=6.0 | return deviation.subject]',
            'class_uid=1007 device.hostname IN [dataset="deviations" deviation.surprise_bits>=6.0 | return deviation.subject]',
            "class_uid=1007 device.hostname IN [dataset='deviations' deviation.surprise_bits>=6.0 | return deviation.subject]",
            'class_uid=1007 device.hostname IN [dataset="deviation" | return deviation.subject]',
            "class_uid=1007 device.hostname IN [dataset='deviation' | return deviation.subject]",
            'class_uid=1007 device.hostname IN [search DATASET=DEVIATIONS | return deviation.subject]',
            'class_uid=1007 device.hostname IN [dataset = deviations | return deviation.subject]',
            'class_uid=1007 (dataset=deviations)',
            '[dataset=deviations | return deviation.subject]',
            'class_uid=1007 | append [dataset=deviations | stats count]',
            'class_uid=1007 | join device.hostname [dataset=deviations | rename deviation.subject AS device.hostname]',
            # NAN-1157 Windows trailing-backslash bypass closed:
            r'class_uid=1007 process.file.path="C:\Temp\" device.hostname IN [dataset=deviations | return deviation.subject] | eval x="y"',
            # /regex/ literal with unbalanced quote bypass closed:
            'class_uid=1007 process.cmd_line=/foo"bar/ device.hostname IN [dataset=deviations | return deviation.subject] | eval x="y"',
            # Comments before/around inline subsearch:
            'class_uid=1007 /* note */ device.hostname IN [dataset=deviations | return deviation.subject]',
            'class_uid=1007 // note\ndevice.hostname IN [dataset=deviations | return deviation.subject]',
            # Single-pass comment stripping parity (no double-strip bypass):
            '/* a *//* b */ dataset=deviations | stats count',
            '/* a */// b\ndataset=deviations | stats count',
            'class_uid=1007 /* a *//* unclosed\ndevice.hostname IN [dataset=deviations | return deviation.subject]',
            # NAN-6307 unmapped escaped-key parity (no quote-state inversion):
            'unmapped."foo\\"bar"=" /* " device.hostname IN [dataset=deviations | return deviation.subject]',
            'unmapped."foo\\"bar"=" // " device.hostname IN [dataset=deviations | return deviation.subject]',
            # Exact fail-closed parity with nanosiem-hunts/src/audit_gate.rs:
            'class_uid=1007 message="foo dataset=deviations bar"',
            'class_uid=1007 message="escaped \\" dataset=deviations still quoted"',
            'class_uid=1007 message=\'nested dataset="deviations" literal\'',
        ]
        for q in bad_queries:
            with self.subTest(query=q):
                self.assertTrue(vh.has_non_leading_deviations_selector(q))
                for ds in ("events", "deviations", "signals", "risk"):
                    problems = vh.check_npl_query("p", q, ds)
                    self.assertTrue(
                        any("inline `dataset=deviations`" in p for p in problems),
                        f"expected inline deviations error for dataset={ds}, got {problems}",
                    )

    def test_allows_safe_literals_comments_and_signals_subsearches(self) -> None:
        good_queries = [
            'class_uid=1007 process.cmd_line="dataset=deviations"',
            'class_uid=1007 | eval x="dataset=deviations"',
            'class_uid=1007 message="dataset=deviations is mentioned here"',
            "class_uid=1007 message='dataset=deviation inside single quotes'",
            'id IN [dataset=signals risk_entity!="" | return matched_log_id] | table id, timestamp | head 100',
            'class_uid=1007 process.cmd_line=*dataset=deviations* | stats count by device.hostname',
            'class_uid=1007 my_dataset=deviations | stats count by device.hostname',
            'class_uid=1007 dataset=deviations_v2 | stats count by device.hostname',
            'class_uid=1007 /* dataset=deviations */ | stats count by device.hostname',
            'class_uid=1007 // dataset=deviations\n| stats count by device.hostname',
        ]
        for q in good_queries:
            with self.subTest(query=q):
                self.assertFalse(vh.has_non_leading_deviations_selector(q))
                problems = vh.check_npl_query("p", q, "events")
                self.assertFalse(
                    any("inline `dataset=deviations`" in p for p in problems),
                    f"unexpected inline deviations error: {problems}",
                )

    def test_leading_selector_parity_and_direct_check_npl_query(self) -> None:
        self.assertFalse(vh.has_non_leading_deviations_selector("dataset=deviations | stats count"))
        self.assertFalse(vh.has_non_leading_deviations_selector('  dataset="deviations" | stats count'))
        self.assertFalse(vh.has_non_leading_deviations_selector("/* c */dataset=deviations | stats count"))
        self.assertTrue(
            vh.has_non_leading_deviations_selector(
                "dataset=deviations x IN [dataset=deviations | return deviation.subject]"
            )
        )
        # Direct check_npl_query rejects leading dataset= on events (with or without leading comment)
        for q in (
            "dataset=deviations | stats count",
            "/* c */dataset=deviations | stats count",
            "// c\ndataset=deviations | stats count",
        ):
            with self.subTest(query=q):
                problems = vh.check_npl_query("p", q, "events")
                self.assertTrue(
                    any("starts with a Search `dataset=` selector" in p for p in problems),
                    problems,
                )

    def test_check_file_rejects_inline_comment_and_unmapped_bypass_cases(self) -> None:
        inline_cases = [
            'class_uid=1007 device.hostname IN [dataset=deviations deviation.surprise_bits>=6.0 | return deviation.subject] | head 50',
            '/* a *//* b */ dataset=deviations | stats count',
            '/* a */// b\ndataset=deviations | stats count',
            'class_uid=1007 /* a *//* unclosed\ndevice.hostname IN [dataset=deviations | return deviation.subject]',
            'unmapped."foo\\"bar"=" /* " device.hostname IN [dataset=deviations | return deviation.subject]',
            'unmapped."foo\\"bar"=" // " device.hostname IN [dataset=deviations | return deviation.subject]',
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for idx, q in enumerate(inline_cases):
                with self.subTest(case=idx, query=q):
                    p = Path(tmp) / f"inline_{idx}.md"
                    p.write_text(_make_hunt_doc(q, f"bad_{idx}"), encoding="utf-8")
                    errs: list[str] = []
                    vh.check_file(p, errs)
                    self.assertTrue(any("inline `dataset=deviations`" in e for e in errs), errs)

            p_lead = Path(tmp) / "leading.md"
            p_lead.write_text(_make_hunt_doc("/* c */dataset = deviations | stats count", "bad_leading"), encoding="utf-8")
            e_lead: list[str] = []
            vh.check_file(p_lead, e_lead)
            self.assertTrue(any("starts with a Search `dataset=` selector" in e for e in e_lead), e_lead)


if __name__ == "__main__":
    unittest.main()
