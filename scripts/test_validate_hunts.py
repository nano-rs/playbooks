#!/usr/bin/env python3
"""Unit tests for scripts/validate_hunts.py."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import validate_hunts as vh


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

    def test_preserves_urls_globs_and_quoted_strings_with_literal_backslashes(self) -> None:
        self.assertEqual(
            vh.strip_npl_comments('http_request.url.url_string=http://example.com/path/*'),
            'http_request.url.url_string=http://example.com/path/*',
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

    def test_check_file_rejects_inline_and_commented_leading_deviations(self) -> None:
        inline_doc = """---
kind: hunt
title: "Test Hunt"
subtitle: "Sub"
category: endpoint
hypothesis: "Test hypothesis."
pivots:
  - name: bad_subsearch
    role: discovery
    query: 'class_uid=1007 device.hostname IN [dataset=deviations deviation.surprise_bits>=6.0 | return deviation.subject] | head 50'
---
# Test Hunt

/query: seed
  note: "seed"
"""
        leading_doc = """---
kind: hunt
title: "Test Hunt"
subtitle: "Sub"
category: endpoint
hypothesis: "Test hypothesis."
pivots:
  - name: bad_leading
    role: discovery
    query: '/* c */dataset = deviations | stats count'
---
# Test Hunt

/query: seed
  note: "seed"
"""
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "inline.md"
            p1.write_text(inline_doc, encoding="utf-8")
            e1: list[str] = []
            vh.check_file(p1, e1)
            self.assertTrue(any("inline `dataset=deviations`" in e for e in e1), e1)

            p2 = Path(tmp) / "leading.md"
            p2.write_text(leading_doc, encoding="utf-8")
            e2: list[str] = []
            vh.check_file(p2, e2)
            self.assertTrue(any("starts with a Search `dataset=` selector" in e for e in e2), e2)


if __name__ == "__main__":
    unittest.main()
