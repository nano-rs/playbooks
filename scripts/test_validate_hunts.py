#!/usr/bin/env python3
"""Unit tests for scripts/validate_hunts.py."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import validate_hunts as vh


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
            'class_uid=1007 message="escaped \\\\ quote" device.hostname IN [dataset=deviations | return deviation.subject]',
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

    def test_allows_quoted_literals_and_signals_subsearches(self) -> None:
        good_queries = [
            'class_uid=1007 message="dataset=deviations is mentioned here"',
            "class_uid=1007 message='dataset=deviation inside single quotes'",
            'class_uid=1007 message="escaped \\" dataset=deviations still quoted"',
            'class_uid=1007 message=\'nested dataset="deviations" literal\'',
            'id IN [dataset=signals risk_entity!="" | return matched_log_id] | table id, timestamp | head 100',
            'class_uid=1007 process.cmd_line=*dataset=deviations* | stats count by device.hostname',
            'class_uid=1007 my_dataset=deviations | stats count by device.hostname',
            'class_uid=1007 dataset=deviations_v2 | stats count by device.hostname',
        ]
        for q in good_queries:
            with self.subTest(query=q):
                self.assertFalse(vh.has_non_leading_deviations_selector(q))
                problems = vh.check_npl_query("p", q, "events")
                self.assertFalse(
                    any("inline `dataset=deviations`" in p for p in problems),
                    f"unexpected inline deviations error: {problems}",
                )

    def test_leading_selector_is_not_misclassified_as_non_leading(self) -> None:
        self.assertFalse(vh.has_non_leading_deviations_selector("dataset=deviations | stats count"))
        self.assertFalse(vh.has_non_leading_deviations_selector('  dataset="deviations" | stats count'))
        self.assertTrue(
            vh.has_non_leading_deviations_selector(
                "dataset=deviations x IN [dataset=deviations | return deviation.subject]"
            )
        )

    def test_check_file_rejects_inline_and_leading_deviations(self) -> None:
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
    query: 'dataset = deviations | stats count'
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
