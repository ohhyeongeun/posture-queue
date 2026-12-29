"""Offline replay tests for patch evidence and scope handling."""

import unittest
from copy import deepcopy
from pathlib import Path

from posture_queue.cli import read
from posture_queue.core import compare
from posture_queue.endpoint import timestamp
from posture_queue.patches import evaluate, mac_records, windows_records
from posture_queue.report import render


class PatchEvidence(unittest.TestCase):
    def setUp(self):
        self.data = read(Path("examples/patches.json"))
        self.ep = self.data["endpoint"]
        self.now = timestamp(self.ep["collected_at"])
        self.windows = next(iter(self.ep["patches"]["windows"].values()))

    def test_demo_and_offline_reproducibility(self):
        report = compare(self.data)
        self.assertIn("09:00:00 UTC", render(report))
        items = {r["device_id"]: r["patch_age_days"] for r in report["patches"]}
        self.assertEqual(items, {"i1": 4, "i2": 45, "i3": None})
        self.assertEqual(
            render(report).strip(),
            Path("examples/patch-report.html").read_text(encoding="utf-8").strip(),
        )

    def test_exact_utc_boundary(self):
        self.windows["installed_at"] = "2025-12-10T19:00:00.0000000+09:00"
        self.assertEqual(evaluate(self.windows, self.now), ("overdue", 31))
        self.windows["installed_at"] = "2025-12-10T19:00:01+09:00"
        self.assertEqual(evaluate(self.windows, self.now), ("within", 30))

    def test_unknown_is_not_zero(self):
        self.windows["installed_at"] = None
        report = compare(self.data)
        pc = next(r for r in report["queue"] if r["asset"] == "finance-12")
        self.assertEqual(pc["rule"], "PATCH_DATA")
        self.assertIsNone(pc["patch_age_days"])

    def test_stale_record_labeled_separately(self):
        self.windows["observed_at"] = "2026-01-01T00:00:00Z"
        self.assertEqual(evaluate(self.windows, self.now), ("stale", 45))
        pc = next(r for r in compare(self.data)["queue"] if r["asset"] == "finance-12")
        self.assertEqual(pc["rule"], "PATCH_DATA")

    def test_future_or_inconsistent_installation_time(self):
        for time in ("2026-02-01T00:00:00Z", "2026-01-10T09:59:00Z"):
            self.windows["installed_at"] = time
            self.assertEqual(evaluate(self.windows, self.now), ("invalid", None))

    def test_patch_api_scope_mismatch(self):
        for source in ("windows", "macos"):
            old = deepcopy(self.data)
            old["endpoint"]["scope"]["patch_sources"][source] = (
                "99999999-9999-9999-9999-999999999999"
            )
            with self.assertRaisesRegex(ValueError, "scope mismatch"):
                compare(self.data, old)
        with self.assertRaisesRegex(ValueError, "scope mismatch"):
            compare(self.data, read(Path("examples/endpoint-after.json")))

    def test_duplicate_entra_refuses_install_link(self):
        self.ep["intune"][2]["entra"] = self.ep["intune"][1]["entra"]
        items = [r for r in compare(self.data)["patches"] if r["source"] == "WUFB"]
        self.assertTrue(items)
        for row in items:
            self.assertIsNone(row["patch_age_days"])
            self.assertEqual(row["status"], "ambiguous")

    def test_apple_runs_with_duplicate_or_missing_ids(self):
        for rows in (
            [{}, {}],
            [{"managedDevice": {"id": "i"}}, {"managedDevice": {"id": "i"}}],
            [],
        ):
            with self.assertRaises(ValueError):
                mac_records(rows, {"i"})

    def test_bad_query_schema_or_partial(self):
        for payload in (
            {"tables": []},
            {"tables": [{"name": "Other", "columns": []}]},
            {"tables": [{}], "error": {"code": "PartialError"}},
        ):
            with self.assertRaises(ValueError):
                windows_records(payload, set())

    def test_defender_only(self):
        del self.ep["intune"]
        self.ep["scope"]["source"] = "defender"
        del self.ep["scope"]["patch_sources"]["macos"]
        del self.ep["patches"]["macos"]
        report = compare(self.data)
        self.assertEqual(
            [(p["provider"], p["patch_age_days"]) for p in report["patches"]], [("defender", 45)]
        )

    def test_patch_change_uses_device_id(self):
        old = deepcopy(self.data)
        self.windows["installed_at"] = "2026-01-09T00:00:00Z"
        self.ep["intune"][1]["name"] = "renamed"
        report = compare(self.data, old)
        self.assertEqual([row["rule"] for row in report["absent"]], ["PATCH"])
        self.assertFalse(any(r["rule"] == "PATCH" for r in report["queue"]))
