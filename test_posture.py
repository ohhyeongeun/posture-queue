import subprocess
import sys
import unittest
from pathlib import Path

from posture import compare, read, render


class Checks(unittest.TestCase):
    def setUp(self):
        self.a = read(Path("examples/before.json"))
        self.b = read(Path("examples/after.json"))

    def test_delta(self):
        r = compare(self.b, self.a)
        self.assertEqual(len(r["absent"]), 4)
        self.assertEqual([i["status"] for i in r["queue"]], ["신규", "지속"])

    def test_admin(self):
        self.assertEqual(compare(self.a)["queue"][0]["priority"], 0)
        self.a["iam"][0]["admin"] = False
        self.assertEqual(compare(self.a)["queue"][0]["priority"], 1)

    def test_duplicate(self):
        self.a["iam"] *= 2
        self.assertRaises(ValueError, compare, self.a)

    def test_bool(self):
        self.a["devices"][0]["edr"] = "false"
        self.assertRaises(ValueError, compare, self.a)

    def test_patch_boundary(self):
        for days in (30, 31):
            self.b["devices"][0]["patch_age_days"] = days
            self.assertEqual(len(compare(self.b)["queue"]), 2 + (days > 30))

    def test_escape(self):
        self.a["iam"][0]["id"] = "<script>"
        self.assertIn("&lt;script&gt;", render(compare(self.a)))

    def test_merge(self):
        self.a["Findings"].append(dict(self.a["Findings"][0], Severity={"Label": "CRITICAL"}))
        rows = compare(self.a)["queue"]
        self.assertEqual(len(rows), 5)
        self.assertEqual(rows[0]["source"], "AWS")
        self.assertEqual(rows[0]["priority"], 0)

    def test_closed(self):
        self.b["Findings"][0]["Workflow"] = {"Status": "RESOLVED"}
        self.assertEqual(len(compare(self.b)["queue"]), 1)

    def test_gate(self):
        for limit in (0, 1):
            result = subprocess.run(
                [sys.executable, "posture.py", "examples/after.json", "--fail-on", str(limit)],
                capture_output=True,
                check=False,
            )
            self.assertEqual(result.returncode, limit)
