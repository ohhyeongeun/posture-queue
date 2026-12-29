"""End-to-end collector tests with HTTPX's in-memory transport. No live tenant."""

import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs

import httpx

from posture_queue.cli import main, read
from posture_queue.core import compare
from posture_queue.endpoint import normalize
from posture_queue.microsoft import GRAPH, MACHINES, collect
from posture_queue.report import render

TENANT = "11111111-1111-1111-1111-111111111111"
APP = "22222222-2222-2222-2222-222222222222"
DEVICE = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
DATE = "2026-01-10T10:00:00+00:00"
ARGS = ["--tenant-id", TENANT, "--endpoint"]
AUTH = f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"


def intune(**changes):
    return {
        "id": "i1",
        "deviceName": "demo-mac",
        "azureADDeviceId": DEVICE.upper(),
        "operatingSystem": "macOS",
        "complianceState": "compliant",
        "isEncrypted": True,
        "lastSyncDateTime": DATE,
        "userPrincipalName": "should-not-persist",
        **changes,
    }


def defender(**changes):
    return {
        "id": "m1",
        "aadDeviceId": DEVICE,
        "computerDnsName": "demo-mac.example",
        "osPlatform": "macOS",
        "healthStatus": "Active",
        "onboardingStatus": "Onboarded",
        "lastSeen": DATE,
        "lastIpAddress": "should-not-persist",
        **changes,
    }


def snapshot(i=None, m=None):
    return {
        "devices": [],
        "Findings": [],
        "iam": [],
        "endpoint": {
            "scope": {"schema": 1, "source": "both", "tenant": TENANT, "app": APP},
            "collected_at": DATE,
            "intune": [normalize("intune", i or intune())],
            "defender": [normalize("defender", m or defender())],
        },
    }


def ok(rows, **more):
    return httpx.Response(200, json={"value": rows, **more})


def token(value="dummy-token"):
    return httpx.Response(200, json={"access_token": value})


class Transport(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.requests = []
        self.replies = []
        self.now = datetime.now(timezone.utc).isoformat()
        self.history = [*ARGS, "both", "--history", str(self.root)]
        real = httpx.Client

        def factory(**kwargs):
            self.assertFalse(kwargs["follow_redirects"])
            self.assertFalse(kwargs["trust_env"])
            return real(transport=httpx.MockTransport(self.respond), **kwargs)

        for item in (
            patch.dict(os.environ, AZURE_CLIENT_ID=APP, AZURE_CLIENT_SECRET="dummy-secret"),
            patch("posture_queue.microsoft.httpx.Client", side_effect=factory),
        ):
            item.start()
            self.addCleanup(item.stop)

    def respond(self, req):
        self.requests.append(req)
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply

    def both(self, encrypted=False):
        return [
            token("graph-only"),
            ok([intune(isEncrypted=encrypted, lastSyncDateTime=self.now)]),
            token("mde-only"),
            ok([defender(lastSeen=self.now)]),
        ]

    def failure(self, args):
        with redirect_stderr(io.StringIO()) as output, self.assertRaises(SystemExit) as err:
            main(args)
        self.assertEqual(err.exception.code, 2)
        return output.getvalue()

    def test_separate_scopes_headers_and_minimal_persistence(self):
        self.replies = self.both()
        self.assertEqual(main([*self.history, "--fail-on", "1"]), 1)
        a, g, b, m = self.requests
        for req, scope in [
            (a, "https://graph.microsoft.com/.default"),
            (b, "https://api.securitycenter.microsoft.com/.default"),
        ]:
            self.assertEqual((req.method, str(req.url)), ("POST", AUTH))
            self.assertNotIn("authorization", req.headers)
            self.assertEqual(
                parse_qs(req.content.decode()),
                {
                    "scope": [scope],
                    "client_id": [APP],
                    "grant_type": ["client_credentials"],
                    "client_secret": ["dummy-secret"],
                },
            )
        for req, url, t in [(g, GRAPH, "graph-only"), (m, MACHINES, "mde-only")]:
            self.assertEqual(req.method, "GET")
            self.assertEqual(str(req.url).split("?")[0], url)
            self.assertEqual(req.headers["Authorization"], "Bearer " + t)
        self.assertIn("isEncrypted", g.url.params["$select"])
        self.assertEqual(m.url.params["$skip"], "0")
        self.assertEqual(len(list(self.root.iterdir())), 3)
        for path in self.root.iterdir():
            for sensitive in ("graph-only", "mde-only", "dummy-secret", "should-not-persist"):
                self.assertNotIn(sensitive, path.read_text(encoding="utf-8"))
        report = read(next(self.root.glob("*.queue.json")))
        self.assertEqual(report["counts"], {"devices": 1, "iam": None, "Findings": None})
        self.assertEqual(report["endpoint"]["counts"]["matched"], 1)
        self.assertEqual(report["queue"][0]["rule"], "ENCRYPTION")

    def test_history_replay_and_failed_middle_run(self):
        self.replies = self.both()
        self.assertEqual(main(self.history), 0)
        before = {p: p.read_bytes() for p in self.root.iterdir()}
        self.replies = [*self.both()[:-1], httpx.Response(403, text="secret-body")]
        err = self.failure(self.history)
        self.assertIn("defender: HTTP 403", err)
        self.assertNotIn("secret-body", err)
        self.assertEqual({p: p.read_bytes() for p in self.root.iterdir()}, before)
        self.replies = self.both(True)
        main(self.history)
        first, second = sorted(self.root.glob("*.snapshot.json"))
        replay = compare(read(second), read(first))
        self.assertEqual(read(max(self.root.glob("*.queue.json"))), replay)
        self.assertEqual([x["rule"] for x in replay["absent"]], ["ENCRYPTION"])

    def test_combined_aws_and_endpoint(self):
        aws = read(Path("examples/aws-after.json"))
        aws["aws"]["scope"]["devices"] = False
        aws["devices"] = []
        self.replies = self.both()
        with patch("posture_queue.aws.collect", return_value=aws):
            main(
                [
                    *self.history,
                    "--aws",
                    "--account-id",
                    "123456789012",
                    "--region",
                    "ap-northeast-2",
                ]
            )
        report = read(next(self.root.glob("*.queue.json")))
        self.assertEqual({r["source"] for r in report["queue"]}, {"INTUNE", "AWS", "IAM"})
        self.assertEqual(report["counts"]["devices"], 1)

    def test_opaque_page(self):
        link = GRAPH + "?$skiptoken=abc%2B123%3D"
        self.replies = [token(), ok([intune()], **{"@odata.nextLink": link}), ok([intune(id="i2")])]
        self.assertEqual(len(collect(TENANT, "intune")["intune"]), 2)
        self.assertEqual(str(self.requests[-1].url), link)

    @patch("posture_queue.microsoft.PAGE_SIZE", 2)
    def test_machine_offset(self):
        self.replies = [token(), ok([defender(), defender(id="m2")]), ok([defender(id="m3")])]
        self.assertEqual(len(collect(TENANT, "defender")["defender"]), 3)
        self.assertEqual(self.requests[-1].url.params["$skip"], "2")

    def test_bad_continuation_is_never_requested(self):
        for link in (
            "https://example.invalid/path?x",
            MACHINES + "?x",
            GRAPH + "/other?x",
            GRAPH + "?#abc",
        ):
            self.replies = [token(), ok([intune()], **{"@odata.nextLink": link})]
            with self.assertRaisesRegex(ValueError, "continuation"):
                collect(TENANT, "intune")
        self.assertEqual(len(self.requests), 8)

    def test_cycle(self):
        page = ok([], **{"@odata.nextLink": GRAPH + "?p=2"})
        self.replies = [token(), page, page]
        with self.assertRaisesRegex(ValueError, "cycle"):
            collect(TENANT, "intune")

    def test_fail_closed_on_empty_malformed_or_duplicate(self):
        for reply in (
            ok([]),
            ok([{}]),
            ok([intune(), intune()]),
            httpx.Response(200, text="malformed"),
            httpx.Response(200, json={"error": "hidden"}),
            httpx.Response(200, json={}),
            httpx.Response(404),
            httpx.Response(302, headers={"location": "https://example.invalid/"}),
        ):
            self.replies = [token(), reply]
            self.failure(self.history)
            self.assertFalse(list(self.root.iterdir()))

    @patch("posture_queue.microsoft.time.sleep")
    def test_transient_failures(self, sleep):
        self.replies = [
            token(),
            httpx.Response(429, headers={"Retry-After": "7"}),
            httpx.ReadTimeout("x"),
            httpx.Response(503),
            ok([intune()]),
        ]
        collect(TENANT, "intune")
        self.assertEqual([c.args[0] for c in sleep.call_args_list], [7, 2, 4])

    @patch("posture_queue.microsoft.time.sleep")
    def test_bounded_retries_and_redacted_error(self, sleep):
        self.replies = [httpx.ConnectError("private") for _ in range(4)]
        err = self.failure(self.history)
        self.assertNotIn("private", err)
        self.assertEqual(sleep.call_count, 3)
        self.assertFalse(list(self.root.iterdir()))

    def test_no_auth_on_bad_config(self):
        self.failure(["--tenant-id", "common", "--endpoint", "intune"])
        self.failure([*self.history, "--devices", "examples/devices.json"])
        self.failure([*self.history, "--every-minutes", "0"])
        with patch.dict(os.environ, AZURE_CLIENT_SECRET=""):
            self.failure(self.history)
        self.assertFalse(self.requests)

    def test_scheduler_retries_then_commits(self):
        self.replies = [httpx.Response(401), *self.both()]
        with (
            patch("posture_queue.cli.time.sleep", side_effect=[None, KeyboardInterrupt]) as sleep,
            redirect_stderr(io.StringIO()) as err,
        ):
            self.assertEqual(main([*self.history, "--every-minutes", "60"]), 130)
        self.assertEqual([c.args[0] for c in sleep.call_args_list], [3600, 3600])
        self.assertIn("error (2)", err.getvalue())
        self.assertIn("ok (0)", err.getvalue())
        self.assertEqual(len(list(self.root.glob("*.snapshot.json"))), 1)


class Assessment(unittest.TestCase):
    def test_documented_report(self):
        report = compare(
            read(Path("examples/endpoint-after.json")), read(Path("examples/endpoint-before.json"))
        )
        self.assertEqual(
            report["endpoint"]["counts"], {"intune": 3, "defender": 2, "groups": 3, "matched": 2}
        )
        self.assertEqual(
            render(report).strip(),
            Path("examples/endpoint-report.html").read_text(encoding="utf-8").strip(),
        )

    def test_known_healthy(self):
        self.assertEqual(compare(snapshot())["queue"], [])

    def test_statuses(self):
        report = compare(
            snapshot(
                intune(complianceState="noncompliant", isEncrypted=False),
                defender(healthStatus="NoSensorData"),
            )
        )
        self.assertEqual(
            {(r["rule"], r["priority"]) for r in report["queue"]},
            {("COMPLIANCE", 1), ("ENCRYPTION", 1), ("EDR", 1)},
        )

    def test_unknown_not_assumed_healthy_or_broken(self):
        report = compare(
            snapshot(
                intune(complianceState=None, isEncrypted=None),
                defender(onboardingStatus="InsufficientInfo", healthStatus="Inactive"),
            )
        )
        self.assertEqual(
            {r["rule"] for r in report["queue"]}, {"COMPLIANCE", "ENCRYPTION", "ONBOARDING"}
        )
        self.assertTrue(all(r["priority"] == 2 for r in report["queue"]))

    def test_no_match_by_name_missing_or_duplicate_guid(self):
        for value in (None, "00000000-0000-0000-0000-000000000000", "invalid", DEVICE):
            data = snapshot(m=defender(aadDeviceId=value, computerDnsName="demo-mac"))
            if value == DEVICE:
                data["endpoint"]["intune"].append(normalize("intune", intune(id="i2")))
            report = compare(data)
            self.assertEqual(report["endpoint"]["counts"]["matched"], 0)
            self.assertEqual({r["rule"] for r in report["queue"]}, {"MDE_LINK"})

    def test_seen_boundary_and_no_patch_inference(self):
        data = snapshot(
            intune(lastSyncDateTime="2026-01-03T10:00:00.0000000Z"),
            defender(lastSeen="2026-01-03T09:59:59.9000000Z"),
        )
        self.assertEqual(
            [(r["source"], r["rule"]) for r in compare(data)["queue"]], [("DEFENDER", "FRESHNESS")]
        )

    def test_mixed_scope_blocked(self):
        for k in ("app", "tenant"):
            previous = deepcopy(snapshot())
            previous["endpoint"]["scope"][k] = DEVICE
            with self.assertRaisesRegex(ValueError, "scope mismatch"):
                compare(snapshot(), previous)

    def test_rename_and_html_escape(self):
        before = snapshot(intune(isEncrypted=False))
        current = snapshot(intune(isEncrypted=False, deviceName="<img src=x>"))
        report = compare(current, before)
        self.assertEqual(report["queue"][0]["status"], "지속")
        self.assertIn("&lt;img", render(report))
        self.assertNotIn("<img", render(report))

    def test_single_source_not_counted_as_missing(self):
        data = snapshot()
        del data["endpoint"]["defender"]
        data["endpoint"]["scope"]["source"] = "intune"
        report = compare(data)
        self.assertIsNone(report["endpoint"]["counts"]["defender"])
        self.assertEqual(report["queue"], [])
