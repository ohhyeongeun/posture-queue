"""No network, AWS profiles or real account data required."""

import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr
from copy import deepcopy
from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch

import boto3
from botocore.awsrequest import AWSResponse
from botocore.exceptions import NoCredentialsError
from botocore.stub import Stubber

from posture_queue.aws import CONFIG, collect
from posture_queue.cli import atomic_write, main, read
from posture_queue.core import compare
from posture_queue.report import render

ACCOUNT = "123456789012"
REGION = "ap-northeast-2"
OTHER = "us-east-1"
TIME = "2026-01-01T00:00:00+00:00"
ARGS = ["--aws", "--account-id", ACCOUNT, "--region", REGION]


def finding(region=REGION, **changes):
    sample = {
        "SchemaVersion": "2018-10-08",
        "Id": "demo-1",
        "GeneratorId": "demo",
        "ProductArn": f"arn:aws:securityhub:{region}::product/aws/securityhub",
        "AwsAccountId": ACCOUNT,
        "Region": region,
        "Title": "Review demo",
        "Description": "private description",
        "CreatedAt": TIME,
        "UpdatedAt": TIME,
        "Resources": [
            {"Type": "AwsS3Bucket", "Id": "arn:aws:s3:::demo", "Tags": {"a": "private tag"}}
        ],
        "Severity": {"Label": "HIGH"},
        "RecordState": "ACTIVE",
        "Workflow": {"Status": "NEW"},
    }
    return {**sample, **changes}


def query(region=REGION, **changes):
    return {
        "Filters": {
            "AwsAccountId": [{"Comparison": "EQUALS", "Value": ACCOUNT}],
            "Region": [{"Comparison": "EQUALS", "Value": region}],
            "RecordState": [{"Comparison": "EQUALS", "Value": "ACTIVE"}],
        },
        "MaxResults": 100,
        **changes,
    }


def user(name):
    return {
        "Path": "/",
        "UserName": name,
        "UserId": "EXAMPLEUSERID0000" + name,
        "Arn": f"arn:aws:iam::{ACCOUNT}:user/{name}",
        "CreateDate": TIME,
    }


def demo():
    return {
        "aws": {
            "scope": {
                "schema": 1,
                "account": ACCOUNT,
                "regions": [REGION],
                "devices": False,
                "service": "both",
            },
            "collected_at": TIME,
        },
        "Findings": [finding()],
        "iam": [],
        "devices": [],
    }


class Collector(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sdk = boto3.Session(
            aws_access_key_id="example", aws_secret_access_key="test", region_name=REGION
        )

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.clients = {}
        self.session = Mock(wraps=self.sdk)
        self.session.client.side_effect = self.client
        factory = patch("posture_queue.aws.boto3.Session", return_value=self.session)
        self.factory = factory.start()
        self.addCleanup(factory.stop)
        self.sts = self.stub("sts")

    def client(self, service, *, region_name, config):
        self.assertIs(config, CONFIG)
        return self.clients[service, region_name]

    def stub(self, service, region=REGION):
        client = self.sdk.client(service, region_name=region, config=CONFIG)
        self.clients[service, region] = client
        stub = Stubber(client)
        stub.activate()
        self.addCleanup(stub.deactivate)
        self.addCleanup(stub.assert_no_pending_responses)
        return stub

    def login(self, account=ACCOUNT):
        self.sts.add_response("get_caller_identity", {"Account": account}, {})

    def failure(self, args):
        with redirect_stderr(StringIO()) as err, self.assertRaises(SystemExit) as exc:
            main(args)
        self.assertEqual(exc.exception.code, 2)
        return err.getvalue()

    def test_multi_region_pages_replay_and_minimization(self):
        self.login()
        hub = self.stub("securityhub")
        hub.add_response("get_findings", {"Findings": [finding()], "NextToken": "next"}, query())
        hub.add_response(
            "get_findings",
            {"Findings": [finding(Severity={"Label": "CRITICAL"})]},
            query(NextToken="next"),
        )
        other = self.stub("securityhub", OTHER)
        other.add_response("get_findings", {"Findings": [finding(OTHER)]}, query(OTHER))
        snapshot, output, html = [self.root / k for k in ("snapshot", "out", "html")]
        args = [
            *ARGS,
            "--profile",
            "test-reader",
            "--region",
            OTHER,
            "--region",
            REGION,
            "--save-snapshot",
            str(snapshot),
            "--json-out",
            str(output),
            "--html",
            str(html),
            "--fail-on",
            "0",
        ]
        self.assertEqual(main(args), 1)
        self.factory.assert_called_once_with(profile_name="test-reader")
        self.assertEqual(read(output), compare(read(snapshot)))
        self.assertNotIn("private", snapshot.read_text(encoding="utf-8"))
        self.assertIn("arn:aws:s3:::demo", html.read_text(encoding="utf-8"))
        self.assertEqual([x["priority"] for x in read(output)["queue"]], [0, 1])
        self.assertEqual(read(output)["counts"], {"iam": None, "Findings": 3, "devices": None})

    def test_iam_paginates_skips_programmatic_and_never_infers_sso(self):
        self.login()
        iam = self.stub("iam")
        iam.add_response(
            "list_users", {"Users": [user("api")], "IsTruncated": True, "Marker": "m"}, {}
        )
        iam.add_client_error(
            "get_login_profile",
            "NoSuchEntity",
            http_status_code=404,
            expected_params={"UserName": "api"},
        )
        iam.add_response(
            "list_users", {"Users": [user("a"), user("b")], "IsTruncated": False}, {"Marker": "m"}
        )
        for name in ("a", "b"):
            params = {"UserName": name}
            iam.add_response(
                "get_login_profile", {"LoginProfile": {**params, "CreateDate": TIME}}, params
            )
            if name == "a":
                iam.add_response(
                    "list_mfa_devices", {"MFADevices": [], "IsTruncated": False}, params
                )
            else:
                iam.add_response(
                    "list_mfa_devices",
                    {"MFADevices": [], "IsTruncated": True, "Marker": "2"},
                    params,
                )
                iam.add_response(
                    "list_mfa_devices",
                    {
                        "MFADevices": [
                            {**params, "SerialNumber": "private-serial", "EnableDate": TIME}
                        ],
                        "IsTruncated": False,
                    },
                    {**params, "Marker": "2"},
                )
        data = collect(account=ACCOUNT, regions=[REGION], service="iam")
        self.assertNotIn("private", str(data))
        report = compare(data)
        self.assertIsNone(report["counts"]["Findings"])
        self.assertEqual([(r["asset"], r["rule"]) for r in report["queue"]], [("a", "MFA")])

    def test_both_with_inventory_and_empty_findings(self):
        self.login()
        self.stub("securityhub").add_response("get_findings", {"Findings": []}, query())
        self.stub("iam").add_response("list_users", {"Users": [], "IsTruncated": False}, {})
        out = self.root / "out"
        self.assertEqual(
            main(
                [
                    *ARGS,
                    "--service",
                    "both",
                    "--devices",
                    "examples/devices.json",
                    "--json-out",
                    str(out),
                ]
            ),
            0,
        )
        self.assertEqual(read(out)["counts"], {"Findings": 0, "iam": 0, "devices": 1})
        self.assertEqual(read(out)["queue"][0]["rule"], "PATCH")

    def test_access_denied_on_second_page_preserves_outputs(self):
        self.login()
        hub = self.stub("securityhub")
        hub.add_response("get_findings", {"Findings": [finding()], "NextToken": "x"}, query())
        hub.add_client_error(
            "get_findings",
            "AccessDeniedException",
            "private error",
            expected_params=query(NextToken="x"),
        )
        path = self.root / "old"
        path.write_text("unchanged")
        err = self.failure([*ARGS, "--save-snapshot", str(path), "--html", str(self.root / "html")])
        self.assertIn("AccessDeniedException", err)
        self.assertNotIn("private error", err)
        self.assertEqual(path.read_text(), "unchanged")
        self.assertFalse((self.root / "html").exists())

    def test_iam_access_denied_is_not_no_profile(self):
        self.login()
        iam = self.stub("iam")
        iam.add_response("list_users", {"Users": [user("alice")], "IsTruncated": False}, {})
        iam.add_client_error(
            "get_login_profile", "AccessDenied", expected_params={"UserName": "alice"}
        )
        self.assertIn("AccessDenied", self.failure([*ARGS, "--service", "iam"]))

    def test_truncation_without_marker(self):
        self.login()
        self.stub("iam").add_response("list_users", {"Users": [], "IsTruncated": True}, {})
        self.assertIn("missing pagination", self.failure([*ARGS, "--service", "iam"]))

    def test_wrong_account_stops_before_service_calls(self):
        self.login("000000000000")
        self.assertIn("account mismatch", self.failure(ARGS))
        self.assertEqual(self.session.client.call_count, 1)

    def test_region_rejected_before_request(self):
        self.assertIn("unsupported AWS region", self.failure([*ARGS, "--region", "bad"]))
        self.session.client.assert_not_called()

    def test_missing_credentials(self):
        self.session.client.side_effect = NoCredentialsError()
        self.assertIn("NoCredentialsError", self.failure(ARGS))

    def test_cross_region_response_is_not_persisted(self):
        self.login()
        self.stub("securityhub").add_response(
            "get_findings", {"Findings": [finding(OTHER)]}, query()
        )
        self.assertIn("outside", self.failure(ARGS))

    def test_repeated_token_aborts(self):
        self.login()
        hub = self.stub("securityhub")
        for params in (query(), query(NextToken="cycle")):
            hub.add_response("get_findings", {"Findings": [], "NextToken": "cycle"}, params)
        self.assertIn("repeated pagination token", self.failure(ARGS))

    def test_filters(self):
        self.login()
        rows = [
            finding(Sample=True),
            finding(Compliance={"Status": "PASSED"}),
            finding(Workflow={"Status": "RESOLVED"}),
            finding(Workflow={"Status": "SUPPRESSED"}),
            finding(RecordState="ARCHIVED"),
            finding(Workflow={"Status": "NOTIFIED"}),
        ]
        self.stub("securityhub").add_response("get_findings", {"Findings": rows}, query())
        data = collect(account=ACCOUNT, regions=[REGION])
        self.assertEqual(len(data["Findings"]), 1)

    def test_signed_requests_with_mock_http_transport(self):
        # Exercise the actual SDK serializer, signer and XML/JSON parsers without opening sockets.
        def reply(body):
            raw = Mock()
            raw.stream.return_value = [body.encode()]
            return AWSResponse("https://example.invalid/", 200, {}, raw)

        self.session.client.side_effect = self.sdk.client
        sts = f"""<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
        <GetCallerIdentityResult><Account>{ACCOUNT}</Account></GetCallerIdentityResult>
        </GetCallerIdentityResponse>"""
        users = """<ListUsersResponse><ListUsersResult>
        <Users><member><UserName>demo</UserName><UserId>user-001</UserId></member></Users>
        <IsTruncated>false</IsTruncated></ListUsersResult></ListUsersResponse>"""
        profile = """<GetLoginProfileResponse><GetLoginProfileResult>
        <LoginProfile><UserName>demo</UserName></LoginProfile>
        </GetLoginProfileResult></GetLoginProfileResponse>"""
        devices = """<ListMFADevicesResponse><ListMFADevicesResult>
        <MFADevices/><IsTruncated>false</IsTruncated></ListMFADevicesResult></ListMFADevicesResponse>"""
        with patch(
            "botocore.httpsession.URLLib3Session.send",
            side_effect=[
                reply(sts),
                reply(json.dumps({"Findings": [finding()]})),
                reply(users),
                reply(profile),
                reply(devices),
            ],
        ) as send:
            data = collect(account=ACCOUNT, regions=[REGION], service="both")
        self.assertEqual(len(data["Findings"]), 1)
        self.assertEqual(data["iam"], [{"id": "demo", "user_id": "user-001", "mfa": False}])
        self.assertEqual(send.call_count, 5)
        request = send.call_args_list[1].args[0]
        self.assertEqual(request.url, "https://securityhub.ap-northeast-2.amazonaws.com/findings")
        self.assertIn(b"AWS4-HMAC-SHA256", request.headers["Authorization"])
        self.assertEqual(json.loads(request.body), query())


class Integrity(unittest.TestCase):
    def test_documented_demo(self):
        data = read(Path("examples/aws-after.json"))
        previous = read(Path("examples/aws-before.json"))
        report = compare(data, previous)
        self.assertEqual(len(report["queue"]), 4)
        self.assertEqual(len(report["absent"]), 2)
        self.assertEqual(
            render(report).strip(), Path("examples/report.html").read_text(encoding="utf-8").strip()
        )

    def test_scope_mismatch(self):
        for changes in (
            {"account": "000000000000"},
            {"regions": [OTHER]},
            {"service": "securityhub"},
            {"devices": True},
        ):
            baseline = demo()
            baseline["aws"]["scope"].update(changes)
            with (
                self.subTest(changes=changes),
                self.assertRaisesRegex(ValueError, "scope mismatch"),
            ):
                compare(demo(), baseline)

    def test_mixed_offline_live(self):
        with self.assertRaisesRegex(ValueError, "scope mismatch"):
            compare(demo(), read(Path("examples/before.json")))

    def test_reversed_dates(self):
        previous = demo()
        previous["aws"]["collected_at"] = "2026-02-01T00:00:00+00:00"
        with self.assertRaisesRegex(ValueError, "newer"):
            compare(demo(), previous)

    def test_priority_change(self):
        current = demo()
        current["Findings"][0]["Severity"]["Label"] = "CRITICAL"
        item = compare(current, demo())["queue"][0]
        self.assertEqual((item["priority"], item["previous_priority"]), (0, 1))

    def test_renamed_console_user(self):
        before = demo()
        before["iam"] = [{"id": "first", "user_id": "U", "mfa": False}]
        after = deepcopy(before)
        after["iam"][0]["id"] = "second"
        self.assertFalse(compare(after, before)["absent"])

    def test_missing_severity_and_untrusted_data(self):
        data = demo()
        row = data["Findings"][0]
        del row["Severity"]
        row["Title"] = "</script><img src=x>"
        row["Resources"][0]["Id"] = "<script>bad</script>"
        report = compare(data)
        self.assertEqual(report["queue"][0]["severity"], "UNRATED")
        html = render(report)
        self.assertNotIn("<img", html)
        self.assertNotIn("<script>bad", html)
        self.assertIn("&lt;img", html)

    def test_output_conflicts_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "same"
            for args in (
                ["--html", "examples/before.json"],
                ["--html", str(target), "--json-out", str(target)],
            ):
                with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as err:
                    main(["examples/before.json", *args])
                self.assertEqual(err.exception.code, 2)
                self.assertFalse(target.exists())

    def test_atomic_failure_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test"
            path.write_text("first")
            with patch("os.replace", side_effect=OSError), self.assertRaises(OSError):
                atomic_write(path, "lost")
            self.assertEqual(path.read_text(), "first")
            self.assertEqual(os.listdir(tmp), ["test"])
