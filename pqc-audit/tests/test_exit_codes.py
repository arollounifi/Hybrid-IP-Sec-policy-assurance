"""Offline tests for the CLI result: exit codes, IKE SA state, JSON (I10).

Run with: python3 -m unittest discover -s tests
"""

import contextlib
import copy
import importlib
import io
import json
import os
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from pqc_audit.policy import Verdict, worst_verdict  # noqa: E402

POLICIES = os.path.join(ROOT, "policies")
BASE = os.path.join(POLICIES, "hybrid-required.json")
CHILD = os.path.join(POLICIES, "hybrid-child-required.json")

with open(os.path.join(HERE, "fixtures", "kvm-hybrid-carol.json"), encoding="utf-8") as _file:
    CAROL = json.load(_file)["list_sas"]
with open(os.path.join(HERE, "fixtures", "kvm-rekey-overlap.json"), encoding="utf-8") as _file:
    SNAPSHOTS = json.load(_file)["snapshots"]


def ike(name="home", uniqueid="1", **changes):
    """carol's hybrid IKE SA (KVM capture), renamed and changed as asked."""
    sa = copy.deepcopy(CAROL[0]["home"])
    sa["uniqueid"] = uniqueid
    for key, value in changes.items():
        key = key.replace("_", "-")
        if value is None:
            sa.pop(key, None)
        else:
            sa[key] = value
    return {name: sa}


class Run:
    def __init__(self, code, report, stdout, stderr):
        self.code, self.report, self.stdout, self.stderr = code, report, stdout, stderr


def run_cli(list_sas, *extra, policy=BASE, session=None):
    """Run the real CLI against a fake vici module."""

    class Session:
        def list_sas(self):
            return iter(copy.deepcopy(list_sas))

        def list_conns(self):
            return iter([])

        def list_certs(self, filters=None):
            return iter([])

    with tempfile.TemporaryDirectory() as tmp, \
            mock.patch.dict(sys.modules, {"vici": types.SimpleNamespace(Session=session or Session)}):
        sys.modules.pop("pqc_audit.vici_client", None)
        sys.modules.pop("pqc_audit.cli", None)
        cli = importlib.import_module("pqc_audit.cli")

        path = os.path.join(tmp, "report.json")
        argv = ["pqc-audit", "--policy", policy, "--json", path, *extra]
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            code = cli.main()
        report = None
        if os.path.exists(path):
            with open(path, encoding="utf-8") as file:
                report = json.load(file)
        return Run(code, report, stdout.getvalue(), stderr.getvalue())


def fail_policy(tmp):
    """hybrid-required, but demanding ML-KEM-1024: FAIL on the KVM SA."""
    with open(BASE, encoding="utf-8") as file:
        data = json.load(file)
    data["additional_key_exchange"] = "ML_KEM_1024"
    path = os.path.join(tmp, "fail.json")
    with open(path, "w", encoding="utf-8") as file:
        json.dump(data, file)
    return path


class StrictExitTest(unittest.TestCase):

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.fail_policy = fail_policy(tmp.name)

    def test_one_code_per_verdict(self):
        cases = [
            (BASE, 0, "PASS"),
            (self.fail_policy, 1, "FAIL"),
            (CHILD, 3, "INSUFFICIENT_EVIDENCE"),  # first CHILD: no own key exchange
        ]
        for policy, code, verdict in cases:
            with self.subTest(verdict=verdict):
                run = run_cli(CAROL, "--strict-exit", policy=policy)
                self.assertEqual(run.code, code)
                self.assertEqual(run.report["overall_verdict"], verdict)
                self.assertEqual(run.report["ike_sas_in_use"], 1)

    def test_without_strict_exit_the_code_stays_0(self):
        # The scenario helpers call the CLI with check=True.
        for policy in (self.fail_policy, CHILD):
            with self.subTest(policy=os.path.basename(policy)):
                run = run_cli(CAROL, policy=policy)
                self.assertEqual(run.code, 0)
                self.assertNotEqual(run.report["overall_verdict"], "PASS")
        self.assertEqual(run_cli([], policy=BASE).code, 0)

    def test_worst_ike_sa_wins_and_fail_beats_insufficient(self):
        # 1 FAIL (classical IKE SA) and 1 INSUFFICIENT (first CHILD): the
        # result is FAIL. Taking the highest code (3) would hide the FAIL.
        classical = ike("other", "7", ake1=None)
        run = run_cli(CAROL + [classical], "--strict-exit", policy=CHILD)

        verdicts = [r["policy_evaluation"]["overall_verdict"] for r in run.report["reports"]]
        self.assertEqual(sorted(verdicts), ["FAIL", "INSUFFICIENT_EVIDENCE"])
        self.assertEqual((run.code, run.report["overall_verdict"]), (1, "FAIL"))

    def test_pass_and_insufficient_give_insufficient(self):
        no_child = ike("other", "7", child_sas=None)
        run = run_cli(CAROL + [no_child], "--strict-exit")

        self.assertEqual((run.code, run.report["overall_verdict"]), (3, "INSUFFICIENT_EVIDENCE"))

    def test_worst_verdict_needs_at_least_one(self):
        self.assertEqual(worst_verdict([Verdict.PASS, Verdict.PASS]), Verdict.PASS)
        with self.assertRaises(ValueError):
            worst_verdict([])


class NoSaTest(unittest.TestCase):

    def test_no_sa_writes_an_empty_report_and_exits_4(self):
        run = run_cli([], "--strict-exit")

        self.assertEqual(run.code, 4)
        self.assertIn("No active IKE SAs found.", run.stdout)  # PQC_AUDIT_NO_SA greps this
        self.assertEqual(run.report["reports"], [])
        self.assertIsNone(run.report["overall_verdict"])
        self.assertEqual(run.report["ike_sas_in_use"], 0)
        self.assertIn("sha256", run.report["policy"])

    def test_connection_filter_without_match(self):
        run = run_cli(CAROL, "--strict-exit", "--connection", "nosuch")

        self.assertEqual(run.code, 4)
        self.assertEqual((run.report["connection_filter"], run.report["reports"]), ("nosuch", []))


class IkeStateTest(unittest.TestCase):
    """IKE rekey captured on the KVM bench every 20 ms (run 20261212-1633-22)."""

    def test_carol_old_ike_sa_deleting_is_reported_not_counted(self):
        run = run_cli(SNAPSHOTS["carol_ike_old_deleting"], "--strict-exit")

        states = [(r["ike_sa"]["unique_id"], r["ike_sa"]["state"], r["ike_sa"]["in_use"],
                   r["policy_evaluation"]["overall_verdict"]) for r in run.report["reports"]]
        # The old SA has no CHILD left: alone it would make the result INSUFFICIENT.
        self.assertEqual(states, [("2", "ESTABLISHED", True, "PASS"),
                                  ("1", "DELETING", False, "INSUFFICIENT_EVIDENCE")])
        self.assertEqual((run.code, run.report["ike_sas_in_use"]), (0, 1))
        self.assertIn("OVERALL RESULT (1 IKE SA in use): PASS", run.stdout)
        self.assertIn("Not in use, not counted: home #1 DELETING", run.stdout)
        self.assertIn("State: DELETING (not in use", run.stdout)

    def test_moon_only_rekeyed_ike_sa_means_no_sa_in_use(self):
        run = run_cli(SNAPSHOTS["moon_ike_old_rekeyed_only"], "--strict-exit")

        self.assertEqual(run.code, 4)
        self.assertEqual(len(run.report["reports"]), 1)
        self.assertIs(run.report["reports"][0]["ike_sa"]["in_use"], False)
        self.assertIsNone(run.report["overall_verdict"])
        self.assertIn("No IKE SA in use (ESTABLISHED or REKEYING); listed but not counted: "
                      "rw #1 REKEYED.", run.stdout)

    def test_ike_sa_being_rekeyed_is_still_in_use(self):
        run = run_cli(SNAPSHOTS["carol_ike_rekeying"], "--strict-exit")

        self.assertEqual((run.code, run.report["overall_verdict"]), (0, "PASS"))

    def test_every_strongswan_state(self):
        expected = {"CREATED": 4, "CONNECTING": 4, "ESTABLISHED": 0, "PASSIVE": 4,
                    "REKEYING": 0, "REKEYED": 4, "DELETING": 4, "DESTROYING": 4}
        for state, code in expected.items():
            with self.subTest(state=state):
                self.assertEqual(run_cli([ike(state=state)], "--strict-exit").code, code)


class ErrorTest(unittest.TestCase):

    def test_vici_not_reachable(self):
        class Denied:
            def __init__(self):
                raise PermissionError(13, "Permission denied")

        for extra in ((), ("--strict-exit",)):
            with self.subTest(extra=extra):
                run = run_cli(CAROL, *extra, session=Denied)
                self.assertEqual(run.code, 6)
                self.assertIn("cannot query charon over VICI", run.stderr)
                self.assertIsNone(run.report)

    def test_internal_error_is_not_a_fail(self):
        # An uncaught exception exits 1, which --strict-exit uses for FAIL.
        run = run_cli([{"home": "not a dictionary"}], "--strict-exit")

        self.assertEqual(run.code, 6)
        self.assertIn("Traceback", run.stderr)
        self.assertIn("internal error, audit not completed", run.stderr)
        self.assertIsNone(run.report)


if __name__ == "__main__":
    unittest.main()
