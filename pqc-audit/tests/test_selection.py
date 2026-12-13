"""Offline tests for SA selection (python3 -m unittest discover -s tests).

During a rekey strongSwan lists the old and the new SA side by side, old first
for a CHILD SA. The fixture kvm-rekey-overlap.json holds the list-sas replies
captured on the KVM bench while carol rekeyed the CHILD SA and then the IKE SA.
"""

import contextlib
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
sys.path.insert(0, os.path.dirname(HERE))

from pqc_audit.collector import collect_evidence  # noqa: E402
from pqc_audit.lifecycle_report import compare_lifecycle, load_audit_report  # noqa: E402
from pqc_audit.policy import Verdict, evaluate_policy  # noqa: E402
from pqc_audit.policy_loader import load_policy  # noqa: E402
from pqc_audit.reporter import build_report  # noqa: E402

POLICIES = os.path.join(os.path.dirname(HERE), "policies")
CHILD_POLICY = load_policy(os.path.join(POLICIES, "hybrid-child-required.json"))
BASE_POLICY = load_policy(os.path.join(POLICIES, "hybrid-required.json"))

with open(os.path.join(HERE, "fixtures", "kvm-rekey-overlap.json"), encoding="utf-8") as _file:
    SNAPSHOTS = json.load(_file)["snapshots"]


def snapshot(name):
    return json.loads(json.dumps(SNAPSHOTS[name]))


def only_ike(name):
    evidence = collect_evidence(snapshot(name))
    assert len(evidence) == 1, name
    return evidence[0]


def child_ids(ike_sa):
    return [(c.unique_id, c.state) for c in ike_sa.children]


class ChildSelectionTest(unittest.TestCase):

    def test_carol_overlap_evaluates_the_new_child(self):
        ike = only_ike("carol_child_old_deleted")
        self.assertEqual(child_ids(ike), [("1", "DELETED"), ("2", "INSTALLED")])

        result = evaluate_policy(ike, CHILD_POLICY)

        self.assertEqual(result.evaluated_child_id, "2")
        self.assertEqual(result.child_stage, "created_later")
        self.assertEqual(result.overall_verdict, Verdict.PASS)
        self.assertIn("#1 DELETED", result.child_selection)
        self.assertIn("#2 INSTALLED", result.child_selection)

    def test_moon_overlap_evaluates_the_new_child(self):
        ike = only_ike("moon_child_old_deleted")
        self.assertEqual(child_ids(ike), [("1", "DELETED"), ("2", "INSTALLED")])

        result = evaluate_policy(ike, CHILD_POLICY)

        self.assertEqual(result.evaluated_child_id, "2")
        self.assertEqual(result.overall_verdict, Verdict.PASS)

    def test_old_child_being_deleted_is_not_evaluated(self):
        ike = only_ike("carol_child_old_deleting")
        self.assertEqual(child_ids(ike), [("1", "DELETING"), ("2", "INSTALLED")])

        self.assertEqual(evaluate_policy(ike, CHILD_POLICY).evaluated_child_id, "2")

    def test_child_being_rekeyed_is_still_in_use(self):
        # ~30 ms window: the new CHILD SA is not listed yet.
        ike = only_ike("carol_child_rekeying")
        self.assertEqual(child_ids(ike), [("1", "REKEYING")])

        result = evaluate_policy(ike, BASE_POLICY)

        self.assertEqual(result.evaluated_child_id, "1")
        self.assertEqual(result.overall_verdict, Verdict.PASS)

    def test_listing_order_does_not_matter(self):
        data = snapshot("carol_child_old_deleted")
        children = data[0]["home"]["child-sas"]
        data[0]["home"]["child-sas"] = dict(reversed(list(children.items())))
        ike = collect_evidence(data)[0]
        self.assertEqual(child_ids(ike)[0], ("2", "INSTALLED"))

        self.assertEqual(evaluate_policy(ike, CHILD_POLICY).evaluated_child_id, "2")

    def test_unique_ids_compare_as_numbers(self):
        data = snapshot("carol_child_old_deleted")
        old, new = data[0]["home"]["child-sas"].values()
        old["uniqueid"], old["state"] = "9", "INSTALLED"
        new["uniqueid"] = "10"
        ike = collect_evidence(data)[0]

        self.assertEqual(evaluate_policy(ike, CHILD_POLICY).evaluated_child_id, "10")

    def test_no_child_in_use_is_insufficient_even_without_child_ke_policy(self):
        # Only the old, deleted CHILD SA left: never PASS on an SA being removed.
        data = snapshot("carol_child_old_deleted")
        children = data[0]["home"]["child-sas"]
        data[0]["home"]["child-sas"] = {k: v for k, v in children.items()
                                        if v["state"] == "DELETED"}
        ike = collect_evidence(data)[0]

        result = evaluate_policy(ike, BASE_POLICY)

        self.assertIsNone(result.evaluated_child_id)
        self.assertEqual(result.overall_verdict, Verdict.INSUFFICIENT_EVIDENCE)
        esp = [c for c in result.checks if c.property_name == "ESP protection"]
        self.assertEqual(len(esp), 1)
        self.assertIn("#1 DELETED", esp[0].reason)

    def test_single_child_keeps_the_check_count(self):
        # The benchmark checkers count checks; selection must not change them.
        ike = only_ike("carol_child_done")

        result = evaluate_policy(ike, CHILD_POLICY)

        self.assertEqual(result.evaluated_child_id, "2")
        self.assertEqual(len(result.checks), 8)
        self.assertEqual(result.overall_verdict, Verdict.PASS)


def write_reports(tmp, name, snapshot_names, policy=BASE_POLICY, reverse=False):
    reports = []
    for snap in snapshot_names:
        for ike in collect_evidence(snapshot(snap)):
            reports.append(build_report(ike, evaluate_policy(ike, policy)))
    if reverse:
        reports.reverse()
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8") as file:
        json.dump({"tool": "pqc-audit", "reports": reports}, file)
    return path


class LifecycleSelectionTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        for name in os.listdir(self.tmp):
            os.remove(os.path.join(self.tmp, name))
        os.rmdir(self.tmp)

    def test_old_ike_sa_listed_first_is_skipped(self):
        path = write_reports(self.tmp, "after.json", ["carol_ike_old_deleting"], reverse=True)
        with open(path, encoding="utf-8") as file:
            self.assertEqual(json.load(file)["reports"][0]["ike_sa"]["state"], "DELETING")

        report = load_audit_report(path)

        self.assertEqual(report["ike_sa"]["unique_id"], "2")
        self.assertEqual(report["ike_sa"]["state"], "ESTABLISHED")

    def test_ike_rekey_compared_against_the_new_ike_sa(self):
        before = write_reports(self.tmp, "before.json", ["carol_child_done"])
        after = write_reports(self.tmp, "after.json", ["carol_ike_old_deleting"], reverse=True)

        comparison = compare_lifecycle(load_audit_report(before), load_audit_report(after))

        self.assertEqual(comparison.lifecycle_event, "IKE_REKEY")
        self.assertEqual((comparison.old_ike_id, comparison.new_ike_id), ("1", "2"))
        self.assertTrue(comparison.policy_preserved)

    def test_no_ike_sa_in_use_is_an_error(self):
        # Responder, ~30 ms window: only the rekeyed IKE SA is listed.
        path = write_reports(self.tmp, "after.json", ["moon_ike_old_rekeyed_only"])

        with self.assertRaisesRegex(ValueError, r"no IKE SA in use .*rw#1 REKEYED"):
            load_audit_report(path)

    def test_ike_sa_rekeying_alone_is_still_compared(self):
        # Initiator, ~50 ms window: only the old IKE SA, REKEYING, is listed.
        before = write_reports(self.tmp, "before.json", ["carol_child_done"])
        during = write_reports(self.tmp, "during.json", ["carol_ike_rekeying"])
        after = write_reports(self.tmp, "after.json", ["carol_ike_done"])

        early = compare_lifecycle(load_audit_report(before), load_audit_report(during))
        late = compare_lifecycle(load_audit_report(during), load_audit_report(after))

        self.assertEqual((early.lifecycle_event, early.old_state, early.new_state),
                         ("NO_CHANGE", "ESTABLISHED", "REKEYING"))
        self.assertTrue(early.policy_preserved)
        self.assertEqual((late.lifecycle_event, late.old_ike_id, late.new_ike_id),
                         ("IKE_REKEY", "1", "2"))

    def write_raw(self, name, data):
        reports = [build_report(ike, evaluate_policy(ike, BASE_POLICY))
                   for ike in collect_evidence(data)]
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as file:
            json.dump({"reports": reports}, file)
        return path

    def test_same_peer_twice_the_newest_ike_sa_wins(self):
        # Make-before-break reauthentication: old and new both ESTABLISHED.
        old = snapshot("carol_ike_done")
        old[0]["home"]["uniqueid"] = "9"
        new = snapshot("carol_ike_done")
        new[0]["home"]["uniqueid"] = "10"

        for name, listing in (("new-first.json", new + old), ("old-first.json", old + new)):
            with self.subTest(listing=name):
                report = load_audit_report(self.write_raw(name, listing))
                self.assertEqual(report["ike_sa"]["unique_id"], "10")

    def test_two_peers_on_one_connection_are_refused(self):
        carol = snapshot("moon_child_done")
        dave = snapshot("moon_child_done")
        dave[0]["rw"]["uniqueid"] = "5"
        dave[0]["rw"]["remote-id"] = "dave@strongswan.org"

        with self.assertRaisesRegex(ValueError, "2 peers"):
            load_audit_report(self.write_raw("peers.json", carol + dave))

    def test_several_connections_need_a_name(self):
        data = snapshot("carol_child_done") + snapshot("moon_child_done")
        reports = [build_report(ike, evaluate_policy(ike, BASE_POLICY))
                   for ike in collect_evidence(data)]
        path = os.path.join(self.tmp, "mixed.json")
        with open(path, "w", encoding="utf-8") as file:
            json.dump({"reports": reports}, file)

        with self.assertRaisesRegex(ValueError, r"several connections \['home', 'rw'\]"):
            load_audit_report(path)
        self.assertEqual(load_audit_report(path, connection="rw")["ike_sa"]["name"], "rw")
        with self.assertRaisesRegex(ValueError, "no IKE SA in use .* for connection 'other'"):
            load_audit_report(path, connection="other")


class LifecycleCliTest(unittest.TestCase):

    def run_cli(self, before, after):
        with tempfile.TemporaryDirectory() as tmp:
            argv = ["pqc-audit-lifecycle",
                    "--before", write_reports(tmp, "before.json", [before]),
                    "--after", write_reports(tmp, "after.json", [after])]
            sys.modules.pop("pqc_audit.lifecycle_cli", None)
            lifecycle_cli = importlib.import_module("pqc_audit.lifecycle_cli")
            stdout = io.StringIO()
            with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(stdout):
                lifecycle_cli.main()
            return stdout.getvalue()

    def test_comparison_during_the_ike_rekey(self):
        output = self.run_cli("carol_child_done", "carol_ike_rekeying")

        self.assertIn("State          : ESTABLISHED -> REKEYING", output)
        self.assertIn("LIFECYCLE EVENT: NO_CHANGE", output)
        self.assertIn("POLICY PRESERVED: YES", output)

    def test_no_ike_sa_in_use_exits_with_the_reason(self):
        with self.assertRaises(SystemExit) as caught:
            self.run_cli("moon_child_done", "moon_ike_old_rekeyed_only")

        self.assertRegex(str(caught.exception),
                         r"^pqc-audit-lifecycle: .*no IKE SA in use .*rw#1 REKEYED")

    def test_missing_report_file_exits_with_one_line(self):
        argv = ["pqc-audit-lifecycle", "--before", "/nonexistent/before.json",
                "--after", "/nonexistent/after.json"]
        sys.modules.pop("pqc_audit.lifecycle_cli", None)
        lifecycle_cli = importlib.import_module("pqc_audit.lifecycle_cli")
        with mock.patch.object(sys, "argv", argv), self.assertRaises(SystemExit) as caught:
            lifecycle_cli.main()

        self.assertRegex(str(caught.exception),
                         r"^pqc-audit-lifecycle: \[Errno 2\] .*/nonexistent/before\.json")


class CliConnectionFilterTest(unittest.TestCase):

    def run_cli(self, data, *extra):
        class Session:
            def list_sas(self):
                return iter(data)

            def list_conns(self):
                return iter([])

            def list_certs(self, filters=None):
                return iter([])

        policy = os.path.join(POLICIES, "hybrid-required.json")
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.dict(sys.modules, {"vici": types.SimpleNamespace(Session=Session)}):
            sys.modules.pop("pqc_audit.vici_client", None)
            sys.modules.pop("pqc_audit.cli", None)
            # import_module, not "from pqc_audit import cli": the package keeps
            # the old submodule as an attribute, bound to an earlier fake vici.
            cli = importlib.import_module("pqc_audit.cli")

            path = os.path.join(tmp, "report.json")
            argv = ["pqc-audit", "--policy", policy, "--json", path, *extra]
            stdout = io.StringIO()
            with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(stdout):
                cli.main()
            if not os.path.exists(path):
                return None, stdout.getvalue()
            with open(path, encoding="utf-8") as file:
                return json.load(file), stdout.getvalue()

    def test_without_filter_every_ike_sa_is_reported(self):
        report, _ = self.run_cli(snapshot("carol_child_done") + snapshot("moon_child_done"))

        self.assertEqual([r["ike_sa"]["name"] for r in report["reports"]], ["home", "rw"])
        self.assertIsNone(report["connection_filter"])

    def test_filter_keeps_only_that_connection(self):
        report, _ = self.run_cli(
            snapshot("carol_child_done") + snapshot("moon_child_done"), "--connection", "home")

        self.assertEqual([r["ike_sa"]["name"] for r in report["reports"]], ["home"])
        self.assertEqual(report["connection_filter"], "home")

    def test_filter_without_match(self):
        report, output = self.run_cli(snapshot("carol_child_done"), "--connection", "other")

        # Since I10 the JSON is written also without a matching IKE SA.
        self.assertEqual((report["reports"], report["overall_verdict"]), ([], None))
        self.assertIn("No active IKE SAs found for connection 'other'.", output)

    def test_overlap_report_names_the_evaluated_child(self):
        _, output = self.run_cli(snapshot("carol_child_old_deleted"))

        self.assertIn("CHILD SA #2, lifecycle stage: created_later", output)
        self.assertIn("2 CHILD SAs listed (#1 DELETED, #2 INSTALLED)", output)


if __name__ == "__main__":
    unittest.main()
