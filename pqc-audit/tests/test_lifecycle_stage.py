"""Offline tests for the CHILD lifecycle stage (python3 -m unittest discover -s tests).

The stage decides whether a CHILD key exchange that the policy requires but
VICI does not show is a violation (CHILD created later by CREATE_CHILD_SA) or
missing evidence (first CHILD, whose keys come from the IKE SA).
"""

import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from pqc_audit.collector import collect_evidence  # noqa: E402
from pqc_audit.models import ChildSaEvidence, IkeSaEvidence  # noqa: E402
from pqc_audit.policy import Verdict, evaluate_policy  # noqa: E402
from pqc_audit.policy_loader import load_policy  # noqa: E402

POLICIES = os.path.join(os.path.dirname(HERE), "policies")
CHILD_POLICY = load_policy(os.path.join(POLICIES, "hybrid-child-required.json"))
BASE_POLICY = load_policy(os.path.join(POLICIES, "hybrid-required.json"))
CHILD_CHECKS = ("CHILD initial key exchange", "CHILD additional key exchange")


def sa(established, install_time, child_ke=None, child_ake=()):
    child = ChildSaEvidence(
        name="home", unique_id="2", state="INSTALLED", protocol="ESP",
        mode="TUNNEL", encryption_algorithm="AES_GCM_16", encryption_key_size=256,
        initial_key_exchange=child_ke, additional_key_exchanges=list(child_ake),
        install_time=install_time,
    )
    return IkeSaEvidence(
        name="home", unique_id="1", version="2", state="ESTABLISHED",
        local_host="192.168.0.100", remote_host="192.168.0.1",
        local_id="carol@strongswan.org", remote_id="moon.strongswan.org",
        encryption_algorithm="AES_GCM_16", encryption_key_size=256,
        prf_algorithm="PRF_HMAC_SHA2_384", initial_key_exchange="CURVE_25519",
        additional_key_exchanges=["ML_KEM_768"], established_seconds=established,
        children=[child],
    )


def child_checks(result):
    return {c.property_name: c for c in result.checks if c.property_name in CHILD_CHECKS}


class ChildStageTest(unittest.TestCase):

    def test_first_child_without_ke_is_insufficient(self):
        result = evaluate_policy(sa(600, 600), CHILD_POLICY)

        self.assertEqual(result.child_stage, "initial")
        self.assertEqual(result.evaluated_child_id, "2")
        self.assertEqual(result.overall_verdict, Verdict.INSUFFICIENT_EVIDENCE)
        for check in child_checks(result).values():
            self.assertEqual(check.verdict, Verdict.INSUFFICIENT_EVIDENCE)
            self.assertIn("First CHILD SA", check.reason)
        self.assertEqual(sum(c.verdict == Verdict.PASS for c in result.checks), 6)

    def test_rekeyed_child_without_ke_is_a_violation(self):
        result = evaluate_policy(sa(600, 30), CHILD_POLICY)

        self.assertEqual(result.child_stage, "created_later")
        self.assertEqual(result.overall_verdict, Verdict.FAIL)
        for check in child_checks(result).values():
            self.assertEqual(check.verdict, Verdict.FAIL)
            self.assertEqual(check.observed, "NOT_NEGOTIATED")
        self.assertEqual(sum(c.verdict == Verdict.PASS for c in result.checks), 6)

    def test_rekeyed_child_with_ke_passes(self):
        result = evaluate_policy(sa(600, 30, "CURVE_25519", ["ML_KEM_768"]), CHILD_POLICY)

        self.assertEqual(result.child_stage, "created_later")
        self.assertEqual(result.overall_verdict, Verdict.PASS)
        self.assertEqual(len(result.checks), 8)

    def test_rekeyed_child_with_wrong_ke_fails(self):
        result = evaluate_policy(sa(600, 30, "CURVE_25519", ["ML_KEM_512"]), CHILD_POLICY)

        checks = child_checks(result)
        self.assertEqual(checks["CHILD initial key exchange"].verdict, Verdict.PASS)
        self.assertEqual(checks["CHILD additional key exchange"].verdict, Verdict.FAIL)
        self.assertEqual(checks["CHILD additional key exchange"].observed, "ML_KEM_512")

    def test_child_older_than_rekeyed_ike_sa_is_insufficient(self):
        result = evaluate_policy(sa(20, 900), CHILD_POLICY)

        self.assertEqual(result.child_stage, "older_than_ike")
        self.assertEqual(result.overall_verdict, Verdict.INSUFFICIENT_EVIDENCE)
        for check in child_checks(result).values():
            self.assertIn("predates the current IKE SA", check.reason)

    def test_retransmitted_ike_auth_cannot_cause_a_false_fail(self):
        # The initiator creates the first CHILD SA when it builds the IKE_AUTH
        # request; a retransmission delays `established` by seconds.
        result = evaluate_policy(sa(600, 605), CHILD_POLICY)

        self.assertEqual(result.child_stage, "older_than_ike")
        self.assertEqual(result.overall_verdict, Verdict.INSUFFICIENT_EVIDENCE)
        self.assertNotIn(Verdict.FAIL, [c.verdict for c in result.checks])

    def test_missing_timers_give_unknown_and_insufficient(self):
        result = evaluate_policy(sa(None, None), CHILD_POLICY)

        self.assertEqual(result.child_stage, "unknown")
        self.assertEqual(result.overall_verdict, Verdict.INSUFFICIENT_EVIDENCE)
        self.assertIn("did not report", result.child_stage_basis)

    def test_tolerance_boundary(self):
        self.assertEqual(evaluate_policy(sa(600, 598), CHILD_POLICY).child_stage, "initial")
        self.assertEqual(evaluate_policy(sa(600, 602), CHILD_POLICY).child_stage, "initial")
        self.assertEqual(evaluate_policy(sa(600, 597), CHILD_POLICY).child_stage, "created_later")
        self.assertEqual(evaluate_policy(sa(600, 603), CHILD_POLICY).child_stage, "older_than_ike")

    def test_stage_is_reported_but_harmless_without_child_ke_policy(self):
        result = evaluate_policy(sa(600, 30), BASE_POLICY)

        self.assertEqual(result.child_stage, "created_later")
        self.assertEqual(result.overall_verdict, Verdict.PASS)
        self.assertEqual(len(result.checks), 6)

    def test_no_child_sa(self):
        ike = sa(600, 600)
        ike.children = []
        result = evaluate_policy(ike, CHILD_POLICY)

        self.assertIsNone(result.evaluated_child_id)
        self.assertIsNone(result.child_stage)
        self.assertEqual(result.overall_verdict, Verdict.INSUFFICIENT_EVIDENCE)

    def test_vici_timers_are_collected(self):
        data = [{"home": {
            "uniqueid": "1", "state": "ESTABLISHED", "established": "600",
            "child-sas": {"home-2": {"name": "home", "uniqueid": "2",
                                     "state": "INSTALLED", "install-time": "30"}},
        }}]
        ike = collect_evidence(data)[0]

        self.assertEqual(ike.established_seconds, 600)
        self.assertEqual(ike.children[0].install_time, 30)

    def test_kvm_capture_initial_child(self):
        # Real list-sas from the bench (rw-pqc-audit-hybrid): first CHILD SA.
        with open(os.path.join(HERE, "fixtures", "kvm-hybrid-carol.json"),
                  encoding="utf-8") as file:
            ike = collect_evidence(json.load(file)["list_sas"])[0]

        result = evaluate_policy(ike, CHILD_POLICY)
        self.assertEqual(result.child_stage, "initial")
        self.assertEqual(result.overall_verdict, Verdict.INSUFFICIENT_EVIDENCE)

    def test_kvm_capture_child_rekey_without_ke(self):
        # Real list-sas from rw-pqc-audit-child-rekey-nopfs (run 20261212-1116-04):
        # the delivered tool reports INSUFFICIENT_EVIDENCE for both states.
        def load(name):
            with open(os.path.join(HERE, "fixtures", name), encoding="utf-8") as file:
                return collect_evidence(json.load(file)["list_sas"])[0]

        before = evaluate_policy(load("kvm-nopfs-before-rekey.json"), CHILD_POLICY)
        self.assertEqual((before.evaluated_child_id, before.child_stage), ("1", "initial"))
        self.assertEqual(before.overall_verdict, Verdict.INSUFFICIENT_EVIDENCE)

        after = evaluate_policy(load("kvm-nopfs-after-rekey.json"), CHILD_POLICY)
        self.assertEqual((after.evaluated_child_id, after.child_stage), ("2", "created_later"))
        self.assertEqual(after.overall_verdict, Verdict.FAIL)
        for check in child_checks(after).values():
            self.assertEqual((check.verdict, check.observed), (Verdict.FAIL, "NOT_NEGOTIATED"))


if __name__ == "__main__":
    unittest.main()
