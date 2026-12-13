"""Offline tests for policy file validation (python3 -m unittest discover -s tests).

A policy the tool cannot interpret must be refused, not half-applied: an
unknown key used to be ignored, so its requirement silently disappeared.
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
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from pqc_audit.collector import collect_evidence  # noqa: E402
from pqc_audit.policy import IpsecPolicy, Verdict, evaluate_policy  # noqa: E402
from pqc_audit.policy_loader import PolicyError, load_policy  # noqa: E402

POLICIES = os.path.join(ROOT, "policies")
with open(os.path.join(POLICIES, "hybrid-required.json"), encoding="utf-8") as _file:
    BASE = json.load(_file)
with open(os.path.join(HERE, "fixtures", "kvm-hybrid-carol.json"), encoding="utf-8") as _file:
    CAROL = json.load(_file)


class PolicyFileTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, content):
        path = os.path.join(self.tmp.name, "policy.json")
        with open(path, "w", encoding="utf-8") as file:
            file.write(content if isinstance(content, str) else json.dumps(content))
        return path

    def policy(self, **changes):
        data = dict(BASE)
        for key, value in changes.items():
            if value is ...:
                data.pop(key)
            else:
                data[key] = value
        return self.write(data)

    def refused(self, path, *fragments):
        with self.assertRaises(PolicyError) as caught:
            load_policy(path)
        for fragment in fragments:
            self.assertIn(fragment, str(caught.exception))
        return str(caught.exception)

    def test_shipped_policies_load_unchanged(self):
        child = load_policy(os.path.join(POLICIES, "hybrid-child-required.json"))
        negative = load_policy(os.path.join(POLICIES, "child-negative-test.json"))
        base = load_policy(os.path.join(POLICIES, "hybrid-required.json"))

        self.assertEqual(base, IpsecPolicy(
            initial_key_exchange="CURVE_25519", additional_key_exchange="ML_KEM_768",
            ike_encryption="AES_GCM_16", ike_key_size=256,
            esp_encryption="AES_GCM_16", esp_key_size=256))
        self.assertEqual(child.child_additional_key_exchange, "ML_KEM_768")
        self.assertEqual(negative.child_additional_key_exchange, "ML_KEM_1024")
        self.assertIsNone(base.prf_algorithm)

    def test_typo_in_a_key_is_refused(self):
        # Delivered tool: the CHILD requirement vanished and the audit said PASS.
        path = self.policy(child_additional_ke="ML_KEM_768")
        self.refused(path, "child_additional_ke", "did you mean 'child_additional_key_exchange'")

    def test_missing_required_key(self):
        self.refused(self.policy(esp_key_size=...), "missing required keys", "esp_key_size")

    def test_required_key_set_to_null(self):
        self.refused(self.policy(additional_key_exchange=None), "additional_key_exchange")

    def test_optional_key_set_to_null_means_no_requirement(self):
        policy = load_policy(self.policy(child_additional_key_exchange=None))
        self.assertIsNone(policy.child_additional_key_exchange)

    def test_key_size_must_be_a_positive_integer(self):
        # Delivered tool: "256" != 256, so a compliant SA failed.
        for value in ("256", 256.0, True, 0, -256, None):
            with self.subTest(value=value):
                self.refused(self.policy(ike_key_size=value), "ike_key_size")
        self.refused(self.policy(ike_key_size="256"), "positive integer", "'256'")

    def test_algorithm_names_must_be_vici_names(self):
        self.refused(self.policy(additional_key_exchange="ML-KEM-768"),
                     "additional_key_exchange", "did you mean 'ML_KEM_768'")
        self.refused(self.policy(ike_encryption="aes_gcm_16"), "did you mean 'AES_GCM_16'")
        self.refused(self.policy(initial_key_exchange="X25519"), "key exchange method")

    def test_algorithm_of_the_wrong_kind(self):
        self.refused(self.policy(initial_key_exchange="AES_GCM_16"),
                     "initial_key_exchange", "key exchange method")
        self.refused(self.policy(esp_encryption="ML_KEM_768"), "encryption algorithm")

    def test_algorithm_must_be_a_string(self):
        self.refused(self.policy(child_initial_key_exchange=["CURVE_25519"]),
                     "child_initial_key_exchange", "string")

    def test_not_a_json_object(self):
        self.refused(self.write([BASE]), "JSON object")

    def test_invalid_json(self):
        message = self.refused(self.write('{"ike_key_size": 256,}'), "not valid JSON")
        self.assertRegex(message, r"line 1 column \d+")

    def test_duplicate_key(self):
        text = json.dumps(BASE)[:-1] + ', "additional_key_exchange": "ML_KEM_1024"}'
        self.refused(self.write(text), "duplicate keys", "additional_key_exchange")

    def test_unreadable_file(self):
        self.refused(os.path.join(self.tmp.name, "absent.json"), "cannot read")


class PrfRequirementTest(unittest.TestCase):

    def evaluate(self, prf):
        policy = IpsecPolicy(**{**BASE, "prf_algorithm": prf})
        ike = collect_evidence(CAROL["list_sas"])[0]
        return evaluate_policy(ike, policy)

    def test_matching_prf_adds_a_passing_check(self):
        result = self.evaluate("PRF_HMAC_SHA2_384")

        self.assertEqual(len(result.checks), 7)
        prf = [c for c in result.checks if c.property_name == "IKE PRF"]
        self.assertEqual((prf[0].verdict, prf[0].observed), (Verdict.PASS, "PRF_HMAC_SHA2_384"))
        self.assertEqual(result.overall_verdict, Verdict.PASS)

    def test_other_prf_fails(self):
        result = self.evaluate("PRF_HMAC_SHA2_512")

        self.assertEqual(result.overall_verdict, Verdict.FAIL)
        self.assertEqual([c.property_name for c in result.checks if c.verdict == Verdict.FAIL],
                         ["IKE PRF"])

    def test_without_prf_key_the_check_count_is_unchanged(self):
        ike = collect_evidence(CAROL["list_sas"])[0]
        self.assertEqual(len(evaluate_policy(ike, IpsecPolicy(**BASE)).checks), 6)


class CliRefusesInvalidPolicyTest(unittest.TestCase):

    def test_exit_code_5_message_and_no_report(self):
        class Session:
            def list_sas(self):
                return iter(CAROL["list_sas"])

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.dict(sys.modules, {"vici": types.SimpleNamespace(Session=Session)}):
            sys.modules.pop("pqc_audit.vici_client", None)
            sys.modules.pop("pqc_audit.cli", None)
            cli = importlib.import_module("pqc_audit.cli")

            policy = os.path.join(tmp, "typo.json")
            with open(policy, "w", encoding="utf-8") as file:
                json.dump({**BASE, "child_additional_ke": "ML_KEM_768"}, file)
            report = os.path.join(tmp, "report.json")
            argv = ["pqc-audit", "--policy", policy, "--json", report]
            stdout, stderr = io.StringIO(), io.StringIO()
            with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(stdout), \
                    contextlib.redirect_stderr(stderr):
                code = cli.main()

            self.assertEqual(code, 5)
            self.assertIn("invalid policy", stderr.getvalue())
            self.assertIn("child_additional_ke", stderr.getvalue())
            self.assertEqual(stdout.getvalue(), "")
            self.assertFalse(os.path.exists(report))


if __name__ == "__main__":
    unittest.main()
