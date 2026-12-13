"""Offline tests for the authentication context (python3 -m unittest discover -s tests).

Fixtures:
- kvm-hybrid-carol.json / kvm-hybrid-moon.json: real list-sas, list-conns and
  list-certs output captured on the strongSwan 6.0.4 KVM bench
  (rw-pqc-audit-hybrid, run 20261211-1647-36).
- generated-certs.json: certificates generated with OpenSSL 3.5.9 (ML-DSA,
  ECDSA P-384, Ed25519); expected values checked with `openssl x509 -text`.
"""

import base64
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

from pqc_audit import auth  # noqa: E402
from pqc_audit.collector import collect_evidence  # noqa: E402
from pqc_audit.x509_info import parse_certificate  # noqa: E402


def fixture(name):
    with open(os.path.join(HERE, "fixtures", name), encoding="utf-8") as file:
        return json.load(file)


def raw_certs(data):
    """list-certs as the vici module returns it: DER bytes in "data"."""

    certs = []
    for cert in data["list_certs"]:
        cert = dict(cert)
        if "data_b64" in cert:
            cert["data"] = base64.b64decode(cert.pop("data_b64"))
        certs.append(cert)
    return certs


def generated(name):
    return base64.b64decode(fixture("generated-certs.json")["certs"][name])


def authentication_for(data, certs=None):
    ike_sa = collect_evidence(data["list_sas"])[0]
    if certs is None:
        certs = auth.load_certificates(raw_certs(data))
    return auth.collect_authentication(ike_sa, data["list_conns"], certs)


class ParseCertificateTest(unittest.TestCase):

    def test_kvm_certificates(self):
        certs = auth.load_certificates(raw_certs(fixture("kvm-hybrid-carol.json")))
        by_subject = {c["subject"]: c for c in certs}

        carol = by_subject["C=CH, O=strongSwan Project, OU=Research, CN=carol@strongswan.org"]
        self.assertEqual(carol["subject_alt_names"], ["carol@strongswan.org"])
        self.assertEqual((carol["public_key"], carol["key_bits"]), ("RSA", 3072))
        self.assertEqual(carol["signature_algorithm"], "sha256WithRSAEncryption")
        self.assertEqual(carol["issuer"], "C=CH, O=strongSwan Project, CN=strongSwan Root CA")
        self.assertTrue(carol["has_private_key"])
        self.assertFalse(carol["post_quantum"])

        moon = by_subject["C=CH, O=strongSwan Project, CN=moon.strongswan.org"]
        self.assertEqual(moon["subject_alt_names"], ["moon.strongswan.org"])
        self.assertFalse(moon["has_private_key"])

        # The CA certificate (flag CA) and the CRL are not end-entity certificates.
        self.assertEqual(len(certs), 2)

    def test_generated_certificates(self):
        expected = {
            "mldsa65": ("ML-DSA-65", None, "ML-DSA-65", True),
            "mldsa44": ("ML-DSA-44", None, "ML-DSA-44", True),
            "ecp384": ("ECDSA", 384, "ecdsa-with-SHA256", False),
            "ed25519": ("ED25519", 256, "ED25519", False),
        }
        for name, values in expected.items():
            with self.subTest(name=name):
                info = parse_certificate(generated(name))
                self.assertEqual(
                    (info["public_key"], info["key_bits"],
                     info["signature_algorithm"], info["post_quantum"]),
                    values,
                )
                self.assertEqual(info["subject"], f"C=IT, O=Test, CN={name}.example.org")

        info = parse_certificate(generated("mldsa65"))
        self.assertEqual(
            info["subject_alt_names"],
            ["mldsa65.example.org", "mldsa65@example.org", "10.0.0.7"],
        )

    def test_not_a_certificate_is_skipped(self):
        certs = auth.load_certificates([
            {"type": "X509", "flag": "NONE", "data": b"\x30\x03\x02\x01"},
        ])
        self.assertEqual(certs, [])


class CollectAuthenticationTest(unittest.TestCase):

    def test_carol_hybrid(self):
        result = authentication_for(fixture("kvm-hybrid-carol.json"))

        self.assertEqual(result["local"]["identity"], "carol@strongswan.org")
        self.assertEqual(result["local"]["configured_classes"], ["public key"])
        self.assertEqual(result["local"]["certificate_source"], "list-conns (configured certificate)")
        self.assertEqual(result["local"]["certificate"]["key_bits"], 3072)
        self.assertNotIn("has_private_key", result["local"]["certificate"])

        self.assertEqual(result["remote"]["identity"], "moon.strongswan.org")
        self.assertEqual(result["remote"]["certificate_source"], "list-certs (matched by identity)")
        self.assertEqual(result["remote"]["certificate"]["subject"],
                         "C=CH, O=strongSwan Project, CN=moon.strongswan.org")

        self.assertIs(result["post_quantum"], False)
        self.assertEqual(result["limitations"], [
            auth.SCHEME_NOT_OBSERVABLE,
            auth.PEER_CERT_BY_IDENTITY.format(side="remote"),
        ])

    def test_moon_matches_peer_without_configured_id(self):
        # moon's remote round has no configured id: the peer certificate is
        # found from the negotiated identity alone.
        result = authentication_for(fixture("kvm-hybrid-moon.json"))

        self.assertEqual(result["local"]["certificate"]["subject"],
                         "C=CH, O=strongSwan Project, CN=moon.strongswan.org")
        self.assertEqual(result["remote"]["certificate"]["subject_alt_names"],
                         ["carol@strongswan.org"])
        self.assertIs(result["post_quantum"], False)

    def test_identity_matched_by_alt_name_only(self):
        # 10.0.0.7 appears only in the subjectAltName, not in the subject.
        certs = auth.load_certificates([
            {"type": "X509", "flag": "NONE", "data": generated("mldsa65")},
        ])
        data = fixture("kvm-hybrid-carol.json")
        ike_sa = collect_evidence(data["list_sas"])[0]
        ike_sa.remote_id = "10.0.0.7"

        result = auth.collect_authentication(ike_sa, [], certs)
        self.assertEqual(result["remote"]["certificate"]["public_key"], "ML-DSA-65")

    def test_missing_peer_certificate(self):
        data = fixture("kvm-hybrid-carol.json")
        certs = [c for c in auth.load_certificates(raw_certs(data))
                 if "moon" not in c["subject"]]
        result = authentication_for(data, certs)

        self.assertIsNone(result["remote"]["certificate"])
        self.assertIsNone(result["remote"]["certificate_source"])
        self.assertIn("No certificate for the remote identity 'moon.strongswan.org' "
                      "was found via list-certs.", result["limitations"])
        # The local key is classical, so authentication is not post-quantum.
        self.assertIs(result["post_quantum"], False)

    def test_ambiguous_peer_certificate_is_not_reported(self):
        data = fixture("kvm-hybrid-carol.json")
        certs = auth.load_certificates(raw_certs(data))
        moon = next(c for c in certs if "moon" in c["subject"])
        certs.append(dict(moon, subject=moon["subject"] + ", OU=Copy"))
        result = authentication_for(data, certs)

        self.assertIsNone(result["remote"]["certificate"])
        self.assertIn("2 certificates match", result["limitations"][-1])

    def test_post_quantum_only_when_both_sides_are(self):
        certs = auth.load_certificates([
            {"type": "X509", "flag": "NONE", "has_privkey": "yes",
             "data": generated("mldsa65")},
            {"type": "X509", "flag": "NONE", "data": generated("mldsa44")},
        ])
        data = fixture("kvm-hybrid-carol.json")
        ike_sa = collect_evidence(data["list_sas"])[0]
        ike_sa.local_id = "mldsa65.example.org"
        ike_sa.remote_id = "mldsa44.example.org"

        both = auth.collect_authentication(ike_sa, [], certs)
        self.assertIs(both["post_quantum"], True)

        one = auth.collect_authentication(ike_sa, [], certs[:1])
        self.assertIsNone(one["post_quantum"])

    def test_vici_failure_is_reported_not_raised(self):
        class BrokenClient:
            def list_conns(self):
                raise OSError("connection refused")

        connections, certs, error = auth.collect_sources(BrokenClient())
        self.assertEqual((connections, certs), ([], []))
        self.assertEqual(error, "OSError: connection refused")

        data = fixture("kvm-hybrid-carol.json")
        ike_sa = collect_evidence(data["list_sas"])[0]
        result = auth.collect_authentication(ike_sa, connections, certs, error)
        self.assertIsNone(result["post_quantum"])
        self.assertIn("Authentication context unavailable: OSError: connection refused",
                      result["limitations"])


class CliEndToEndTest(unittest.TestCase):
    """Runs pqc_audit.cli on the KVM data through a fake vici module."""

    def run_cli(self, data):
        class Session:
            def list_sas(self):
                return iter(data["list_sas"])

            def list_conns(self):
                return iter(data["list_conns"])

            def list_certs(self, filters=None):
                filters = filters or {}
                return iter([
                    cert for cert in raw_certs(data)
                    if all(cert.get(key) == value for key, value in filters.items())
                ])

        fake_vici = types.SimpleNamespace(Session=Session)

        policy = os.path.join(os.path.dirname(HERE), "policies", "hybrid-required.json")
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.dict(sys.modules, {"vici": fake_vici}):
            sys.modules.pop("pqc_audit.vici_client", None)
            sys.modules.pop("pqc_audit.cli", None)
            # import_module, not "from pqc_audit import cli": the package keeps
            # the old submodule as an attribute, bound to an earlier fake vici.
            cli = importlib.import_module("pqc_audit.cli")

            report_path = os.path.join(tmp, "report.json")
            argv = ["pqc-audit", "--policy", policy, "--json", report_path]
            stdout = io.StringIO()
            with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(stdout):
                cli.main()

            with open(report_path, encoding="utf-8") as file:
                return json.load(file), stdout.getvalue()

    def test_carol_report(self):
        report, output = self.run_cli(fixture("kvm-hybrid-carol.json"))
        entry = report["reports"][0]

        # The key exchange verdict is unchanged: same assertion as check_result.py.
        evaluation = entry["policy_evaluation"]
        self.assertEqual(evaluation["overall_verdict"], "PASS")
        self.assertEqual(len(evaluation["checks"]), 6)

        self.assertIs(entry["authentication"]["post_quantum"], False)
        self.assertIn("Local  : carol@strongswan.org, public key, "
                      "RSA 3072 bits (sha256WithRSAEncryption)", output)
        self.assertIn("Remote : moon.strongswan.org, public key, "
                      "RSA 3072 bits (sha256WithRSAEncryption)", output)
        self.assertIn("Post-quantum authentication: NO", output)


if __name__ == "__main__":
    unittest.main()
