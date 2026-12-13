"""Offline tests for report provenance (python3 -m unittest discover -s tests)."""

import contextlib
import datetime
import hashlib
import importlib
import io
import json
import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

POLICY = os.path.join(ROOT, "policies", "hybrid-required.json")

with open(os.path.join(HERE, "fixtures", "kvm-rekey-overlap.json"), encoding="utf-8") as _file:
    LIST_SAS = json.load(_file)["snapshots"]["carol_child_done"]


def run_cli(policy=POLICY):
    class Session:
        def list_sas(self):
            return iter(json.loads(json.dumps(LIST_SAS)))

        def list_conns(self):
            return iter([])

        def list_certs(self, filters=None):
            return iter([])

    with tempfile.TemporaryDirectory() as tmp, \
            mock.patch.dict(sys.modules, {"vici": types.SimpleNamespace(Session=Session)}):
        sys.modules.pop("pqc_audit.vici_client", None)
        sys.modules.pop("pqc_audit.cli", None)
        cli = importlib.import_module("pqc_audit.cli")

        path = os.path.join(tmp, "report.json")
        argv = ["pqc-audit", "--policy", policy, "--json", path]
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
            cli.main()
        with open(path, encoding="utf-8") as file:
            return json.load(file), cli


class ProvenanceTest(unittest.TestCase):

    def test_report_names_tool_time_and_policy(self):
        before = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        report, cli = run_cli()
        after = datetime.datetime.now(datetime.timezone.utc)

        self.assertEqual(report["tool_version"], "0.2.0.dev0")
        self.assertRegex(report["tool_source_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(report["tool_source_sha256"], cli.source_sha256())

        generated = datetime.datetime.fromisoformat(report["generated_at"].replace("Z", "+00:00"))
        self.assertTrue(report["generated_at"].endswith("Z"))
        self.assertTrue(before <= generated <= after)

        with open(POLICY, "rb") as file:
            expected = hashlib.sha256(file.read()).hexdigest()
        self.assertEqual(report["policy"], {"path": POLICY, "sha256": expected})
        self.assertEqual(len(report["reports"]), 1)

    def test_policy_hash_changes_with_the_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            changed = os.path.join(tmp, "policy.json")
            with open(POLICY, encoding="utf-8") as file:
                data = json.load(file)
            data["additional_key_exchange"] = "ML_KEM_1024"
            with open(changed, "w", encoding="utf-8") as file:
                json.dump(data, file)

            original, _ = run_cli()
            modified, _ = run_cli(changed)

        self.assertNotEqual(original["policy"]["sha256"], modified["policy"]["sha256"])
        self.assertEqual(modified["reports"][0]["policy_evaluation"]["overall_verdict"], "FAIL")

    def test_source_hash_changes_with_the_code(self):
        _, cli = run_cli()
        package = os.path.join(ROOT, "pqc_audit")
        with tempfile.TemporaryDirectory() as tmp:
            copy = os.path.join(tmp, "pqc_audit")
            shutil.copytree(package, copy, ignore=shutil.ignore_patterns("__pycache__"))
            with mock.patch.object(cli, "__file__", os.path.join(copy, "cli.py")):
                same = cli.source_sha256()
                with open(os.path.join(copy, "policy.py"), "a", encoding="utf-8") as file:
                    file.write("\n# changed\n")
                changed = cli.source_sha256()

        self.assertEqual(same, cli.source_sha256())
        self.assertNotEqual(changed, same)


if __name__ == "__main__":
    unittest.main()
