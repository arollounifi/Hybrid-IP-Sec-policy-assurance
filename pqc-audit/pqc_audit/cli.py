import argparse
import datetime
import hashlib
import os
import sys
import traceback

from pqc_audit import __version__
from pqc_audit.auth import collect_authentication, collect_sources
from pqc_audit.collector import collect_evidence
from pqc_audit.policy import Verdict, evaluate_policy, ike_in_use, worst_verdict
from pqc_audit.policy_loader import PolicyError, load_policy
from pqc_audit.reporter import (
    build_report,
    print_human_report,
    print_overall,
    write_json_report,
)

# Exit codes. Errors (5, 6) always end the process with that code. Verdicts
# (1, 3, 4) only with --strict-exit: the scenario helpers run the CLI with
# check=True while the verdict can legitimately be INSUFFICIENT_EVIDENCE.
# 2 is argparse's usage error. 6 also covers unexpected exceptions, which
# would otherwise exit 1 and read as FAIL.
EXIT_FOR_VERDICT = {
    Verdict.PASS: 0,
    Verdict.FAIL: 1,
    Verdict.INSUFFICIENT_EVIDENCE: 3,
}
EXIT_NO_SA_IN_USE = 4
EXIT_INVALID_POLICY = 5
EXIT_NOT_COMPLETED = 6


def file_sha256(path):
    with open(path, "rb") as file:
        return hashlib.sha256(file.read()).hexdigest()


def source_sha256():
    """SHA-256 over the package's .py files (names and contents, sorted).

    Ties a report to the exact code that produced it, even when the version
    string was not changed.
    """
    digest = hashlib.sha256()
    package = os.path.dirname(os.path.abspath(__file__))
    for name in sorted(os.listdir(package)):
        if name.endswith(".py"):
            digest.update(name.encode("utf-8") + b"\0")
            with open(os.path.join(package, name), "rb") as file:
                digest.update(file.read() + b"\0")
    return digest.hexdigest()


def provenance(policy_path):
    """Who produced the report, when, and against which policy file."""
    return {
        "tool_version": __version__,
        "tool_source_sha256": source_sha256(),
        "generated_at": datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="seconds").replace("+00:00", "Z"),
        "policy": {"path": policy_path, "sha256": file_sha256(policy_path)},
    }


def parse_args():
    parser = argparse.ArgumentParser(
        prog="pqc-audit",
        description=(
            "Audit strongSwan IPsec SAs against "
            "a declared cryptographic policy."
        ),
    )

    parser.add_argument(
        "--policy",
        required=True,
        help="Path to the JSON policy file.",
    )

    parser.add_argument(
        "--json",
        help="Write machine-readable audit report to this file.",
    )

    parser.add_argument(
        "--connection",
        help=(
            "Audit only IKE SAs of this connection (swanctl.conf name). "
            "Without it every IKE SA is audited."
        ),
    )

    parser.add_argument(
        "--strict-exit",
        action="store_true",
        help=(
            "Exit with the result over the IKE SAs in use (ESTABLISHED or "
            "REKEYING; the worst one wins): 0 PASS, 1 FAIL, "
            "3 INSUFFICIENT_EVIDENCE, 4 no IKE SA in use. Without it the "
            "exit code is 0 whatever the verdict. Always: 5 invalid policy, "
            "6 audit not completed."
        ),
    )

    return parser.parse_args()


def main():
    args = parse_args()
    try:
        return run(args)
    except Exception:  # noqa: BLE001 - an unexpected error must not read as FAIL (1)
        traceback.print_exc()
        print("pqc-audit: internal error, audit not completed", file=sys.stderr)
        return EXIT_NOT_COMPLETED


def run(args):
    try:
        policy = load_policy(args.policy)
    except PolicyError as error:
        # Fail closed: a policy that cannot be interpreted is not audited.
        print(f"pqc-audit: invalid policy, no audit run: {error}", file=sys.stderr)
        return EXIT_INVALID_POLICY

    try:
        from pqc_audit.vici_client import ViciClient

        client = ViciClient()
        raw_data = client.list_sas()
    except (ImportError, OSError) as error:
        # No vici module, or the socket is missing, refused or not permitted.
        print(f"pqc-audit: cannot query charon over VICI, no audit run: {error}",
              file=sys.stderr)
        return EXIT_NOT_COMPLETED

    evidence = collect_evidence(raw_data)

    if args.connection is not None:
        evidence = [sa for sa in evidence if sa.name == args.connection]

    reports = []
    counted = []
    not_counted = []

    if not evidence:
        if args.connection is not None:
            print(f"No active IKE SAs found for connection '{args.connection}'.")
        else:
            print("No active IKE SAs found.")
    else:
        connections, certificates, auth_error = collect_sources(client)

    for ike_sa in evidence:
        result = evaluate_policy(ike_sa, policy)
        authentication = collect_authentication(
            ike_sa, connections, certificates, auth_error
        )

        print_human_report(ike_sa, result, authentication)

        reports.append(
            build_report(ike_sa, result, authentication)
        )

        # IKE SAs being set up or torn down are reported but not counted.
        if ike_in_use(ike_sa):
            counted.append(result.overall_verdict)
        else:
            not_counted.append(f"{ike_sa.name} #{ike_sa.unique_id} {ike_sa.state}")

    overall = worst_verdict(counted) if counted else None
    if evidence:
        print_overall(overall, len(counted), not_counted)

    if args.json:
        # Written also when no IKE SA matched, so callers always get a report.
        output = {
            "tool": "pqc-audit",
            **provenance(args.policy),
            "connection_filter": args.connection,
            "overall_verdict": overall.value if overall else None,
            "ike_sas_in_use": len(counted),
            "reports": reports,
        }

        write_json_report(output, args.json)

        print()
        print(f"JSON report written to: {args.json}")

    if not args.strict_exit:
        return 0
    if overall is None:
        return EXIT_NO_SA_IN_USE
    return EXIT_FOR_VERDICT[overall]


if __name__ == "__main__":
    sys.exit(main())
