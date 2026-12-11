import argparse

from pqc_audit.vici_client import ViciClient
from pqc_audit.collector import collect_evidence
from pqc_audit.policy import evaluate_policy
from pqc_audit.policy_loader import load_policy
from pqc_audit.reporter import (
    build_report,
    print_human_report,
    write_json_report,
)


def main():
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

    args = parser.parse_args()

    policy = load_policy(args.policy)

    client = ViciClient()
    raw_data = client.list_sas()
    evidence = collect_evidence(raw_data)

    if not evidence:
        print("No active IKE SAs found.")
        return

    reports = []

    for ike_sa in evidence:
        result = evaluate_policy(ike_sa, policy)

        print_human_report(ike_sa, result)

        reports.append(
            build_report(ike_sa, result)
        )

    if args.json:
        output = {
            "tool": "pqc-audit",
            "reports": reports,
        }

        write_json_report(output, args.json)

        print()
        print(f"JSON report written to: {args.json}")


if __name__ == "__main__":
    main()
