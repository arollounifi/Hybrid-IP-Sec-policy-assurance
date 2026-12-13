import argparse
import sys

from pqc_audit.lifecycle_report import (
    load_audit_report,
    compare_lifecycle,
)


def main():
    parser = argparse.ArgumentParser(
        prog="pqc-audit-lifecycle",
        description="Compare pqc-audit reports across IPsec lifecycle events.",
    )

    parser.add_argument(
        "--before",
        required=True,
        help="Audit report captured before the lifecycle event.",
    )

    parser.add_argument(
        "--after",
        required=True,
        help="Audit report captured after the lifecycle event.",
    )

    parser.add_argument(
        "--connection",
        help="Compare this connection when the reports contain several.",
    )

    args = parser.parse_args()

    try:
        before = load_audit_report(args.before, args.connection)
        after = load_audit_report(args.after, args.connection)
    except (OSError, ValueError) as error:  # unreadable file, not JSON, no SA
        sys.exit(f"pqc-audit-lifecycle: {error}")

    comparison = compare_lifecycle(before, after)

    print()
    print("=" * 60)
    print("PQC-AUDIT — LIFECYCLE COMPARISON")
    print("=" * 60)

    print()
    print(f"Connection       : {comparison.connection_name}")

    print()
    print("IKE association")
    print(
        f"  Unique ID      : "
        f"{comparison.old_ike_id} -> "
        f"{comparison.new_ike_id}"
    )
    print(
        f"  State          : "
        f"{comparison.old_state} -> "
        f"{comparison.new_state}"
    )
    print(
        f"  Initiator SPI  : "
        f"{comparison.old_initiator_spi} -> "
        f"{comparison.new_initiator_spi}"
    )
    print(
        f"  Responder SPI  : "
        f"{comparison.old_responder_spi} -> "
        f"{comparison.new_responder_spi}"
    )

    print()
    print("Key establishment")
    print(
        f"  Initial KE     : "
        f"{comparison.old_initial_ke} -> "
        f"{comparison.new_initial_ke}"
    )
    print(
        f"  Additional KE  : "
        f"{comparison.old_additional_ke} -> "
        f"{comparison.new_additional_ke}"
    )

    print()
    print("CHILD associations")
    print(
        f"  CHILD IDs      : "
        f"{comparison.old_child_ids} -> "
        f"{comparison.new_child_ids}"
    )
    print(
        f"  CHILD SPIs     : "
        f"{comparison.old_child_spis} -> "
        f"{comparison.new_child_spis}"
    )

    print()
    print("Policy")
    print(
        f"  Verdict        : "
        f"{comparison.old_verdict} -> "
        f"{comparison.new_verdict}"
    )

    print()
    print("-" * 60)
    print(f"LIFECYCLE EVENT: {comparison.lifecycle_event}")

    if comparison.policy_preserved:
        print("POLICY PRESERVED: YES")
    else:
        print("POLICY PRESERVED: NO")

    print("-" * 60)


if __name__ == "__main__":
    main()
