import json

from pqc_audit.auth import describe_side
from pqc_audit.policy import IKE_IN_USE_STATES, PolicyResult, ike_in_use


def build_report(ike_sa, policy_result: PolicyResult, authentication=None):
    children = []

    for child in ike_sa.children:
        children.append({
            "name": child.name,
            "unique_id": child.unique_id,
            "state": child.state,
            "protocol": child.protocol,
            "mode": child.mode,
            "encryption_algorithm": child.encryption_algorithm,
            "encryption_key_size": child.encryption_key_size,
            "initial_key_exchange": child.initial_key_exchange,
            "additional_key_exchanges": child.additional_key_exchanges,
            "spi_in": child.spi_in,
            "spi_out": child.spi_out,
            "bytes_in": child.bytes_in,
            "bytes_out": child.bytes_out,
            "packets_in": child.packets_in,
            "packets_out": child.packets_out,
            "local_ts": child.local_ts,
            "remote_ts": child.remote_ts,
            "install_time": child.install_time,
        })

    checks = []

    for check in policy_result.checks:
        checks.append({
            "property": check.property_name,
            "expected": check.expected,
            "observed": check.observed,
            "verdict": check.verdict.value,
            "reason": check.reason,
        })

    report = {
        "ike_sa": {
            "name": ike_sa.name,
            "unique_id": ike_sa.unique_id,
            "version": ike_sa.version,
            "state": ike_sa.state,
            "in_use": ike_in_use(ike_sa),
            "local_host": ike_sa.local_host,
            "remote_host": ike_sa.remote_host,
            "local_id": ike_sa.local_id,
            "remote_id": ike_sa.remote_id,
            "encryption_algorithm": ike_sa.encryption_algorithm,
            "encryption_key_size": ike_sa.encryption_key_size,
            "prf_algorithm": ike_sa.prf_algorithm,
            "initial_key_exchange": ike_sa.initial_key_exchange,
            "additional_key_exchanges": ike_sa.additional_key_exchanges,
            "initiator_spi": ike_sa.initiator_spi,
            "responder_spi": ike_sa.responder_spi,
            "established_seconds": ike_sa.established_seconds,
            "children": children,
        },
        "policy_evaluation": {
            "checks": checks,
            "overall_verdict": policy_result.overall_verdict.value,
            "evaluated_child_id": policy_result.evaluated_child_id,
            "child_stage": policy_result.child_stage,
            "child_stage_basis": policy_result.child_stage_basis,
            "child_selection": policy_result.child_selection,
        },
    }

    if authentication is not None:
        report["authentication"] = authentication

    return report


def print_human_report(ike_sa, policy_result, authentication=None):
    print()
    print("=" * 60)
    print(f"PQC-AUDIT — IKE SA #{ike_sa.unique_id} ({ike_sa.name})")
    print("=" * 60)

    if ike_in_use(ike_sa):
        print(f"State: {ike_sa.state}")
    else:
        print(f"State: {ike_sa.state} (not in use: not counted in the overall result)")

    if policy_result.evaluated_child_id is not None:
        print(f"CHILD SA #{policy_result.evaluated_child_id}, "
              f"lifecycle stage: {policy_result.child_stage}")
        print(f"  {policy_result.child_stage_basis}")

    if len(ike_sa.children) > 1 or (ike_sa.children and policy_result.evaluated_child_id is None):
        print(f"  {policy_result.child_selection}")

    for check in policy_result.checks:
        print()
        print(check.property_name)
        print(f"  Expected : {check.expected}")
        print(f"  Observed : {check.observed or 'NO EVIDENCE'}")
        print(f"  Verdict  : {check.verdict.value}")
        print(f"  Reason   : {check.reason}")

    print()
    print("-" * 60)
    print(f"OVERALL POLICY VERDICT: {policy_result.overall_verdict.value}")
    print("-" * 60)

    if authentication is not None:
        print_authentication(authentication)


def print_overall(overall, counted, not_counted):
    """Last lines of the text report: the result over the IKE SAs in use."""
    print()
    if overall is None:
        print(f"No IKE SA in use ({' or '.join(IKE_IN_USE_STATES)}); "
              f"listed but not counted: {', '.join(not_counted)}.")
        return
    plural = "s" if counted != 1 else ""
    print(f"OVERALL RESULT ({counted} IKE SA{plural} in use): {overall.value}")
    if not_counted:
        print(f"  Not in use, not counted: {', '.join(not_counted)}")


def print_authentication(authentication):
    post_quantum = {True: "YES", False: "NO", None: "NO EVIDENCE"}

    print()
    print("Authentication (context, not part of the verdict)")

    for name in ("local", "remote"):
        side = authentication[name]
        classes = ", ".join(c for c in side["configured_classes"] if c) or "unknown"
        print(f"  {name.capitalize():<7}: {side['identity']}, {classes}, "
              f"{describe_side(side)}")

    print(f"  Post-quantum authentication: "
          f"{post_quantum[authentication['post_quantum']]}")

    for limitation in authentication["limitations"]:
        print(f"  Limitation: {limitation}")


def write_json_report(report, path):
    with open(path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=2)
