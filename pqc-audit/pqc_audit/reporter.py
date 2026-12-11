import json

from pqc_audit.policy import PolicyResult


def build_report(ike_sa, policy_result: PolicyResult):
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

    return {
        "ike_sa": {
            "name": ike_sa.name,
            "unique_id": ike_sa.unique_id,
            "version": ike_sa.version,
            "state": ike_sa.state,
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
            "children": children,
        },
        "policy_evaluation": {
            "checks": checks,
            "overall_verdict": policy_result.overall_verdict.value,
        },
    }


def print_human_report(ike_sa, policy_result):
    print()
    print("=" * 60)
    print(f"PQC-AUDIT — IKE SA #{ike_sa.unique_id} ({ike_sa.name})")
    print("=" * 60)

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


def write_json_report(report, path):
    with open(path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=2)


def write_evidence_snapshot(ike_sa, path):
    data = {
        "name": ike_sa.name,
        "unique_id": ike_sa.unique_id,
        "initiator_spi": ike_sa.initiator_spi,
        "responder_spi": ike_sa.responder_spi,
        "initial_key_exchange": ike_sa.initial_key_exchange,
        "additional_key_exchanges": ike_sa.additional_key_exchanges,
        "child_ids": [
            child.unique_id
            for child in ike_sa.children
        ],
    }

    with open(path, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=2)
