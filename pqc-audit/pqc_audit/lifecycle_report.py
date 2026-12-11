import json
from dataclasses import dataclass
from typing import Optional


@dataclass
class LifecycleComparison:
    connection_name: str

    old_ike_id: str
    new_ike_id: str

    old_initiator_spi: Optional[str]
    new_initiator_spi: Optional[str]

    old_responder_spi: Optional[str]
    new_responder_spi: Optional[str]

    old_initial_ke: Optional[str]
    new_initial_ke: Optional[str]

    old_additional_ke: list[str]
    new_additional_ke: list[str]

    old_child_ids: list[str]
    new_child_ids: list[str]

    old_child_spis: list[tuple]
    new_child_spis: list[tuple]

    old_verdict: str
    new_verdict: str

    lifecycle_event: str
    policy_preserved: bool


def load_audit_report(path):
    with open(path, "r", encoding="utf-8") as file:
        data = json.load(file)

    reports = data.get("reports", [])

    if not reports:
        raise ValueError(f"No audit reports found in {path}")

    return reports[0]


def compare_lifecycle(before, after):
    old_sa = before["ike_sa"]
    new_sa = after["ike_sa"]

    old_policy = before["policy_evaluation"]
    new_policy = after["policy_evaluation"]

    old_children = old_sa.get("children", [])
    new_children = new_sa.get("children", [])

    old_child_ids = [
        child["unique_id"]
        for child in old_children
    ]

    new_child_ids = [
        child["unique_id"]
        for child in new_children
    ]

    old_child_spis = [
        (child.get("spi_in"), child.get("spi_out"))
        for child in old_children
    ]

    new_child_spis = [
        (child.get("spi_in"), child.get("spi_out"))
        for child in new_children
    ]

    same_connection = (
        old_sa["name"] == new_sa["name"]
        and old_sa["local_id"] == new_sa["local_id"]
        and old_sa["remote_id"] == new_sa["remote_id"]
    )

    ike_changed = (
        old_sa["unique_id"] != new_sa["unique_id"]
        or old_sa.get("initiator_spi") != new_sa.get("initiator_spi")
        or old_sa.get("responder_spi") != new_sa.get("responder_spi")
    )

    child_changed = (
        old_child_ids != new_child_ids
        or old_child_spis != new_child_spis
    )

    if not same_connection:
        lifecycle_event = "UNKNOWN"

    elif ike_changed:
        lifecycle_event = "IKE_REKEY"

    elif child_changed:
        lifecycle_event = "CHILD_REKEY"

    else:
        lifecycle_event = "NO_CHANGE"

    policy_preserved = (
        old_policy["overall_verdict"] == "PASS"
        and new_policy["overall_verdict"] == "PASS"
    )

    return LifecycleComparison(
        connection_name=old_sa["name"],

        old_ike_id=old_sa["unique_id"],
        new_ike_id=new_sa["unique_id"],

        old_initiator_spi=old_sa.get("initiator_spi"),
        new_initiator_spi=new_sa.get("initiator_spi"),

        old_responder_spi=old_sa.get("responder_spi"),
        new_responder_spi=new_sa.get("responder_spi"),

        old_initial_ke=old_sa.get("initial_key_exchange"),
        new_initial_ke=new_sa.get("initial_key_exchange"),

        old_additional_ke=old_sa.get(
            "additional_key_exchanges", []
        ),
        new_additional_ke=new_sa.get(
            "additional_key_exchanges", []
        ),

        old_child_ids=old_child_ids,
        new_child_ids=new_child_ids,

        old_child_spis=old_child_spis,
        new_child_spis=new_child_spis,

        old_verdict=old_policy["overall_verdict"],
        new_verdict=new_policy["overall_verdict"],

        lifecycle_event=lifecycle_event,
        policy_preserved=policy_preserved,
    )
