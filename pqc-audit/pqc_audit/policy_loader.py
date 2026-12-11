import json

from pqc_audit.policy import IpsecPolicy


def load_policy(path):
    with open(path, "r", encoding="utf-8") as file:
        data = json.load(file)

    return IpsecPolicy(
        initial_key_exchange=data["initial_key_exchange"],
        additional_key_exchange=data["additional_key_exchange"],
        ike_encryption=data["ike_encryption"],
        ike_key_size=data["ike_key_size"],
        esp_encryption=data["esp_encryption"],
        esp_key_size=data["esp_key_size"],

        child_initial_key_exchange=data.get(
            "child_initial_key_exchange"
        ),
        child_additional_key_exchange=data.get(
            "child_additional_key_exchange"
        ),
    )
